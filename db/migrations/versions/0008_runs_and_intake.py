"""Execution run tracking (runs, steps, lines, artifacts) and multi-source FCR intake metadata.

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-30
"""
from __future__ import annotations

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
-- ---------------------------------------------------------------- Execution runs
CREATE TABLE gai.runs (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workflow_id      text,
  kind             text NOT NULL CHECK (kind IN ('fcr_inbox', 'fcr_device', 'netbox_sync', 'script')),
  parent_run_id    uuid REFERENCES gai.runs(id),
  fcr_id           bigint REFERENCES gai.fcrs(id),
  device_id        bigint REFERENCES gai.devices(id),
  started_at       timestamptz NOT NULL DEFAULT now(),
  finished_at      timestamptz,
  status           text NOT NULL DEFAULT 'running'
                     CHECK (status IN ('running', 'ok', 'partial', 'failed', 'cancelled')),
  trigger          text NOT NULL CHECK (trigger IN ('timer', 'portal', 'cli')),
  actor            text NOT NULL,
  summary          jsonb NOT NULL DEFAULT '{}'::jsonb,
  collector_run_id bigint REFERENCES gai.collector_runs(id),
  recorded         boolean NOT NULL DEFAULT true,
  CONSTRAINT runs_finished_status_chk CHECK (
    (status = 'running' AND finished_at IS NULL)
    OR (status <> 'running' AND finished_at IS NOT NULL)
  )
);
CREATE INDEX runs_started_at_idx ON gai.runs(started_at DESC);
CREATE INDEX runs_kind_started_idx ON gai.runs(kind, started_at DESC);
CREATE INDEX runs_fcr_id_idx ON gai.runs(fcr_id) WHERE fcr_id IS NOT NULL;
CREATE INDEX runs_device_id_idx ON gai.runs(device_id) WHERE device_id IS NOT NULL;
CREATE INDEX runs_parent_run_id_idx ON gai.runs(parent_run_id) WHERE parent_run_id IS NOT NULL;

CREATE TABLE gai.run_steps (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id       uuid NOT NULL REFERENCES gai.runs(id),
  step_no      integer NOT NULL CHECK (step_no >= 1),
  title        text NOT NULL,
  script       text NOT NULL,
  command_line text NOT NULL,
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  status       text NOT NULL DEFAULT 'running'
                 CHECK (status IN ('running', 'ok', 'partial', 'failed', 'skipped', 'cancelled')),
  result       jsonb,
  UNIQUE (run_id, step_no),
  CONSTRAINT run_steps_finished_status_chk CHECK (
    (status = 'running' AND finished_at IS NULL)
    OR (status <> 'running' AND finished_at IS NOT NULL)
  )
);
CREATE INDEX run_steps_run_step_idx ON gai.run_steps(run_id, step_no);

CREATE TABLE gai.run_step_lines (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id    uuid NOT NULL REFERENCES gai.runs(id),
  step_id   bigint REFERENCES gai.run_steps(id),
  seq       integer NOT NULL CHECK (seq >= 1),
  logged_at timestamptz NOT NULL DEFAULT now(),
  text      text NOT NULL,
  UNIQUE (run_id, seq)
);
CREATE INDEX run_step_lines_run_seq_idx ON gai.run_step_lines(run_id, seq);

CREATE TABLE gai.artifacts (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  run_id     uuid NOT NULL REFERENCES gai.runs(id),
  kind       text NOT NULL CHECK (
               kind IN (
                 'config', 'rollback', 'review', 'evidence',
                 'summary', 'trace', 'check', 'discovery', 'log'
               )
             ),
  path       text NOT NULL,
  sha256     text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size       bigint NOT NULL CHECK (size >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, path)
);
CREATE INDEX artifacts_run_id_idx ON gai.artifacts(run_id);

-- ---------------------------------------------------------------- Immutability triggers for runs & children
CREATE OR REPLACE FUNCTION gai.guard_runs_lifecycle() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'gai.runs rows cannot be deleted (id=%)', OLD.id;
  END IF;
  IF OLD.status <> 'running' THEN
    RAISE EXCEPTION 'gai.runs row % is already finished (status=%) and cannot change', OLD.id, OLD.status;
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.kind IS DISTINCT FROM OLD.kind
     OR NEW.started_at IS DISTINCT FROM OLD.started_at
     OR NEW.trigger IS DISTINCT FROM OLD.trigger
     OR NEW.actor IS DISTINCT FROM OLD.actor
     OR NEW.recorded IS DISTINCT FROM OLD.recorded THEN
    RAISE EXCEPTION 'gai.runs provenance fields cannot change for run %', OLD.id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER runs_guard_lifecycle
  BEFORE UPDATE OR DELETE ON gai.runs
  FOR EACH ROW EXECUTE FUNCTION gai.guard_runs_lifecycle();

CREATE OR REPLACE FUNCTION gai.guard_run_steps_lifecycle() RETURNS trigger AS $$
DECLARE
  v_run_status text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'gai.run_steps rows cannot be deleted (id=%)', OLD.id;
  END IF;
  IF TG_OP = 'INSERT' THEN
    SELECT status INTO v_run_status FROM gai.runs WHERE id = NEW.run_id;
    IF v_run_status IS DISTINCT FROM 'running' THEN
      RAISE EXCEPTION 'cannot add steps to finished run % (status=%)', NEW.run_id, v_run_status;
    END IF;
    RETURN NEW;
  END IF;

  SELECT status INTO v_run_status FROM gai.runs WHERE id = OLD.run_id;
  IF v_run_status IS DISTINCT FROM 'running' THEN
    RAISE EXCEPTION 'cannot modify steps of finished run %', OLD.run_id;
  END IF;
  IF OLD.status <> 'running' THEN
    RAISE EXCEPTION
      'gai.run_steps row % is already finished (status=%) and cannot change', OLD.id, OLD.status;
  END IF;
  IF NEW.run_id IS DISTINCT FROM OLD.run_id
     OR NEW.step_no IS DISTINCT FROM OLD.step_no
     OR NEW.title IS DISTINCT FROM OLD.title
     OR NEW.script IS DISTINCT FROM OLD.script
     OR NEW.command_line IS DISTINCT FROM OLD.command_line
     OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
    RAISE EXCEPTION 'gai.run_steps identity fields cannot change for step %', OLD.id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER run_steps_guard_lifecycle
  BEFORE INSERT OR UPDATE OR DELETE ON gai.run_steps
  FOR EACH ROW EXECUTE FUNCTION gai.guard_run_steps_lifecycle();

CREATE OR REPLACE FUNCTION gai.guard_run_step_lines() RETURNS trigger AS $$
DECLARE
  v_run_status text;
  v_step_run_id uuid;
  v_expected_seq integer;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'gai.run_step_lines rows are immutable';
  END IF;

  SELECT status INTO v_run_status FROM gai.runs WHERE id = NEW.run_id;
  IF v_run_status IS DISTINCT FROM 'running' THEN
    RAISE EXCEPTION 'cannot add step lines to finished run % (status=%)', NEW.run_id, v_run_status;
  END IF;

  IF NEW.step_id IS NOT NULL THEN
    SELECT run_id INTO v_step_run_id FROM gai.run_steps WHERE id = NEW.step_id;
    IF v_step_run_id IS DISTINCT FROM NEW.run_id THEN
      RAISE EXCEPTION 'run_step_lines.step_id % does not belong to run %', NEW.step_id, NEW.run_id;
    END IF;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('gai.run_step_lines:' || NEW.run_id::text));
  SELECT COALESCE(MAX(seq), 0) + 1 INTO v_expected_seq
    FROM gai.run_step_lines
   WHERE run_id = NEW.run_id;

  IF NEW.seq IS NULL THEN
    NEW.seq := v_expected_seq;
  ELSIF NEW.seq <> v_expected_seq THEN
    RAISE EXCEPTION 'run_step_lines.seq must be gap-free per run: must be % (got %)', v_expected_seq, NEW.seq;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER run_step_lines_guard
  BEFORE INSERT OR UPDATE OR DELETE ON gai.run_step_lines
  FOR EACH ROW EXECUTE FUNCTION gai.guard_run_step_lines();

CREATE OR REPLACE FUNCTION gai.guard_artifacts() RETURNS trigger AS $$
DECLARE
  v_run_status text;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'gai.artifacts rows are immutable';
  END IF;

  SELECT status INTO v_run_status FROM gai.runs WHERE id = NEW.run_id;
  IF v_run_status IS DISTINCT FROM 'running' THEN
    RAISE EXCEPTION 'cannot add artifacts to finished run % (status=%)', NEW.run_id, v_run_status;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER artifacts_guard
  BEFORE INSERT OR UPDATE OR DELETE ON gai.artifacts
  FOR EACH ROW EXECUTE FUNCTION gai.guard_artifacts();

-- ---------------------------------------------------------------- FCR intake columns & attachments
ALTER TABLE gai.fcrs
  ALTER COLUMN jira_key DROP NOT NULL,
  ADD COLUMN source text NOT NULL DEFAULT 'jira'
    CONSTRAINT fcrs_source_chk CHECK (source IN ('word_upload', 'inbox', 'jira')),
  ADD COLUMN sd_ticket text
    CONSTRAINT fcrs_sd_ticket_format_chk CHECK (sd_ticket IS NULL OR sd_ticket ~ '^[A-Z][A-Z0-9]+-[0-9]+$'),
  ADD COLUMN email_subject text
    CONSTRAINT fcrs_email_subject_len_chk CHECK (email_subject IS NULL OR char_length(email_subject) <= 500),
  ADD COLUMN gcr_number text,
  ADD COLUMN gnoc_cr_number text,
  ADD COLUMN uploaded_by text,
  ADD COLUMN fcr_number text,
  ADD COLUMN business_reason text,
  ADD COLUMN rule_owner text,
  ADD COLUMN access_until date,
  -- Rows that existed before 0008 are marked legacy (DEFAULT true fills them), so the intake rules
  -- below do not block their later status changes. New rows default to false and the guard
  -- trigger refuses to create or flip a legacy row.
  ADD COLUMN legacy boolean NOT NULL DEFAULT true;
ALTER TABLE gai.fcrs ALTER COLUMN legacy SET DEFAULT false;

CREATE OR REPLACE FUNCTION gai.guard_fcrs_legacy() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'INSERT' AND NEW.legacy THEN
    RAISE EXCEPTION 'gai.fcrs.legacy is set only by migration 0008 for pre-existing rows';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.legacy IS DISTINCT FROM OLD.legacy THEN
    RAISE EXCEPTION 'gai.fcrs.legacy cannot change (fcr %)', OLD.id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER fcrs_guard_legacy
  BEFORE INSERT OR UPDATE ON gai.fcrs
  FOR EACH ROW EXECUTE FUNCTION gai.guard_fcrs_legacy();

-- Validated constraints: every non-legacy row must satisfy them on insert and on every update.
ALTER TABLE gai.fcrs
  ADD CONSTRAINT fcrs_jira_key_req_chk
    CHECK (legacy OR source <> 'jira' OR (jira_key IS NOT NULL AND btrim(jira_key) <> '')),
  ADD CONSTRAINT fcrs_word_upload_refs_chk
    CHECK (
      legacy OR source <> 'word_upload'
      OR (
        sd_ticket IS NOT NULL AND btrim(sd_ticket) <> ''
        AND email_subject IS NOT NULL AND btrim(email_subject) <> ''
      )
    ),
  ADD CONSTRAINT fcrs_cr_numbers_req_chk
    CHECK (
      legacy OR (gcr_number IS NOT NULL AND btrim(gcr_number) <> ''
      AND gnoc_cr_number IS NOT NULL AND btrim(gnoc_cr_number) <> '')
    ),
  ADD CONSTRAINT fcrs_rule_metadata_req_chk
    CHECK (
      legacy
      OR (source = 'jira' AND status = 'needs_clarification')
      OR (
        business_reason IS NOT NULL AND btrim(business_reason) <> ''
        AND rule_owner IS NOT NULL AND btrim(rule_owner) <> ''
      )
    ),
  ADD CONSTRAINT fcrs_access_until_future_chk
    CHECK (
      legacy OR access_until IS NULL
      OR access_until > (received_at AT TIME ZONE 'UTC')::date
    );

CREATE UNIQUE INDEX fcrs_gnoc_cr_number_uq ON gai.fcrs(gnoc_cr_number) WHERE gnoc_cr_number IS NOT NULL;
CREATE INDEX fcrs_sd_ticket_idx ON gai.fcrs(sd_ticket) WHERE sd_ticket IS NOT NULL;
CREATE INDEX fcrs_gcr_number_idx ON gai.fcrs(gcr_number) WHERE gcr_number IS NOT NULL;

CREATE TABLE gai.fcr_attachments (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id        bigint NOT NULL REFERENCES gai.fcrs(id),
  kind          text NOT NULL CHECK (kind IN ('fcr_word', 'approval_email', 'other')),
  original_name text NOT NULL,
  stored_name   uuid NOT NULL UNIQUE,
  media_type    text NOT NULL,
  size          bigint NOT NULL CHECK (size >= 0),
  sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  uploaded_by   text NOT NULL,
  uploaded_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX fcr_attachments_fcr_id_idx ON gai.fcr_attachments(fcr_id);

CREATE OR REPLACE FUNCTION gai.guard_fcr_attachments_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'gai.fcr_attachments rows never change';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER fcr_attachments_immutable
  BEFORE UPDATE OR DELETE ON gai.fcr_attachments
  FOR EACH ROW EXECUTE FUNCTION gai.guard_fcr_attachments_immutable();

-- ---------------------------------------------------------------- Least-privilege role grants
-- Direct GRANT statements assume roles exist (ensure_gai_*_role.sql runs prior to upgrade head,
-- matching 0007 style as tested in test_api_role / test_worker_role).
GRANT SELECT, INSERT, UPDATE ON gai.runs, gai.run_steps TO gai_worker;
GRANT SELECT, INSERT ON gai.run_step_lines, gai.artifacts TO gai_worker;
GRANT USAGE ON SEQUENCE gai.run_steps_id_seq, gai.run_step_lines_id_seq, gai.artifacts_id_seq TO gai_worker;

GRANT SELECT ON gai.runs, gai.run_steps, gai.run_step_lines, gai.artifacts TO gai_api;
GRANT SELECT, INSERT ON gai.fcr_attachments TO gai_api;
GRANT INSERT ON gai.fcrs, gai.fcr_intents TO gai_api;
GRANT USAGE ON SEQUENCE gai.fcr_attachments_id_seq, gai.fcrs_id_seq, gai.fcr_intents_id_seq TO gai_api;
"""

DOWNGRADE_SQL = r"""
-- Refuse rather than delete: FCRs without a Jira key (Word uploads, inbox) cannot exist in 0007.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM gai.fcrs WHERE jira_key IS NULL) THEN
    RAISE EXCEPTION 'downgrade below 0008 refused: gai.fcrs has FCRs without a Jira key '
      '(Word or inbox intake). Restore a pre-upgrade backup instead.';
  END IF;
END $$;

REVOKE INSERT ON gai.fcrs, gai.fcr_intents FROM gai_api;
REVOKE USAGE ON SEQUENCE gai.fcrs_id_seq, gai.fcr_intents_id_seq FROM gai_api;

DROP TRIGGER IF EXISTS fcr_attachments_immutable ON gai.fcr_attachments;
DROP FUNCTION IF EXISTS gai.guard_fcr_attachments_immutable();
DROP TABLE IF EXISTS gai.fcr_attachments;

DROP INDEX IF EXISTS gai.fcrs_gcr_number_idx;
DROP INDEX IF EXISTS gai.fcrs_sd_ticket_idx;
DROP INDEX IF EXISTS gai.fcrs_gnoc_cr_number_uq;

ALTER TABLE gai.fcrs
  DROP CONSTRAINT IF EXISTS fcrs_access_until_future_chk,
  DROP CONSTRAINT IF EXISTS fcrs_rule_metadata_req_chk,
  DROP CONSTRAINT IF EXISTS fcrs_cr_numbers_req_chk,
  DROP CONSTRAINT IF EXISTS fcrs_word_upload_refs_chk,
  DROP CONSTRAINT IF EXISTS fcrs_jira_key_req_chk,
  DROP COLUMN IF EXISTS access_until,
  DROP COLUMN IF EXISTS rule_owner,
  DROP COLUMN IF EXISTS business_reason,
  DROP COLUMN IF EXISTS fcr_number,
  DROP COLUMN IF EXISTS uploaded_by,
  DROP COLUMN IF EXISTS gnoc_cr_number,
  DROP COLUMN IF EXISTS gcr_number,
  DROP COLUMN IF EXISTS email_subject,
  DROP COLUMN IF EXISTS sd_ticket,
  DROP COLUMN IF EXISTS source,
  DROP COLUMN IF EXISTS legacy;
DROP TRIGGER IF EXISTS fcrs_guard_legacy ON gai.fcrs;
DROP FUNCTION IF EXISTS gai.guard_fcrs_legacy();

ALTER TABLE gai.fcrs ALTER COLUMN jira_key SET NOT NULL;

DROP TRIGGER IF EXISTS artifacts_guard ON gai.artifacts;
DROP FUNCTION IF EXISTS gai.guard_artifacts();
DROP TRIGGER IF EXISTS run_step_lines_guard ON gai.run_step_lines;
DROP FUNCTION IF EXISTS gai.guard_run_step_lines();
DROP TRIGGER IF EXISTS run_steps_guard_lifecycle ON gai.run_steps;
DROP FUNCTION IF EXISTS gai.guard_run_steps_lifecycle();
DROP TRIGGER IF EXISTS runs_guard_lifecycle ON gai.runs;
DROP FUNCTION IF EXISTS gai.guard_runs_lifecycle();

DROP TABLE IF EXISTS gai.artifacts;
DROP TABLE IF EXISTS gai.run_step_lines;
DROP TABLE IF EXISTS gai.run_steps;
DROP TABLE IF EXISTS gai.runs;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
