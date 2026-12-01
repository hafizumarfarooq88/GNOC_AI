"""Add FCR notes column, worker attachment email metadata table, and WP-11 T7 grants.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-01
"""
from __future__ import annotations

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
ALTER TABLE gai.fcrs
  ADD COLUMN IF NOT EXISTS notes text;

CREATE TABLE IF NOT EXISTS gai.fcr_attachment_metadata (
  attachment_id bigint PRIMARY KEY REFERENCES gai.fcr_attachments(id) ON DELETE CASCADE,
  fcr_id        bigint NOT NULL REFERENCES gai.fcrs(id),
  sender        text,
  sent_at       text,
  subject       text,
  extracted_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS fcr_attachment_metadata_fcr_id_idx
  ON gai.fcr_attachment_metadata(fcr_id);

-- Scoped SECURITY DEFINER helpers so gai_worker never receives direct SELECT/UPDATE
-- table privileges on gai.fcrs, gai.fcr_intents, gai.fcr_attachments, or gai.devices.
CREATE OR REPLACE FUNCTION gai.worker_load_fcr_intake(p_fcr_id bigint)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_doc jsonb;
BEGIN
  SELECT jsonb_build_object(
    'fcr_id', f.id,
    'source', f.source,
    'jira_key', f.jira_key,
    'fcr_number', f.fcr_number,
    'gnoc_cr_number', f.gnoc_cr_number,
    'summary', f.summary,
    'intent', i.intent,
    'pending_emails', COALESCE(
      (
        SELECT jsonb_agg(
          jsonb_build_object(
            'id', a.id,
            'stored_name', a.stored_name::text,
            'media_type', a.media_type
          )
          ORDER BY a.id ASC
        )
        FROM gai.fcr_attachments a
        LEFT JOIN gai.fcr_attachment_metadata m ON m.attachment_id = a.id
        WHERE a.fcr_id = f.id
          AND a.kind = 'approval_email'
          AND m.attachment_id IS NULL
      ),
      '[]'::jsonb
    )
  )
  INTO v_doc
  FROM gai.fcrs f
  JOIN gai.fcr_intents i ON i.fcr_id = f.id
  WHERE f.id = p_fcr_id
  ORDER BY i.version DESC, i.id DESC
  LIMIT 1;

  RETURN v_doc;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_record_fcr_analysis(
  p_fcr_id bigint,
  p_status text,
  p_checks jsonb DEFAULT '[]'::jsonb
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_item jsonb;
  v_dev_key text;
  v_dev_id bigint;
  v_intent_id bigint;
  v_raw_verdict text;
  v_verdict text;
  v_payload jsonb;
BEGIN
  IF p_status NOT IN ('analyzing', 'no_change_needed', 'awaiting_approval', 'needs_clarification', 'failed') THEN
    RAISE EXCEPTION 'Invalid worker FCR analysis status: %', p_status;
  END IF;

  SELECT id INTO v_intent_id
    FROM gai.fcr_intents
   WHERE fcr_id = p_fcr_id
   ORDER BY version DESC, id DESC
   LIMIT 1;

  IF v_intent_id IS NOT NULL AND p_checks IS NOT NULL AND jsonb_typeof(p_checks) = 'array' THEN
    FOR v_item IN SELECT value FROM jsonb_array_elements(p_checks)
    LOOP
      v_dev_key := lower(COALESCE(v_item->>'device', ''));
      v_raw_verdict := lower(COALESCE(v_item->>'verdict', 'uncovered'));
      v_verdict := CASE v_raw_verdict
        WHEN 'covered' THEN 'covered'
        WHEN 'permitted' THEN 'covered'
        WHEN 'blocked' THEN 'blocked'
        WHEN 'denied_explicit' THEN 'blocked'
        WHEN 'partially_covered' THEN 'partially_covered'
        WHEN 'partial' THEN 'partially_covered'
        WHEN 'uncovered' THEN 'uncovered'
        WHEN 'denied_implicit' THEN 'uncovered'
        WHEN 'not_in_path' THEN 'uncovered'
        WHEN 'no_route' THEN 'uncovered'
        WHEN 'conditional' THEN 'conditional'
        WHEN 'not_enforceable' THEN 'not_enforceable'
        WHEN 'error' THEN 'error'
        ELSE 'conditional'
      END;
      v_payload := COALESCE(v_item->'result', '{}'::jsonb);

      SELECT id INTO v_dev_id
        FROM gai.devices
       WHERE lower(name) = v_dev_key OR lower(mgmt_host) = v_dev_key
       LIMIT 1;

      IF v_dev_id IS NOT NULL THEN
        INSERT INTO gai.coverage_results (fcr_id, intent_id, device_id, engine, verdict, result)
        VALUES (p_fcr_id, v_intent_id, v_dev_id, 'asa_engine', v_verdict, v_payload);
      END IF;
    END LOOP;
  END IF;

  -- Analysis never moves an FCR backwards: once approved, executing or finished, a re-run only
  -- records coverage results and leaves the status alone.
  UPDATE gai.fcrs
     SET status = p_status,
         updated_at = now()
   WHERE id = p_fcr_id
     AND status IN ('received', 'needs_clarification', 'analyzing', 'no_change_needed',
                    'awaiting_approval', 'failed');
END;
$$;

-- Least-privilege grants (explicit, never ALTER DEFAULT PRIVILEGES)
GRANT SELECT ON gai.fcr_attachment_metadata TO gai_api;
GRANT SELECT, INSERT, UPDATE ON gai.fcr_attachment_metadata TO gai_worker;

REVOKE ALL ON FUNCTION gai.worker_load_fcr_intake(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_record_fcr_analysis(bigint, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.worker_load_fcr_intake(bigint) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_record_fcr_analysis(bigint, text, jsonb) TO gai_worker;
"""

DOWNGRADE_SQL = r"""
REVOKE EXECUTE ON FUNCTION gai.worker_record_fcr_analysis(bigint, text, jsonb) FROM gai_worker;
REVOKE EXECUTE ON FUNCTION gai.worker_load_fcr_intake(bigint) FROM gai_worker;
DROP FUNCTION IF EXISTS gai.worker_record_fcr_analysis(bigint, text, jsonb);
DROP FUNCTION IF EXISTS gai.worker_load_fcr_intake(bigint);

REVOKE SELECT, INSERT, UPDATE ON gai.fcr_attachment_metadata FROM gai_worker;
REVOKE SELECT ON gai.fcr_attachment_metadata FROM gai_api;

DROP INDEX IF EXISTS gai.fcr_attachment_metadata_fcr_id_idx;
DROP TABLE IF EXISTS gai.fcr_attachment_metadata;

ALTER TABLE gai.fcrs
  DROP COLUMN IF EXISTS notes;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
