"""WP-20 T1: device configuration management schema, allowlist SQL guard, retention protection, and grants.

Widens gai.devices platforms/roles to cover switches and routers alongside firewalls,
creates backup_schedules, backup_jobs, backup_job_devices, config_versions,
show_command_sets, show_outputs, retention_policy, and drift_resolutions,
enforces immutability/forward-only triggers and read-only command allowlist checks,
adds bounded indexes for WP-20 T8-T10 and WP-22 reads, and grants least-privilege
access to gai_api (read-only) and gai_worker.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-02
"""
from __future__ import annotations

from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0013.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0013.';
  END IF;
END $$;

-- ---------------------------------------------------------------- Widen gai.devices for switches & routers
ALTER TABLE gai.devices
  DROP CONSTRAINT IF EXISTS devices_platform_check,
  ADD CONSTRAINT devices_platform_check
    CHECK (platform IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx', 'cumulus')),
  DROP CONSTRAINT IF EXISTS devices_role_check,
  ADD CONSTRAINT devices_role_check
    CHECK (role IN ('perimeter', 'internal', 'vpn', 'switch', 'router', 'other'));

-- ---------------------------------------------------------------- Read-only command allowlist in SQL
CREATE OR REPLACE FUNCTION gai.show_command_allowed(
  p_platform text,
  p_command text
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_plat text;
  v_cmd text;
BEGIN
  IF p_platform IS NULL OR p_command IS NULL THEN
    RETURN false;
  END IF;

  v_plat := lower(btrim(p_platform, ' '));
  IF v_plat NOT IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx') THEN
    RETURN false;
  END IF;

  -- Reject newlines, ASCII/C1 control characters and Unicode line/paragraph separators before trimming.
  IF p_command ~ '[\x01-\x1f\x7f-\x9f\u2028\u2029]' THEN
    RETURN false;
  END IF;

  v_cmd := lower(regexp_replace(btrim(p_command, ' '), ' +', ' ', 'g'));
  IF v_cmd = '' THEN
    RETURN false;
  END IF;

  -- ';' chains commands; '>' / '>>' / '<' redirect output to or read from a file on IOS-XE and NX-OS
  -- (`show running-config > bootflash:x` writes to the device).
  IF v_cmd ~ '[;<>]' THEN
    RETURN false;
  END IF;

  IF v_plat = 'asa' THEN
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ') OR v_cmd = 'more system:running-config') THEN
      RETURN false;
    END IF;
  ELSE
    IF NOT (starts_with(v_cmd, 'show ') OR starts_with(v_cmd, 'dir ')) THEN
      RETURN false;
    END IF;
  END IF;

  IF v_cmd ~ '\y(conf|configure|write|copy|delete|erase|reload|debug|clear)\y' THEN
    RETURN false;
  END IF;

  -- NX-OS `| email` sends output off the device; the others write files.
  IF v_cmd ~ '\|\s*(redirect|tee|append|save|email)\y' THEN
    RETURN false;
  END IF;

  RETURN true;
END;
$$;

CREATE OR REPLACE FUNCTION gai.all_show_commands_allowed(
  p_platform text,
  p_commands text[]
) RETURNS boolean
LANGUAGE plpgsql
IMMUTABLE
AS $$
DECLARE
  v_cmd text;
BEGIN
  IF p_commands IS NULL OR COALESCE(cardinality(p_commands), 0) = 0 THEN
    RETURN false;
  END IF;
  FOREACH v_cmd IN ARRAY p_commands LOOP
    IF NOT gai.show_command_allowed(p_platform, v_cmd) THEN
      RETURN false;
    END IF;
  END LOOP;
  RETURN true;
END;
$$;

-- ---------------------------------------------------------------- Command sets & schedules
CREATE TABLE gai.show_command_sets (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name        text NOT NULL CHECK (btrim(name) <> ''),
  platform    text NOT NULL CHECK (platform IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx')),
  commands    text[] NOT NULL,
  created_by  text NOT NULL,
  version     integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  active      boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, platform, version),
  CONSTRAINT show_command_sets_commands_allowed_chk CHECK (gai.all_show_commands_allowed(platform, commands))
);
CREATE UNIQUE INDEX show_command_sets_one_active_uq
  ON gai.show_command_sets(name, platform)
  WHERE active = true;
CREATE TRIGGER show_command_sets_touch
  BEFORE UPDATE ON gai.show_command_sets
  FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();

CREATE TABLE gai.backup_schedules (
  id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name               text NOT NULL CHECK (btrim(name) <> ''),
  kind               text NOT NULL CHECK (kind IN ('config', 'show')),
  command_set_id     bigint REFERENCES gai.show_command_sets(id),
  selector           jsonb NOT NULL DEFAULT '{}'::jsonb,
  rrule              text NOT NULL CHECK (btrim(rrule) <> ''),
  tz                 text NOT NULL DEFAULT 'UTC' CHECK (btrim(tz) <> ''),
  retention_override jsonb,
  enabled            boolean NOT NULL DEFAULT true,
  version            integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  active             boolean NOT NULL DEFAULT true,
  created_by         text NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, version),
  CONSTRAINT backup_schedules_cmd_set_chk CHECK (
    (kind = 'show' AND command_set_id IS NOT NULL)
    OR (kind = 'config' AND command_set_id IS NULL)
  )
);
CREATE UNIQUE INDEX backup_schedules_one_active_uq
  ON gai.backup_schedules(name)
  WHERE active = true;
CREATE TRIGGER backup_schedules_touch
  BEFORE UPDATE ON gai.backup_schedules
  FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();

-- ---------------------------------------------------------------- Backup jobs & config versions
CREATE TABLE gai.backup_jobs (
  id                     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind                   text NOT NULL CHECK (kind IN ('config', 'show')),
  trigger                text NOT NULL CHECK (trigger IN ('timer', 'portal', 'cli')),
  actor                  text NOT NULL,
  schedule_id            bigint REFERENCES gai.backup_schedules(id),
  command_set_id         bigint REFERENCES gai.show_command_sets(id),
  requested_device_count integer NOT NULL CHECK (requested_device_count >= 0),
  started_at             timestamptz NOT NULL DEFAULT now(),
  finished_at            timestamptz,
  status                 text NOT NULL DEFAULT 'running'
                           CHECK (status IN ('running', 'succeeded', 'partial', 'failed', 'cancelled')),
  run_id                 uuid REFERENCES gai.runs(id),
  CONSTRAINT backup_jobs_cmd_set_chk CHECK (
    (kind = 'show' AND command_set_id IS NOT NULL)
    OR (kind = 'config' AND command_set_id IS NULL)
  ),
  CONSTRAINT backup_jobs_finished_status_chk CHECK (
    (status = 'running' AND finished_at IS NULL)
    OR (status <> 'running' AND finished_at IS NOT NULL)
  )
);
CREATE INDEX backup_jobs_started_idx ON gai.backup_jobs(started_at DESC, id DESC);
CREATE INDEX backup_jobs_running_idx ON gai.backup_jobs(started_at DESC, id DESC) WHERE status = 'running';
CREATE INDEX backup_jobs_run_id_idx ON gai.backup_jobs(run_id) WHERE run_id IS NOT NULL;
CREATE INDEX backup_jobs_schedule_idx ON gai.backup_jobs(schedule_id, started_at DESC) WHERE schedule_id IS NOT NULL;

-- Config versions: device backups (running/startup) carry device_id; FMC backups
-- (fmc_policy_export/fmc_system_backup) carry manager_id because FMCs live in gai.managers.
CREATE TABLE gai.config_versions (
  id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  device_id           bigint REFERENCES gai.devices(id),
  manager_id          bigint REFERENCES gai.managers(id),
  kind                text NOT NULL CHECK (kind IN ('running', 'startup', 'fmc_policy_export', 'fmc_system_backup')),
  collected_at        timestamptz NOT NULL DEFAULT now(),
  normalised_sha256   text NOT NULL CHECK (normalised_sha256 ~ '^[0-9a-f]{64}$'),
  raw_sha256          text NOT NULL CHECK (raw_sha256 ~ '^[0-9a-f]{64}$'),
  size                bigint NOT NULL CHECK (size >= 0),
  storage_path        text NOT NULL,
  os_version          text,
  previous_version_id bigint,
  changed_lines       integer NOT NULL DEFAULT 0 CHECK (changed_lines >= 0),
  matched_fcr_ids     bigint[] NOT NULL DEFAULT '{}',
  drift               boolean NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT config_versions_target_chk CHECK (
    (kind IN ('running', 'startup') AND device_id IS NOT NULL AND manager_id IS NULL)
    OR (kind IN ('fmc_policy_export', 'fmc_system_backup') AND manager_id IS NOT NULL AND device_id IS NULL)
  ),
  CONSTRAINT config_versions_dedup_uq
    UNIQUE NULLS NOT DISTINCT (device_id, manager_id, kind, normalised_sha256, previous_version_id)
);
CREATE INDEX config_versions_device_kind_latest_idx
  ON gai.config_versions(device_id, kind, collected_at DESC, id DESC)
  WHERE device_id IS NOT NULL;
CREATE INDEX config_versions_manager_kind_latest_idx
  ON gai.config_versions(manager_id, kind, collected_at DESC, id DESC)
  WHERE manager_id IS NOT NULL;
CREATE INDEX config_versions_device_collected_idx
  ON gai.config_versions(device_id, collected_at DESC, id DESC)
  WHERE device_id IS NOT NULL;
CREATE INDEX config_versions_manager_collected_idx
  ON gai.config_versions(manager_id, collected_at DESC, id DESC)
  WHERE manager_id IS NOT NULL;
CREATE INDEX config_versions_drift_device_idx
  ON gai.config_versions(device_id, collected_at DESC, id DESC)
  WHERE drift = true AND device_id IS NOT NULL;
CREATE INDEX config_versions_drift_manager_idx
  ON gai.config_versions(manager_id, collected_at DESC, id DESC)
  WHERE drift = true AND manager_id IS NOT NULL;
CREATE INDEX config_versions_drift_collected_idx
  ON gai.config_versions(collected_at DESC, id DESC)
  WHERE drift = true;

CREATE TABLE gai.backup_job_devices (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id        bigint NOT NULL REFERENCES gai.backup_jobs(id),
  device_id     bigint REFERENCES gai.devices(id),
  manager_id    bigint REFERENCES gai.managers(id),
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN (
                  'queued', 'running', 'stored', 'unchanged', 'failed', 'skipped_busy', 'unsupported')),
  error_class   text,
  error_message text,
  started_at    timestamptz,
  finished_at   timestamptz,
  version_id    bigint REFERENCES gai.config_versions(id) ON DELETE SET NULL,
  CONSTRAINT backup_job_devices_target_chk CHECK ((device_id IS NOT NULL) <> (manager_id IS NOT NULL)),
  CONSTRAINT backup_job_devices_started_chk CHECK (
    (status = 'queued' AND started_at IS NULL)
    OR (status = 'running' AND started_at IS NOT NULL)
    OR (status NOT IN ('queued', 'running'))
  ),
  CONSTRAINT backup_job_devices_finished_status_chk CHECK (
    (status IN ('queued', 'running') AND finished_at IS NULL)
    OR (status NOT IN ('queued', 'running') AND finished_at IS NOT NULL)
  )
);
CREATE UNIQUE INDEX backup_job_devices_job_device_uq
  ON gai.backup_job_devices(job_id, device_id)
  WHERE device_id IS NOT NULL;
CREATE UNIQUE INDEX backup_job_devices_job_manager_uq
  ON gai.backup_job_devices(job_id, manager_id)
  WHERE manager_id IS NOT NULL;
CREATE INDEX backup_job_devices_job_idx
  ON gai.backup_job_devices(job_id, status, id);
CREATE INDEX backup_job_devices_device_finished_idx
  ON gai.backup_job_devices(device_id, finished_at DESC, id DESC)
  WHERE device_id IS NOT NULL;

CREATE TABLE gai.show_outputs (
  id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id              bigint NOT NULL REFERENCES gai.backup_jobs(id),
  device_id           bigint NOT NULL REFERENCES gai.devices(id),
  command_set_id      bigint NOT NULL REFERENCES gai.show_command_sets(id),
  command_set_version integer NOT NULL CHECK (command_set_version >= 1),
  command             text NOT NULL,
  collected_at        timestamptz NOT NULL DEFAULT now(),
  sha256              text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  storage_path        text NOT NULL,
  previous_id         bigint REFERENCES gai.show_outputs(id),
  changed             boolean NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX show_outputs_latest_idx
  ON gai.show_outputs(device_id, command_set_id, command, collected_at DESC, id DESC);
CREATE INDEX show_outputs_device_cmd_latest_idx
  ON gai.show_outputs(device_id, command, collected_at DESC, id DESC);
CREATE INDEX show_outputs_job_idx
  ON gai.show_outputs(job_id, id);

CREATE TABLE gai.drift_resolutions (
  id                     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  config_version_id      bigint NOT NULL REFERENCES gai.config_versions(id) ON DELETE RESTRICT,
  resolution             text NOT NULL CHECK (resolution IN ('linked_fcr', 'expected', 'reverted')),
  fcr_id                 bigint REFERENCES gai.fcrs(id),
  reverted_by_version_id bigint REFERENCES gai.config_versions(id) ON DELETE RESTRICT,
  reason                 text,
  resolved_by            text NOT NULL,
  resolved_at            timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT drift_resolutions_linked_fcr_chk CHECK (resolution <> 'linked_fcr' OR fcr_id IS NOT NULL),
  CONSTRAINT drift_resolutions_expected_reason_chk CHECK (
    resolution <> 'expected' OR (reason IS NOT NULL AND btrim(reason) <> '')
  ),
  CONSTRAINT drift_resolutions_reverted_ver_chk CHECK (
    resolution <> 'reverted'
    OR (reverted_by_version_id IS NOT NULL AND reverted_by_version_id <> config_version_id)
  )
);
CREATE INDEX drift_resolutions_version_idx
  ON gai.drift_resolutions(config_version_id, resolved_at DESC, id DESC);
CREATE INDEX drift_resolutions_reverted_by_idx
  ON gai.drift_resolutions(reverted_by_version_id)
  WHERE reverted_by_version_id IS NOT NULL;
CREATE INDEX drift_resolutions_fcr_idx
  ON gai.drift_resolutions(fcr_id)
  WHERE fcr_id IS NOT NULL;

CREATE TABLE gai.retention_policy (
  name                   text PRIMARY KEY,
  keep_every_days        integer NOT NULL CHECK (keep_every_days >= 1),
  keep_weekly_days       integer NOT NULL CHECK (keep_weekly_days >= keep_every_days),
  keep_monthly           boolean NOT NULL DEFAULT true,
  min_latest_versions    integer NOT NULL DEFAULT 10 CHECK (min_latest_versions >= 10),
  protect_fcr_linked     boolean NOT NULL DEFAULT true,
  protect_drift_resolved boolean NOT NULL DEFAULT true,
  updated_by             text NOT NULL,
  updated_at             timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER retention_policy_touch
  BEFORE UPDATE ON gai.retention_policy
  FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();

INSERT INTO gai.retention_policy (
  name, keep_every_days, keep_weekly_days, keep_monthly,
  min_latest_versions, protect_fcr_linked, protect_drift_resolved, updated_by
)
VALUES ('default', 90, 365, true, 10, true, true, 'migration-0013')
ON CONFLICT (name) DO NOTHING;

-- ---------------------------------------------------------------- Lifecycle & immutability triggers
CREATE OR REPLACE FUNCTION gai.guard_backup_jobs_lifecycle() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'gai.backup_jobs rows cannot be deleted (id=%)', OLD.id;
  END IF;
  IF OLD.status <> 'running' THEN
    RAISE EXCEPTION 'gai.backup_jobs row % is already finished (status=%) and cannot change', OLD.id, OLD.status;
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.kind IS DISTINCT FROM OLD.kind
     OR NEW.trigger IS DISTINCT FROM OLD.trigger
     OR NEW.actor IS DISTINCT FROM OLD.actor
     OR NEW.schedule_id IS DISTINCT FROM OLD.schedule_id
     OR NEW.command_set_id IS DISTINCT FROM OLD.command_set_id
     OR NEW.requested_device_count IS DISTINCT FROM OLD.requested_device_count
     OR NEW.started_at IS DISTINCT FROM OLD.started_at THEN
    RAISE EXCEPTION 'gai.backup_jobs provenance fields cannot change for job %', OLD.id;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER backup_jobs_guard_lifecycle
  BEFORE UPDATE OR DELETE ON gai.backup_jobs
  FOR EACH ROW EXECUTE FUNCTION gai.guard_backup_jobs_lifecycle();

CREATE OR REPLACE FUNCTION gai.guard_backup_job_devices_lifecycle() RETURNS trigger AS $$
DECLARE
  v_job_status text;
  v_version_exists boolean;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'gai.backup_job_devices rows cannot be deleted (id=%)', OLD.id;
  END IF;

  IF TG_OP = 'INSERT' THEN
    SELECT status INTO v_job_status FROM gai.backup_jobs WHERE id = NEW.job_id;
    IF v_job_status IS DISTINCT FROM 'running' THEN
      RAISE EXCEPTION 'cannot add device rows to finished backup job % (status=%)', NEW.job_id, v_job_status;
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.status NOT IN ('queued', 'running') THEN
    -- Allow FK ON DELETE SET NULL when retention deletes an unprotected config_versions row.
    IF NEW.version_id IS NULL
       AND OLD.version_id IS NOT NULL
       AND NEW.id = OLD.id
       AND NEW.job_id = OLD.job_id
       AND NEW.device_id IS NOT DISTINCT FROM OLD.device_id
       AND NEW.manager_id IS NOT DISTINCT FROM OLD.manager_id
       AND NEW.status = OLD.status
       AND NEW.error_class IS NOT DISTINCT FROM OLD.error_class
       AND NEW.error_message IS NOT DISTINCT FROM OLD.error_message
       AND NEW.started_at IS NOT DISTINCT FROM OLD.started_at
       AND NEW.finished_at IS NOT DISTINCT FROM OLD.finished_at THEN
      SELECT EXISTS (SELECT 1 FROM gai.config_versions WHERE id = OLD.version_id) INTO v_version_exists;
      IF NOT v_version_exists THEN
        RETURN NEW;
      END IF;
    END IF;
    RAISE EXCEPTION 'gai.backup_job_devices row % is already finished (status=%) and cannot change', OLD.id, OLD.status;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.job_id IS DISTINCT FROM OLD.job_id
     OR NEW.device_id IS DISTINCT FROM OLD.device_id
     OR NEW.manager_id IS DISTINCT FROM OLD.manager_id THEN
    RAISE EXCEPTION 'gai.backup_job_devices provenance fields cannot change for row %', OLD.id;
  END IF;

  IF OLD.status = 'running' AND NEW.status = 'queued' THEN
    RAISE EXCEPTION 'gai.backup_job_devices row % cannot move backwards from running to queued', OLD.id;
  END IF;

  IF OLD.started_at IS NOT NULL AND NEW.started_at IS DISTINCT FROM OLD.started_at THEN
    RAISE EXCEPTION 'gai.backup_job_devices.started_at cannot change once set (row %)', OLD.id;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER backup_job_devices_guard_lifecycle
  BEFORE INSERT OR UPDATE OR DELETE ON gai.backup_job_devices
  FOR EACH ROW EXECUTE FUNCTION gai.guard_backup_job_devices_lifecycle();

-- Retention protection predicate: latest 10 per (target, kind), FCR-linked, or drift-resolved.
CREATE OR REPLACE FUNCTION gai.config_version_protected(p_version_id bigint)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_row gai.config_versions%ROWTYPE;
BEGIN
  IF p_version_id IS NULL THEN
    RETURN false;
  END IF;

  SELECT * INTO v_row FROM gai.config_versions WHERE id = p_version_id;
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  IF COALESCE(cardinality(v_row.matched_fcr_ids), 0) > 0 THEN
    RETURN true;
  END IF;

  IF EXISTS (
    SELECT 1
      FROM gai.drift_resolutions dr
     WHERE dr.config_version_id = v_row.id
        OR dr.reverted_by_version_id = v_row.id
  ) THEN
    RETURN true;
  END IF;

  IF v_row.device_id IS NOT NULL THEN
    IF v_row.id IN (
      SELECT cv.id
        FROM gai.config_versions cv
       WHERE cv.device_id = v_row.device_id
         AND cv.kind = v_row.kind
       ORDER BY cv.collected_at DESC, cv.id DESC
       LIMIT 10
    ) THEN
      RETURN true;
    END IF;
  ELSIF v_row.manager_id IS NOT NULL THEN
    IF v_row.id IN (
      SELECT cv.id
        FROM gai.config_versions cv
       WHERE cv.manager_id = v_row.manager_id
         AND cv.kind = v_row.kind
       ORDER BY cv.collected_at DESC, cv.id DESC
       LIMIT 10
    ) THEN
      RETURN true;
    END IF;
  END IF;

  RETURN false;
END;
$$;

CREATE OR REPLACE FUNCTION gai.guard_config_versions() RETURNS trigger AS $$
DECLARE
  v_prev gai.config_versions%ROWTYPE;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.previous_version_id IS NOT NULL THEN
      SELECT * INTO v_prev FROM gai.config_versions WHERE id = NEW.previous_version_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'config_versions.previous_version_id % does not exist', NEW.previous_version_id;
      END IF;
      IF v_prev.kind IS DISTINCT FROM NEW.kind
         OR v_prev.device_id IS DISTINCT FROM NEW.device_id
         OR v_prev.manager_id IS DISTINCT FROM NEW.manager_id THEN
        RAISE EXCEPTION 'config_versions.previous_version_id % belongs to a different target or kind', NEW.previous_version_id;
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'gai.config_versions rows are immutable';
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF gai.config_version_protected(OLD.id) THEN
      RAISE EXCEPTION 'gai.config_versions row % is protected and cannot be deleted', OLD.id;
    END IF;
    RETURN OLD;
  END IF;

  IF TG_OP = 'TRUNCATE' THEN
    RAISE EXCEPTION 'gai.config_versions cannot be truncated';
  END IF;

  RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER config_versions_guard_row
  BEFORE INSERT OR UPDATE OR DELETE ON gai.config_versions
  FOR EACH ROW EXECUTE FUNCTION gai.guard_config_versions();

CREATE TRIGGER config_versions_no_truncate
  BEFORE TRUNCATE ON gai.config_versions
  FOR EACH STATEMENT EXECUTE FUNCTION gai.guard_config_versions();

CREATE OR REPLACE FUNCTION gai.guard_show_outputs_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'gai.show_outputs rows are immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER show_outputs_immutable
  BEFORE UPDATE OR DELETE ON gai.show_outputs
  FOR EACH ROW EXECUTE FUNCTION gai.guard_show_outputs_immutable();

CREATE TRIGGER show_outputs_no_truncate
  BEFORE TRUNCATE ON gai.show_outputs
  FOR EACH STATEMENT EXECUTE FUNCTION gai.guard_show_outputs_immutable();

CREATE OR REPLACE FUNCTION gai.guard_drift_resolutions_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'gai.drift_resolutions is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER drift_resolutions_immutable
  BEFORE UPDATE OR DELETE ON gai.drift_resolutions
  FOR EACH ROW EXECUTE FUNCTION gai.guard_drift_resolutions_immutable();

CREATE TRIGGER drift_resolutions_no_truncate
  BEFORE TRUNCATE ON gai.drift_resolutions
  FOR EACH STATEMENT EXECUTE FUNCTION gai.guard_drift_resolutions_immutable();

-- ---------------------------------------------------------------- Least-privilege role grants
GRANT SELECT ON TABLE
  gai.show_command_sets,
  gai.backup_schedules,
  gai.backup_jobs,
  gai.backup_job_devices,
  gai.config_versions,
  gai.show_outputs,
  gai.retention_policy,
  gai.drift_resolutions
TO gai_api;

GRANT SELECT ON TABLE
  gai.show_command_sets,
  gai.backup_schedules,
  gai.retention_policy
TO gai_worker;

GRANT SELECT, INSERT, UPDATE ON TABLE
  gai.backup_jobs,
  gai.backup_job_devices
TO gai_worker;

GRANT SELECT, INSERT, DELETE ON TABLE gai.config_versions TO gai_worker;
GRANT SELECT, INSERT ON TABLE gai.show_outputs, gai.drift_resolutions TO gai_worker;

GRANT USAGE ON SEQUENCE
  gai.backup_jobs_id_seq,
  gai.backup_job_devices_id_seq,
  gai.config_versions_id_seq,
  gai.show_outputs_id_seq,
  gai.drift_resolutions_id_seq
TO gai_worker;

REVOKE ALL ON FUNCTION gai.show_command_allowed(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.all_show_commands_allowed(text, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.config_version_protected(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.show_command_allowed(text, text) TO gai_api, gai_worker;
GRANT EXECUTE ON FUNCTION gai.all_show_commands_allowed(text, text[]) TO gai_api, gai_worker;
GRANT EXECUTE ON FUNCTION gai.config_version_protected(bigint) TO gai_api, gai_worker;
"""

DOWNGRADE_SQL = r"""
-- Refuse rather than delete devices using platforms or roles added in 0013.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM gai.devices WHERE platform NOT IN ('ftd', 'asa')) THEN
    RAISE EXCEPTION 'downgrade below 0013 refused: gai.devices has rows with platforms added in 0013 '
      '(ios, iosxe, nxos, onyx, cumulus). Restore a pre-upgrade backup instead.';
  END IF;
  IF EXISTS (
    SELECT 1 FROM gai.devices
     WHERE role IS NOT NULL AND role NOT IN ('perimeter', 'internal', 'vpn', 'other')
  ) THEN
    RAISE EXCEPTION 'downgrade below 0013 refused: gai.devices has rows with roles added in 0013 '
      '(switch, router). Restore a pre-upgrade backup instead.';
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.config_version_protected(bigint) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.all_show_commands_allowed(text, text[]) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.show_command_allowed(text, text) FROM gai_worker;
    REVOKE ALL ON SEQUENCE
      gai.backup_jobs_id_seq,
      gai.backup_job_devices_id_seq,
      gai.config_versions_id_seq,
      gai.show_outputs_id_seq,
      gai.drift_resolutions_id_seq
    FROM gai_worker;
    REVOKE ALL ON TABLE
      gai.show_command_sets,
      gai.backup_schedules,
      gai.backup_jobs,
      gai.backup_job_devices,
      gai.config_versions,
      gai.show_outputs,
      gai.retention_policy,
      gai.drift_resolutions
    FROM gai_worker;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE EXECUTE ON FUNCTION gai.config_version_protected(bigint) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.all_show_commands_allowed(text, text[]) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.show_command_allowed(text, text) FROM gai_api;
    REVOKE ALL ON TABLE
      gai.show_command_sets,
      gai.backup_schedules,
      gai.backup_jobs,
      gai.backup_job_devices,
      gai.config_versions,
      gai.show_outputs,
      gai.retention_policy,
      gai.drift_resolutions
    FROM gai_api;
  END IF;
END $$;

DROP TRIGGER IF EXISTS drift_resolutions_no_truncate ON gai.drift_resolutions;
DROP TRIGGER IF EXISTS drift_resolutions_immutable ON gai.drift_resolutions;
DROP FUNCTION IF EXISTS gai.guard_drift_resolutions_immutable();

DROP TRIGGER IF EXISTS show_outputs_no_truncate ON gai.show_outputs;
DROP TRIGGER IF EXISTS show_outputs_immutable ON gai.show_outputs;
DROP FUNCTION IF EXISTS gai.guard_show_outputs_immutable();

DROP TRIGGER IF EXISTS config_versions_no_truncate ON gai.config_versions;
DROP TRIGGER IF EXISTS config_versions_guard_row ON gai.config_versions;
DROP FUNCTION IF EXISTS gai.guard_config_versions();
DROP FUNCTION IF EXISTS gai.config_version_protected(bigint);

DROP TRIGGER IF EXISTS backup_job_devices_guard_lifecycle ON gai.backup_job_devices;
DROP FUNCTION IF EXISTS gai.guard_backup_job_devices_lifecycle();

DROP TRIGGER IF EXISTS backup_jobs_guard_lifecycle ON gai.backup_jobs;
DROP FUNCTION IF EXISTS gai.guard_backup_jobs_lifecycle();

DROP TRIGGER IF EXISTS retention_policy_touch ON gai.retention_policy;
DROP TRIGGER IF EXISTS backup_schedules_touch ON gai.backup_schedules;
DROP TRIGGER IF EXISTS show_command_sets_touch ON gai.show_command_sets;

DROP TABLE IF EXISTS gai.retention_policy;
DROP TABLE IF EXISTS gai.drift_resolutions;
DROP TABLE IF EXISTS gai.show_outputs;
DROP TABLE IF EXISTS gai.backup_job_devices;
DROP TABLE IF EXISTS gai.config_versions;
DROP TABLE IF EXISTS gai.backup_jobs;
DROP TABLE IF EXISTS gai.backup_schedules;
DROP TABLE IF EXISTS gai.show_command_sets;

DROP FUNCTION IF EXISTS gai.all_show_commands_allowed(text, text[]);
DROP FUNCTION IF EXISTS gai.show_command_allowed(text, text);

ALTER TABLE gai.devices
  DROP CONSTRAINT IF EXISTS devices_platform_check,
  ADD CONSTRAINT devices_platform_check
    CHECK (platform IN ('ftd', 'asa')),
  DROP CONSTRAINT IF EXISTS devices_role_check,
  ADD CONSTRAINT devices_role_check
    CHECK (role IN ('perimeter', 'internal', 'vpn', 'other'));
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
