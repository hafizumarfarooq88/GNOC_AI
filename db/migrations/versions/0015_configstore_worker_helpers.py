"""WP-20 T8: configstore SECURITY DEFINER worker helpers, show_outputs retention, and bounded indexes.

Adds narrow SECURITY DEFINER worker functions so gai_worker can resolve targets,
record config versions, read FCR artifacts/plan_changes for drift detection, resolve
drift, read unresolved drift counts, and prune aged show_outputs (keeping the latest
per device+command) without granting broad SELECT or DELETE on protected tables.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-02
"""
from __future__ import annotations

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0015.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0015.';
  END IF;
END $$;

-- ---------------------------------------------------------------- Bounded indexes for T8 queries
CREATE INDEX IF NOT EXISTS show_outputs_collected_idx
  ON gai.show_outputs(collected_at ASC, id ASC);
CREATE INDEX IF NOT EXISTS show_outputs_previous_id_idx
  ON gai.show_outputs(previous_id)
  WHERE previous_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS backup_job_devices_manager_finished_idx
  ON gai.backup_job_devices(manager_id, finished_at DESC, id DESC)
  WHERE manager_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS runs_device_fcr_started_idx
  ON gai.runs(device_id, started_at DESC)
  WHERE fcr_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS plan_changes_device_idx
  ON gai.plan_changes(device_id, plan_id, seq);
-- QA WP-20 T8 F1: retention checks "is this file still referenced?" per deleted file.
CREATE INDEX IF NOT EXISTS config_versions_storage_path_idx
  ON gai.config_versions(storage_path);
CREATE INDEX IF NOT EXISTS show_outputs_storage_path_idx
  ON gai.show_outputs(storage_path);

-- ---------------------------------------------------------------- show_outputs retention path (T1 note N2)
-- Allow retention pruning to clear previous_id pointers on surviving newer rows and delete
-- expired rows ONLY inside gai.worker_delete_show_outputs() via transaction-local GUC.
ALTER TABLE gai.show_outputs
  DROP CONSTRAINT IF EXISTS show_outputs_previous_id_fkey,
  ADD CONSTRAINT show_outputs_previous_id_fkey
    FOREIGN KEY (previous_id) REFERENCES gai.show_outputs(id) ON DELETE SET NULL;

CREATE OR REPLACE FUNCTION gai.guard_show_outputs_immutable() RETURNS trigger AS $$
DECLARE
  v_latest_id bigint;
  v_prev_exists boolean;
BEGIN
  IF TG_OP = 'DELETE' AND current_setting('gai.show_outputs_retention_active', true) = 'on' THEN
    SELECT id INTO v_latest_id
      FROM gai.show_outputs
     WHERE device_id = OLD.device_id
       AND command = OLD.command
     ORDER BY collected_at DESC, id DESC
     LIMIT 1;
    IF OLD.id IS DISTINCT FROM v_latest_id THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'cannot delete latest show_outputs row for device % command %', OLD.device_id, OLD.command;
  END IF;

  IF TG_OP = 'UPDATE' AND current_setting('gai.show_outputs_retention_active', true) = 'on' THEN
    IF NEW.previous_id IS NULL
       AND OLD.previous_id IS NOT NULL
       AND NEW.id = OLD.id
       AND NEW.job_id = OLD.job_id
       AND NEW.device_id = OLD.device_id
       AND NEW.command_set_id = OLD.command_set_id
       AND NEW.command_set_version = OLD.command_set_version
       AND NEW.command = OLD.command
       AND NEW.collected_at = OLD.collected_at
       AND NEW.sha256 = OLD.sha256
       AND NEW.storage_path = OLD.storage_path
       AND NEW.changed = OLD.changed
       AND NEW.created_at = OLD.created_at THEN
      SELECT EXISTS (SELECT 1 FROM gai.show_outputs WHERE id = OLD.previous_id) INTO v_prev_exists;
      IF NOT v_prev_exists THEN
        RETURN NEW;
      END IF;
    END IF;
  END IF;

  RAISE EXCEPTION 'gai.show_outputs rows are immutable';
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------- SECURITY DEFINER worker helpers
CREATE OR REPLACE FUNCTION gai.worker_device_id(p_name text)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_id bigint;
  v_clean text;
BEGIN
  v_clean := NULLIF(btrim(COALESCE(p_name, '')), '');
  IF v_clean IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT id INTO v_id FROM gai.devices WHERE name = v_clean;
  IF v_id IS NOT NULL THEN
    RETURN v_id;
  END IF;

  SELECT id INTO v_id
    FROM gai.devices
   WHERE lower(name) = lower(v_clean)
   ORDER BY id ASC
   LIMIT 1;
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_manager_id(p_name text)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_id bigint;
  v_clean text;
BEGIN
  v_clean := NULLIF(btrim(COALESCE(p_name, '')), '');
  IF v_clean IS NULL THEN
    RETURN NULL;
  END IF;

  SELECT id INTO v_id FROM gai.managers WHERE name = v_clean;
  IF v_id IS NOT NULL THEN
    RETURN v_id;
  END IF;

  SELECT id INTO v_id
    FROM gai.managers
   WHERE lower(name) = lower(v_clean)
   ORDER BY id ASC
   LIMIT 1;
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_resolve_target(p_name text)
RETURNS TABLE(
  target_type text,
  target_id bigint,
  name text,
  platform text,
  site text,
  enabled boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_clean text;
BEGIN
  v_clean := NULLIF(btrim(COALESCE(p_name, '')), '');
  IF v_clean IS NULL THEN
    RETURN;
  END IF;

  RETURN QUERY
    SELECT 'device'::text, d.id, d.name, d.platform, d.site, d.enabled
      FROM gai.devices d
     WHERE d.name = v_clean OR lower(d.name) = lower(v_clean)
     ORDER BY (d.name = v_clean) DESC, d.id ASC
     LIMIT 1;
  IF FOUND THEN
    RETURN;
  END IF;

  RETURN QUERY
    SELECT 'manager'::text, m.id, m.name, 'fmc'::text, m.site, m.enabled
      FROM gai.managers m
     WHERE m.name = v_clean OR lower(m.name) = lower(v_clean)
     ORDER BY (m.name = v_clean) DESC, m.id ASC
     LIMIT 1;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_list_backup_targets(p_site text DEFAULT NULL)
RETURNS TABLE(
  target_type text,
  target_id bigint,
  name text,
  platform text,
  site text,
  enabled boolean,
  backup_enabled boolean
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT 'device'::text AS target_type,
         d.id AS target_id,
         d.name,
         d.platform,
         d.site,
         d.enabled,
         d.backup_enabled
    FROM gai.devices d
   WHERE p_site IS NULL OR d.site = p_site
  UNION ALL
  SELECT 'manager'::text AS target_type,
         m.id AS target_id,
         m.name,
         'fmc'::text AS platform,
         m.site,
         m.enabled,
         m.enabled AS backup_enabled
    FROM gai.managers m
   WHERE p_site IS NULL OR m.site = p_site
   ORDER BY name ASC, target_type ASC, target_id ASC;
$$;

CREATE OR REPLACE FUNCTION gai.worker_record_config_version(
  p_target_name text,
  p_kind text,
  p_normalised_sha256 text,
  p_raw_sha256 text,
  p_size bigint,
  p_storage_path text,
  p_os_version text DEFAULT NULL,
  p_collected_at timestamptz DEFAULT now(),
  p_changed_lines integer DEFAULT 0,
  p_matched_fcr_ids bigint[] DEFAULT '{}'::bigint[],
  p_drift boolean DEFAULT false,
  p_target_type text DEFAULT NULL,
  p_job_device_id bigint DEFAULT NULL
) RETURNS TABLE(
  version_id bigint,
  inserted boolean,
  previous_version_id bigint,
  target_type text,
  target_id bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_ttype text;
  v_tid bigint;
  v_latest gai.config_versions%ROWTYPE;
  v_new_id bigint;
  v_collected timestamptz;
BEGIN
  IF p_kind NOT IN ('running', 'startup', 'fmc_policy_export', 'fmc_system_backup') THEN
    RAISE EXCEPTION 'Invalid config version kind: %', p_kind;
  END IF;

  IF p_kind IN ('running', 'startup') THEN
    IF p_target_type IS NOT NULL AND p_target_type <> 'device' THEN
      RAISE EXCEPTION 'Kind % requires target_type=device (got %)', p_kind, p_target_type;
    END IF;
    v_ttype := 'device';
    v_tid := gai.worker_device_id(p_target_name);
    IF v_tid IS NULL THEN
      RAISE EXCEPTION 'Device % not found in gai.devices', p_target_name;
    END IF;
  ELSE
    IF p_target_type IS NOT NULL AND p_target_type <> 'manager' THEN
      RAISE EXCEPTION 'Kind % requires target_type=manager (got %)', p_kind, p_target_type;
    END IF;
    v_ttype := 'manager';
    v_tid := gai.worker_manager_id(p_target_name);
    IF v_tid IS NULL THEN
      RAISE EXCEPTION 'Manager % not found in gai.managers', p_target_name;
    END IF;
  END IF;

  PERFORM pg_advisory_xact_lock(
    hashtext('gai.config_versions:' || v_ttype || ':' || v_tid::text || ':' || p_kind)
  );

  IF v_ttype = 'device' THEN
    SELECT * INTO v_latest
      FROM gai.config_versions cv
     WHERE cv.device_id = v_tid
       AND cv.kind = p_kind
     ORDER BY cv.collected_at DESC, cv.id DESC
     LIMIT 1;
  ELSE
    SELECT * INTO v_latest
      FROM gai.config_versions cv
     WHERE cv.manager_id = v_tid
       AND cv.kind = p_kind
     ORDER BY cv.collected_at DESC, cv.id DESC
     LIMIT 1;
  END IF;

  v_collected := COALESCE(p_collected_at, now());

  IF v_latest.id IS NOT NULL AND v_latest.normalised_sha256 = p_normalised_sha256 THEN
    IF p_job_device_id IS NOT NULL THEN
      UPDATE gai.backup_job_devices
         SET status = 'unchanged',
             finished_at = v_collected
       WHERE id = p_job_device_id;
    END IF;
    RETURN QUERY SELECT v_latest.id, false, v_latest.previous_version_id, v_ttype, v_tid;
    RETURN;
  END IF;

  INSERT INTO gai.config_versions (
    device_id,
    manager_id,
    kind,
    collected_at,
    normalised_sha256,
    raw_sha256,
    size,
    storage_path,
    os_version,
    previous_version_id,
    changed_lines,
    matched_fcr_ids,
    drift
  ) VALUES (
    CASE WHEN v_ttype = 'device' THEN v_tid ELSE NULL END,
    CASE WHEN v_ttype = 'manager' THEN v_tid ELSE NULL END,
    p_kind,
    v_collected,
    p_normalised_sha256,
    p_raw_sha256,
    p_size,
    p_storage_path,
    p_os_version,
    v_latest.id,
    GREATEST(COALESCE(p_changed_lines, 0), 0),
    COALESCE(p_matched_fcr_ids, '{}'::bigint[]),
    COALESCE(p_drift, false)
  )
  RETURNING id INTO v_new_id;

  IF p_job_device_id IS NOT NULL THEN
    UPDATE gai.backup_job_devices
       SET status = 'stored',
           finished_at = v_collected,
           version_id = v_new_id
     WHERE id = p_job_device_id;
  END IF;

  RETURN QUERY SELECT v_new_id, true, v_latest.id, v_ttype, v_tid;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_fcr_changes_for_device(
  p_device_id bigint,
  p_since timestamptz,
  p_until timestamptz
) RETURNS TABLE(
  fcr_id bigint,
  fcr_number text,
  gcr_number text,
  gnoc_cr_number text,
  jira_key text,
  source_kind text,
  artifact_kind text,
  artifact_path text,
  plan_change_type text,
  plan_payload jsonb
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'artifact'::text AS source_kind,
         a.kind AS artifact_kind,
         a.path AS artifact_path,
         NULL::text AS plan_change_type,
         NULL::jsonb AS plan_payload
    FROM gai.runs r
    JOIN gai.artifacts a ON a.run_id = r.id
    JOIN gai.fcrs f ON f.id = r.fcr_id
   WHERE r.device_id = p_device_id
     AND r.fcr_id IS NOT NULL
     AND a.kind IN ('config', 'rollback')
     AND r.started_at >= (p_since - interval '1 day')
     AND r.started_at <= p_until
     AND COALESCE(r.finished_at, r.started_at) >= p_since
     AND COALESCE(r.finished_at, r.started_at) <= p_until
  UNION ALL
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'plan_change'::text AS source_kind,
         NULL::text AS artifact_kind,
         NULL::text AS artifact_path,
         pc.change_type AS plan_change_type,
         pc.payload AS plan_payload
    FROM gai.plan_changes pc
    JOIN gai.plans p ON p.id = pc.plan_id
    JOIN gai.fcrs f ON f.id = p.fcr_id
   WHERE pc.device_id = p_device_id
     AND p.status NOT IN ('rejected', 'superseded')
     AND p.updated_at >= p_since
     AND p.updated_at <= p_until;
$$;

CREATE OR REPLACE FUNCTION gai.worker_fcr_metadata(p_fcr_ids bigint[])
RETURNS TABLE(
  fcr_id bigint,
  fcr_number text,
  gcr_number text,
  gnoc_cr_number text,
  jira_key text
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key
    FROM gai.fcrs f
   WHERE f.id = ANY(COALESCE(p_fcr_ids, '{}'::bigint[]));
$$;

CREATE OR REPLACE FUNCTION gai.worker_resolve_drift(
  p_config_version_id bigint,
  p_resolution text,
  p_fcr_id bigint DEFAULT NULL,
  p_reverted_by_version_id bigint DEFAULT NULL,
  p_reason text DEFAULT NULL,
  p_resolved_by text DEFAULT 'cli'
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_id bigint;
  v_actor text;
BEGIN
  IF p_config_version_id IS NULL OR NOT EXISTS (
    SELECT 1 FROM gai.config_versions WHERE id = p_config_version_id
  ) THEN
    RAISE EXCEPTION 'config_versions row % does not exist', p_config_version_id;
  END IF;

  IF p_resolution NOT IN ('linked_fcr', 'expected', 'reverted') THEN
    RAISE EXCEPTION 'Invalid drift resolution % (expected linked_fcr, expected, or reverted)', p_resolution;
  END IF;

  IF p_resolution = 'expected' AND (p_reason IS NULL OR btrim(p_reason) = '') THEN
    RAISE EXCEPTION 'Drift resolution "expected" requires a non-empty reason';
  END IF;

  IF p_resolution = 'linked_fcr' AND p_fcr_id IS NULL THEN
    RAISE EXCEPTION 'Drift resolution "linked_fcr" requires fcr_id';
  END IF;

  IF p_resolution = 'reverted' AND (
    p_reverted_by_version_id IS NULL OR p_reverted_by_version_id = p_config_version_id
  ) THEN
    RAISE EXCEPTION 'Drift resolution "reverted" requires a different reverted_by_version_id';
  END IF;

  v_actor := COALESCE(NULLIF(btrim(COALESCE(p_resolved_by, '')), ''), 'cli');

  INSERT INTO gai.drift_resolutions (
    config_version_id,
    resolution,
    fcr_id,
    reverted_by_version_id,
    reason,
    resolved_by
  ) VALUES (
    p_config_version_id,
    p_resolution,
    p_fcr_id,
    p_reverted_by_version_id,
    NULLIF(btrim(COALESCE(p_reason, '')), ''),
    v_actor
  )
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_unresolved_drift_counts()
RETURNS TABLE(device text, unresolved_count bigint)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT COALESCE(d.name, m.name) AS device,
         count(*) FILTER (
           WHERE NOT EXISTS (
             SELECT 1
               FROM gai.drift_resolutions dr
              WHERE dr.config_version_id = cv.id
           )
         ) AS unresolved_count
    FROM gai.config_versions cv
    LEFT JOIN gai.devices d ON d.id = cv.device_id
    LEFT JOIN gai.managers m ON m.id = cv.manager_id
   WHERE cv.drift = true
   GROUP BY COALESCE(d.name, m.name)
   ORDER BY device ASC;
$$;

CREATE OR REPLACE FUNCTION gai.worker_delete_show_outputs(
  p_ids bigint[] DEFAULT NULL,
  p_now timestamptz DEFAULT now()
) RETURNS TABLE(deleted_id bigint, storage_path text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_keep_days integer;
  v_cutoff timestamptz;
BEGIN
  SELECT keep_every_days INTO v_keep_days
    FROM gai.retention_policy
   WHERE name = 'default';
  v_keep_days := COALESCE(v_keep_days, 90);
  v_cutoff := COALESCE(p_now, now()) - make_interval(days => v_keep_days);

  PERFORM set_config('gai.show_outputs_retention_active', 'on', true);

  RETURN QUERY
    DELETE FROM gai.show_outputs so
     WHERE (p_ids IS NULL OR so.id = ANY(p_ids))
       AND so.collected_at < v_cutoff
       AND so.id <> (
         SELECT latest.id
           FROM gai.show_outputs latest
          WHERE latest.device_id = so.device_id
            AND latest.command = so.command
          ORDER BY latest.collected_at DESC, latest.id DESC
          LIMIT 1
       )
     RETURNING so.id, so.storage_path;

  PERFORM set_config('gai.show_outputs_retention_active', 'off', true);
EXCEPTION
  WHEN OTHERS THEN
    PERFORM set_config('gai.show_outputs_retention_active', 'off', true);
    RAISE;
END;
$$;

-- Least-privilege grants: gai_worker only, never PUBLIC or gai_api.
REVOKE ALL ON FUNCTION gai.worker_device_id(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_manager_id(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_resolve_target(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_list_backup_targets(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_record_config_version(text, text, text, text, bigint, text, text, timestamptz, integer, bigint[], boolean, text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_fcr_changes_for_device(bigint, timestamptz, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_fcr_metadata(bigint[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_resolve_drift(bigint, text, bigint, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_unresolved_drift_counts() FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_delete_show_outputs(bigint[], timestamptz) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION gai.worker_device_id(text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_manager_id(text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_resolve_target(text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_list_backup_targets(text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_record_config_version(text, text, text, text, bigint, text, text, timestamptz, integer, bigint[], boolean, text, bigint) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_fcr_changes_for_device(bigint, timestamptz, timestamptz) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_fcr_metadata(bigint[]) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_resolve_drift(bigint, text, bigint, bigint, text, text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_unresolved_drift_counts() TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_delete_show_outputs(bigint[], timestamptz) TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.worker_delete_show_outputs(bigint[], timestamptz) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_unresolved_drift_counts() FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_resolve_drift(bigint, text, bigint, bigint, text, text) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_fcr_metadata(bigint[]) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_fcr_changes_for_device(bigint, timestamptz, timestamptz) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_record_config_version(text, text, text, text, bigint, text, text, timestamptz, integer, bigint[], boolean, text, bigint) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_list_backup_targets(text) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_resolve_target(text) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_manager_id(text) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_device_id(text) FROM gai_worker;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.worker_delete_show_outputs(bigint[], timestamptz);
DROP FUNCTION IF EXISTS gai.worker_unresolved_drift_counts();
DROP FUNCTION IF EXISTS gai.worker_resolve_drift(bigint, text, bigint, bigint, text, text);
DROP FUNCTION IF EXISTS gai.worker_fcr_metadata(bigint[]);
DROP FUNCTION IF EXISTS gai.worker_fcr_changes_for_device(bigint, timestamptz, timestamptz);
DROP FUNCTION IF EXISTS gai.worker_record_config_version(text, text, text, text, bigint, text, text, timestamptz, integer, bigint[], boolean, text, bigint);
DROP FUNCTION IF EXISTS gai.worker_list_backup_targets(text);
DROP FUNCTION IF EXISTS gai.worker_resolve_target(text);
DROP FUNCTION IF EXISTS gai.worker_manager_id(text);
DROP FUNCTION IF EXISTS gai.worker_device_id(text);

CREATE OR REPLACE FUNCTION gai.guard_show_outputs_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'gai.show_outputs rows are immutable';
END;
$$ LANGUAGE plpgsql;

ALTER TABLE gai.show_outputs
  DROP CONSTRAINT IF EXISTS show_outputs_previous_id_fkey,
  ADD CONSTRAINT show_outputs_previous_id_fkey
    FOREIGN KEY (previous_id) REFERENCES gai.show_outputs(id);

DROP INDEX IF EXISTS gai.show_outputs_storage_path_idx;
DROP INDEX IF EXISTS gai.config_versions_storage_path_idx;
DROP INDEX IF EXISTS gai.plan_changes_device_idx;
DROP INDEX IF EXISTS gai.runs_device_fcr_started_idx;
DROP INDEX IF EXISTS gai.backup_job_devices_manager_finished_idx;
DROP INDEX IF EXISTS gai.show_outputs_previous_id_idx;
DROP INDEX IF EXISTS gai.show_outputs_collected_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
