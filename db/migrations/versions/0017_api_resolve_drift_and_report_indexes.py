"""WP-20 T10: API drift resolution SECURITY DEFINER helper and bounded report indexes.

Adds partial indexes for "Changed since last backup" and "Backup failures in the last 24 h"
reports, plus ``gai.api_resolve_drift(...)`` granted strictly to ``gai_api`` so the portal
can resolve config drift (append-only, reason/FCR/reverted validation, hash-chained audit row)
while keeping tables read-only for ``gai_api``.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-03
"""
from __future__ import annotations

from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh before applying migration 0017.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh before applying migration 0017.';
  END IF;
END $$;

-- ---------------------------------------------------------------- Bounded partial indexes for T10 reports
CREATE INDEX IF NOT EXISTS config_versions_changed_collected_idx
  ON gai.config_versions(collected_at DESC, id DESC)
  WHERE changed_lines > 0;

CREATE INDEX IF NOT EXISTS backup_job_devices_failures_finished_idx
  ON gai.backup_job_devices(finished_at DESC, id DESC)
  WHERE status IN ('failed', 'skipped_busy', 'unsupported');

-- ---------------------------------------------------------------- Narrow API drift resolution helper
CREATE OR REPLACE FUNCTION gai.api_resolve_drift(
  p_config_version_id bigint,
  p_resolution text,
  p_fcr_id bigint DEFAULT NULL,
  p_reverted_by_version_id bigint DEFAULT NULL,
  p_reason text DEFAULT NULL,
  p_resolved_by text DEFAULT NULL
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_cv gai.config_versions%ROWTYPE;
  v_rev gai.config_versions%ROWTYPE;
  v_actor text;
  v_reason text;
  v_res text;
  v_new_id bigint;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_resolved_by, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  IF p_config_version_id IS NULL THEN
    RAISE EXCEPTION 'config_version_id must not be null';
  END IF;

  SELECT * INTO v_cv FROM gai.config_versions WHERE id = p_config_version_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'config_versions row % does not exist', p_config_version_id;
  END IF;

  v_res := lower(btrim(COALESCE(p_resolution, '')));
  IF v_res NOT IN ('linked_fcr', 'expected', 'reverted') THEN
    RAISE EXCEPTION 'Invalid drift resolution % (expected linked_fcr, expected, or reverted)', p_resolution;
  END IF;

  v_reason := NULLIF(btrim(COALESCE(p_reason, '')), '');
  IF v_res = 'expected' AND v_reason IS NULL THEN
    RAISE EXCEPTION 'Drift resolution "expected" requires a non-empty reason';
  END IF;

  IF v_res = 'linked_fcr' THEN
    IF p_fcr_id IS NULL THEN
      RAISE EXCEPTION 'Drift resolution "linked_fcr" requires fcr_id';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM gai.fcrs WHERE id = p_fcr_id) THEN
      RAISE EXCEPTION 'fcr_id % does not exist', p_fcr_id;
    END IF;
  END IF;

  IF v_res = 'reverted' THEN
    IF p_reverted_by_version_id IS NULL OR p_reverted_by_version_id = p_config_version_id THEN
      RAISE EXCEPTION 'Drift resolution "reverted" requires a different reverted_by_version_id';
    END IF;
    SELECT * INTO v_rev FROM gai.config_versions WHERE id = p_reverted_by_version_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'reverted_by_version_id % does not exist', p_reverted_by_version_id;
    END IF;
    IF v_rev.device_id IS DISTINCT FROM v_cv.device_id
       OR v_rev.manager_id IS DISTINCT FROM v_cv.manager_id THEN
      RAISE EXCEPTION
        'reverted_by_version_id % belongs to a different device/manager', p_reverted_by_version_id;
    END IF;
  END IF;

  INSERT INTO gai.drift_resolutions (
    config_version_id,
    resolution,
    fcr_id,
    reverted_by_version_id,
    reason,
    resolved_by
  ) VALUES (
    p_config_version_id,
    v_res,
    CASE WHEN v_res = 'linked_fcr' THEN p_fcr_id ELSE NULL END,
    CASE WHEN v_res = 'reverted' THEN p_reverted_by_version_id ELSE NULL END,
    v_reason,
    v_actor
  )
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'config.drift_resolved',
    'config_version',
    p_config_version_id::text,
    CASE WHEN v_res = 'linked_fcr' THEN p_fcr_id ELSE NULL END,
    jsonb_build_object(
      'resolution_id', v_new_id,
      'resolution', v_res,
      'fcr_id', CASE WHEN v_res = 'linked_fcr' THEN p_fcr_id ELSE NULL END,
      'reverted_by_version_id', CASE WHEN v_res = 'reverted' THEN p_reverted_by_version_id ELSE NULL END,
      'reason', v_reason
    )
  );

  RETURN v_new_id;
END;
$$;

REVOKE ALL ON FUNCTION gai.api_resolve_drift(bigint, text, bigint, bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.api_resolve_drift(bigint, text, bigint, bigint, text, text) TO gai_api;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE EXECUTE ON FUNCTION gai.api_resolve_drift(bigint, text, bigint, bigint, text, text) FROM gai_api;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.api_resolve_drift(bigint, text, bigint, bigint, text, text);
DROP INDEX IF EXISTS gai.backup_job_devices_failures_finished_idx;
DROP INDEX IF EXISTS gai.config_versions_changed_collected_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
