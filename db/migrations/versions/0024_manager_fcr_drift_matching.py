"""WP-20 T12 D-6: FMC manager FCR drift matching helper.

Adds ``gai.worker_fcr_changes_for_manager(p_manager_id, p_since, p_until)`` (SECURITY DEFINER,
granted to ``gai_worker`` only) so ``gai.configstore`` checks FMC policy exports for drift against
FCR artifacts and ``plan_changes`` of FTD devices managed by that FMC, without colliding with
unrelated ``gai.devices.id`` values.

Revision ID: 0024
Revises: 0023
Create Date: 2027-01-01
"""
from __future__ import annotations

from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE OR REPLACE FUNCTION gai.worker_fcr_changes_for_manager(
  p_manager_id bigint,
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
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_match_days integer;
BEGIN
  -- Mirror worker_fcr_changes_for_device (migration 0023) for every device managed by p_manager_id.
  SELECT CASE WHEN jsonb_typeof(s.value) = 'number' AND (s.value #>> '{}') ~ '^[0-9]{1,4}$'
              THEN LEAST((s.value #>> '{}')::integer, 3650) ELSE 14 END
    INTO v_match_days
    FROM gai.settings s
   WHERE s.key = 'netchange.plan_match_days';
  v_match_days := COALESCE(v_match_days, 14);

  RETURN QUERY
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
    JOIN gai.devices d ON d.id = r.device_id
    JOIN gai.artifacts a ON a.run_id = r.id
    JOIN gai.fcrs f ON f.id = r.fcr_id
   WHERE d.manager_id = p_manager_id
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
    JOIN gai.devices d ON d.id = pc.device_id
    JOIN gai.plans p ON p.id = pc.plan_id
    JOIN gai.fcrs f ON f.id = p.fcr_id
   WHERE d.manager_id = p_manager_id
     AND (
       (
         pc.change_type NOT IN ('switch_cli_block', 'route_cli_block')
         AND p.status NOT IN ('rejected', 'superseded')
         AND p.updated_at >= p_since
         AND p.updated_at <= p_until
       )
       OR
       (
         pc.change_type IN ('switch_cli_block', 'route_cli_block')
         AND p.status IN ('proposed', 'approved')
         AND p.updated_at >= (p_until - make_interval(days => v_match_days))
         AND p.updated_at <= p_until
       )
     );
END;
$$;

REVOKE ALL ON FUNCTION gai.worker_fcr_changes_for_manager(bigint, timestamptz, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.worker_fcr_changes_for_manager(bigint, timestamptz, timestamptz) TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.worker_fcr_changes_for_manager(bigint, timestamptz, timestamptz) FROM gai_worker;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.worker_fcr_changes_for_manager(bigint, timestamptz, timestamptz);
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
