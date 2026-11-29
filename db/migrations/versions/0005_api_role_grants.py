"""Least-privilege privileges for the API database role (gai_api).

Grants SELECT on all existing tables and views in schema gai (excluding alembic_version),
plus INSERT on gai.audit_log and USAGE on gai.audit_log_id_seq. Refuses to run if role
gai_api has not been created yet by install.sh (or db/ensure_gai_api_role.sql in tests).

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-29
"""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0005.';
  END IF;
END $$;

REVOKE ALL ON SCHEMA gai FROM gai_api;
REVOKE ALL ON ALL TABLES IN SCHEMA gai FROM gai_api;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA gai FROM gai_api;

GRANT USAGE ON SCHEMA gai TO gai_api;

GRANT SELECT ON TABLE
  gai.managers,
  gai.devices,
  gai.collector_runs,
  gai.device_licenses,
  gai.snapshots,
  gai.fcrs,
  gai.fcr_intents,
  gai.coverage_results,
  gai.plans,
  gai.plan_changes,
  gai.approvals,
  gai.executions,
  gai.execution_checks,
  gai.rollbacks,
  gai.audit_log,
  gai.settings,
  gai.knowledge_chunks
TO gai_api;

GRANT SELECT ON gai.device_license_current TO gai_api;
GRANT INSERT ON TABLE gai.audit_log TO gai_api;
GRANT USAGE ON SEQUENCE gai.audit_log_id_seq TO gai_api;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE ALL ON SEQUENCE gai.audit_log_id_seq FROM gai_api;
    REVOKE ALL ON TABLE
      gai.managers,
      gai.devices,
      gai.collector_runs,
      gai.device_licenses,
      gai.device_license_current,
      gai.snapshots,
      gai.fcrs,
      gai.fcr_intents,
      gai.coverage_results,
      gai.plans,
      gai.plan_changes,
      gai.approvals,
      gai.executions,
      gai.execution_checks,
      gai.rollbacks,
      gai.audit_log,
      gai.settings,
      gai.knowledge_chunks
    FROM gai_api;
    REVOKE ALL ON SCHEMA gai FROM gai_api;
  END IF;
END $$;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
