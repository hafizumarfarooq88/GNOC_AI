"""Worker activity idempotency table and least-privilege grants for gai_worker (WP-10 T6).

Creates gai.worker_idempotency and grants gai_worker USAGE on schema gai, SELECT/INSERT/UPDATE
on gai.worker_idempotency, SELECT/INSERT on gai.audit_log, and USAGE on gai.audit_log_id_seq.
Also grants SELECT on gai.worker_idempotency to gai_api (per T12 least-privilege rule).

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-29
"""
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0006.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0006.';
  END IF;
END $$;

CREATE TABLE gai.worker_idempotency (
  execution_key   text PRIMARY KEY,
  workflow_id     text NOT NULL,
  workflow_run_id text NOT NULL,
  activity_id     text NOT NULL,
  script_name     text NOT NULL,
  attempt         integer NOT NULL CHECK (attempt >= 1),
  status          text NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'interrupted')),
  result          jsonb,
  error           text,
  started_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz
);

CREATE INDEX worker_idempotency_workflow_idx
  ON gai.worker_idempotency(workflow_id);

REVOKE ALL ON SCHEMA gai FROM gai_worker;
REVOKE ALL ON ALL TABLES IN SCHEMA gai FROM gai_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA gai FROM gai_worker;

GRANT USAGE ON SCHEMA gai TO gai_worker;
GRANT SELECT, INSERT, UPDATE ON TABLE gai.worker_idempotency TO gai_worker;
GRANT SELECT, INSERT ON TABLE gai.audit_log TO gai_worker;
GRANT USAGE ON SEQUENCE gai.audit_log_id_seq TO gai_worker;

GRANT SELECT ON TABLE gai.worker_idempotency TO gai_api;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE ALL ON TABLE gai.worker_idempotency FROM gai_api;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE ALL ON SEQUENCE gai.audit_log_id_seq FROM gai_worker;
    REVOKE ALL ON TABLE gai.audit_log FROM gai_worker;
    REVOKE ALL ON TABLE gai.worker_idempotency FROM gai_worker;
    REVOKE ALL ON SCHEMA gai FROM gai_worker;
  END IF;
END $$;

DROP TABLE IF EXISTS gai.worker_idempotency;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
