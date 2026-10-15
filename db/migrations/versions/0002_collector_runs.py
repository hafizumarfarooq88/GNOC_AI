"""Collector runs tracking table and devices.last_collected_at column.

Revision ID: 0002
Revises: 0001
Create Date: 2026-10-15
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE TABLE gai.collector_runs (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  collector       text NOT NULL,
  started_at      timestamptz NOT NULL,
  finished_at     timestamptz NOT NULL,
  status          text NOT NULL CHECK (status IN ('ok', 'partial', 'failed')),
  dry_run         boolean NOT NULL DEFAULT false,
  summary         jsonb NOT NULL DEFAULT '{}',
  results         jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX collector_runs_collector_started_idx ON gai.collector_runs(collector, started_at DESC);

ALTER TABLE gai.devices ADD COLUMN last_collected_at timestamptz;
"""

DOWNGRADE_SQL = r"""
ALTER TABLE gai.devices DROP COLUMN IF EXISTS last_collected_at;
DROP TABLE IF EXISTS gai.collector_runs CASCADE;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
