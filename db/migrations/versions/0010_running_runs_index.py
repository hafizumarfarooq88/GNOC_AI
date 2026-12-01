"""Partial index for running runs (WP-11 T5 run console, home page and queue pulse).

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-30
"""
from __future__ import annotations

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE INDEX IF NOT EXISTS runs_running_started_idx
  ON gai.runs(started_at DESC, id DESC) WHERE status = 'running';
"""

DOWNGRADE_SQL = r"""
DROP INDEX IF EXISTS gai.runs_running_started_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
