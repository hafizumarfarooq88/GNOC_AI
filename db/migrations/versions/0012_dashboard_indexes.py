"""Bounded partial and composite indexes for the WP-11 T8 home dashboard.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-01
"""
from __future__ import annotations

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE INDEX IF NOT EXISTS fcrs_open_status_idx
  ON gai.fcrs(received_at DESC, id DESC)
  WHERE status NOT IN ('completed', 'rejected', 'cancelled', 'rolled_back', 'no_change_needed');

CREATE INDEX IF NOT EXISTS fcrs_received_status_idx
  ON gai.fcrs(received_at DESC, status);

CREATE INDEX IF NOT EXISTS fcrs_updated_id_desc_idx
  ON gai.fcrs(updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS fcrs_uploaded_by_received_idx
  ON gai.fcrs(lower(uploaded_by), received_at DESC, id DESC)
  WHERE uploaded_by IS NOT NULL;

CREATE INDEX IF NOT EXISTS fcrs_requester_lower_received_idx
  ON gai.fcrs(lower(requester), received_at DESC, id DESC)
  WHERE requester IS NOT NULL;

CREATE INDEX IF NOT EXISTS runs_failed_started_idx
  ON gai.runs(started_at DESC, id DESC)
  WHERE status = 'failed';

CREATE INDEX IF NOT EXISTS runs_actor_fcr_started_idx
  ON gai.runs(lower(actor), started_at DESC, fcr_id)
  WHERE fcr_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS approvals_decided_by_idx
  ON gai.approvals(lower(decided_by), decided_at DESC, plan_id);

CREATE INDEX IF NOT EXISTS fcr_attachments_uploaded_by_idx
  ON gai.fcr_attachments(lower(uploaded_by), uploaded_at DESC, fcr_id);

CREATE INDEX IF NOT EXISTS plans_fcr_created_idx
  ON gai.plans(fcr_id, created_at ASC);

CREATE INDEX IF NOT EXISTS plans_created_fcr_idx
  ON gai.plans(created_at DESC, fcr_id);
"""

DOWNGRADE_SQL = r"""
DROP INDEX IF EXISTS gai.plans_created_fcr_idx;
DROP INDEX IF EXISTS gai.plans_fcr_created_idx;
DROP INDEX IF EXISTS gai.fcr_attachments_uploaded_by_idx;
DROP INDEX IF EXISTS gai.approvals_decided_by_idx;
DROP INDEX IF EXISTS gai.runs_actor_fcr_started_idx;
DROP INDEX IF EXISTS gai.runs_failed_started_idx;
DROP INDEX IF EXISTS gai.fcrs_requester_lower_received_idx;
DROP INDEX IF EXISTS gai.fcrs_uploaded_by_received_idx;
DROP INDEX IF EXISTS gai.fcrs_updated_id_desc_idx;
DROP INDEX IF EXISTS gai.fcrs_received_status_idx;
DROP INDEX IF EXISTS gai.fcrs_open_status_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
