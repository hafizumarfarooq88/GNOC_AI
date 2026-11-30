"""Search and listing indexes for the WP-11 T3 Read API (100k-FCR scale).

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-30
"""
from __future__ import annotations

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS fcrs_received_id_desc_idx
  ON gai.fcrs(received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS fcrs_status_received_idx
  ON gai.fcrs(status, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS fcrs_source_received_idx
  ON gai.fcrs(source, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS fcrs_fcr_number_idx
  ON gai.fcrs(fcr_number) WHERE fcr_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS fcrs_requester_lower_idx
  ON gai.fcrs(lower(requester)) WHERE requester IS NOT NULL;

CREATE INDEX IF NOT EXISTS fcrs_search_trgm_idx
  ON gai.fcrs USING gin (
    (
      coalesce(fcr_number, '') || ' ' ||
      coalesce(jira_key, '') || ' ' ||
      coalesce(sd_ticket, '') || ' ' ||
      coalesce(gcr_number, '') || ' ' ||
      coalesce(gnoc_cr_number, '') || ' ' ||
      coalesce(summary, '') || ' ' ||
      coalesce(requester, '')
    ) gin_trgm_ops
  );

CREATE INDEX IF NOT EXISTS coverage_results_device_fcr_idx
  ON gai.coverage_results(device_id, fcr_id);

CREATE INDEX IF NOT EXISTS coverage_results_rule_trgm_idx
  ON gai.coverage_results USING gin (coalesce(result->>'rule', '') gin_trgm_ops);

CREATE INDEX IF NOT EXISTS fcr_intents_gin_idx
  ON gai.fcr_intents USING gin (intent jsonb_path_ops);
"""

DOWNGRADE_SQL = r"""
DROP INDEX IF EXISTS gai.fcr_intents_gin_idx;
DROP INDEX IF EXISTS gai.coverage_results_rule_trgm_idx;
DROP INDEX IF EXISTS gai.coverage_results_device_fcr_idx;
DROP INDEX IF EXISTS gai.fcrs_search_trgm_idx;
DROP INDEX IF EXISTS gai.fcrs_requester_lower_idx;
DROP INDEX IF EXISTS gai.fcrs_fcr_number_idx;
DROP INDEX IF EXISTS gai.fcrs_source_received_idx;
DROP INDEX IF EXISTS gai.fcrs_status_received_idx;
DROP INDEX IF EXISTS gai.fcrs_received_id_desc_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
