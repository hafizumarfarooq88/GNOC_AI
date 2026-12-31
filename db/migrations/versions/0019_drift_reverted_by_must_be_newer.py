"""QA-W-4: a "reverted" drift resolution must name a LATER version of the same device and kind.

``device-drift-resolve.py --version 4 --reverted-by 2`` was recorded: the worker helper only
checked that the two ids differ, so an older version (or another device's version) could be
claimed as the one that reverted the drift. A BEFORE INSERT trigger on ``gai.drift_resolutions``
enforces it for every writer (worker helper, API helper and any future path). Existing rows are
not touched (the table is append-only and audited).

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-31
"""
from __future__ import annotations

from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE OR REPLACE FUNCTION gai.drift_resolution_reverted_check()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_cv  gai.config_versions%ROWTYPE;
  v_rev gai.config_versions%ROWTYPE;
BEGIN
  -- A missing or identical id is rejected by the table's CHECK drift_resolutions_reverted_ver_chk.
  IF NEW.resolution <> 'reverted' OR NEW.reverted_by_version_id IS NULL
     OR NEW.reverted_by_version_id = NEW.config_version_id THEN
    RETURN NEW;
  END IF;
  SELECT * INTO v_cv FROM gai.config_versions WHERE id = NEW.config_version_id;
  SELECT * INTO v_rev FROM gai.config_versions WHERE id = NEW.reverted_by_version_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'reverted_by version % does not exist', NEW.reverted_by_version_id;
  END IF;
  IF v_rev.device_id IS DISTINCT FROM v_cv.device_id
     OR v_rev.manager_id IS DISTINCT FROM v_cv.manager_id
     OR v_rev.kind IS DISTINCT FROM v_cv.kind THEN
    RAISE EXCEPTION 'reverted_by version % is not a % version of the same device',
      NEW.reverted_by_version_id, v_cv.kind;
  END IF;
  IF v_rev.collected_at <= v_cv.collected_at THEN
    RAISE EXCEPTION 'reverted_by version % (collected %) is not newer than the drifted version % (collected %)',
      NEW.reverted_by_version_id, v_rev.collected_at, NEW.config_version_id, v_cv.collected_at;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER drift_resolutions_reverted_check
  BEFORE INSERT ON gai.drift_resolutions
  FOR EACH ROW EXECUTE FUNCTION gai.drift_resolution_reverted_check();
"""

DOWNGRADE_SQL = r"""
DROP TRIGGER IF EXISTS drift_resolutions_reverted_check ON gai.drift_resolutions;
DROP FUNCTION IF EXISTS gai.drift_resolution_reverted_check();
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
