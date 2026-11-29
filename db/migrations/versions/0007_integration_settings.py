"""External integration settings, immutable check history, and C1/C2 grants (WP-10 T11).

Creates `gai.integration_settings` and `gai.integration_checks` with:
- Append-only trigger on `gai.integration_checks`.
- C1 trigger on `gai.integration_settings` refusing `enabled = true` unless the newest
  `gai.integration_checks` row for `(integration_id, version)` has `outcome = 'passed'`.
- Partial unique index allowing at most one enabled `ticketing` integration in Release 1.
- C2 least-privilege grants:
  * `gai_api`: `SELECT, INSERT, UPDATE` on `gai.integration_settings` + sequence `USAGE`,
               `SELECT` ONLY on `gai.integration_checks` (cannot forge a check).
  * `gai_worker`: `SELECT` on `gai.integration_settings`,
                  `SELECT, INSERT` on `gai.integration_checks` + sequence `USAGE`.

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-29
"""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0007.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0007.';
  END IF;
END $$;

CREATE TABLE gai.integration_settings (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind              text NOT NULL CHECK (kind IN ('ticketing', 'directory', 'notification', 'siem', 'ipam')),
  provider          text NOT NULL,
  name              text NOT NULL DEFAULT 'main',
  version           integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  config            jsonb NOT NULL DEFAULT '{}'::jsonb,
  credential_ref    text NOT NULL CHECK (credential_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  token_set_at      timestamptz,
  token_set_by      text,
  token_expires_on  date,
  enabled           boolean NOT NULL DEFAULT false,
  updated_at        timestamptz NOT NULL DEFAULT now(),
  updated_by        text,
  UNIQUE (kind, provider, name)
);

CREATE UNIQUE INDEX integration_settings_one_enabled_ticketing_idx
  ON gai.integration_settings (kind)
  WHERE kind = 'ticketing' AND enabled = true;

CREATE TABLE gai.integration_checks (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  integration_id    bigint NOT NULL REFERENCES gai.integration_settings(id) ON DELETE RESTRICT,
  settings_version  integer NOT NULL CHECK (settings_version >= 1),
  outcome           text NOT NULL CHECK (outcome IN ('passed', 'failed')),
  steps             jsonb NOT NULL DEFAULT '[]'::jsonb,
  run_id            text,
  checked_by        text NOT NULL,
  checked_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX integration_checks_lookup_idx
  ON gai.integration_checks (integration_id, settings_version, id DESC);

CREATE OR REPLACE FUNCTION gai.reject_integration_checks_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'gai.integration_checks is append-only (operation: %)', TG_OP;
END;
$$;

CREATE TRIGGER integration_checks_immutable
  BEFORE UPDATE OR DELETE ON gai.integration_checks
  FOR EACH ROW EXECUTE FUNCTION gai.reject_integration_checks_mutation();

CREATE TRIGGER integration_checks_no_truncate
  BEFORE TRUNCATE ON gai.integration_checks
  FOR EACH STATEMENT EXECUTE FUNCTION gai.reject_integration_checks_mutation();

CREATE OR REPLACE FUNCTION gai.require_passed_check_to_enable_integration()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  latest_outcome text;
BEGIN
  IF NEW.enabled IS TRUE THEN
    IF NEW.id IS NULL THEN
      RAISE EXCEPTION 'Integration cannot be enabled before saving settings and passing a connection check';
    END IF;
    SELECT c.outcome
      INTO latest_outcome
      FROM gai.integration_checks c
     WHERE c.integration_id = NEW.id
       AND c.settings_version = NEW.version
     ORDER BY c.id DESC
     LIMIT 1;

    IF latest_outcome IS DISTINCT FROM 'passed' THEN
      RAISE EXCEPTION
        'Integration % (%) version % cannot be enabled without a passed connection check for this version',
        NEW.provider, NEW.kind, NEW.version;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER integration_settings_require_passed_check
  BEFORE INSERT OR UPDATE ON gai.integration_settings
  FOR EACH ROW EXECUTE FUNCTION gai.require_passed_check_to_enable_integration();

GRANT SELECT, INSERT, UPDATE ON TABLE gai.integration_settings TO gai_api;
GRANT USAGE ON SEQUENCE gai.integration_settings_id_seq TO gai_api;
GRANT SELECT ON TABLE gai.integration_checks TO gai_api;

GRANT SELECT ON TABLE gai.integration_settings TO gai_worker;
GRANT SELECT, INSERT ON TABLE gai.integration_checks TO gai_worker;
GRANT USAGE ON SEQUENCE gai.integration_checks_id_seq TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE ALL ON SEQUENCE gai.integration_checks_id_seq FROM gai_worker;
    REVOKE ALL ON TABLE gai.integration_checks FROM gai_worker;
    REVOKE ALL ON TABLE gai.integration_settings FROM gai_worker;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE ALL ON TABLE gai.integration_checks FROM gai_api;
    REVOKE ALL ON SEQUENCE gai.integration_settings_id_seq FROM gai_api;
    REVOKE ALL ON TABLE gai.integration_settings FROM gai_api;
  END IF;
END $$;

DROP TRIGGER IF EXISTS integration_settings_require_passed_check ON gai.integration_settings;
DROP FUNCTION IF EXISTS gai.require_passed_check_to_enable_integration();

DROP TRIGGER IF EXISTS integration_checks_no_truncate ON gai.integration_checks;
DROP TRIGGER IF EXISTS integration_checks_immutable ON gai.integration_checks;
DROP FUNCTION IF EXISTS gai.reject_integration_checks_mutation();

DROP INDEX IF EXISTS gai.integration_checks_lookup_idx;
DROP TABLE IF EXISTS gai.integration_checks;

DROP INDEX IF EXISTS gai.integration_settings_one_enabled_ticketing_idx;
DROP TABLE IF EXISTS gai.integration_settings;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
