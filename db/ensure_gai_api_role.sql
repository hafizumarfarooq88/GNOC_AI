-- Single source of truth for GAI's least-privilege API database role (gai_api).
-- Invoked by install.sh, tools/qa/check.sh (G7), CI database migrations, and tests/db.
-- Optionally reads session setting gai.api_db_pw to apply/sync the OpenBao password.
DO $$
DECLARE
  v_pw text := current_setting('gai.api_db_pw', true);
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    CREATE ROLE gai_api
      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;

  IF v_pw IS NOT NULL AND v_pw <> '' THEN
    EXECUTE format(
      'ALTER ROLE gai_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD %L',
      v_pw
    );
  ELSE
    ALTER ROLE gai_api
      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END $$;
