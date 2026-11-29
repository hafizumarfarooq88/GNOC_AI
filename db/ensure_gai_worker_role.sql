-- Single source of truth for GAI's least-privilege Temporal worker database role (gai_worker).
-- Invoked by install.sh, tools/qa/check.sh (G7), CI database migrations, and tests/db.
-- Optionally reads session setting gai.worker_db_pw to apply/sync the OpenBao password.
DO $$
DECLARE
  v_pw text := current_setting('gai.worker_db_pw', true);
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    CREATE ROLE gai_worker
      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;

  IF v_pw IS NOT NULL AND v_pw <> '' THEN
    EXECUTE format(
      'ALTER ROLE gai_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD %L',
      v_pw
    );
  ELSE
    ALTER ROLE gai_worker
      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END $$;
