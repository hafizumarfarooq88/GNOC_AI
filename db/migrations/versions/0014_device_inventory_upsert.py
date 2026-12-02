"""WP-20 T2: device inventory columns on gai.devices/gai.managers and SECURITY DEFINER worker upsert.

Adds inventory tracking columns (site, netbox_platform_slug, backup_enabled,
not_configured_reason, last_inventory_at, port, cred_ref, enable_ref) to gai.devices
and matching metadata columns to gai.managers, adds partial unique indexes on netbox_id,
and creates SECURITY DEFINER upsert/mark-missing functions executable by gai_worker only
so gai_api remains read-only.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-02
"""
from __future__ import annotations

from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0014.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0014.';
  END IF;
END $$;

-- ---------------------------------------------------------------- Inventory columns on gai.devices
ALTER TABLE gai.devices
  ADD COLUMN IF NOT EXISTS site text,
  ADD COLUMN IF NOT EXISTS netbox_platform_slug text,
  ADD COLUMN IF NOT EXISTS backup_enabled boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS not_configured_reason text,
  ADD COLUMN IF NOT EXISTS last_inventory_at timestamptz,
  ADD COLUMN IF NOT EXISTS port integer NOT NULL DEFAULT 22,
  ADD COLUMN IF NOT EXISTS cred_ref text,
  ADD COLUMN IF NOT EXISTS enable_ref text;

ALTER TABLE gai.devices
  DROP CONSTRAINT IF EXISTS devices_port_check,
  ADD CONSTRAINT devices_port_check CHECK (port BETWEEN 1 AND 65535),
  DROP CONSTRAINT IF EXISTS devices_cred_ref_check,
  ADD CONSTRAINT devices_cred_ref_check
    CHECK (cred_ref IS NULL OR cred_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
  DROP CONSTRAINT IF EXISTS devices_enable_ref_check,
  ADD CONSTRAINT devices_enable_ref_check
    CHECK (enable_ref IS NULL OR enable_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$');

CREATE UNIQUE INDEX IF NOT EXISTS devices_netbox_id_uq
  ON gai.devices(netbox_id)
  WHERE netbox_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS devices_site_idx
  ON gai.devices(site)
  WHERE site IS NOT NULL;
CREATE INDEX IF NOT EXISTS devices_enabled_backup_idx
  ON gai.devices(enabled, backup_enabled, platform);

-- ---------------------------------------------------------------- Inventory columns on gai.managers
ALTER TABLE gai.managers
  ADD COLUMN IF NOT EXISTS netbox_id integer,
  ADD COLUMN IF NOT EXISTS site text,
  ADD COLUMN IF NOT EXISTS port integer NOT NULL DEFAULT 443,
  ADD COLUMN IF NOT EXISTS cred_ref text,
  ADD COLUMN IF NOT EXISTS not_configured_reason text,
  ADD COLUMN IF NOT EXISTS last_inventory_at timestamptz;

ALTER TABLE gai.managers
  DROP CONSTRAINT IF EXISTS managers_port_check,
  ADD CONSTRAINT managers_port_check CHECK (port BETWEEN 1 AND 65535),
  DROP CONSTRAINT IF EXISTS managers_cred_ref_check,
  ADD CONSTRAINT managers_cred_ref_check
    CHECK (cred_ref IS NULL OR cred_ref ~ '^[a-z0-9][a-z0-9_-]{0,63}$');

CREATE UNIQUE INDEX IF NOT EXISTS managers_netbox_id_uq
  ON gai.managers(netbox_id)
  WHERE netbox_id IS NOT NULL;

-- ---------------------------------------------------------------- SECURITY DEFINER worker inventory functions
CREATE OR REPLACE FUNCTION gai.worker_upsert_manager(
  p_name text,
  p_host text DEFAULT '',
  p_kind text DEFAULT 'fmc',
  p_vault_path text DEFAULT NULL,
  p_enabled boolean DEFAULT true,
  p_netbox_id integer DEFAULT NULL,
  p_site text DEFAULT NULL,
  p_not_configured_reason text DEFAULT NULL,
  p_last_inventory_at timestamptz DEFAULT now(),
  p_port integer DEFAULT 443,
  p_cred_ref text DEFAULT NULL
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_existing gai.managers%ROWTYPE;
  v_by_name  gai.managers%ROWTYPE;
  v_id       bigint;
  v_vault    text;
  v_host     text;
  v_port     integer;
  v_inv_at   timestamptz;
BEGIN
  IF p_name IS NULL OR btrim(p_name) = '' THEN
    RAISE EXCEPTION 'manager name must not be empty';
  END IF;

  v_host := COALESCE(NULLIF(btrim(p_host), ''), '');
  IF v_host = '' AND p_not_configured_reason IS NULL THEN
    RAISE EXCEPTION 'manager host must not be empty unless not_configured_reason is given';
  END IF;

  v_port := COALESCE(p_port, 443);
  v_inv_at := COALESCE(p_last_inventory_at, now());
  v_vault := COALESCE(
    NULLIF(btrim(p_vault_path), ''),
    CASE
      WHEN p_cred_ref IS NOT NULL AND btrim(p_cred_ref) <> ''
      THEN 'secret/data/gai/creds/' || p_cred_ref
      ELSE NULL
    END
  );

  IF p_netbox_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM gai.managers WHERE netbox_id = p_netbox_id;
  END IF;

  IF v_existing.id IS NULL THEN
    SELECT * INTO v_by_name FROM gai.managers WHERE name = p_name;
    IF v_by_name.id IS NOT NULL THEN
      IF p_netbox_id IS NOT NULL AND v_by_name.netbox_id IS NOT NULL AND v_by_name.netbox_id <> p_netbox_id THEN
        RAISE EXCEPTION 'manager name % already belongs to netbox_id=% (cannot reassign to netbox_id=%)',
          p_name, v_by_name.netbox_id, p_netbox_id;
      END IF;
      v_existing := v_by_name;
    END IF;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    UPDATE gai.managers
       SET name                  = p_name,
           kind                  = COALESCE(NULLIF(btrim(p_kind), ''), v_existing.kind),
           host                  = v_host,
           vault_path            = COALESCE(v_vault, CASE WHEN v_existing.vault_path LIKE 'secret/data/gai/creds/%' THEN NULL ELSE v_existing.vault_path END),
           enabled               = COALESCE(p_enabled, true),
           netbox_id             = COALESCE(p_netbox_id, v_existing.netbox_id),
           site                  = p_site,
           port                  = v_port,
           cred_ref              = p_cred_ref,
           not_configured_reason = p_not_configured_reason,
           last_inventory_at     = v_inv_at
     WHERE id = v_existing.id
     RETURNING id INTO v_id;
    RETURN v_id;
  END IF;

  INSERT INTO gai.managers (
    name, kind, host, vault_path, enabled, netbox_id, site, port, cred_ref,
    not_configured_reason, last_inventory_at
  ) VALUES (
    p_name, COALESCE(NULLIF(btrim(p_kind), ''), 'fmc'), v_host, v_vault, COALESCE(p_enabled, true),
    p_netbox_id, p_site, v_port, p_cred_ref, p_not_configured_reason, v_inv_at
  )
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_upsert_device(
  p_name text,
  p_platform text,
  p_role text DEFAULT 'other',
  p_mgmt_host text DEFAULT NULL,
  p_netbox_id integer DEFAULT NULL,
  p_site text DEFAULT NULL,
  p_enabled boolean DEFAULT true,
  p_netbox_platform_slug text DEFAULT NULL,
  p_backup_enabled boolean DEFAULT true,
  p_not_configured_reason text DEFAULT NULL,
  p_port integer DEFAULT 22,
  p_cred_ref text DEFAULT NULL,
  p_enable_ref text DEFAULT NULL,
  p_manager_id bigint DEFAULT NULL,
  p_last_inventory_at timestamptz DEFAULT now()
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_existing gai.devices%ROWTYPE;
  v_by_name  gai.devices%ROWTYPE;
  v_id       bigint;
  v_vault    text;
  v_role     text;
  v_port     integer;
  v_inv_at   timestamptz;
BEGIN
  IF p_name IS NULL OR btrim(p_name) = '' THEN
    RAISE EXCEPTION 'device name must not be empty';
  END IF;

  v_role := COALESCE(NULLIF(btrim(p_role), ''), 'other');
  v_port := COALESCE(p_port, 22);
  v_inv_at := COALESCE(p_last_inventory_at, now());
  v_vault := CASE
    WHEN p_cred_ref IS NOT NULL AND btrim(p_cred_ref) <> ''
    THEN 'secret/data/gai/creds/' || p_cred_ref
    ELSE NULL
  END;

  IF p_netbox_id IS NOT NULL THEN
    SELECT * INTO v_existing FROM gai.devices WHERE netbox_id = p_netbox_id;
  END IF;

  IF v_existing.id IS NULL THEN
    SELECT * INTO v_by_name FROM gai.devices WHERE name = p_name;
    IF v_by_name.id IS NOT NULL THEN
      IF p_netbox_id IS NOT NULL AND v_by_name.netbox_id IS NOT NULL AND v_by_name.netbox_id <> p_netbox_id THEN
        RAISE EXCEPTION 'device name % already belongs to netbox_id=% (cannot reassign to netbox_id=%)',
          p_name, v_by_name.netbox_id, p_netbox_id;
      END IF;
      v_existing := v_by_name;
    END IF;
  END IF;

  IF v_existing.id IS NOT NULL THEN
    IF v_existing.platform IN ('asa', 'ftd') AND p_platform IS DISTINCT FROM v_existing.platform THEN
      RAISE EXCEPTION 'cannot change firewall device % (id=%) platform from % to %',
        v_existing.name, v_existing.id, v_existing.platform, p_platform;
    END IF;

    UPDATE gai.devices
       SET name                  = p_name,
           platform              = p_platform,
           role                  = v_role,
           manager_id            = COALESCE(p_manager_id, v_existing.manager_id),
           mgmt_host             = p_mgmt_host,
           vault_path            = COALESCE(v_vault, CASE WHEN v_existing.vault_path LIKE 'secret/data/gai/creds/%' THEN NULL ELSE v_existing.vault_path END),
           netbox_id             = COALESCE(p_netbox_id, v_existing.netbox_id),
           enabled               = COALESCE(p_enabled, true),
           site                  = p_site,
           netbox_platform_slug  = p_netbox_platform_slug,
           backup_enabled        = COALESCE(p_backup_enabled, true),
           not_configured_reason = p_not_configured_reason,
           last_inventory_at     = v_inv_at,
           port                  = v_port,
           cred_ref              = p_cred_ref,
           enable_ref            = p_enable_ref
     WHERE id = v_existing.id
     RETURNING id INTO v_id;

    RETURN v_id;
  END IF;

  INSERT INTO gai.devices (
    name, platform, role, manager_id, mgmt_host, vault_path, netbox_id, enabled,
    site, netbox_platform_slug, backup_enabled, not_configured_reason,
    last_inventory_at, port, cred_ref, enable_ref
  ) VALUES (
    p_name, p_platform, v_role, p_manager_id, p_mgmt_host, v_vault, p_netbox_id, COALESCE(p_enabled, true),
    p_site, p_netbox_platform_slug, COALESCE(p_backup_enabled, true), p_not_configured_reason,
    v_inv_at, v_port, p_cred_ref, p_enable_ref
  )
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.worker_mark_missing_devices(
  p_seen_netbox_ids integer[] DEFAULT '{}'::integer[],
  p_seen_names text[] DEFAULT '{}'::text[],
  p_reason text DEFAULT 'missing_from_netbox: removed or inactive in NetBox',
  p_at timestamptz DEFAULT now(),
  p_max_fraction numeric DEFAULT 0.2,
  p_min_allowed integer DEFAULT 5
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_count integer;
  v_enabled integer;
  v_would integer;
  v_limit integer;
BEGIN
  -- Safety (QA WP-20 T2 F1): an empty or failed NetBox read must never switch off the estate.
  IF COALESCE(cardinality(p_seen_netbox_ids), 0) = 0 AND COALESCE(cardinality(p_seen_names), 0) = 0 THEN
    RAISE EXCEPTION 'refusing to mark devices missing: the inventory is empty (check NetBox and the filter)';
  END IF;

  SELECT count(*) INTO v_enabled FROM gai.devices WHERE enabled = true;
  SELECT count(*) INTO v_would
    FROM gai.devices
   WHERE enabled = true
     AND (
       (netbox_id IS NOT NULL AND NOT (netbox_id = ANY(COALESCE(p_seen_netbox_ids, '{}'::integer[]))))
       OR
       (netbox_id IS NULL AND NOT (name = ANY(COALESCE(p_seen_names, '{}'::text[]))))
     );
  IF p_max_fraction IS NOT NULL THEN
    v_limit := GREATEST(COALESCE(p_min_allowed, 5), ceil(v_enabled * p_max_fraction)::integer);
    IF v_would > v_limit THEN
      RAISE EXCEPTION 'refusing to mark % of % enabled devices missing (limit %): check NetBox, then re-run with --allow-mass-disable',
        v_would, v_enabled, v_limit;
    END IF;
  END IF;

  UPDATE gai.devices
     SET enabled               = false,
         backup_enabled        = false,
         not_configured_reason = COALESCE(NULLIF(btrim(p_reason), ''), 'missing_from_netbox: removed or inactive in NetBox'),
         last_inventory_at     = COALESCE(p_at, now())
   WHERE enabled = true
     AND (
       (netbox_id IS NOT NULL AND NOT (netbox_id = ANY(COALESCE(p_seen_netbox_ids, '{}'::integer[]))))
       OR
       (netbox_id IS NULL AND NOT (name = ANY(COALESCE(p_seen_names, '{}'::text[]))))
     );
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END;
$$;

-- Least-privilege grants: gai_worker executes the SECURITY DEFINER helpers; gai_api stays read-only.
REVOKE ALL ON FUNCTION gai.worker_upsert_manager(text, text, text, text, boolean, integer, text, text, timestamptz, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_upsert_device(text, text, text, text, integer, text, boolean, text, boolean, text, integer, text, text, bigint, timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_mark_missing_devices(integer[], text[], text, timestamptz, numeric, integer) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION gai.worker_upsert_manager(text, text, text, text, boolean, integer, text, text, timestamptz, integer, text) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_upsert_device(text, text, text, text, integer, text, boolean, text, boolean, text, integer, text, text, bigint, timestamptz) TO gai_worker;
GRANT EXECUTE ON FUNCTION gai.worker_mark_missing_devices(integer[], text[], text, timestamptz, numeric, integer) TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.worker_mark_missing_devices(integer[], text[], text, timestamptz, numeric, integer) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_upsert_device(text, text, text, text, integer, text, boolean, text, boolean, text, integer, text, text, bigint, timestamptz) FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_upsert_manager(text, text, text, text, boolean, integer, text, text, timestamptz, integer, text) FROM gai_worker;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.worker_mark_missing_devices(integer[], text[], text, timestamptz, numeric, integer);
DROP FUNCTION IF EXISTS gai.worker_upsert_device(text, text, text, text, integer, text, boolean, text, boolean, text, integer, text, text, bigint, timestamptz);
DROP FUNCTION IF EXISTS gai.worker_upsert_manager(text, text, text, text, boolean, integer, text, text, timestamptz, integer, text);

DROP INDEX IF EXISTS gai.managers_netbox_id_uq;
ALTER TABLE gai.managers
  DROP CONSTRAINT IF EXISTS managers_cred_ref_check,
  DROP CONSTRAINT IF EXISTS managers_port_check,
  DROP COLUMN IF EXISTS last_inventory_at,
  DROP COLUMN IF EXISTS not_configured_reason,
  DROP COLUMN IF EXISTS cred_ref,
  DROP COLUMN IF EXISTS port,
  DROP COLUMN IF EXISTS site,
  DROP COLUMN IF EXISTS netbox_id;

DROP INDEX IF EXISTS gai.devices_enabled_backup_idx;
DROP INDEX IF EXISTS gai.devices_site_idx;
DROP INDEX IF EXISTS gai.devices_netbox_id_uq;
ALTER TABLE gai.devices
  DROP CONSTRAINT IF EXISTS devices_enable_ref_check,
  DROP CONSTRAINT IF EXISTS devices_cred_ref_check,
  DROP CONSTRAINT IF EXISTS devices_port_check,
  DROP COLUMN IF EXISTS enable_ref,
  DROP COLUMN IF EXISTS cred_ref,
  DROP COLUMN IF EXISTS port,
  DROP COLUMN IF EXISTS last_inventory_at,
  DROP COLUMN IF EXISTS not_configured_reason,
  DROP COLUMN IF EXISTS backup_enabled,
  DROP COLUMN IF EXISTS netbox_platform_slug,
  DROP COLUMN IF EXISTS site;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
