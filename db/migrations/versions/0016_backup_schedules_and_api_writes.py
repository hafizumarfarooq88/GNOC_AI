"""WP-20 T9: narrow API SECURITY DEFINER writes for schedules/command sets, worker target details, and seeds.

Adds bounded indexes on active show_command_sets and backup_schedules, creates narrow
SECURITY DEFINER functions granted to gai_api (keeping tables read-only while enabling
versioned schedule and command-set mutations with input/allowlist re-checks and audit_log
entries) plus gai.worker_list_backup_target_details for gai_worker, and idempotently seeds
the 'baseline' and 'l2-l3-state' command sets (all 6 platforms) and default schedules.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-02
"""
from __future__ import annotations

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) before applying migration 0016.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) before applying migration 0016.';
  END IF;
END $$;

-- ---------------------------------------------------------------- Bounded indexes for T9 queries
CREATE INDEX IF NOT EXISTS show_command_sets_active_name_idx
  ON gai.show_command_sets(platform, name, version DESC)
  WHERE active = true;

CREATE INDEX IF NOT EXISTS backup_schedules_active_idx
  ON gai.backup_schedules(enabled, name)
  WHERE active = true;

-- ---------------------------------------------------------------- Narrow SECURITY DEFINER API write helpers (T1 N1)
CREATE OR REPLACE FUNCTION gai.api_create_show_command_set(
  p_name text,
  p_platform text,
  p_commands text[],
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_name text;
  v_plat text;
  v_actor text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_name := NULLIF(btrim(COALESCE(p_name, '')), '');
  v_plat := lower(btrim(COALESCE(p_platform, '')));
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');

  IF v_name IS NULL THEN
    RAISE EXCEPTION 'command set name must not be empty';
  END IF;
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF v_plat NOT IN ('asa', 'ftd', 'ios', 'iosxe', 'nxos', 'onyx') THEN
    RAISE EXCEPTION 'unsupported command set platform: %', p_platform;
  END IF;
  IF NOT gai.all_show_commands_allowed(v_plat, p_commands) THEN
    RAISE EXCEPTION 'one or more commands failed gai.all_show_commands_allowed for platform %', v_plat;
  END IF;

  IF EXISTS (
    SELECT 1 FROM gai.show_command_sets
     WHERE name = v_name AND platform = v_plat AND active = true
  ) THEN
    RAISE EXCEPTION 'active show command set % for platform % already exists', v_name, v_plat;
  END IF;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.show_command_sets
   WHERE name = v_name AND platform = v_plat;

  INSERT INTO gai.show_command_sets (name, platform, commands, created_by, version, active)
  VALUES (v_name, v_plat, p_commands, v_actor, v_next_ver, true)
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'show_command_set.created',
    'show_command_set',
    v_new_id::text,
    jsonb_build_object(
      'name', v_name,
      'platform', v_plat,
      'version', v_next_ver,
      'command_count', cardinality(p_commands)
    )
  );

  RETURN v_new_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_update_show_command_set(
  p_id bigint,
  p_commands text[],
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_old gai.show_command_sets%ROWTYPE;
  v_actor text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  SELECT * INTO v_old FROM gai.show_command_sets WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'show command set % does not exist', p_id;
  END IF;
  IF NOT v_old.active THEN
    RAISE EXCEPTION 'show command set % is inactive and cannot be updated', p_id;
  END IF;

  IF NOT gai.all_show_commands_allowed(v_old.platform, p_commands) THEN
    RAISE EXCEPTION 'one or more commands failed gai.all_show_commands_allowed for platform %', v_old.platform;
  END IF;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.show_command_sets
   WHERE name = v_old.name AND platform = v_old.platform;

  UPDATE gai.show_command_sets SET active = false WHERE id = v_old.id;

  INSERT INTO gai.show_command_sets (name, platform, commands, created_by, version, active)
  VALUES (v_old.name, v_old.platform, p_commands, v_actor, v_next_ver, true)
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'show_command_set.updated',
    'show_command_set',
    v_new_id::text,
    jsonb_build_object(
      'previous_id', v_old.id,
      'name', v_old.name,
      'platform', v_old.platform,
      'version', v_next_ver,
      'command_count', cardinality(p_commands)
    )
  );

  RETURN v_new_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_disable_show_command_set(
  p_id bigint,
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_old gai.show_command_sets%ROWTYPE;
  v_actor text;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  SELECT * INTO v_old FROM gai.show_command_sets WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'show command set % does not exist', p_id;
  END IF;
  IF NOT v_old.active THEN
    RAISE EXCEPTION 'show command set % is already disabled', p_id;
  END IF;

  IF EXISTS (
    SELECT 1 FROM gai.backup_schedules bs
     WHERE bs.command_set_id = v_old.id AND bs.active = true AND bs.enabled = true
  ) THEN
    RAISE EXCEPTION 'cannot disable show command set % while an active enabled backup schedule references it', p_id;
  END IF;

  UPDATE gai.show_command_sets SET active = false WHERE id = v_old.id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'show_command_set.disabled',
    'show_command_set',
    v_old.id::text,
    jsonb_build_object('name', v_old.name, 'platform', v_old.platform, 'version', v_old.version)
  );

  RETURN v_old.id;
END;
$$;

CREATE OR REPLACE FUNCTION gai._validate_schedule_inputs(
  p_kind text,
  p_command_set_id bigint,
  p_selector jsonb,
  p_rrule text,
  p_tz text,
  p_retention_override jsonb
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_cs gai.show_command_sets%ROWTYPE;
  v_rrule text;
  v_tz text;
BEGIN
  IF p_kind NOT IN ('config', 'show') THEN
    RAISE EXCEPTION 'invalid backup schedule kind: %', p_kind;
  END IF;

  IF p_kind = 'config' AND p_command_set_id IS NOT NULL THEN
    RAISE EXCEPTION 'config backup schedule must not specify command_set_id';
  END IF;

  IF p_kind = 'show' THEN
    IF p_command_set_id IS NULL THEN
      RAISE EXCEPTION 'show backup schedule requires command_set_id';
    END IF;
    SELECT * INTO v_cs FROM gai.show_command_sets WHERE id = p_command_set_id;
    IF NOT FOUND OR NOT v_cs.active THEN
      RAISE EXCEPTION 'active show command set % not found', p_command_set_id;
    END IF;
    IF NOT gai.all_show_commands_allowed(v_cs.platform, v_cs.commands) THEN
      RAISE EXCEPTION 'show command set % failed allowlist check', p_command_set_id;
    END IF;
  END IF;

  IF p_selector IS NOT NULL AND jsonb_typeof(p_selector) <> 'object' THEN
    RAISE EXCEPTION 'schedule selector must be a JSON object';
  END IF;
  IF p_retention_override IS NOT NULL AND jsonb_typeof(p_retention_override) <> 'object' THEN
    RAISE EXCEPTION 'retention_override must be a JSON object';
  END IF;

  v_rrule := upper(btrim(COALESCE(p_rrule, '')));
  IF v_rrule = '' OR NOT starts_with(v_rrule, 'FREQ=') THEN
    RAISE EXCEPTION 'invalid schedule rrule (must start with FREQ=): %', p_rrule;
  END IF;

  v_tz := btrim(COALESCE(p_tz, ''));
  IF v_tz = '' THEN
    RAISE EXCEPTION 'schedule tz must not be empty';
  END IF;
  IF lower(v_tz) <> 'site' AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = v_tz
  ) THEN
    RAISE EXCEPTION 'unknown schedule timezone: %', p_tz;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_create_backup_schedule(
  p_name text,
  p_kind text,
  p_command_set_id bigint,
  p_selector jsonb,
  p_rrule text,
  p_tz text,
  p_retention_override jsonb,
  p_enabled boolean,
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_name text;
  v_actor text;
  v_tz text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_name := NULLIF(btrim(COALESCE(p_name, '')), '');
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_name IS NULL THEN
    RAISE EXCEPTION 'schedule name must not be empty';
  END IF;
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  PERFORM gai._validate_schedule_inputs(p_kind, p_command_set_id, p_selector, p_rrule, p_tz, p_retention_override);
  v_tz := CASE WHEN lower(btrim(p_tz)) = 'site' THEN 'site' ELSE btrim(p_tz) END;

  IF EXISTS (SELECT 1 FROM gai.backup_schedules WHERE name = v_name AND active = true) THEN
    RAISE EXCEPTION 'active backup schedule named % already exists', v_name;
  END IF;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.backup_schedules
   WHERE name = v_name;

  INSERT INTO gai.backup_schedules (
    name, kind, command_set_id, selector, rrule, tz,
    retention_override, enabled, version, active, created_by
  ) VALUES (
    v_name, p_kind, p_command_set_id, COALESCE(p_selector, '{}'::jsonb), btrim(p_rrule), v_tz,
    p_retention_override, COALESCE(p_enabled, true), v_next_ver, true, v_actor
  )
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'backup_schedule.created',
    'backup_schedule',
    v_new_id::text,
    jsonb_build_object(
      'name', v_name,
      'kind', p_kind,
      'version', v_next_ver,
      'enabled', COALESCE(p_enabled, true),
      'tz', v_tz
    )
  );

  RETURN v_new_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_update_backup_schedule(
  p_id bigint,
  p_kind text,
  p_command_set_id bigint,
  p_selector jsonb,
  p_rrule text,
  p_tz text,
  p_retention_override jsonb,
  p_enabled boolean,
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_old gai.backup_schedules%ROWTYPE;
  v_actor text;
  v_tz text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  SELECT * INTO v_old FROM gai.backup_schedules WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'backup schedule % does not exist', p_id;
  END IF;
  IF NOT v_old.active THEN
    RAISE EXCEPTION 'backup schedule % is inactive and cannot be updated', p_id;
  END IF;

  PERFORM gai._validate_schedule_inputs(p_kind, p_command_set_id, p_selector, p_rrule, p_tz, p_retention_override);
  v_tz := CASE WHEN lower(btrim(p_tz)) = 'site' THEN 'site' ELSE btrim(p_tz) END;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.backup_schedules
   WHERE name = v_old.name;

  UPDATE gai.backup_schedules SET active = false WHERE id = v_old.id;

  INSERT INTO gai.backup_schedules (
    name, kind, command_set_id, selector, rrule, tz,
    retention_override, enabled, version, active, created_by
  ) VALUES (
    v_old.name, p_kind, p_command_set_id, COALESCE(p_selector, '{}'::jsonb), btrim(p_rrule), v_tz,
    p_retention_override, COALESCE(p_enabled, v_old.enabled), v_next_ver, true, v_actor
  )
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'backup_schedule.updated',
    'backup_schedule',
    v_new_id::text,
    jsonb_build_object(
      'previous_id', v_old.id,
      'name', v_old.name,
      'version', v_next_ver,
      'enabled', COALESCE(p_enabled, v_old.enabled),
      'tz', v_tz
    )
  );

  RETURN v_new_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_set_backup_schedule_enabled(
  p_id bigint,
  p_enabled boolean,
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_old gai.backup_schedules%ROWTYPE;
  v_actor text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF p_enabled IS NULL THEN
    RAISE EXCEPTION 'enabled must not be null';
  END IF;

  SELECT * INTO v_old FROM gai.backup_schedules WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'backup schedule % does not exist', p_id;
  END IF;
  IF NOT v_old.active THEN
    RAISE EXCEPTION 'backup schedule % is inactive and cannot be toggled', p_id;
  END IF;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.backup_schedules
   WHERE name = v_old.name;

  UPDATE gai.backup_schedules SET active = false WHERE id = v_old.id;

  INSERT INTO gai.backup_schedules (
    name, kind, command_set_id, selector, rrule, tz,
    retention_override, enabled, version, active, created_by
  ) VALUES (
    v_old.name, v_old.kind, v_old.command_set_id, v_old.selector, v_old.rrule, v_old.tz,
    v_old.retention_override, p_enabled, v_next_ver, true, v_actor
  )
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    CASE WHEN p_enabled THEN 'backup_schedule.resumed' ELSE 'backup_schedule.paused' END,
    'backup_schedule',
    v_new_id::text,
    jsonb_build_object(
      'previous_id', v_old.id,
      'name', v_old.name,
      'version', v_next_ver,
      'enabled', p_enabled
    )
  );

  RETURN v_new_id;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_delete_backup_schedule(
  p_id bigint,
  p_actor text
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_old gai.backup_schedules%ROWTYPE;
  v_actor text;
  v_next_ver integer;
  v_new_id bigint;
BEGIN
  v_actor := NULLIF(btrim(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;

  SELECT * INTO v_old FROM gai.backup_schedules WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'backup schedule % does not exist', p_id;
  END IF;
  IF NOT v_old.active THEN
    RAISE EXCEPTION 'backup schedule % is already inactive', p_id;
  END IF;

  SELECT COALESCE(MAX(version), 0) + 1 INTO v_next_ver
    FROM gai.backup_schedules
   WHERE name = v_old.name;

  UPDATE gai.backup_schedules SET active = false WHERE id = v_old.id;

  INSERT INTO gai.backup_schedules (
    name, kind, command_set_id, selector, rrule, tz,
    retention_override, enabled, version, active, created_by
  ) VALUES (
    v_old.name, v_old.kind, v_old.command_set_id, v_old.selector, v_old.rrule, v_old.tz,
    v_old.retention_override, false, v_next_ver, false, v_actor
  )
  RETURNING id INTO v_new_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail)
  VALUES (
    'user',
    v_actor,
    'backup_schedule.deleted',
    'backup_schedule',
    v_new_id::text,
    jsonb_build_object('previous_id', v_old.id, 'name', v_old.name, 'version', v_next_ver)
  );

  RETURN v_new_id;
END;
$$;

-- ---------------------------------------------------------------- Narrow SECURITY DEFINER worker helper
CREATE OR REPLACE FUNCTION gai.worker_list_backup_target_details(
  p_site text DEFAULT NULL,
  p_platform text DEFAULT NULL,
  p_role text DEFAULT NULL,
  p_names text[] DEFAULT NULL
) RETURNS TABLE(
  target_type text,
  target_id bigint,
  name text,
  platform text,
  role text,
  site text,
  mgmt_host text,
  port integer,
  cred_ref text,
  enable_ref text,
  enabled boolean,
  backup_enabled boolean,
  not_configured_reason text,
  manager_id bigint
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
  SELECT 'device'::text AS target_type,
         d.id AS target_id,
         d.name,
         d.platform,
         d.role,
         d.site,
         d.mgmt_host,
         d.port,
         d.cred_ref,
         d.enable_ref,
         d.enabled,
         d.backup_enabled,
         d.not_configured_reason,
         d.manager_id
    FROM gai.devices d
   WHERE (p_site IS NULL OR lower(COALESCE(d.site, '')) = lower(p_site))
     AND (p_platform IS NULL OR lower(d.platform) = lower(p_platform))
     AND (p_role IS NULL OR lower(COALESCE(d.role, '')) = lower(p_role))
     AND (p_names IS NULL OR d.name = ANY(p_names) OR lower(d.name) = ANY(SELECT lower(x) FROM unnest(p_names) AS x))
  UNION ALL
  SELECT 'manager'::text AS target_type,
         m.id AS target_id,
         m.name,
         'fmc'::text AS platform,
         'other'::text AS role,
         m.site,
         m.host AS mgmt_host,
         m.port,
         m.cred_ref,
         NULL::text AS enable_ref,
         m.enabled,
         m.enabled AS backup_enabled,
         m.not_configured_reason,
         NULL::bigint AS manager_id
    FROM gai.managers m
   WHERE (p_site IS NULL OR lower(COALESCE(m.site, '')) = lower(p_site))
     AND (p_platform IS NULL OR lower(p_platform) = 'fmc')
     AND (p_role IS NULL OR lower(p_role) = 'other')
     AND (p_names IS NULL OR m.name = ANY(p_names) OR lower(m.name) = ANY(SELECT lower(x) FROM unnest(p_names) AS x))
   ORDER BY name ASC, target_type ASC, target_id ASC;
$$;

-- ---------------------------------------------------------------- Least-privilege grants
REVOKE ALL ON FUNCTION gai._validate_schedule_inputs(text, bigint, jsonb, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_create_show_command_set(text, text, text[], text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_update_show_command_set(bigint, text[], text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_disable_show_command_set(bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_create_backup_schedule(text, text, bigint, jsonb, text, text, jsonb, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_update_backup_schedule(bigint, text, bigint, jsonb, text, text, jsonb, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_set_backup_schedule_enabled(bigint, boolean, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_delete_backup_schedule(bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.worker_list_backup_target_details(text, text, text, text[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION gai.api_create_show_command_set(text, text, text[], text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_update_show_command_set(bigint, text[], text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_disable_show_command_set(bigint, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_create_backup_schedule(text, text, bigint, jsonb, text, text, jsonb, boolean, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_update_backup_schedule(bigint, text, bigint, jsonb, text, text, jsonb, boolean, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_set_backup_schedule_enabled(bigint, boolean, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_delete_backup_schedule(bigint, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.worker_list_backup_target_details(text, text, text, text[]) TO gai_worker;

-- ---------------------------------------------------------------- Idempotent seed data (preserves GNOC edits)
WITH seed_sets(name, platform, commands) AS (
  VALUES
    ('baseline', 'ios', ARRAY[
      'show version', 'show inventory', 'show interfaces status', 'show ip interface brief',
      'show cdp neighbors', 'show lldp neighbors', 'show vlan brief', 'show spanning-tree summary'
    ]),
    ('baseline', 'iosxe', ARRAY[
      'show version', 'show inventory', 'show interfaces status', 'show ip interface brief',
      'show cdp neighbors', 'show lldp neighbors', 'show vlan brief', 'show spanning-tree summary'
    ]),
    ('baseline', 'nxos', ARRAY[
      'show version', 'show inventory', 'show interface status', 'show ip interface brief',
      'show cdp neighbors', 'show lldp neighbors', 'show vlan brief', 'show spanning-tree summary'
    ]),
    ('baseline', 'onyx', ARRAY[
      'show version', 'show inventory', 'show interfaces status', 'show ip interface brief',
      'show lldp remote', 'show vlan', 'show spanning-tree'
    ]),
    ('baseline', 'asa', ARRAY[
      'show version', 'show inventory', 'show interface ip brief',
      'show failover', 'show nameif', 'show route'
    ]),
    ('baseline', 'ftd', ARRAY[
      'show version', 'show failover', 'show network', 'show managers', 'show route'
    ]),
    ('l2-l3-state', 'ios', ARRAY[
      'show vlan brief', 'show vtp status', 'show interfaces trunk', 'show spanning-tree summary',
      'show cdp neighbors detail', 'show lldp neighbors detail',
      'show mac address-table', 'show ip arp',
      'show ip interface brief', 'show interfaces status', 'show ip route', 'show ip route vrf *'
    ]),
    ('l2-l3-state', 'iosxe', ARRAY[
      'show vlan brief', 'show vtp status', 'show interfaces trunk', 'show spanning-tree summary',
      'show cdp neighbors detail', 'show lldp neighbors detail',
      'show mac address-table', 'show ip arp',
      'show ip interface brief', 'show interfaces status', 'show ip route', 'show ip route vrf *'
    ]),
    ('l2-l3-state', 'nxos', ARRAY[
      'show vlan brief', 'show vtp status', 'show interface trunk', 'show spanning-tree summary',
      'show cdp neighbors detail', 'show lldp neighbors detail',
      'show mac address-table', 'show ip arp',
      'show ip interface brief vrf all', 'show interface status', 'show ip route vrf all'
    ]),
    ('l2-l3-state', 'onyx', ARRAY[
      'show vlan', 'show interfaces trunk', 'show interfaces switchport', 'show spanning-tree',
      'show lldp remote', 'show mac address-table', 'show ip arp',
      'show ip interface brief', 'show interfaces status', 'show ip route', 'show ip route vrf all'
    ]),
    ('l2-l3-state', 'asa', ARRAY[
      'show interface ip brief', 'show nameif', 'show arp', 'show route', 'show failover'
    ]),
    ('l2-l3-state', 'ftd', ARRAY[
      'show network', 'show arp', 'show route', 'show failover'
    ])
)
INSERT INTO gai.show_command_sets (name, platform, commands, created_by, version, active)
SELECT s.name, s.platform, s.commands, 'migration-0016', 1, true
  FROM seed_sets s
 WHERE NOT EXISTS (
   SELECT 1 FROM gai.show_command_sets existing
    WHERE existing.name = s.name AND existing.platform = s.platform
 );

INSERT INTO gai.backup_schedules (name, kind, command_set_id, selector, rrule, tz, enabled, version, active, created_by)
SELECT 'daily-config-backup', 'config', NULL, '{}'::jsonb, 'FREQ=DAILY;BYHOUR=1;BYMINUTE=0', 'site', true, 1, true, 'migration-0016'
 WHERE NOT EXISTS (SELECT 1 FROM gai.backup_schedules WHERE name = 'daily-config-backup');

INSERT INTO gai.backup_schedules (name, kind, command_set_id, selector, rrule, tz, enabled, version, active, created_by)
SELECT 'daily-baseline-show',
       'show',
       (SELECT id FROM gai.show_command_sets WHERE name = 'baseline' AND platform = 'iosxe' ORDER BY version DESC LIMIT 1),
       '{}'::jsonb,
       'FREQ=DAILY;BYHOUR=1;BYMINUTE=30',
       'site',
       true,
       1,
       true,
       'migration-0016'
 WHERE NOT EXISTS (SELECT 1 FROM gai.backup_schedules WHERE name = 'daily-baseline-show');

INSERT INTO gai.backup_schedules (name, kind, command_set_id, selector, rrule, tz, enabled, version, active, created_by)
SELECT 'l2-l3-state-4h',
       'show',
       (SELECT id FROM gai.show_command_sets WHERE name = 'l2-l3-state' AND platform = 'iosxe' ORDER BY version DESC LIMIT 1),
       '{}'::jsonb,
       'FREQ=HOURLY;INTERVAL=4;BYMINUTE=0',
       'UTC',
       true,
       1,
       true,
       'migration-0016'
 WHERE NOT EXISTS (SELECT 1 FROM gai.backup_schedules WHERE name = 'l2-l3-state-4h');
"""

DOWNGRADE_SQL = r"""
DELETE FROM gai.backup_schedules bs
 WHERE bs.created_by = 'migration-0016'
   AND NOT EXISTS (SELECT 1 FROM gai.backup_jobs bj WHERE bj.schedule_id = bs.id);

DELETE FROM gai.show_command_sets cs
 WHERE cs.created_by = 'migration-0016'
   AND NOT EXISTS (SELECT 1 FROM gai.backup_schedules bs WHERE bs.command_set_id = cs.id)
   AND NOT EXISTS (SELECT 1 FROM gai.backup_jobs bj WHERE bj.command_set_id = cs.id)
   AND NOT EXISTS (SELECT 1 FROM gai.show_outputs so WHERE so.command_set_id = cs.id);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.worker_list_backup_target_details(text, text, text, text[]) FROM gai_worker;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE EXECUTE ON FUNCTION gai.api_delete_backup_schedule(bigint, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_set_backup_schedule_enabled(bigint, boolean, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_update_backup_schedule(bigint, text, bigint, jsonb, text, text, jsonb, boolean, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_create_backup_schedule(text, text, bigint, jsonb, text, text, jsonb, boolean, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_disable_show_command_set(bigint, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_update_show_command_set(bigint, text[], text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_create_show_command_set(text, text, text[], text) FROM gai_api;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.worker_list_backup_target_details(text, text, text, text[]);
DROP FUNCTION IF EXISTS gai.api_delete_backup_schedule(bigint, text);
DROP FUNCTION IF EXISTS gai.api_set_backup_schedule_enabled(bigint, boolean, text);
DROP FUNCTION IF EXISTS gai.api_update_backup_schedule(bigint, text, bigint, jsonb, text, text, jsonb, boolean, text);
DROP FUNCTION IF EXISTS gai.api_create_backup_schedule(text, text, bigint, jsonb, text, text, jsonb, boolean, text);
DROP FUNCTION IF EXISTS gai._validate_schedule_inputs(text, bigint, jsonb, text, text, jsonb);
DROP FUNCTION IF EXISTS gai.api_disable_show_command_set(bigint, text);
DROP FUNCTION IF EXISTS gai.api_update_show_command_set(bigint, text[], text);
DROP FUNCTION IF EXISTS gai.api_create_show_command_set(text, text, text[], text);

DROP INDEX IF EXISTS gai.backup_schedules_active_idx;
DROP INDEX IF EXISTS gai.show_command_sets_active_name_idx;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
