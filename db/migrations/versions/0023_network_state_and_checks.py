"""WP-22 T3: network state snapshots, topology, check results, plan freeze, worker plan writer, drift window, l2-l3-state v2, settings.

Revision ID: 0023
Revises: 0022
Create Date: 2027-01-01
"""
from __future__ import annotations

from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) '
      'before applying migration 0023.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) '
      'before applying migration 0023.';
  END IF;
END $$;

-- ---------------------------------------------------------------- gai.netstate_snapshots
CREATE TABLE gai.netstate_snapshots (
  id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  device_id         bigint NOT NULL REFERENCES gai.devices(id),
  vendor_id         text NOT NULL CHECK (gai.trim_blank(vendor_id) <> '' AND length(vendor_id) <= 64),
  parser_version    text NOT NULL CHECK (gai.trim_blank(parser_version) <> '' AND length(parser_version) <= 64),
  config_version_id bigint REFERENCES gai.config_versions(id),
  show_output_ids   bigint[] NOT NULL DEFAULT '{}',
  artifact_ids      bigint[] NOT NULL DEFAULT '{}',
  oldest_input_at   timestamptz,
  state             jsonb NOT NULL CHECK (jsonb_typeof(state) = 'object'),
  state_sha256      text NOT NULL CHECK (state_sha256 ~ '^[0-9a-f]{64}$'),
  parse_errors      jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(parse_errors) = 'array'),
  built_at          timestamptz NOT NULL DEFAULT now(),
  run_id            uuid REFERENCES gai.runs(id),
  CONSTRAINT netstate_snapshots_sizes_chk CHECK (
    octet_length(state::text) <= 2097152
    AND octet_length(parse_errors::text) <= 262144
  )
);

CREATE INDEX netstate_snapshots_device_built_idx
  ON gai.netstate_snapshots(device_id, built_at DESC, id DESC);
CREATE INDEX netstate_snapshots_run_idx
  ON gai.netstate_snapshots(run_id)
  WHERE run_id IS NOT NULL;

-- ---------------------------------------------------------------- gai.topology_links
CREATE TABLE gai.topology_links (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  topology_run_id uuid NOT NULL,
  a_device_id     bigint NOT NULL REFERENCES gai.devices(id),
  a_if            text NOT NULL CHECK (gai.trim_blank(a_if) <> '' AND length(a_if) <= 128),
  b_device_id     bigint NOT NULL REFERENCES gai.devices(id),
  b_if            text NOT NULL CHECK (gai.trim_blank(b_if) <> '' AND length(b_if) <= 128),
  kind            text NOT NULL CHECK (kind IN ('physical', 'lag', 'vpc', 'mlag', 'peer_link')),
  logical_group   text CHECK (logical_group IS NULL OR (gai.trim_blank(logical_group) <> '' AND length(logical_group) <= 128)),
  source          text NOT NULL CHECK (source IN ('netbox_cable', 'cdp', 'lldp', 'derived')),
  evidence        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (
                    jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 65536
                  ),
  seen_at         timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX topology_links_run_idx ON gai.topology_links(topology_run_id);
CREATE INDEX topology_links_a_dev_idx ON gai.topology_links(a_device_id, seen_at DESC);
CREATE INDEX topology_links_b_dev_idx ON gai.topology_links(b_device_id, seen_at DESC);

-- ---------------------------------------------------------------- gai.multichassis_pairs
CREATE TABLE gai.multichassis_pairs (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  topology_run_id uuid NOT NULL,
  kind            text NOT NULL CHECK (kind IN ('vpc', 'mlag')),
  domain_id       text NOT NULL CHECK (gai.trim_blank(domain_id) <> '' AND length(domain_id) <= 64),
  device_a_id     bigint NOT NULL REFERENCES gai.devices(id),
  device_b_id     bigint NOT NULL REFERENCES gai.devices(id),
  peer_link_a     text CHECK (peer_link_a IS NULL OR length(peer_link_a) <= 128),
  peer_link_b     text CHECK (peer_link_b IS NULL OR length(peer_link_b) <= 128),
  role_a          text CHECK (role_a IS NULL OR length(role_a) <= 64),
  role_b          text CHECK (role_b IS NULL OR length(role_b) <= 64),
  evidence        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (
                    jsonb_typeof(evidence) = 'object' AND octet_length(evidence::text) <= 65536
                  ),
  CONSTRAINT multichassis_pairs_distinct_devs_chk CHECK (device_a_id <> device_b_id)
);

CREATE INDEX multichassis_pairs_run_idx ON gai.multichassis_pairs(topology_run_id);
CREATE UNIQUE INDEX multichassis_pairs_run_domain_uq
  ON gai.multichassis_pairs(
    topology_run_id, kind, domain_id,
    LEAST(device_a_id, device_b_id), GREATEST(device_a_id, device_b_id)
  );

-- ---------------------------------------------------------------- gai.topology_drift view
CREATE VIEW gai.topology_drift AS
SELECT tl.topology_run_id,
       'missing_in_netbox'::text AS drift_kind,
       tl.source,
       tl.kind,
       tl.a_device_id,
       tl.a_if,
       tl.b_device_id,
       tl.b_if,
       tl.seen_at,
       tl.evidence
  FROM gai.topology_links tl
 WHERE tl.source IN ('cdp', 'lldp')
   AND NOT EXISTS (
     SELECT 1
       FROM gai.topology_links nb
      WHERE nb.topology_run_id = tl.topology_run_id
        AND nb.source = 'netbox_cable'
        AND (
          (nb.a_device_id = tl.a_device_id AND lower(nb.a_if) = lower(tl.a_if)
           AND nb.b_device_id = tl.b_device_id AND lower(nb.b_if) = lower(tl.b_if))
          OR
          (nb.a_device_id = tl.b_device_id AND lower(nb.a_if) = lower(tl.b_if)
           AND nb.b_device_id = tl.a_device_id AND lower(nb.b_if) = lower(tl.a_if))
        )
   )
UNION ALL
SELECT nb.topology_run_id,
       'missing_in_discovery'::text AS drift_kind,
       nb.source,
       nb.kind,
       nb.a_device_id,
       nb.a_if,
       nb.b_device_id,
       nb.b_if,
       nb.seen_at,
       nb.evidence
  FROM gai.topology_links nb
 WHERE nb.source = 'netbox_cable'
   AND NOT EXISTS (
     SELECT 1
       FROM gai.topology_links tl
      WHERE tl.topology_run_id = nb.topology_run_id
        AND tl.source IN ('cdp', 'lldp')
        AND (
          (tl.a_device_id = nb.a_device_id AND lower(tl.a_if) = lower(nb.a_if)
           AND tl.b_device_id = nb.b_device_id AND lower(tl.b_if) = lower(nb.b_if))
          OR
          (tl.a_device_id = nb.b_device_id AND lower(tl.a_if) = lower(nb.b_if)
           AND tl.b_device_id = nb.a_device_id AND lower(tl.b_if) = lower(nb.a_if))
        )
   );

-- ---------------------------------------------------------------- gai.network_check_results
CREATE TABLE gai.network_check_results (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id          bigint NOT NULL REFERENCES gai.fcrs(id) ON DELETE CASCADE,
  change_item_id  bigint REFERENCES gai.change_items(id) ON DELETE CASCADE,
  flow_no         integer CHECK (flow_no IS NULL OR flow_no >= 1),
  kind            text NOT NULL CHECK (kind IN ('l2_path', 'route_path', 'postcheck')),
  plan_id         bigint REFERENCES gai.plans(id),
  plan_sha256     text CHECK (plan_sha256 IS NULL OR plan_sha256 ~ '^[0-9a-f]{64}$'),
  run_id          uuid REFERENCES gai.runs(id),
  verdict         text NOT NULL CHECK (verdict IN ('ok', 'needs_change', 'unknown', 'pass', 'fail')),
  result          jsonb NOT NULL CHECK (jsonb_typeof(result) = 'object'),
  snapshot_ids    bigint[] NOT NULL DEFAULT '{}',
  max_state_age_s integer CHECK (max_state_age_s IS NULL OR max_state_age_s >= 0),
  override_reason text,
  override_by     text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT network_check_results_override_pair_chk CHECK (
    (override_reason IS NULL) = (override_by IS NULL)
  ),
  CONSTRAINT network_check_results_override_reason_chk CHECK (
    override_reason IS NULL OR gai.trim_blank(override_reason) <> ''
  ),
  CONSTRAINT network_check_results_override_by_chk CHECK (
    override_by IS NULL OR gai.trim_blank(override_by) <> ''
  ),
  CONSTRAINT network_check_results_sizes_chk CHECK (
    octet_length(result::text) <= 262144
    AND (override_reason IS NULL OR length(override_reason) <= 2000)
    AND (override_by IS NULL OR length(override_by) <= 255)
  )
);

CREATE INDEX network_check_results_fcr_created_idx
  ON gai.network_check_results(fcr_id, kind, created_at DESC, id DESC);
CREATE INDEX network_check_results_plan_idx
  ON gai.network_check_results(plan_id)
  WHERE plan_id IS NOT NULL;

CREATE OR REPLACE FUNCTION gai.guard_network_check_results_immutable() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'gai.network_check_results is append-only';
END;
$$;

CREATE OR REPLACE FUNCTION gai.guard_network_check_results_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_plan_fcr bigint;
  v_plan_sha text;
BEGIN
  -- AUDIT-T3-5: the writer cannot choose the time (which result is "latest").
  NEW.created_at := now();
  IF NEW.kind = 'postcheck' AND (NEW.plan_id IS NULL OR NEW.plan_sha256 IS NULL) THEN
    RAISE EXCEPTION 'a postcheck result must name its plan and plan_sha256';
  END IF;
  IF NEW.plan_id IS NOT NULL THEN
    SELECT p.fcr_id, p.plan_sha256 INTO v_plan_fcr, v_plan_sha FROM gai.plans p WHERE p.id = NEW.plan_id;
    IF NOT FOUND OR v_plan_fcr IS DISTINCT FROM NEW.fcr_id THEN
      RAISE EXCEPTION 'plan % does not belong to fcr %', NEW.plan_id, NEW.fcr_id;
    END IF;
    IF NEW.plan_sha256 IS NOT NULL AND NEW.plan_sha256 IS DISTINCT FROM v_plan_sha THEN
      RAISE EXCEPTION 'plan_sha256 does not match plan %', NEW.plan_id;
    END IF;
  END IF;
  IF NEW.change_item_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM gai.change_items ci WHERE ci.id = NEW.change_item_id AND ci.fcr_id = NEW.fcr_id) THEN
    RAISE EXCEPTION 'change_item % does not belong to fcr %', NEW.change_item_id, NEW.fcr_id;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER network_check_results_insert_guard
  BEFORE INSERT ON gai.network_check_results
  FOR EACH ROW EXECUTE FUNCTION gai.guard_network_check_results_insert();

CREATE TRIGGER network_check_results_no_update
  BEFORE UPDATE OR DELETE ON gai.network_check_results
  FOR EACH ROW EXECUTE FUNCTION gai.guard_network_check_results_immutable();
CREATE TRIGGER network_check_results_no_truncate
  BEFORE TRUNCATE ON gai.network_check_results
  FOR EACH STATEMENT EXECUTE FUNCTION gai.guard_network_check_results_immutable();

-- ---------------------------------------------------------------- Extend gai.plan_changes & change_item freeze
ALTER TABLE gai.plan_changes
  DROP CONSTRAINT plan_changes_change_type_check,
  ADD CONSTRAINT plan_changes_change_type_check CHECK (change_type IN (
    'create_network_object', 'create_network_group', 'edit_network_group',
    'create_service_object', 'create_service_group', 'edit_service_group',
    'create_access_rule', 'edit_access_rule',
    'create_nat_rule', 'edit_nat_rule',
    'asa_cli_block', 'deploy',
    'switch_cli_block', 'route_cli_block'
  ));

CREATE OR REPLACE FUNCTION gai.guard_plan_changes_network_items() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_fcr_id bigint;
  v_elem jsonb;
  v_item_id bigint;
  v_item_fcr_id bigint;
  v_item_status text;
BEGIN
  IF NEW.change_type NOT IN ('switch_cli_block', 'route_cli_block') THEN
    RETURN NEW;
  END IF;

  IF NEW.payload IS NULL OR jsonb_typeof(NEW.payload) <> 'object' THEN
    RAISE EXCEPTION 'network plan_change payload must be a JSON object';
  END IF;

  -- AUDIT-T3-1: every switch/route command block must be backed by confirmed items (G-3).
  IF NOT (NEW.payload ? 'change_item_ids')
     OR jsonb_typeof(NEW.payload->'change_item_ids') <> 'array'
     OR jsonb_array_length(NEW.payload->'change_item_ids') = 0 THEN
    RAISE EXCEPTION 'payload.change_item_ids must be a non-empty JSON array of confirmed item ids';
  END IF;
  IF jsonb_array_length(NEW.payload->'change_item_ids') > 1000 THEN
    RAISE EXCEPTION 'payload.change_item_ids has more than 1000 entries';
  END IF;
  IF (SELECT count(DISTINCT value) FROM jsonb_array_elements(NEW.payload->'change_item_ids'))
     <> jsonb_array_length(NEW.payload->'change_item_ids') THEN
    RAISE EXCEPTION 'payload.change_item_ids must not repeat an id';
  END IF;

  SELECT p.fcr_id INTO v_fcr_id
    FROM gai.plans p
   WHERE p.id = NEW.plan_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'plan % does not exist', NEW.plan_id;
  END IF;

  FOR v_elem IN SELECT value FROM jsonb_array_elements(NEW.payload->'change_item_ids')
  LOOP
    IF jsonb_typeof(v_elem) <> 'number' OR v_elem::text !~ '^[0-9]+$' THEN
      RAISE EXCEPTION 'payload.change_item_ids elements must be integer IDs (got %)', v_elem::text;
    END IF;
    v_item_id := (v_elem::text)::bigint;

    -- AUDIT-T3-2: FOR SHARE, so an item edit cannot commit between this check and the plan.
    SELECT ci.fcr_id, ci.status INTO v_item_fcr_id, v_item_status
      FROM gai.change_items ci
     WHERE ci.id = v_item_id
       FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'change_item % does not exist', v_item_id;
    END IF;
    IF v_item_fcr_id IS DISTINCT FROM v_fcr_id THEN
      RAISE EXCEPTION 'change_item % belongs to fcr %, not fcr %', v_item_id, v_item_fcr_id, v_fcr_id;
    END IF;
    IF v_item_status <> 'confirmed' THEN
      RAISE EXCEPTION 'change_item % has status %; only confirmed items can be planned', v_item_id, v_item_status;
    END IF;
  END LOOP;

  RETURN NEW;
END;
$$;

CREATE TRIGGER plan_changes_network_items
  BEFORE INSERT OR UPDATE ON gai.plan_changes
  FOR EACH ROW EXECUTE FUNCTION gai.guard_plan_changes_network_items();

CREATE OR REPLACE FUNCTION gai.guard_change_items_plan_freeze() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_plan RECORD;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.kind IS NOT DISTINCT FROM OLD.kind
       AND NEW.params IS NOT DISTINCT FROM OLD.params
       AND NEW.params_schema_version IS NOT DISTINCT FROM OLD.params_schema_version
       AND NEW.status IS NOT DISTINCT FROM OLD.status THEN
      RETURN NEW;
    END IF;
  END IF;

  FOR v_plan IN
    SELECT p.id, p.status
      FROM gai.plans p
     WHERE p.fcr_id = OLD.fcr_id
       AND p.status IN ('draft', 'proposed', 'approved', 'executed', 'failed')
       AND EXISTS (
         SELECT 1
           FROM gai.plan_changes pc
          WHERE pc.plan_id = p.id
            AND pc.change_type IN ('switch_cli_block', 'route_cli_block')
            AND pc.payload ? 'change_item_ids'
            AND jsonb_typeof(pc.payload->'change_item_ids') = 'array'
            AND pc.payload->'change_item_ids' @> to_jsonb(OLD.id)
       )
     ORDER BY p.id ASC
     FOR UPDATE
  LOOP
    IF v_plan.status IN ('approved', 'executed', 'failed') THEN
      RAISE EXCEPTION 'change_item % is referenced by % plan % and cannot be modified',
        OLD.id, v_plan.status, v_plan.id;
    END IF;

    UPDATE gai.plans
       SET status = 'superseded'
     WHERE id = v_plan.id;

    INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
    VALUES (
      'system',
      'change_items_plan_freeze',
      'plan.superseded',
      'plan',
      v_plan.id::text,
      OLD.fcr_id,
      jsonb_build_object(
        'reason', 'change_item_modified',
        'change_item_id', OLD.id,
        'previous_status', v_plan.status,
        'new_status', 'superseded'
      )
    );
  END LOOP;

  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION gai.guard_change_items_plan_freeze() FROM PUBLIC;

CREATE TRIGGER change_items_plan_freeze
  AFTER UPDATE OR DELETE ON gai.change_items
  FOR EACH ROW EXECUTE FUNCTION gai.guard_change_items_plan_freeze();

-- ---------------------------------------------------------------- gai.worker_write_plan
CREATE OR REPLACE FUNCTION gai.worker_write_plan(
  p_fcr_id bigint,
  p_plan jsonb,
  p_plan_sha256 text,
  p_changes jsonb,
  p_run_id uuid DEFAULT NULL
) RETURNS TABLE(plan_id bigint, version integer, plan_sha256 text)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_intent_id bigint;
  v_version integer;
  v_plan_id bigint;
  v_schema_version text;
  v_risk_score numeric(5,2);
  v_rejected_options jsonb;
  v_reviewer_pack_path text;
  v_chg jsonb;
  v_idx integer := 0;
  v_seq integer;
  v_device_id bigint;
  v_change_type text;
  v_payload jsonb;
  v_inverse jsonb;
  v_dry_run_output text;
  v_superseded_ids bigint[];
  v_fcr_status text;
BEGIN
  IF p_fcr_id IS NULL THEN
    RAISE EXCEPTION 'fcr_id must not be null';
  END IF;
  IF p_plan IS NULL OR jsonb_typeof(p_plan) <> 'object' THEN
    RAISE EXCEPTION 'plan must be a JSON object';
  END IF;
  IF octet_length(p_plan::text) > 4194304 THEN
    RAISE EXCEPTION 'plan exceeds 4 MiB limit';
  END IF;
  IF p_plan_sha256 IS NULL OR p_plan_sha256 !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'plan_sha256 must be a 64-character lowercase hex digest';
  END IF;
  IF p_changes IS NULL OR jsonb_typeof(p_changes) <> 'array' THEN
    RAISE EXCEPTION 'changes must be a JSON array';
  END IF;
  -- AUDIT-T3-6: the same kind of limits as the plan itself.
  IF jsonb_array_length(p_changes) > 5000 THEN
    RAISE EXCEPTION 'changes has more than 5000 entries';
  END IF;
  IF octet_length(p_changes::text) > 16777216 THEN
    RAISE EXCEPTION 'changes exceeds 16 MiB limit';
  END IF;
  IF p_run_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM gai.runs r WHERE r.id = p_run_id) THEN
    RAISE EXCEPTION 'run % does not exist', p_run_id;
  END IF;

  SELECT f.status INTO v_fcr_status FROM gai.fcrs f WHERE f.id = p_fcr_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fcr % does not exist', p_fcr_id;
  END IF;
  -- AUDIT-T3-7
  IF v_fcr_status IN ('cancelled', 'completed', 'rejected', 'rolled_back') THEN
    RAISE EXCEPTION 'fcr % is %; a closed FCR gets no new plan', p_fcr_id, v_fcr_status;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('gai.plans.fcr:' || p_fcr_id::text, 0));

  SELECT fi.id INTO v_intent_id
    FROM gai.fcr_intents fi
   WHERE fi.fcr_id = p_fcr_id
   ORDER BY fi.version DESC
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fcr % has no intent row', p_fcr_id;
  END IF;

  SELECT COALESCE(MAX(p.version), 0) + 1 INTO v_version
    FROM gai.plans p
   WHERE p.fcr_id = p_fcr_id;

  v_schema_version := COALESCE(NULLIF(gai.trim_blank(COALESCE(p_plan->>'schema_version', '')), ''), '1');

  IF p_plan ? 'risk_score' AND p_plan->'risk_score' <> 'null'::jsonb THEN
    v_risk_score := (p_plan->>'risk_score')::numeric(5,2);
  ELSE
    v_risk_score := NULL;
  END IF;

  IF p_plan ? 'rejected_options' AND jsonb_typeof(p_plan->'rejected_options') = 'array' THEN
    v_rejected_options := p_plan->'rejected_options';
  ELSE
    v_rejected_options := '[]'::jsonb;
  END IF;

  v_reviewer_pack_path := NULLIF(gai.trim_blank(COALESCE(p_plan->>'reviewer_pack_path', '')), '');

  INSERT INTO gai.plans (
    fcr_id, intent_id, version, status, schema_version,
    plan, plan_sha256, risk_score, rejected_options, reviewer_pack_path
  ) VALUES (
    p_fcr_id, v_intent_id, v_version, 'draft', v_schema_version,
    p_plan, p_plan_sha256, v_risk_score, v_rejected_options, v_reviewer_pack_path
  )
  RETURNING id INTO v_plan_id;

  FOR v_chg IN SELECT value FROM jsonb_array_elements(p_changes)
  LOOP
    v_idx := v_idx + 1;
    IF jsonb_typeof(v_chg) <> 'object' THEN
      RAISE EXCEPTION 'each plan change entry must be a JSON object';
    END IF;
    IF NOT (v_chg ? 'device_id') OR COALESCE(v_chg->>'device_id', '') !~ '^[0-9]+$' THEN
      RAISE EXCEPTION 'plan change % is missing integer device_id', v_idx;
    END IF;
    v_device_id := (v_chg->>'device_id')::bigint;

    IF v_chg ? 'seq' AND v_chg->'seq' <> 'null'::jsonb THEN
      IF COALESCE(v_chg->>'seq', '') !~ '^-?[0-9]+$' THEN
        RAISE EXCEPTION 'plan change % has non-integer seq', v_idx;
      END IF;
      v_seq := (v_chg->>'seq')::integer;
    ELSE
      v_seq := v_idx;
    END IF;

    v_change_type := NULLIF(btrim(COALESCE(v_chg->>'change_type', '')), '');
    IF v_change_type IS NULL THEN
      RAISE EXCEPTION 'plan change % is missing change_type', v_idx;
    END IF;

    IF NOT (v_chg ? 'payload') OR jsonb_typeof(v_chg->'payload') <> 'object' THEN
      RAISE EXCEPTION 'plan change % payload must be a JSON object', v_idx;
    END IF;
    v_payload := v_chg->'payload';

    IF v_chg ? 'inverse' AND v_chg->'inverse' <> 'null'::jsonb THEN
      v_inverse := v_chg->'inverse';
    ELSE
      v_inverse := NULL;
    END IF;

    v_dry_run_output := v_chg->>'dry_run_output';
    IF octet_length(v_payload::text) > 1048576
       OR (v_inverse IS NOT NULL AND octet_length(v_inverse::text) > 1048576)
       OR (v_dry_run_output IS NOT NULL AND octet_length(v_dry_run_output) > 1048576) THEN
      RAISE EXCEPTION 'plan change % payload, inverse or dry_run_output exceeds 1 MiB', v_idx;
    END IF;

    INSERT INTO gai.plan_changes (
      plan_id, device_id, seq, change_type, payload, inverse, dry_run_output
    ) VALUES (
      v_plan_id, v_device_id, v_seq, v_change_type, v_payload, v_inverse, v_dry_run_output
    );
  END LOOP;

  SELECT COALESCE(array_agg(p.id ORDER BY p.id), '{}'::bigint[])
    INTO v_superseded_ids
    FROM gai.plans p
   WHERE p.fcr_id = p_fcr_id
     AND p.id <> v_plan_id
     AND p.status = 'proposed';

  IF COALESCE(cardinality(v_superseded_ids), 0) > 0 THEN
    UPDATE gai.plans p
       SET status = 'superseded'
     WHERE p.id = ANY(v_superseded_ids);
  END IF;

  UPDATE gai.plans p
     SET status = 'proposed'
   WHERE p.id = v_plan_id;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'system',
    'gai_worker',
    'plan.proposed',
    'plan',
    v_plan_id::text,
    p_fcr_id,
    jsonb_build_object(
      'plan_id', v_plan_id,
      'version', v_version,
      'plan_sha256', p_plan_sha256,
      'intent_id', v_intent_id,
      'changes_count', v_idx,
      'superseded_plan_ids', to_jsonb(v_superseded_ids),
      'run_id', p_run_id
    )
  );

  plan_id := v_plan_id;
  version := v_version;
  plan_sha256 := p_plan_sha256;
  RETURN NEXT;
END;
$$;

REVOKE ALL ON FUNCTION gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid) TO gai_worker;

-- ---------------------------------------------------------------- gai.worker_fcr_changes_for_device
CREATE OR REPLACE FUNCTION gai.worker_fcr_changes_for_device(
  p_device_id bigint,
  p_since timestamptz,
  p_until timestamptz
) RETURNS TABLE(
  fcr_id bigint,
  fcr_number text,
  gcr_number text,
  gnoc_cr_number text,
  jira_key text,
  source_kind text,
  artifact_kind text,
  artifact_path text,
  plan_change_type text,
  plan_payload jsonb
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
DECLARE
  v_match_days integer;
BEGIN
  -- AUDIT-T3-8: anything but a whole number of days (0..3650) means the default, 14.
  SELECT CASE WHEN jsonb_typeof(s.value) = 'number' AND (s.value #>> '{}') ~ '^[0-9]{1,4}$'
              THEN LEAST((s.value #>> '{}')::integer, 3650) ELSE 14 END
    INTO v_match_days
    FROM gai.settings s
   WHERE s.key = 'netchange.plan_match_days';
  v_match_days := COALESCE(v_match_days, 14);

  RETURN QUERY
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'artifact'::text AS source_kind,
         a.kind AS artifact_kind,
         a.path AS artifact_path,
         NULL::text AS plan_change_type,
         NULL::jsonb AS plan_payload
    FROM gai.runs r
    JOIN gai.artifacts a ON a.run_id = r.id
    JOIN gai.fcrs f ON f.id = r.fcr_id
   WHERE r.device_id = p_device_id
     AND r.fcr_id IS NOT NULL
     AND a.kind IN ('config', 'rollback')
     AND r.started_at >= (p_since - interval '1 day')
     AND r.started_at <= p_until
     AND COALESCE(r.finished_at, r.started_at) >= p_since
     AND COALESCE(r.finished_at, r.started_at) <= p_until
  UNION ALL
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'plan_change'::text AS source_kind,
         NULL::text AS artifact_kind,
         NULL::text AS artifact_path,
         pc.change_type AS plan_change_type,
         pc.payload AS plan_payload
    FROM gai.plan_changes pc
    JOIN gai.plans p ON p.id = pc.plan_id
    JOIN gai.fcrs f ON f.id = p.fcr_id
   WHERE pc.device_id = p_device_id
     AND (
       (
         pc.change_type NOT IN ('switch_cli_block', 'route_cli_block')
         AND p.status NOT IN ('rejected', 'superseded')
         AND p.updated_at >= p_since
         AND p.updated_at <= p_until
       )
       OR
       (
         pc.change_type IN ('switch_cli_block', 'route_cli_block')
         AND p.status IN ('proposed', 'approved')
         AND p.updated_at >= (p_until - make_interval(days => v_match_days))
         AND p.updated_at <= p_until
       )
     );
END;
$$;

-- ---------------------------------------------------------------- l2-l3-state v2 (ios, iosxe, nxos)
DO $$
DECLARE
  v_spec RECORD;
  v_cur gai.show_command_sets%ROWTYPE;
  v_merged text[];
  v_added text[];
  v_cmd text;
  v_next_ver integer;
BEGIN
  FOR v_spec IN
    SELECT * FROM (
      VALUES
        ('ios', ARRAY[
          'show interfaces switchport',
          'show etherchannel summary',
          'show spanning-tree',
          'show standby brief',
          'show vrrp brief'
        ]),
        ('iosxe', ARRAY[
          'show interfaces switchport',
          'show etherchannel summary',
          'show spanning-tree',
          'show standby brief',
          'show vrrp brief'
        ]),
        ('nxos', ARRAY[
          'show interface switchport',
          'show port-channel summary',
          'show vpc',
          'show vpc brief',
          'show vpc consistency-parameters global',
          'show vpc consistency-parameters vlans',
          'show spanning-tree',
          'show hsrp all',
          'show vrrp',
          'show ip arp detail vrf all'
        ])
    ) AS t(platform, additions)
  LOOP
    SELECT * INTO v_cur
      FROM gai.show_command_sets cs
     WHERE cs.name = 'l2-l3-state'
       AND cs.platform = v_spec.platform
       AND cs.active = true
     FOR UPDATE;

    IF NOT FOUND THEN
      CONTINUE;
    END IF;

    v_merged := v_cur.commands;
    v_added := ARRAY[]::text[];

    FOREACH v_cmd IN ARRAY v_spec.additions
    LOOP
      IF NOT EXISTS (
        SELECT 1
          FROM unnest(v_cur.commands) AS existing
         WHERE lower(regexp_replace(btrim(existing, ' '), ' +', ' ', 'g')) = lower(v_cmd)
      ) THEN
        v_merged := array_append(v_merged, v_cmd);
        v_added := array_append(v_added, v_cmd);
      END IF;
    END LOOP;

    IF COALESCE(cardinality(v_added), 0) = 0 THEN
      CONTINUE;
    END IF;

    SELECT COALESCE(MAX(cs.version), 0) + 1 INTO v_next_ver
      FROM gai.show_command_sets cs
     WHERE cs.name = 'l2-l3-state'
       AND cs.platform = v_spec.platform;

    UPDATE gai.show_command_sets
       SET active = false
     WHERE id = v_cur.id;

    INSERT INTO gai.show_command_sets (
      name, platform, commands, created_by, version, active
    ) VALUES (
      'l2-l3-state', v_spec.platform, v_merged, 'migration-0023', v_next_ver, true
    );
  END LOOP;
END $$;

-- ---------------------------------------------------------------- Default settings
INSERT INTO gai.settings (key, value, description, updated_by) VALUES
  ('netstate.max_state_age_h', '4'::jsonb,
   'Maximum age in hours for stored network state before checks report unknown unless overridden.', 'migration-0023'),
  ('netchange.edge_port_max_macs', '5'::jsonb,
   'Maximum MAC addresses allowed on a port for it to be treated as an access edge port.', 'migration-0023'),
  ('netchange.plan_match_days', '14'::jsonb,
   'Number of days proposed/approved network plan changes remain drift-match candidates.', 'migration-0023'),
  ('netchange.l2.mode', '"off"'::jsonb,
   'Rollout mode for L2 path checking and switch planning (off | shadow | on).', 'migration-0023'),
  ('netchange.route.mode', '"off"'::jsonb,
   'Rollout mode for route path analysis and planning (off | shadow | on).', 'migration-0023')
ON CONFLICT (key) DO NOTHING;

-- ---------------------------------------------------------------- Least-privilege grants
GRANT SELECT ON gai.netstate_snapshots TO gai_api;
GRANT SELECT ON gai.topology_links TO gai_api;
GRANT SELECT ON gai.multichassis_pairs TO gai_api;
GRANT SELECT ON gai.topology_drift TO gai_api;
GRANT SELECT ON gai.network_check_results TO gai_api;

GRANT SELECT, INSERT ON gai.netstate_snapshots TO gai_worker;
GRANT SELECT, INSERT ON gai.topology_links TO gai_worker;
GRANT SELECT, INSERT ON gai.multichassis_pairs TO gai_worker;
GRANT SELECT ON gai.topology_drift TO gai_worker;
GRANT SELECT, INSERT ON gai.network_check_results TO gai_worker;

GRANT USAGE ON SEQUENCE gai.netstate_snapshots_id_seq TO gai_worker;
GRANT USAGE ON SEQUENCE gai.topology_links_id_seq TO gai_worker;
GRANT USAGE ON SEQUENCE gai.multichassis_pairs_id_seq TO gai_worker;
GRANT USAGE ON SEQUENCE gai.network_check_results_id_seq TO gai_worker;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM gai.plan_changes
     WHERE change_type IN ('switch_cli_block', 'route_cli_block')
  ) THEN
    RAISE EXCEPTION 'downgrade below 0023 refused: gai.plan_changes has switch_cli_block or '
      'route_cli_block rows. Remove them or restore a pre-upgrade backup instead.';
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE SELECT ON gai.network_check_results FROM gai_api;
    REVOKE SELECT ON gai.topology_drift FROM gai_api;
    REVOKE SELECT ON gai.multichassis_pairs FROM gai_api;
    REVOKE SELECT ON gai.topology_links FROM gai_api;
    REVOKE SELECT ON gai.netstate_snapshots FROM gai_api;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE USAGE ON SEQUENCE gai.network_check_results_id_seq FROM gai_worker;
    REVOKE USAGE ON SEQUENCE gai.multichassis_pairs_id_seq FROM gai_worker;
    REVOKE USAGE ON SEQUENCE gai.topology_links_id_seq FROM gai_worker;
    REVOKE USAGE ON SEQUENCE gai.netstate_snapshots_id_seq FROM gai_worker;
    REVOKE SELECT, INSERT ON gai.network_check_results FROM gai_worker;
    REVOKE SELECT ON gai.topology_drift FROM gai_worker;
    REVOKE SELECT, INSERT ON gai.multichassis_pairs FROM gai_worker;
    REVOKE SELECT, INSERT ON gai.topology_links FROM gai_worker;
    REVOKE SELECT, INSERT ON gai.netstate_snapshots FROM gai_worker;
    REVOKE EXECUTE ON FUNCTION gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid) FROM gai_worker;
  END IF;
END $$;

DELETE FROM gai.settings
 WHERE key IN (
   'netstate.max_state_age_h',
   'netchange.edge_port_max_macs',
   'netchange.plan_match_days',
   'netchange.l2.mode',
   'netchange.route.mode'
 )
 AND updated_by = 'migration-0023';

-- Reactivate previous l2-l3-state versions; deactivate (never delete) v2 when referenced.
DO $$
DECLARE
  v_v2 RECORD;
  v_prev_id bigint;
  v_referenced boolean;
BEGIN
  FOR v_v2 IN
    SELECT id, platform, version
      FROM gai.show_command_sets
     WHERE name = 'l2-l3-state'
       AND created_by = 'migration-0023'
     ORDER BY id DESC
  LOOP
    SELECT id INTO v_prev_id
      FROM gai.show_command_sets
     WHERE name = 'l2-l3-state'
       AND platform = v_v2.platform
       AND version < v_v2.version
     ORDER BY version DESC
     LIMIT 1;

    UPDATE gai.show_command_sets
       SET active = false
     WHERE id = v_v2.id;

    -- AUDIT-T3-4: an admin's newer active version stays; v1 comes back only if none is active.
    IF v_prev_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM gai.show_command_sets
          WHERE name = 'l2-l3-state' AND platform = v_v2.platform AND active) THEN
      UPDATE gai.show_command_sets
         SET active = true
       WHERE id = v_prev_id;
    END IF;

    v_referenced :=
      EXISTS (SELECT 1 FROM gai.show_outputs so WHERE so.command_set_id = v_v2.id)
      OR EXISTS (SELECT 1 FROM gai.backup_schedules bs WHERE bs.command_set_id = v_v2.id)
      OR EXISTS (SELECT 1 FROM gai.backup_jobs bj WHERE bj.command_set_id = v_v2.id);

    IF NOT v_referenced THEN
      DELETE FROM gai.show_command_sets WHERE id = v_v2.id;
    END IF;
  END LOOP;
END $$;

-- Restore migration 0015 body of gai.worker_fcr_changes_for_device.
CREATE OR REPLACE FUNCTION gai.worker_fcr_changes_for_device(
  p_device_id bigint,
  p_since timestamptz,
  p_until timestamptz
) RETURNS TABLE(
  fcr_id bigint,
  fcr_number text,
  gcr_number text,
  gnoc_cr_number text,
  jira_key text,
  source_kind text,
  artifact_kind text,
  artifact_path text,
  plan_change_type text,
  plan_payload jsonb
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, gai
AS $$
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'artifact'::text AS source_kind,
         a.kind AS artifact_kind,
         a.path AS artifact_path,
         NULL::text AS plan_change_type,
         NULL::jsonb AS plan_payload
    FROM gai.runs r
    JOIN gai.artifacts a ON a.run_id = r.id
    JOIN gai.fcrs f ON f.id = r.fcr_id
   WHERE r.device_id = p_device_id
     AND r.fcr_id IS NOT NULL
     AND a.kind IN ('config', 'rollback')
     AND r.started_at >= (p_since - interval '1 day')
     AND r.started_at <= p_until
     AND COALESCE(r.finished_at, r.started_at) >= p_since
     AND COALESCE(r.finished_at, r.started_at) <= p_until
  UNION ALL
  SELECT f.id AS fcr_id,
         f.fcr_number,
         f.gcr_number,
         f.gnoc_cr_number,
         f.jira_key,
         'plan_change'::text AS source_kind,
         NULL::text AS artifact_kind,
         NULL::text AS artifact_path,
         pc.change_type AS plan_change_type,
         pc.payload AS plan_payload
    FROM gai.plan_changes pc
    JOIN gai.plans p ON p.id = pc.plan_id
    JOIN gai.fcrs f ON f.id = p.fcr_id
   WHERE pc.device_id = p_device_id
     AND p.status NOT IN ('rejected', 'superseded')
     AND p.updated_at >= p_since
     AND p.updated_at <= p_until;
$$;

DROP FUNCTION IF EXISTS gai.worker_write_plan(bigint, jsonb, text, jsonb, uuid);

DROP TRIGGER IF EXISTS change_items_plan_freeze ON gai.change_items;
DROP FUNCTION IF EXISTS gai.guard_change_items_plan_freeze();

DROP TRIGGER IF EXISTS plan_changes_network_items ON gai.plan_changes;
DROP FUNCTION IF EXISTS gai.guard_plan_changes_network_items();

ALTER TABLE gai.plan_changes
  DROP CONSTRAINT plan_changes_change_type_check,
  ADD CONSTRAINT plan_changes_change_type_check CHECK (change_type IN (
    'create_network_object', 'create_network_group', 'edit_network_group',
    'create_service_object', 'create_service_group', 'edit_service_group',
    'create_access_rule', 'edit_access_rule',
    'create_nat_rule', 'edit_nat_rule',
    'asa_cli_block', 'deploy'
  ));

DROP TRIGGER IF EXISTS network_check_results_no_truncate ON gai.network_check_results;
DROP TRIGGER IF EXISTS network_check_results_no_update ON gai.network_check_results;
DROP FUNCTION IF EXISTS gai.guard_network_check_results_immutable();
DROP TRIGGER IF EXISTS network_check_results_insert_guard ON gai.network_check_results;
DROP FUNCTION IF EXISTS gai.guard_network_check_results_insert();
DROP TABLE IF EXISTS gai.network_check_results;

DROP VIEW IF EXISTS gai.topology_drift;
DROP TABLE IF EXISTS gai.multichassis_pairs;
DROP TABLE IF EXISTS gai.topology_links;
DROP TABLE IF EXISTS gai.netstate_snapshots;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
