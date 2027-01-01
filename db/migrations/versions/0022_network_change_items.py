"""WP-22 T2: network change items table, intake source extensions, and SECURITY DEFINER API helpers.

Adds ``gai.change_items`` for switch and router change rows, extends ``gai.fcrs.source`` with
``portal_form`` and ``excel_upload`` (plus ``fcrs_excel_upload_refs_chk``), adds the edit-reset
trigger on ``kind``/``params`` changes, and provides five ``SECURITY DEFINER`` API helpers with
optimistic locking (``ERRCODE = 'GA409'`` on ``row_version`` mismatch) and hash-chained
``audit_log`` entries with ``before`` and ``after`` snapshots.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-31
"""
from __future__ import annotations

from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    RAISE EXCEPTION
      'Database role "gai_worker" does not exist. Run install.sh (or db/ensure_gai_worker_role.sql) '
      'before applying migration 0022.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    RAISE EXCEPTION
      'Database role "gai_api" does not exist. Run install.sh (or db/ensure_gai_api_role.sql) '
      'before applying migration 0022.';
  END IF;
END $$;

-- AUDIT-T2-3: blank means blank in any script (NBSP, em space, zero-width, ideographic, \v, \f).
CREATE OR REPLACE FUNCTION gai.trim_blank(p text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $f$
  SELECT regexp_replace(
    regexp_replace(p, '^[\s\u00a0\u1680\u2000-\u200d\u2028\u2029\u202f\u205f\u2060\u3000\ufeff]+', ''),
    '[\s\u00a0\u1680\u2000-\u200d\u2028\u2029\u202f\u205f\u2060\u3000\ufeff]+$', '')
$f$;

-- ---------------------------------------------------------------- Extend gai.fcrs intake sources
ALTER TABLE gai.fcrs
  DROP CONSTRAINT fcrs_source_chk,
  ADD CONSTRAINT fcrs_source_chk
    CHECK (source IN ('word_upload', 'inbox', 'jira', 'portal_form', 'excel_upload')),
  ADD CONSTRAINT fcrs_excel_upload_refs_chk
    CHECK (
      legacy OR source <> 'excel_upload'
      OR (
        sd_ticket IS NOT NULL AND gai.trim_blank(sd_ticket) <> ''
        AND email_subject IS NOT NULL AND gai.trim_blank(email_subject) <> ''
      )
    );

-- ---------------------------------------------------------------- gai.change_items
CREATE TABLE gai.change_items (
  id                    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id                bigint NOT NULL REFERENCES gai.fcrs(id) ON DELETE CASCADE,
  item_no               integer NOT NULL CHECK (item_no >= 1),
  kind                  text CHECK (
                          kind IN (
                            'vlan_create', 'vlan_remove',
                            'trunk_vlan_add', 'trunk_vlan_remove',
                            'port_mode_set',
                            'static_route_add', 'static_route_remove'
                          )
                        ),
  params                jsonb NOT NULL DEFAULT '{}'::jsonb
                          CHECK (jsonb_typeof(params) = 'object'),
  params_schema_version text NOT NULL DEFAULT '1',
  source                text NOT NULL CHECK (
                          source IN (
                            'portal_form', 'word_table', 'excel_table',
                            'jira', 'email_agent', 'path_suggestion'
                          )
                        ),
  source_ref            jsonb NOT NULL DEFAULT '{}'::jsonb
                          CHECK (jsonb_typeof(source_ref) = 'object'),
  status                text NOT NULL DEFAULT 'unconfirmed' CHECK (
                          status IN ('unconfirmed', 'confirmed', 'not_understood', 'error', 'withdrawn')
                        ),
  raw_cells             jsonb,
  error                 text,
  uplink_reviewed       boolean NOT NULL DEFAULT false,
  uplink_review_reason  text,
  confirmed_by          text,
  confirmed_at          timestamptz,
  row_version           integer NOT NULL DEFAULT 1 CHECK (row_version >= 1),
  created_by            text NOT NULL CHECK (gai.trim_blank(created_by) <> ''),
  created_at            timestamptz NOT NULL DEFAULT now(),
  updated_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (fcr_id, item_no),
  -- AUDIT-T2-5: bounded sizes; every byte is also copied into the append-only audit log.
  CONSTRAINT change_items_sizes_chk CHECK (
    octet_length(params::text) <= 65536
    AND octet_length(source_ref::text) <= 16384
    AND (raw_cells IS NULL OR octet_length(raw_cells::text) <= 65536)
    AND (error IS NULL OR length(error) <= 4000)
    AND length(created_by) <= 255
    AND (confirmed_by IS NULL OR length(confirmed_by) <= 255)
    AND (uplink_review_reason IS NULL OR length(uplink_review_reason) <= 2000)
    AND length(params_schema_version) <= 16
  ),
  CONSTRAINT change_items_kind_req_chk CHECK (
    kind IS NOT NULL OR status IN ('not_understood', 'error')
  ),
  CONSTRAINT change_items_uplink_review_reason_chk CHECK (
    NOT uplink_reviewed
    OR (uplink_review_reason IS NOT NULL AND gai.trim_blank(uplink_review_reason) <> '')
  ),
  CONSTRAINT change_items_confirmed_meta_chk CHECK (
    status <> 'confirmed'
    OR (
      confirmed_by IS NOT NULL AND gai.trim_blank(confirmed_by) <> ''
      AND confirmed_at IS NOT NULL
    )
  )
);

CREATE INDEX change_items_fcr_status_idx
  ON gai.change_items(fcr_id, status);

CREATE OR REPLACE FUNCTION gai.guard_change_items_edit_reset() RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.kind IS DISTINCT FROM OLD.kind OR NEW.params IS DISTINCT FROM OLD.params
     OR NEW.params_schema_version IS DISTINCT FROM OLD.params_schema_version THEN
    NEW.status := 'unconfirmed';
    NEW.confirmed_by := NULL;
    NEW.confirmed_at := NULL;
    NEW.uplink_reviewed := false;
    NEW.uplink_review_reason := NULL;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER change_items_edit_reset
  BEFORE UPDATE ON gai.change_items
  FOR EACH ROW EXECUTE FUNCTION gai.guard_change_items_edit_reset();

CREATE TRIGGER change_items_touch
  BEFORE UPDATE ON gai.change_items
  FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();

-- ---------------------------------------------------------------- SECURITY DEFINER API functions
CREATE OR REPLACE FUNCTION gai.api_add_change_items(
  p_fcr_id bigint,
  p_items jsonb,
  p_actor text
) RETURNS TABLE(id bigint, item_no integer, row_version integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_actor text;
  v_item jsonb;
  v_kind text;
  v_params jsonb;
  v_schema_ver text;
  v_source text;
  v_source_ref jsonb;
  v_status text;
  v_raw_cells jsonb;
  v_error text;
  v_next_item_no integer;
  v_new gai.change_items%ROWTYPE;
  v_after jsonb := '[]'::jsonb;
BEGIN
  v_actor := NULLIF(gai.trim_blank(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF p_fcr_id IS NULL THEN
    RAISE EXCEPTION 'fcr_id must not be null';
  END IF;

  PERFORM 1 FROM gai.fcrs f WHERE f.id = p_fcr_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fcr % does not exist', p_fcr_id;
  END IF;

  IF p_items IS NULL OR jsonb_typeof(p_items) <> 'array' OR jsonb_array_length(p_items) = 0 THEN
    RAISE EXCEPTION 'items must be a non-empty JSON array';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('gai.change_items.fcr:' || p_fcr_id::text, 0));

  SELECT COALESCE(MAX(ci.item_no), 0) + 1 INTO v_next_item_no
    FROM gai.change_items ci
   WHERE ci.fcr_id = p_fcr_id;

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_items)
  LOOP
    IF jsonb_typeof(v_item) <> 'object' THEN
      RAISE EXCEPTION 'each change item must be a JSON object';
    END IF;

    IF v_item ? 'status' AND v_item->>'status' IS NOT NULL THEN
      v_status := btrim(v_item->>'status');
    ELSE
      v_status := 'unconfirmed';
    END IF;
    IF v_status NOT IN ('unconfirmed', 'not_understood', 'error') THEN
      RAISE EXCEPTION 'new change items cannot start in status %', v_status;
    END IF;

    v_kind := NULLIF(btrim(COALESCE(v_item->>'kind', '')), '');
    IF v_kind IS NULL THEN
      IF v_status NOT IN ('not_understood', 'error') THEN
        RAISE EXCEPTION 'change item kind is required for status %', v_status;
      END IF;
    ELSIF v_kind NOT IN (
      'vlan_create', 'vlan_remove',
      'trunk_vlan_add', 'trunk_vlan_remove',
      'port_mode_set',
      'static_route_add', 'static_route_remove'
    ) THEN
      RAISE EXCEPTION 'invalid change item kind: %', v_item->>'kind';
    END IF;

    IF v_item ? 'params' AND v_item->'params' <> 'null'::jsonb THEN
      IF jsonb_typeof(v_item->'params') <> 'object' THEN
        RAISE EXCEPTION 'change item params must be a JSON object';
      END IF;
      v_params := v_item->'params';
    ELSE
      v_params := '{}'::jsonb;
    END IF;

    v_schema_ver := COALESCE(NULLIF(btrim(COALESCE(v_item->>'params_schema_version', '')), ''), '1');

    IF v_item ? 'source' AND v_item->>'source' IS NOT NULL THEN
      v_source := NULLIF(btrim(v_item->>'source'), '');
    ELSE
      v_source := 'portal_form';
    END IF;
    IF v_source IS NULL OR v_source NOT IN (
      'portal_form', 'word_table', 'excel_table',
      'jira', 'email_agent', 'path_suggestion'
    ) THEN
      RAISE EXCEPTION 'invalid change item source: %', v_item->>'source';
    END IF;

    IF v_item ? 'source_ref' AND v_item->'source_ref' <> 'null'::jsonb THEN
      IF jsonb_typeof(v_item->'source_ref') <> 'object' THEN
        RAISE EXCEPTION 'change item source_ref must be a JSON object';
      END IF;
      v_source_ref := v_item->'source_ref';
    ELSE
      v_source_ref := '{}'::jsonb;
    END IF;

    IF v_item ? 'raw_cells' AND v_item->'raw_cells' <> 'null'::jsonb THEN
      v_raw_cells := v_item->'raw_cells';
    ELSE
      v_raw_cells := NULL;
    END IF;

    v_error := v_item->>'error';

    INSERT INTO gai.change_items (
      fcr_id, item_no, kind, params, params_schema_version,
      source, source_ref, status, raw_cells, error, created_by
    ) VALUES (
      p_fcr_id, v_next_item_no, v_kind, v_params, v_schema_ver,
      v_source, v_source_ref, v_status, v_raw_cells, v_error, v_actor
    )
    RETURNING * INTO v_new;

    v_after := v_after || jsonb_build_array(to_jsonb(v_new));
    v_next_item_no := v_next_item_no + 1;

    id := v_new.id;
    item_no := v_new.item_no;
    row_version := v_new.row_version;
    RETURN NEXT;
  END LOOP;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'change_items.added',
    'fcr',
    p_fcr_id::text,
    p_fcr_id,
    jsonb_build_object('before', NULL, 'after', v_after)
  );
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_update_change_item(
  p_id bigint,
  p_expected_row_version integer,
  p_kind text DEFAULT NULL,
  p_params jsonb DEFAULT NULL,
  p_actor text DEFAULT NULL,
  p_params_schema_version text DEFAULT NULL,
  p_error text DEFAULT NULL
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_actor text;
  v_old gai.change_items%ROWTYPE;
  v_new gai.change_items%ROWTYPE;
  v_kind text;
  v_params jsonb;
  v_schema_ver text;
  v_error text;
BEGIN
  v_actor := NULLIF(gai.trim_blank(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF p_id IS NULL THEN
    RAISE EXCEPTION 'change_item id must not be null';
  END IF;

  SELECT * INTO v_old FROM gai.change_items WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'change_item % does not exist', p_id;
  END IF;
  IF v_old.status = 'withdrawn' THEN
    RAISE EXCEPTION 'change_item % is withdrawn and cannot be updated', p_id;
  END IF;
  IF v_old.row_version IS DISTINCT FROM p_expected_row_version THEN
    RAISE EXCEPTION 'row_version_conflict: change_item % expected row_version %, actual %',
      v_old.id, p_expected_row_version, v_old.row_version
      USING ERRCODE = 'GA409';
  END IF;

  IF p_kind IS NULL THEN
    v_kind := v_old.kind;
  ELSE
    v_kind := NULLIF(btrim(p_kind), '');
    IF v_kind IS NULL OR v_kind NOT IN (
      'vlan_create', 'vlan_remove',
      'trunk_vlan_add', 'trunk_vlan_remove',
      'port_mode_set',
      'static_route_add', 'static_route_remove'
    ) THEN
      RAISE EXCEPTION 'invalid change item kind: %', p_kind;
    END IF;
  END IF;

  IF v_kind IS NULL AND (p_params IS NOT NULL OR p_params_schema_version IS NOT NULL) THEN
    RAISE EXCEPTION 'change item % has no kind yet: choose a kind before editing its parameters', v_old.id;
  END IF;

  IF p_params IS NULL THEN
    v_params := v_old.params;
  ELSE
    IF jsonb_typeof(p_params) <> 'object' THEN
      RAISE EXCEPTION 'change item params must be a JSON object';
    END IF;
    v_params := p_params;
  END IF;

  v_schema_ver := COALESCE(
    NULLIF(btrim(COALESCE(p_params_schema_version, '')), ''),
    v_old.params_schema_version
  );
  v_error := CASE
    WHEN p_error IS NOT NULL THEN p_error
    WHEN v_kind IS DISTINCT FROM v_old.kind OR v_params IS DISTINCT FROM v_old.params THEN NULL
    ELSE v_old.error
  END;

  UPDATE gai.change_items
     SET kind = v_kind,
         params = v_params,
         params_schema_version = v_schema_ver,
         error = v_error,
         row_version = v_old.row_version + 1
   WHERE id = p_id
   RETURNING * INTO v_new;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'change_item.updated',
    'change_item',
    p_id::text,
    v_old.fcr_id,
    jsonb_build_object('before', to_jsonb(v_old), 'after', to_jsonb(v_new))
  );

  RETURN v_new.row_version;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_withdraw_change_item(
  p_id bigint,
  p_expected_row_version integer,
  p_actor text
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_actor text;
  v_old gai.change_items%ROWTYPE;
  v_new gai.change_items%ROWTYPE;
BEGIN
  v_actor := NULLIF(gai.trim_blank(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF p_id IS NULL THEN
    RAISE EXCEPTION 'change_item id must not be null';
  END IF;

  SELECT * INTO v_old FROM gai.change_items WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'change_item % does not exist', p_id;
  END IF;
  IF v_old.status = 'withdrawn' THEN
    RAISE EXCEPTION 'change_item % is already withdrawn', p_id;
  END IF;
  IF v_old.row_version IS DISTINCT FROM p_expected_row_version THEN
    RAISE EXCEPTION 'row_version_conflict: change_item % expected row_version %, actual %',
      v_old.id, p_expected_row_version, v_old.row_version
      USING ERRCODE = 'GA409';
  END IF;

  UPDATE gai.change_items
     SET status = 'withdrawn',
         confirmed_by = NULL,
         confirmed_at = NULL,
         uplink_reviewed = false,
         uplink_review_reason = NULL,
         row_version = v_old.row_version + 1
   WHERE id = p_id
   RETURNING * INTO v_new;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'change_item.withdrawn',
    'change_item',
    p_id::text,
    v_old.fcr_id,
    jsonb_build_object('before', to_jsonb(v_old), 'after', to_jsonb(v_new))
  );

  RETURN v_new.row_version;
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_confirm_change_items(
  p_fcr_id bigint,
  p_items jsonb,
  p_actor text
) RETURNS TABLE(id bigint, row_version integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_actor text;
  v_now timestamptz := now();
  v_req RECORD;
  v_item_id bigint;
  v_expected_ver integer;
  v_old gai.change_items%ROWTYPE;
  v_new gai.change_items%ROWTYPE;
  v_seen_ids bigint[] := ARRAY[]::bigint[];
  v_before jsonb := '[]'::jsonb;
  v_after jsonb := '[]'::jsonb;
BEGIN
  v_actor := NULLIF(gai.trim_blank(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  IF p_fcr_id IS NULL THEN
    RAISE EXCEPTION 'fcr_id must not be null';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM gai.fcrs f WHERE f.id = p_fcr_id) THEN
    RAISE EXCEPTION 'fcr % does not exist', p_fcr_id;
  END IF;
  IF p_items IS NULL OR jsonb_typeof(p_items) <> 'array' OR jsonb_array_length(p_items) = 0 THEN
    RAISE EXCEPTION 'items must be a non-empty JSON array';
  END IF;

  -- Lock and update in deterministic id ASC order to prevent deadlocks across concurrent confirmations.
  FOR v_req IN
    SELECT elem
      FROM jsonb_array_elements(p_items) AS elem
     ORDER BY CASE
                WHEN jsonb_typeof(elem) = 'object' AND (elem->>'id') ~ '^[0-9]+$'
                THEN (elem->>'id')::bigint
                ELSE NULL
              END ASC NULLS FIRST
  LOOP
    IF jsonb_typeof(v_req.elem) <> 'object'
       OR NOT (v_req.elem ? 'id')
       OR NOT (v_req.elem ? 'expected_row_version')
       OR COALESCE(v_req.elem->>'id', '') !~ '^[0-9]+$'
       OR COALESCE(v_req.elem->>'expected_row_version', '') !~ '^[0-9]+$' THEN
      RAISE EXCEPTION 'each confirm entry must be an object with integer id and expected_row_version';
    END IF;

    v_item_id := (v_req.elem->>'id')::bigint;
    v_expected_ver := (v_req.elem->>'expected_row_version')::integer;
    IF v_item_id = ANY(v_seen_ids) THEN
      RAISE EXCEPTION 'duplicate change_item id % in confirm batch', v_item_id;
    END IF;

    SELECT * INTO v_old FROM gai.change_items ci WHERE ci.id = v_item_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'change_item % does not exist', v_item_id;
    END IF;
    IF v_old.fcr_id <> p_fcr_id THEN
      RAISE EXCEPTION 'change_item % does not belong to fcr %', v_item_id, p_fcr_id;
    END IF;
    IF v_old.status <> 'unconfirmed' THEN
      RAISE EXCEPTION 'change_item % has status %; only unconfirmed items can be confirmed',
        v_item_id, v_old.status;
    END IF;
    IF v_old.row_version IS DISTINCT FROM v_expected_ver THEN
      RAISE EXCEPTION 'row_version_conflict: change_item % expected row_version %, actual %',
        v_old.id, v_expected_ver, v_old.row_version
        USING ERRCODE = 'GA409';
    END IF;

    UPDATE gai.change_items ci
       SET status = 'confirmed',
           confirmed_by = v_actor,
           confirmed_at = v_now,
           row_version = v_old.row_version + 1
     WHERE ci.id = v_old.id
     RETURNING * INTO v_new;

    v_seen_ids := array_append(v_seen_ids, v_new.id);
    v_before := v_before || jsonb_build_array(to_jsonb(v_old));
    v_after := v_after || jsonb_build_array(to_jsonb(v_new));

    id := v_new.id;
    row_version := v_new.row_version;
    RETURN NEXT;
  END LOOP;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'change_items.confirmed',
    'fcr',
    p_fcr_id::text,
    p_fcr_id,
    jsonb_build_object('before', v_before, 'after', v_after)
  );
END;
$$;

CREATE OR REPLACE FUNCTION gai.api_mark_uplink_reviewed(
  p_id bigint,
  p_expected_row_version integer,
  p_reason text,
  p_actor text
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_actor text;
  v_reason text;
  v_old gai.change_items%ROWTYPE;
  v_new gai.change_items%ROWTYPE;
BEGIN
  v_actor := NULLIF(gai.trim_blank(COALESCE(p_actor, '')), '');
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'actor must not be empty';
  END IF;
  v_reason := NULLIF(gai.trim_blank(COALESCE(p_reason, '')), '');
  IF v_reason IS NULL THEN
    RAISE EXCEPTION 'uplink review reason must not be empty';
  END IF;
  IF p_id IS NULL THEN
    RAISE EXCEPTION 'change_item id must not be null';
  END IF;

  SELECT * INTO v_old FROM gai.change_items WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'change_item % does not exist', p_id;
  END IF;
  IF v_old.status NOT IN ('unconfirmed', 'confirmed') THEN
    RAISE EXCEPTION 'change_item % has status % and cannot be marked uplink_reviewed', p_id, v_old.status;
  END IF;
  IF v_old.row_version IS DISTINCT FROM p_expected_row_version THEN
    RAISE EXCEPTION 'row_version_conflict: change_item % expected row_version %, actual %',
      v_old.id, p_expected_row_version, v_old.row_version
      USING ERRCODE = 'GA409';
  END IF;

  UPDATE gai.change_items
     SET uplink_reviewed = true,
         uplink_review_reason = v_reason,
         row_version = v_old.row_version + 1
   WHERE id = p_id
   RETURNING * INTO v_new;

  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES (
    'user',
    v_actor,
    'change_item.uplink_reviewed',
    'change_item',
    p_id::text,
    v_old.fcr_id,
    jsonb_build_object('before', to_jsonb(v_old), 'after', to_jsonb(v_new))
  );

  RETURN v_new.row_version;
END;
$$;

-- AUDIT-T2-1/T2-2: direct gai_worker writes. The trigger runs as the caller, so current_user is
-- gai_worker for the worker's own statements and the function owner inside the api_* functions.
CREATE OR REPLACE FUNCTION gai.audit_worker_change_item(
  p_id bigint, p_fcr_id bigint, p_before jsonb, p_after jsonb
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
BEGIN
  INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail)
  VALUES ('system', 'gai_worker', 'change_item.worker_updated', 'change_item', p_id::text, p_fcr_id,
          jsonb_build_object('before', p_before, 'after', p_after));
END;
$$;
REVOKE ALL ON FUNCTION gai.audit_worker_change_item(bigint, bigint, jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.audit_worker_change_item(bigint, bigint, jsonb, jsonb) TO gai_worker;

CREATE OR REPLACE FUNCTION gai.guard_change_items_worker_writes() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, gai, public
AS $$
BEGIN
  IF current_user <> 'gai_worker' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status NOT IN ('unconfirmed', 'not_understood', 'error') THEN
      RAISE EXCEPTION 'the worker may only add unconfirmed, not_understood or error items (got %)', NEW.status
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status NOT IN ('unconfirmed', 'not_understood', 'error')
     OR NEW.status NOT IN ('unconfirmed', 'not_understood', 'error') THEN
    RAISE EXCEPTION 'the worker may not change a % item to %: only a person confirms or withdraws',
      OLD.status, NEW.status
      USING ERRCODE = '42501';
  END IF;
  NEW.row_version := OLD.row_version + 1;
  PERFORM gai.audit_worker_change_item(
    OLD.id, OLD.fcr_id,
    jsonb_build_object('status', OLD.status, 'error', OLD.error),
    jsonb_build_object('status', NEW.status, 'error', NEW.error)
  );
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION gai.guard_change_items_worker_writes() FROM PUBLIC;

CREATE TRIGGER change_items_worker_writes
  BEFORE INSERT OR UPDATE ON gai.change_items
  FOR EACH ROW EXECUTE FUNCTION gai.guard_change_items_worker_writes();

-- ---------------------------------------------------------------- Least-privilege grants
GRANT SELECT ON gai.change_items TO gai_api;

GRANT SELECT ON gai.change_items TO gai_worker;
-- AUDIT-T2-1: no confirmation, review or version columns for the worker.
GRANT INSERT (fcr_id, item_no, kind, params, params_schema_version, source, source_ref, status,
              raw_cells, error, created_by) ON gai.change_items TO gai_worker;
GRANT UPDATE (status, error) ON gai.change_items TO gai_worker;
GRANT USAGE ON SEQUENCE gai.change_items_id_seq TO gai_worker;

REVOKE ALL ON FUNCTION gai.api_add_change_items(bigint, jsonb, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_update_change_item(
  bigint, integer, text, jsonb, text, text, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_withdraw_change_item(bigint, integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_confirm_change_items(bigint, jsonb, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION gai.api_mark_uplink_reviewed(bigint, integer, text, text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION gai.api_add_change_items(bigint, jsonb, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_update_change_item(
  bigint, integer, text, jsonb, text, text, text
) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_withdraw_change_item(bigint, integer, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_confirm_change_items(bigint, jsonb, text) TO gai_api;
GRANT EXECUTE ON FUNCTION gai.api_mark_uplink_reviewed(bigint, integer, text, text) TO gai_api;
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM gai.fcrs WHERE source IN ('portal_form', 'excel_upload')) THEN
    RAISE EXCEPTION 'downgrade below 0022 refused: gai.fcrs has rows with source '
      'portal_form or excel_upload. Restore a pre-upgrade backup instead.';
  END IF;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_api') THEN
    REVOKE EXECUTE ON FUNCTION gai.api_mark_uplink_reviewed(bigint, integer, text, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_confirm_change_items(bigint, jsonb, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_withdraw_change_item(bigint, integer, text) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_update_change_item(
      bigint, integer, text, jsonb, text, text, text
    ) FROM gai_api;
    REVOKE EXECUTE ON FUNCTION gai.api_add_change_items(bigint, jsonb, text) FROM gai_api;
    REVOKE SELECT ON gai.change_items FROM gai_api;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE USAGE ON SEQUENCE gai.change_items_id_seq FROM gai_worker;
    REVOKE UPDATE (status, error) ON gai.change_items FROM gai_worker;
    REVOKE INSERT (fcr_id, item_no, kind, params, params_schema_version, source, source_ref, status,
                   raw_cells, error, created_by) ON gai.change_items FROM gai_worker;
    REVOKE SELECT ON gai.change_items FROM gai_worker;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.api_mark_uplink_reviewed(bigint, integer, text, text);
DROP FUNCTION IF EXISTS gai.api_confirm_change_items(bigint, jsonb, text);
DROP FUNCTION IF EXISTS gai.api_withdraw_change_item(bigint, integer, text);
DROP FUNCTION IF EXISTS gai.api_update_change_item(
  bigint, integer, text, jsonb, text, text, text
);
DROP FUNCTION IF EXISTS gai.api_add_change_items(bigint, jsonb, text);

DROP TRIGGER IF EXISTS change_items_worker_writes ON gai.change_items;
DROP FUNCTION IF EXISTS gai.guard_change_items_worker_writes();
DROP FUNCTION IF EXISTS gai.audit_worker_change_item(bigint, bigint, jsonb, jsonb);
DROP TRIGGER IF EXISTS change_items_touch ON gai.change_items;
DROP TRIGGER IF EXISTS change_items_edit_reset ON gai.change_items;
DROP FUNCTION IF EXISTS gai.guard_change_items_edit_reset();

DROP INDEX IF EXISTS gai.change_items_fcr_status_idx;
DROP TABLE IF EXISTS gai.change_items;

ALTER TABLE gai.fcrs
  DROP CONSTRAINT IF EXISTS fcrs_excel_upload_refs_chk,
  DROP CONSTRAINT fcrs_source_chk,
  ADD CONSTRAINT fcrs_source_chk CHECK (source IN ('word_upload', 'inbox', 'jira'));

DROP FUNCTION IF EXISTS gai.trim_blank(text);
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
