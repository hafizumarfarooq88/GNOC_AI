"""WP-22 T5 audit fix: idempotent change-table import & gai_worker import helper.

Adds ``gai.worker_import_change_items(p_fcr_id, p_items, p_file_sha256)`` (SECURITY DEFINER,
granted to ``gai_worker`` only) and updates ``gai.api_add_change_items`` (still granted to
``gai_api`` only) so re-importing the same file SHA-256 into the same FCR is idempotent and
never appends duplicate rows.

Revision ID: 0025
Revises: 0024
Create Date: 2027-01-01
"""
from __future__ import annotations

from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
CREATE OR REPLACE FUNCTION gai.worker_import_change_items(
  p_fcr_id bigint,
  p_items jsonb,
  p_file_sha256 text
) RETURNS TABLE(id bigint, item_no integer, row_version integer)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, gai, public
AS $$
DECLARE
  v_sha256 text;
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
  IF p_fcr_id IS NULL THEN
    RAISE EXCEPTION 'fcr_id must not be null';
  END IF;
  v_sha256 := NULLIF(gai.trim_blank(COALESCE(p_file_sha256, '')), '');
  IF v_sha256 IS NULL OR length(v_sha256) > 128 THEN
    RAISE EXCEPTION 'file_sha256 must be a non-empty hash (<= 128 chars)';
  END IF;

  PERFORM 1 FROM gai.fcrs f WHERE f.id = p_fcr_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fcr % does not exist', p_fcr_id;
  END IF;

  IF p_items IS NULL OR jsonb_typeof(p_items) <> 'array' OR jsonb_array_length(p_items) = 0 THEN
    RAISE EXCEPTION 'items must be a non-empty JSON array';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('gai.change_items.fcr:' || p_fcr_id::text, 0));

  -- Idempotent: if rows from this exact file SHA-256 already exist for this FCR, return them.
  IF EXISTS (
    SELECT 1
      FROM gai.change_items ci
     WHERE ci.fcr_id = p_fcr_id
       AND ci.source_ref->>'file_sha256' = v_sha256
  ) THEN
    RETURN QUERY
    SELECT ci.id, ci.item_no, ci.row_version
      FROM gai.change_items ci
     WHERE ci.fcr_id = p_fcr_id
       AND ci.source_ref->>'file_sha256' = v_sha256
     ORDER BY ci.item_no;
    RETURN;
  END IF;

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
      v_source := 'excel_table';
    END IF;
    IF v_source IS NULL OR v_source NOT IN ('word_table', 'excel_table') THEN
      RAISE EXCEPTION 'invalid worker import change item source: %', v_item->>'source';
    END IF;

    IF v_item ? 'source_ref' AND v_item->'source_ref' <> 'null'::jsonb THEN
      IF jsonb_typeof(v_item->'source_ref') <> 'object' THEN
        RAISE EXCEPTION 'change item source_ref must be a JSON object';
      END IF;
      v_source_ref := v_item->'source_ref' || jsonb_build_object('file_sha256', v_sha256);
    ELSE
      v_source_ref := jsonb_build_object('file_sha256', v_sha256);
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
      v_source, v_source_ref, v_status, v_raw_cells, v_error, 'gai_worker'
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
    'system',
    'gai_worker',
    'change_items.imported',
    'fcr',
    p_fcr_id::text,
    p_fcr_id,
    jsonb_build_object('before', NULL, 'after', v_after)
  );
END;
$$;

REVOKE ALL ON FUNCTION gai.worker_import_change_items(bigint, jsonb, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION gai.worker_import_change_items(bigint, jsonb, text) TO gai_worker;

-- Make gai.api_add_change_items idempotent for table imports keyed on source_ref.file_sha256.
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
  v_batch_sha text;
  v_item_sha text;
  v_all_table_same_sha boolean := true;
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

  FOR v_item IN SELECT value FROM jsonb_array_elements(p_items)
  LOOP
    IF jsonb_typeof(v_item) <> 'object' THEN
      v_all_table_same_sha := false;
      EXIT;
    END IF;
    v_source := NULLIF(btrim(COALESCE(v_item->>'source', '')), '');
    v_item_sha := NULLIF(btrim(COALESCE(v_item->'source_ref'->>'file_sha256', '')), '');
    IF v_source NOT IN ('word_table', 'excel_table') OR v_item_sha IS NULL THEN
      v_all_table_same_sha := false;
      EXIT;
    END IF;
    IF v_batch_sha IS NULL THEN
      v_batch_sha := v_item_sha;
    ELSIF v_batch_sha <> v_item_sha THEN
      v_all_table_same_sha := false;
      EXIT;
    END IF;
  END LOOP;

  IF v_all_table_same_sha AND v_batch_sha IS NOT NULL AND EXISTS (
    SELECT 1
      FROM gai.change_items ci
     WHERE ci.fcr_id = p_fcr_id
       AND ci.source_ref->>'file_sha256' = v_batch_sha
  ) THEN
    RETURN QUERY
    SELECT ci.id, ci.item_no, ci.row_version
      FROM gai.change_items ci
     WHERE ci.fcr_id = p_fcr_id
       AND ci.source_ref->>'file_sha256' = v_batch_sha
     ORDER BY ci.item_no;
    RETURN;
  END IF;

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
"""

DOWNGRADE_SQL = r"""
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gai_worker') THEN
    REVOKE EXECUTE ON FUNCTION gai.worker_import_change_items(bigint, jsonb, text) FROM gai_worker;
  END IF;
END $$;

DROP FUNCTION IF EXISTS gai.worker_import_change_items(bigint, jsonb, text);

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
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
