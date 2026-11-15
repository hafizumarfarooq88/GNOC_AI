"""Tamper-evident hash chain on gai.audit_log.

Adds chain_seq, prev_hash and row_hash to gai.audit_log. A BEFORE INSERT trigger
serialises concurrent inserts with pg_advisory_xact_lock, assigns chain_seq as
previous chain_seq + 1 (1 for the first row), sets prev_hash to the previous
row's row_hash (64 zeros for the first row), and computes row_hash as
sha256(prev_hash || canonical JSON of the row).

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-15
"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
ALTER TABLE gai.audit_log
  ADD COLUMN chain_seq bigint,
  ADD COLUMN prev_hash text,
  ADD COLUMN row_hash  text;

CREATE FUNCTION gai.audit_row_canonical_json(
  p_id          bigint,
  p_chain_seq   bigint,
  p_at          timestamptz,
  p_actor_type  text,
  p_actor       text,
  p_action      text,
  p_object_type text,
  p_object_id   text,
  p_fcr_id      bigint,
  p_detail      jsonb
) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT jsonb_build_object(
    'id',          p_id,
    'chain_seq',   p_chain_seq,
    'at',          to_char(p_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'actor_type',  p_actor_type,
    'actor',       p_actor,
    'action',      p_action,
    'object_type', p_object_type,
    'object_id',   p_object_id,
    'fcr_id',      p_fcr_id,
    'detail',      p_detail
  )::text;
$$;

CREATE FUNCTION gai.compute_audit_row_hash(
  p_prev_hash      text,
  p_canonical_json text
) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT encode(digest(p_prev_hash || p_canonical_json, 'sha256'), 'hex');
$$;

-- Backfill existing audit_log rows in id order while the append-only update trigger is disabled.
ALTER TABLE gai.audit_log DISABLE TRIGGER audit_log_no_update;

DO $$
DECLARE
  r          RECORD;
  v_seq      bigint := 0;
  v_prev     text   := repeat('0', 64);
  v_hash     text;
BEGIN
  FOR r IN SELECT * FROM gai.audit_log ORDER BY id ASC LOOP
    v_seq := v_seq + 1;
    v_hash := gai.compute_audit_row_hash(
      v_prev,
      gai.audit_row_canonical_json(
        r.id, v_seq, r.at, r.actor_type, r.actor,
        r.action, r.object_type, r.object_id, r.fcr_id, r.detail
      )
    );
    UPDATE gai.audit_log
       SET chain_seq = v_seq,
           prev_hash = v_prev,
           row_hash  = v_hash
     WHERE id = r.id;
    v_prev := v_hash;
  END LOOP;
END $$;

ALTER TABLE gai.audit_log ENABLE TRIGGER audit_log_no_update;

ALTER TABLE gai.audit_log
  ALTER COLUMN chain_seq SET NOT NULL,
  ALTER COLUMN prev_hash SET NOT NULL,
  ALTER COLUMN row_hash  SET NOT NULL,
  ADD CONSTRAINT audit_log_chain_seq_key UNIQUE (chain_seq),
  ADD CONSTRAINT audit_log_chain_seq_chk CHECK (chain_seq >= 1),
  ADD CONSTRAINT audit_log_prev_hash_chk CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT audit_log_row_hash_chk  CHECK (row_hash  ~ '^[0-9a-f]{64}$');

CREATE FUNCTION gai.audit_log_chain_trigger() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  v_prev_seq  bigint;
  v_prev_hash text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('gai.audit_log.chain', 0));

  IF NEW.at IS NULL THEN
    NEW.at := now();
  END IF;

  SELECT chain_seq, row_hash INTO v_prev_seq, v_prev_hash
    FROM gai.audit_log
   ORDER BY chain_seq DESC
   LIMIT 1;

  IF v_prev_seq IS NULL THEN
    NEW.chain_seq := 1;
    NEW.prev_hash := repeat('0', 64);
  ELSE
    NEW.chain_seq := v_prev_seq + 1;
    NEW.prev_hash := v_prev_hash;
  END IF;

  NEW.row_hash := gai.compute_audit_row_hash(
    NEW.prev_hash,
    gai.audit_row_canonical_json(
      NEW.id, NEW.chain_seq, NEW.at, NEW.actor_type, NEW.actor,
      NEW.action, NEW.object_type, NEW.object_id, NEW.fcr_id, NEW.detail
    )
  );
  RETURN NEW;
END $$;

CREATE TRIGGER audit_log_chain
  BEFORE INSERT ON gai.audit_log
  FOR EACH ROW EXECUTE FUNCTION gai.audit_log_chain_trigger();
"""

DOWNGRADE_SQL = r"""
DROP TRIGGER IF EXISTS audit_log_chain ON gai.audit_log;
DROP FUNCTION IF EXISTS gai.audit_log_chain_trigger();
DROP FUNCTION IF EXISTS gai.compute_audit_row_hash(text, text);
DROP FUNCTION IF EXISTS gai.audit_row_canonical_json(
  bigint, bigint, timestamptz, text, text, text, text, text, bigint, jsonb
);
ALTER TABLE gai.audit_log
  DROP COLUMN IF EXISTS row_hash,
  DROP COLUMN IF EXISTS prev_hash,
  DROP COLUMN IF EXISTS chain_seq;
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
