"""Initial GAI schema.

Everything lives in the `gai` schema. Inventory and IPAM live in NetBox; GAI keeps
only the firewall facts it needs and a NetBox id to link back.

Design rules used throughout:
- Status columns are text + CHECK constraints (easier to extend than PG enums).
- Every table has created_at; mutable tables have updated_at maintained by trigger.
- Plans are immutable once proposed: approvals record the plan's sha256, and an
  execution can only reference an approval whose hash matches its plan.
- audit_log is append-only (UPDATE/DELETE blocked by trigger).
- LangGraph checkpoint tables are NOT created here; LangGraph's PostgresSaver
  creates them in its own `langgraph` schema.

Revision ID: 0001
Revises:
Create Date: 2026-10-12
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


UPGRADE_SQL = r"""
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS gai;

-- ---------------------------------------------------------------- helpers
CREATE OR REPLACE FUNCTION gai.touch_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

-- ---------------------------------------------------------------- firewalls
-- An FMC (hardware or virtual) that manages one or more FTD HA pairs.
CREATE TABLE gai.managers (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  kind            text NOT NULL DEFAULT 'fmc' CHECK (kind IN ('fmc')),
  host            text NOT NULL,
  model           text,                       -- e.g. FMC 1600, FMCv
  sw_version      text,                       -- e.g. 6.6.4, 7.0.5
  domain_uuid     text,                       -- single domain everywhere today
  vault_path      text,                       -- OpenBao path of its API credential
  enabled         boolean NOT NULL DEFAULT true,
  last_seen_at    timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

-- A firewall GAI can change: an FTD HA pair (managed by an FMC) or an ASA.
CREATE TABLE gai.devices (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL UNIQUE,
  platform        text NOT NULL CHECK (platform IN ('ftd', 'asa')),
  role            text CHECK (role IN ('perimeter', 'internal', 'vpn', 'other')),
  manager_id      bigint REFERENCES gai.managers(id),
  mgmt_host       text,                       -- ASA mgmt IP, or FTD CLI host for read-only checks
  sw_version      text,
  ha_mode         text CHECK (ha_mode IN ('standalone', 'ha_pair', 'cluster')),
  fmc_device_uuid text,                       -- FTD: device / HA-pair UUID in FMC
  access_policy_uuid    text,                 -- FTD: one ACP per HA pair
  nat_policy_uuid       text,
  prefilter_policy_uuid text,
  vault_path      text,                       -- OpenBao path of its CLI credential
  netbox_id       integer,                    -- link to the NetBox device record
  enabled         boolean NOT NULL DEFAULT true,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT ftd_needs_manager CHECK (platform <> 'ftd' OR manager_id IS NOT NULL)
);
CREATE INDEX devices_manager_idx ON gai.devices(manager_id);

-- Daily (and per-FCR) license check results, one row per check.
CREATE TABLE gai.device_licenses (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  device_id       bigint NOT NULL REFERENCES gai.devices(id) ON DELETE CASCADE,
  checked_at      timestamptz NOT NULL DEFAULT now(),
  trigger         text NOT NULL CHECK (trigger IN ('daily', 'per_fcr', 'manual')),
  smart_status    text,                       -- e.g. AUTHORIZED, OUT_OF_COMPLIANCE, EVALUATION
  capabilities    text[] NOT NULL DEFAULT '{}', -- e.g. {BASE,THREAT,MALWARE,URLFilter}
  raw             jsonb,
  changed         boolean NOT NULL DEFAULT false -- differs from the previous check
);
CREATE INDEX device_licenses_latest_idx ON gai.device_licenses(device_id, checked_at DESC);

CREATE VIEW gai.device_license_current AS
SELECT DISTINCT ON (device_id) *
FROM gai.device_licenses
ORDER BY device_id, checked_at DESC;

-- A versioned configuration snapshot (FMC policy export or ASA running-config).
CREATE TABLE gai.snapshots (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  device_id       bigint NOT NULL REFERENCES gai.devices(id) ON DELETE CASCADE,
  source          text NOT NULL CHECK (source IN ('fmc_api', 'asa_cli', 'ftd_cli')),
  taken_at        timestamptz NOT NULL DEFAULT now(),
  storage_path    text NOT NULL,              -- file in the snapshot store (Git)
  sha256          text NOT NULL,
  size_bytes      bigint,
  versions        jsonb NOT NULL DEFAULT '{}', -- {"fmc": "7.0.5", "vdb": "...", "talos": "..."}
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (device_id, sha256)
);
CREATE INDEX snapshots_latest_idx ON gai.snapshots(device_id, taken_at DESC);

-- ---------------------------------------------------------------- FCR lifecycle
CREATE TABLE gai.fcrs (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  jira_key        text NOT NULL UNIQUE,       -- e.g. GNOC-1234
  jira_url        text,
  summary         text,
  requester       text,
  status          text NOT NULL DEFAULT 'received' CHECK (status IN (
                    'received', 'needs_clarification', 'analyzing', 'no_change_needed',
                    'awaiting_approval', 'approved', 'rejected', 'executing',
                    'pending_traffic_confirmation', 'completed', 'failed',
                    'rolled_back', 'escalated', 'cancelled')),
  priority        text,
  expires_at      timestamptz,                -- for temporary rules
  received_at     timestamptz NOT NULL DEFAULT now(),
  closed_at       timestamptz,
  jira_payload    jsonb,                      -- ticket as received
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX fcrs_status_idx ON gai.fcrs(status);

-- Structured intent parsed from the ticket. New version on every clarification.
CREATE TABLE gai.fcr_intents (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id          bigint NOT NULL REFERENCES gai.fcrs(id) ON DELETE CASCADE,
  version         integer NOT NULL,
  schema_version  text NOT NULL,              -- version of schemas/intent.json
  intent          jsonb NOT NULL,             -- sources, destinations, services, L7 items, expiry
  status          text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'needs_clarification', 'final')),
  created_by      text NOT NULL,              -- 'intake_agent' or a user name
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (fcr_id, version)
);

-- Coverage verdict per FCR intent, per firewall in the path.
CREATE TABLE gai.coverage_results (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id          bigint NOT NULL REFERENCES gai.fcrs(id) ON DELETE CASCADE,
  intent_id       bigint NOT NULL REFERENCES gai.fcr_intents(id) ON DELETE CASCADE,
  device_id       bigint NOT NULL REFERENCES gai.devices(id),
  snapshot_id     bigint REFERENCES gai.snapshots(id),
  engine          text NOT NULL CHECK (engine IN ('fpa', 'asa_engine', 'batfish')),
  engine_version  text,
  verdict         text NOT NULL CHECK (verdict IN (
                    'covered', 'partially_covered', 'uncovered', 'blocked',
                    'conditional', 'not_enforceable', 'error')),
  result          jsonb NOT NULL,             -- covered / blocked / uncovered slices with rule refs
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX coverage_results_fcr_idx ON gai.coverage_results(fcr_id);

-- A proposed change set. Immutable once proposed; a new plan replaces it.
CREATE TABLE gai.plans (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  fcr_id          bigint NOT NULL REFERENCES gai.fcrs(id) ON DELETE CASCADE,
  intent_id       bigint NOT NULL REFERENCES gai.fcr_intents(id),
  version         integer NOT NULL,
  status          text NOT NULL DEFAULT 'draft' CHECK (status IN (
                    'draft', 'proposed', 'approved', 'rejected', 'superseded',
                    'executed', 'failed', 'rolled_back')),
  schema_version  text NOT NULL,              -- version of schemas/plan.json
  plan            jsonb NOT NULL,             -- full plan as validated against the schema
  plan_sha256     text NOT NULL,              -- hash of the canonical plan JSON
  risk_score      numeric(5,2),
  rejected_options jsonb NOT NULL DEFAULT '[]', -- alternatives considered and why rejected
  reviewer_pack_path text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (fcr_id, version),
  UNIQUE (id, plan_sha256)                    -- target for approvals' composite FK
);

-- Individual changes inside a plan, per device, in execution order.
CREATE TABLE gai.plan_changes (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  plan_id         bigint NOT NULL REFERENCES gai.plans(id) ON DELETE CASCADE,
  device_id       bigint NOT NULL REFERENCES gai.devices(id),
  seq             integer NOT NULL,
  change_type     text NOT NULL CHECK (change_type IN (
                    'create_network_object', 'create_network_group', 'edit_network_group',
                    'create_service_object', 'create_service_group', 'edit_service_group',
                    'create_access_rule', 'edit_access_rule',
                    'create_nat_rule', 'edit_nat_rule',
                    'asa_cli_block', 'deploy')),
  payload         jsonb NOT NULL,             -- FMC API body or ASA command list
  inverse         jsonb,                      -- how to undo this change
  dry_run_output  text,
  UNIQUE (plan_id, seq)
);

CREATE TABLE gai.approvals (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  plan_id         bigint NOT NULL,
  plan_sha256     text NOT NULL,              -- the exact plan the engineer saw
  decision        text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  decided_by      text NOT NULL,              -- Keycloak user
  decided_at      timestamptz NOT NULL DEFAULT now(),
  comment         text,
  FOREIGN KEY (plan_id, plan_sha256) REFERENCES gai.plans(id, plan_sha256),
  UNIQUE (plan_id)                            -- one decision per plan version
);

CREATE TABLE gai.executions (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  plan_id         bigint NOT NULL REFERENCES gai.plans(id),
  approval_id     bigint NOT NULL REFERENCES gai.approvals(id),
  device_id       bigint NOT NULL REFERENCES gai.devices(id),
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN (
                    'pending', 'running', 'succeeded', 'failed', 'rolling_back',
                    'rolled_back', 'rollback_failed')),
  started_at      timestamptz,
  finished_at     timestamptz,
  created_ids     jsonb NOT NULL DEFAULT '[]', -- FMC UUIDs / ASA lines actually created
  state           jsonb NOT NULL DEFAULT '{}', -- resumable per-batch state
  error           text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX executions_plan_idx ON gai.executions(plan_id);

-- Only an approved decision may be executed.
CREATE OR REPLACE FUNCTION gai.check_execution_approved() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE d text; p bigint;
BEGIN
  SELECT decision, plan_id INTO d, p FROM gai.approvals WHERE id = NEW.approval_id;
  IF d IS DISTINCT FROM 'approved' THEN
    RAISE EXCEPTION 'execution requires an approved decision (approval % is %)', NEW.approval_id, d;
  END IF;
  IF p <> NEW.plan_id THEN
    RAISE EXCEPTION 'approval % belongs to plan %, not plan %', NEW.approval_id, p, NEW.plan_id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER executions_require_approval
  BEFORE INSERT ON gai.executions
  FOR EACH ROW EXECUTE FUNCTION gai.check_execution_approved();

CREATE TABLE gai.execution_checks (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  execution_id    bigint NOT NULL REFERENCES gai.executions(id) ON DELETE CASCADE,
  phase           text NOT NULL CHECK (phase IN ('pre', 'post', 'traffic_confirmation')),
  check_type      text NOT NULL,              -- packet_tracer, policy_diff, connection_event, ...
  passed          boolean NOT NULL,
  detail          jsonb,
  checked_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE gai.rollbacks (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  execution_id    bigint NOT NULL REFERENCES gai.executions(id),
  reason          text NOT NULL,
  status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'succeeded', 'failed')),
  started_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  detail          jsonb
);

-- ---------------------------------------------------------------- audit (append-only)
CREATE TABLE gai.audit_log (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at              timestamptz NOT NULL DEFAULT now(),
  actor_type      text NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
  actor           text NOT NULL,
  action          text NOT NULL,              -- e.g. plan.proposed, approval.approved, file.downloaded
  object_type     text,
  object_id       text,
  fcr_id          bigint REFERENCES gai.fcrs(id),
  detail          jsonb
);
CREATE INDEX audit_log_at_idx ON gai.audit_log(at DESC);
CREATE INDEX audit_log_fcr_idx ON gai.audit_log(fcr_id);

CREATE OR REPLACE FUNCTION gai.audit_log_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON gai.audit_log
  FOR EACH ROW EXECUTE FUNCTION gai.audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON gai.audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION gai.audit_log_immutable();

-- ---------------------------------------------------------------- settings
-- GNOC policy (edit rules, risk weights, naming conventions) as reviewed JSON.
CREATE TABLE gai.settings (
  key             text PRIMARY KEY,
  value           jsonb NOT NULL,
  description     text,
  updated_by      text,
  updated_at      timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------- knowledge (pgvector)
-- Past FCRs and runbooks for agent retrieval. The embedding dimension is fixed once
-- the embedding model is chosen; a later migration adds the HNSW index for it.
CREATE TABLE gai.knowledge_chunks (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source_type     text NOT NULL CHECK (source_type IN ('fcr', 'runbook', 'doc')),
  source_ref      text NOT NULL,
  chunk_index     integer NOT NULL DEFAULT 0,
  content         text NOT NULL,
  embedding       vector,
  embedding_model text,
  metadata        jsonb NOT NULL DEFAULT '{}',
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (source_type, source_ref, chunk_index)
);

-- ---------------------------------------------------------------- updated_at triggers
CREATE TRIGGER managers_touch   BEFORE UPDATE ON gai.managers   FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();
CREATE TRIGGER devices_touch    BEFORE UPDATE ON gai.devices    FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();
CREATE TRIGGER fcrs_touch       BEFORE UPDATE ON gai.fcrs       FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();
CREATE TRIGGER plans_touch      BEFORE UPDATE ON gai.plans      FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();
CREATE TRIGGER executions_touch BEFORE UPDATE ON gai.executions FOR EACH ROW EXECUTE FUNCTION gai.touch_updated_at();

-- A proposed plan's content can never change; only its status moves forward.
CREATE OR REPLACE FUNCTION gai.plans_freeze_content() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'draft' AND (NEW.plan IS DISTINCT FROM OLD.plan
                                OR NEW.plan_sha256 IS DISTINCT FROM OLD.plan_sha256) THEN
    RAISE EXCEPTION 'plan % is %, its content is frozen; create a new plan version', OLD.id, OLD.status;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER plans_freeze BEFORE UPDATE ON gai.plans
  FOR EACH ROW EXECUTE FUNCTION gai.plans_freeze_content();
"""

# Drops every GAI object but keeps the schema and alembic's own version table in it.
DOWNGRADE_SQL = r"""
DROP VIEW IF EXISTS gai.device_license_current;
DROP TABLE IF EXISTS gai.knowledge_chunks, gai.settings, gai.audit_log, gai.rollbacks,
  gai.execution_checks, gai.executions, gai.approvals, gai.plan_changes, gai.plans,
  gai.coverage_results, gai.fcr_intents, gai.fcrs, gai.snapshots, gai.device_licenses,
  gai.devices, gai.managers CASCADE;
DROP FUNCTION IF EXISTS gai.touch_updated_at(), gai.check_execution_approved(),
  gai.audit_log_immutable(), gai.plans_freeze_content();
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
