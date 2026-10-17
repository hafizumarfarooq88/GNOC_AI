"""Close the gaps that let approved plans, decisions and executions change after the fact.

0001 froze a proposed plan's JSON but left these open (each was shown to work on 0002):
- a plan's changes (plan_changes) could be edited, added or deleted after approval;
- a plan's status could move backwards (approved -> draft), which unfroze its content;
- an approval could be flipped (rejected -> approved) or deleted;
- a plan still in draft could be approved, then edited under that approval;
- an execution could be re-pointed to another plan, approval or device after insert.

Rules added here:
- plan_changes can only be written while their plan is a draft.
- Plan status follows a forward-only graph; approved/rejected need a matching decision.
- A non-draft plan's identity and review fields are frozen (only status and
  reviewer_pack_path may change).
- Approvals are append-only and can only be recorded for a proposed plan.
- An execution's plan, approval and device can't change after insert.

Revision ID: 0003
Revises: 0002
Create Date: 2026-10-17
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
-- ---------------------------------------------------------------- plan_changes
-- A plan's changes are written while it is a draft, then frozen with it. A cascade
-- delete of the plan itself still works: the parent row is gone by then.
CREATE FUNCTION gai.plan_changes_freeze() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE s text;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    SELECT status INTO s FROM gai.plans WHERE id = OLD.plan_id;
    IF s IS NOT NULL AND s <> 'draft' THEN
      RAISE EXCEPTION 'plan % is %, its changes are frozen; create a new plan version', OLD.plan_id, s;
    END IF;
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    SELECT status INTO s FROM gai.plans WHERE id = NEW.plan_id;
    IF s IS NOT NULL AND s <> 'draft' THEN
      RAISE EXCEPTION 'plan % is %, its changes are frozen; create a new plan version', NEW.plan_id, s;
    END IF;
    RETURN NEW;
  END IF;
  RETURN OLD;
END $$;
CREATE TRIGGER plan_changes_freeze BEFORE INSERT OR UPDATE OR DELETE ON gai.plan_changes
  FOR EACH ROW EXECUTE FUNCTION gai.plan_changes_freeze();

-- ---------------------------------------------------------------- plans
-- Status moves forward only:
--   draft    -> proposed | superseded
--   proposed -> approved | rejected | superseded
--   approved -> executed | failed | superseded
--   executed -> failed | rolled_back
--   failed   -> rolled_back
--   rejected, superseded, rolled_back: final
-- approved/rejected need the engineer's matching decision in gai.approvals.
CREATE FUNCTION gai.plans_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE d text;
BEGIN
  IF OLD.status <> 'draft' AND (
       NEW.fcr_id IS DISTINCT FROM OLD.fcr_id
    OR NEW.intent_id IS DISTINCT FROM OLD.intent_id
    OR NEW.version IS DISTINCT FROM OLD.version
    OR NEW.schema_version IS DISTINCT FROM OLD.schema_version
    OR NEW.risk_score IS DISTINCT FROM OLD.risk_score
    OR NEW.rejected_options IS DISTINCT FROM OLD.rejected_options
    OR NEW.created_at IS DISTINCT FROM OLD.created_at) THEN
    RAISE EXCEPTION 'plan % is %, its fields are frozen; create a new plan version', OLD.id, OLD.status;
  END IF;

  IF NEW.status IS DISTINCT FROM OLD.status THEN
    IF NOT (OLD.status, NEW.status) IN (
        ('draft', 'proposed'), ('draft', 'superseded'),
        ('proposed', 'approved'), ('proposed', 'rejected'), ('proposed', 'superseded'),
        ('approved', 'executed'), ('approved', 'failed'), ('approved', 'superseded'),
        ('executed', 'failed'), ('executed', 'rolled_back'),
        ('failed', 'rolled_back')) THEN
      RAISE EXCEPTION 'plan % can''t move from % to %', OLD.id, OLD.status, NEW.status;
    END IF;
    IF NEW.status IN ('approved', 'rejected') THEN
      SELECT decision INTO d FROM gai.approvals WHERE plan_id = OLD.id;
      IF d IS DISTINCT FROM NEW.status THEN
        RAISE EXCEPTION 'plan % can''t be % without a matching engineer decision (decision is %)',
          OLD.id, NEW.status, coalesce(d, 'missing');
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER plans_guard BEFORE UPDATE ON gai.plans
  FOR EACH ROW EXECUTE FUNCTION gai.plans_guard();

-- A plan is created as a draft or proposed, never already decided or executed.
CREATE FUNCTION gai.plans_insert_status() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.status NOT IN ('draft', 'proposed') THEN
    RAISE EXCEPTION 'a new plan must be draft or proposed, not %', NEW.status;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER plans_insert_status BEFORE INSERT ON gai.plans
  FOR EACH ROW EXECUTE FUNCTION gai.plans_insert_status();

-- ---------------------------------------------------------------- approvals
-- A decision is recorded once, for a plan the engineer saw as proposed, and never changes.
CREATE FUNCTION gai.approvals_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE s text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'approvals are append-only; record a new plan version instead';
  END IF;
  SELECT status INTO s FROM gai.plans WHERE id = NEW.plan_id;
  IF s IS DISTINCT FROM 'proposed' THEN
    RAISE EXCEPTION 'plan % is %, only a proposed plan can be decided', NEW.plan_id, coalesce(s, 'missing');
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER approvals_guard BEFORE INSERT OR UPDATE OR DELETE ON gai.approvals
  FOR EACH ROW EXECUTE FUNCTION gai.approvals_guard();
CREATE TRIGGER approvals_no_truncate BEFORE TRUNCATE ON gai.approvals
  FOR EACH STATEMENT EXECUTE FUNCTION gai.approvals_guard();

-- ---------------------------------------------------------------- executions
-- The insert check (0001) ties an execution to an approved decision; keep it tied.
CREATE FUNCTION gai.executions_pin() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.plan_id IS DISTINCT FROM OLD.plan_id
     OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
     OR NEW.device_id IS DISTINCT FROM OLD.device_id THEN
    RAISE EXCEPTION 'execution % can''t change its plan, approval or device', OLD.id;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER executions_pin BEFORE UPDATE ON gai.executions
  FOR EACH ROW EXECUTE FUNCTION gai.executions_pin();
"""

DOWNGRADE_SQL = r"""
DROP TRIGGER IF EXISTS executions_pin ON gai.executions;
DROP TRIGGER IF EXISTS approvals_no_truncate ON gai.approvals;
DROP TRIGGER IF EXISTS approvals_guard ON gai.approvals;
DROP TRIGGER IF EXISTS plans_insert_status ON gai.plans;
DROP TRIGGER IF EXISTS plans_guard ON gai.plans;
DROP TRIGGER IF EXISTS plan_changes_freeze ON gai.plan_changes;
DROP FUNCTION IF EXISTS gai.executions_pin(), gai.approvals_guard(), gai.plans_insert_status(),
  gai.plans_guard(), gai.plan_changes_freeze();
"""


def upgrade() -> None:
    op.execute(UPGRADE_SQL)


def downgrade() -> None:
    op.execute(DOWNGRADE_SQL)
