# GAI repository — working rules

- GAI is end-to-end network automation for GNOC: change requests (Word or Jira → plan → engineer
  approval → deploy → verify), backups and IPAM across firewalls, switches and routers. Firewalls:
  Cisco ASA and FMC/FTD (6.6.4 and 7.0.x, single domain, one access/NAT/prefilter/intrusion policy
  per FTD HA pair); switches and routers: IOS/IOS-XE, NX-OS, Onyx; Fortinet and MikroTik later.
- Firewall changes and validation are deterministic Python. Never add LLM calls to
  `fwexpert/`, `fpa/`, `asa/`, `ftd/` or `collectors/`.
- Hafiz owns the LangGraph agent layer (`agents/`). Claude and Antigravity CLI work together under
  `docs/workpackages/WORKFLOW.md` (since 2026-12-31): both research and plan independently, Claude
  writes the final plan and leads; Antigravity builds; both do aggressive QA, bug and code fixes,
  security testing and hardening; Claude merges once its QA and CI pass. Both use the same
  specialist roles (`.claude/agents/`, `.agents/skills/`).
- Every schema change is a new Alembic migration in `db/migrations/versions/`. Never edit a
  released migration. Run `tests/db` against Postgres + pgvector before committing.
- No secrets, customer configs or real IPs in the repo. Use RFC 5737 / private ranges in tests.
- Keep `install.sh` idempotent and `shellcheck`-clean; pin every image in `deploy/versions.env`.
- `fwexpert/` is imported from the Cisco Firewall Expert workspace; changes there must keep
  its 203 tests passing (`cd fwexpert && pytest -q`).
- Every change that affects installing, upgrading or operating GAI must update the matching guide in
  `docs/how-to/` in the same commit: each command with its purpose and a plain explanation, written
  for a reader new to Linux and Docker, plus the expected output and what to do if it fails.
- Build workflow: work packages live in `docs/workpackages/` (final plan by Claude); Antigravity CLI
  builds them under `AGENTS.md`; Claude audits each PR with `docs/qa/QA_AUDIT.md`. `tools/qa/check.sh`
  is the gate for every change, and `tests/guards/` must never be weakened.
- Claude and Antigravity may log in to the PNETLab lab devices to test without asking. No
  production devices are in scope. Lab addresses and credentials never go into the repo.
- Every GAI job is a standalone script in `scripts/` named `<platform>-<subject>-<action>.py`,
  runnable by hand without any AI; agents only call these scripts (rules in `AGENTS.md`).
