# GAI repository — working rules

- GAI automates Afiniti GNOC firewall change requests (Jira Cloud → plan → engineer
  approval → deploy → verify) on Cisco ASA and FMC/FTD (6.6.4 and 7.0.x, single domain,
  one access/NAT/prefilter/intrusion policy per FTD HA pair).
- Firewall changes and validation are deterministic Python. Never add LLM calls to
  `fwexpert/`, `fpa/`, `asa/`, `ftd/` or `collectors/`.
- Hafiz owns the LangGraph agent layer (`agents/`). Claude plans, audits (QA) and fixes code
  errors and bugs; Antigravity CLI builds everything (code, scripts, migrations, installer, CI,
  tests). Claude develops only when Antigravity has failed a task or Hafiz explicitly asks, and
  the work package records it under "Escalated to Claude".
- Every schema change is a new Alembic migration in `db/migrations/versions/`. Never edit a
  released migration. Run `tests/db` against Postgres + pgvector before committing.
- No secrets, customer configs or real IPs in the repo. Use RFC 5737 / private ranges in tests.
- Keep `install.sh` idempotent and `shellcheck`-clean; pin every image in `deploy/versions.env`.
- `fwexpert/` is imported from the Cisco Firewall Expert workspace; changes there must keep
  its 203 tests passing (`cd fwexpert && pytest -q`).
- Every change that affects installing, upgrading or operating GAI must update the matching guide in
  `docs/how-to/` in the same commit: each command with its purpose and a plain explanation, written
  for a reader new to Linux and Docker, plus the expected output and what to do if it fails.
- Build workflow: Claude plans work packages in `docs/workpackages/`; Antigravity CLI builds them
  under `AGENTS.md`; Claude audits each PR with `docs/qa/QA_AUDIT.md`. `tools/qa/check.sh` is
  the gate for every change, and `tests/guards/` must never be weakened.
- Every GAI job is a standalone script in `scripts/` named `<platform>-<subject>-<action>.py`,
  runnable by hand without any AI; agents only call these scripts (rules in `AGENTS.md`).
