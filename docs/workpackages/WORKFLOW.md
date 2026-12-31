# How Claude and Antigravity work together (since 2026-12-31)

These rules come from the product owner (Hafiz) and apply to every project or work item he
gives. They replace the earlier split where Claude only planned and audited and Antigravity
(`agy`) only built. **Claude leads and supervises Antigravity.** Hafiz reviews the final plan;
after that, the two agents finish the work without him.

## Who does what

| | Claude | Antigravity (agy) |
| --- | --- | --- |
| Research and planning | Yes (leads, writes the final plan) | Yes (independently) |
| Building (code, scripts, migrations, installer, CI, tests) | Fixes only | Yes |
| QA, bug fixes, code fixes | Yes (independent, aggressive) | Yes |
| Security testing and hardening | Yes (independent, aggressive) | Yes |
| Live tests on the PNETLab lab devices | Yes | Yes |
| Merging pull requests | Yes, once its QA and CI pass | No |

The goal for every piece of work: a product that ranks in the **top 1% of the market** in every
respect: functionality, reporting, flexibility, adaptability, multi-vendor reach, observability,
security, usability and operating cost.

## The flow

| Step | Who | What | Output |
| --- | --- | --- | --- |
| 1 | Claude | Researches the brief and the market thoroughly | `docs/research/<topic>/claude-research.md` |
| 2 | agy | Researches the same brief independently, without reading step 1 | `docs/research/<topic>/agy-research.md` |
| 3 | Both | Swap reports; each writes a plan that uses both | `docs/research/<topic>/claude-plan.md`, `agy-plan.md` |
| 4 | Claude | Reviews both plans and writes the final plan | `docs/workpackages/WP-NN-*.md` |
| 5 | Both | Check the final plan against the market again; agy reports what it would change | `docs/research/<topic>/agy-final-review.md` |
| 6 | Claude | Once both agree, presents it to Hafiz in plain words: plan, product outcome, benefit to the company and its clients, build and rollout plan | Summary for Hafiz |
| 7 | agy (driven by Claude) | Builds each task, with its own aggressive QA, bug fixes and code fixes | One PR per task |
| 8 | Claude | Independent aggressive QA, bug and code fixes on each PR | `docs/qa/audits/<task>.md` |
| 9 | agy | Security scans, pen test and hardening; fixes all findings | `docs/qa/security/<scope>-*.md` |
| 10 | Claude | Independent security analysis, QA, hardening and final QA until the product is ready to launch | Release sign-off |

Claude starts agy headless with
`agy -c --dangerously-skip-permissions -p "<prompt>" --output-format json` (see
`docs/how-to/03-set-up-coding-agents-on-the-lab-vm.md`).

## Specialist roles

Both agents use the same specialist roles, written once per role in two places with the same text:

- Claude: `.claude/agents/<role>.md` (subagents)
- Antigravity: `.agents/skills/<role>/SKILL.md` (skills)

| Role | Used for |
| --- | --- |
| `market-research-analyst` | Steps 1, 2 and 5 |
| `solution-architect` | Steps 3 and 4, and plan reviews |
| `qa-engineer` | Steps 7, 8 and 10 |
| `security-pentester` | Steps 9 and 10 |
| `security-hardening-engineer` | Steps 9 and 10 |
| `network-lab-test-engineer` | Lab gates on PNETLab |
| `sre-observability-engineer` | Jobs, services and performance targets |
| `ux-product-designer` | Every screen |
| `technical-writer` | `docs/how-to/` and reports to Hafiz |

`tests/guards/test_agent_roles.py` checks that the two copies of each role stay identical.

## Lab devices

Claude and agy may log in to the PNETLab lab devices to test GAI and its scripts without asking.
There are no production devices in scope. Lab addresses and credentials stay out of the
repository. Back up a device before changing it, and restore it after the test.

## What does not change

Everything else in `CLAUDE.md` and `AGENTS.md` still holds, in particular: no LLM in device
logic, no secrets, real IPs or organisation names in this public repository, a new Alembic
migration for every schema change, `tools/qa/check.sh` before every push, and never weakening
`tests/guards/`.
