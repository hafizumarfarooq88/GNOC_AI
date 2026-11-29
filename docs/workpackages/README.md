# Work packages

GAI is built in work packages. **Claude plans, audits and fixes; Antigravity builds.** Claude
does the research and planning, writes each package with build-ready task specs and kickoff
prompts, audits every pull request against `docs/qa/QA_AUDIT.md` (B1–B10) and fixes the code
errors and bugs it finds. Antigravity CLI builds every task, one task and one pull request at a
time. Claude builds a task only if Antigravity has failed it or Hafiz asks; the work package then
records it under "Escalated to Claude".

| WP | Build plan steps | Status |
| --- | --- | --- |
| [WP-01 Toolkit packaging, collectors and IPAM](WP-01-collectors-and-ipam.md) | 1 (gate), 2, 3 | Ready to build |
| WP-02 ASA read-only path (plan schema, coverage, generator, reviewer pack) | 4 | Planned after the WP-01 audit |

The web portal is planned in [PORTAL-PLAN.md](PORTAL-PLAN.md): nine phases, each planned, built,
tested in the lab, validated in production and signed off before the next one starts.

| WP | Portal phase | Status |
| --- | --- | --- |
| [WP-10 Platform foundation](WP-10-portal-platform.md) | 0 | T1, T2, T3 merged; T11 (Admin console: External Integrations, Jira Cloud first) added 2026-11-28; T12 (least-privilege database account for the API, before T11) added 2026-11-29; T4–T9, T11, T12 to build |
| [WP-11 Intake and visibility](WP-11-portal-visibility.md) | 1 | Plan for review (revised 2026-11-15) |
| [WP-12 Review, approval, scheduling, implementation status](WP-12-review-approval-scheduling.md) | 2 | Plan for review |
| [WP-20 Device configuration management](WP-20-device-config-management.md) | 3 | Plan for review |
| [WP-21 IPAM planner and public IP tracker](WP-21-ipam-planner-and-public-ip.md) | 3b | Plan for review |
| WP-13 to WP-18 | 4 to 8 | Phase plans in PORTAL-PLAN.md; task packages written when Release 1 closes |

Release 1 = WP-10, WP-11, WP-12, WP-20, WP-21.

## The loop for each task

1. Hafiz gives Antigravity the kickoff prompt at the end of the work package, for one task.
2. Antigravity writes a plan; Hafiz approves it.
3. Antigravity writes tests, implements, passes `tools/qa/check.sh`, opens a PR.
4. Hafiz tells Claude the PR number. Claude audits (QA_AUDIT §B), fixes or returns findings,
   and posts the audit report.
5. Hafiz merges when the audit passes and CI is green. Next task.

Antigravity reads `AGENTS.md` at the repository root for its standing rules.
