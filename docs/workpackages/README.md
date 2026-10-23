# Work packages

GAI is built in work packages. Claude does the research and planning and writes each package;
Antigravity CLI builds it one task and one pull request at a time; Claude audits every pull
request against `docs/qa/QA_AUDIT.md`, fixes what it finds, and signs off the exit gate.

| WP | Build plan steps | Status |
| --- | --- | --- |
| [WP-01 Toolkit packaging, collectors and IPAM](WP-01-collectors-and-ipam.md) | 1 (gate), 2, 3 | Ready to build |
| WP-02 ASA read-only path (plan schema, coverage, generator, reviewer pack) | 4 | Planned after the WP-01 audit |

The web portal is planned in [PORTAL-PLAN.md](PORTAL-PLAN.md): nine phases, each planned, built,
tested in the lab, validated in production and signed off before the next one starts.

| WP | Portal phase | Status |
| --- | --- | --- |
| [WP-10 Platform foundation](WP-10-portal-platform.md) | 0 | Plan for review |
| [WP-11 Visibility: the read-only portal](WP-11-portal-visibility.md) | 1 | Plan for review |
| WP-12 to WP-18 | 2 to 8 | Phase plans in PORTAL-PLAN.md; task packages written when the phase before closes |

## The loop for each task

1. Hafiz gives Antigravity the kickoff prompt at the end of the work package, for one task.
2. Antigravity writes a plan; Hafiz approves it.
3. Antigravity writes tests, implements, passes `tools/qa/check.sh`, opens a PR.
4. Hafiz tells Claude the PR number. Claude audits (QA_AUDIT §B), fixes or returns findings,
   and posts the audit report.
5. Hafiz merges when the audit passes and CI is green. Next task.

Antigravity reads `AGENTS.md` at the repository root for its standing rules.
