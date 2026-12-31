# Work packages

GAI is built in work packages. **Since 2026-12-31 Claude and Antigravity work together under
[WORKFLOW.md](WORKFLOW.md):** both research and plan each project independently, Claude writes the
final plan and leads, Antigravity builds, and both run aggressive QA, security testing and
hardening. Hafiz reviews the final plan; Claude merges once its QA and CI pass. The lab gates run
on the PNETLab devices without waiting for Hafiz.

| WP | Build plan steps | Status |
| --- | --- | --- |
| [WP-01 Toolkit packaging, collectors and IPAM](WP-01-collectors-and-ipam.md) | 1 (gate), 2, 3 | Ready to build |
| WP-02 ASA read-only path (plan schema, coverage, generator, reviewer pack) | 4 | Planned after the WP-01 audit |

The web portal is planned in [PORTAL-PLAN.md](PORTAL-PLAN.md): nine phases, each planned, built,
tested in the lab, validated in production and signed off before the next one starts.

| WP | Portal phase | Status |
| --- | --- | --- |
| [WP-10 Platform foundation](WP-10-portal-platform.md) | 0 | All build tasks merged (last: T9, PR #23, 2026-11-30). **Next: T10 lab gate** |
| [WP-11 Intake and visibility](WP-11-portal-visibility.md) | 1 | T1–T9 merged (last: T9 docs, PR #36). **Next: T10 lab gate** |
| [WP-12 Review, approval, scheduling, implementation status](WP-12-review-approval-scheduling.md) | 2 | Plan for review |
| [WP-20 Device configuration management](WP-20-device-config-management.md) | 3 | T1–T11 merged (last: T11 docs, PR #54, 2026-12-03). **Next: T12 lab gate** ([checklist](../qa/lab/WP-20-T12-checklist.md)) |
| [WP-21 IPAM planner and public IP tracker](WP-21-ipam-planner-and-public-ip.md) | 3b | Plan for review |
| [WP-22 Switch and router changes (plan only)](WP-22-switch-and-router-changes.md) | 3c | Plan for review (added 2026-12-02) |
| WP-13 to WP-18 | 4 to 8 | Phase plans in PORTAL-PLAN.md; task packages written when Release 1 closes |

Release 1 = WP-10, WP-11, WP-12, WP-20, WP-21, WP-22. GAI covers switches and routers as well as
firewalls (Hafiz, 2026-12-02): end-to-end network changes, planned by GAI and applied by an engineer.

**Build order (Hafiz, 2026-12-02):** WP-20 → WP-22 → WP-12 → WP-21. WP-22 reads the device backups
that WP-20 stores, so WP-20 comes first.

## The loop for each task

See [WORKFLOW.md](WORKFLOW.md) for the full flow. For each build task:

1. Claude starts Antigravity on one task with the kickoff prompt at the end of the work package.
2. Antigravity writes its plan, writes tests, implements, runs its own QA, passes
   `tools/qa/check.sh` and opens a draft PR.
3. Claude audits the PR independently (QA_AUDIT §B), fixes or returns findings, and posts the
   audit report.
4. Claude merges when the audit passes and CI is green. Next task.

Antigravity reads `AGENTS.md` at the repository root for its standing rules.
