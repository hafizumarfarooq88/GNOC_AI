# ASA → FMC Migration: Standalone Per-Category Scripts — Final Plan

**STATUS: built and tested; Steps 1-4 and 7 have since also run against a real lab FMC (see `standalone_scripts_operator_guide.md`'s Testing section).** This document is kept as the historical design record; for the actual day-to-day commands, see `standalone_scripts_operator_guide.md`. One deviation from the architecture diagram below: `fmc_toolkit.py` ended up at `scripts/fmc_toolkit.py` (one level up from `scripts/standalone/`), not inside `scripts/standalone/` — every step script imports it via `sys.path.insert(0, "..")`, so `scripts/standalone/` holds only the runnable step scripts. Nothing else here changed from what shipped.

**Post-launch addition (not in the original architecture below):** a live 970-rule run against a real FMC using Step 5 (combined) hit a bulk-batch rejection on one specific Dynamic NAT rule (`"The Dynamic NAT cannot be a bi-directional option"`) — since FMC's bulk-create is atomic per batch of 10, that one rule failed the whole batch, including unrelated Static rules queued next to it. In response, `step5_migrate_nat_rules.py` was left completely untouched (still available as the combined option) and two new scripts were added: `step5a_migrate_static_nat_rules.py` (Static NAT only) and `step5b_migrate_dynamic_nat_rules.py` (Dynamic NAT only), each with its own independent resumable state, so a bad rule of one NAT type can never block or get batched with good rules of the other type. Full detail and usage in `standalone_scripts_operator_guide.md`'s "Step 5a / Step 5b" section.

Consolidates everything worked through in planning: script breakdown, validation, connection-loss handling, credential handling, and the duplicate-prevention mechanism.

## 1. Ground rule: nothing existing is touched

These files are read-only reused (imported or read for reference) and are **never edited**:

- `scripts/replicate_config.py`
- `scripts/migrate_plan.py`
- `scripts/migrate_apply.py`
- `scripts/migrate_wizard.py`
- `scripts/parse_cisco_config.py`
- `scripts/extract_vpn_config.py`
- `scripts/reconcile_migration.py`
- `run_migration_wizard.bat`

Everything new lives in one new folder, `scripts/standalone/`, so the tool you've already demoed to management keeps working exactly as it does today, completely independent of this effort.

## 2. Why split it up

Checked how Cisco's own Secure Firewall Migration Tool structures this first: FMT scopes by *feature* in one wizard (shared vs. device-specific policy), with only per-rule skip controls during its Optimize/Review step — not clean objects-only/NAT-only runs. Phases: Parse → Optimize & Review → Validate → Push, with a Pre-Migration Report bucketing every item as *fully migrated / partially migrated / unsupported / ignored*. What you asked for is more modular than Cisco's own tool, and that same four-bucket taxonomy is reused below for validation, since it's a real published standard rather than something invented for this project.

Also confirmed while researching: `docs/cisco_fmt_feature_comparison.md` in your repo claims ACP rule migration is already at parity with FMT. The actual code only locks the target policy and logs a placeholder (`replicate_config.py:3389-3401`) — ACL/ACP rule push was never built. That gap carries through to script 6 below.

## 3. Input: same parser, either source

Confirmed directly against a per-peer extract in `output/` — the file your VPN extraction script produces is genuine ASA config syntax (`!` comments, real `object network`/`object-group network`/`nat (...)` lines), just filtered to one peer. So every new script accepts either a full ASA running-config or one of these per-peer extracts via the same `--source` flag, parsed by the same untouched `CiscoConfigParser` — no new parsing logic needed, and no change to `extract_vpn_config.py` either.

## 4. Architecture

```
scripts/standalone/
├── fmc_toolkit.py                          # shared engine — not meant to be run directly
├── step1_migrate_network_objects.py
├── step2_migrate_network_object_groups.py
├── step3_migrate_service_objects.py
├── step4_migrate_service_object_groups.py
├── step5_migrate_nat_rules.py
├── step6_migrate_access_control_policy.py  # placeholder — see §5
└── step7_validate_migration.py             # independent, run-anytime validator
```

`fmc_toolkit.py` is built by **copying** (not importing) the proven parts of `replicate_config.py` — auth, retry/backoff, pagination, bulk-POST-with-batching-and-approval — into a new file, fixing four issues along the way since these are new files regardless:

1. **Broader retry coverage.** Today's retry loop only catches `requests.exceptions.ConnectionError`; a plain read timeout (`ReadTimeout`) is a sibling exception, not a subclass, so it skips retry entirely. The new helper catches the full `requests.exceptions.RequestException` family.
2. **Every bulk-create response verified item-by-item**, not trusted off a `200`/`201` status code alone — a partial-success response no longer gets counted as fully successful.
3. **Value + fingerprint matching, always on** (detailed in §7) — the mechanism that lets a script recognize its own earlier `DTA_`-prefixed output on a fresh restart, with no dependency on any state file.
4. **Per-category resumable state**, written after every batch (`output/standalone_state_<script>_<source>.json`, atomic write same as `migrate_apply.py` already does) — fast resume on top of the value-matching safety net.

**Open decision:** the alternative to one shared file is fully independent scripts with everything duplicated six times (~150KB × 6, any future fix needs six edits). Shared helper is the recommendation; flag if you'd rather have full duplication instead.

Company policy stays intact everywhere: batch size fixed at 10 (not a flag), `DTA_` prefix + `Deployed_Through_API` description on every create, mandatory human approval before each batch is sent, dry-run preview by default, no credential ever written to disk or logged (§9).

## 5. The scripts

| # | Script | What it does | Reuses / rebuilds from |
|---|--------|---------------|-------------------------|
| 1 | `step1_migrate_network_objects.py` | Creates Host/Network/Range/FQDN objects. Run first. | `translate_network_objects_to_fmc()` (`replicate_config.py:1875`, push block `2960-2990`) |
| 2 | `step2_migrate_network_object_groups.py` | Creates network object-groups. Verifies member objects exist on FMC first; names the specific missing one if not. | `translate_network_groups_to_fmc()`, `_post_groups_in_dependency_order()` (`1975, 2668, 3034-3058`) |
| 3 | `step3_migrate_service_objects.py` | Creates TCP/UDP/ICMP/protocol port objects. Independent of 1-2. | `translate_service_objects_to_fmc()` (`1909, 2992-3032`) |
| 4 | `step4_migrate_service_object_groups.py` | Creates service/port object-groups, including synthesizing named objects for inline literal members (e.g. `service-object tcp destination eq 8000` with no named object behind it) — logged separately from step 3's normal output. | `translate_service_groups_to_fmc()`, `expand_literal_service_group_members()` (`2027, 2462, 3060-3081`) |
| 5 | `step5_migrate_nat_rules.py` | Creates NAT rules (Auto/Object NAT + Manual/Twice NAT), including its own zone-mapping prompt. Needs 1-4 done first. Same inline-literal synthesis note as step 4, for bare IP literals in `nat` lines. This is the one that broke last time — now has its own resumable state, independent of every other category. | NAT block (`3083-3387`), `expand_literal_nat_addresses()`, `_build_pat_options()`, `_resolve_nat_service_pair()` |
| 6 | `step6_migrate_access_control_policy.py` | **Not extractable — genuinely new code.** Current engine never writes ACP/ACL rules. Recommend scoping this as a separate follow-up once 1-5 are proven, not bundling it into this batch. |
| 7 | `step7_validate_migration.py` | Independent, read-only, run-anytime. See §8. |

Every script runs standalone: `python scripts/standalone/step1_migrate_network_objects.py --source input/your_config.txt`. Each parses the source itself, shows a dry-run preview, prompts for FMC credentials interactively, and never writes until you approve each batch.

## 6. Dependency order & cross-script rules

Order: 1 → 2 → 3 → 4 → 5 (3 can run anytime before 4). Each script that depends on another's output checks live FMC — not a local file — before building its payload, and stops with a specific, named error ("group X references object Y, not found on FMC — run step1 first") rather than silently building something incomplete.

## 7. Duplicate/resume safety — the core mechanism

Worked through against your own example (host objects, `UK_PAM_DE_SRV`, service objects, `GRP_WEB_TRAFFIC`): every script checks by **value, plus the `DTA_` name prefix and `Deployed_Through_API` description together** as a fingerprint — never by name alone, and never by value alone either (a value-only match could be an unrelated, genuinely pre-existing FMC object; the fingerprint proves it's this tool's own earlier output). For a group, the check requires the **full, exact member set** to match — a partial match is reported as a mismatch needing your review, never silently skipped and never silently overwritten.

This is stronger than the resumable state file: the state file makes resuming *fast* (skip straight to the next batch without re-checking), but the value+fingerprint check is what makes a **truly cold restart safe** — the recognition lives on the FMC itself, not in any local file that could be lost, deleted, or left behind on a different machine.

## 8. Connection-loss handling

Four distinct failure modes, each handled differently:

1. **Brief network blip** — covered by the broadened retry/backoff in `fmc_toolkit.py` (§4, fix 1).
2. **FMC session/token expiring on a long run** — proactive refresh earlier than today's 25-minute mark; a genuine refresh failure re-prompts for the password right then (§9) instead of failing silently on the next request.
3. **The process itself dying** (closed terminal, sleep, crash, Ctrl+C) — the per-category state file (§4, fix 4) means a re-run picks up at the next unpushed batch, with no state lost.
4. **The ambiguous case** — connection drops while a create request is in flight, so the script can't tell from the exception alone whether it landed. Before retrying any write, the script re-checks (read-only) whether the specific items in that batch already exist by value+fingerprint; only retries if they genuinely don't. GETs are safe to retry blindly; POSTs to a bulk-create endpoint are not, so they're never blindly retried.

## 9. Credential handling

Password is captured once via `getpass.getpass()` — never a `--password` flag, never an environment variable (both leak via shell history or process listing) — and wiped from memory immediately after the first login, same as today. If a token refresh genuinely fails later in a long run, the script re-prompts right then, uses the password for that one re-auth call, and wipes it again immediately — so the exposure window is always "the instant it's actively needed," never the full run. Neither the password nor the bearer token is ever written to a log line, exception message, state file, batch-preview JSON, or report file — extending the existing `mask_psk()` pattern (`replicate_config.py:25-29`) to cover both, plus a logging filter as a backstop and a self-test that greps every written output file to confirm neither secret ever appears. TLS verification stays on by default; the existing self-signed-cert opt-in is preserved as-is. Optional, not default: OS credential-store integration (`keyring`) for anyone who wants to avoid retyping across separate sessions — flagged as a deliberate trade-off, not something to default to.

## 10. Validation — two layers

**Layer 1 (inside every `stepN` script):** immediately after each batch, re-fetch what was just created and diff it against what was sent (catches a partial-success `200`). At the end of the run, re-fetch the whole category fresh and cross-check against 100% of the matching source items, not just what was attempted this run.

**Layer 2 (`step7_validate_migration.py`):** independent of every other script — re-parses the source from scratch, re-fetches live FMC from scratch, zero dependency on any state file. Classifies every source item using Cisco's own Pre-Migration Report taxonomy, plus two categories added because they're the exact bugs already found in this codebase:

| Verdict | Meaning | Basis |
|---|---|---|
| PASS — Fully Migrated | Exists on FMC, value/membership matches source exactly | Cisco FMT "fully migrated" |
| WARN — Partially Migrated | Exists but with a known, logged deviation (renamed for a collision, no zone restriction because an interface wasn't mapped, etc.) | Cisco FMT "partially migrated" |
| FAIL — Missing | No matching FMC object at all, by name or value | Cisco FMT "ignored," reported as FAIL here |
| FAIL — Duplicate | More than one FMC object plausibly maps to the same source item | New — the exact "recreated with a new name" bug, now an automatic check |
| FAIL — Mismatched | Object exists under the expected identity but its value/membership differs from source | New — same class of check as `detect_same_name_value_mismatches()`, run after the fact against live truth |
| INFO — Not Attempted | Out of scope (ACP/ACL rules) | Cisco FMT "unsupported" |

Deployment itself is checked against FMC's real task-status API (`SUCCEEDED`/`FAILED`/`REJECTED`, already used in `replicate_config.py:1193-1208`), not a `202 Accepted` on the POST. Every non-PASS item is named individually with a reason — never just a count. A timestamped report is written every run. Exit code: 0 = clean, 1 = WARN present (review, not necessarily broken), 2 = FAIL present (do not deploy).

## 11. Recommended rollout sequence

1. Build against a **lab FMC**, not production.
2. Deliberately try to break it the way it broke last time — kill the connection mid-run, let a token sit past expiry, interrupt a batch — rather than assuming the fixes hold.
3. Run `step1` against a small object set first, then work up through the sequence, before attempting a full-scale NAT push again.
4. Run `step7_validate_migration.py` after every stage, and before ever presenting results again.

## 12. Open decisions still needing your call

1. Shared `fmc_toolkit.py` (recommended) vs. fully independent, fully duplicated scripts.
2. Build `step6` (ACP/ACL) now as new functionality, or defer it to a later phase.
3. Split `step5` further (Auto-NAT vs. Manual/Twice-NAT as two separate scripts) or keep it as one.
4. Confirm the WARN/FAIL boundaries and exit-code contract in §10 — e.g., should WARN also block deployment, not just FAIL?
5. `keyring`/OS credential-store support — include as an opt-in flag, or leave out entirely for now?

Once these are settled, the next step is building `scripts/standalone/` — nothing else changes.
