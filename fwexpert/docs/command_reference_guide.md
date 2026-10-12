# Command Reference Guide — Every Script, What It Does, What It Depends On

A single-page cheat sheet for running each script manually. For narrative walkthroughs see
`docs/lab_fmc_walkthrough.md` (wizard) and `standalone_scripts_operator_guide.md` (step1-step7).

> **PowerShell users:** every command below is written as plain `python ...` and pastes directly
> into PowerShell as-is — except any placeholder still wrapped in angle brackets, e.g.
> `YOUR_NAT_POLICY_UUID` below is already safe, but if you see a literal `<something>` anywhere,
> replace the whole `<something>` (brackets included) with your real value first. PowerShell
> reserves `<`/`>` for redirection and errors with `The '<' operator is reserved for future use`
> if you paste one as-is.

**One-time setup, before any script below:**
```bash
pip install -r requirements.txt
```

---

## Group A — Parse / Fetch (no dependencies on each other)

| Script | What it does | Command |
|---|---|---|
| `parse_cisco_config.py` | Parses a raw ASA/FTD running-config text file into structured JSON (objects, groups, NAT, ACLs, VPN config, routes). The foundation every other script's `--source`/`--config` reading builds on. | `python scripts/parse_cisco_config.py --file input/asa_running.txt --output output/parsed_config.json` |
| `fetch_asa_vpn.py` | Connects live to a Cisco ASA over SSH (Netmiko), pulls `show running-config`, and parses it the same way `parse_cisco_config.py` does. Omit `--password` to be prompted securely instead of passing it on the command line. | `python scripts/fetch_asa_vpn.py --host 192.168.1.1 --username admin --output output/parsed_asa_live.json` |
| `fetch_fmc_vpn.py` | Connects live to Cisco FMC via REST API and retrieves Site-to-Site VPN settings and network objects. Omit `--password` for a secure prompt. TLS verification on by default (`--ca-bundle` / `--insecure` to override). | `python scripts/fetch_fmc_vpn.py --host fmc.domain.local --username admin --output output/parsed_fmc_live.json` |
| `extract_vpn_config.py` | Pulls just the VPN-relevant slice (crypto map, encryption-domain ACL, IKE proposal, tunnel-group, NAT exemptions, local/remote networks) for **one specific peer** out of a larger running-config. Only `--peer-ip` is required — everything else is auto-detected. | `python scripts/extract_vpn_config.py --source input/asa_running_config.txt --peer-ip 203.0.113.5` |

**Dependency note:** none of these four depend on each other. `extract_vpn_config.py`'s output file is plain ASA syntax, so it can itself be used as the `--source` for any migration script below if you only want to migrate one VPN peer's footprint instead of the whole config.

---

## Group B — Change Request Analysis (paired)

| Script | What it does | Command | Depends on |
|---|---|---|---|
| `analyze_change_request.py` | Compares a firewall change-request document (`.docx`/`.md`/`.txt`) against a parsed configuration to flag whether the requested flow already exists, is redundant, or is genuinely new. | `python scripts/analyze_change_request.py --config output/parsed_config.json --request examples/sample_change_request.docx` | **Requires** the JSON produced by `parse_cisco_config.py` (`--config`). |
| `generate_config_changes.py` | Generates the ASA CLI commands or FMC REST API JSON needed to implement a change request (e.g. whitelist a blocked flow). `--config` is optional but avoids generating duplicate objects/rules. | `python scripts/generate_config_changes.py --request examples/sample_change_request.docx --platform asa --output output/changes.txt` | Optional: parsed JSON from `parse_cisco_config.py` via `--config`. |

---

## Group C — Full-Engine Migration (original combined workflow)

This is the "migrate everything in one run" path — objects, groups, and NAT together. `migrate_plan.py` + `migrate_apply.py` (or the wizard, which wraps the same engine) is the recommended way to push live; `replicate_config.py --push` is the older, lower-level single-command alternative.

| Script | What it does | Command | Depends on |
|---|---|---|---|
| `reconcile_migration.py` | Offline accuracy gate. Runs the exact same parse → sanitize → dry-run-push pipeline `replicate_config.py --push` uses and reconciles source counts against processed counts, category by category, so silent drops are caught before you ever touch a live FMC. No network calls. Exit code 0 = clean, 1 = review needed. **Run this first, before any live run below.** | `python scripts/reconcile_migration.py --source input/asa_running_config.txt --output output/reconciliation_report.txt` | None (only needs `--source`). |
| `replicate_config.py` | The core migration engine. Offline: generates replicated ASA CLI / Terraform / Ansible output — Terraform output includes objects, network groups, and NAT rules (`fmc_ftd_manual_nat_rule` / `fmc_ftd_auto_nat_rule`), zone-scoped if `--zone-map` is given; a rule that can't be confidently translated is skipped with a comment explaining why, never silently dropped. Ansible output currently covers objects/groups only — NAT is not yet wired into the Ansible playbook generator. With `--push`: writes live objects/groups/NAT to FMC directly — dry-run first, rollback-on-fail available, one combined run, older post-push "continue to next batch?" prompt (not the resumable plan/apply engine below). | Offline: `python scripts/replicate_config.py --source input/asa_running_config.txt --target-platform terraform --output output/replicated_config.tf --zone-map zones.json --nat-policy-uuid YOUR_NAT_POLICY_UUID`  Live push: `python scripts/replicate_config.py --source input/asa_running_config.txt --push --fmc-host fmc.domain.local --fmc-user admin --dry-run --rollback-on-fail --zone-map zones.json --nat-policy-uuid YOUR_NAT_POLICY_UUID --acp-uuid YOUR_ACP_UUID --deploy` | None to run; strongly recommended you run `reconcile_migration.py` against the same `--source` first. For Terraform, `--nat-policy-uuid` is optional — omit it and the `.tf` declares a `nat_policy_id` variable to fill in instead. |
| `migrate_plan.py` | Step 1 of 2. **Read-only** against the FMC — connects, pulls current objects/groups/zones/NAT, and computes exactly what would be created/reused/renamed. Writes `output/migration_plan_<timestamp>.json` (machine-readable, consumed by `migrate_apply.py`) and a human-readable `.txt` report for review/sign-off. Nothing is ever written to the FMC by this script. | `python scripts/migrate_plan.py --source input/asa_running_config.txt` | None to run; recommend `reconcile_migration.py` first. |
| `migrate_apply.py` | Step 2 of 2. Loads the plan JSON, re-checks live FMC state hasn't drifted since planning (refuses to apply a stale plan unless `--force`), then pushes exactly the approved plan — batch by batch, each batch shown and approved before it's sent, resumable via `output/apply_state_<plan>.json`. | `python scripts/migrate_apply.py --plan output/migration_plan_2026-08-20_1200.json` | **Requires** a plan file from `migrate_plan.py` (`--plan`, required flag). |
| `migrate_wizard.py` (or double-click `run_migration_wizard.bat` on Windows) | No-JSON, no-flags guided wrapper around the exact same `replicate_config.py` engine as above — plain yes/no and pick-a-number prompts, connects to FMC to show you real zones/policies to choose from, dry-run preview automatically, explicit confirmation before any live write. Best option for a live presentation with a non-technical audience. | `python scripts/migrate_wizard.py`  (Windows: double-click `run_migration_wizard.bat`) | None — self-contained; internally reuses the same engine as `replicate_config.py`. |

**Do not mix Group C and Group D against the same source file in the same demo unless you mean to** — both create real FMC objects; running both is safe (duplicate-prevention by value+fingerprint applies across both), but for a clean live walkthrough pick one workflow to present.

---

## Group D — Standalone Per-Category Scripts (`scripts/standalone/`)

Same safety model as Group C (dry-run preview, one top-level "proceed?", every batch shown and approved before sending — **batch size is now prompted interactively each run, 1–1000, default 10**, no longer fixed), but split so you can demo — or resume — one object category at a time. Every script re-checks the live FMC by value before creating anything, so re-running any of them is always safe.

```
step1  -->  Network objects              (first)
step2  -->  Network object-groups        (needs step1)
step3  -->  Service objects              (any time before step4)
step4  -->  Service object-groups        (needs step3)
step5  -->  NAT rules, Static+Dynamic combined   (needs step1-4)
   -- or, instead of step5 --
step5a -->  NAT rules, Static only        (needs step1-4)
step5b -->  NAT rules, Dynamic only       (needs step1-4)
step6  -->  Access Control Policy         STUB -- prints why, exits, does nothing
step7  -->  Validate                      (run after any step, any number of times)
```

| Script | What it does | Command | Depends on |
|---|---|---|---|
| `step1_migrate_network_objects.py` | Creates every `object network` (host/subnet/range/FQDN) not already on the FMC (matched by value, not name). | `python scripts/standalone/step1_migrate_network_objects.py --source input/your_asa_config.txt` | None. Run first — everything else references these objects. |
| `step2_migrate_network_object_groups.py` | Creates every `object-group network`. Checks each member already exists on live FMC before building the group; nested groups posted in dependency order. | `python scripts/standalone/step2_migrate_network_object_groups.py --source input/your_asa_config.txt` | **step1** must have run first (same `--source` file). |
| `step3_migrate_service_objects.py` | Creates every `object service` (TCP/UDP ports, ICMP types, other IP protocols). | `python scripts/standalone/step3_migrate_service_objects.py --source input/your_asa_config.txt` | None — independent of steps 1-2. |
| `step4_migrate_service_object_groups.py` | Creates every `object-group service`. Same member-check/dependency-ordering as step2. Also auto-creates small "synthesized" service objects for inline literal members with no named object behind them (logged separately). | `python scripts/standalone/step4_migrate_service_object_groups.py --source input/your_asa_config.txt` | **step3** must have run first (same `--source` file). |
| `step5_migrate_nat_rules.py` | Creates Auto/Object NAT and Manual/Twice NAT rules, Static and Dynamic together in one run. Prompts to pick target NAT policy and map ASA interfaces to FMC zones. | `python scripts/standalone/step5_migrate_nat_rules.py --source input/your_asa_config.txt` | **steps 1-4** must have run first. Use this **or** step5a+step5b, never both against the same source. |
| `step5a_migrate_static_nat_rules.py` | Same as step5 but Static NAT rules only. Recommended for large/first-time live runs — a Dynamic-rule rejection from FMC can never block or corrupt a Static-rule batch. | `python scripts/standalone/step5a_migrate_static_nat_rules.py --source input/your_asa_config.txt` | **steps 1-4** must have run first. |
| `step5b_migrate_dynamic_nat_rules.py` | Same as step5 but Dynamic NAT rules only. | `python scripts/standalone/step5b_migrate_dynamic_nat_rules.py --source input/your_asa_config.txt` | **steps 1-4** must have run first. |
| `step6_migrate_access_control_policy.py` | **Stub — not implemented.** Prints why (ACL/rule translation was never built, see `replicate_config.py:3389-3401`) and exits (code 3) without touching your source file or the FMC. | `python scripts/standalone/step6_migrate_access_control_policy.py --source input/your_asa_config.txt` | None — does nothing regardless. |
| `step7_validate_migration.py` | **Read-only.** Re-parses the source file and re-reads live FMC from scratch — zero dependency on any state file. Reports every object/group/NAT rule PASS/WARN/FAIL/INFO to a timestamped report. Exit code 0 clean, 1 review needed, 2 something missing/wrong. | `python scripts/standalone/step7_validate_migration.py --source input/your_asa_config.txt` | None to run, but only meaningful **after** whichever steps above you've run. Use `--skip-categories network-objects,network-groups,service-objects,service-groups,nat-rules` to mark categories you didn't migrate this way as INFO instead of a false FAIL. |

**Not run directly:** `scripts/fmc_toolkit.py` is the shared engine all nine step scripts above import — it has no `if __name__ == "__main__"` entry point of its own.

**Resuming any step script:** re-run the exact same command. Each writes its own resumable state file (`output/standalone_state_<script>_<source>.json`) after every batch, and falls back to a live value+fingerprint check even if that file is lost — safe to re-run from scratch, from a different machine, weeks later.

---

## Quick decision guide for a live demo

- **Want one big guided run, minimal typing, safe for a non-technical audience?** → `migrate_wizard.py` (Group C).
- **Want to show the plan-then-approve workflow explicitly, as two separate steps?** → `migrate_plan.py` then `migrate_apply.py` (Group C).
- **Want to demo one object category at a time, pause between them, and control batch size live?** → `step1` → `step2` → `step3` → `step4` → `step5a`/`step5b` → `step7` (Group D) — this is the path already run and validated end-to-end against a real lab FMC today.
- **Want to prove the translation is complete before touching any FMC at all?** → `reconcile_migration.py` (Group C), run it first regardless of which workflow you demo afterward.
