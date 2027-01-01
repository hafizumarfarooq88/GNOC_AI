# Audit WP-20 T12: fix T12 backup defects D-5..D-9, D-12, D-13, D-15, D-18, D-19 (#99)

Date: 2027-01-01   Commit audited: `718d35f` (branch `fix/t12-backup-defects-batch`)   Result: **FAIL**

Auditor: Claude (independent QA). Builder: Antigravity. Lab devices were not touched during this audit.

**Verdict in one line:** 8 of the 10 defects are fixed at the root, and every PR regression test
fails on `main` and passes on the branch. Two S2 findings are still open, so the PR cannot merge yet.
AUDIT-T12B-1: an FMC change that matches an FCR is still flagged as drift. AUDIT-T12B-2: the first
startup backup after the upgrade flags one false drift on every IOS/IOS-XE device. AUDIT-T12B-3
is also S2 because a step of the final plan was not built: there is no GET retry, so one timeout
fails the whole FMC backup.

## Gate re-run (B1)

| Command | Result |
| --- | --- |
| `git merge-tree --write-tree origin/main 718d35f` (origin/main = `22f1642`, includes #95, #97, #98, #100) | clean, no conflicts (tree `ce08713`) |
| `flock /tmp/gai-check.lock tools/qa/check.sh --quick` | `RESULT: PASS` (G1, G2, G3, G3a, G3b, G4 ruff, G4 mypy, G5, G6, G8, G9, G9a, G10, G13, G14, G16a PASS; G7/G11/G12 and later skipped by `--quick`) |
| `pytest -q` on the touched suites + `tests/guards` | `758 passed` |
| Throwaway Postgres (`pgvector/pgvector:0.8.7-pg16-bookworm`, port 55437): `alembic upgrade head`, `downgrade 0023`, `upgrade head`, `downgrade base`, `upgrade head` | all succeeded, `alembic current` = `0024 (head)` |
| `pytest -q tests/db` on that database | `195 passed` |
| `pg_proc` for `worker_fcr_changes_for_manager` | `prosecdef=t`, ACL `{postgres=X, gai_worker=X}`, `search_path=pg_catalog, gai` (no PUBLIC or gai_api execute) |
| Vitest (pinned `NODE_IMAGE`) `backups.test.tsx`, `devices.test.tsx` | `12 passed` on the branch; the same tests on `main` sources: `3 failed` (both D-15 cases + retry) |
| `ruff check gai tests` / `mypy gai` | pass / `no issues found in 136 source files` |
| `shellcheck install.sh deploy/lib.sh bin/gaictl` | only SC1091 info notes (as on main); G5 PASS |
| New audit tests `tests/unit/test_qa_audit_t12_backup.py` | `6 xfailed`; with `--runxfail` all 6 fail for the stated reason |
| Fixtures: IPv4 literals added by the diff | only 192.0.2.x, 127.0.0.1, 255.255.255.255; `tests/guards/` unchanged |

Containers: `gai-audit99-pg` was removed after the DB run, and the Vitest containers ran with `--rm`.
I did not run the full `check.sh` (G11, G12, G17, G18). The merge preview (origin/main `22f1642` + `718d35f`, tree `ce08713`) ran
`tests/unit/test_portal_stack_config.py`, `test_observability_config.py`, `test_configstore.py`,
`tests/api/test_rbac.py` and `tests/guards`: `914 passed`.

## Defect table (B2)

"Fails on main" means I ran the PR's new tests against `origin/main` sources (PR test files copied
into a `main` worktree): 12 Python tests and 2 web tests failed there, and all of them pass on the branch.

| Defect | Root cause removed? | PR test fails on main / passes on branch | Verdict |
| --- | --- | --- | --- |
| D-5 incomplete FMC export stored | Yes for storing: `_run_fmc_config_backup` (`gai/backups/runner.py:1051`), `run_fmc_export_batch` and `store_fmc_policy_export` refuse any export with `errors`. 429 after 7 tries, 5xx, non-JSON, ReadTimeout and a missing object all land in `errors`, so the device fails and nothing is stored. **Not done:** the plan's bounded retry (AUDIT-T12B-3), and a page set that ends early is not detected (AUDIT-T12B-4). | yes / yes (3 tests) | Partial |
| D-6 FMC drift never checked | Yes, the target-type gate is removed (`store.py:447`) and migration 0024 maps manager to managed devices. But the CLI line matcher cannot match FMC JSON (AUDIT-T12B-1). Export-order noise: none, because rule/object keys are id-based and lists are sorted; reordering gives 0 changed lines, while a real reorder still shows through `metadata.ruleIndex`. | yes / yes | **Finding S2** |
| D-7 `fcr_matched` with no FCR | Yes (`report.py:320-334`). drift+no resolution = `unresolved`; drift + expected/reverted/linked = `resolved`, with the detail in `resolutions`; no drift + matched = `fcr_matched`; otherwise `no_fcr_match` (warn badge). | yes / yes | Pass |
| D-8 no supported TLS option | Mostly: `GAI_VERIFY_TLS` now reaches the worker (compose, lib.sh, stack env); `/etc/gai-jobs/certs` is mounted `:ro`; `--ca-bundle`/`--insecure` were added; the hint names real options; a typo such as `GAI_VERIFY_TLS=flase` is taken as a CA path and fails closed. Weak points: AUDIT-T12B-6 and -7 (insecure allowed from the worker, no log line when TLS is off), and AUDIT-T12B-8 (the docs say host scripts read `gai.env`; they read `jobs.env`). The factory certificate (no SAN) still needs verification turned off for every FMC; the lab report asked for a per-FMC pin (follow-up). | yes / yes (3 tests) | Pass with S3 |
| D-9 metrics not writable | Yes. The worker mounts `$GAI_JOBS/metrics`; the directory is `2775 root:gai` in install.sh, lib.sh and gaictl; the writer sets files to `0644` (`gai/metrics_textfile.py:48`); alloy reads `:ro`. `GaiFmcBackupStale` still has no producer: no timer or schedule runs `fmc-system-backup-check.py` (AUDIT-T12B-9). No drift alert exists, which is documented as by design in guide 11 §12. | yes / yes | Pass with S3 |
| D-12 IOS `Using N out of M bytes` | Yes for new captures. Upgrade path not handled (AUDIT-T12B-2, S2). The pattern is not limited to the header (AUDIT-T12B-5). | yes / yes | **Finding S2** |
| D-13 rename = remove + add | Yes. Entities are keyed by stable id and labelled by the new name. I checked renames of a policy and an object and a rule without an id: each gives only the `name` lines. | yes / yes | Pass |
| D-15 portal sends `running` | Yes. All five call sites plus the `api.ts` default send `all`; the API default (`routes/backups.py:211`) and scheduled runs (`worker/schedules.py:433`) are `all` too. | yes / yes | Pass |
| D-18 unexpected result dropped | Yes. The `else` branch records a `failed` outcome (`UnexpectedActivityResult`) and logs through `workflow.logger`; it does not change commands, so replay is safe. | yes / yes | Pass |
| D-19 revert flagged as drift | A decision. It matches WP-20 ("Unmatched changes set drift=true"; resolution is an audited engineer action). Documented in guide 11 §8 and tested in `tests/db`. | n/a / yes | Pass |

## Findings

| ID | Severity | Area | File:line | Finding | Fix | Status |
| --- | --- | --- | --- | --- | --- | --- |
| AUDIT-T12B-1 | **S2** | B2/B4 (D-6) | `gai/configstore/drift.py:162-203`, `gai/configstore/store.py:447` | FMC exports go through the CLI line matcher. Structural JSON lines (`{`, `}`, `"enabled": true,`, `"objects": [`) never match an FCR, so any FCR-authorised FMC change other than a pure rename is `drift=true`. Reproduce: an FCR `plan_change` whose payload equals the new rule gives `matched_fcr_ids=[7]` and `drift=True`, with `changed_lines=15`. Expected: `drift=False`. Every GAI-deployed FTD change would appear under Unexpected changes. The PR's DB test covers only a one-line rename. | For `fmc_policy_export`, match per changed entity: the entity's id or name in the FCR objects means matched, and structural-only lines are ignored. Keep the CLI matcher for CLI platforms. | returned |
| AUDIT-T12B-2 | **S2** | B4 upgrade (D-12) | `gai/configstore/store.py:431-447`, `gai/drivers/ios.py:53` | Stored previous startup versions still contain `Using N out of M bytes`. After the upgrade, the first startup backup of each IOS/IOS-XE device stores a new version with 1 removed line and `drift=True` (no FCR). The result is one false unexpected change per IOS device across the fleet, each needing an audited resolution. Reproduce: `test_audit_t12b_2_...` gives `changed_lines=1, drift=True`. | Re-normalise the previous stored text with the current normaliser before the diff and drift match (this covers every future normaliser change), or add a one-off upgrade step. | returned |
| AUDIT-T12B-3 | **S2** (plan item missing) | B2/B5 (D-5) | `gai/fmc/client.py:424-469` | The final plan (D-5, first bullet) requires 1-2 retries on `Timeout`/`ConnectionError` for GETs. Not built: `_request_get` retries only 429 and 401. The lab run saw 3 ReadTimeouts in one export, so the FMC backup will now fail often. That is safe, but the FMC then gets no backup and `GaiWorkerJobFailed` fires. | Add bounded retries with backoff for idempotent GETs on `Timeout`/`ConnectionError` (and optionally 502/503/504). | returned |
| AUDIT-T12B-4 | S3 | B4 (D-5) | `gai/fmc/client.py:478-542` | `get_all` returns a short list when a page set ends before `paging.count` (no `next` link). A cut-short page set is then stored as a complete export, with objects "deleted". Pre-existing and not seen in the lab, but it is one of the partial-export paths. | Compare the item total with `paging.count` and raise `FmcError` on a mismatch. | follow-up |
| AUDIT-T12B-5 | S3 | B4 (D-12) | `gai/drivers/ios.py:53` | The new pattern strips any line of the form `Using N out of M bytes[, anything]` anywhere in the config, including inside a `banner`. A banner change on such a line is hidden, and the line is missing from the stored normalised backup. | Strip it only as a leading header (before the first config line), or drop it inside banner blocks. | follow-up |
| AUDIT-T12B-6 | S3 | B3 (D-8) | `gai/worker/allowlist.py:395-400` | `--insecure` is not in `blocked_flags` for `device-backups-run.py`, so a job started through the worker (agent or API) can turn FMC TLS verification off, and the FMC password would then go to an unverified peer. The same gap exists, pre-existing, for `fmc-policy-config-backup.py`. Operators already have `GAI_VERIFY_TLS`. | Add `--insecure` to `blocked_flags` for both scripts. | follow-up |
| AUDIT-T12B-7 | S3 | B3 (D-8) | `gai/backups/runner.py:1015`, `gai/fmc/client.py:246` | When verification is off (`GAI_VERIFY_TLS=0` or `--insecure`), GAI writes no log line and no result-line marker; the only sign is urllib3's `InsecureRequestWarning`. So the insecure mode is silent, which is what the D-8 brief asked to avoid. | Log one `WARNING` per FMC per run ("TLS verification is OFF for <fmc>") and add `tls=unverified` to the result `changes`. | follow-up |
| AUDIT-T12B-8 | S3 | B8 docs (D-8) | `docs/how-to/08-operate-the-portal.md:891`, `docs/how-to/11-device-backups.md:590-614`, `gai/fmc/client.py:60-67` | The guides say that setting `GAI_VERIFY_TLS` in `/etc/gai/gai.env` applies to "host jobs" and "host scripts". Hand-run scripts load `/etc/gai-jobs/jobs.env` (guide 13 §1, line 76), so a host run still verifies with system CAs. The TLS error hint gives the same advice to CLI users. | Say that `gai.env` covers the worker (portal and scheduled runs), and that host runs need `GAI_VERIFY_TLS` in `jobs.env` or `--ca-bundle`. Also move the new `###` section out of the middle of the numbered list in guide 11 §10. | follow-up |
| AUDIT-T12B-9 | S3 | B2 (D-9) | `deploy/prometheus/alerts.yml:86`, `deploy/systemd/` | `fmc_backup.prom` is now writable, but nothing runs `fmc-system-backup-check.py` on a timer or schedule, so `GaiFmcBackupStale` still cannot fire without a manual run. This is in D-9's "Suspected" text; the plan did not take it. | Add a systemd timer (or a worker schedule) for the check, with a guide update. | follow-up |
| AUDIT-T12B-10 | S4 | B4 | `gai/fmc/export.py:754-755` | An object reference whose type is not in `OBJECT_ENDPOINTS` is skipped without a warning, so it is left out of the export quietly. It is stable (no flapping), but a warning would make the gap visible. | Append a warning. | note |
| AUDIT-T12B-11 | S4 | B10 | `web/src/features/backups/BackupJobPanel.tsx:151` | **Retry failed devices** always sends `all`, even when the original job was started through the API with `running`. The job row does not store `backup_kind`. | Store and echo `backup_kind` on the job, or accept this as is. | note |

## Tests added by the audit

`tests/unit/test_qa_audit_t12_backup.py`: each test is `xfail(strict=True, reason="AUDIT-T12B-n: ...")`.
Per the strict-xfail merge order, each test must merge in the same commit as its fix, never on its own.

| Test | Finding |
| --- | --- |
| `test_audit_t12b_1_fmc_rule_added_by_matching_fcr_is_not_drift` | AUDIT-T12B-1 |
| `test_audit_t12b_2_ios_header_normaliser_change_does_not_flag_drift_on_upgrade` | AUDIT-T12B-2 |
| `test_audit_t12b_3_fmc_get_retries_one_transient_read_timeout` | AUDIT-T12B-3 |
| `test_audit_t12b_4_fmc_get_all_refuses_pagination_cut_short` | AUDIT-T12B-4 |
| `test_audit_t12b_5_banner_line_like_size_header_still_diffs` | AUDIT-T12B-5 |
| `test_audit_t12b_6_worker_allowlist_refuses_insecure_for_device_backups` | AUDIT-T12B-6 |

The tests use a fake connection that answers by SQL text, so a fix may reorder or skip queries
without breaking them. They make no network calls (`responses` mocks only) and use RFC 5737 data only.

## Safety and hygiene (B3, A4)

- Read-only: no new write paths. FMC traffic still goes through `FmcClient._request_get` (GET only).
- Credentials: the new error strings pass through `redact_text` / `sanitise_fmc_error`, and no credential is added to argv or logs.
- SQL: `detect_drift_for_device` picks the function name from a literal with two entries; the values stay parameterised.
- Migration 0024: a new file after 0023, with a working `downgrade()`; up/down/up verified. No released migration was edited.
- install.sh: each new `install -d`/`chown`/`chmod` is idempotent; shellcheck gate passes.
- `CLAUDE.md` says every change that affects operating GAI updates `docs/how-to` in the same commit. The PR updates guides 08, 11 and 13; AUDIT-T12B-8 covers what they get wrong.

## Mutation checks

| Mutation | Expected failing test | Result |
| --- | --- | --- |
| Remove the D-5 `if export_obj.errors` guards (main code) | 3 D-5 tests | fail on main |
| Restore the `target_type == "device"` gate | D-6 unit test | fails on main |
| Revert the `report.py` status logic | D-7 test | fails on main |
| Remove the `Using` strip pattern | D-12 test | fails on main |
| Revert to name-based FMC entity keys | D-13 test | fails on main |
| Remove the D-18 `else` branch | D-18 test | fails on main |
| Change `backup_kind` back to `running` | D-15 Vitest (2 files) | fail on main |

No mutmut or Stryker run was made for this audit.

## Follow-ups carried forward

1. Fix AUDIT-T12B-1, -2 and -3 (S2) on this branch, each with its audit test turned from xfail into a passing test.
2. AUDIT-T12B-4 to -9 (S3) as tracked follow-ups. Also a per-FMC certificate pin or per-manager verify setting for factory certificates (lab note on D-8).
3. Lab re-test after `install.sh --upgrade` (PR "Needs lab verification"), including one unchanged IOS startup backup to confirm AUDIT-T12B-2 is fixed.

## Follow-up (Claude, 2027-01-01)

Fixed on the PR branch before merge, each with its audit test (xfail marker removed in the same commit): AUDIT-T12B-1 (FMC drift is matched per entity - rule, object, policy - by name or id, not per JSON line; an unauthorised FMC edit still drifts, and a reordered export gives no change), T12B-2 (the previous version is cleaned with the current normaliser before comparison, so a new cleaning rule never shows as drift), T12B-3 (FMC GETs retry timeouts and connection errors with back-off; TLS errors are not retried), T12B-4 (paging that ends before paging.count is refused as a partial list), T12B-5 (the IOS size header is removed only among the leading header lines, never inside a banner), T12B-6 (--insecure is blocked through the worker allowlist for device-backups-run.py and fmc-policy-config-backup.py). Also: the masking property test no longer generates a secret that is part of the fixed text (flaky "commun" in "community"). Open as follow-ups: T12B-7 (log line when FMC certificate checking is off), T12B-8 (guides: host scripts read jobs.env), T12B-9 (schedule fmc-system-backup-check.py), T12B-10, T12B-11.
