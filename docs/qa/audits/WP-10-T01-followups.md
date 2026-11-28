# Audit WP-10 T1 follow-ups — guard caddy-data backup and fix restore cleanup command (#10)

Date: 2026-11-28   Commit audited: 96e19d3   Auditor: Claude   **Result: PASS after fixes** (fixes committed to the PR branch)

## Gate re-run (Claude's workspace)

| Gate | Builder's run | Claude's run (after fixes) |
| --- | --- | --- |
| G1 guards, G2 fwexpert, G3 unit, G4 ruff + mypy, G5 shellcheck, G6 compose, G8 how-to, G9 OPA | PASS | PASS |
| G7 database | — | PASS |
| CI on the PR head | All four jobs green | Re-run on the fix commit |

The fixed restore command was run against `alpine:3.22` busybox with a bind-mounted test
volume: with the archive present it removes hidden files and restores (exit 0); with the archive
missing it exits 1 with `tar: can't open '/b/caddy-data.tgz'` and leaves the volume untouched.

## Acceptance criteria

| # | Criterion | Proven by | Verdict |
| --- | --- | --- | --- |
| a | `do_backup` backs up `caddy-data` only when `gai_caddy-data` exists, logging the skip otherwise | `test_do_backup_caddy_volume_guard_runtime[True/False]`, `test_install_does_not_autofallback_job_user_and_backs_up_caddy_data` | Met |
| b | Restore docs use `find /data -mindepth 1 -delete` for OpenBao and Caddy | `test_restore_docs_use_find_delete_instead_of_rm_rf_glob` | Met, but the change introduced F1 and F2 |
| c–d | Unit tests and `tools/qa/check.sh` pass | G1–G9 | Met |

## Findings

| ID | Sev | Area | File | Finding | Fix | Status |
| --- | --- | --- | --- | --- | --- | --- |
| F1 | **S1** | B3 safety, B8 docs | `docs/how-to/08-operate-the-portal.md` F2 step 2 | The Caddy-only CA restore gained a command that empties and restores `gai_openbao-data`, while step 1 stops only `caddy`. Following the guide overwrites the storage of a **running** OpenBao, and without the matching `openbao-init.json` (operations.md step 3) the vault may not unseal: secrets lost or corrupted. The step's Purpose still described Caddy only. | OpenBao line removed; F2 restores only Caddy and points to the full procedure in `docs/operations.md`, which stops every service first. New test `test_caddy_only_restore_does_not_touch_openbao`. | Fixed by Claude |
| F2 | **S2** | B4 correctness | `docs/operations.md` steps 3–4, how-to F2 step 2 | `find … -delete && tar xzf …` empties the volume **before** finding out whether the archive exists. This PR makes `caddy-data.tgz` optional, so restoring a backup taken before Caddy was installed wipes `gai_caddy-data` and then fails. The same applies to a missing or damaged `openbao-data.tgz`. | Each restore first runs `tar tzf <archive> >/dev/null`; nothing is deleted unless the archive reads. Docs explain `tar: can't open` (no Caddy in that backup: skip the step). The doc test now requires the check on every restore command line. | Fixed by Claude |
| F3 | S4 | B8 docs | how-to Part F intro | Said every backup contains `caddy-data.tgz`. | Notes that it is skipped, with the log line, before Caddy is installed. | Fixed by Claude |
| F4 | S4 | B7 tests | `tests/unit/test_gaictl_cli.py` | `head -n -1` in the runtime test is GNU-only; fine on the Ubuntu VM and CI, would fail on macOS. | None needed now. | Note |

## Code review (B10)

| ID | File:line | Bug or error | Fix commit | Regression test |
| --- | --- | --- | --- | --- |
| — | `install.sh` `do_backup()` | None. `docker volume inspect` also fails if the daemon is down, but `pg_dumpall` earlier in the function fails first under `set -e`, so a silent skip can't hide that. | — | — |

## Mutation checks

| Mutation | Expected failing test | Result |
| --- | --- | --- |
| Drop the `tar tzf` check from a restore command | `test_restore_docs_use_find_delete_instead_of_rm_rf_glob` | Fails (verified) |
| Put the OpenBao restore back into how-to F2 | `test_caddy_only_restore_does_not_touch_openbao` | Fails |
| Remove the `docker volume inspect` guard | `test_do_backup_caddy_volume_guard_runtime[False]` | Fails |

## Follow-ups carried forward

None.
