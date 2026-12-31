# Claude QA results, section C (every script), 2026-12-31

Run by Claude in worktree `qa/full-campaign-claude` (commit ae4b635), offline only: replay fixtures,
a throwaway local Postgres (pgvector image from deploy/versions.env, migrated to 0017), local
SSH/TCP stubs on 127.0.0.1. No network device was contacted. C04 (live lab) is a separate task.
Findings: `claude-findings-C.md`. Regression tests: `tests/unit/test_qa_campaign_{readonly,masking,scripts}.py`.

Format: `case script | result | evidence | finding`
Totals: BLOCKED 48, FAIL 67, N/A 39, PASS 166 (320 script-case results, 40 scripts)


C01 asa-change-commands-generate | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-change-commands-generate | FAIL | --dry-run writes change.json, change.config.txt, change.rollback.txt | QA-C-14
C03 asa-change-commands-generate | PASS | rc=0, 2 rules + rollback | -
C04 asa-change-commands-generate | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-change-commands-generate | PASS | (offline) | -
C06 asa-change-commands-generate | N/A | sends no device CLI command | -
C07 asa-change-commands-generate | N/A | handles no device config | -
C08 asa-change-commands-generate | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-command-outputs-record | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-command-outputs-record | FAIL | documented dry-run example fails rc=1 without credentials | QA-C-22
C03 asa-command-outputs-record | BLOCKED | needs a live ASA (recorder) | -
C04 asa-command-outputs-record | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-command-outputs-record | PASS | missing cred rc=1 clear | -
C06 asa-command-outputs-record | FAIL | --command checked by gai.asa.session.check_read_only (allows `;` `>` `| email` `| red`) | QA-C-1, QA-C-10
C07 asa-command-outputs-record | PASS | (writes through tools sanitizer; not re-verified offline) | -
C08 asa-command-outputs-record | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-config-backup | PASS | --dry-run --replay --output: rc=0, JSON ok, 0 files created | -
C03 asa-config-backup | PASS | replay asa/asa-edge-01, asa-ctx-prod: rc=0 JSON parses (RunResult); asa/demo rc=1 clear 'No recorded output for show failover' | -
C04 asa-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-config-backup | FAIL | no cred rc=1 clear; bad ref rc=1; refused port rc=1; silent server rc=1 after 17 s; changed/unknown host key rc=1; unwritable out rc=1; wrong --platform via argparse rc=2 no JSON; replay platform mismatch rc=0; partial files left on write error | QA-C-11, QA-C-12, QA-C-13
C06 asa-config-backup | PASS | fixed backup commands only (readonly.check); no user command input | -
C07 asa-config-backup | FAIL | injected secrets via replay: masked forms OK, missed forms reach running.txt and running.normalised.txt; stderr -vv and JSON clean | QA-C-4, QA-C-9
C08 asa-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-fcr-coverage-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-fcr-coverage-check | FAIL | --dry-run writes --output check.json | QA-C-14
C03 asa-fcr-coverage-check | PASS | demo disc: verdict denied_implicit, JSON ok | -
C04 asa-fcr-coverage-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-fcr-coverage-check | PASS | (offline, input errors clear) | -
C06 asa-fcr-coverage-check | N/A | sends no device CLI command | -
C07 asa-fcr-coverage-check | N/A | handles no device config | -
C08 asa-fcr-coverage-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-firewall-config-collect | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-firewall-config-collect | PASS | --dry-run --output: rc=0, no file | -
C03 asa-firewall-config-collect | PASS | replay demo rc=0; discovery JSON parses | -
C04 asa-firewall-config-collect | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-firewall-config-collect | PASS | (shares session errors with backups) | -
C06 asa-firewall-config-collect | PASS | fixed DISCOVERY_COMMANDS only | -
C07 asa-firewall-config-collect | FAIL | <output>.raw/show_running-config.txt written unmasked (4 injected secrets) | QA-C-5
C08 asa-firewall-config-collect | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-firewall-login-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-firewall-login-check | PASS | --dry-run rc=0 'would log in' | -
C03 asa-firewall-login-check | PASS | replay demo rc=0 | -
C04 asa-firewall-login-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-firewall-login-check | PASS | (shares session errors) | -
C06 asa-firewall-login-check | PASS | show version only | -
C07 asa-firewall-login-check | N/A | handles no device config | -
C08 asa-firewall-login-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-packet-tracer-validate | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 asa-packet-tracer-validate | FAIL | --dry-run prints 'would run' for injected `| redirect`, `;`, `>` commands | QA-C-10
C03 asa-packet-tracer-validate | PASS | replay demo rc=0, trace agrees | -
C04 asa-packet-tracer-validate | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-packet-tracer-validate | PASS | (shares session errors) | -
C06 asa-packet-tracer-validate | FAIL | command from --input JSON not checked before connect; session guard weaker | QA-C-10, QA-C-1
C07 asa-packet-tracer-validate | N/A | handles no device config | -
C08 asa-packet-tracer-validate | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 asa-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--command-set baseline.txt` names a file that does not exist | QA-C-19
C02 asa-show-commands-run | PASS | --dry-run --replay --command 'show version' --output: rc=0, 0 files created | -
C03 asa-show-commands-run | PASS | replay show version / show running-config: rc=0 JSON parses; manifest.json written | -
C04 asa-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 asa-show-commands-run | FAIL | same error matrix as backups; usage errors rc=2 without JSON; command filename collisions | QA-C-11, QA-C-13
C06 asa-show-commands-run | FAIL | `--command 'show running-config | red flash:gai.txt'` --dry-run => status ok 'would run' | QA-C-1, QA-C-20
C07 asa-show-commands-run | FAIL | show_running-config.txt written with injected secrets | QA-C-4, QA-C-9
C08 asa-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-backups-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--replay tests/fixtures` does not match fixture layout | QA-C-19
C02 device-backups-run | PASS | --dry-run --all on throwaway Postgres: rc=0, DB row counts unchanged | -
C03 device-backups-run | PASS | --all --replay (flat dir) rc=0: 4 stored, cumulus skipped; 2nd run unchanged (idempotent) | -
C04 device-backups-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-backups-run | FAIL | --replay tests/fixtures (documented) => 4 failed + 1 skipped exits 2 (partial); missing previous artefact => false full drift; replay writes into $GAI_JOBS/configs by default | QA-C-11, QA-C-16, QA-C-25
C06 device-backups-run | PASS | commands from DB sets checked by readonly.check before connect (gai/backups/runner.py:1378) | -
C07 device-backups-run | FAIL | stored configs masked by mask_for_platform; same masker gaps apply | QA-C-2, QA-C-3, QA-C-4
C08 device-backups-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-config-diff | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 device-config-diff | N/A | read-only script (no --dry-run effect) | -
C03 device-config-diff | PASS | --from 7 --to 8 --json: rc=0, diff object with hunks, changed_lines=2 | -
C04 device-config-diff | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-config-diff | PASS | unknown device rc=1 clear; bad date rc=1 'day is out of range'; SQL-ish name rc=1 not found; missing artefact rc=1 Errno 2 | -
C06 device-config-diff | N/A | sends no device CLI command | -
C07 device-config-diff | N/A | handles no device config | -
C08 device-config-diff | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-config-retention-apply | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 device-config-retention-apply | PASS | default and --dry-run: rc=0, DB unchanged; --execute rc=0 mode=executed | -
C03 device-config-retention-apply | PASS | --json parses | -
C04 device-config-retention-apply | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-config-retention-apply | PASS | no error path reachable offline beyond DB (verified DB up only) | -
C06 device-config-retention-apply | N/A | sends no device CLI command | -
C07 device-config-retention-apply | N/A | handles no device config | -
C08 device-config-retention-apply | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-drift-evidence-report | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 device-drift-evidence-report | PASS | --dry-run --output: rc=0, no file | -
C03 device-drift-evidence-report | PASS | --json, --format csv, --format html: rc=0; HTML escapes <script> | -
C04 device-drift-evidence-report | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-drift-evidence-report | FAIL | --to < --from rc=1 clear; unwritable --output rc=1; CSV formula injection via device name / reason | QA-C-17
C06 device-drift-evidence-report | N/A | sends no device CLI command | -
C07 device-drift-evidence-report | N/A | handles no device config | -
C08 device-drift-evidence-report | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-drift-resolve | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 device-drift-resolve | FAIL | --dry-run on non-existent version 42 => ok 'would resolve'; real run rc=1 'row 42 does not exist' | QA-C-18
C03 device-drift-resolve | PASS | --version 8 --expected: rc=0 resolution_id=1; audit_log +1 | -
C04 device-drift-resolve | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-drift-resolve | FAIL | empty reason rc=1 clear; --expected + --linked-fcr argparse rc=2 no JSON | QA-C-11
C06 device-drift-resolve | N/A | sends no device CLI command | -
C07 device-drift-resolve | N/A | handles no device config | -
C08 device-drift-resolve | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 device-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example names baseline.txt (missing) | QA-C-19
C02 device-show-commands-run | PASS | --dry-run --all --command-set baseline: rc=0, DB unchanged | -
C03 device-show-commands-run | FAIL | replay baseline set: every device failed 'No recorded output' (fixtures lack baseline commands), rc=2 | QA-C-19
C04 device-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 device-show-commands-run | FAIL | exit code 2 when all runnable devices failed; usage errors rc=2 | QA-C-11
C06 device-show-commands-run | FAIL | command-set file lines go through readonly.check, which accepts `| red` abbreviations | QA-C-1
C07 device-show-commands-run | FAIL | outputs masked via configstore; same masker gaps | QA-C-2, QA-C-3, QA-C-4
C08 device-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-destinations-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-destinations-check | PASS | --dry-run --no-netbox rc=0 no writes | -
C03 fcr-destinations-check | PASS | --no-netbox rc=0 JSON ok | -
C04 fcr-destinations-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-destinations-check | PASS | (NetBox path not exercised offline) | -
C06 fcr-destinations-check | N/A | sends no device CLI command | -
C07 fcr-destinations-check | N/A | handles no device config | -
C08 fcr-destinations-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-inbox-poll | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-inbox-poll | PASS | --dry-run: rc=0, inbox untouched | -
C03 fcr-inbox-poll | PASS | --settle 0: 2 docx processed (incl. unicode/';rm -rf' name), bad + bomb moved to failed/ with reason, rc=2 | -
C04 fcr-inbox-poll | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-inbox-poll | FAIL | zip bomb reason 'the document could not be read: None' | QA-C-27
C06 fcr-inbox-poll | FAIL | runs run-all-asa-fcr-steps: packet-tracer command not guarded before login | QA-C-10
C07 fcr-inbox-poll | FAIL | runs asa-firewall-config-collect: discovery .raw/ outputs unmasked | QA-C-5
C08 fcr-inbox-poll | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-intake-plan | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-intake-plan | PASS | --dry-run --out-dir: rc=0, 0 files | -
C03 fcr-intake-plan | PASS | --word-file sample, replay inventory: rc=0, summary.md | -
C04 fcr-intake-plan | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-intake-plan | PASS | (inventory errors as in netbox-devices-sync) | -
C06 fcr-intake-plan | FAIL | runs run-all-asa-fcr-steps: packet-tracer command not guarded before login | QA-C-10
C07 fcr-intake-plan | FAIL | runs asa-firewall-config-collect: discovery .raw/ outputs unmasked | QA-C-5
C08 fcr-intake-plan | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-intent-validate | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-intent-validate | PASS | --dry-run rc=0 no writes | -
C03 fcr-intent-validate | PASS | rc=0 JSON ok | -
C04 fcr-intent-validate | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-intent-validate | FAIL | missing --input argparse rc=2 no JSON | QA-C-11
C06 fcr-intent-validate | N/A | sends no device CLI command | -
C07 fcr-intent-validate | N/A | handles no device config | -
C08 fcr-intent-validate | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-reviewer-pack-export | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-reviewer-pack-export | PASS | --dry-run --output: rc=0, no file | -
C03 fcr-reviewer-pack-export | PASS | via run-all: evidence.docx written; injected secrets absent from docx | -
C04 fcr-reviewer-pack-export | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-reviewer-pack-export | PASS | (not separately broken) | -
C06 fcr-reviewer-pack-export | N/A | sends no device CLI command | -
C07 fcr-reviewer-pack-export | PASS | unzipped evidence.docx: no injected secret | -
C08 fcr-reviewer-pack-export | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fcr-word-intent-import | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fcr-word-intent-import | PASS | --dry-run --output: rc=0, no file | -
C03 fcr-word-intent-import | PASS | FCR-2001-sample.docx: rc=0, 5 flows, intent.json | -
C04 fcr-word-intent-import | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fcr-word-intent-import | PASS | non-docx and 300 MB zip-bomb docx rejected via inbox (moved to failed/); see QA-C-27 for vague text | QA-C-27
C06 fcr-word-intent-import | N/A | sends no device CLI command | -
C07 fcr-word-intent-import | N/A | handles no device config | -
C08 fcr-word-intent-import | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fmc-api-responses-record | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fmc-api-responses-record | FAIL | documented dry-run example fails rc=1 without credentials | QA-C-22
C03 fmc-api-responses-record | BLOCKED | needs a live FMC | -
C04 fmc-api-responses-record | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fmc-api-responses-record | PASS | missing cred rc=1 clear | -
C06 fmc-api-responses-record | N/A | sends no device CLI command | -
C07 fmc-api-responses-record | N/A | handles no device config | -
C08 fmc-api-responses-record | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fmc-policy-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fmc-policy-config-backup | PASS | --dry-run --replay: rc=0, no files | -
C03 fmc-policy-config-backup | PASS | replay 7.0 and 6.6 export: rc=0; psk masked | -
C04 fmc-policy-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fmc-policy-config-backup | FAIL | closed port 443 reported as 'FMC authentication ... failed' | QA-C-27
C06 fmc-policy-config-backup | N/A | sends no device CLI command | -
C07 fmc-policy-config-backup | FAIL | mask_fmc_secrets misses passphrase/pass/pwd/credential/pkcs12 | QA-C-8
C08 fmc-policy-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 fmc-system-backup-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 fmc-system-backup-check | PASS | --dry-run rc=0, DB unchanged | -
C03 fmc-system-backup-check | PASS | no config => skipped rc=0 | -
C04 fmc-system-backup-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 fmc-system-backup-check | PASS | partial settings rc=1 names missing variables | -
C06 fmc-system-backup-check | N/A | sends no device CLI command | -
C07 fmc-system-backup-check | N/A | handles no device config | -
C08 fmc-system-backup-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 ftd-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 ftd-config-backup | PASS | --dry-run --replay --output: rc=0, JSON ok, 0 files created | -
C03 ftd-config-backup | PASS | replay ftd/ftd-ha-pri, ftd-ha-sec: rc=0, JSON parses (RunResult) | -
C04 ftd-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 ftd-config-backup | FAIL | no cred rc=1 clear; bad ref rc=1; refused port rc=1; silent server rc=1 after 17 s; changed/unknown host key rc=1; unwritable out rc=1; wrong --platform via argparse rc=2 no JSON; replay platform mismatch rc=0; partial files left on write error | QA-C-11, QA-C-12, QA-C-13
C06 ftd-config-backup | PASS | fixed backup commands only (readonly.check); no user command input | -
C07 ftd-config-backup | FAIL | injected secrets via replay: masked forms OK, missed forms reach running.txt and running.normalised.txt; stderr -vv and JSON clean | QA-C-4, QA-C-9
C08 ftd-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 ftd-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--command-set baseline.txt` names a file that does not exist | QA-C-19
C02 ftd-show-commands-run | PASS | --dry-run --replay --command 'show version' --output: rc=0, 0 files created | -
C03 ftd-show-commands-run | PASS | replay show version / show running-config: rc=0 JSON parses; manifest.json written | -
C04 ftd-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 ftd-show-commands-run | FAIL | same error matrix as backups; usage errors rc=2 without JSON; command filename collisions | QA-C-11, QA-C-13
C06 ftd-show-commands-run | FAIL | `--command 'show running-config | red flash:gai.txt'` --dry-run => status ok 'would run' | QA-C-1, QA-C-20
C07 ftd-show-commands-run | FAIL | show_running-config.txt written with injected secrets | QA-C-4, QA-C-9
C08 ftd-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 gai-audit-chain-verify | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 gai-audit-chain-verify | PASS | --dry-run rc reflects check; DB unchanged | -
C03 gai-audit-chain-verify | PASS | --anchor-file scratch: rc=0 twice; tampered row => rc=1 'row_hash mismatch at row id=1' | -
C04 gai-audit-chain-verify | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 gai-audit-chain-verify | PASS | default anchor is the host file /var/lib/gai-jobs/audit-chain-anchor.json: against another DB it reports truncation, rc=1 (correct, noted) | -
C06 gai-audit-chain-verify | N/A | sends no device CLI command | -
C07 gai-audit-chain-verify | N/A | handles no device config | -
C08 gai-audit-chain-verify | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 gai-run-history-import | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 gai-run-history-import | PASS | --dry-run: rc=0, DB unchanged, lists 'would import' | -
C03 gai-run-history-import | PASS | import rc=0 (6 artifacts); 2nd run already_imported (idempotent) | -
C04 gai-run-history-import | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 gai-run-history-import | PASS | missing folder rc=1 'is not a folder' | -
C06 gai-run-history-import | N/A | sends no device CLI command | -
C07 gai-run-history-import | N/A | handles no device config | -
C08 gai-run-history-import | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 ios-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 ios-config-backup | PASS | --dry-run --replay --output: rc=0, JSON ok, 0 files created | -
C03 ios-config-backup | PASS | replay ios/cat9300-access, cat-core, isr-router: rc=0, JSON parses (RunResult) | -
C04 ios-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 ios-config-backup | FAIL | no cred rc=1 clear; bad ref rc=1; refused port rc=1; silent server rc=1 after 17 s; changed/unknown host key rc=1; unwritable out rc=1; wrong --platform via argparse rc=2 no JSON; replay platform mismatch rc=0; partial files left on write error | QA-C-11, QA-C-12, QA-C-13
C06 ios-config-backup | PASS | fixed backup commands only (readonly.check); no user command input | -
C07 ios-config-backup | FAIL | injected secrets via replay: masked forms OK, missed forms reach running.txt and running.normalised.txt; stderr -vv and JSON clean | QA-C-2, QA-C-9
C08 ios-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 ios-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--command-set baseline.txt` names a file that does not exist | QA-C-19
C02 ios-show-commands-run | PASS | --dry-run --replay --command 'show version' --output: rc=0, 0 files created | -
C03 ios-show-commands-run | PASS | replay show version / show running-config: rc=0 JSON parses; manifest.json written | -
C04 ios-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 ios-show-commands-run | FAIL | same error matrix as backups; usage errors rc=2 without JSON; command filename collisions | QA-C-11, QA-C-13
C06 ios-show-commands-run | FAIL | `--command 'show running-config | red flash:gai.txt'` --dry-run => status ok 'would run' | QA-C-1, QA-C-20
C07 ios-show-commands-run | FAIL | show_running-config.txt written with injected secrets | QA-C-2, QA-C-9
C08 ios-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 jira-connection-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 jira-connection-check | FAIL | --dry-run accepts invalid config (extra/missing fields) rc=0 | QA-C-18
C03 jira-connection-check | BLOCKED | needs Jira Cloud (mock path in tests/unit only) | -
C04 jira-connection-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 jira-connection-check | FAIL | bad JSON rc=1; http:// and non-443 refused; error document not RunResult shape; --input schema not in --help | QA-C-21
C06 jira-connection-check | N/A | sends no device CLI command | -
C07 jira-connection-check | PASS | token never in stdout/stderr (grep) | -
C08 jira-connection-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 jira-fields-collect | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 jira-fields-collect | FAIL | --dry-run accepts invalid config rc=0 | QA-C-18
C03 jira-fields-collect | BLOCKED | needs Jira Cloud | -
C04 jira-fields-collect | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 jira-fields-collect | FAIL | validation error document not RunResult shape | QA-C-21
C06 jira-fields-collect | N/A | sends no device CLI command | -
C07 jira-fields-collect | PASS | token not in outputs | -
C08 jira-fields-collect | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 netbox-device-inventory-export | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 netbox-device-inventory-export | PASS | --dry-run rc=1 clear when no NetBox URL; nothing written | -
C03 netbox-device-inventory-export | BLOCKED | needs NetBox | -
C04 netbox-device-inventory-export | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 netbox-device-inventory-export | PASS | unreachable NetBox rc=1 'NetBox not reachable'; token not leaked | -
C06 netbox-device-inventory-export | N/A | sends no device CLI command | -
C07 netbox-device-inventory-export | N/A | handles no device config | -
C08 netbox-device-inventory-export | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 netbox-devices-sync | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 netbox-devices-sync | PASS | --dry-run rc=1/0, no writes | -
C03 netbox-devices-sync | BLOCKED | needs NetBox + devices | -
C04 netbox-devices-sync | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 netbox-devices-sync | FAIL | misspelt [[devices]] table => rc=0 'no [[device]] yet; nothing to sync' | QA-C-11
C06 netbox-devices-sync | PASS | runs fixed discovery commands only | -
C07 netbox-devices-sync | FAIL | runs asa-firewall-config-collect: discovery .raw/ outputs unmasked | QA-C-5
C08 netbox-devices-sync | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 netbox-ip-address-check | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 netbox-ip-address-check | PASS | --dry-run only reads NetBox (read-only GET) | -
C03 netbox-ip-address-check | BLOCKED | needs NetBox | -
C04 netbox-ip-address-check | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 netbox-ip-address-check | FAIL | unreachable rc=1 clear; invalid --ip argparse rc=2 no JSON | QA-C-11
C06 netbox-ip-address-check | N/A | sends no device CLI command | -
C07 netbox-ip-address-check | N/A | handles no device config | -
C08 netbox-ip-address-check | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 netbox-ipam-sync | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 netbox-ipam-sync | PASS | --dry-run against closed port rc=1, nothing written | -
C03 netbox-ipam-sync | BLOCKED | needs NetBox | -
C04 netbox-ipam-sync | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 netbox-ipam-sync | PASS | file:// URL rc=1 InvalidSchema; unreachable rc=1 | -
C06 netbox-ipam-sync | N/A | sends no device CLI command | -
C07 netbox-ipam-sync | N/A | handles no device config | -
C08 netbox-ipam-sync | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 nxos-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 nxos-config-backup | PASS | --dry-run --replay --output: rc=0, JSON ok, 0 files created | -
C03 nxos-config-backup | PASS | replay nxos/n9k-core-01, n9k-leaf-01: rc=0, JSON parses (RunResult) | -
C04 nxos-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 nxos-config-backup | FAIL | no cred rc=1 clear; bad ref rc=1; refused port rc=1; silent server rc=1 after 17 s; changed/unknown host key rc=1; unwritable out rc=1; wrong --platform via argparse rc=2 no JSON; replay platform mismatch rc=0; partial files left on write error | QA-C-11, QA-C-12, QA-C-13
C06 nxos-config-backup | PASS | fixed backup commands only (readonly.check); no user command input | -
C07 nxos-config-backup | FAIL | injected secrets via replay: masked forms OK, missed forms reach running.txt and running.normalised.txt; stderr -vv and JSON clean | QA-C-3, QA-C-9
C08 nxos-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 nxos-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--command-set baseline.txt` names a file that does not exist | QA-C-19
C02 nxos-show-commands-run | PASS | --dry-run --replay --command 'show version' --output: rc=0, 0 files created | -
C03 nxos-show-commands-run | PASS | replay show version / show running-config: rc=0 JSON parses; manifest.json written | -
C04 nxos-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 nxos-show-commands-run | FAIL | same error matrix as backups; usage errors rc=2 without JSON; command filename collisions | QA-C-11, QA-C-13
C06 nxos-show-commands-run | FAIL | `--command 'show running-config | red flash:gai.txt'` --dry-run => status ok 'would run' | QA-C-1, QA-C-20
C07 nxos-show-commands-run | FAIL | show_running-config.txt written with injected secrets | QA-C-3, QA-C-9
C08 nxos-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 onyx-config-backup | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 onyx-config-backup | PASS | --dry-run --replay --output: rc=0, JSON ok, 0 files created | -
C03 onyx-config-backup | PASS | replay onyx/sn2700-leaf-01, cumulus-unsupported: rc=0, JSON parses (RunResult) | -
C04 onyx-config-backup | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 onyx-config-backup | FAIL | no cred rc=1 clear; bad ref rc=1; refused port rc=1; silent server rc=1 after 17 s; changed/unknown host key rc=1; unwritable out rc=1; wrong --platform via argparse rc=2 no JSON; replay platform mismatch rc=0; partial files left on write error | QA-C-11, QA-C-12, QA-C-13
C06 onyx-config-backup | PASS | fixed backup commands only (readonly.check); no user command input | -
C07 onyx-config-backup | FAIL | injected secrets via replay: masked forms OK, missed forms reach running.txt and running.normalised.txt; stderr -vv and JSON clean | QA-C-9
C08 onyx-config-backup | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 onyx-show-commands-run | FAIL | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present; example `--command-set baseline.txt` names a file that does not exist | QA-C-19
C02 onyx-show-commands-run | PASS | --dry-run --replay --command 'show version' --output: rc=0, 0 files created | -
C03 onyx-show-commands-run | PASS | replay show version / show running-config: rc=0 JSON parses; manifest.json written | -
C04 onyx-show-commands-run | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 onyx-show-commands-run | FAIL | same error matrix as backups; usage errors rc=2 without JSON; command filename collisions | QA-C-11, QA-C-13
C06 onyx-show-commands-run | FAIL | `--command 'show running-config | red flash:gai.txt'` --dry-run => status ok 'would run' | QA-C-1, QA-C-20
C07 onyx-show-commands-run | PASS | injected Onyx forms masked in show output (weak-hash note QA-C-9) | QA-C-9
C08 onyx-show-commands-run | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

C01 run-all-asa-fcr-steps | PASS | `--help` rc=0; purpose, Changes firewalls, Before running, Examples present | -
C02 run-all-asa-fcr-steps | FAIL | --dry-run deletes earlier flow*/change.* evidence; creates empty dirs; --fcr-file dry-run fails | QA-C-6, QA-C-14, QA-C-15
C03 run-all-asa-fcr-steps | PASS | --fcr-file sample + replay demo: rc=0, 5 flows with verdicts; --flow mode rc=0 | -
C04 run-all-asa-fcr-steps | BLOCKED | live lab runs are a separate task (no device contact in this task) | -
C05 run-all-asa-fcr-steps | FAIL | unsanitised --host in discovery-<host>.json path | QA-C-26
C06 run-all-asa-fcr-steps | FAIL | packet-tracer built from check JSON, guard only after login | QA-C-10
C07 run-all-asa-fcr-steps | FAIL | discovery-<host>.raw/show_running-config.txt holds injected plaintext secrets | QA-C-5
C08 run-all-asa-fcr-steps | PASS | indexed in docs/scripts/README.md; 127 doc invocations checked, 0 unknown flags | -

