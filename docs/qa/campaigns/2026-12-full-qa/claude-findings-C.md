# Claude QA findings, section C (every script), 2026-12-31

Scope: PLAN.md cases C01 to C08 for the 40 scripts in `scripts/`. PLAN.md says 42; `ls scripts/*.py`
lists 40, plus `README.md`. Everything ran offline in worktree `qa/full-campaign-claude` (commit
`ae4b635`) against replay fixtures, a throwaway local Postgres (`pgvector/pgvector:0.8.7-pg16-bookworm`,
`alembic upgrade head` to 0017) and SSH/TCP stubs on 127.0.0.1. **No network device was contacted.**
Severities follow `docs/qa/QA_AUDIT.md` section C: S1 means it could change a device, leak a
credential or corrupt data; S2 means a wrong result or a missing acceptance criterion; S3 means
fragile or unclear; S4 is a note.

Every finding with a test has an `xfail(strict=True, reason="QA-C-<n>: ...")` test in
`tests/unit/test_qa_campaign_readonly.py`, `tests/unit/test_qa_campaign_masking.py` or
`tests/unit/test_qa_campaign_scripts.py`. The fix PR removes the marker. Each file also has control
tests, which pass today, so that a fix cannot weaken what already works.

Totals: 27 findings. S1: 6 (QA-C-1 to QA-C-6). S2: 5 (QA-C-7, QA-C-9, QA-C-10, QA-C-11, QA-C-23).
S3: 12. S4: 4.

| ID | Sev | Area | File:line (suspected) | One line |
|---|---|---|---|---|
| QA-C-1 | S1 | C06 | gai/drivers/readonly.py:33-36; db/migrations/versions/0013_device_config_management.py:96-98; gai/asa/session.py:19 | Abbreviated write pipes (`\| red`, `\| t`, `\| a`, `\| em`) pass every read-only guard |
| QA-C-2 | S1 | C07 | gai/drivers/ios.py:79-228 | IOS masker misses VRRP md5 key-string, NHRP, IKEv2-profile PSK, RADIUS server-key, OSPFv3 IPsec, `show vtp password` |
| QA-C-3 | S1 | C07 | gai/drivers/nxos.py:78-200 | NX-OS masker misses MACsec `key-octet-string` and OSPFv3 IPsec keys |
| QA-C-4 | S1 | C07 | gai/drivers/asa.py:230-345 | ASA/FTD masker leaves type-8 values, hex PSKs, EIGRP and virtual-link keys in clear (unmasked-backup mode) |
| QA-C-5 | S1 (S2 if the lab ASA shows that every secret is starred) | C07 | gai/asa/discovery.py:84-99 | ASA discovery writes raw `show` outputs to `<output>.raw/` with no masking |
| QA-C-6 | S1 | C02 | scripts/run-all-asa-fcr-steps.py:149-152 | `--dry-run` deletes the previous run's checks, traces, change and rollback files |
| QA-C-7 | S2 | C07 | gai/logging.py:23-31 | Log redaction misses JSON/dict `"password": "x"`, `*_token=`, `api_key=`, `Authorization: Token`, URL userinfo |
| QA-C-8 | S3 | C07 | gai/fmc/canonical.py:25-31 | `mask_fmc_secrets` misses `passPhrase`, `pass`, `pwd`, `credential(s)`, `pkcs12` fields |
| QA-C-9 | S2 | C07 | gai/drivers/common.py:154-157; gai/fmc/canonical.py:57-59 | Masked tag is an unkeyed SHA-256 prefix: weak secrets can be confirmed offline |
| QA-C-10 | S2 | C06 | scripts/asa-packet-tracer-validate.py:41-49; gai/asa/prepare.py:197-211; gai/asa/session.py:30-34 | The packet-tracer command is built from unvalidated input JSON, is not checked before login, and its dry-run reports forbidden commands as "would run". The session guard is weaker than `readonly.check` |
| QA-C-11 | S2 | C05 | gai/script_common.py:110; gai/results.py:27-40 | Exit codes: usage errors exit 2 (the "partial" code) with no JSON; all-skipped (wrong platform) exits 0; misspelt inventory table exits 0 |
| QA-C-12 | S3 | C05 | gai/drivers/common.py:511-566 | A failed backup write leaves masked partial artefacts and no manifest |
| QA-C-13 | S3 | C05 | gai/device_names.py:17-20; gai/asa/session.py:37-39 | Different device names, or different commands, map to the same folder or file, so one silently overwrites the other |
| QA-C-14 | S3 | C02 | scripts/asa-fcr-coverage-check.py; scripts/asa-change-commands-generate.py; scripts/run-all-asa-fcr-steps.py:149 | `--dry-run` still writes `--output` files or creates folders |
| QA-C-15 | S3 | C02 | scripts/run-all-asa-fcr-steps.py:86-94 | `--dry-run --fcr-file X.docx` always fails with "the FCR document could not be read" |
| QA-C-16 | S3 | C03 | gai/configstore/store.py:418 | A missing previous artefact is read as an empty config, so drift is recorded on every line |
| QA-C-17 | S3 | C05 | gai/configstore/report.py:366-420 | The evidence CSV does not neutralise spreadsheet formulas (`=`, `+`, `-`, `@`) in names or resolution reasons |
| QA-C-18 | S3 | C02 | scripts/jira-connection-check.py:68-120; scripts/jira-fields-collect.py; scripts/device-drift-resolve.py | `--dry-run` reports success for input that the real run rejects |
| QA-C-19 | S3 | C01/C08 | scripts/*-show-commands-run.py docstrings; scripts/device-backups-run.py docstring | `--help` examples name `baseline.txt` (missing), and `--replay tests/fixtures` does not match the fixture layout |
| QA-C-20 | S4 | C06 | gai/drivers/readonly.py:27, 55-58 | Zero-width, BOM and bidi format characters pass the guard, and command length is unlimited |
| QA-C-21 | S3 | C03 | gai/script_common.py:151-167 | The `--json` error document is not a RunResult (no `results`, no `started_at`, and `collector` ends in `.py`) |
| QA-C-22 | S4 | C01/C02 | scripts/asa-command-outputs-record.py:41-43; scripts/fmc-api-responses-record.py | The documented `--dry-run` examples fail without credentials |
| QA-C-23 | S2 | C08/J03 | docs/how-to/ | `docs/how-to/13-run-each-script.md` (the per-script user manual named in PLAN J03) does not exist |
| QA-C-24 | S4 | C07 | gai/drivers/ios.py, nxos.py, asa.py | The IOS, NX-OS and ASA maskers pass PEM private-key bodies (only the Onyx masker handles them) |
| QA-C-25 | S3 | C05 | gai/configstore/store.py:138-141; gai/backups/cli.py:158 | Replay or test runs of `device-backups-run.py` write into the live `/var/lib/gai-jobs/configs` by default |
| QA-C-26 | S4 | C05 | scripts/run-all-asa-fcr-steps.py:155 | `discovery-{--host}.json` uses the unsanitised `--host` value (traversal works if a `discovery-..` folder exists) |
| QA-C-27 | S3 | C05 | gai/fmc/client.py:546-547; gai/drivers/ssh.py; scripts/fcr-inbox-poll.py | Vague errors: "FMC authentication failed" for a refused connection, "No existing session" for a silent SSH server, "could not be read: None" |

---

## S1

### QA-C-1 (S1) Abbreviated write pipes pass every read-only guard

- **Reproduction:**
  `scripts/ios-show-commands-run.py --host 192.0.2.10 --platform iosxe --cred-ref x --command "show running-config | red flash:gai.txt" --dry-run --json`
  gives `status: ok` and `would run 'show running-config | red flash:gai.txt'`. The same happens
  for nxos, onyx, asa and ftd.
  `python -c "from gai.drivers.readonly import check; print(check('ios','show run | t flash:x'))"` returns
  the command instead of raising.
- **Expected:** IOS accepts any unique prefix of a pipe keyword, so `| r`, `| re`, `| red`, `| redi`
  and `| redir` are `| redirect`; `| t` and `| te` are `| tee`; `| a`, `| ap` and `| app` are
  `| append`. All of them are refused, and so is NX-OS `| em` (`| email`).
- **Actual:** `_FORBIDDEN_PIPE_RE` matches only the full words `\|\s*(redirect|tee|append|save|email)\b`.
  The PostgreSQL `gai.show_command_allowed` (migration 0013, line 96) uses the same regex, so DB
  command sets have the gap too. `gai/asa/session.py:19` is weaker still.
- **Fix hint:** refuse any pipe segment whose first word is a prefix of a write keyword (for example
  `re.compile(r"\|\s*(r(e(d(i(r(e(c(t)?)?)?)?)?)?)?|t(e(e)?)?|a(p(p(e(n(d)?)?)?)?)?|sa(v(e)?)?|em(a(i(l)?)?)?)\b")`),
  and do the same in a new Alembic migration that replaces the SQL function. Keep the parity test.
  `| s` (section), `| e`, `| i` and `| b` must stay allowed.
- **Device behaviour** (not checked on a lab device in this task): IOS abbreviation of pipe keywords
  is standard CLI parsing. C04 must confirm it on the lab IOS router, by sending `show clock | red ?`
  and reading the help only.
- **Tests:** `test_qa_campaign_readonly.py::test_abbreviated_write_pipe_is_refused` (84 cases),
  `::test_asa_session_guard_refuses_abbreviated_redirect`.

### QA-C-2 (S1) IOS secrets that reach disk unmasked

- **Reproduction:** append these lines to a copy of `tests/fixtures/ios/cat9300-access/show_running-config.txt`
  and run `scripts/ios-config-backup.py --host h.example.com --platform iosxe --replay <copy> --output out`:
  ` vrrp 1 authentication md5 key-string 7 K`, ` ip nhrp authentication K`,
  ` authentication remote pre-share key K` (IKEv2 profile), ` client 192.0.2.11 server-key K`.
  The tokens appear in `out/h.example.com/running.txt` and `running.normalised.txt`. The same
  happens with `ios-show-commands-run.py` (`show_running-config.txt`).
- **Expected:** every secret value is replaced by `<masked sha256:...>`.
- **Actual:** `_RE_VRRP_AUTH` (ios.py:193) masks the word `md5` and leaves the key-string in clear.
  NHRP, IKEv2-profile `pre-share key`, `server-key` and `ipv6 ospf authentication ipsec ... md5 <hex>`
  match no rule. `show vtp password` is allowed, and its output `VTP Password: K` is not masked.
- **Tests:** `test_qa_campaign_masking.py::test_ios_secret_is_masked` (9 cases).

### QA-C-3 (S1) NX-OS MACsec and OSPFv3 keys unmasked

- **Reproduction:** add `    key-octet-string 7 K cryptographic-algorithm AES_256_CMAC` (under `key chain MK macsec` / `key 01`)
  and `  ospfv3 authentication ipsec spi 256 md5 K` to a copy of the n9k-core-01 fixture, then run
  `nxos-config-backup.py` and `nxos-show-commands-run.py` on replay. K appears in `running.txt`,
  `running.normalised.txt` and `show_running-config.txt`.
- **Tests:** `::test_nxos_secret_is_masked` (3 cases).

### QA-C-4 (S1) ASA/FTD masker misses type-8, hex PSK, EIGRP and virtual-link keys

- **Reproduction:** append to a copy of `tests/fixtures/asa/asa-edge-01/show_running-config.txt`:
  `snmp-server community 8 K`, ` ikev2 remote-authentication pre-shared-key hex K`,
  ` authentication key eigrp 1 K key-id 1`, ` area 0 virtual-link 192.0.2.41 authentication-key K`.
  Then run `asa-config-backup.py` or `ftd-config-backup.py` on replay. All four reach
  `running.txt` and `running.normalised.txt`. In the type-8 forms the masker hashes the literal
  `8` and leaves the value: `snmp-server community <masked sha256:2c624232> K`.
- **Why S1:** guide 08, section N4, promises that with `GAI_ASA_BACKUP_UNMASKED=1` GAI "hashes every
  secret ... before writing anything to disk". `more system:running-config` prints these forms.
  The hex PSK is the plaintext key in hex.
- **Fix hint:** add `8` to the type digits in the ASA rules (`(?:\s+[0-8])?`), add `hex` to the IKEv2
  PSK rule, and add EIGRP `authentication key eigrp`, OSPF `virtual-link ... authentication-key` and
  `message-digest-key` rules.
- **Tests:** `::test_asa_ftd_secret_is_masked` (24 cases).

### QA-C-5 (S1 until the lab disproves it) ASA discovery raw outputs are written unmasked

- **Reproduction:** copy `tests/fixtures/asa/demo`, append `snmp-server community K1`,
  `username qa password K2 privilege 15`, ` ikev1 pre-shared-key K3` and an aaa-server ` key K4`,
  then run `scripts/asa-firewall-config-collect.py --host fw1 --replay <copy> --output d.json`.
  All four tokens are in `d.raw/show_running-config.txt`; `d.json` is clean.
  `run-all-asa-fcr-steps.py` writes the same into `output/fcr/<FCR>/discovery-<host>.raw/`, and
  `fcr-intake-plan`, `fcr-inbox-poll` and `netbox-devices-sync` call the same code.
- **Expected:** every file GAI writes is masked (PLAN C07). The backup path already runs
  `mask_asa_secrets`, but the discovery path does not.
- **Note:** a real ASA prints most secrets in `show running-config` as `*****`. SNMPv3 `encrypted auth`
  and `priv` localized keys are printed in hex (not starred) and are credential material. C04 must
  check this on the lab ASA and lower the finding to S2 if every secret there is starred.
- **Test:** `test_qa_campaign_masking.py::test_discovery_raw_outputs_are_masked` (a fake session with
  an SNMPv3 `encrypted auth` line).

### QA-C-6 (S1) `run-all-asa-fcr-steps.py --dry-run` destroys the previous run's evidence

- **Reproduction** (in a scratch folder):
  1. `scripts/run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox`
     writes 20 files to `output/fcr/FCR-2001/`.
  2. `scripts/run-all-asa-fcr-steps.py --fcr FCR-2001 --host fw-dc1-edge01 --replay tests/fixtures/asa/demo --skip-netbox --flow 10.10.0.25,10.20.20.30,tcp,8443 --dry-run`
     exits 0.
  3. Afterwards 13 files are gone: `flow1..5-check.json`, `flow1..5-trace.json`, `change.json`,
     `change.config.txt` and `change.rollback.txt`.
- **Expected:** a dry run changes nothing on disk.
- **Actual:** `scripts/run-all-asa-fcr-steps.py:149-152` runs `out.mkdir(...)` and then
  `old.unlink()` on `flow*-*.*`, `change.*` and `locations.json` without checking `args.dry_run`.
  This removes the prepared configuration and rollback an engineer may be about to apply.
- **Test:** `test_qa_campaign_scripts.py::test_run_all_dry_run_keeps_previous_run_files`.

## S2

### QA-C-7 (S2) Log redaction misses common secret forms

- **Reproduction:** `python -c "from gai.logging import redact_text as r; print(r('{\"password\": \"K\"}'), r('access_token=K'), r('Authorization: Token K'), r('https://u:K@nb.example.com/'))"`
  prints K four times.
- **Actual:** the `password` pattern needs `password` immediately before `:` or `=`, so a JSON or
  dict key in quotes (`"password": "K"`) fails. `\btoken` does not match inside `access_token` or
  `refresh_token`, because `_` is a word character. `api_key`, `client_secret`, NetBox
  `Authorization: Token`, URL userinfo, `snmp-server community K` and `tacacs-server key K` have
  no pattern.
- **Mitigation:** credentials created through `gai.secrets` are registered and redacted by value.
  The patterns are the safety net for secrets that were never registered, such as HTTP response
  bodies and tokens returned by APIs.
- **Test:** `test_qa_campaign_masking.py::test_log_redaction_covers_common_secret_forms` (11 cases).

### QA-C-9 (S2) The masked tag confirms guessed secrets

- **Reproduction:** `mask_ios_secrets("snmp-server community public RO")` returns `<masked sha256:efa1f375>`,
  and `sha256(b"public").hexdigest()[:8] == "efa1f375"`. Anyone holding a backup can test a
  dictionary of community strings, PSKs or passwords offline.
- **Expected:** guide 08 (N4) says "without storing the secret itself". The tag should be a keyed
  HMAC with a per-install key from OpenBao, so it still changes when the secret changes but cannot
  be guessed. Migrating existing hashes needs a plan, because drift comparisons use these tags.
- **Test:** `::test_masked_tag_does_not_confirm_a_guessed_secret`.

### QA-C-10 (S2) The packet-tracer path is not checked before connecting

- **Reproduction:** set `ingress_interface` in a `check.json` from `asa-fcr-coverage-check.py` to
  `inside | redirect disk0:/gai.txt` (or `inside ; reload`, or `inside > disk0:/x`), then run
  `scripts/asa-packet-tracer-validate.py --host fw1 --cred-ref x --input check.json --dry-run --json`.
  The result is `status: ok` and ``would run `packet-tracer input inside | redirect disk0:/gai.txt tcp ...` ``.
- **Actual:** `FlowCheck.ingress_interface` is any string (gai/asa/flow.py:111). `trace_command`
  pastes it into the command (prepare.py:207 and 211). The only check is `AsaSession.run()`, after
  the SSH login. That check (`gai/asa/session.py:30-34`) accepts `;`, `<`, `>`, `| email`, `\r`,
  U+2028, the words conf, write and copy, and the abbreviations from QA-C-1.
- **Expected (C06):** refused before connecting. Validate `ingress_interface` as an ASA nameif
  (`^[A-Za-z0-9_.-]{1,48}$`), run `check_asa_command`-equivalent validation in dry-run and before
  `open_session`, and make `gai.asa.session.check_read_only` use `readonly.check('asa', ...)` plus
  the packet-tracer allowance.
- **Tests:** `test_qa_campaign_scripts.py::test_packet_tracer_validate_refuses_injected_interface_before_connect`,
  `test_qa_campaign_readonly.py::test_asa_session_guard_matches_shared_guard` (5 cases).

### QA-C-11 (S2) Exit codes break the 0/1/2 contract

- **Reproduction:**
  - `scripts/ios-config-backup.py --no-such-flag --json`: exit 2, empty stdout. All 40 scripts do
    this, because argparse exits 2 on a usage error. The same happens for a missing required flag,
    an invalid `--ip`, an invalid `--platform` choice, and `--expected` with `--linked-fcr`.
  - `scripts/ios-config-backup.py --host sw1.example.com --platform ios --replay tests/fixtures/ios/cat9300-access --json`:
    the device is IOS-XE, so it is `skipped` with `platform_mismatch`, and the script exits 0.
  - `device-backups-run.py --all --replay tests/fixtures`: 4 devices failed and 1 was skipped, and the
    script exits 2 ("partial") although nothing succeeded.
  - `netbox-devices-sync.py --inventory f.toml` where `f.toml` uses `[[devices]]` (a typo for `[[device]]`)
    exits 0 with "nothing to sync".
- **Expected (AGENTS.md):** 0 means success, 1 failure, 2 partial; `--json` prints exactly one JSON
  document. PLAN C05 requires a non-zero exit for a wrong platform or a bad inventory.
- **Fix hint:** override `ArgumentParser.error` in `build_parser` to emit a JSON error when `--json`
  is in argv and exit 1. Count "skipped for mismatch" as a failure when no device succeeded. Warn
  or fail on unknown top-level inventory tables.
- **Tests:** `::test_usage_error_with_json_prints_one_json_document_and_exits_1` (3),
  `::test_wrong_platform_exits_non_zero`.

### QA-C-23 (S2) The per-script user manual does not exist

- `docs/how-to/13-run-each-script.md` is named in PLAN J03 and asked for by the user ("if I need
  to run any individual script, the step by step guide with examples, troubleshoot guides").
  `ls docs/how-to/13*` finds nothing. `docs/scripts/README.md` indexes all 40 scripts, but it is an
  index, not a step-by-step manual with troubleshooting. No test (documentation).

## S3

### QA-C-8 (S3) FMC masker misses some secret field names

`mask_fmc_secrets({"passPhrase": "K"})` returns K unchanged, and so do the fields `pass`, `pwd`,
`credential`, `credentials` (nested) and `pkcs12`. Only `key`, `secret`, `password`, `community` and
`psk` substrings are masked (canonical.py:25-31). I did not check which of these field names the
FMC 6.6 or 7.0 export endpoints actually return, so this is S3 until checked. Test:
`::test_fmc_secret_field_is_masked` (7 cases).

### QA-C-12 (S3) Partial artefacts after a failed write

Pre-create `out/sw1.example.com/version.txt` as a directory, then run
`ios-config-backup.py --host sw1.example.com --platform iosxe --replay tests/fixtures/ios/cat9300-access --output out --json`.
The status is `failed` (IsADirectoryError), but `running.txt`, `running.normalised.txt`,
`startup.txt` and `startup.normalised.txt` stay behind with no `manifest.json`. The files are
masked, so nothing leaks, but a half-written backup looks complete. Write to a temporary folder and
rename it at the end. Test: `::test_failed_backup_write_leaves_no_partial_files`.

### QA-C-13 (S3) Name collisions overwrite output

`sanitise_dir_segment` maps `sw/01` and `sw_01` to `sw_01`, both `..` and `.` to `device`,
`ｅvil` (fullwidth e) to `vil`, and `a b` to `a_b`. `command_filename` gives the same file for
`show running-config | include x` and `show running-config include x`. Two inventory devices, or
two commands in one set, therefore overwrite each other's file, and the manifest still lists both.
Traversal is contained (`--device ../../evil` stays inside `--output`, as the control test shows).
Tests: `::test_distinct_device_names_get_distinct_folders` (4), `::test_distinct_commands_get_distinct_files`.

### QA-C-14 (S3) `--dry-run` writes files

`asa-fcr-coverage-check.py ... --output dry/check.json --dry-run` writes `check.json`.
`asa-change-commands-generate.py ... --output dry/change.json --dry-run` writes `change.json`,
`change.config.txt` and `change.rollback.txt`. `run-all-asa-fcr-steps.py --dry-run` creates
`output/fcr/<FCR>/`. The flag help says "without writing changes to firewalls or database", but
PLAN C02 says a dry run writes nothing, so either the scripts or the PLAN wording must change.
Tests: `::test_coverage_check_dry_run_writes_nothing`, `::test_change_generate_dry_run_writes_nothing`.

### QA-C-15 (S3) The Word dry run of run-all always fails

`run-all-asa-fcr-steps.py --fcr-file tests/fixtures/fcr/FCR-2001-sample.docx --host fw1 --replay tests/fixtures/asa/demo --skip-netbox --dry-run --json`
exits 1 with "the FCR document could not be read". The same command without `--dry-run` succeeds
(5 flows). `_intake` needs the staged JSON, which a dry run never writes. Test:
`::test_run_all_dry_run_with_word_file_succeeds`.

### QA-C-16 (S3) A missing previous artefact gives a false full drift

`gai/configstore/store.py:418` reads `prev_text = read_gzip_text(prev_path) if prev_path.is_file() else ""`.
When the previous version's file is missing (moved, restored without the file store, or a different
`GAI_JOBS`), a one-line change was stored as `changed_lines=66, drift=true` (version 7 on the local
DB). It should be an error, or at least be recorded as a missing baseline. I have no unit test yet:
reproducing it needs the DB fixture from `tests/db`. Reproduction: back up a device, delete its
stored `.txt.gz`, change one line, then back it up again.

### QA-C-17 (S3) CSV formula injection in the drift evidence report

Insert a device named `=HYPERLINK("http://198.51.100.9/x","click")` (from NetBox), or resolve drift
with `--reason "=1+1"`, then run `device-drift-evidence-report.py --format csv`. The cell starts with
`=`. Prefix `'` to cells starting with `= + - @` (tab and CR as well). The HTML report escapes
correctly (checked with `<script>` and `<img onerror>` names). Test: `::test_evidence_csv_neutralises_formulas`.

### QA-C-18 (S3) Dry runs that do not validate

- `jira-connection-check.py` and `jira-fields-collect.py --input bad.json --dry-run` exit 0 with
  "dry-run: ... skipped". The real run fails pydantic validation. The `--input` format is not
  described in `--help` either.
- `device-drift-resolve.py --version 42 --expected --reason x --dry-run` reports "would resolve v42"
  for a version that does not exist. The real run exits 1.
- Tests: `::test_jira_dry_run_validates_input` (2).

### QA-C-19 (S3) `--help` examples that do not run as written

- All five `*-show-commands-run.py` scripts and `device-show-commands-run.py` show
  `--command-set baseline.txt`, and no such file exists. The baseline sets live in the DB
  (`show_command_sets`), and the replay fixtures do not hold outputs for them (a replay of
  `--command-set baseline` fails for every device).
- `device-backups-run.py --devices sw-acc-01,asa-edge-01 --replay tests/fixtures` looks for
  `tests/fixtures/<device>/show_version.txt`, but the fixtures are `tests/fixtures/<platform>/<device>/`.
  Every device fails with "No recorded output". It works with a flat folder.
- Tests: `::test_help_example_paths_exist` (6), `::test_device_backups_run_replay_layout_matches_fixtures`.

### QA-C-21 (S3) The `--json` error document has another shape

When `main()` raises, `gai/script_common.py:151-167` prints
`{"collector": "<prog>.py", "status": "error", "error": ..., "finished_at": ...}`. That document has
no `started_at`, no `results` and no `cancelled`, and its collector name ends in `.py`, unlike the
normal RunResult. Consumers must handle two schemas. Test: `::test_json_error_document_has_run_result_shape`
(jira-connection-check with bad JSON).

### QA-C-25 (S3) Test and replay runs write into the live config store

`device-backups-run.py --replay DIR` with `GAI_DATABASE_URL` pointing at a test DB still stores
artefacts under `$GAI_JOBS/configs`, which defaults to `/var/lib/gai-jobs/configs`, the installed
stack's store. During this campaign it created `asa-edge-01/`, `cat9300-access/`, `n9k-core-01/` and
`sn2700-leaf-01/` there (replay fixture data only, no real secrets). I removed exactly those
folders after checking that nothing in them predated this session. The `configs/` folder was empty
before. Suggestion: require `--configs-dir` with `--replay`, or refuse the default path when the
DB is not the installed one.

### QA-C-27 (S3) Vague error messages

- `fmc-policy-config-backup.py --host 127.0.0.1 --cred-ref fmc-ro` with nothing listening on 443
  reports `FmcError: FMC authentication to 127.0.0.1 failed`: a refused connection is shown as an
  authentication failure (`gai/fmc/client.py:546-547`, where `authenticate()` returns False).
- An SSH server that accepts TCP but never speaks gives
  `DriverConnectionError ... (SSHException): No existing session` after 17 s.
- The inbox poller says `the document could not be read: None` for a 300 MB zip-bomb `.docx`. It
  rejects the file correctly, but the reason text is empty.

## S4

- **QA-C-20:** `readonly.check` accepts `show run\u200b`, `show run\ufeff`, `show run | \u202eredirect`
  and a 100 kB command. The device would probably reject them, but invisible characters reach the
  SSH channel and the logs. Refuse Unicode category Cf and cap the length (for example 512).
  Tests: `::test_invisible_format_characters_are_refused` (4), `::test_very_long_command_is_refused`.
- **QA-C-22:** the documented `--dry-run` examples of `asa-command-outputs-record.py` and
  `fmc-api-responses-record.py` exit 1 with `SecretNotFoundError` unless credentials are loaded,
  because both scripts resolve the credential before checking `--dry-run`. Test:
  `::test_recorder_dry_run_needs_no_credentials` (2).
- **QA-C-24:** a PEM `-----BEGIN ... PRIVATE KEY-----` body passes the IOS, NX-OS and ASA maskers;
  only Onyx handles it. No allowlisted show command is known to print a private key, so this is
  defence in depth. Test: `::test_pem_private_key_body_is_masked` (3).
- **QA-C-26:** `run-all-asa-fcr-steps.py` builds `out / f"discovery-{args.host}.json"` from the
  unsanitised `--host`. `--host ../../../../escaped` wrote `output/escaped.json` once a
  `discovery-..` folder existed. Use `sanitise_dir_segment(args.host)`.

## What passed (controls)

- Classic write commands are refused before any connection on all platforms: `conf t`,
  `configure terminal`, `wr`, `write mem`, `copy`, `reload`, `do show`, `terminal ...`, the full
  words `| redirect`, `| tee` and `| append`, `;`, `>`, `<`, LF, CR, tab, NBSP, U+2028 and U+0085.
  So are Cyrillic and fullwidth look-alikes of `show`.
- Masking works for IOS types 0/5/7/8/9 enable and username secrets, SNMP communities and v3
  auth/priv, TACACS and RADIUS keys (legacy and block form), ISAKMP and keyring PSKs, key-strings,
  OSPF, BGP, HSRP and NTP keys. It also works for NX-OS (all fixture forms), Onyx (including PEM
  blocks) and ASA starred placeholders. stderr at `-vv` and the JSON output carried no injected
  secret in any run.
- SSH host keys: a changed key is refused in both tofu and strict mode, and an unknown key is
  refused in strict mode, each with a clear message and the fingerprint. A wrong password gives
  "Authentication to device failed". No password appeared in any output.
- `--dry-run` writes nothing for the 10 per-platform backup and show scripts, the FCR import,
  validate, destinations, reviewer-pack and intake scripts, fmc-policy-config-backup, and every
  DB script (row counts compared before and after).
- Idempotency: a second `device-backups-run` gives `unchanged`, and a second
  `gai-run-history-import` gives `already_imported`.
- `gai-audit-chain-verify` detects a tampered `audit_log` row (`row_hash mismatch at row id=1`).
- Inbox: a non-docx file and a zip bomb go to `failed/` with a reason; a file name with Unicode and
  `;rm -rf` is processed safely.
- Jira refuses `http://` and non-443 site URLs. NetBox `file://` is refused (InvalidSchema).

## Not verified

- C04 (live lab) for every script, as instructed: whether IOS, ASA and FTD accept the abbreviations
  in QA-C-1; whether a lab ASA prints unstarred secret material (QA-C-5).
- C03 on real services: Jira Cloud, NetBox, FMC REST and FMC system backup (no mocks were built for
  this run). `asa-command-outputs-record` and `fmc-api-responses-record` need live devices.
- Disk-full (ENOSPC) was not simulated; unwritable output and a directory in place of a file were.
- The full `tools/qa/check.sh` (with the DB gate) was not run; `--quick` was (see the report).

## Commands and gate result

- `tools/qa/check.sh --quick` in this worktree, with the three new test files: **RESULT: PASS**.
  G1 to G6, G8, G9, G9a, G10, G13, G14 and G16a passed; the gates that need Docker, web or network
  were skipped by `--quick`. The full gate was not run: other agents held `/tmp/gai-check.lock`
  for their full runs, and this change adds only tests and docs.
- New tests: `pytest -q tests/unit/test_qa_campaign_readonly.py tests/unit/test_qa_campaign_masking.py tests/unit/test_qa_campaign_scripts.py`
  gives `44 passed, 183 xfailed`. With `--runxfail`, every xfail fails on its assertion (the defect),
  not on test set-up. `ruff check` and `mypy` are clean on the three files.
- Probes (scratch only, not committed): `--help` for all 40 scripts; replay runs on every
  platform fixture; dry-run file and DB-row diffs on a throwaway Postgres; injected-secret runs; an
  evasion matrix of 70 commands against `readonly.check` (6 platforms), `check_asa_command`,
  `check_ftd_command` and `gai.asa.session.check_read_only`; SSH stubs for a refused connection,
  a silent server and wrong or unknown host keys.
