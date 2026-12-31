# Claude results: section D (platform matrix, live lab), 2026-12-31

Lab addresses and hostnames are left out on purpose. Device roles are listed as in PLAN.md.

| ID | Device | Result | Evidence | Finding |
|---|---|---|---|---|
| D01a | IOS router | PASS | `ios-config-backup.py --host … --cred-ref lab-cisco` exit 0, status ok; running/startup/version/inventory saved; enable secret, user secret and line password masked (`<masked sha256:…>`) | — |
| D01b | IOS router | PASS | bad credential reference `LAB_CISCO` refused before connecting, exit 1 | QA-D-5 (traceback on stderr for a user error) |
| D02a | IOS switch 1 | FAIL | `ios-config-backup.py` → `DriverConnectionError: SSH … Connection refused`; the switch accepts Telnet only, GAI has no Telnet transport | QA-D-1 |
| D02b | IOS switch 2 | BLOCKED | the login given for the lab is refused by the switch (`% Login invalid`) | lab issue, asked Hafiz |
| D03a | ASA 1 | PASS | `asa-config-backup.py` exit 0; running, version, failover saved; passwords shown as `*****` by the device | — |
| D03b | ASA 2 | PASS | same as D03a | — |
| D04a | FTD 7.2.5 | PASS | `ftd-config-backup.py` exit 0; running, version, failover saved | QA-D-4 (version outside documented scope) |
| D05a | FMC 7.2.5 | FAIL (partial) | `fmc-policy-config-backup.py --insecure` exit 0, status ok but `partial_errors=1`: `GET …/policy/ftdplatformsettingspolicies` → HTTP 404 `Invalid URL` | QA-D-2, QA-D-3 |
| D01c | IOS router | PASS | `ios-show-commands-run.py` two commands, exit 0 | — |
| D03c | ASA 1 | PASS | `asa-show-commands-run.py` `show route`, `show interface ip brief`, exit 0 | — |
| D04b | FTD | PASS | `ftd-show-commands-run.py` `show route`, exit 0 | — |
| C05-live | IOS router | PASS | wrong password → exit 1 `NetmikoAuthenticationException` with hints; unreachable (RFC 5737) → exit 1 `DriverTimeoutError` | — |
| C06-live | IOS router | PASS | `configure terminal` and `show run \| redirect flash:x` refused before connecting, exit 1 | — |
| D05b | FMC | FAIL | `fmc-api-responses-record.py` exit 1, TLS self-signed, reported as authentication failure | QA-D-6 |
| E01a | ASA 1 | PASS | `run-all-asa-fcr-steps.py`, 2 flows, all 8 steps OK in 91 s; flow 1 found "previously denied by line 185", permit placed above it; flow 2 implicit deny on the OUT ACL; packet-tracer agrees with GAI on action, egress interface and ACL line for both flows; evidence .docx, review .md, config and rollback written | — |
| E01b | ASA 1 | PASS | Under the lab lock: backup → applied GAI's config (7 lines) → packet-tracer for both flows: every ACL phase ALLOW (final drop `no-adjacency`, expected: the test hosts do not exist in the lab) → applied GAI's rollback → both flows `acl-drop` again → running config equals the backup, **0 differing lines** | — |
