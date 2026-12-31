# Claude findings: section D (live lab)

## QA-D-1 (S2): no Telnet transport for switches and routers
GAI drivers connect only over SSH. Both lab switches accept only Telnet, so backups, show commands
and the WP-22 path checks cannot reach them. Expected: either Telnet as an opt-in per-device
transport (marked insecure, audited, never the default), or a documented rule that every device
must have SSH, with `gaictl doctor`/the inventory check reporting Telnet-only devices clearly.
Product decision needed (asked Hafiz). Lab work-around: enable SSH on the lab switches.

## QA-D-2 (S3): FMC platform settings export fails on a real FMC
On the lab FMC 7.2.5, `GET /api/fmc_config/v1/domain/{uuid}/policy/ftdplatformsettingspolicies`
returns HTTP 404 `{"category":"FRAMEWORK","description":"Invalid URL"}`. Every run then ends with
`partial_errors=1`. Cisco community posts say the on-prem FMC had no platform settings API in
6.6/6.7 either, so the 6.6 and 7.0 replay fixtures that contain `platform_settings.json` may not
match real FMCs. Expected: a framework 404 "Invalid URL" on this one section is recorded as
"not available on this FMC version" in the manifest, not as an error; fixtures re-recorded from a
real FMC. File: `gai/fmc/export.py:564`.

## QA-D-3 (S3): FMC 7.2.5 reported as version family 7.0
`export.json` has `server_version 7.2.5 (build 208)` but `version_family "7.0"`. A version outside
the supported range should be reported as such (warning in the result and the manifest), not
silently mapped to 7.0.

## QA-D-4 (S3): lab FTD/FMC are 7.2.5, outside the documented scope (6.6.4 and 7.0.x)
The backups work, but nothing says the version is unsupported. Same fix as QA-D-3 for FTD, and a
scope note for the lab gate.

## QA-D-5 (S4): Python traceback printed for a user input error
An invalid `--cred-ref` prints a full traceback on stderr before the JSON error. Expected: one
clear line and exit code 1.

## QA-D-6 (S3): FMC recorder cannot reach an FMC with a self-signed certificate, and says "authentication failed"
`fmc-api-responses-record.py` has no `--insecure` or `--ca-bundle` option (the policy export has
both). Against the lab FMC it fails with `FMC authentication to … failed`, but the log shows the
real cause is `CERTIFICATE_VERIFY_FAILED: self-signed certificate`. Expected: the same TLS options
as `fmc-policy-config-backup.py`, and an error that names the certificate problem.

## QA-B-1 (S2): a changed VM address breaks the portal silently and the upgrade fails late
The VM's address changed (DHCP) from the one in `GAI_BIND_ADDR`. Since then Caddy has had no
listener (portal down since 2026-12-24, QA-H-7), Docker still says "healthy" (its healthcheck only
probes Caddy's admin API), and `gaictl doctor` reports eight HTTPS checks failing without naming
the cause. `install.sh --upgrade` backs up, migrates and restarts every other service, then fails
at Caddy: `failed to bind host port <old address>:80/tcp: cannot assign requested address`.
Expected: install.sh preflight checks that `GAI_BIND_ADDR` is assigned on this host and stops
before changing anything, printing the exact fix; `gaictl doctor` has the same check first; the
Caddy healthcheck probes the real HTTPS listener; guide 08 has a "VM address changed" section.

## Found by the technical writer while writing guide 13 (QA-W-1 … QA-W-10)
- QA-W-1 (S2) `device-config-diff.py` text and side-by-side output show overlapping hunks; added lines shown as context (JSON count is right). `gai/configstore/diff.py`.
- QA-W-2 (S2) `fcr-intent-validate.py` accepts port 0, ports above 65535 and reversed ranges (`gai/fcr/intent.py:358`).
- QA-W-3 (S2) `asa-fcr-coverage-check.py --port banana` gives a verdict and exit 0; `--dry-run` writes `--output`.
- QA-W-4 (S3) `device-drift-resolve.py --reverted-by` accepts an older version (migration 0013 line 322 checks only "different").
- QA-W-5 (S3) `netbox-device-inventory-export.py`: dry run says ok for an FTD without manager; `--apply` fails with a raw DB constraint error, exit 2.
- QA-W-6 (S3) FMC connection errors reported as "authentication failed" (same as QA-D-6), `gai/fmc/client.py authenticate()`.
- QA-W-7 (S3) `--help` examples that do not run as written (`baseline.txt` missing; `device-backups-run.py --replay` example; site name case in `device-drift-evidence-report.py --site`).
- QA-W-8 (S3) guides 11 (line 220) and 08 (line 1247) say `skipped_busy` exits 2; the code exits 0.
- QA-W-9 (S3) `run-all-asa-fcr-steps.py` can show a flow `failed` with an empty ERROR column.
- QA-W-10 (S4) replay from another platform reports ok with hostname None; platform mismatch is `failed` in the runner but `skipped` in single scripts.
