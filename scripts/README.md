# GAI scripts

Every job GAI does is a script in this folder, named `<platform>-<subject>-<action>.py`, and
every one can be run by hand without any AI. Run any script with `--help` for what it does,
whether it changes firewalls, what it needs first, and examples.

The full index, with the order to run them in, is in [docs/scripts/README.md](../docs/scripts/README.md).

## Platform backup & show scripts

- `ios-config-backup.py`: read-only IOS / IOS-XE configuration and state backup (`show running-config`, `show startup-config`, `show version`, `show inventory`) with secret masking before disk write.
- `ios-show-commands-run.py`: read-only IOS / IOS-XE show-command runner accepting commands only from `--command-set` or `--command` validated via `gai.drivers.readonly.check()`.
- `nxos-config-backup.py`: read-only Cisco Nexus (NX-OS) configuration and state backup (`show running-config`, `show startup-config`, `show version`, `show inventory`; one device per VDC) with secret masking before disk write.
- `nxos-show-commands-run.py`: read-only Cisco Nexus (NX-OS) show-command runner accepting commands only from `--command-set` or `--command` validated via `gai.drivers.readonly.check()`.
- `asa-config-backup.py`: read-only Cisco ASA configuration, version, and failover backup (`show running-config` or `more system:running-config`, `show version`, `show failover`; one device per context; never `changeto`) with secret masking before disk write.
- `asa-show-commands-run.py`: read-only Cisco ASA show-command runner accepting commands only from `--command-set` or `--command` validated via both `gai.drivers.readonly.check('asa', ...)` and `gai.asa.session.check_read_only(...)`.
- `onyx-config-backup.py`: read-only Mellanox / NVIDIA Onyx configuration and state backup (`show running-config`, `show version`, `show inventory`; no separate `startup-config` in this scope; Cumulus devices reported `unsupported`) with secret masking before disk write.
- `onyx-show-commands-run.py`: read-only Mellanox / NVIDIA Onyx show-command runner accepting commands only from `--command-set` or `--command` validated via `gai.drivers.readonly.check()`.
- `ftd-config-backup.py`: read-only Cisco FTD CLISH (`>` prompt, `cisco_ftd`) configuration, version, and failover backup (`show running-config`, `show version`, `show failover`; one device per HA unit; never `expert`/`system support`/`configure`/`diagnostic-cli`/`enable`) with secret masking before disk write.
- `ftd-show-commands-run.py`: read-only Cisco FTD CLISH show-command runner accepting commands only from `--command-set` or `--command` validated via `gai.drivers.readonly.check('ftd', ...)`.
- `fmc-policy-config-backup.py`: read-only Cisco FMC policy export (GET only via `gai.fmc.client`; devices, HA pairs, access/NAT/prefilter/intrusion/file/platform settings policies, resolved referenced objects, per-device interfaces and IPv4/IPv6 static routes) written as masked canonical JSON files under `--output`.
- `fmc-system-backup-check.py`: read-only Cisco FMC scheduled system backup check over SFTP (strict `known_hosts` host-key verification, picks newest `*.tar` / `*.tar.gz`, checks age threshold, streams encrypted copy via `age` to `GAI_BACKUP_AGE_RECIPIENT` while computing SHA-256 without writing plaintext or parsing the tar, and updates Prometheus textfile metrics).
- `device-config-diff.py`: section-aware unified or side-by-side diff of two stored configuration versions (by version ID or UTC date) from `$GAI_JOBS/configs`.
- `device-drift-resolve.py`: append-only drift resolution (`--linked-fcr`, `--expected --reason`, `--reverted-by`) recorded via `gai.worker_resolve_drift`, audited, and reflected in `gai_config_drift_unresolved{device}`.
- `device-config-retention-apply.py`: applies `gai.retention_policy` to `config_versions` and `show_outputs` (dry-run by default; `--execute` prunes DB rows and unreferenced `.txt.gz`/`.raw.txt.gz` files).
- `device-drift-evidence-report.py`: generates per-device CSV or printable HTML config-integrity and drift evidence reports (`--from`, `--to`, `--site`).

The step-by-step manual for every script, with examples you can replay without devices, is
[docs/how-to/13-run-each-script.md](../docs/how-to/13-run-each-script.md).
