# Operating GAI

## After a reboot

The `gai` systemd service runs `gaictl start`. That command unseals OpenBao, renders
the secrets into `/run/gai` (memory only) and starts the stack.

- **Automatic unseal** (current default): the unseal key is in `/etc/gai/openbao-init.json`,
  which only root can read. Nothing to do.
- **Manual unseal** (if GNOC decides the key must not live on the VM): move
  `openbao-init.json` to an offline safe. After each reboot the `gai` service stops with
  "OpenBao is sealed": run `sudo gaictl unseal` and paste the unseal key, then the root token
  (both are in the offline file; nothing shows while you paste). Then run `sudo gaictl start`
  and paste the root token again. `sudo gaictl secret <NAME>` also asks for it.

Choosing between the two is an open GNOC decision. Until it's made, keep a copy of
`openbao-init.json` somewhere safe off the VM. Without it, the secrets can't be recovered.

## Health and logs

| Command | Use it when |
| --- | --- |
| `sudo gaictl status` | Quick view of every service |
| `sudo gaictl doctor` | Something looks wrong; it names the failing check |
| `sudo gaictl logs <service>` | Read one service's logs: `openbao`, `postgres`, `valkey`, `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal`, `temporal-ui`, `keycloak`, `caddy` |
| `sudo gaictl restart <service>` | Restart one service; data is kept |
| `sudo gaictl user-add` / `user-list` / `user-disable` / `user-reset` | Create, list, disable, or reset portal users in Keycloak (how-to 08) |
| `sudo gaictl ldap-test [<user>]` | Test LDAPS connectivity and bind without enabling AD federation |
| `sudo gaictl support-bundle` | Collect everything (secrets removed) to attach in chat |
| `sudo gaictl audit-verify [--dry-run]` | Check the audit log's hash chain now (the daily 03:15 timer runs the same; how-to 07 Part F) |

Install and upgrade logs are in `/var/log/gai/`.

## Common faults

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `OpenBao unsealed ... FAILED` | VM rebooted in manual-unseal mode | `sudo gaictl unseal` then `sudo gaictl start` |
| `Stack secrets rendered ... FAILED` | `/run/gai` is cleared on reboot | `sudo gaictl start` |
| `netbox healthy ... FAILED` right after install | First start still running migrations | Wait 2 to 5 minutes, run `doctor` again |
| `keycloak healthy ... FAILED` | Keycloak still starting up after DB migration | Wait 1–2 minutes and inspect `sudo gaictl logs keycloak` |
| `OPA approval policy loaded ... FAILED` | Policy files or authz rule problem | Run `docker exec gai-opa-1 /opa test /policies` or check `sudo gaictl logs opa` |
| `Audit-log chain verified in the last 26 h ... FAILED` | The daily check failed, or hasn't succeeded for 26 h (VM off at 03:15, OpenBao sealed) | `journalctl -u gai-audit-chain-verify.service -n 50 --no-pager`, then `sudo systemctl start gai-audit-chain-verify.service`; a named row means tampering (how-to 07 Part F) |
| `Batfish answers ... FAILED` | Not enough memory | Lower `BATFISH_HEAP` in `/etc/gai/gai.env`, then `sudo gaictl restart batfish` |
| `Disk usage ... above 85%` | Old images or backups | `docker image prune`, and remove old folders in `/var/lib/gai/backups/` |

## Backups

`sudo gaictl backup` (also invoked by `sudo ./install.sh --backup`, `--upgrade` when configured, and the nightly `02:15` `gai-backup.timer`) writes encrypted backups under `GAI_BACKUP_DIR` (default `/var/lib/gai/backups`, mount separate dedicated storage here):
- `pgbackrest/`: continuous AES-256-CBC encrypted PostgreSQL WAL archive (`archive_timeout=900` for <= 15 min RPO) plus `pgBackRest` full base backups covering `gai`, `keycloak`, `netbox`, `temporal`, and `temporal_visibility`;
- `snapshots/<timestamp>/`: `age`-encrypted artefacts (`openbao-snapshot.snap.age`, `openbao-init.json.age` in automatic-unseal mode, `pgbackrest-cipher.pass.age`, `keycloak-gai-realm.json.age` with users and credentials, `gai-jobs-output.tgz.age`, `caddy-data.tgz.age`, `netbox-media.tgz.age`, `netbox-reports.tgz.age`, `netbox-scripts.tgz.age`, `gai.env.age`, `manifest.json.age`) plus `SHA256SUMS`.

Only the public `GAI_BACKUP_AGE_RECIPIENT=age1...` key is stored in `/etc/gai/gai.env`; keep the private `age` identity offline. `--upgrade` skips the backup step with a warning when `GAI_BACKUP_AGE_RECIPIENT` is unset (`gaictl doctor` warns cleanly).

### Restore onto a fresh VM

1. Install the same GAI version on the fresh VM: `git checkout <version>`, copy `gai.env`, and run `sudo ./install.sh --config gai.env`.
2. Copy the **entire** `GAI_BACKUP_DIR` (`snapshots/` and `pgbackrest/`) to the fresh VM and place the offline `age` identity file temporarily at `/root/gai-backup.key` (`0600`).
3. Run the unified restore command (pre-flight verifies `SHA256SUMS`, decryption of every artefact into tmpfs, and `pgBackRest` repo/WAL coverage before stopping any container):
   ```bash
   sudo gaictl restore /var/lib/gai/backups/snapshots/<timestamp> --identity /root/gai-backup.key
   # Or Point-in-Time Recovery up to a UTC timestamp (within 15-min WAL RPO):
   # sudo gaictl restore /var/lib/gai/backups/snapshots/<timestamp> --identity /root/gai-backup.key --until "2026-11-29T14:30:00Z"
   ```
   - **Purpose:** stops services safely, restores PostgreSQL + WAL replay, restores `caddy-data` (`tar tzf ... >/dev/null && find /data -mindepth 1 -delete` inside `gai-tools`), NetBox persistent volumes, `/var/lib/gai-jobs/output`, and the OpenBao Raft snapshot (using `openbao-init.json` in automatic-unseal mode or prompting for the source unseal key and root token in manual-unseal mode), starts the stack, and runs `gaictl audit-verify` and `gaictl doctor`.
   - **Expected:** `Restore complete` and `All checks passed`. Delete `/root/gai-backup.key` from the VM immediately afterwards.
   - **If it fails:** fix the missing identity/repo issue reported by pre-flight and re-run (`--yes` skips the interactive prompt). See [how-to 08 Part F](how-to/08-operate-the-portal.md) for single-volume Caddy CA recovery (`gai_caddy-data`) and key rotation.

## Reaching NetBox, Portal, and Admin UIs

External access goes through Caddy HTTPS (`https://portal.<domain>`, `https://auth.<domain>`,
`https://netbox.<domain>`, default domain `gai.internal`). Raw service ports are bound only to
`127.0.0.1` on the VM; if `GAI_BIND_ADDR=127.0.0.1`, reach NetBox over an SSH tunnel:

```
ssh -L 8000:127.0.0.1:8000 <user>@<lab-vm>
```

Then browse to http://localhost:8000 (or `https://netbox.gai.internal` when Caddy is exposed).
NetBox username is `admin`; get the password with `sudo gaictl secret NETBOX_ADMIN_PASSWORD`.
Temporal UI (`127.0.0.1:8088`) and Keycloak Admin Console (`127.0.0.1:8089`) also require SSH tunnels
(see [how-to 08](how-to/08-operate-the-portal.md)).
