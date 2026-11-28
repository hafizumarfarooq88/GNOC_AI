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

`sudo ./install.sh --backup` writes the following to `/var/lib/gai/backups/<timestamp>/`:
- every database (`postgres.sql.gz`);
- OpenBao's encrypted storage (`openbao-data.tgz`);
- Caddy's TLS storage and internal Root CA key (`caddy-data.tgz`);
- `gai.env`;
- the installed version.

`--upgrade` takes a backup automatically before it changes anything.

### Restore onto a fresh VM

1. Install the same version: `git checkout <version from gai-version.txt>`, then run
   `sudo ./install.sh --config gai.env`.
2. Stop the stack (including `caddy` so the old volume can be replaced cleanly):
   ```bash
   sudo gaictl stop
   ```
   - **Purpose:** stops all containers while keeping volumes intact so database and volume restores cannot race with running services.
   - **Expected:** `GAI stopped (data kept)`.
   - **If it fails:** check running containers with `sudo docker ps -a` and stop them with `sudo docker compose --project-directory deploy/compose -f deploy/compose/docker-compose.yml down`.
3. Restore OpenBao's storage, then put the original `openbao-init.json` back in `/etc/gai/`:
   ```bash
   sudo docker run --rm -v gai_openbao-data:/data -v <backup>:/b alpine:3.22 \
     sh -c 'tar tzf /b/openbao-data.tgz >/dev/null && find /data -mindepth 1 -delete && tar xzf /b/openbao-data.tgz -C /data'
   ```
   - **Purpose:** checks the archive can be read, then empties the volume and puts OpenBao's
     encrypted vault data back before starting services. If the archive is missing or damaged,
     nothing is deleted.
   - **Expected:** exits `0` with no errors.
   - **If it fails:** verify `<backup>/openbao-data.tgz` exists and is readable by root.
4. Restore Caddy's internal Root CA and TLS state before restarting services:
   ```bash
   sudo docker run --rm -v gai_caddy-data:/data -v <backup>:/b alpine:3.22 \
     sh -c 'tar tzf /b/caddy-data.tgz >/dev/null && find /data -mindepth 1 -delete && tar xzf /b/caddy-data.tgz -C /data'
   ```
   - **Purpose:** restores Caddy's original internal CA private key and certificate store (`caddy-data`) so laptops/browsers that trusted `caddy-root.crt` do not get certificate errors. The archive is checked first; if it is missing or damaged, nothing is deleted.
   - **Expected:** exits `0` cleanly.
   - **If it fails:** `tar: can't open` means the backup has no `caddy-data.tgz` (taken before Caddy was installed): skip this step, Caddy creates a new CA. Otherwise check `caddy` is stopped (`sudo docker ps | grep gai-caddy-1` is empty) and verify `<backup>/caddy-data.tgz`.
5. Start only OpenBao and PostgreSQL:
   ```bash
   sudo gaictl start postgres
   ```
   - **Purpose:** unseals OpenBao and brings up PostgreSQL alone for database restore.
   - **Expected:** `GAI started: postgres`.
   - **If it fails:** run `sudo gaictl logs openbao` or `sudo gaictl logs postgres`.
6. Restore the databases (the dump drops and recreates `gai`, `netbox`, `keycloak`, `temporal`, `temporal_visibility`):
   ```bash
   gunzip -c <backup>/postgres.sql.gz | sudo docker exec -i gai-postgres-1 psql -U postgres
   ```
   - **Purpose:** reloads every database and role cleanly.
   - **Expected:** SQL statements finish without fatal errors.
   - **If it fails:** confirm `gai-postgres-1` is healthy (`sudo docker ps`) and OpenBao/NetBox/Keycloak/Temporal are still stopped.
7. Start `caddy` and re-export/trust the restored internal Root CA (when `GAI_TLS_MODE=internal`):
   ```bash
   sudo gaictl start caddy
   sudo docker cp gai-caddy-1:/data/caddy/pki/authorities/local/root.crt /etc/gai/caddy-root.crt
   sudo chmod 644 /etc/gai/caddy-root.crt
   sudo install -m 644 /etc/gai/caddy-root.crt /usr/local/share/ca-certificates/gai-caddy-root.crt
   sudo update-ca-certificates
   ```
   - **Purpose:** exports the restored Root CA from `caddy-data` and updates the VM's OS trust store before starting the rest of the stack.
   - **Expected:** `update-ca-certificates` completes cleanly (`0 added` or `1 added`).
   - **If it fails:** check `sudo gaictl logs caddy` and confirm `GAI_TLS_MODE=internal` in `/etc/gai/gai.env`.
8. Start the rest of the stack and verify all checks pass:
   ```bash
   sudo gaictl start && sudo gaictl doctor
   ```
   - **Purpose:** starts all remaining services and runs every platform health check.
   - **Expected:** `All checks passed`.
   - **If it fails:** run `sudo gaictl logs <service>` on any failing check.

A single `--restore` command will replace these steps in a later release. Test the
procedure on the lab VM before relying on it (also see [how-to 08 Part F](how-to/08-operate-the-portal.md)).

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
