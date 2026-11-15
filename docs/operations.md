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

Install and upgrade logs are in `/var/log/gai/`.

## Common faults

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `OpenBao unsealed ... FAILED` | VM rebooted in manual-unseal mode | `sudo gaictl unseal` then `sudo gaictl start` |
| `Stack secrets rendered ... FAILED` | `/run/gai` is cleared on reboot | `sudo gaictl start` |
| `netbox healthy ... FAILED` right after install | First start still running migrations | Wait 2 to 5 minutes, run `doctor` again |
| `keycloak healthy ... FAILED` | Keycloak still starting up after DB migration | Wait 1–2 minutes and inspect `sudo gaictl logs keycloak` |
| `OPA approval policy loaded ... FAILED` | Policy files or authz rule problem | Run `docker exec gai-opa-1 /opa test /policies` or check `sudo gaictl logs opa` |
| `Batfish answers ... FAILED` | Not enough memory | Lower `BATFISH_HEAP` in `/etc/gai/gai.env`, then `sudo gaictl restart batfish` |
| `Disk usage ... above 85%` | Old images or backups | `docker image prune`, and remove old folders in `/var/lib/gai/backups/` |

## Backups

`sudo ./install.sh --backup` writes the following to `/var/lib/gai/backups/<timestamp>/`:
- every database (`postgres.sql.gz`);
- OpenBao's encrypted storage (`openbao-data.tgz`);
- `gai.env`;
- the installed version.

`--upgrade` takes a backup automatically before it changes anything.

### Restore onto a fresh VM

1. Install the same version: `git checkout <version from gai-version.txt>`, then run
   `sudo ./install.sh --config gai.env`.
2. Stop the stack: `sudo gaictl stop`.
3. Restore OpenBao's storage, then put the original `openbao-init.json` back in `/etc/gai/`:
   ```
   docker run --rm -v gai_openbao-data:/data -v <backup>:/b alpine:3.22 \
     sh -c 'rm -rf /data/* && tar xzf /b/openbao-data.tgz -C /data'
   ```
4. Start only OpenBao and PostgreSQL: `sudo gaictl start postgres`.
5. Restore the databases (the dump drops and recreates them):
   `gunzip -c <backup>/postgres.sql.gz | sudo docker exec -i gai-postgres-1 psql -U postgres`.
6. Start everything and check: `sudo gaictl start && sudo gaictl doctor`.

A single `--restore` command will replace these steps in a later release. Test the
procedure on the lab VM before relying on it.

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
