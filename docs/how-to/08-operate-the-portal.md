# Operate the GAI portal platform

This guide covers day-to-day checks, local user management, MFA policy switching, and
Active Directory connection testing for the GAI portal platform stack (`caddy`, `keycloak`,
`temporal`, `temporal-ui`, and `opa`).

**Before you start:**
- You have SSH access to the GAI VM with `sudo`.
- GAI was installed or upgraded with WP-10 T1 (`portal`, `auth`, `api`, and `netbox` HTTPS).

---

## Part A: Check the platform health

### A1. Service overview

```bash
sudo gaictl status
```

- **Purpose:** checks OpenBao seal status and lists every Docker service state.
- **Expected:** `OpenBao: unsealed`, and `healthy` / `running` for `openbao`, `postgres`, `valkey`,
  `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal`, `temporal-ui`, `keycloak`, `api`, `worker`, and `caddy`.
- **If it fails:** if `OpenBao: SEALED`, run `sudo gaictl unseal` then `sudo gaictl start`. For any
  unhealthy service, check its logs with `sudo gaictl logs <service>`.

### A2. Full platform health check

```bash
sudo gaictl doctor
```

- **Purpose:** verifies every database, least-privilege `gai_api` and `gai_worker` database accounts, HTTPS portal web shell (`/` and `/config.json`), HTTPS endpoints, HTTP-to-HTTPS redirect, Keycloak realm `gai`
  OIDC metadata, `/admin/` and path-bypass blocks on public `auth`, zero roles for the ungrouped
  probe user `gai-doctor-probe`, final-approver MFA warnings, NetBox network isolation from
  `temporal:7233` and `opa:8181`, Temporal namespace `gai`, and OPA policy/authorization rules.
- **Expected:** every line prints `[ OK ]` (including `API database account is least-privilege`, `Worker database account is least-privilege`, `worker healthy`, and `HTTPS portal web shell responds`), ending with `All checks passed`. A `[WARN]` on a
  final approver without MFA is advisory until that user completes their next login and TOTP setup.
- **If it fails:**
  - If `API database account is least-privilege <-- FAILED` or `Worker database account is least-privilege <-- FAILED`: run `sudo ./install.sh --upgrade` to restore the `gai_api` / `gai_worker` role attributes and re-apply migration grants, and verify zero object ownership (`sudo docker exec gai-postgres-1 psql -U postgres -d gai -c '\du gai_api gai_worker'`).
  - If `worker healthy <-- FAILED`: inspect `sudo gaictl logs worker`, confirm `temporal` and `valkey` are healthy, confirm `/run/gai/bao-worker.token` exists (`sudo gaictl start` re-renders `/run/gai`), and note that live step streams on Valkey (`gai:run:<id>` prefix) are real-time Pub/Sub only without replay until WP-11.
  - For any other `FAILED` line: inspect `sudo gaictl logs <service>` and capture diagnostics with `sudo gaictl support-bundle` (all secrets automatically redacted).

### A3. Check the GAI API liveness (`/api/v1/health`) and readiness (`/api/v1/ready`)

1. Check that the API process is alive through Caddy HTTPS:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve api.gai.internal:443:127.0.0.1 \
  https://api.gai.internal/api/v1/health
```

- **Purpose:** asks the `api` container via Caddy whether the FastAPI HTTP process is answering requests. If you set custom `GAI_API_HOST` or `GAI_BIND_ADDR` in `/etc/gai/gai.env`, replace `api.gai.internal` with your configured API host. If using ACME/custom TLS, omit `--cacert /etc/gai/caddy-root.crt`.
- **Expected:** HTTP `200` and JSON output:
  ```json
  {"status":"ok"}
  ```
- **If it fails:** check whether `api` and `caddy` containers are running (`sudo gaictl status`), inspect API logs (`sudo gaictl logs api`), and confirm `caddy-root.crt` exists when `GAI_TLS_MODE=internal`.

2. Check that the API can reach Postgres, Keycloak, and Temporal (`/api/v1/ready`):

```bash
curl -sS --cacert /etc/gai/caddy-root.crt --resolve api.gai.internal:443:127.0.0.1 \
  -w '\nHTTP %{http_code}\n' https://api.gai.internal/api/v1/ready
```

- **Purpose:** tests live connectivity from inside the `api` container to Postgres (`database`), Keycloak's signing-key endpoint (`keycloak`), and Temporal's workflow server (`temporal`). Note the response reports only `"ok"` or `"fail"` per component without exposing hostnames, passwords, or versions. The API remembers the answer for 5 seconds, so after fixing a component wait 5 seconds before checking again.
- **Expected:** HTTP `200` with JSON:
  ```json
  {"status":"ok","checks":{"database":"ok","keycloak":"ok","temporal":"ok"}}
  ```
- **If it fails (HTTP `503` with `"status":"degraded"`):** look at which component shows `"fail"`:
  - `"database":"fail"` → check `sudo gaictl status`, confirm OpenBao is unsealed (`sudo gaictl unseal`), and inspect `sudo gaictl logs postgres` and `sudo gaictl logs api`.
  - `"keycloak":"fail"` → verify Keycloak is healthy (`sudo gaictl logs keycloak`), then re-run `sudo gaictl doctor`.
  - `"temporal":"fail"` → verify Temporal is healthy (`sudo gaictl logs temporal`), then re-run `sudo gaictl doctor`.

### A4. Check the portal web shell (`/` and `/config.json`)

1. Verify that Caddy serves the compiled React web shell and its non-secret runtime configuration:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:127.0.0.1 \
  https://portal.gai.internal/config.json
```

- **Purpose:** confirms Caddy serves `/config.json` (generated from `/etc/gai/gai.env` with `authHost`, `apiHost`, `clientId`, `envLabel`, and `version`, containing zero secrets) so the browser knows where to reach Keycloak and the API.
- **Expected:** HTTP `200` with JSON similar to:
  ```json
  {"authHost":"auth.gai.internal","apiHost":"api.gai.internal","clientId":"gai-portal","envLabel":"LAB","version":"0.1.0"}
  ```
- **If it fails:** verify `caddy` is healthy (`sudo gaictl status`), check `sudo gaictl logs caddy`, or re-run `sudo gaictl restart caddy` (or `sudo ./install.sh --upgrade`) to re-render `/run/gai/portal-config.json`.

2. Confirm the portal HTML entry page loads over HTTPS:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:127.0.0.1 \
  https://portal.gai.internal/ | grep -o '<title>.*</title>'
```

- **Purpose:** verifies Caddy is serving the built React application from `/srv/portal` over TLS.
- **Expected:** `<title>GAI Portal</title>`.
- **If it fails:** rebuild and restart Caddy via `sudo ./install.sh --upgrade`, then check `sudo gaictl logs caddy`.

3. Check the browser security policy (Content-Security-Policy) that Caddy sends with the portal:

```bash
curl -fsS -o /dev/null -D - --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:127.0.0.1 \
  https://portal.gai.internal/ | grep -i '^content-security-policy'
```

- **Purpose:** the policy tells the browser to run only GAI's own script files. That blocks injected
  scripts, which are the main danger. Inline styles are allowed, because the portal's pop-up dialogs
  add small `<style>` blocks while they are open. Styles cannot run code.
- **Expected:** one line that contains `script-src 'self';` and `style-src 'self' 'unsafe-inline';`.
- **If it fails:** a missing line means Caddy is not using the shipped `deploy/caddy/Caddyfile`.
  Run `sudo ./install.sh --upgrade`. If dialogs look broken and the browser console (F12) shows
  "Content Security Policy" errors, send `sudo gaictl support-bundle` to the GAI maintainers.

---

## Part B: Manage local portal users

Keycloak stores local users until you connect corporate Active Directory over LDAPS. Seven groups
exist: `gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager`,
`gai-auditor`, and `gai-admin`. Members of `gai-senior`, `gai-principal`, and `gai-hod` carry the
`final-approver` permission and **always** require TOTP enrollment.

### B1. Create a user (`gaictl user-add`)

```bash
sudo gaictl user-add <username> --role <role> [--email <email>]
```

- **Purpose:** creates a user in realm `gai`, assigns their role group, sets a 20-character
  policy-compliant temporary password, requires password change (`UPDATE_PASSWORD`) at first login,
  and requires TOTP (`CONFIGURE_TOTP`) when `GAI_PORTAL_MFA=required` or for any final-approver role.
  Omitting `--email` leaves the email field empty.
- **Expected:** prints `Created user`, `Role`, `Email`, `Required actions`, and the `One-time password` once.
  Share the one-time password securely with the user; GAI never saves it in plain text.
- **If it fails:** check the username uses only lowercase letters, digits, `.`, `_`, `-` starting with
  a letter or digit, and `<role>` is one of the 7 GAI roles.

### B2. List users (`gaictl user-list`)

```bash
sudo gaictl user-list
sudo gaictl user-list --json
```

- **Purpose:** shows every portal user, email, enabled flag, assigned roles, whether TOTP/WebAuthn
  is enrolled, and pending required actions (`--json` outputs machine-readable JSON).
- **Expected:** formatted table (or JSON array) excluding the internal `gai-doctor-probe` account.
- **If it fails:** verify `keycloak` and `openbao` are healthy with `sudo gaictl status`.

### B3. Disable a user and revoke active sessions (`gaictl user-disable`)

```bash
sudo gaictl user-disable <username>
```

- **Purpose:** sets `enabled=false` in Keycloak, terminates every active Keycloak SSO session
  immediately, and verifies zero sessions remain. Access tokens expire within 5 minutes.
- **Expected:** `[ OK ] Disabled <username> and ended all active sessions.`
- **If it fails:** check the exact spelling with `sudo gaictl user-list`.

### B4. Reset password and MFA (`gaictl user-reset`)

```bash
sudo gaictl user-reset <username>
```

- **Purpose:** removes all enrolled TOTP/WebAuthn credentials (for a lost authenticator), sets a new
  temporary one-time password, re-applies `UPDATE_PASSWORD` (and `CONFIGURE_TOTP` if required by
  policy or final-approver role), and ends all active sessions.
- **Expected:** prints `Reset user`, `Cleared MFA creds`, `Required actions`, and the new
  `One-time password` once.
- **If it fails:** confirm the user exists via `sudo gaictl user-list`.

### B5. Break-glass `gai-admin` password

```bash
sudo gaictl secret GAI_ADMIN_PASSWORD
```

- **Purpose:** prints the initial break-glass password generated for the `gai-admin` local user
  (who must change password and enroll TOTP on first sign-in).
- **Expected:** prints the 40-character initial password once on stdout.
- **If it fails:** ensure OpenBao is unsealed (`sudo gaictl unseal`).

---

## Part C: Switch MFA to mandatory before production

In `/etc/gai/gai.env`, set:

```ini
GAI_PORTAL_MFA=required
```

Then run:

```bash
sudo ./install.sh --upgrade
```

- **Purpose:** configures Keycloak so `CONFIGURE_TOTP` is a default required action for every new
  and existing user in realm `gai`, and re-applies `CONFIGURE_TOTP` to any final-approver lacking a
  second factor.
- **Expected:** `install.sh` completes with `[ OK ] Upgrade complete` and `All checks passed`.
- **If it fails:** check `/var/log/gai/install-*.log` and `sudo gaictl logs keycloak`.

---

## Part D: Test Active Directory (LDAPS) without enabling it

1. Edit `/etc/gai/gai.env` and set `GAI_AD_URL=ldaps://<dc>:636`, `GAI_AD_BASE_DN`, and `GAI_AD_BIND_DN`.
2. Store the LDAP bind service-account password in OpenBao (never in `gai.env`):

```bash
sudo gaictl cred-put ldap-bind
```

3. Run the non-mutating LDAPS check:

```bash
sudo gaictl ldap-test [<username>]
```

- **Purpose:** tests TLS certificate trust, TCP/LDAPS connectivity, and bind authentication via
  Keycloak without enabling the `ad-ldaps` user federation provider.
- **Expected:** `[ OK ] LDAPS connection & TLS trust succeeded` and `[ OK ] LDAPS bind succeeded`.
- **If it fails:** confirm the AD domain controller port `636` is reachable from the VM, its TLS
  certificate chain is trusted, and `GAI_AD_BIND_DN` + `ldap-bind` password match.

---

## Part E: Reach Temporal UI and Keycloak break-glass console

Both administration interfaces bind only to `127.0.0.1` on the VM (`/admin/` and `/realms/master/`
are blocked with `403` on the public `https://auth.<domain>` host). Forward them over SSH from your laptop:

```powershell
# Temporal UI: http://localhost:8088
ssh -L 8088:127.0.0.1:8088 <your-user>@<vm-ip>

# Keycloak Admin Console: http://localhost:8089/admin/master/console/
ssh -L 8089:127.0.0.1:8089 <your-user>@<vm-ip>
```

- **Keycloak master `admin` password:** `sudo gaictl secret KEYCLOAK_ADMIN_PASSWORD`
- **If a tunnel fails:** make sure you ran `ssh -L ...` on your laptop (not inside the VM shell).

---

## Part F: Encrypted backups, WAL archiving, and restore

Every GAI backup artefact (including PostgreSQL WAL archives) is encrypted at rest. Only the public
`age` recipient (`GAI_BACKUP_AGE_RECIPIENT=age1...`) lives in `/etc/gai/gai.env`; keep the private
identity key (`gai-backup.key`) offline off the VM.

- **Dedicated storage & what to copy off the VM:** Mount separate backup storage at `GAI_BACKUP_DIR`
  (default `/var/lib/gai/backups`). Both `${GAI_BACKUP_DIR}/snapshots/<timestamp>/` **and**
  `${GAI_BACKUP_DIR}/pgbackrest/` (base backups + encrypted WAL archive for 15-min RPO) are needed
  for restore — copy or replicate the **entire `GAI_BACKUP_DIR`** off the VM.
- **Included artefacts:** PostgreSQL cluster via `pgBackRest` (`gai`, `keycloak`, `netbox`,
  `temporal`, `temporal_visibility`), OpenBao Raft snapshot (`openbao-snapshot.snap.age`),
  `/etc/gai/openbao-init.json` (`openbao-init.json.age` in automatic-unseal mode only),
  pgBackRest WAL cipher passphrase (`pgbackrest-cipher.pass.age`), standalone Keycloak `gai` realm
  export with users/credentials (`keycloak-gai-realm.json.age`), `/var/lib/gai-jobs/output`,
  `caddy-data` (internal Root CA and certs), `netbox-media`, `netbox-reports`, `netbox-scripts`,
  and `/etc/gai/gai.env`.
- **Intentional exclusions (not backed up):**
  - `prometheus-data`, `loki-data`, `grafana-data`: telemetry storage; dashboards, datasources, and
    alert rules are provisioned automatically from the repository.
  - `valkey-data`: transient job/SSE event stream cache.
  - `alertmanager-data`: ephemeral alert notification/silence state regenerated at runtime.
- **Upgrade restart note:** Upgrading to T8 moves PostgreSQL to `gai-postgres:local` (same
  `postgres-data` volume and PG16 major version, no `initdb`) to enable `wal_level=replica` and
  `archive_mode=on` (`archive_timeout=900`), causing about 1 minute of database restart downtime.

### F1. Set up keys and take an encrypted backup

1. On an **offline** operator workstation (never saved on the VM), generate the `age` keypair and
   copy only the `age1...` public recipient string into `/etc/gai/gai.env`:

```bash
age-keygen -o gai-backup.key
# Add to /etc/gai/gai.env on the VM:
#   GAI_BACKUP_DIR=/var/lib/gai/backups
#   GAI_BACKUP_RETENTION_DAYS=14
#   GAI_BACKUP_AGE_RECIPIENT=age1<your-public-recipient>
```

- **Purpose:** generates an asymmetric `age` keypair so a compromised VM cannot decrypt historical
  backups, while `gai-backup.timer` runs nightly at `02:15` and retains `GAI_BACKUP_RETENTION_DAYS`
  days (default `14`, always keeping at least the newest valid snapshot).
- **Expected:** `gai-backup.key` saved securely offline; only the `age1...` public key placed in `gai.env`.
- **If unset:** `gaictl doctor` prints a `WARN` (`gai_backup_enabled` stays `0`) and `install.sh --upgrade` warns without failing; `sudo gaictl backup` refuses unencrypted runs.

2. Run a manual encrypted backup cleanly (`sudo gaictl backup` and `sudo ./install.sh --backup` use the exact same implementation):

```bash
sudo gaictl backup
```

- **Purpose:** takes an encrypted `pgBackRest` full base backup, OpenBao Raft snapshot, Keycloak realm
  export, NetBox persistent volumes, `/var/lib/gai-jobs/output`, and `caddy-data` into
  `/var/lib/gai/backups/snapshots/<timestamp>/`, prunes expired backups, and updates `/var/lib/gai-jobs/metrics/backup.prom`.
- **Expected:** `[ OK ] Encrypted backup complete: /var/lib/gai/backups/snapshots/<timestamp> (pgBackRest label: ...)`.
- **If it fails:** confirm `GAI_BACKUP_AGE_RECIPIENT` is set in `/etc/gai/gai.env`, OpenBao is unsealed, and disk space is free under `/var/lib/gai/backups/` (`df -h /var/lib/gai/backups`). To rotate the symmetric WAL passphrase, run `sudo gaictl backup --rotate-wal-key` (to rotate the `age` recipient, update `GAI_BACKUP_AGE_RECIPIENT` in `gai.env` and run `sudo gaictl backup`).

### F2. Restore Caddy's internal CA only (before restarting services)

1. Stop `caddy` (or stop the whole stack with `sudo gaictl stop`):

```bash
sudo docker compose --project-directory deploy/compose -f deploy/compose/docker-compose.yml \
  --env-file /run/gai/stack.env stop caddy
```

- **Purpose:** ensures Caddy is not writing to `gai_caddy-data` while restoring the archive.
- **Expected:** `Container gai-caddy-1 Stopped`.
- **If it fails:** run `sudo gaictl stop` to stop all services cleanly first.

2. Decrypt `caddy-data.tgz.age` into a temporary file, verify readability (`tar tzf`), and unpack into `gai_caddy-data`:

```bash
sudo docker compose -p gai --project-directory deploy/compose -f deploy/compose/docker-compose.yml \
  --env-file /run/gai/stack.env --profile tools run --rm -T --no-deps --entrypoint sh \
  -v /path/to/gai-backup.key:/run/id:ro \
  -v /var/lib/gai/backups/snapshots/<timestamp>:/b:ro \
  -v gai_caddy-data:/data tools \
  -c 'age -d -i /run/id -o /tmp/caddy-data.tgz /b/caddy-data.tgz.age && tar tzf /tmp/caddy-data.tgz >/dev/null && find /data -mindepth 1 -delete && tar xzf /tmp/caddy-data.tgz -C /data'
```

- **Purpose:** decrypts `caddy-data.tgz.age`, verifies the archive is readable before deleting hidden
  or existing files (`find /data -mindepth 1 -delete`), and restores the backed-up CA key and TLS state.
- **Expected:** exits `0` with no errors.
- **If it fails:** verify `gai-backup.key` matches the snapshot's recipient and check `sudo ls -la /var/lib/gai/backups/snapshots/`.
- This section restores only Caddy. For a full disaster recovery (including OpenBao and PostgreSQL PITR), follow step F3 or `docs/operations.md`.

3. Start `caddy`, re-export `/etc/gai/caddy-root.crt`, and refresh the VM trust store:

```bash
sudo gaictl start caddy
sudo docker cp gai-caddy-1:/data/caddy/pki/authorities/local/root.crt /etc/gai/caddy-root.crt
sudo chmod 644 /etc/gai/caddy-root.crt
sudo install -m 644 /etc/gai/caddy-root.crt /usr/local/share/ca-certificates/gai-caddy-root.crt
sudo update-ca-certificates
```

- **Purpose:** starts Caddy with the restored CA, updates `/etc/gai/caddy-root.crt`, and refreshes Ubuntu's trust store.
- **Expected:** `GAI started: caddy` followed by `update-ca-certificates` completing cleanly.
- **If it fails:** inspect `sudo gaictl logs caddy` and confirm `GAI_TLS_MODE=internal` in `/etc/gai/gai.env`.

### F3. Full restore onto a fresh VM (with optional PITR `--until`)

1. Install the platform on the fresh VM with `sudo ./install.sh --config gai.env`, then copy the whole
   `GAI_BACKUP_DIR` (`snapshots/` and `pgbackrest/`) and temporarily place your offline `gai-backup.key`
   file cleanly accessible only to root (remove the key file again once restore finishes):

```bash
sudo gaictl restore /var/lib/gai/backups/snapshots/<timestamp> --identity /root/gai-backup.key
# Optional Point-in-Time Recovery to recover changes up to a specific UTC timestamp (RPO <= 15m):
# sudo gaictl restore /var/lib/gai/backups/snapshots/<timestamp> --identity /root/gai-backup.key --until "2026-11-29T14:30:00Z"
```

- **Purpose:** verifies `SHA256SUMS`, `manifest.json.age`, every encrypted artefact, and pgBackRest
  backup/WAL coverage *before* stopping any service; prompts for interactive confirmation (`--yes`
  for non-interactive drills); restores PostgreSQL (`pgBackRest`), OpenBao Raft snapshot (re-installing
  `openbao-init.json` in automatic-unseal mode or prompting interactively for source unseal key + root
  token in manual-unseal mode), NetBox volumes (`netbox-media`, `netbox-reports`, `netbox-scripts`),
  Caddy TLS CA, and `/var/lib/gai-jobs/output`; restarts the stack; and runs `gaictl audit-verify`
  and `gaictl doctor`.
- **Expected:** `[ OK ] Restore complete` followed by `All checks passed` and a printed list of every restored artefact. Delete `/root/gai-backup.key` from the VM immediately afterwards.
- **If it fails:** wrong identity keys and tampered archives abort safely during pre-flight without touching running data. If `OpenBao` is in manual-unseal mode, make sure you enter the **source** VM's unseal key and root token when prompted.

---

## Part G: External Integrations and Connect Jira Cloud

Portal administrators (`gai-admin`) configure external systems under **System -> Admin -> External Integrations**
(`/system/admin/integrations`). Auditors (`gai-auditor`) have strictly read-only visibility across all five integration groups
(`Ticketing`, `Directory / Identity`, `Notifications`, `Security / SIEM`, and `IPAM / Source of truth`).

### G1. Write-only credential boundary

- Jira API tokens are sent over HTTPS with an active step-up MFA confirmation (`gai-step-up`).
- `gai-api` writes credentials write-only to OpenBao at `secret/data/gai/creds/ticketing-*` using `/run/gai/bao-api-secret-write.token`
  (`deploy/openbao/gai-api-secret-write.hcl`: `create` and `update` capabilities only).
- Check scripts run inside `gai-worker`, read secrets through `gai.secrets.get()`, and record sanitized step outcomes into
  `gai.integration_checks` as `gai_worker`. Sample-ticket preview values travel only as transient Valkey SSE events and are never stored.
- Verify the API write-only policy anytime with `sudo gaictl doctor` (`API OpenBao token is write-only (ticketing-* only)`).

### G2. Connect Jira Cloud

1. Sign in as a `gai-admin` user, open **System -> Admin -> External Integrations**, and click **Configure** on **Jira Cloud**.
2. Enter the **Jira Cloud site URL** (`https://<tenant>.atlassian.net` or a host explicitly listed in `GAI_JIRA_ALLOWED_HOSTS` inside `/etc/gai/gai.env`), choose **Classic** or **Scoped** API token, enter the service account email and token, and optionally set the expiry date. Saving credentials or changing the site URL triggers step-up MFA.
3. Click **Refresh fields** (`jira-fields-collect.py`) to populate project issue types, workflow statuses, and Jira custom fields, then map each neutral GAI FCR field (`source`, `destination`, `ports`, etc.) to its compatible Jira field.
4. Enter an optional **Sample ticket key** and click **Run check** (`jira-connection-check.py`). Steps 1–8 stream live over SSE.
5. Once Step 1–6 pass (missing WP-13 permissions in Step 8 warn without blocking Release 1 checkouts), click **Enable** (step-up MFA protected). Any future save or token replacement bumps `version` and resets `enabled = false` until a fresh check passes.

### G3. Offline CLI verification (engineers & lab)

```bash
scripts/jira-connection-check.py --input /tmp/jira-nonsecret.json --credential-ref ticketing-jira-cloud-main --json
scripts/jira-fields-collect.py --input /tmp/jira-nonsecret.json --credential-ref ticketing-jira-cloud-main --json
```

---

## Part H: Observability, Grafana, Logs, and Alerts (WP-10 T5)

### H1. Opening Grafana & OIDC access rules

- **URL:** `https://<GAI_GRAFANA_HOST>` (`https://grafana.gai.internal` by default, proxied by Caddy with HSTS and `X-Frame-Options: DENY` / `frame-ancestors 'none'`).
- **Authentication:** Local login forms, basic auth, analytics, and self-signup are disabled. Users authenticate through Keycloak (`gai-grafana` client, OIDC):
  - `gai-admin` members receive Grafana `Admin`.
  - `gai-auditor` members receive Grafana read-only `Viewer` (with Grafana Explore disabled: `GF_USERS_VIEWERS_CAN_EDIT=false`).
  - All other users are rejected by `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true`.
- **Break-glass emergency access:** If Keycloak is down during an incident, reset the local Grafana admin password and temporarily re-enable basic login only during recovery:

```bash
sudo docker compose -f deploy/compose/docker-compose.yml exec grafana grafana cli admin reset-admin-password <new-password>
```

### H2. Dashboards, logs, and internal metrics isolation

- **Provisioned dashboards** (folder `GAI Platform`):
  - **GAI Platform Overview:** Up/probe targets, active NetBox RQ workers (`gai_netbox_rq_workers`), audit hash-chain status, API request rates and p95 latency per bounded route template.
  - **GAI Worker & Jobs:** Worker heartbeat age, active script activities, pre-zeroed activity completions by script & outcome, and script p95 execution durations.
  - **GAI Logs Explorer:** Centralized Loki logs (30-day retention).
- **Log pipeline without Docker socket:** Grafana Alloy reads Docker `json-file` logs read-only (`/var/lib/docker/containers/*/*-json.log`), extracts the `compose_service` label, drops sensitive preview/cookie log lines, and masks `Bearer`/`Authorization`/`Cookie`/`password=`/`token=` patterns before forwarding to Loki. No container mounts `/var/run/docker.sock`.
- **Internal metrics isolation:** `api:9101` and `worker:9102` listen only inside internal Docker networks. Caddy returns `404` for external `/metrics` requests on `GAI_API_HOST` and never proxies Prometheus, Alertmanager, Loki, Alloy, or Blackbox Exporter.

### H3. Optional SMTP alerting & daily audit verification

- By default (`/run/gai/alertmanager.yml`), Alertmanager routes alerts with `group_wait: 10s` to the `gai-local` receiver so active alerts appear in Alertmanager and Grafana without external mail dependencies.
- To enable email notifications, set `GAI_SMTP_HOST`, `GAI_SMTP_PORT` (`587`), `GAI_SMTP_FROM`, `GAI_SMTP_TO`, and `GAI_SMTP_USER` in `/etc/gai/gai.env`, store the SMTP password in OpenBao via `sudo gaictl cred-put alertmanager-smtp`, and run `sudo ./install.sh --upgrade` or `sudo gaictl unseal`.
- Both fresh installation and `--upgrade` run `gai-audit-chain-verify.service` immediately so `/var/lib/gai-jobs/metrics/audit_chain.prom` is populated right away before the daily `03:15` timer fires.

### H4. Alert runbooks

| Alert | Severity | Cause | First response |
| --- | --- | --- | --- |
| `GaiServiceDown` | `critical` | Target `up == 0`, Blackbox `probe_success == 0`, or `gai_netbox_rq_workers == 0` for 1m | Run `sudo gaictl status`, `sudo gaictl doctor`, and inspect `sudo gaictl logs <service>` (`netbox-worker` if RQ count is 0) |
| `GaiApiHighErrorRate` | `warning` | API `5xx` error ratio > 5% over 5m | Inspect `GAI Logs Explorer` (`compose_service="api"`) and `sudo gaictl logs api` |
| `GaiWorkerJobFailed` | `warning` | Worker activity completed with `failed`, `interrupted`, or `refused` | Check worker logs and `gai.script_executions` ledger rows for the failing `script` |
| `GaiAuditChainBroken` | `critical` | Audit chain verification failed (`0`), last verification > 26h old, or the metric is missing (job never ran or `audit_chain.prom` was deleted) | Run `sudo gaictl audit-verify --json` and inspect `journalctl -u gai-audit-chain-verify.service` |
| `GaiBackupStale` | `warning` | Backup enabled (`gai_backup_enabled == 1`) and the last success is > 26h old, the last run failed, or no success was ever recorded | Check `journalctl -u gai-backup.service` and disk space under `/var/lib/gai/backups` |
| `GaiWalArchivingBroken` | `warning` | Backups enabled (`gai_backup_enabled == 1`) and PostgreSQL WAL archiving stopped for > 45 minutes or `pg_stat_archiver` recorded an error (15-min RPO at risk) | Run `sudo gaictl backup-wal-check`, check `journalctl -u gai-backup-wal.service`, inspect `sudo gaictl logs postgres`, and verify disk space under `${GAI_BACKUP_DIR}/pgbackrest` |
| `GaiCertificateExpiringSoon` | `warning` | The HTTPS certificate Caddy serves expires within 14 days | With ACME, check `sudo gaictl logs caddy` for renewal errors (DNS, port 80/443 reachability). With a custom certificate, install the renewed one and run `sudo ./install.sh --upgrade` |

### H5. What this does not catch

- **Self-monitoring limit:** Prometheus and Alertmanager run inside the same GAI host stack and cannot fire alerts if Prometheus, Alertmanager, Grafana, or the VM itself goes down. Run `sudo gaictl doctor` during maintenance and pair this stack with external host/VM uptime checks against the VM and HTTPS endpoints.

---

## Part I: Supply-Chain Security & Portal CI Gates (WP-10 T7)

- **Hashed container dependency locks (`deploy/{api,worker,tools}/requirements.txt`):** Container dependencies are compiled from `.in` manifests with `uv pip compile --generate-hashes` and installed with `pip install --require-hashes`. Run `python3 tools/qa/check_locks.py --verify-compile` locally after editing Python dependencies.
- **Trivy image and dependency scans:**
  - **Blocking:** GAI-built images (`gai-api`, `gai-worker`, `gai-tools`, `gai-caddy`) plus `web/package-lock.json` and Python lockfiles fail CI on fixed `HIGH`/`CRITICAL` CVEs (`--ignore-unfixed`). Any temporary exception must be placed in `deploy/qa/trivy-ignore.yml` with a mitigation reason and an `expires` date (`YYYY-MM-DD`); expired allowlist entries fail CI immediately.
  - **Report-only third-party images:** Pinned upstream images (`POSTGRES_IMAGE`, `KEYCLOAK_IMAGE`, `GRAFANA_IMAGE`, etc.) are scanned non-blocking in CI and uploaded as the `trivy-third-party-reports` build artifact so upstream CVEs are tracked cleanly during scheduled image pin bumps in `deploy/versions.env`.
- **Licence allowlist & secret isolation:** `tools/qa/check_licenses.py` inspects the resolved transitive packages across `web/package-lock.json` and the Python lockfiles against `deploy/qa/license-allowlist.yml` (where test-only `@axe-core/playwright` under `MPL-2.0` is documented). `zricethezav/gitleaks:v8.30.1` scans full git commit history against `.gitleaksignore` (exact fingerprints only).
- **Live Compose Playwright & OWASP ZAP baseline (`tools/qa/ci-compose-e2e.sh`):** Boots an isolated `-p gai-e2e` Compose project (`deploy/compose/docker-compose.e2e.yml`) with throwaway per-run secrets, separate Docker networks (`gai_e2e_*`), zero published host ports, and an ephemeral E2E OTP credential via Keycloak partial import, then runs Playwright (`web/e2e/compose/portal-compose.spec.ts`) and OWASP ZAP (`deploy/qa/zap-rules.tsv`) through Caddy without touching `/opt/gai` or running `sudo`.
