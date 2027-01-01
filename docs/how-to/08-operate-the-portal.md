# Operate the GAI portal platform

This guide covers day-to-day checks, portal user roles, MFA resets, certificate renewal,
encrypted backups and restore drills, monitoring alerts, External Integrations (Jira Cloud),
and CI supply-chain gates for the GAI portal platform.

**Before you start:**
- You have SSH access to the GAI VM with `sudo`.
- GAI was installed or upgraded on WP-10 ([01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md)).

---

## Part A: Check the platform health

### A1. Service overview

```bash
sudo gaictl status
```

- **Purpose:** checks OpenBao seal status and lists every Docker service state.
- **Expected:** `OpenBao: unsealed`, and `healthy` / `running` for all 19 services:
  `openbao`, `postgres`, `valkey`, `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal`,
  `temporal-ui`, `keycloak`, `api`, `worker`, `caddy`, `prometheus`, `blackbox-exporter`,
  `alertmanager`, `loki`, `alloy`, and `grafana`.
- **If it fails:** if `OpenBao: SEALED`, run `sudo gaictl unseal` then `sudo gaictl start`. For any
  unhealthy service, check its logs with `sudo gaictl logs <service>`.

### A2. Full platform health check

```bash
sudo gaictl doctor
```

- **Purpose:** verifies every container, least-privilege `gai_api` and `gai_worker` database
  accounts, the API's write-only OpenBao token (`ticketing-*` only), HTTPS portal web shell
  (`/` and `/config.json`), NetBox/Grafana/API HTTPS endpoints, HTTP-to-HTTPS redirect, Keycloak
  realm `gai` OIDC, `/admin/` and path-bypass blocks, role scopes, NetBox network isolation,
  Temporal namespace `gai`, OPA policy rules, audit-log verification age, Prometheus/Loki/Grafana
  health, encrypted backup/WAL freshness, final-approver MFA status, and disk usage.
- **Expected:** every check line prints `[ OK ]`, ending with `All checks passed`.
  Advisory `[WARN]` lines may appear if automated backups are disabled (`GAI_BACKUP_AGE_RECIPIENT`
  unset) or if a final approver has not yet completed first-login TOTP setup.
- **If it fails:**
  - `API database account is least-privilege <-- FAILED` or `Worker database account is least-privilege <-- FAILED`:
    run `sudo ./install.sh --upgrade` to restore the `gai_api` / `gai_worker` attributes and grants.
  - `worker healthy <-- FAILED`: inspect `sudo gaictl logs worker`, confirm `temporal` and `valkey`
    are healthy, and ensure `/run/gai/bao-worker.token` exists (`sudo gaictl start` re-renders `/run/gai`).
    Note that live step streams on Valkey (`gai:run:<id>`) use Pub/Sub without replay until WP-11.
  - `Encrypted backup succeeded within 26 h <-- FAILED` on a newly installed VM with
    `GAI_BACKUP_AGE_RECIPIENT` set: run `sudo gaictl backup` once to create the initial snapshot.
  - For any other `FAILED` line: inspect `sudo gaictl logs <service>` and collect diagnostics with
    `sudo gaictl support-bundle` (all secrets are automatically removed).

### A3. Check the GAI API liveness (`/api/v1/health`) and readiness (`/api/v1/ready`)

0. Find the address the portal listens on, and keep it in a variable for the commands below:

```bash
GAI_IP=$(sudo docker port gai-caddy-1 443 | head -1 | cut -d: -f1); echo "$GAI_IP"
```

- **Purpose:** GAI listens only on this VM's own network address (found automatically at every
  start, see `GAI_BIND_ADDR=auto` in guide 01), not on `127.0.0.1`, so the checks below must use
  that address. `docker port` asks the portal's front door (Caddy) which address it uses.
- **Expected:** one address, for example `192.0.2.50` (yours is different).
- **If it prints nothing:** Caddy is not running. Run `sudo gaictl status`, then
  `sudo gaictl start`. Run this step again in every new terminal window: the variable is not kept.

1. Check that the API HTTP process is answering through Caddy HTTPS:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve api.gai.internal:443:"$GAI_IP" \
  https://api.gai.internal/api/v1/health
```

- **Purpose:** verifies the FastAPI container (`api`) answers requests through Caddy TLS. Replace
  `api.gai.internal` with your configured `GAI_API_HOST`, and omit `--cacert /etc/gai/caddy-root.crt`
  if using `acme` or trusted `custom` certificates.
- **Expected:** HTTP `200` and `{"status":"ok"}`.
- **If it fails:** check `sudo gaictl status`, inspect `sudo gaictl logs api`, and verify
  `/etc/gai/caddy-root.crt` exists in `internal` TLS mode.

2. Check live API connectivity to Postgres, Keycloak, and Temporal (`/api/v1/ready`):

```bash
curl -sS --cacert /etc/gai/caddy-root.crt --resolve api.gai.internal:443:"$GAI_IP" \
  -w '\nHTTP %{http_code}\n' https://api.gai.internal/api/v1/ready
```

- **Purpose:** confirms the `api` container reaches Postgres (`database`), Keycloak signing keys
  (`keycloak`), and Temporal (`temporal`). The response is cached for 5 seconds, so wait 5 seconds
  after fixing a service before re-testing.
- **Expected:** HTTP `200` with `{"status":"ok","checks":{"database":"ok","keycloak":"ok","temporal":"ok"}}`.
- **If it fails (HTTP `503`):** inspect `sudo gaictl logs <component>` for whichever entry shows `"fail"`.

### A4. Check the portal web shell (`/` and `/config.json`)

1. Confirm Caddy serves `/config.json` with zero secrets:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:"$GAI_IP" \
  https://portal.gai.internal/config.json
```

- **Purpose:** verifies `/run/gai/portal-config.json` points the browser at your `auth`, `api`,
  `envLabel`, and version.
- **Expected:** JSON containing `"clientId":"gai-portal"`, `"authHost"`, and `"apiHost"`.
- **If it fails:** check `sudo gaictl logs caddy` or run `sudo gaictl restart caddy`.

2. Confirm the web shell HTML and Content-Security-Policy header load over HTTPS:

```bash
curl -fsS --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:"$GAI_IP" \
  https://portal.gai.internal/ | grep -o '<title>.*</title>'
curl -fsS -o /dev/null -D - --cacert /etc/gai/caddy-root.crt --resolve portal.gai.internal:443:"$GAI_IP" \
  https://portal.gai.internal/ | grep -i '^content-security-policy'
```

- **Purpose:** verifies Caddy serves the React app (`<title>GAI Portal</title>`) and enforces
  `script-src 'self'` while allowing `style-src 'self' 'unsafe-inline'` for dialog overlays.
- **Expected:** `<title>GAI Portal</title>` followed by the CSP header line.
- **If it fails:** run `sudo ./install.sh --upgrade` to redeploy Caddy and its built web assets.

---

## Part B: Users and roles

Local users live in Keycloak realm `gai` until corporate AD federation is turned on.

### B1. What each `gai-*` role can do

Every account belongs to one role group in Keycloak (ungrouped users receive zero permissions):

| Role | Display label | What this role can do |
| --- | --- | --- |
| `gai-engineer` | Engineer | Read/submit/analyse FCRs, peer-review plans (`fcr.review`), sign routine PIRs (`pir.sign`), run flow checks, read/sync NetBox IPAM, and trigger device discovery/backups |
| `gai-senior` | Senior | All `gai-engineer` permissions plus `final-approver` authority (`fcr.final_approve`), urgent approvals/PIR sign-offs, backup schedule management, show-set management, and viewing GAI defects (TOTP MFA always mandatory) |
| `gai-principal` | Principal | All `gai-engineer` permissions plus `final-approver` authority (`fcr.final_approve`), urgent approvals/PIR sign-offs, backup schedules, show sets, and GAI defects (TOTP MFA always mandatory) |
| `gai-hod` | HOD | All `gai-engineer` permissions plus `final-approver` authority (`fcr.final_approve`), urgent approvals/PIR sign-offs, backup schedules, show sets, and GAI defects (TOTP MFA always mandatory) |
| `gai-change-manager` | Change manager | View FCRs, devices, and IPAM read-only, plus manage the change calendar, reschedule windows, and manage freeze periods (cannot peer-review, final-approve, or run device changes) |
| `gai-auditor` | Auditor | Strictly read-only across FCRs, schedules, devices, IPAM, defects, tamper-evident audit logs (with export), admin settings/integrations, and Grafana `Viewer` dashboards (cannot edit or run changes) |
| `gai-admin` | Admin | **Everything every other role can do** (decision of 1 January 2027): backups and show commands, backup schedules and show-command sets, drift, FCR upload, review, final and urgent approval, change calendar, IPAM, audit log, plus managing users, roles, settings, the kill switch and External Integrations, and Grafana `Admin`. Because it can approve, it must use a one-time code app (TOTP), and it can never approve an FCR it uploaded or reviewed itself |

### B2. Create a user (`gaictl user-add`)

```bash
sudo gaictl user-add <username> --role <role> [--email <email>]
```

- **Purpose:** creates a user in realm `gai`, assigns `<role>`, sets a 20-character temporary
  password, requires password change (`UPDATE_PASSWORD`) at first sign-in, and requires TOTP
  (`CONFIGURE_TOTP`) when `GAI_PORTAL_MFA=required` or `<role>` is a final approver (`gai-senior`,
  `gai-principal`, `gai-hod`).
- **Expected:** prints `Created user`, `Role`, `Email`, `Required actions`, and the `One-time password`
  once. Share it over a secure channel; it is never saved in plain text.
- **If it fails:** use only lowercase letters, digits, `.`, `_`, `-` starting with a letter or
  digit, confirm `<username>` does not already exist, and check `<role>` against the table in B1.

### B3. List users (`gaictl user-list`)

```bash
sudo gaictl user-list
sudo gaictl user-list --json
```

- **Purpose:** lists every user, email, enabled flag, assigned role, MFA enrolment (`yes`/`no`),
  and pending required actions (`--json` prints JSON).
- **Expected:** formatted user table (excluding internal `gai-doctor-probe`).
- **If it fails:** verify `keycloak` and `openbao` are healthy with `sudo gaictl status`.

### B4. Disable a user and end all sessions (`gaictl user-disable`)

```bash
sudo gaictl user-disable <username>
```

- **Purpose:** sets `enabled=false` in Keycloak and terminates every active session immediately
  (short-lived access tokens expire within 5 minutes).
- **Expected:** `[ OK ] Disabled <username> and ended all active sessions.`
- **If it fails:** check exact username spelling with `sudo gaictl user-list`.

### B5. Break-glass `gai-admin` initial password

```bash
sudo gaictl secret GAI_ADMIN_PASSWORD
```

- **Purpose:** prints the initial 40-character password generated for break-glass `gai-admin`.
- **Expected:** prints the password once; the first sign-in immediately forces a password change
  and TOTP MFA setup.
- **If it fails:** unseal OpenBao first (`sudo gaictl unseal`).

---

## Part C: MFA reset and mandatory MFA

### C1. Reset a user's MFA authenticator and password (`gaictl user-reset`)

```bash
sudo gaictl user-reset <username>
```

- **Purpose:** deletes all enrolled TOTP/WebAuthn authenticators for `<username>` (for example,
  when a phone is lost or replaced), generates a fresh 20-character one-time password, forces
  `UPDATE_PASSWORD` (and `CONFIGURE_TOTP` if `GAI_PORTAL_MFA=required` or the user holds a
  final-approver role), and logs out every active browser session.
- **Expected:** prints `Reset user`, `Cleared MFA creds`, `Required actions`, and the new
  `One-time password` once.
- **If it fails:** verify `<username>` exists in `sudo gaictl user-list` and `keycloak` is running.

**Forgot only the password? Keep the authenticator:**

```bash
sudo gaictl user-reset <username> --password-only
```

- **Purpose:** for a user who forgot the password but still has a working authenticator app (for
  example Google Authenticator). It clears any lockout, gives a one-time password, asks for a new
  password at the next sign-in and ends open sessions, but **keeps** the registered authenticator,
  so there is no new QR code to scan. Without `--password-only` the authenticator is removed too,
  which is right when the phone is lost or replaced.
- **Expected:** `Cleared MFA creds: 0`, `Required actions: ["UPDATE_PASSWORD"]`, and the
  `One-time password`. At sign-in: the one-time password, then the usual 6-digit code from the app,
  then the new password.
- **If the sign-in still asks for a QR code:** the user had no authenticator registered (or it was
  removed by an earlier full reset); scan the code and, in the app, delete any old GAI entry.
- The one-time password works once. Give it to the user by phone or in person, not by chat or
  e-mail, and it stops working as soon as they choose their own password.

### C2. Switch MFA to mandatory (`GAI_PORTAL_MFA=required`)

Before moving from lab to production, edit `/etc/gai/gai.env` and set:

```ini
GAI_PORTAL_MFA=required
```

Then apply it:

```bash
sudo ./install.sh --upgrade
```

- **Purpose:** configures Keycloak so `CONFIGURE_TOTP` is a default required action across realm
  `gai`, ensures every final approver (`gai-senior`, `gai-principal`, `gai-hod`) without MFA has
  `CONFIGURE_TOTP` pending, and leaves `Final approver MFA check` in `gaictl doctor`.
- **Expected:** finishes with `[ OK ] All checks passed` and `[ OK ] Upgrade complete`.
- **If it fails:** inspect `/var/log/gai/install-*.log` and `sudo gaictl logs keycloak`.

---

## Part D: Certificates and TLS renewal

GAI's HTTPS endpoints (`portal`, `auth`, `api`, `netbox`, `grafana`) use Caddy according to
`GAI_TLS_MODE` in `/etc/gai/gai.env`:

### D1. How renewal works in each TLS mode

| `GAI_TLS_MODE` | How certificates renew | Operator action |
| --- | --- | --- |
| `internal` | Caddy uses its own local root CA (saved at `gai_caddy-data`) and automatically renews short-lived leaf certificates inside the container before expiry | None on the VM once workstations trust `/etc/gai/caddy-root.crt` |
| `acme` | Caddy automatically renews via your ACME CA (`Let's Encrypt` or `GAI_ACME_CA`) well before expiry, provided ports `80`/`443` and DNS stay reachable | Watch for `GaiCertificateExpiringSoon`; inspect `sudo gaictl logs caddy` if ACME challenges fail |
| `custom` | Managed externally by your PKI team (no auto-renewal) | Replace `/etc/gai/tls/fullchain.pem` and `/etc/gai/tls/privkey.pem` before expiry and reload via `--upgrade` (see D2) |

Check live certificate expiry dates anytime with `openssl`:

```bash
openssl s_client -connect 127.0.0.1:443 -servername portal.gai.internal </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -dates
```

- **Purpose:** connects to Caddy locally with SNI `portal.gai.internal` (replace with your
  `GAI_PORTAL_HOST`) and prints the certificate subject and `notBefore`/`notAfter` dates.
- **Expected:** valid `notAfter` date in the future (> 14 days so `GaiCertificateExpiringSoon` stays clear).
- **If it fails:** check `sudo gaictl status` to confirm `caddy` is healthy.

### D2. Replace a custom certificate (`GAI_TLS_MODE=custom`)

When your corporate PKI issues a renewed SAN/wildcard certificate covering `portal`, `auth`,
`api`, `netbox`, and `grafana`:

```bash
sudo install -d -m 700 /etc/gai/tls
sudo install -m 644 /path/to/new-fullchain.pem /etc/gai/tls/fullchain.pem
sudo install -m 600 /path/to/new-privkey.pem /etc/gai/tls/privkey.pem
sudo ./install.sh --upgrade
```

- **Purpose:** installs the new PEM chain (`0644`) and private key (`0600`) under `/etc/gai/tls/`,
  then re-renders `/run/gai/custom-tls/` and reloads Caddy cleanly (with pre-upgrade backup and
  full `gaictl doctor` verification).
- **Expected:** `[ OK ] All checks passed`, `[ OK ] Upgrade complete`, and `GaiCertificateExpiringSoon` clears within 1–2 minutes.
- **If it fails:** verify `fullchain.pem` includes intermediates and matches `privkey.pem`, and confirm
  `GAI_TLS_MODE=custom` in `/etc/gai/gai.env`.

---

## Part E: Reach admin consoles and test Active Directory (LDAPS)

### E1. Temporal UI and Keycloak master console

Both admin UIs listen on `127.0.0.1` only (`/admin/` and `/realms/master/` are blocked with
`403` on public `https://auth.<domain>`). Forward them from your **laptop** PowerShell window:

```powershell
# Temporal UI: http://localhost:8088
ssh -L 8088:127.0.0.1:8088 <your-user>@<vm-ip>

# Keycloak Admin Console: http://localhost:8089/admin/master/console/
ssh -L 8089:127.0.0.1:8089 <your-user>@<vm-ip>
```

- **Purpose:** opens encrypted SSH port forwards for read-only workflow inspection or break-glass Keycloak admin access (`sudo gaictl secret KEYCLOAK_ADMIN_PASSWORD`).
- **Expected:** `localhost:8088` opens Temporal UI; `localhost:8089/admin/master/console/` opens Keycloak master console.
- **If it fails:** run `ssh -L` from your laptop, not from an SSH session already on the VM.

### E2. Test Active Directory (LDAPS) without enabling federation

1. Set `GAI_AD_URL=ldaps://<dc>:636`, `GAI_AD_BASE_DN`, and `GAI_AD_BIND_DN` in `/etc/gai/gai.env`.
2. Save the service-account bind password in OpenBao:

```bash
sudo gaictl cred-put ldap-bind
```

3. Run the non-mutating LDAPS check:

```bash
sudo gaictl ldap-test
```

- **Purpose:** tests TLS certificate trust, TCP/636 connectivity, and simple bind authentication
  through Keycloak without enabling AD federation.
- **Expected:** `[ OK ] LDAPS connection & TLS trust succeeded` and `[ OK ] LDAPS bind succeeded`.
- **If it fails:** verify TCP `636` reachability, AD DC certificate trust, and `GAI_AD_BIND_DN` / password.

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
  export with users/credentials (`keycloak-gai-realm.json.age`), `/var/lib/gai-jobs/output`
  (`gai-jobs-output.tgz.age`), `/var/lib/gai-jobs/uploads` (`gai-jobs-uploads.tgz.age` — every
  uploaded Word FCR `.docx` and approval email `.msg`/`.eml`/`.pdf` stored under its generated UUID
  filename, paired with its original filename and SHA-256 hash in PostgreSQL `gai.fcr_attachments`),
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
  export, NetBox persistent volumes, `/var/lib/gai-jobs/output`, `/var/lib/gai-jobs/uploads`, and
  `caddy-data` into `/var/lib/gai/backups/snapshots/<timestamp>/`, prunes expired backups, and updates
  `/var/lib/gai-jobs/metrics/backup.prom`.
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
  Caddy TLS CA, `/var/lib/gai-jobs/output`, and `/var/lib/gai-jobs/uploads` (`2770`, group `gai`);
  restarts the stack; and runs `gaictl audit-verify` and `gaictl doctor`.
- **Expected:** `[ OK ] Restore complete` followed by `All checks passed` and a printed list of every restored artefact. Delete `/root/gai-backup.key` from the VM immediately afterwards (`sudo shred -u /root/gai-backup.key`).
- **If it fails:** wrong identity keys and tampered archives abort safely during pre-flight without touching running data. If `OpenBao` is in manual-unseal mode, make sure you enter the **source** VM's unseal key and root token when prompted.

### F4. Restore drill checklist on a second VM (WP-10 T10 step 4)

Use this checklist whenever drilling disaster recovery onto a second VM (from a scheduled nightly
backup or a pre-upgrade snapshot):

1. **Install the second VM cleanly:** follow [01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md)
   with the same `GAI_DOMAIN`, `GAI_TLS_MODE`, and `GAI_BACKUP_DIR` (`/var/lib/gai/backups`).
2. **Copy backup storage and stage the private key temporarily:** copy the **entire** `GAI_BACKUP_DIR`
   (both `snapshots/<timestamp>/` and `pgbackrest/`) onto `/var/lib/gai/backups/` on the second VM,
   and copy your offline `gai-backup.key` to `/root/gai-backup.key` (`sudo chmod 600 /root/gai-backup.key`).
3. **Run the restore:**
   ```bash
   sudo gaictl restore /var/lib/gai/backups/snapshots/<timestamp> --identity /root/gai-backup.key --yes
   ```
   - **Purpose:** restores all databases (including Keycloak users/MFA, NetBox, Temporal, `gai.fcr_attachments`, and GAI audit logs), OpenBao Raft secrets, NetBox media/reports/scripts, Caddy internal CA, `/var/lib/gai-jobs/output`, and `/var/lib/gai-jobs/uploads`.
   - **Expected:** `[ OK ] Restore complete` and `[ OK ] All checks passed` (including `gai-jobs-uploads` in the restored artefacts list).
   - **If it fails:** verify both `snapshots/<timestamp>/` and `pgbackrest/` are present under `GAI_BACKUP_DIR` and confirm `/root/gai-backup.key` matches the snapshot's recipient.
4. **Verify after restore (all five checks must pass):**
   - **Portal sign-in:** open `https://<GAI_PORTAL_HOST>` in a browser (update `/etc/hosts` or DNS to point to the second VM) and sign in with an existing engineer account + enrolled TOTP code (`sudo gaictl user-list` confirms users and MFA state).
   - **Audit hash-chain:** run `sudo gaictl audit-verify` and confirm `[ OK ]` / `"audit_chain_verify_ok": true` from row 1 to head.
   - **NetBox IPAM data:** run `/var/lib/gai-jobs/venv/bin/python scripts/netbox-ip-address-check.py --ip <known-subnet-ip>` or sign in at `https://<GAI_NETBOX_HOST>` to verify restored prefixes, devices, and media exist.
   - **Uploaded FCR files and approval emails:** check the restored uploads folder on the VM and test one attachment download in the portal:
     ```bash
     sudo ls -la /var/lib/gai-jobs/uploads
     ```
     - **Purpose:** confirms `gai-jobs-uploads.tgz.age` restored `/var/lib/gai-jobs/uploads` with shared group permissions (`drwxrws---`, group `gai`) and the UUID-named upload files. Then open an uploaded FCR in the portal (`/changes/<id>`) and click **Download** on the Word FCR or approval email (or **Download all (.zip)**) to prove the restored file on disk matches its SHA-256 hash in PostgreSQL `gai.fcr_attachments`.
     - **Expected:** `ls -la` shows `drwxrws---` (`2770`) and the restored UUID files, and the portal attachment download completes without `File not found on disk` or `HTTP 409`.
     - **If it fails:** confirm `gai-jobs-uploads.tgz.age` existed in the backup snapshot (`sudo ls -la /var/lib/gai/backups/snapshots/<timestamp>/`). If the portal reports `File not found on disk` or `HTTP 409`, the database and `/var/lib/gai-jobs/uploads` came from different points in time — restore both from the same snapshot (`sudo gaictl restore ...`). If permissions on `/var/lib/gai-jobs/uploads` prevent the API or worker from reading files, run `sudo ./install.sh --upgrade` to restore `2770` group ownership.
   - **Platform health:** run `sudo gaictl doctor` and confirm `[ OK ] All checks passed` (all 19 services, least-privilege DB accounts, write-only OpenBao token, and Prometheus/Loki/Grafana checks).
5. **Remove the private identity key from the second VM:**
   ```bash
   sudo shred -u /root/gai-backup.key
   ```
   - **Purpose:** ensures the offline `age` identity does not stay behind on the restored VM.

---

## Part G: Monitoring, Grafana, Logs, and Alerts

### G1. Opening Grafana & OIDC access rules

- **URL:** `https://<GAI_GRAFANA_HOST>` (`https://grafana.gai.internal` by default, proxied by Caddy with HSTS and `X-Frame-Options: DENY` / `frame-ancestors 'none'`).
- **Authentication:** Local login forms, basic auth, analytics, and self-signup are disabled. Users authenticate through Keycloak (`gai-grafana` client, OIDC):
  - `gai-admin` members receive Grafana `Admin`.
  - `gai-auditor` members receive Grafana read-only `Viewer` (with Grafana Explore disabled: `GF_USERS_VIEWERS_CAN_EDIT=false`).
  - All other users are rejected by `GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT=true`.
- **Break-glass emergency access:** If Keycloak is down during an incident, reset the local Grafana admin password and temporarily re-enable basic login only during recovery:

```bash
sudo docker compose -f deploy/compose/docker-compose.yml exec grafana grafana cli admin reset-admin-password <new-password>
```

- **Purpose:** resets Grafana's emergency local `admin` password inside the container when Keycloak SSO is unavailable.
- **If it fails:** check `sudo gaictl status` to confirm `grafana` is healthy.

### G2. Dashboards, logs, and internal metrics isolation

- **Provisioned dashboards** (folder `GAI Platform`):
  - **GAI Platform Overview:** Up/probe targets, active NetBox RQ workers (`gai_netbox_rq_workers`), audit hash-chain status, API request rates and p95 latency per bounded route template.
  - **GAI Worker & Jobs:** Worker heartbeat age, active script activities, pre-zeroed activity completions by script & outcome, and script p95 execution durations.
  - **GAI Logs Explorer:** Centralized Loki logs (30-day retention).
- **Log pipeline without Docker socket:** Grafana Alloy reads Docker `json-file` logs read-only (`/var/lib/docker/containers/*/*-json.log`), extracts the `compose_service` label, drops sensitive preview/cookie log lines, and masks `Bearer`/`Authorization`/`Cookie`/`password=`/`token=` patterns before forwarding to Loki. No container mounts `/var/run/docker.sock`.
- **Internal metrics isolation:** `api:9101` and `worker:9102` listen only inside internal Docker networks. Caddy returns `404` for external `/metrics` requests on `GAI_API_HOST` and never proxies Prometheus, Alertmanager, Loki, Alloy, or Blackbox Exporter.

### G3. Optional SMTP alerting & daily audit verification

- By default (`/run/gai/alertmanager.yml`), Alertmanager routes alerts with `group_wait: 10s` to the `gai-local` receiver so active alerts appear in Alertmanager and Grafana without external mail dependencies.
- To enable email notifications, set `GAI_SMTP_HOST`, `GAI_SMTP_PORT` (`587`), `GAI_SMTP_FROM`, `GAI_SMTP_TO`, and `GAI_SMTP_USER` in `/etc/gai/gai.env`, store the SMTP password in OpenBao via `sudo gaictl cred-put alertmanager-smtp`, and run `sudo ./install.sh --upgrade` or `sudo gaictl unseal`.
- Both fresh installation and `--upgrade` run `gai-audit-chain-verify.service` immediately so `/var/lib/gai-jobs/metrics/audit_chain.prom` is populated right away before the daily `03:15` timer fires.

### G4. Alert runbooks (all 8 alerts)

| Alert | Severity | Cause | First response |
| --- | --- | --- | --- |
| `GaiServiceDown` | `critical` | Target `up == 0`, Blackbox `probe_success == 0`, or `gai_netbox_rq_workers == 0` for 1m | Run `sudo gaictl status`, `sudo gaictl doctor`, and inspect `sudo gaictl logs <service>` (`netbox-worker` if RQ count is 0) |
| `GaiApiHighErrorRate` | `warning` | API `5xx` error ratio > 5% over 5m | Inspect `GAI Logs Explorer` (`compose_service="api"`) and `sudo gaictl logs api` |
| `GaiWorkerJobFailed` | `warning` | Worker activity completed with `failed`, `interrupted`, or `refused` | Check worker logs and `gai.script_executions` ledger rows for the failing `script` |
| `GaiAuditChainBroken` | `critical` | Audit chain verification failed (`0`), last verification > 26h old, or the metric is missing (job never ran or `audit_chain.prom` was deleted) | Run `sudo gaictl audit-verify --json` and inspect `journalctl -u gai-audit-chain-verify.service` |
| `GaiBackupStale` | `warning` | Backup enabled (`gai_backup_enabled == 1`) and the last success is > 26h old, the last run failed, or no success was ever recorded | Check `journalctl -u gai-backup.service` and disk space under `/var/lib/gai/backups` |
| `GaiWalArchivingBroken` | `warning` | Backups enabled (`gai_backup_enabled == 1`) and PostgreSQL WAL archiving stopped for > 45 minutes or `pg_stat_archiver` recorded an error (15-min RPO at risk) | Run `sudo gaictl backup-wal-check`, check `journalctl -u gai-backup-wal.service`, inspect `sudo gaictl logs postgres`, and verify disk space under `${GAI_BACKUP_DIR}/pgbackrest` |
| `GaiFmcBackupStale` | `warning` | An FMC's newest scheduled backup is older than its threshold (`GAI_FMC_BACKUP_<FMCREF>_MAX_AGE_H`, default 26h), missing on remote SFTP storage, or the check failed for 30m | Follow **Part Q** below: run `scripts/fmc-system-backup-check.py --fmc <ref> --json` and inspect the FMC backup schedule or SFTP target |
| `GaiCertificateExpiringSoon` | `warning` | The HTTPS certificate Caddy serves expires within 14 days | With ACME, check `sudo gaictl logs caddy` for renewal errors (DNS, port 80/443 reachability). With a custom certificate, install the renewed one (Part D2) and run `sudo ./install.sh --upgrade` |

### G5. What this does not catch

- **Self-monitoring limit:** Prometheus and Alertmanager run inside the same GAI host stack and cannot fire alerts if Prometheus, Alertmanager, Grafana, or the VM itself goes down. Run `sudo gaictl doctor` during maintenance and pair this stack with external host/VM uptime checks against the VM and HTTPS endpoints.

---

## Part H: External Integrations and Connect Jira Cloud

Portal administrators (`gai-admin`) open **System -> Admin -> External Integrations**
(`/system/admin/integrations`). Auditors (`gai-auditor`) see the same page strictly read-only.

### H1. What each group and card on External Integrations means

| Group | Card | Status / Release 1 meaning |
| --- | --- | --- |
| **Ticketing** | **Jira Cloud** | Only live configurable ticketing provider in Release 1. Shows one of 6 status badges (`Not configured`, `Saved, not checked`, `Check failed`, `Disabled`, `Connected`, or `Token expires soon` within 30 days of expiry). Click **Configure** to edit settings, test connectivity, or enable |
| **Directory / Identity** | **Active Directory / LDAP** | Read-only `Phase 2` card in Release 1 (`Coming in Phase 2 — Portal authentication uses Keycloak OIDC`). Local users and test LDAPS binds stay under `gaictl` |
| **Notifications** | **Email / MS Teams** | Read-only `Phase 2` card in Release 1 for workflow FCR notifications (`Coming in Phase 2`). Platform Prometheus alert emails are configured separately via `GAI_SMTP_*` in `/etc/gai/gai.env` |
| **Security / SIEM** | **SIEM Syslog / Webhook** | Read-only `Phase 2` card in Release 1 (`Coming in Phase 2`) |
| **IPAM / Source of truth** | **NetBox IPAM** | Read-only live status reflecting the scheduled `netbox-devices-sync.py` runs: shows `Connected` when the latest sync succeeded or `Configured via gaictl` before the first sync |

### H2. Write-only credential boundary

- Jira API tokens are submitted over HTTPS under active step-up MFA (`gai-step-up`).
- `gai-api` writes the token write-only to OpenBao at `secret/data/gai/creds/ticketing-jira-cloud-main`
  using `/run/gai/bao-api-secret-write.token` (`create` and `update` only — the API can never read
  or list any OpenBao secret).
- `scripts/jira-connection-check.py` and `scripts/jira-fields-collect.py` run in `gai-worker`,
  read the token through `gai.secrets.get()`, and persist sanitized check outcomes into
  `gai.integration_checks` under `gai_worker`. Sample-ticket preview values stream transiently to
  your browser over SSE and are never logged or stored.
- Every settings edit or token replacement bumps `version` and automatically sets `enabled = false`
  so an unverified token can never stay enabled (`sudo gaictl doctor` verifies the write-only token).

### H3. Create the Atlassian API token and configure Jira Cloud

1. **Create an Atlassian API token** for a dedicated Jira service account (`https://id.atlassian.com/manage-profile/security/api-tokens`):
   - **Classic API token** (simpler): Authenticates directly to `https://<tenant>.atlassian.net`. Set the expiry date in Atlassian (at most 1 year) and note it down.
   - **Scoped API token**: Authenticates via Atlassian API Gateway (`https://api.atlassian.com/ex/jira/<cloudId>`, resolved by GAI from `/_edge/tenant_info`). Grant Jira Cloud read scopes (plus browse/comment/transition/attachment scopes if preparing for WP-13).
2. Open **System -> Admin -> External Integrations** as `gai-admin`, click **Configure** on **Jira Cloud**, and fill in the page:
   - **Site URL:** `https://<tenant>.atlassian.net` (HTTPS only; custom or mock hosts must be listed in `GAI_JIRA_ALLOWED_HOSTS` inside `/etc/gai/gai.env`; set `GAI_JIRA_CA_BUNDLE` + `HTTPS_PROXY` if behind a TLS-inspecting proxy).
   - **API token type:** choose **Classic API token** or **Scoped API token**.
   - **Atlassian account email:** email address of the service account that owns the token.
   - **Token expiry date (optional):** expiry date from Atlassian (triggers `Token expires soon` badge within 30 days).
   - **Jira API token:** paste the token once (write-only; once saved, the page displays `"API token: Set · changed <date> by <user>"` and a **Replace token** button).
   - **Project key:** key of your FCR Jira project (for example `SD`).
3. Click **Save settings** (prompts for Keycloak step-up MFA confirmation when adding a token or changing the Site URL).
4. Click **Refresh fields** (`jira-fields-collect.py`) to populate the Jira project's issue types, workflow statuses, and fields.
5. Select **Request / issue type**, select **Business-approved workflow status**, enter **Intake JQL** (for example `project = SD`), map GAI's standard FCR fields (`change_type`, `environment`, `source`, `destination`, `ports`, etc.) to compatible Jira fields under **Field mapping**, and click **Save settings** again.
6. Optionally enter a **Sample ticket key** (for example `SD-42`) to preview mapped field values cleanly in your browser, then click **Run check** (`jira-connection-check.py`). Watch Steps 1–8 appear live via SSE.
7. Once Steps 1–6 pass (Step 8 permission warnings do not block enabling in Release 1), switch **Enabled** on (step-up MFA protected).

### H4. What each failed `jira-connection-check.py` step means

These step labels and error messages match `scripts/jira-connection-check.py` and `gai/ticketing/jira_cloud/provider.py`:

| # | Step label (ID) | What a failure prints | What it means & how to fix it |
| --- | --- | --- | --- |
| — | *(Before step 1)* | `No saved settings found for ...` / `Settings version mismatch: expected <n>, current DB version is <m>` | Save settings on the page before running the check, or re-open the page so you test the latest `settings_version` |
| 1 | **Connectivity & TLS** (`connectivity`) | `Refusing raw IP literal for Jira TLS connection`, `Connection timed out after 10s reaching <host>:443`, `TLS certificate verification failed for <host>: ...`, `Network or DNS failure reaching <host>:443: ...` | Check VM DNS, outbound firewall TCP `443`, `HTTPS_PROXY`, `GAI_JIRA_ALLOWED_HOSTS` (for custom hosts), and `GAI_JIRA_CA_BUNDLE` (for corporate inspection CAs) |
| 2 | **Sign-in** (`auth`) | `API token not loaded for credential ref '...'`, `Token is wrong, revoked, or expired (HTTP 401)`, `Account has no Jira access (HTTP 403)`, `Jira returned a non-JSON response`, or HTTP redirect / `429` / `5xx` error | Verify `Atlassian account email` matches the token owner, ensure the account has Jira product access, or replace the token; confirm Site URL does not redirect through SSO login |
| 3 | **Project** (`project`) | `Project key is required` or `Project key wrong, or the account can't see it (HTTP 404)` | Check the project key spelling and grant the service account `Browse Projects` on that project |
| 4 | **Request / issue type** (`issue_type`) | `Could not fetch issue types: ...` or `Issue type '<id>' not found in project <key>` | Click **Refresh fields** and pick a valid issue type present in the project |
| 5 | **Mapped fields** (`fields`) | `No FCR fields are mapped yet`, `Mapped Jira field '<jira_id>' for '<fcr_key>' was not found`, or `Field '<jira_id>' is incompatible with '<fcr_key>': ...` | Click **Refresh fields** and map required FCR fields to compatible Jira field types (text/string rather than incompatible ADF/select schemas) |
| 6 | **Intake JQL** (`jql`) | `Intake JQL filter cannot be empty`, `JQL validation request failed: ...`, or Jira's JQL parser error | Enter valid Jira JQL (for example `project = SD`) with valid field names, operators, and status names |
| 7 | **Sample ticket preview** (`sample_preview`) | `No sample ticket key provided (optional)` (`skipped`), `Sample ticket <key>: 0/... mapped fields populated` (`warn`), or `Could not fetch sample ticket '<key>': ...` (`fail`) | Optional step: either leave Sample ticket key empty, choose a key the service account can view, or populate mapped fields on that ticket |
| 8 | **WP-13 permissions** (`permissions`) | `Some WP-13 writeback permissions are missing (not blocking T11)` or `Permission probe returned warning (...)` (`warn`) | Advisory warning only (does not block saving/enabling in Release 1); grant `BROWSE_PROJECTS`, `ADD_COMMENTS`, `TRANSITION_ISSUES`, and `CREATE_ATTACHMENTS` before WP-13 intake goes live |

### H5. Replace an expiring API token

1. Generate the new token in Atlassian and note its new expiry date.
2. On the **Jira Cloud** page, click **Replace token** (triggers step-up MFA confirmation).
3. Enter the new **API token**, update **Atlassian account email** / **Token expiry date**, and submit. Saving the new token bumps `version` and resets `Enabled` to **off**.
4. Click **Run check** on the new version, confirm Steps 1–6 pass, and switch **Enabled** back on.

### H6. Offline CLI verification (engineers & lab)

```bash
scripts/jira-connection-check.py --input /tmp/jira-nonsecret.json --credential-ref ticketing-jira-cloud-main --json
scripts/jira-fields-collect.py --input /tmp/jira-nonsecret.json --credential-ref ticketing-jira-cloud-main --json
```

- **Purpose:** lets engineers test Jira connectivity and field discovery directly from the CLI
  without touching the browser (reads the token from OpenBao via `credential-ref` cleanly).
- **Expected:** exit `0` and one JSON `RunResult` document with `"status": "ok"`.
- **If it fails:** check `BAO_TOKEN_FILE` / `GAI_SECRETS_BACKEND=openbao` and the non-secret config JSON fields (`site_url`, `token_type`, `account_email`, `project_key`, `request_type_id`, `intake_jql`, `field_mapping`).

---

## Part I: Supply-Chain Security & Portal CI Gates (WP-10 T7)

- **Where the checks run:** every CI job runs on the machine named by the repository variable
  `GAI_CI_RUNNER` (GitHub's `ubuntu-24.04` machines when it is not set). To run them on your own VM, see
  [guide 12](12-run-ci-on-your-own-runner.md).
- **Hashed container dependency locks (`deploy/{api,worker,tools}/requirements.txt`):** Container dependencies are compiled from `.in` manifests with `uv pip compile --generate-hashes` and installed with `pip install --require-hashes`. Run `python3 tools/qa/check_locks.py --verify-compile` locally after editing Python dependencies.
  - **If CI says `LOCK CHECK FAIL: ... out of date` and nobody changed a `.in` file:** a package has
    usually published extra download files (wheels) for the same version, so the fresh compile lists
    more `--hash=` lines than the committed file. Check that the diff only *adds* hash lines and changes
    no `==` version, then re-run the compile with uv's cache off and commit the result:

    ```bash
    uv pip compile --no-cache --generate-hashes --python-version 3.12 \
      --python-platform x86_64-manylinux_2_28 \
      -o deploy/worker/requirements.txt deploy/worker/requirements.in
    python3 tools/qa/check_locks.py --verify-compile
    ```

    Expected output: `Lock check OK (3 services, compile_verified=True)`. Without `--no-cache`, uv may
    reuse its old copy of the package list and change nothing. If a version number changes, treat it as
    a dependency upgrade: Trivy and the licence check must pass before merging. (Replace `worker` with
    `api` or `tools` for those locks.)
- **Trivy image and dependency scans:**
  - **Blocking:** GAI-built images (`gai-api`, `gai-worker`, `gai-tools`, `gai-caddy`) plus `web/package-lock.json` and Python lockfiles fail CI on fixed `HIGH`/`CRITICAL` CVEs (`--ignore-unfixed`). Any temporary exception must be placed in `deploy/qa/trivy-ignore.yml` with a mitigation reason and an `expires` date (`YYYY-MM-DD`); expired allowlist entries fail CI immediately.
  - **When an exception expires (example: 31 December 2026).** CI turns red on the expiry day even when nothing in the code changed. That is on purpose: it forces someone to look again. On 31 December 2026 two exceptions had expired and a new flaw had been published in a portal library. They were handled like this:
    - DOMPurify (used by the config compare viewer) was moved to 3.5.2 with an `overrides` entry in `web/package.json`. Monaco, the editor that brings it in, has no fixed release yet. When a Monaco release ships DOMPurify 3.5.0 or later, upgrade Monaco and delete the override.
    - `temporalio` went from 1.37.0 to 1.38.0, which no longer contains the flawed Rust library, so its exception was deleted.
    - Caddy previously carried 7 temporary exceptions while no upstream fix existed. GAI now compiles Caddy `v2.11.9` from source in `deploy/caddy/Dockerfile` on the patched Go toolchain and updated Go modules pinned in `deploy/versions.env`, removing all 7 flaws (`deploy/qa/trivy-ignore.yml` now holds `vulnerabilities: []`). After an upgrade, verify the running binary with `sudo docker exec gai-caddy-1 caddy version` (expected: `v2.11.9 ...`; if it fails, re-run `sudo ./install.sh --upgrade` or inspect `sudo gaictl logs caddy`).

    To take these fixes on a VM that is already installed:

    ```bash
    cd ~/gai                     # your git checkout of GAI
    git pull                     # fetch the fixed files
    sudo ./install.sh --upgrade  # rebuild the GAI images and restart the containers
    sudo gaictl doctor           # check that every part is healthy
    ```

    `git pull` downloads the new versions of the files. `install.sh --upgrade` rebuilds GAI's own Docker images from them (this takes a few minutes) and restarts the services. `gaictl doctor` checks each part. **Expected:** the upgrade ends without `[FAIL]` and every `doctor` line shows `OK`. **If it fails:** run `sudo gaictl logs <service>` for the service `doctor` named and see the troubleshooting part of guide 01.
  - **Report-only third-party images:** Pinned upstream images (`POSTGRES_IMAGE`, `KEYCLOAK_IMAGE`, `GRAFANA_IMAGE`, etc.) are scanned non-blocking in CI and uploaded as the `trivy-third-party-reports` build artifact so upstream CVEs are tracked cleanly during scheduled image pin bumps in `deploy/versions.env`.
- **Licence allowlist & secret isolation:** `tools/qa/check_licenses.py` inspects the resolved transitive packages across `web/package-lock.json` and the Python lockfiles against `deploy/qa/license-allowlist.yml` (where test-only `@axe-core/playwright` under `MPL-2.0` and worker-only `defusedxml` under `PSF-2.0` are documented). `zricethezav/gitleaks:v8.30.1` scans full git commit history against `.gitleaksignore` (exact fingerprints only). `deploy/worker/requirements.in` pins `textfsm`, `ntc-templates`, `openpyxl`, and `defusedxml` for switch/router parsing and Excel import in `gai-worker` while keeping `deploy/api/requirements.in` free of them.
- **Live Compose Playwright & OWASP ZAP baseline (`tools/qa/ci-compose-e2e.sh`):** Boots an isolated `-p gai-e2e` Compose project (`deploy/compose/docker-compose.e2e.yml`) with throwaway per-run secrets, separate Docker networks (`gai_e2e_*`), zero published host ports, and an ephemeral E2E OTP credential via Keycloak partial import, then runs Playwright (`web/e2e/compose/portal-compose.spec.ts`) and OWASP ZAP (`deploy/qa/zap-rules.tsv`) through Caddy without touching `/opt/gai` or running `sudo`.

---

## Part J: Run Recording & Historical Run Import (WP-11 T2)

### J1. How scheduled jobs and worker runs are recorded

- **Timer jobs on the VM host (`gai-fcr-inbox`, `gai-netbox-sync`, `run-all-asa-fcr-steps.py`):** Host timer scripts run as user `gai` via `deploy/systemd/gai-job`, without PostgreSQL or Valkey passwords on the host. When `GAI_RUNS_SPOOL_DIR=/var/lib/gai-jobs/runs-spool` is set, each run appends secret-redacted JSON lines to `/var/lib/gai-jobs/runs-spool/<run_id>.jsonl` (forced to disk at each step boundary). If disk recording fails, the job logs one warning and continues normally.
- **`gai-recorder` service (inside Docker):** Polls `/var/lib/gai-jobs/runs-spool` every 200 ms, validates each line against Pydantic models, re-applies `redact_text`, writes `gai.runs`, `gai.run_steps`, `gai.run_step_lines`, and `gai.artifacts` under `gai_worker`, and publishes live lines to Valkey (`gai:run:<run_id>`) so host runs appear in the portal within ~1 second. Finished spool files move to `/var/lib/gai-jobs/runs-spool/done/` (removed after 7 days); malformed or oversized spool files are quarantined in `/var/lib/gai-jobs/runs-spool/failed/` with a `.reason.txt` explanation and never crash the recorder.
- **Temporal worker scripts:** `gai-worker` writes directly via `DbRecorder` while streaming live lines to Valkey.
- **A job that was killed mid-run** (reboot, out of memory, systemd timeout) never writes its last event. When a spool file has had no new output for 4 hours (`GAI_RECORDER_STALE_HOURS`), `gai-recorder` marks that run **failed** with the message "The job stopped without finishing" and moves the file to `done/`. In the portal the run then shows as failed instead of running forever. Look at `sudo journalctl -u gai-fcr-inbox` (or `gai-netbox-sync`) for why the job stopped.
- **Checking recorder health:**

```bash
sudo gaictl doctor
sudo gaictl logs gai-recorder
ls -la /var/lib/gai-jobs/runs-spool /var/lib/gai-jobs/runs-spool/failed
```

- **Purpose:** confirms the recorder container is healthy, checks pending backlog files, and surfaces any PostgreSQL backlog or malformed spool files.
- **Expected:** `[ OK ] gai-recorder healthy` and `[ OK ] Run recorder active & spool backlog below 100`; `runs-spool/failed` is empty.
- **If a check fails:** inspect `sudo gaictl logs gai-recorder`; if Postgres restarted during a timer run, `gai-recorder` automatically catches up pending `.jsonl` files once Postgres returns without creating duplicate lines.

### J2. Import historical `output/fcr/` folders into the database

**When to run it:**
- After upgrading a server from an earlier GAI release (before WP-11 run recording) so older FCR runs on disk appear in the portal's run history and FCR pages.
- After a database or Valkey outage during which host scripts still completed and wrote files under `/var/lib/gai-jobs/output/fcr/` without live recording (`recorded = false`).

**On a GAI server installed with `install.sh`:**

```bash
sudo gaictl run-history-import --dry-run
sudo gaictl run-history-import
```

- **Purpose (plain words):** `gaictl` starts a short-lived `worker` Docker container on the internal network, mounts `/var/lib/gai-jobs/output` read-only (so no files on disk can be changed), and runs `/app/scripts/gai-run-history-import.py --fcr-dir /var/lib/gai-jobs/output/fcr --json` using the limited `gai_worker` database account (no database password is needed on the host). Run `--dry-run` first to preview what would be imported without writing to PostgreSQL, then run without `--dry-run` to load the runs.
- It walks each FCR folder under `output/fcr/` (skipping `_inbox` and `_intake`), reads `summary.json`, `intent.json`, `*_steps.log`, and output files, computes each artifact's SHA-256 hash and byte size, and inserts missing runs with `recorded = false`. It is safe to run again: already-imported runs are skipped with `"already_imported"` and create zero duplicates.

**On a workstation or lab checkout (with `GAI_DATABASE_URL` exported):**

```bash
scripts/gai-run-history-import.py --fcr-dir output/fcr --dry-run --json
scripts/gai-run-history-import.py --fcr-dir output/fcr --json
scripts/gai-run-history-import.py --fcr-dir output/fcr/FCR-2001 --output /tmp/import-result.json
```

- **Purpose:** runs `scripts/gai-run-history-import.py` directly against `GAI_DATABASE_URL` (or `--database-url <url>`). Pass a single FCR subdirectory to `--fcr-dir` to import just one FCR, or add `--output <file>` to save the JSON summary to disk.
- **Expected output:** exit code `0` and one JSON `RunResult` document on stdout with `"collector": "gai-run-history-import"` and `"status": "ok"` per folder (showing `"imported"` on the first run and `"already_imported"` on subsequent runs, or `"skipped"` with `"no FCR folders found"` if the directory is empty):

```json
{
  "collector": "gai-run-history-import",
  "started_at": "2026-11-30T12:00:00Z",
  "finished_at": "2026-11-30T12:00:01Z",
  "results": [
    {
      "device": "FCR-2001",
      "status": "ok",
      "changes": [
        "fcr_inbox 7a1c0b2e-0000-4000-8000-000000000001: imported (2 artifacts)"
      ],
      "error": null
    }
  ],
  "cancelled": false
}
```

- **If it fails:**
  - **Exit code `1` (`GAI_DATABASE_URL is not set` or database connection error):** when running via `gaictl`, check `sudo gaictl status` (`postgres` and `openbao` must be healthy/unsealed) and run `sudo gaictl doctor` to confirm `GAI database at latest migration` is `[ OK ]`. When running the script directly on a lab checkout, export `GAI_DATABASE_URL` or pass `--database-url`.
  - **Exit code `1` (`... is not a folder`):** verify `/var/lib/gai-jobs/output/fcr` (or your `--fcr-dir` path) exists.
  - **Exit code `2` (partial failure — some folders imported, one or more failed):** read the `"error"` field for each `"status": "failed"` entry in the JSON output (for example unreadable permissions or a damaged log file), fix that folder, and re-run the same command — already-imported folders are safely skipped.

---

## Part K: Read API, SSE Console Replay & Artifact Integrity Checks (WP-11 T3)

### K1. How read-only portal visibility endpoints work

- **Endpoints (`/api/v1/fcrs`, `/runs`, `/artifacts`, `/devices`, `/search`):** All read routes enforce RBAC (`fcr.read`; artifact downloads and `/devices*` also require `device.read`) and query PostgreSQL using the least-privilege `gai_api` role without requester scoping. `GET /api/v1/devices/{id}` adds read-only NetBox interface and prefix context when NetBox is configured.
- **Race-free live run console (`GET /api/v1/runs/{id}/events`):** Subscribes to Valkey `gai:run:<id>` *first*, replays persisted `gai.run_step_lines` with `seq > Last-Event-ID`, drops live duplicate frames whose `seq` was already replayed, and closes cleanly once the terminal `result` arrives. Both run consoles and integration checks share `gai/api/sse.py`, enforcing a keep-alive heartbeat, hard duration cap, and per-user active stream limit (`HTTP 429`).

### K2. Artifact download SHA-256 verification and remediation

- **`gai-api` mounts `${GAI_JOBS:-/var/lib/gai-jobs}/output` read-only at `/var/lib/gai-jobs/output:ro`.** Downloads validate containment inside that root (refusing `..` or symlink escapes with `HTTP 403`) and compute a streaming SHA-256 digest before serving bytes.
- **If a download fails with `HTTP 409` (`File ... has changed since it was recorded`):**
  1. Check the portal audit trail (`gai.audit_log`) for `action = 'artifact.integrity_failed'` to see the recorded vs. on-disk digest and which user requested it.
  2. Inspect `/var/lib/gai-jobs/output` on the host (permissions, disk errors, or manual edits), and compare against your latest backup or Snapshot store. Do **not** edit `gai.artifacts` rows (triggers forbid `UPDATE`/`DELETE`).
  3. Restore the untouched file from backup via `sudo gaictl restore`, or re-run the FCR job so a new run records fresh artifacts and hashes.

---

## Part L: Using the FCR Queue and FCR Page (WP-11 T4)

### L1. FCR queue (`/changes` and `/fcrs`)

- **Purpose:** shows every Firewall Change Request in one searchable table, regardless of how it entered GAI (**Source** column: `Word upload`, `Inbox`, or `Jira`), rendered with AG Grid Community and server-backed paging (`25`–`200` rows per page).
- **Columns & filtering:** filter by status, source, firewall, site, or requester, or run full-text quick search (`/api/v1/search`) across FCR IDs, CR numbers, summaries, and IP addresses.
- **Total count wording:** exact filtered totals show a plain number (for example `42`); fast unfiltered table estimates show `about N` (for example `about 100,000`); filtered counts above the `10,000` scan cap show `10,000+` so the UI never hangs on large datasets.
- **Per-user saved views & CSV export:** save and re-apply filter presets in your browser (`IndexedDB`, scoped to your signed-in username without touching `localStorage`), or click **Export CSV** to download the current view.

### L2. FCR page (`/changes/<id>` and `/fcrs/<id>`)

- **Unified source header:** Jira-sourced FCRs display an external link (`rel="noopener noreferrer"`) to the Jira issue; Word uploads and inbox FCRs with an uploaded `.docx` provide a SHA-256 verified attachment download button (`/api/v1/fcrs/<id>/attachments/<attachment_id>`).
- **Flows, verdicts & packet-tracer:** shows each requested flow alongside exact per-firewall rule verdicts (`already allowed by <ACL> line n`, `denied by <ACL> line n: <rule>`, or `needs a rule`) and an expandable **Packet-tracer** panel with policy phases and drop reasons.
- **Network path diagram & accessible legend:** visualizes source segments, firewalls, and destination segments coloured by verdict alongside a keyboard-accessible plain-text legend.
- **Per-firewall deliverables (lazy Monaco + downloads):** click **View configuration in Monaco** or **View rollback in Monaco** to lazy-load the read-only ASA viewer (loaded on demand so initial page loads stay fast) with a one-click Copy button. Review spreadsheets and evidence documents download via SHA-256 verification; if a download fails with `HTTP 409` (`changed since it was recorded`), the page displays an alert and refuses to serve the modified bytes—follow **K2** above to inspect `gai.audit_log` and restore or re-run the FCR.

---

## Part M: Live Run Console (WP-11 T5)

### M1. What the live run console shows and where to open it

- **Entry points:** open a console from the **Recent & Running Runs** list on the Home page (`/runs` and `/system/runs`), by clicking the pulsing **Running** indicator on an active FCR row in `/changes`, or from any run entry in an FCR page's **Timeline**.
- **Step tracker & streaming log (`/runs/<run_id>`):** the **Step Tracker** displays each step (`waiting`, `running`, `OK`, `failed`, `partial`, `skipped`, `cancelled`) with its script command and live elapsed timer alongside a virtualized streaming log viewer that stays responsive across `50,000+` lines.
- **Search, download & result summary:** use **Search in log** with **Previous** / **Next** match buttons to jump cleanly to highlighted lines, click **Download log** to save received lines as plain `.log` text, and inspect the **Run result** card (`ok`, `partial`, `failed`, or `cancelled`) and verbatim summary when the run finishes (including stale-run failure messages recorded by `gai-recorder`).

### M2. What "Paused" means and what to do if lines stop arriving

- **What "Paused" means:** scrolling upward inside the log (or clicking **Pause auto-scroll**) freezes the viewport so you can read or search older output while new lines continue buffering underneath. Click **Jump to latest** to snap back to the bottom and resume auto-scrolling.
- **If the live stream disconnects mid-run:** the console automatically reconnects with `Last-Event-ID`, replays only unseen lines from PostgreSQL (`gai.run_step_lines`), drops duplicate sequences, and continues streaming live from Valkey until the terminal `result` event arrives.
- **If lines stop arriving:**
  1. Check the status badge at the top right of the console. If you see **Stream limit reached (429)**, you already have the maximum `5` concurrent live console streams open; close another tab and click **Reconnect**.
  2. If the run finishes with an error such as `The job stopped without finishing ... marked failed by gai-recorder`, the host job exited unexpectedly (or hit its timeout) before finishing. Check `sudo gaictl status` and `sudo gaictl logs recorder` / `sudo gaictl logs worker` on the host.
  3. Run `sudo gaictl doctor` to confirm PostgreSQL, Valkey, and `gai-recorder` are healthy; remember unrecorded host runs still finish and can be imported later with `sudo gaictl run-history-import`.

---

## Part N: Firewall Page and Configuration Time Machine (WP-11 T6)

### N1. What the firewall list and firewall page show

- **Entry points:** open **Devices -> Firewalls** (`/firewalls`) or click any firewall name on the FCR queue (`/changes`) or FCR page (`/changes/<id>`) to open `/firewalls/<device_id>`.
- **Firewall header:** displays the device name, platform (`asa` or `ftd`), NetBox site, manager (or `Standalone / Direct`), HA mode, enabled state, and last collection timestamp.
- **Interfaces & DMZs (NetBox):** lists each interface, its connected prefix, VLAN, and the IPAM class with evidence written by `netbox-ipam-sync.py` (for example `Server segment (DMZ)` with `strong: 4 host(s) in ARP`). Prefixes without an IPAM classification comment show `not classified` (GAI never guesses). If NetBox is unreachable, a plain banner explains why while the rest of the page stays usable.
- **Last NetBox sync & Recent FCRs:** shows the timestamp, `ok`/`failed`/`partial` status, and summary of the latest `netbox_sync` run (linking to its run console), interactive **Sync now** (`netbox.sync`) and **Check one flow** (`flow.check`) actions that run read-only through the worker, and the firewall's recent FCRs linking to `/changes/<fcr_id>`.

### N2. Using the Configuration Time Machine and reading FCR links

- **Pick snapshots or pick dates:** select any two snapshots from the dropdowns, or switch to **Pick dates** to choose two UTC dates (each date automatically selects the latest snapshot taken on or before that date and states which snapshot was picked). Click **Swap from/to** to reverse the comparison.
- **Read-only Monaco diff editor:** lazy-loaded on demand under the portal CSP (same-origin worker, no CDN) showing added and removed lines side by side (or inline on tablet widths).
- **What the FCR link means:** added lines are matched deterministically on the API server against `gai.fcrs` using the GAI ACL remark (FCR number at the start of the remark above contiguous added rules in the same ACL) and `GAI_<FCR>_*` object/object-group names. Only lines that match an existing FCR link to `/changes/<fcr_id>`; manual lines and remarks naming non-existent FCRs are shown without a link.

### N3. What the HTTP 413 message means and what to do

- **Size limit (`GAI_API_SNAPSHOT_DIFF_MAX_BYTES`, default `5242880` bytes / 5 MB):** before reading either snapshot file, the API checks its size on disk (alongside path containment, `O_NOFOLLOW` symlink refusal, and SHA-256 verification). If a snapshot exceeds the configured limit, the API returns `HTTP 413` (`Snapshot <id> is too large to diff (...)`) instead of loading unbounded memory, and the page displays that message in an alert banner.
- **What to do if you see HTTP 413:**
  1. Confirm the snapshot file under `/var/lib/gai/snapshots` is a valid firewall configuration and not an unexpected log or capture (`ls -lh /var/lib/gai/snapshots`).
  2. If your legitimate ASA/FTD running-config exceeds 5 MB, set `GAI_API_SNAPSHOT_DIFF_MAX_BYTES` in `/etc/gai/gai.env` (for example `10485760` for 10 MB) and restart the API (`sudo gaictl restart api`), or compare the raw files directly on the host with `diff -u`.

### N4. Cisco ASA backup key hashing (`GAI_ASA_BACKUP_UNMASKED`, default `0`)

- By default (`GAI_ASA_BACKUP_UNMASKED=0` in `/etc/gai/gai.env`), ASA backups run `show running-config`, where Cisco ASA prints keys and passwords as `*****`.
- If you want GAI to detect when an ASA pre-shared key or password changed (without storing the secret itself), set `GAI_ASA_BACKUP_UNMASKED=1` in `/etc/gai/gai.env` and apply the change (`sudo ./install.sh --upgrade`). The ASA backup job then runs `more system:running-config` (which requires privilege 15 / command authorization on the ASA), hashes every secret into `<masked sha256:xxxxxxxx>` before writing anything to disk, and automatically falls back to `show running-config` if the ASA refuses `more system:running-config`.

---

## Part O: Read-Only Portal Actions, Uploads & Evidence Bundles (WP-11 T7)

Every action triggered from the portal is **read-only with respect to firewall configuration** (never deploys or enters config mode on any firewall) and runs only allowlisted scripts in `scripts/` inside the Temporal worker (`gai-worker`) with per-device locking and PostgreSQL `audit_log` recording.

### O1. Action reference and required permissions

| Action | Portal location | Script run by worker | Required permission (roles) | What it does |
| --- | --- | --- | --- | --- |
| **Upload Approved FCR** | **Changes -> FCRs -> Upload FCR** (`/changes/upload`) | `fcr-intake-plan.py --fcr-id <id> --word-file ... --email-file ...` (calls `fcr-word-intent-import.py`, `fcr-destinations-check.py`, `fcr-intent-validate.py`, `netbox-ip-address-check.py`, `run-all-asa-fcr-steps.py`) | `fcr.submit` (`gai-engineer`+) | Validates Word `.docx` (<= 10 MB, no macros or external links) and 1+ approval emails (`.msg`/`.eml`/`.pdf`, each <= 25 MB), records intake via `gai.fcr.intake`, extracts email sender/date/subject in worker, starts analysis, and opens `/runs/<run_id>` |
| **Re-run analysis** | FCR page (`/changes/<id>`) **Re-run analysis** button | `fcr-intake-plan.py --fcr-id <id>` | `fcr.analyse` (`gai-engineer`+) | Re-reads stored intake from `gai.fcr_intents` (identical path for Word upload, inbox, and Jira sources), re-runs read-only analysis, and opens `/runs/<run_id>` |
| **NetBox Sync Now** | Firewall page (`/firewalls/<id>`) **Sync now** button | `netbox-devices-sync.py --device <name>` | `netbox.sync` (`gai-engineer`+) | Collects read-only firewall interfaces/routes and updates NetBox IPAM under per-device advisory lock; opens `/runs/<run_id>` |
| **Check one flow** | Firewall page (`/firewalls/<id>`) **Check one flow** button | `asa-fcr-coverage-check.py --input <disc> --src ... --dst ... --proto ... --port ...` | `flow.check` (`gai-engineer`+) | Checks one `(source, destination, service)` flow against the firewall's latest collected discovery JSON (no SSH or firewall change); opens `/runs/<run_id>` |
| **Download all (.zip)** | FCR page (`/changes/<id>`) **Download all (.zip)** button | *(API streamed response)* | `fcr.read` (all authenticated roles with portal read) | Streams verified latest-run artifacts + uploaded Word/email attachments + `manifest.json` (SHA-256, size, run, created) + `references.txt` without temp files larger than one file at a time; audited as `fcr_evidence_zip` |

### O2. What refusal messages mean and what to do

- **`Word .docx '...' contains macros (vbaProject.bin) and is refused` / `contains external relationship reference` / `looks like an executable` (`HTTP 422`):**
  - Save the FCR cleanly in Microsoft Word as standard macro-free `.docx` without linked external templates, and upload the new file. Never rename non-`.docx` executables or legacy `.doc` files.
- **`exceeds the 10 MB maximum upload size` / `exceeds the 25 MB maximum upload size` (`HTTP 413` or Caddy `413`):**
  - Both Caddy (`150 MB` request limit on `/api/v1/fcrs/upload` & `preview-word`; `2 MB` on regular API calls) and the API enforce file limits (`Word <= 10 MB`, `each email <= 25 MB`). Trim embedded uncompressed screenshots from the Word document or split oversized email threads before re-uploading.
- **`Duplicate GNOC CR ... already exists as FCR #<id>` (`HTTP 409`):**
  - Click **Open existing FCR #<id>** in the banner. Use **Re-run analysis** on that existing FCR if you want updated verdicts instead of creating a duplicate ticket.
- **`Device '<name>' is busy (held by <user>, run <id>)` (`HTTP 409`):**
  - Another sync, analysis, or flow check is currently holding the per-device lock on `<name>`. Open `/runs/<id>` to monitor progress and retry once that run finishes.
- **`No collected discovery file exists yet for '<name>'. Run Sync now first` (`HTTP 409`):**
  - Click **Sync now** on `/firewalls/<id>` (or wait for the scheduled `gai-netbox-sync` timer) so a current discovery JSON exists under `/var/lib/gai-jobs/output/inventory/` before running single-flow checks.
- **`Service ... is invalid` or unreadable Word flows (`HTTP 422`):**
  - Ensure `Source IP`/`Destination IP` are valid IPv4/IPv6 addresses, CIDRs, or `any`, `Service` is e.g. `tcp/443`, `udp/53`, or `HTTPS`, and the `.docx` contains a table with Source and Destination columns.
- **`Artifact/Attachment file changed since it was recorded` (`HTTP 409` on individual download or `evidence.zip`):**
  - Follow **Part K2** above: check `gai.audit_log`, verify `/var/lib/gai-jobs/output` and `/var/lib/gai-jobs/uploads`, and restore untouched files via `sudo gaictl restore` if modified on disk.

---

## Part P: Home Dashboard (WP-11 T8)

When you sign in to the portal (`/`), the Home Dashboard summarises current FCR intake, analysis outcomes, job health, and your own recent tickets in plain words (`GET /api/v1/dashboard`, available to every signed-in role with `fcr.read`).

### P1. What each tile shows and where its number comes from

| Tile / Panel | What it shows | Where the number comes from | Clicking it opens |
| --- | --- | --- | --- |
| **FCRs this week** & **open now** | Count of FCRs received since Monday `00:00` in the server's time zone (named on the tile), plus total FCRs currently open. | `gai.fcrs.received_at >= <Monday 00:00>`; open FCRs exclude `completed`, `rejected`, `cancelled`, `rolled_back`, and `no_change_needed` (capped at `10,000+`). | FCR queue filtered by `date_from` (this week) or `open=true` (open FCRs). |
| **Already allowed** | Percentage of FCRs analysed in the last 30 days whose traffic was already permitted (`numerator of denominator`). | `gai.fcrs` received in the last 30 days that finished analysis (`no_change_needed` divided by all analysed outcomes). Shows `—` when `0 of 0`. | FCR queue filtered to `status=no_change_needed` over the last 30 days. |
| **Median time to plan** | Median elapsed time from FCR intake to the first change plan created over the last 30 days. | `percentile_cont(0.5)` of `(MIN(plans.created_at) - fcrs.received_at)` for FCRs received in the last 30 days. Shows `—` when none have a plan yet. | FCR queue filtered to the last 30 days. |
| **Runs failed (24 h)** | Count of execution runs that failed in the last 24 hours. | `gai.runs` with `status = 'failed'` and `started_at >= now - 24 h`. | Runs list filtered to `status=failed`. |
| **Next NetBox sync** | Expected time of the next scheduled NetBox sync (`Running now` while active, or `Not yet` if no sync has finished). | Last finished `gai.runs` row with `kind = 'netbox_sync'` plus `GAI_API_NETBOX_SYNC_INTERVAL_MIN` minutes (default `30`, matching `gai-netbox-sync.timer`). | Firewalls list (`/firewalls`). |
| **Recent Activity** | Newest 20 execution runs and FCR status updates (live runs carry a pulsing `Live` badge). | Top 20 rows from `gai.runs` (`started_at DESC`) merged with the newest 20 rows from `gai.fcrs` (`updated_at DESC`), sorted newest first. | Run console (`/runs/<id>`) or FCR page (`/changes/<id>`). |
| **My FCRs** | Up to 20 recent FCRs you uploaded, requested, approved, or ran a job on. | Distinct `gai.fcrs` matched by your Keycloak username/email across `fcrs.uploaded_by`, `fcrs.requester`, `fcr_attachments.uploaded_by`, `approvals.decided_by`, and `runs.actor`. | FCR page (`/changes/<id>`). |

---

## Part Q: FMC system backup check (WP-20 T7c)

GAI **never starts** a Cisco FMC system backup. Instead, `scripts/fmc-system-backup-check.py` connects read-only over SFTP to the remote storage directory where each FMC already writes its scheduled backup, picks the newest `*.tar` (or `*.tar.gz`) archive by modification time (with filename as tie-break), checks its age against `_MAX_AGE_H` (default `26` hours), streams a copy directly through `age` to `GAI_BACKUP_AGE_RECIPIENT` under `GAI_FMC_BACKUP_STORE` while computing SHA-256 (never writing an unencrypted `.tar` to disk and never opening or parsing the `.tar`), and updates `/var/lib/gai-jobs/metrics/fmc_backup.prom` for the `GaiFmcBackupStale` alert.

### Q1. Settings in `/etc/gai/gai.env`

Add one block per FMC reference (replace `FMC_DC1` with your own uppercase reference; `--fmc fmc-dc1` matches `FMC_DC1`):

```ini
# Global FMC system backup check defaults
GAI_FMC_BACKUP_KNOWN_HOSTS=/etc/gai/known_hosts
GAI_FMC_BACKUP_STORE=/var/lib/gai/backups/fmc
GAI_FMC_BACKUP_MAX_GB=20

# Per-FMC SFTP target (FMC_DC1 -> --fmc fmc-dc1)
GAI_FMC_BACKUP_FMC_DC1_HOST=sftp.example.com
GAI_FMC_BACKUP_FMC_DC1_PORT=22
GAI_FMC_BACKUP_FMC_DC1_PATH=/backups/fmc-dc1
GAI_FMC_BACKUP_FMC_DC1_CRED_REF=fmc-sftp-dc1
GAI_FMC_BACKUP_FMC_DC1_MAX_AGE_H=26
```

- **Credential storage:** `GAI_FMC_BACKUP_<FMCREF>_CRED_REF` holds only the `gai.secrets` reference name (store the SFTP username and password in OpenBao with `sudo gaictl cred-put fmc-sftp-dc1`; never put passwords in `gai.env`).
- **FMC HTTPS certificate verification (`GAI_VERIFY_TLS`):** GAI verifies the FMC's HTTPS certificate by default (`GAI_VERIFY_TLS=true`) and never defaults to insecure mode. To trust an internal CA for FMC policy exports, place the PEM file in `/etc/gai-jobs/certs/` (readable by `gai`), set `GAI_VERIFY_TLS=/etc/gai-jobs/certs/fmc-ca.pem` in `/etc/gai/gai.env` (used by the worker: portal and scheduled backups), and run `sudo ./install.sh --upgrade`. Scripts run by hand on the VM read `/etc/gai-jobs/jobs.env`, so add the same line there too (or pass `--ca-bundle FILE`). On a lab FMC whose factory self-signed certificate has no matching IP/SAN, set `GAI_VERIFY_TLS=0` in `/etc/gai/gai.env` (lab only) and upgrade.
- **Metrics folder permissions:** `install.sh` and `gaictl` create `/var/lib/gai-jobs/metrics` with mode `2775` (`root:gai`) and mount it into the `worker` container so both host jobs (`fmc_backup.prom`) and worker backup jobs (`config_drift.prom`) write Prometheus textfiles without permission errors.
- **Encryption recipient:** uses the same public `age1...` key as GAI's own backups (`GAI_BACKUP_AGE_RECIPIENT` in Part F1). If `GAI_BACKUP_AGE_RECIPIENT` is unset, GAI still checks freshness and records `name`, `size`, and `mtime`, and reports `not copied: GAI_BACKUP_AGE_RECIPIENT is not set`.
- **Idempotency & caps:** a file with the same `name` and `size` already stored under `${GAI_FMC_BACKUP_STORE}/<fmc>/` is not copied again. Files larger than `GAI_FMC_BACKUP_MAX_GB` (default `20` GiB) or larger than available free disk space are refused before downloading.

### Q2. Add the FMC SFTP server's host key to `/etc/gai/known_hosts`

GAI enforces strict SSH host-key checking and **refuses unknown or changed host keys** (it never auto-trusts on first connect). Before the first check:

1. Scan the SFTP server's public SSH host key and verify its fingerprint out of band against the SFTP server or FMC console:

```bash
ssh-keyscan -p 22 sftp.example.com > /tmp/sftp-hostkey.pub
ssh-keygen -lf /tmp/sftp-hostkey.pub
```

- **Purpose:** `ssh-keyscan` fetches the server's public host key without logging in, and `ssh-keygen -lf` prints its `SHA256:...` fingerprint so you can compare it with the fingerprint shown on the SFTP server (`ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub`) or FMC administration page before trusting it.
- **Expected:** one or more lines showing key size, `SHA256:...` fingerprint, host, and algorithm (for example `256 SHA256:... sftp.example.com (ED25519)`).
- **If it fails:** verify TCP `22` (or your `_PORT`) is reachable from the GAI VM (`nc -zv sftp.example.com 22`).

2. Only after the fingerprint matches out of band, append the verified key to `/etc/gai/known_hosts` and remove the temporary file:

```bash
sudo install -d -m 755 /etc/gai
sudo sh -c 'cat /tmp/sftp-hostkey.pub >> /etc/gai/known_hosts'
sudo chmod 644 /etc/gai/known_hosts
rm -f /tmp/sftp-hostkey.pub
```

- **Purpose:** installs the verified host key into `/etc/gai/known_hosts` with world-readable (`0644`) permissions so non-root job accounts (`gai`) can verify the SFTP server.
- **Expected:** exits `0` and `grep sftp.example.com /etc/gai/known_hosts` shows the trusted key.
- **If it fails:** check `sudo ls -l /etc/gai/known_hosts` and re-run with `sudo`.

### Q3. Run the check by hand

Preview what is on the remote SFTP folder without copying files or writing metrics (`--dry-run`):

```bash
scripts/fmc-system-backup-check.py --fmc fmc-dc1 --dry-run --json
```

Run the live check (copies and `age`-encrypts the newest archive if not already stored, and updates `fmc_backup.prom`):

```bash
scripts/fmc-system-backup-check.py --json
# Or limit to one FMC and save the result JSON:
scripts/fmc-system-backup-check.py --fmc fmc-dc1 --output /tmp/fmc-backup-check.json --json
```

- **Purpose:** checks all configured `GAI_FMC_BACKUP_*` targets (or only `--fmc <ref>`) and prints a single `RunResult` JSON document on stdout. On an installed server, run with `/var/lib/gai-jobs/venv/bin/python` after sourcing `/etc/gai/gai.env`.
- **Expected output:** exit code `0` and JSON containing `"collector": "fmc-system-backup-check"`, per-FMC `"results"`, and `"backups"` details:

```json
{
  "collector": "fmc-system-backup-check",
  "started_at": "2026-12-02T12:00:00Z",
  "finished_at": "2026-12-02T12:00:03Z",
  "results": [
    {
      "device": "fmc-dc1",
      "status": "ok",
      "changes": [
        "name=FMC-Backup-2026-12-02.tar",
        "size=1048576",
        "mtime=2026-12-02T02:00:00Z",
        "age_hours=10.00",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "stored_path=/var/lib/gai/backups/fmc/fmc-dc1/FMC-Backup-2026-12-02.tar.age",
        "copied and age-encrypted"
      ],
      "error": null
    }
  ],
  "cancelled": false,
  "backups": [
    {
      "fmc": "fmc-dc1",
      "status": "ok",
      "name": "FMC-Backup-2026-12-02.tar",
      "size": 1048576,
      "mtime": "2026-12-02T02:00:00Z",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "stored_path": "/var/lib/gai/backups/fmc/fmc-dc1/FMC-Backup-2026-12-02.tar.age",
      "age_hours": 10.0,
      "max_age_hours": 26.0,
      "copied": true,
      "note": "copied and age-encrypted",
      "error": null
    }
  ]
}
```

### Q4. What each status means and what to do

| Status | Meaning | What to do |
| --- | --- | --- |
| `ok` | Newest `*.tar` / `*.tar.gz` backup is within `GAI_FMC_BACKUP_<FMCREF>_MAX_AGE_H` (default `26` h). If `note` says `not copied: GAI_BACKUP_AGE_RECIPIENT is not set`, metadata was checked without copying. | No action needed (or set `GAI_BACKUP_AGE_RECIPIENT` in `/etc/gai/gai.env` if you want encrypted local copies). |
| `stale` | Newest backup exists on SFTP storage, but its age in hours exceeds `_MAX_AGE_H` (triggers `GaiFmcBackupStale` after 30 minutes). | Sign in to the FMC web UI (**System -> Tools -> Backup/Restore** / **Scheduler**), check why the scheduled FMC backup missed or failed, and verify the FMC can still push to the SFTP server. |
| `missing` | SFTP directory `_PATH` is reachable, but contains no `*.tar` or `*.tar.gz` file (triggers `GaiFmcBackupStale` after 30 minutes). | Verify `GAI_FMC_BACKUP_<FMCREF>_PATH` matches the directory configured in the FMC backup profile, and confirm at least one scheduled backup has run on the FMC. |
| `failed` | GAI could not complete the check (missing or mismatched host key in `/etc/gai/known_hosts`, wrong credentials, unreachable SFTP host, archive exceeds `GAI_FMC_BACKUP_MAX_GB`, insufficient free disk space, or `age` encryption failure). | Read `"error"` in the JSON output: add/re-verify the host key (**Q2**), check the OpenBao credential (`sudo gaictl cred-put <cred_ref>`), check free disk space (`df -h /var/lib/gai/backups/fmc`), or raise `GAI_FMC_BACKUP_MAX_GB` if legitimate FMC backups exceed 20 GiB. |

---

## Part R: Device SSH host keys

Before GAI sends any device username or password over SSH, it checks the device's SSH host key
against `/var/lib/gai-jobs/ssh/known_hosts` (and passes Netmiko `ssh_strict=True` against that
same file) so a spoofed management IP can never collect GAI's device credentials.

### R1. What `tofu` and `strict` mean

`GAI_SSH_HOST_KEY_MODE` in `/etc/gai/gai.env` controls what happens when GAI connects to a device
whose key is not yet in `/var/lib/gai-jobs/ssh/known_hosts`:

| Mode | Plain meaning | When to use |
| --- | --- | --- |
| `tofu` *(default)* | **Trust On First Use.** The first time GAI connects to a device, it saves the device's public host key in `/var/lib/gai-jobs/ssh/known_hosts` (`0660`, shared by the GAI jobs group so the worker and the scheduled jobs both read it) and logs a `WARNING` with the key's `SHA256:...` fingerprint. Every later connection must match that saved key; any change is refused. | Initial lab and production onboarding while devices are being added. |
| `strict` | **Strict verification only.** GAI never adds a new key automatically. If a device's host key is missing or changed, GAI refuses to connect before sending any credentials. | Production operation once every device has been recorded and verified. |

In **both** `tofu` and `strict` modes, if a device's key is already recorded and the server
presents a different key (even of a different key type), GAI immediately refuses to connect.

### R2. List recorded keys and compare with the device console

1. List all recorded device SSH host keys and their `SHA256:...` fingerprints on the GAI VM:

```bash
sudo gaictl ssh-keys
```

- **Purpose:** runs `ssh-keygen -l -f` on `/var/lib/gai-jobs/ssh/known_hosts` (no secrets are
  stored or printed) and displays one line per recorded device (`<bits> SHA256:<fingerprint> <host> (<type>)`).
- **Expected output:**
  ```text
  2048 SHA256:9xExampleFingerprintValueForDisplayOnly012345 192.0.2.10 (RSA)
  256 SHA256:AnotherExampleFingerprintValueForDisplay6789 [192.0.2.11]:2222 (ECDSA)
  ```
  (If no device SSH connection has happened yet, it prints `No SSH host keys recorded yet (/var/lib/gai-jobs/ssh/known_hosts).`)
- **If it fails:** check that `openssh-client` (`ssh-keygen`) is installed and `/etc/gai/gai.env` exists (`sudo ls -la /var/lib/gai-jobs/ssh`).

2. Compare the recorded fingerprint out of band against the device's own console (logged in over
   out-of-band console or a trusted jump host, not via GAI):
   - **Cisco ASA / IOS / IOS-XE:** run `show crypto key mypubkey rsa` on the device console and
     verify the RSA public key / fingerprint matches the key GAI recorded. (If an older ASA or IOS
     displays an MD5 fingerprint instead of SHA256, you can also view MD5 hashes on the GAI VM with
     `sudo ssh-keygen -l -E md5 -f /var/lib/gai-jobs/ssh/known_hosts`.)
   - **Cisco NX-OS:** run `show ssh key` on the switch console and verify the host key fingerprint
     matches `sudo gaictl ssh-keys`.

### R3. Switch to `strict` mode for production

Once every device shows up in `sudo gaictl ssh-keys` and its fingerprint matches the device console:

1. Edit `/etc/gai/gai.env` and change `GAI_SSH_HOST_KEY_MODE`:

```ini
GAI_SSH_HOST_KEY_MODE=strict
```

*(If scheduled host systemd timers run separately using `/etc/gai-jobs/jobs.env`, add `GAI_SSH_HOST_KEY_MODE=strict` there as well.)*

2. Apply the updated setting to the worker container:

```bash
sudo ./install.sh --upgrade
```

- **Purpose:** re-renders `/run/gai/stack.env` and restarts `worker` with `GAI_SSH_HOST_KEY_MODE=strict`.
- **Expected output:** ends with `[ OK ] All checks passed` and `[ OK ] Upgrade complete`.
- **If it fails:** check `/var/log/gai/install-*.log` or run `sudo gaictl doctor`. If a newly added
  device later fails with `UnknownHostKeyError`, verify its fingerprint on the device console, onboard
  it in `tofu` mode (or add its OpenSSH public key line to `/var/lib/gai-jobs/ssh/known_hosts`), then
  switch back to `strict`.

### R4. What "host key changed" means and steps after a device replacement

If a device fails with `HostKeyChangedError` (`SSH host key changed for <host>:<port> ...`), it means
the IP/hostname answered SSH with a **different** host key than the one saved in
`/var/lib/gai-jobs/ssh/known_hosts`. GAI stopped before sending any username or password.

This happens for only two reasons:
- **Unexpected (possible spoofing or IP conflict):** another host or attacker is answering on that
  management IP. **Do not remove the old key** — escalate to NOC / Security first.
- **Planned (hardware replacement, RMA, rebuild, or `crypto key generate`):** the device was
  replaced or re-keyed on purpose.

When a device was genuinely replaced or re-keyed:

1. **Verify the new fingerprint first:** read the new `SHA256:...` fingerprint printed in GAI's
   `HostKeyChangedError` message and confirm it matches the replacement device's console
   (`show crypto key mypubkey rsa` on ASA/IOS, `show ssh key` on NX-OS).
2. **Remove the old host key from `/var/lib/gai-jobs/ssh/known_hosts`:**

```bash
# Default SSH port 22:
sudo gaictl ssh-key-forget 192.0.2.10
# Custom SSH port (for example 2222):
sudo gaictl ssh-key-forget 192.0.2.11 2222
```

- **Purpose:** runs `ssh-keygen -R` on `/var/lib/gai-jobs/ssh/known_hosts` for `<host>` (or
  `[<host>]:<port>` when a port other than `22` is given), removes `.old` backup leftovers, and
  keeps file permissions at `0660` (owner and the GAI jobs group).
- **Expected output:** `[ OK ] Removed SSH host key for 192.0.2.10 from /var/lib/gai-jobs/ssh/known_hosts.`
- **If it fails:** check the exact hostname/IP and port listed in `sudo gaictl ssh-keys`, and
  ensure you ran the command with `sudo` (`Invalid port` means the second argument was not `1..65535`;
  `[WARN] No entry for ... found` means that host/port was not in `known_hosts`).

3. **Record and verify the replacement key:**
   - In `tofu` mode, the next sync/check records the replacement key and logs a `WARNING` with its
     `SHA256:...` fingerprint. Run `sudo gaictl ssh-keys` to confirm it matches the device console.
   - In `strict` mode, temporarily set `GAI_SSH_HOST_KEY_MODE=tofu` in `/etc/gai/gai.env` (and run
     `sudo ./install.sh --upgrade`), run one check so the verified replacement key is recorded,
     confirm it with `sudo gaictl ssh-keys`, then set `GAI_SSH_HOST_KEY_MODE=strict` and run
     `sudo ./install.sh --upgrade` again.

---

## Part S: Device configuration backups, diff, drift resolution, and evidence reports

GAI stores normalised and masked raw configuration backups on disk and tracks every changed version
and unexpected configuration drift in PostgreSQL (`gai.config_versions`, `gai.drift_resolutions`).

### S1. Where backups are stored and how retention works

- **Storage path:** `/var/lib/gai-jobs/configs/<device>/<kind>/<yyyy>/<normalised-sha256>.txt.gz`
  for the normalised configuration, alongside `<normalised-sha256>.raw.txt.gz` for the secret-masked
  raw output (standard `gzip`, files `0640`, directories `2750`, group `gai`). FMC policy exports use
  kind `fmc_policy_export` (canonical JSON).
- **Deduplication:** a new `gai.config_versions` row is recorded only when the normalised SHA-256
  changes from the latest stored version for that device and kind; timestamp-only changes are marked
  `unchanged`.
- **Retention policy (`gai.retention_policy`, `default`):**
  - Keep **all** versions for **90 days** (`keep_every_days = 90`).
  - Keep **one version per ISO week** from 91 to **365 days** (`keep_weekly_days = 365`).
  - Keep **one version per calendar month** after 365 days (`keep_monthly = true`).
  - **Protected floor (never deleted):** the latest **10** versions per `(device, kind)` or
    `(manager, kind)`, any version matched to an FCR (`matched_fcr_ids`), and any version with a
    row in `gai.drift_resolutions`.
  - **Show outputs (`gai.show_outputs`):** follow the same 90-day / weekly / monthly retention via
    `gai.worker_delete_show_outputs`, always keeping the latest row per `(device, command)`.

### S2. Compare two versions (`device-config-diff.py`)

```bash
# Unified diff between two dates (or pass version IDs like --from 12 --to 15):
/var/lib/gai-jobs/venv/bin/python scripts/device-config-diff.py \
  --device sw-core-01 --from 2026-11-01 --to 2026-11-30

# Side-by-side comparison:
/var/lib/gai-jobs/venv/bin/python scripts/device-config-diff.py \
  --device sw-core-01 --from 12 --to 15 --side-by-side
```

- **Purpose:** compares two stored normalised versions for a device or FMC manager (`--from` and
  `--to` accept a version ID or a `YYYY-MM-DD` / ISO-8601 UTC date) with section-aware context
  (parent block header for CLI configs; rule/object ID for FMC canonical JSON).
- **Expected output:** prints a unified diff (`---` / `+++` / `@@ ... @@ <section>`) or a two-column
  side-by-side table (or `# No differences between ...` if identical). With `--json`, prints one
  JSON object containing `diff.changed_lines`, `diff.hunks`, `diff.unified`, and `diff.side_by_side`.
- **If it fails:**
  - `Target '...' not found`: check the exact device or manager name in `gai.devices` / `gai.managers`.
  - `No running config version found ... at or before ...`: pass `--kind startup` or `--kind fmc_policy_export` if comparing a startup or FMC export, or use an earlier/later date.
  - `No such file or directory`: confirm `$GAI_JOBS/configs` (or `--configs-dir`) matches where backups are stored.

### S3. Resolve unexpected drift (`device-drift-resolve.py`)

Whenever a new config version has changed lines that do not match an FCR artifact or `plan_changes`
from the preceding 24 hours, `gai.config_versions.drift` is set to `true` and
`gai_config_drift_unresolved{device}` is written to `/var/lib/gai-jobs/metrics/config_drift.prom`.

```bash
# Option 1 — Link drift to an FCR (for example a retrospective FCR):
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 42 --linked-fcr 17 --reason "Retrospective FCR approved" --json

# Option 2 — Mark as expected without an FCR (--reason is mandatory):
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 43 --expected --reason "Scheduled SNMP key rotation" --json

# Option 3 — Mark as reverted by a newer config version:
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-resolve.py \
  --version 44 --reverted-by 45 --json
```

- **Purpose:** appends an immutable resolution row to `gai.drift_resolutions`, writes an
  `audit_log` entry, and updates `/var/lib/gai-jobs/metrics/config_drift.prom`.
- **Expected output:** `"status": "ok"` with `resolution_id=<N>`, `type=<resolution>`, and
  `unresolved_total=<M>` (returns `0` when all drift for that device is resolved).
- **If it fails:**
  - `--expected` without `--reason`: refused by both the script and database; provide a non-empty `--reason`.
  - `config_versions row ... does not exist`: verify the `--version` ID from the evidence report.
  - Permission errors writing `config_drift.prom`: pass `--metrics-file` or run as the `gai` jobs user.

### S4. Preview or apply retention (`device-config-retention-apply.py`)

```bash
# Dry run (default — makes no changes):
/var/lib/gai-jobs/venv/bin/python scripts/device-config-retention-apply.py --json

# Apply retention deletions (removes expired DB rows first, then unreferenced .txt.gz files):
/var/lib/gai-jobs/venv/bin/python scripts/device-config-retention-apply.py --execute --json
```

- **Purpose:** prunes expired `config_versions` and `show_outputs` rows outside the retention policy
  and removes unreferenced gzip files after the database commit succeeds.
- **Expected output:** `"status": "ok"` with `mode=dry-run` (or `executed`),
  `config_versions=<deleted>/<evaluated>`, `show_outputs=<deleted>/<evaluated>`, and `files_deleted=<N>`.
- **If it fails:** check `GAI_DATABASE_URL` points to GAI Postgres as `gai_worker` (or schema owner)
  and the user running the script has write access to `/var/lib/gai-jobs/configs`.

### S5. Generate the config-integrity evidence report (`device-drift-evidence-report.py`)

```bash
# CSV report for all sites:
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-evidence-report.py \
  --from 2026-11-01 --to 2026-11-30 --format csv --output /tmp/evidence.csv

# Printable HTML report filtered to one site:
/var/lib/gai-jobs/venv/bin/python scripts/device-drift-evidence-report.py \
  --from 2026-11-01 --to 2026-11-30 --site dc1 --format html --output /tmp/evidence.html
```

- **Purpose:** produces per-device audit evidence showing every changed config version, matched
  `FCR` / `GCR` / `GNOC CR` numbers or drift resolution (`unresolved` if still open), backup
  coverage (`backup_days / total_days`), and `startup` vs `running` parity for IOS, IOS-XE, NX-OS,
  and ASA. Open the HTML file in a browser and print to PDF when needed.
- **Expected output:** writes the CSV or self-contained HTML file (or prints to stdout if `--output`
  is omitted), printing `Wrote CSV/HTML evidence report (<N> device(s)) to <FILE>` on stderr.
- **If it fails:** check `--from` <= `--to` (`YYYY-MM-DD` UTC), verify `GAI_DATABASE_URL`, and ensure
  the output directory is writable.

---

## Part T: Run and schedule backups

Use the multi-device fan-out scripts or Temporal schedules whenever collecting backups or operational
show-command outputs across one site or the whole fleet. All collection is strictly read-only, verifies
SSH host keys via `gai.sshkeys`, holds per-device locks (`gai.locks.device_lock`), and enforces bounded
concurrency (`GAI_BACKUP_PARALLEL=20` globally and `GAI_BACKUP_PER_SITE=4` per site).

### T1. Run backups and show-command sets by hand

```bash
# Back up all devices at site dc1 (running + startup configs):
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py \
  --select site=dc1 --kind all --parallel 20

# Preview targets without connecting to firewalls (--dry-run --json):
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py \
  --all --dry-run --json

# Run an allowlisted show-command set across IOS-XE switches:
/var/lib/gai-jobs/venv/bin/python scripts/device-show-commands-run.py \
  --select platform=iosxe --command-set l2-l3-state

# Replay a multi-device test fixture directory offline:
/var/lib/gai-jobs/venv/bin/python scripts/device-backups-run.py \
  --all --replay tests/fixtures/replay/fleet --json
```

- **Target selection flags:** pass one of `--select site=..,platform=..,role=..`, `--devices a,b`,
  or `--all`. For `device-backups-run.py`, `--kind` accepts `running`, `startup`, or `all` (default).
  For `device-show-commands-run.py`, `--command-set NAME` selects the active per-platform command set
  (for example `baseline` or `l2-l3-state`).
- **Expected output:** prints one status line per device (`<device> [<platform>] <status>: <summary>`)
  to stderr (or a single JSON summary document on stdout when `--json` is passed, with per-device
  statuses and counts).
- **Exit codes:**
  - `0` — no device failed: every device finished in `stored`, `unchanged`, `unsupported` or
    `skipped_busy` (busy devices are retried at the next run; the job row shows them).
  - `2` — partial success (at least one device finished, while one or more ended `failed`).
  - `1` — total failure (no devices succeeded, invalid arguments, or configuration/database error).

### T2. Per-device status meanings and remediation

| Device status | Meaning | What to do |
| --- | --- | --- |
| `stored` | New normalised configuration or show output saved in `$GAI_JOBS/configs` and `gai.config_versions` | No action unless `drift=true` appears (review in **Part S3**) |
| `unchanged` | Normalised SHA-256 matches the latest stored version; no duplicate file written | Healthy — config did not change since the last run |
| `skipped_busy` | Another backup or FCR change holds `gai.locks.device_lock` for this device | Wait for the active job to finish (`GET /api/v1/backups/{job}` or portal Runs) and re-run for that device |
| `unsupported` | Platform does not support SSH backup (for example `cumulus`) or requested `startup` on a platform without startup config | Expected for `cumulus`; update NetBox platform metadata if the device platform changed |
| `failed` (`error_class=platform_mismatch`) | Live device prompt / `show version` OS detection did not match its recorded NetBox platform | Fix the device platform in NetBox and run NetBox sync before retrying |
| `failed` (`error_class=cancelled`) | Job was cancelled mid-run (`POST /api/v1/backups/{job}/cancel`); open sessions closed cleanly | Re-run when ready via CLI or `POST /api/v1/backups` |
| `failed` (other `error_class`) | SSH auth failure, host-key mismatch, timeout, or command rejected by `gai.drivers.readonly.check` | Inspect the live run log (`/api/v1/runs/{run_id}/events`), verify `gai.sshkeys` (`known_hosts`) and device credentials, then retry |

### T3. Default Temporal schedules

Migration `0016` seeds two read-only command sets per platform (`baseline` and `l2-l3-state`, every
command checked against `gai.show_command_allowed`) and three active schedules in `gai.backup_schedules`.
At worker startup and after every schedule change, Temporal reconciles `gai.backup_schedules` into
Temporal schedules (`site` resolves each site's NetBox `time_zone`, falling back to `GAI_TZ`, handling
DST transitions automatically):

| Schedule name | Kind / Command set | Frequency (`rrule`) | Time zone (`tz`) | Scope |
| --- | --- | --- | --- | --- |
| `daily-config-backup` | `config` (`running` + `startup`) | Daily `01:00` (`FREQ=DAILY;BYHOUR=1;BYMINUTE=0`) | `site` (per-site NetBox TZ) | All enabled devices |
| `daily-baseline-show` | `show` / `baseline` | Daily `01:30` (`FREQ=DAILY;BYHOUR=1;BYMINUTE=30`) | `site` (per-site NetBox TZ) | All enabled devices |
| `four-hourly-l2-l3-state` | `show` / `l2-l3-state` | Every 4 hours (`FREQ=HOURLY;INTERVAL=4;BYMINUTE=0`) | `UTC` | All enabled devices |

### T4. View or change schedules, jobs, and versions (portal API / CLI)

Dedicated portal pages for schedules, live backup runs, and config diffs ship in **WP-20 T10**. Until
T10 lands, engineers (`BACKUP_SCHEDULE_MANAGE` / `SHOW_SET_MANAGE` for senior+ roles; `DEVICE_BACKUP`
/ `DEVICE_SHOW` for all engineers) use the REST API behind Caddy or the CLI scripts above:

- **List or inspect schedules:** `GET /api/v1/backup-schedules`, `GET /api/v1/command-sets`
- **Create, edit, pause, resume, or delete a schedule:** `POST /api/v1/backup-schedules`,
  `PUT /api/v1/backup-schedules/{id}`, `POST /api/v1/backup-schedules/{id}/pause`,
  `POST /api/v1/backup-schedules/{id}/resume`, `DELETE /api/v1/backup-schedules/{id}` (each call
  writes an immutable version row via narrow SQL `SECURITY DEFINER` functions, logs to `gai.audit_log`,
  and triggers immediate Temporal schedule reconciliation).
- **Manage command sets:** `POST /api/v1/command-sets`, `PUT /api/v1/command-sets/{id}`,
  `DELETE /api/v1/command-sets/{id}` (non-read-only commands return HTTP `422` and are also blocked in SQL).
- **Start, follow live, cancel, diff, or download backups:**
  - Start: `POST /api/v1/backups` with `{"kind": "config", "selector": {"site": "dc1"}}` (returns `run_id` and `channel`).
  - Poll status or follow live SSE output: `GET /api/v1/backups/{job_id_or_run_id}` and `/api/v1/runs/{run_id}/events`.
  - Cancel in-flight workflow cleanly: `POST /api/v1/backups/{job}/cancel`.
  - Browse versions, diff, download one file, or export a job ZIP with `manifest.json`:
    `GET /api/v1/devices/{id}/versions`, `GET /api/v1/devices/{id}/diff?from=..&to=..&source=versions`,
    `GET /api/v1/versions/{id}/download`, `POST /api/v1/backups/{job}/download`.




## Part U: The VM's address changed

**With `GAI_BIND_ADDR=auto` (the default since 1 January 2027) you do nothing:** GAI finds the VM's
address again at every start and upgrade. After a DHCP change, run `sudo gaictl restart` (or reboot)
and the portal listens on the new address; `sudo gaictl doctor` shows
`[ OK ] Portal address GAI_BIND_ADDR=auto (found 192.0.2.52) is on this VM`. To switch an older
install to `auto`: `sudo sed -i 's/^GAI_BIND_ADDR=.*/GAI_BIND_ADDR=auto/' /etc/gai/gai.env` and then
`sudo ./install.sh --upgrade`.

The rest of this part applies when a **fixed** address is set.

GAI's web front door (Caddy) listens on the address in `GAI_BIND_ADDR` in `/etc/gai/gai.env`. If
the VM gets a new address (for example from DHCP after a reboot), Caddy has nothing to listen on:
the portal stops answering, but Docker can still show the containers as healthy.

**How you notice it**

- `sudo gaictl doctor` shows, as its first line:
  `[WARN] Portal address GAI_BIND_ADDR=192.0.2.53 is NOT on this VM (it has: 192.0.2.52)  <-- FAILED`
  followed by failed HTTPS checks.
- `sudo ./install.sh --upgrade` stops at once, before changing anything:
  `[FAIL] GAI_BIND_ADDR=192.0.2.53 in /etc/gai/gai.env is not an address of this VM (this VM has: 192.0.2.52) …`

**Fix it**

1. See the VM's addresses:

   ```
   ip -4 -br addr
   ```

   - **Purpose:** lists each network card and its address. The card that is `UP` and is not
     `docker0`, `br-…` or `lo` is the VM's own (for example `ens160  UP  192.0.2.52/24`).

2. See every setting that still has the old address, then replace it (change both addresses to
   your old and new ones; the dots are written `\.` so they match only a dot):

   ```
   sudo grep -n '192.0.2.53' /etc/gai/gai.env
   sudo sed -i 's/192\.0\.2\.53/192.0.2.52/g' /etc/gai/gai.env
   sudo grep -n '192.0.2.52' /etc/gai/gai.env
   ```

   - **Purpose:** `grep` shows the lines with the old address; `sed -i` edits the file in place;
     the last `grep` shows the same lines with the new address.
   - **If it fails:** `Permission denied` means `sudo` was left out.

3. Apply the change:

   ```
   sudo ./install.sh --upgrade
   sudo gaictl doctor
   ```

   - **Expected output:** the upgrade ends with `Upgrade complete`; `doctor` shows
     `[ OK ] Portal address GAI_BIND_ADDR=… is on this VM` and the HTTPS checks pass.
   - **If it fails:** run `sudo gaictl logs caddy` and look for `cannot assign requested address`
     (the address is still wrong) or `address already in use` (another program uses port 80 or
     443: `sudo ss -ltnp | grep -E ':80 |:443 '` shows which).

4. Tell people the new portal address, and give the VM a fixed address (a DHCP reservation or a
   static address) so this does not happen again. If engineers open the portal by name, update the
   DNS record too.

## Part V: Container hardening (what is locked down and how to check it)

GAI's own containers (`api`, `worker`, `gai-recorder`) run as the unprivileged user `gai`, with
every Linux capability removed (`cap_drop: [ALL]`) and `no-new-privileges` set, so nothing inside
them can become root. The core services (`openbao`, `postgres`, `valkey`, `caddy`, `keycloak`,
`opa`) also have `no-new-privileges`. The Valkey password is written to a file inside the Valkey
container at start-up instead of being passed on the command line, so `ps` does not show it.

**Check it on the VM**

```
sudo docker inspect gai-api-1 gai-worker-1 gai-valkey-1 --format '{{.Name}} {{.HostConfig.SecurityOpt}} {{.HostConfig.CapDrop}}'
```

- **Purpose:** shows the security settings Docker applied to each container.
- **Expected output:**
  ```
  /gai-api-1 [no-new-privileges:true] [ALL]
  /gai-worker-1 [no-new-privileges:true] [ALL]
  /gai-valkey-1 [no-new-privileges:true] []
  ```
- **If it fails:** an empty `[]` for the first list means the containers were started from an older
  version: run `sudo ./install.sh --upgrade`.

```
ps -eo args | grep -c '[r]equirepass'
```

- **Purpose:** counts processes that show the Valkey password on their command line.
- **Expected output:** `0`.

**Known and accepted for now:** OpenBao listens without TLS on the private Docker network and its
web page is on (published on `127.0.0.1` only, reached through an SSH tunnel, see guide 01 D3a).
TLS for OpenBao is planned with the internal certificate work.

## Part W: Masked secrets and the masking key

Every secret GAI finds in a configuration (passwords, keys, SNMP communities) is replaced before
anything is written with a tag such as `<masked sha256:3f9a01c2>`. The same secret always gets the
same tag, so a changed password still shows up as a change. Since 31 December 2026 the tag is made
with a key that only this installation knows (`GAI_MASK_KEY`, created by `install.sh` and kept in
OpenBao). Without the key, someone holding a backup file could test guesses such as `public`
against a tag.

**After the upgrade that adds the key:** the first backup of each device compares the previous
version without its tag values (the old tags were made without the key), so no false drift is
reported. From the second backup on, a changed secret is reported as usual. Older backups keep
their old tags.

**Check it**

```
sudo gaictl secret GAI_MASK_KEY_SINCE
```

- **Purpose:** shows when the key was created.
- **Expected output:** a UTC time such as `2026-12-31T23:10:00Z`.
- **If it fails:** an empty answer means the key was not created yet: run `sudo ./install.sh --upgrade`.

## Part X: Security settings applied by the upgrade of 31 December 2026

- **Error pages keep their security headers.** When a service is down, the portal's front door
  (Caddy) answers `502` with the same security headers as normal pages, and no `Server` header.
  Check: `curl -skI https://<api host>/api/v1/ready` while the API is stopped shows
  `strict-transport-security` and `x-content-type-options`.
- **Sign-in refresh tokens are used once.** Keycloak gives the portal a new refresh token each time
  it renews a session and refuses an old one, so a stolen refresh token stops working. The upgrade
  sets this on the existing `gai` realm. If an engineer has the portal open in two tabs and one tab
  asks to sign in again, signing in fixes it.
- **Log redaction keeps the field name.** In Loki, a hidden value now reads `password=[REDACTED]`.
- **Readiness check retries once.** `/api/v1/ready` no longer reports `keycloak: fail` on the first
  call after a quiet period.

## Part Y: "Containers running a removed or replaced image"

`sudo gaictl doctor` checks that every GAI container still runs an image that is installed on the
VM. If an upgrade replaced an image but a container was not recreated, the line reads
`[WARN] Containers running a removed or replaced image: gai-caddy-1 <-- FAILED`.

- **What it means:** that container runs an older image than the one in `deploy/versions.env`, and
  its version can no longer be checked.
- **Fix it:** `sudo ./install.sh --upgrade` recreates the containers from the pinned images.
- **Expected output afterwards:** `[ OK ] Every container runs an image that is still installed`.
- **A rebuild with the same content is not a fault:** on Docker 29 every upgrade rebuilds GAI's
  images, and Docker gives each rebuild a new ID even when nothing in it changed, so it keeps the
  running container. Since 1 January 2027 doctor checks what the container really runs and no
  longer reports this case, so running `sudo ./install.sh --upgrade` twice in a row ends with
  `Upgrade complete`. If the line still appears straight after an upgrade, run
  `sudo gaictl stop` and then `sudo gaictl start`, and send the output of
  `sudo gaictl support-bundle` to the GAI team.

## Part Z: Fixes of 1 January 2027 (backup jobs and install logs)

Two faults were found in the lab test of 1 January 2027. The upgrade fixes both, but one needs
extra steps from you.

### Z1. Backups from the portal, Retry or a schedule stayed "running"

Before this fix, every backup job started from the portal, from **Retry** or from a schedule
stopped inside the worker before it contacted any device. The job stayed `running` forever.
Backups run by hand with `device-backups-run.py` were not affected.

1. Upgrade: `sudo ./install.sh --upgrade` (from the GAI folder). It rebuilds the worker with the
   fix. Expected last line: `Upgrade complete`.
2. If you paused your backup schedules because of this fault, resume them: in the portal open
   **Backups → Schedules** and click **Resume** on each one (needs the Senior, Principal or HOD
   role).
3. Check it works: click **Run now** on one schedule. Expected: the job reaches `succeeded` (or
   `partial` if a device is unreachable) within a few minutes.
4. **If the job still stays `running`:** run `sudo gaictl logs worker` and look for
   `ValidationError`. If it is there, the worker was not rebuilt: run the upgrade again and send
   the output of `sudo gaictl support-bundle` to the GAI team.

### Z2. Two database passwords were written into the install logs

Before this fix, `install.sh` wrote the passwords of the `gai_api` and `gai_worker` database
accounts into `/var/log/gai/install-*.log`, a file every user on the VM can read. The fix stops
new logs from containing them. Do these steps once, in this order, to replace the old passwords
and remove the old logs.

1. Upgrade first: `sudo ./install.sh --upgrade`. **Why:** the fixed installer must be in place
   before it sets the new passwords, or they are written to a new log.
2. Make new passwords: `sudo gaictl rotate-db-passwords`.
   - **What it does:** creates two new random passwords and stores them in OpenBao, the GAI
     password safe. It never prints them.
   - **Expected output:** `[ OK ] New gai_api and gai_worker database passwords stored in OpenBao.`
     and the line `Now apply them: sudo ./install.sh --upgrade (from the GAI folder).`
   - **If it fails with "sealed":** run `sudo gaictl unseal`, then try again.
3. Apply them: `sudo ./install.sh --upgrade`. **What it does:** sets the new passwords on the two
   database accounts and restarts the API and the worker with them. Expected last line:
   `Upgrade complete`.
4. Check: `sudo gaictl doctor`. Expected: `All checks passed`. If the API or worker is reported
   down, run `sudo gaictl logs api` and look for `password authentication failed`; if you see it,
   run step 3 again.
5. Delete the old logs that contain the old passwords:
   - List them: `sudo ls -l /var/log/gai/install-*.log`.
   - Delete every log older than step 3 (keep the newest one, written by step 3):
     `sudo bash -c 'ls -t /var/log/gai/install-*.log | tail -n +2 | xargs -r rm -f'`.
     **What it does:** sorts the logs newest first, skips the first (newest) and deletes the rest.
   - Expected: `sudo ls /var/log/gai/install-*.log` now shows one file.
6. Check the newest log has no password in it:
   `sudo grep -c "set_config" /var/log/gai/install-*.log`. Expected: `0`.
