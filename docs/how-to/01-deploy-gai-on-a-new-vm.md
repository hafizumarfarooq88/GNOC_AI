# How to deploy GAI on a new VM

Follow this from top to bottom on a fresh VM, with no prior Linux or Docker knowledge
needed. Every command is explained. Copy commands one block at a time. Lines starting
with `#` are comments and don't need to be typed.

| | |
| --- | --- |
| **Applies to** | GAI portal platform release (WP-10) |
| **Time needed** | About 45 minutes, most of it waiting for downloads and builds |
| **You need** | VM console or SSH access, a GitHub login to the GNOC_AI repo, internet access from the VM |
| **Last updated** | 2026-11-30 |

**Conventions in this guide**

- `<something>` means "replace with your own value", without the angle brackets.
- `sudo` runs a command as the administrator (root). Linux asks for your own password the
  first time; nothing appears on screen while you type it. That's normal.
- If a command prints `[FAIL]` or `error`, stop and go to [Troubleshooting](#troubleshooting).

---

## Part A: Prepare the VM

### A1. Create the VM

In your hypervisor (VMware, Hyper-V, Proxmox or a cloud console), create a VM with:

| Setting | Recommended | Minimum |
| --- | --- | --- |
| Operating system | Ubuntu Server 24.04 LTS | same |
| CPU | 8 vCPU | 4 vCPU |
| Memory | 32 GB | 16 GB |
| Disk | 200 GB | 50 GB |
| Network | Reaches the FMCs/ASAs, the internet (for install) and GNOC desks | same |

During Ubuntu setup:
- Choose **Ubuntu Server (minimized)** or the standard Server option.
- Tick **Install OpenSSH server**, so you can connect from your laptop.
- Don't select any extra "snaps" (Docker etc.). The installer adds what's needed.
- Create your user (e.g. `umar`) and note its password.

### A2. Connect to the VM from your Windows laptop

Open **PowerShell** on your laptop and run:

```powershell
ssh <your-user>@<vm-ip>
```

- **Purpose:** opens a remote terminal on the VM.
- The first time, it asks `Are you sure you want to continue connecting?`. Type `yes`.
- Then enter the VM user's password.
- You're connected when the prompt changes to `<your-user>@<vm-name>:~$`.

### A3. Update Ubuntu

```bash
sudo apt-get update
sudo apt-get -y upgrade
```

- **Purpose:** `update` refreshes the list of available software, and `upgrade` installs
  security fixes. Run this before installing anything.
- If you see a purple screen asking which services to restart, press **Enter** to accept.

```bash
sudo reboot
```

- **Purpose:** restarts the VM so kernel updates take effect. Your SSH session closes.
  Wait about a minute, then reconnect with the `ssh` command from A2.

### A4. Set the time zone and check the clock

```bash
sudo timedatectl set-timezone Asia/Karachi
timedatectl
```

- **Purpose:** sets the local time zone so logs show local time, then displays the clock
  status.
- Check that the output says `System clock synchronized: yes`. Correct time matters: FMC
  login tokens and audit logs depend on it.
- If it says `no`, the VM can't reach a time server. Ask the network team to allow NTP
  (UDP 123), or set the hypervisor to sync VM time.

### A5. Check the VM's resources

```bash
nproc
free -g
df -h /
```

- **Purpose:** shows CPU count (`nproc`), memory in GB (`free -g`, look at the `total`
  column) and free disk space (`df -h`, look at `Avail`).
- Compare with the table in A1. The installer also checks these and stops if they're too
  low.

---

## Part B: Get the GAI code onto the VM

GitHub doesn't accept passwords on the command line, and a Google login doesn't work
there either. The VM uses a **deploy key**: an SSH key that can only read this one
repository.

### B1. Install git

```bash
sudo apt-get install -y git
```

- **Purpose:** installs `git`, the tool that downloads (clones) and updates the code.

### B2. Create the deploy key

```bash
sudo ssh-keygen -t ed25519 -f /root/.ssh/gai_deploy -N "" -C "gai-<vm-name>"
```

- **Purpose:** creates a key pair. The private key `/root/.ssh/gai_deploy` stays on the VM.
  The public key `/root/.ssh/gai_deploy.pub` goes to GitHub.
- `-N ""` means no passphrase, so updates can run unattended.
- It's created for `root` because the installer runs as root.

```bash
sudo cat /root/.ssh/gai_deploy.pub
```

- **Purpose:** prints the public key. Copy the whole line that starts with `ssh-ed25519`.

### B3. Add the deploy key on GitHub (in your browser)

1. Open https://github.com/hafizumarfarooq88/GNOC_AI.
2. Go to **Settings → Deploy keys → Add deploy key**.
3. **Title:** the VM name, e.g. `gai-lab-vm`. **Key:** paste the line from B2.
4. Leave **Allow write access** unticked. The VM only reads.
5. Click **Add key**.

### B4. Tell git to use the key

```bash
sudo tee -a /root/.ssh/config >/dev/null <<'EOF'
Host github.com
  IdentityFile /root/.ssh/gai_deploy
  IdentitiesOnly yes
EOF
sudo chmod 600 /root/.ssh/config
```

- **Purpose:** whenever root connects to github.com, it uses the deploy key.
- `tee -a` appends the text between the two `EOF` lines to the file.
- `chmod 600` makes the file readable only by root, which SSH requires.

### B5. Clone the repository

```bash
sudo git clone git@github.com:hafizumarfarooq88/GNOC_AI.git /opt/gai
```

- **Purpose:** downloads the GAI code into `/opt/gai`, the standard place for add-on
  software.
- If asked `Are you sure you want to continue connecting?`, type `yes`. This is GitHub's
  identity being confirmed the first time.
- **If it hangs or says "Connection timed out":** the network blocks outbound SSH (port 22).
  Use the HTTPS alternative in [Troubleshooting](#clone-hangs-or-times-out).

```bash
cd /opt/gai
ls
```

- **Purpose:** moves into the code folder and lists it. You should see `install.sh`,
  `gai.env.example`, `README.md` and folders such as `deploy`, `db` and `docs`.

---

## Part C: Configure and install

### Services included in the GAI portal platform

Besides the foundation services (`openbao` for secrets, `valkey` for caching/events, `netbox` and `netbox-worker` for IPAM, and `batfish` for offline config analysis), WP-10 runs the GAI portal platform:

- **`postgres` (GAI-built PostgreSQL with pgBackRest):** stores GAI, NetBox, Keycloak, and Temporal data on one Postgres 16 cluster while encrypting base backups and 15-minute WAL archives when backups are enabled.
- **`caddy` (and portal web shell):** serves the built React portal (`/` and `/config.json`), acts as the single HTTPS reverse proxy for Portal, Auth, API, NetBox, and Grafana, and blocks public access to Keycloak admin paths and internal `/metrics`. GAI compiles Caddy `v2.11.9` from source on a patched Go release with updated Go networking libraries so security fixes ship without waiting for an upstream Caddy image release.
- **`keycloak`:** handles human sign-in, single sign-on (SSO), multi-factor authentication (TOTP), and user role claims (`gai-engineer` through `gai-admin`).
- **`temporal` and `temporal-ui`:** tracks long multi-step background workflows durably across restarts (`temporal-ui` gives engineers a read-only workflow viewer over SSH tunnel).
- **`opa` (Open Policy Agent):** enforces GAI's approval and admin authorization rules (separation of duties and step-up MFA checks).
- **`api` (`gai-api`):** serves the portal's authenticated REST endpoints using the least-privilege `gai_api` database account and write-only Jira token storage.
- **`worker` (`gai-worker`):** runs allowlisted deterministic GAI scripts (`scripts/*.py`) inside Temporal activities under the least-privilege `gai_worker` database account.
- **`gai-recorder` (run spool collector, built on `gai-worker`):** watches `/var/lib/gai-jobs/runs-spool` (written by scheduled host timers without exposing DB/Valkey secrets on the host), streams redacted live lines to Valkey (`gai:run:<id>`), persists run/step/artifact history in PostgreSQL as `gai_worker`, and archives finished spool files for 7 days.
- **Monitoring stack (`prometheus`, `blackbox-exporter`, `alertmanager`, `loki`, `alloy`, `grafana`):** collects platform metrics, TLS expiry/endpoint probes, and redacted container logs (`alloy` without Docker socket access), evaluates alert rules, emails or records alerts, and shows dashboards at `https://grafana.<domain>`.

### C1. Create your settings file

```bash
sudo cp gai.env.example gai.env
sudo nano gai.env
```

- **Purpose:** copies the example settings, then opens them in `nano`, a simple text
  editor.
- **Using nano:** move with the arrow keys and type to edit. To save, press **Ctrl+O**, then
  **Enter**. To exit, press **Ctrl+X**.

Every setting in `gai.env` (defaults match `gai.env.example` and `deploy/lib.sh`; secrets are never put in this file):

| Setting | Default | What it means and when to change it |
| --- | --- | --- |
| `GAI_BIND_ADDR` | `auto` | `auto` (default): GAI uses this VM's own address, found at every start and upgrade from the network card that carries the default route, so it works on any VM and after a DHCP change. `127.0.0.1` keeps the portal reachable only over SSH tunnels (safest). `0.0.0.0` listens on every network card; a fixed address (for example `192.0.2.10`) is for a server with several network cards. Any value other than `127.0.0.1` opens ports `80` and `443` in `ufw`. |
| `NETBOX_PORT` | `8000` | Loopback port (`127.0.0.1`) for NetBox admin tunnel access; change only if `8000` is in use on the VM |
| `TEMPORAL_UI_PORT` | `8088` | Loopback port (`127.0.0.1`) for Temporal UI SSH tunnel access; change only if `8088` conflicts |
| `KEYCLOAK_ADMIN_PORT` | `8089` | Loopback port (`127.0.0.1`) for the Keycloak master admin console tunnel; change only if `8089` conflicts |
| `GAI_DOMAIN` | `gai.internal` | Base domain for all portal hostnames. Keep `.internal` (or your corporate suffix); never use `.local` (reserved for mDNS) |
| `GAI_PORTAL_HOST` | `portal.<GAI_DOMAIN>` | Public hostname of the GAI web portal; override only if it cannot follow `<service>.<GAI_DOMAIN>` |
| `GAI_AUTH_HOST` | `auth.<GAI_DOMAIN>` | Public hostname of Keycloak sign-in; override only for non-standard DNS names |
| `GAI_API_HOST` | `api.<GAI_DOMAIN>` | Public hostname of `gai-api`; override only for non-standard DNS names |
| `GAI_NETBOX_HOST` | `netbox.<GAI_DOMAIN>` | Public hostname of NetBox HTTPS via Caddy; override only for non-standard DNS names |
| `GAI_GRAFANA_HOST` | `grafana.<GAI_DOMAIN>` | Public hostname of Grafana dashboards (`gai-admin` / `gai-auditor`); override only for non-standard DNS names |
| `GAI_ENV_LABEL` | `LAB` | Badge shown in the portal top bar (`LAB` or `PROD`); set `PROD` on the production VM |
| `GAI_TLS_MODE` | `internal` | TLS certificate mode: `internal` (Caddy built-in private CA), `acme` (automated ACME CA), or `custom` (your supplied cert/key). See certificate steps below |
| `GAI_ACME_EMAIL` | *(unset)* | Required when `GAI_TLS_MODE=acme`: contact email sent to the ACME CA for expiry notices |
| `GAI_ACME_CA` | *(unset)* | Optional when `GAI_TLS_MODE=acme`: custom internal ACME directory URL (defaults to Let's Encrypt if unset) |
| `GAI_PORTAL_MFA` | `optional` | `optional` on a fresh lab VM (`gai-admin`, `gai-senior`, `gai-principal`, and `gai-hod` still require TOTP); switch to `required` before production so every user must enrol TOTP |
| `GAI_SMTP_HOST` | *(unset)* | Optional SMTP relay hostname for Alertmanager email alerts; leave unset to keep alerts inside Alertmanager/Grafana (`gai-local` receiver) |
| `GAI_SMTP_PORT` | `587` | SMTP port (`require_tls: True`); change only if your relay uses another TLS/STARTTLS port |
| `GAI_SMTP_FROM` | `gai-alerts@<GAI_DOMAIN>` | Sender address on Alertmanager alert emails |
| `GAI_SMTP_TO` | *(unset)* | Recipient address (for example `noc@example.com`) required alongside `GAI_SMTP_HOST` to turn email alerts on |
| `GAI_SMTP_USER` | *(unset)* | Optional SMTP username; store the SMTP password in OpenBao via `sudo gaictl cred-put alertmanager-smtp` |
| `GAI_JIRA_ALLOWED_HOSTS` | *(unset)* | Comma-separated host allowlist for Jira/mock servers outside `*.atlassian.net` (for example `mock-jira.example.com` or an enterprise Jira proxy host) |
| `GAI_JIRA_CA_BUNDLE` | *(unset)* | Path visible inside `api`/`worker` containers to a custom PEM CA bundle if outbound Jira HTTPS goes through a corporate TLS-inspecting proxy |
| `GAI_BACKUP_DIR` | `/var/lib/gai/backups` | Host directory where encrypted snapshots and `pgbackrest/` WAL archives live; mount dedicated backup disk/NFS here before enabling backups |
| `GAI_BACKUP_RETENTION_DAYS` | `14` | Number of days `pgBackRest` and snapshot pruning retain full backups and needed WAL segments (newest backup is always kept) |
| `GAI_BACKUP_AGE_RECIPIENT` | *(unset)* | Public `age1...` encryption key for encrypted backups + 15-min WAL archiving. Leave unset during first lab build if you have not generated your offline key yet, or set `age1...` before turning backups on |
| `BATFISH_HEAP` | `6g` | Java heap size for Batfish (`6g` for 32 GB RAM, lower to `3g` on a 16 GB lab VM) |
| `GAI_REACH_CHECK` | `"10.0.0.10:443 10.0.0.20:22"` | Space-separated `host:port` list test-connected during preflight (warnings only); set to your real lab FMC/ASA management ports |
| `GAI_JOBS_USER` | `gai` | Linux user running the scheduled FCR timers; keep `gai` under `/opt/gai`, or set your username if cloned in a home directory |
| `GAI_SSH_HOST_KEY_MODE` | `tofu` | Device SSH host-key check mode (`tofu` records the first key seen and refuses changes; `strict` refuses unknown or changed keys — recommended for production once devices are recorded; see [08 – Operate the GAI portal platform](08-operate-the-portal.md#part-r-device-ssh-host-keys)) |
| `GAI_SSH_KNOWN_HOSTS` | `/var/lib/gai-jobs/ssh/known_hosts` | OpenSSH `known_hosts` file storing verified device SSH host keys (`$GAI_JOBS/ssh` is mounted read-write into `worker`) |

#### Certificate setup per `GAI_TLS_MODE`

Choose one mode in `gai.env` before running the installer:

1. **`GAI_TLS_MODE=internal` (default for labs and internal VMs):**
   - Caddy automatically acts as its own internal Certification Authority and exports its public root certificate to `/etc/gai/caddy-root.crt` (and Ubuntu's trust store).
   - Engineers copy `/etc/gai/caddy-root.crt` to their workstations once (see D3 step 2).
2. **`GAI_TLS_MODE=acme` (automated certificate authority):**
   - Keep `GAI_BIND_ADDR=auto` (or set `0.0.0.0`; never `127.0.0.1`), set `GAI_ACME_EMAIL=noc@example.com`, and set `GAI_ACME_CA` if using an internal corporate ACME server instead of public Let's Encrypt.
   - Ensure DNS records for all five hostnames point to the VM and ports `80`/`443` reach Caddy from the ACME server for HTTP-01/TLS-ALPN-01 challenges.
3. **`GAI_TLS_MODE=custom` (corporate wildcard or SAN certificate):**
   - Obtain one PEM certificate chain covering all five portal hostnames (`portal.<domain>`, `auth.<domain>`, `api.<domain>`, `netbox.<domain>`, `grafana.<domain>`) plus its unencrypted private key.
   - Copy them onto the VM with strict permissions before running `install.sh`:
     ```bash
     sudo install -d -m 700 /etc/gai/tls
     sudo install -m 644 /path/to/fullchain.pem /etc/gai/tls/fullchain.pem
     sudo install -m 600 /path/to/privkey.pem /etc/gai/tls/privkey.pem
     ```
   - **Purpose:** stages the TLS certificate chain and root-only private key where `render_caddy_tls` copies them into Caddy at startup.

#### Prepare backup storage and offline `age` key

1. On a **separate, offline** administrator workstation (never stored on the GAI VM), install `age` and generate your keypair:
   ```bash
   age-keygen -o gai-backup.key
   ```
   - **Purpose:** creates the private `AGE-SECRET-KEY-...` identity inside `gai-backup.key` (store offline in a password manager/safe) and prints the public `# public key: age1...` line.
   - Put **only** the public `age1...` string into `GAI_BACKUP_AGE_RECIPIENT=age1...` in `gai.env`. Never store `gai-backup.key` on the GAI VM.
2. Mount a **separate disk or dedicated backup share** at `/var/lib/gai/backups` (or your `GAI_BACKUP_DIR` path) so a full root filesystem or VM loss does not destroy backups alongside live data.
3. *(Optional)* Note: If you set `GAI_BACKUP_AGE_RECIPIENT` in `gai.env` before running `install.sh --config gai.env`, run `sudo gaictl backup` right after installation finishes so the first snapshot exists before `gaictl doctor` checks 26-hour backup freshness (if you leave `GAI_BACKUP_AGE_RECIPIENT` unset during initial bring-up, `doctor` logs an advisory `[WARN]` and passes).

### C2. Run the installer

```bash
sudo ./install.sh --config gai.env
```

- **Purpose:** installs and starts everything. It runs these stages, printing
  `[ OK ]` after each:
  1. **Preflight:** checks Ubuntu 24.04, CPU, RAM, disk, DNS, clock sync and firewall reachability (`GAI_REACH_CHECK`).
  2. **Base packages and Docker:** installs Docker from Docker's official repository,
     adds the installer user to the `docker` group, and turns on `ufw` allowing SSH (and TCP `80`/`443` when `GAI_BIND_ADDR` is not `127.0.0.1`).
  3. **OpenBao (secrets):** starts OpenBao with Raft integrated storage, initializes and unseals it, generates all 19 platform secrets (`POSTGRES_SUPERUSER_PASSWORD` through `KEYCLOAK_GRAFANA_CLIENT_SECRET`, plus the masking key `GAI_MASK_KEY` and its creation time, including `GAI_ADMIN_PASSWORD` and `GAI_API_DB_PASSWORD`/`GAI_WORKER_DB_PASSWORD`), renders `/run/gai/stack.env` and `/run/gai/pgbackrest/` (either `pgbackrest.conf` or `disabled`).
  4. **Databases & images:** builds `gai-postgres:local` (with `pgBackRest`) and starts PostgreSQL and Valkey; creates roles/databases (`gai`, `netbox`, `keycloak`, `temporal`, `temporal_visibility`) and least-privilege `gai_api` / `gai_worker` roles; builds `gai-tools`, `api`, `worker`, and `caddy` (with the compiled React portal web shell); runs GAI Alembic migrations, SQL seeds, and Temporal schema setup.
  5. **Services:** starts `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal` (registering namespace `gai`), `temporal-ui`, `keycloak` (syncing realm `gai`, roles, MFA defaults, and break-glass `gai-admin` user), `api`, `worker`, `gai-recorder`, `caddy` (exporting `/etc/gai/caddy-root.crt` in `internal` mode), and the observability services (`prometheus`, `blackbox-exporter`, `alertmanager`, `loki`, `alloy`, `grafana`). NetBox's first start runs its migrations: about 5 minutes on 8 vCPU, up to 15 on 4 vCPU.
  6. **`gaictl` and auto-start:** installs `/usr/local/bin/gaictl` and `gai.service` so GAI starts on boot.
  7. **Scheduled jobs, NetBox custom fields, and verification timers:** creates the `gai` user/group, Python virtualenv in `/var/lib/gai-jobs/venv`, ensures GAI's five NetBox device custom fields (`gai_cred_ref`, `gai_enable_ref`, `gai_backup`, `gai_port`, `gai_mgmt_host`) exist via `deploy/netbox/ensure_custom_fields.py` (see [10 – Add devices in NetBox for backup](10-add-devices-for-backup.md)), creates `/var/lib/gai-jobs/input/fcr` inbox, `/var/lib/gai-jobs/runs-spool` spool directories, `/etc/gai-jobs/{devices.toml,jobs.env}`, and enables 5 systemd timers (`gai-fcr-inbox` every 1m, `gai-netbox-sync` every 30m, `gai-audit-chain-verify` daily at 03:15, `gai-backup` nightly at 02:15, and `gai-backup-wal` every 5m); runs `gai-audit-chain-verify.service` once so `audit_chain.prom` starts populated, and initializes `backup.prom`.
  8. **Health check:** runs `gaictl doctor`.
- It prints the final connection summary starting with **"GAI platform stack is installed."** (followed by Portal, Grafana, Auth OIDC, NetBox, `gai-admin` secret hint, and log paths).
- Total time is usually 15 to 30 minutes, mostly downloading and building images. Don't close the SSH window. If the connection drops, reconnect and run the same command again; it resumes safely.
- Everything is also logged to `/var/log/gai/install-<date-time>.log`.

### C3. Back up the OpenBao key file (do this now)

The installer created `/etc/gai/openbao-init.json`. It holds the **unseal key** and **root
token** for the secrets vault. **If it's lost, every GAI password is lost.** Keep a copy
off the VM.

On the VM, make a temporary copy your user can download:

```bash
sudo cp /etc/gai/openbao-init.json ~/openbao-init.json
sudo chown $USER ~/openbao-init.json
```

- **Purpose:** `cp` copies the root-only file to your home folder, and `chown` makes you its
  owner so you can download it.

On your **laptop**, in a new PowerShell window:

```powershell
scp <your-user>@<vm-ip>:~/openbao-init.json .
```

- **Purpose:** `scp` copies a file over SSH. The `.` at the end saves it in PowerShell's
  current folder.
- Move it to a safe place, such as a password manager or encrypted storage. **Don't** put it
  in OneDrive, email, Git or chat.

Back on the VM, delete the temporary copy:

```bash
shred -u ~/openbao-init.json
```

- **Purpose:** overwrites and deletes the copy, so the only copy on the VM is the root-only
  original.

---

## Part D: Check it works

### D1. Service status

```bash
sudo gaictl status
```

- **Purpose:** shows the GAI version, whether OpenBao is unsealed, and every service with
  its state.
- **Expected:** `OpenBao: unsealed`, and `running` / `healthy` for all 20 services:
  `openbao`, `postgres`, `valkey`, `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal`,
  `temporal-ui`, `keycloak`, `api`, `worker`, `gai-recorder`, `caddy`, `prometheus`, `blackbox-exporter`,
  `alertmanager`, `loki`, `alloy`, and `grafana`.
- **If a service is restarting or stopped:** inspect its logs with `sudo gaictl logs <service>`.

### D2. Health check

```bash
sudo gaictl doctor
```

- **Purpose:** runs every platform check in `bin/gaictl` and prints `[ OK ]` or `FAILED` / `[WARN]` for each.
- **Expected:** every check line below shows `[ OK ]`, ending with `[ OK ] All checks passed`:

| Exact check line | What it verifies | If it shows `FAILED` (or `[WARN]`) |
| --- | --- | --- |
| `Docker daemon running` | Docker daemon responds (`docker info`) | Start Docker (`sudo systemctl start docker`) |
| `OpenBao reachable` | OpenBao container accepts CLI requests | Check `sudo gaictl logs openbao` |
| `OpenBao unsealed` | Secrets vault is unlocked | Run `sudo gaictl unseal` (enter unseal key in manual mode) |
| `Stack secrets rendered` | `/run/gai/stack.env` exists and is non-empty | Run `sudo gaictl unseal` or `sudo gaictl start` |
| `postgres healthy` | Postgres 16 + `pgvector` accepts queries (`pg_isready`) | Run `sudo gaictl logs postgres` |
| `valkey healthy` | Valkey responds to authenticated `PING` | Run `sudo gaictl logs valkey` |
| `netbox healthy` | NetBox web app responds (`http://localhost:8080/login/`) | Wait up to 15m on initial install; inspect `sudo gaictl logs netbox` |
| `opa healthy` | OPA policy engine `/health` returns `200` | Run `sudo gaictl logs opa` |
| `temporal healthy` | Temporal gRPC port `7233` is accepting connections | Run `sudo gaictl logs temporal` |
| `temporal-ui healthy` | Temporal UI responds on `127.0.0.1:8080` | Run `sudo gaictl logs temporal-ui` |
| `keycloak healthy` | Keycloak management `/health/ready` returns `200` | Run `sudo gaictl logs keycloak` |
| `api healthy` | `gai-api` responds on `/api/v1/health` | Run `sudo gaictl logs api` |
| `worker healthy` | `gai-worker` heartbeat file is younger than 30s | Inspect `sudo gaictl logs worker`, check `temporal`/`valkey` and `/run/gai/bao-worker.token` |
| `gai-recorder healthy` | `gai-recorder` heartbeat file is younger than 30s | Inspect `sudo gaictl logs gai-recorder` and verify `postgres`, `valkey`, and `/var/lib/gai-jobs/runs-spool` permissions |
| `Run recorder active & spool backlog below 100` | `gai-recorder` container is running and pending spool files under `/var/lib/gai-jobs/runs-spool` are below 100 | Check `sudo gaictl logs gai-recorder` (e.g. Postgres unavailable) and inspect `/var/lib/gai-jobs/runs-spool/failed` for quarantined malformed files |
| `caddy healthy` | Caddy admin config endpoint answers | Run `sudo gaictl logs caddy` |
| `prometheus healthy` | Prometheus `/-/healthy` responds | Run `sudo gaictl logs prometheus` |
| `blackbox-exporter healthy` | Blackbox Exporter `/-/healthy` responds | Run `sudo gaictl logs blackbox-exporter` |
| `alertmanager healthy` | Alertmanager `/-/healthy` responds | Run `sudo gaictl logs alertmanager` |
| `loki healthy` | Loki `/ready` responds | Run `sudo gaictl logs loki` |
| `alloy healthy` | Alloy HTTP port `12345` is listening | Run `sudo gaictl logs alloy` |
| `grafana healthy` | Grafana `/api/health` responds | Run `sudo gaictl logs grafana` |
| `netbox-worker running` | NetBox `rqworker` container is running | Run `sudo gaictl logs netbox-worker` |
| `batfish running` | Batfish container is running | Check `BATFISH_HEAP` and VM memory; inspect `sudo gaictl logs batfish` |
| `GAI database at latest migration` | `alembic current` matches `(head)` | Re-run `sudo ./install.sh --upgrade` |
| `API database account is least-privilege` | `gai_api` exists, has no superuser/DDL rights, and owns zero DB objects | Re-run `sudo ./install.sh --upgrade` to re-apply role and grants |
| `Worker database account is least-privilege` | `gai_worker` exists, has no superuser/DDL rights, and owns zero DB objects | Re-run `sudo ./install.sh --upgrade` to re-apply role and grants |
| `API OpenBao token is write-only (ticketing-* only)` | `/run/gai/bao-api-secret-write.token` allows only `create`/`update` on `secret/data/gai/creds/ticketing-*` and `deny` elsewhere | Run `sudo ./install.sh --upgrade` to refresh the OpenBao policy and token |
| `Batfish answers a test question` | `pybatfish` can create/list a network on `batfish` | Check `sudo gaictl logs batfish` |
| `NetBox API responds` | NetBox `/api/status/` returns `200` or DRF auth challenge | Wait for migrations to finish; run `sudo gaictl logs netbox` |
| `HTTPS portal web shell responds` | Caddy serves React `<div id="root">` and valid `/config.json` on `GAI_PORTAL_HOST` | Run `sudo gaictl logs caddy` or `sudo ./install.sh --upgrade` |
| `HTTPS netbox responds` | Caddy proxies HTTPS `https://<GAI_NETBOX_HOST>/login/` | Check `netbox` and `caddy` logs |
| `HTTPS API readiness responds (/api/v1/ready)` | `api` reaches Postgres, Keycloak JWKS, and Temporal (`ok` for all three) | Check `sudo gaictl logs api` and verify `postgres`, `keycloak`, `temporal` are healthy |
| `HTTP redirects to HTTPS` | HTTP `80` redirects (`301`/`308`) to `https://<GAI_PORTAL_HOST>/` | Check `sudo gaictl logs caddy` |
| `Keycloak realm gai OIDC ready` | Realm `gai` discovery JSON matches `https://<GAI_AUTH_HOST>/realms/gai` | Check `keycloak` logs and `GAI_AUTH_HOST` in `gai.env` |
| `Keycloak /admin/ and bypass probes blocked (403/404)` | Caddy blocks `/admin/`, `/realms/master/`, and path-traversal bypass probes | Re-run `sudo ./install.sh --upgrade` so `deploy/caddy/Caddyfile` is active |
| `Keycloak roles: gai-doctor-probe gets none, gai-admin gets gai-admin` | Ungrouped user tokens get zero roles while `gai-admin` receives `gai-admin` | Re-run `sudo ./install.sh --upgrade` to re-sync Keycloak client scopes |
| `NetBox isolated from temporal:7233 and opa:8181` | `netbox` cannot open TCP connections to `temporal` or `opa` | Re-run `sudo ./install.sh --upgrade`; verify `docker-compose.yml` networks were not altered |
| `Temporal cluster healthy & namespace gai registered` | Temporal cluster health is OK and `gai` namespace exists | Check `sudo gaictl logs temporal`; re-run `sudo ./install.sh --upgrade` |
| `OPA approval policy loaded & policy PUT refused` | OPA evaluates `gai/approval/allow` cleanly and blocks unauthenticated policy `PUT` (`401`/`403`) | Check `sudo gaictl logs opa` and `deploy/opa/` files |
| `Audit-log chain verified in the last 26 h (gai-audit-chain-verify)` | `gai-audit-chain-verify.service` succeeded and anchor file is under 26h old | Run `sudo gaictl audit-verify` and inspect `journalctl -u gai-audit-chain-verify.service -n 25` |
| `Prometheus ready (/-/ready)` | Prometheus answers `/-/ready` on `200` | Check `sudo gaictl logs prometheus` |
| `Prometheus active targets all up` | Every Prometheus scrape job and Blackbox probe reports `up` | Check Grafana/Prometheus targets or `sudo gaictl logs <down-service>` |
| `Loki ready (/ready)` | Loki log store answers `/ready` on `200` | Check `sudo gaictl logs loki` |
| `HTTPS Grafana healthy & /metrics blocked externally` | `https://<GAI_GRAFANA_HOST>/api/health` is `ok` and external `https://<GAI_API_HOST>/metrics` returns `404` | Check `grafana` and `caddy` logs |
| `Automated backups disabled: set GAI_BACKUP_AGE_RECIPIENT=age1...` | `[WARN]` shown (not a failure) when `GAI_BACKUP_AGE_RECIPIENT` is unset | Set `GAI_BACKUP_AGE_RECIPIENT=age1...` in `/etc/gai/gai.env` and run `sudo gaictl backup` when ready to enable backups |
| `Encrypted backup succeeded within 26 h (gai-backup.timer)` | Shown when `GAI_BACKUP_AGE_RECIPIENT` is set: `backup.prom` shows success < 26h old | On a brand-new install, run `sudo gaictl backup` once to create the first snapshot; otherwise inspect `journalctl -u gai-backup.service` |
| `PostgreSQL WAL archiving healthy (15-min RPO)` | Shown when `GAI_BACKUP_AGE_RECIPIENT` is set: `pg_stat_archiver` shows no stalled/failed archiving | Run `sudo gaictl backup-wal-check` and inspect `sudo gaictl logs postgres` |
| `Final approver MFA check (all enrolled or none created yet)` | All `gai-senior`, `gai-principal`, `gai-hod` accounts have TOTP/WebAuthn enrolled (`[WARN]` lists missing usernames without failing) | Have named users complete first-login TOTP setup (or reset with `sudo gaictl user-reset <user>`) |
| `Disk usage <n>%` | `/var/lib/docker` filesystem is below 85% full | If `FAILED` (`>= 85%`), free space or prune unused old images before backups/logs fill disk |

### D2a. Check the VM uses the company DNS servers

```bash
resolvectl dns
resolvectl query <an internal server name>
```

- **Purpose:** GAI resolves the DNS names and URLs in FCRs with the VM's own DNS servers (not the
  `127.0.0.53` stub, but the servers behind it), so they must be the same as the firewalls'
  (`show running-config dns` on an ASA).
- **Expected:** the first command lists the company DNS servers for the VM's network interface;
  the second returns the server's internal address.
- **If it shows public resolvers** (Cloudflare's or Google's) or the internal name fails: set the
  servers in the netplan file (`ls /etc/netplan/`), under the interface:

  ```yaml
        nameservers:
          addresses: [<DNS 1>, <DNS 2>]
          search: [<company domain>]
  ```

  then apply and check again:

  ```bash
  sudo netplan apply
  resolvectl dns
  ```

  `netplan apply` can drop your SSH session for a few seconds if the file has a mistake; run it
  from the VM console if you can.

### D3. Resolve portal hostnames, trust the internal CA, and open Portal / NetBox / Grafana

NetBox, Grafana, and the GAI portal services sit behind Caddy HTTPS (`https://portal.<domain>`,
`https://auth.<domain>`, `https://api.<domain>`, `https://netbox.<domain>`, and
`https://grafana.<domain>`). Raw ports stay on `127.0.0.1` on the VM.

#### 1. Make your laptop resolve the `.internal` hostnames

- **In production / shared lab:** create corporate DNS `A` records pointing `portal.gai.internal`,
  `auth.gai.internal`, `api.gai.internal`, `netbox.gai.internal`, and `grafana.gai.internal` at the VM's LAN IP.
- **Quick test on an engineer's Windows PC:** run Notepad **as Administrator**, open
  `C:\Windows\System32\drivers\etc\hosts`, and add one line (use the VM's LAN IP):

  ```text
  <vm-ip>  portal.gai.internal auth.gai.internal api.gai.internal netbox.gai.internal grafana.gai.internal
  ```

  *(On Linux or macOS, add that same line to `/etc/hosts`.)*

#### 2. Trust `/etc/gai/caddy-root.crt` (when `GAI_TLS_MODE=internal`)

*(Skip this step if using `GAI_TLS_MODE=acme` or a corporate `GAI_TLS_MODE=custom` certificate already trusted by workstations.)*

Copy `/etc/gai/caddy-root.crt` from the VM to your laptop (it is a public certificate, not a secret):

```powershell
scp <your-user>@<vm-ip>:/etc/gai/caddy-root.crt .
```

Install it in Windows **Trusted Root Certification Authorities** (elevated PowerShell):

```powershell
certutil -addstore -f "Root" .\caddy-root.crt
```

- **Purpose:** lets Edge/Chrome/Firefox trust GAI's internal HTTPS certificates with zero browser warnings.
- **Expected output:** `CertUtil: -addstore command completed successfully.`
- **On Linux (Ubuntu):** copy `caddy-root.crt` to `/usr/local/share/ca-certificates/gai-caddy-root.crt` and run `sudo update-ca-certificates`. On macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt`.

#### 3. Open NetBox (and verify SSH tunnel option if `GAI_BIND_ADDR=127.0.0.1`)

- **Via HTTPS (with `GAI_BIND_ADDR` set to your VM's LAN IP or `0.0.0.0`):** open
  **https://netbox.gai.internal**, **https://portal.gai.internal**, and **https://grafana.gai.internal**.
- **Via SSH tunnel (with `GAI_BIND_ADDR=127.0.0.1`):** forward NetBox (`8000`) or Caddy (`8443:127.0.0.1:443`) from your **laptop** PowerShell window:

```bash
sudo gaictl secret NETBOX_ADMIN_PASSWORD
```

```powershell
ssh -L 8000:127.0.0.1:8000 <your-user>@<vm-ip>
```

- **Purpose:** prints NetBox's `admin` password (`secret NETBOX_ADMIN_PASSWORD`), then forwards local port `8000` over SSH to NetBox on the VM. Keep the PowerShell window open while using NetBox.
- **Expected:** opening **http://localhost:8000** (or **https://netbox.gai.internal**) shows the NetBox login screen and signs in as `admin`.
- **If it fails:** make sure `ssh -L` ran on your laptop (not inside the VM) and confirm `sudo gaictl status` shows `netbox` `healthy`.

### D4. Sign in as the first admin user (`gai-admin`) and create team accounts

During `install.sh` (`setup_keycloak`), GAI automatically creates one break-glass administrator account named **`gai-admin`** in Keycloak realm `gai` (if it does not already exist) and stores its 40-character initial password in OpenBao.

1. Read the initial `gai-admin` password on the VM:

   ```bash
   sudo gaictl secret GAI_ADMIN_PASSWORD
   ```

   - **Purpose:** prints the generated initial password for the break-glass `gai-admin` user from OpenBao once on screen.
   - **Expected:** one 40-character policy-compliant password string.
   - **If it fails:** check OpenBao is unsealed (`sudo gaictl unseal`).

2. Complete first sign-in and MFA enrolment in your browser:
   - Open **https://portal.gai.internal** (or your `GAI_PORTAL_HOST`) and click **Sign in with Keycloak**.
   - Enter username **`gai-admin`** and the password printed above.
   - Keycloak immediately prompts for two one-time setup steps (`UPDATE_PASSWORD` and `CONFIGURE_TOTP`):
     1. Set a permanent strong administrator password and store it in your password manager.
     2. Scan the QR code with your authenticator app (such as Google Authenticator or Microsoft Authenticator) and enter the 6-digit code to enrol MFA.
   - **Expected:** you land on the GAI Portal home page signed in as `gai-admin` (role badge **Admin**) and can open **System -> Admin -> External Integrations**.

3. Create individual accounts for your engineers, approvers, and auditors with `gaictl user-add`:

   ```bash
   sudo gaictl user-add <username> --role <role> [--email <email>]
   ```

   - **Purpose:** creates a user in Keycloak realm `gai` (lowercase letters, digits, `.`, `_`, `-`), places them in `<role>` (`gai-engineer`, `gai-senior`, `gai-principal`, `gai-hod`, `gai-change-manager`, `gai-auditor`, or `gai-admin`), generates a 20-character temporary password, forces a password change on first login, and requires TOTP enrolment whenever `GAI_PORTAL_MFA=required` or `<role>` is a final approver (`gai-senior`, `gai-principal`, `gai-hod`).
   - **Expected:** prints `Created user`, `Role`, `Email`, `Required actions`, and the `One-time password` once. Give the one-time password securely to the engineer (it is never saved in plain text).
   - **If it fails:** verify OpenBao is unsealed, `keycloak` is healthy (`sudo gaictl status`), `<username>` already doesn't exist (`sudo gaictl user-list`), and `<role>` matches one of the seven `gai-*` roles.

*(See [08 – Operate the GAI portal platform](08-operate-the-portal.md) for role permissions, MFA resets, certificate renewal, backups/restore, monitoring alerts, and connecting Jira Cloud.)*

### D3a. See OpenBao in a browser

OpenBao (the vault that holds GAI's passwords) has a web page where you can see its status,
the stored secrets and the access rules. Its port is published on the VM only
(`127.0.0.1:8200`), never on the network, and it has no HTTPS yet, so you reach it through a
tunnel, like NetBox above. The tunnel encrypts the traffic.

**Option 1, VS Code** (if you use VS Code Remote-SSH to the VM):

1. In the VS Code window connected to the VM, open the **Ports** tab (next to Terminal).
2. Click **Forward a Port** and type `8200`.
3. VS Code shows a local address such as `localhost:8200`. In your browser, open
   **http://localhost:8200/ui** (use the port VS Code shows).

**Option 2, a terminal on your laptop** (PowerShell or Windows Terminal, **not** a terminal
that is already on the VM):

```powershell
ssh -L 18200:127.0.0.1:8200 <your-user>@<vm-ip>
```

- **Purpose:** forwards port 18200 on your laptop to OpenBao on the VM. Keep the window open.
  Then open **http://localhost:18200/ui**.

**Check the tunnel first:** `http://localhost:<port>/v1/sys/health` shows a line of text with
`"sealed":false`. If that works, the tunnel is fine.

**Sign in:** choose method **Token**. For a first look, an administrator can use the root token,
on the VM:

```bash
sudo jq -r .root_token /etc/gai/openbao-init.json
```

- The root token can do **everything** in OpenBao. Copy it straight into the sign-in box; never
  save it in a file, send it by email or chat, or paste it into an AI assistant. Sign out when
  you are done. (Personal, time-limited tokens are planned, so the root token will not be needed.)
- Where things are: **Secrets** → `secret/` → `gai/` (`creds/` holds device credentials);
  **Policies** (for example `gai-jobs-read`, what the scheduled jobs may read).

**If it fails**

| You see | It means | Do this |
| --- | --- | --- |
| `bind [127.0.0.1]:…: Permission denied` | The `ssh -L` command ran **on the VM** (a VS Code terminal on the VM is on the VM), or your laptop's security software blocks port forwarding | Run it in a terminal on your laptop, or use Option 1 |
| `404 Not Found` on `/ui` | The web page is switched off in the running OpenBao (installs before 2026-10-29) | On the VM: `sudo gaictl restart openbao` |
| `"sealed":true` | OpenBao is locked after a reboot | On the VM: `sudo gaictl unseal` |
| The page does not load at all | The tunnel window was closed | Open the tunnel again |

### D4. Reboot test

```bash
sudo reboot
```

Reconnect after a minute, wait another 2 to 3 minutes for services to start, then run:

```bash
sudo gaictl doctor
```

- **Purpose:** proves GAI comes back by itself after a reboot.

---

## Part E: Updating to a new release

When a new release is announced:

```bash
cd /opt/gai
sudo git pull
sudo ./install.sh --upgrade
```

- **Purpose:** `git pull` downloads the updated GAI code, and `sudo ./install.sh --upgrade` upgrades the running stack safely without deleting data volumes, `devices.toml`, or `jobs.env`.
- **What `install.sh --upgrade` now does (in order):**
  1. Ensures OpenBao is unsealed and generates any newly added secrets into OpenBao and `/run/gai/stack.env`.
  2. **Pre-upgrade encrypted backup:** if `GAI_BACKUP_AGE_RECIPIENT` is set in `/etc/gai/gai.env`, runs `gai_backup_run` automatically before touching databases or services. If `GAI_BACKUP_AGE_RECIPIENT` is **not** set, prints `[WARN] Skipping pre-upgrade backup: GAI_BACKUP_AGE_RECIPIENT is not set in /etc/gai/gai.env.` and continues cleanly.
  3. **Upgrades PostgreSQL once (~1 minute downtime on WAL setup):** on the first upgrade from an older Postgres image without `pgBackRest`, builds `gai-postgres:local` and restarts Postgres cleanly (keeping the exact same `postgres-data` volume and Postgres 16 major version — no `initdb`) to turn on `wal_level=replica` and 15-minute `archive_mode=on`. Expect about 1 minute of database downtime during that single restart before pre-upgrade backup runs.
  4. **Builds GAI's images and pulls upstream images:** builds `gai-postgres`, `gai-tools`, `gai-api`, `gai-worker`, and `gai-caddy` locally (`--ignore-buildable` skips pulling those names from Docker Hub), pulls any updated pinned upstream images, creates/preserves `/var/lib/gai-jobs/uploads` (`2770` shared between `api` and `worker`) and `/var/lib/gai-jobs/output`, runs Alembic + Temporal migrations, updates systemd timers, and finishes with `gaictl doctor`.
  5. **Clears placeholder devices:** if `/etc/gai-jobs/devices.toml` is still the untouched example (the two placeholder firewalls `192.0.2.10` and `192.0.2.20` that made the NetBox sync fail every 30 minutes), it is replaced with an empty list and the upgrade prints `[ OK ] Removed the placeholder example devices from /etc/gai-jobs/devices.toml ...`. A list you have edited is never changed. Add your devices as in [07 – Process FCRs automatically](07-process-fcrs-automatically.md), A1.
- **Expected:** ends with `[ OK ] All checks passed` and `[ OK ] Upgrade complete`.
- **If it fails:** inspect `/var/log/gai/install-*.log` or run `sudo gaictl doctor` and `sudo gaictl support-bundle`.

### Check the Caddy version after an upgrade

Upstream `caddy:2.11.9-alpine` shipped a `/usr/bin/caddy` binary compiled with older Go libraries that contained fixed security flaws. To remove those flaws without changing Caddy's configuration or features, GAI compiles Caddy `v2.11.9` from source during the Docker build (`deploy/caddy/Dockerfile`) using the patched Go image and Go module versions pinned in `deploy/versions.env`.

After an upgrade or fresh install, verify the running Caddy container:

```bash
sudo docker exec gai-caddy-1 caddy version
```

- **Purpose:** confirms the running Caddy container is using the GAI-compiled `v2.11.9` binary.
- **Expected output:** `v2.11.9` followed by its hash (for example `v2.11.9 h1:...`).
- **If it fails** (different version printed, or `gai-caddy-1` is not running): run `sudo ./install.sh --upgrade` to rebuild `gai-caddy:local` and restart Caddy, or check `sudo gaictl logs caddy` for startup errors.

**Upgrading to the portal stack (WP-10 T1) from an older release.** NetBox now listens only on
the VM itself (`127.0.0.1:8000`); from your laptop you open it at `https://netbox.<domain>`. If
your `jobs.env` still sends the jobs to the old LAN address (`NETBOX_URL=http://<vm-ip>:8000`),
the upgrade changes that line to `http://127.0.0.1:8000` and prints:

```
[WARN] jobs.env: NETBOX_URL changed from http://<vm-ip>:8000 to http://127.0.0.1:8000 (NetBox now listens on loopback only).
```

- **Purpose:** without the change the NetBox sync job couldn't reach NetBox after the upgrade.
- **What to do:** nothing; the warning is a record of the change. Any other `NETBOX_URL` (for
  example an HTTPS name) is left as it is.
- **If the NetBox sync job still fails** (`journalctl -u gai-netbox-sync -n 20` shows
  `NetBox update failed`): check the line with `sudo grep NETBOX_URL /etc/gai-jobs/jobs.env`.
  It should be `NETBOX_URL=http://127.0.0.1:8000`. Edit it with `sudo nano /etc/gai-jobs/jobs.env`.

---

## Troubleshooting

When something fails:

1. Read the `[FAIL]` line. It usually says what to do.
2. Run `sudo gaictl doctor` to see which part is broken.
3. Run `sudo gaictl support-bundle` and attach the `.tgz` file it names in the chat.
   Secrets are removed automatically. To get it onto your laptop, copy it to your home
   folder on the VM first:
   ```bash
   sudo cp /var/lib/gai/support-bundle-*.tgz ~ && sudo chown $USER ~/support-bundle-*.tgz
   ```
   Then, on your laptop: `scp <your-user>@<vm-ip>:~/support-bundle-*.tgz .`

### Upgrade stops with "Is a directory" under /run/gai

- **What it means:** the VM restarted, which empties `/run/gai`. Docker restarted a container before GAI
  wrote its small settings files back, and Docker made an empty folder where a file belongs (for
  example `/run/gai/tls-mode.caddy`). The portal web server (`gai-caddy-1`) then stops with exit code 127.
- **What to do:** run `sudo ./install.sh --upgrade` again. Since the 2026-12-01 fix the installer removes
  these empty folders by itself and prints a `[WARN] Removed an empty directory Docker made at ...` line
  for each one. That warning is expected and harmless. It only removes empty folders, never one with
  files in it.
- **On an older version of the installer**, remove them by hand, one line at a time, then upgrade again
  (a "No such file or directory" or "Not a directory" answer just means that one was fine):
  ```bash
  sudo docker rm -f gai-caddy-1
  sudo rmdir /run/gai/tls-mode.caddy
  sudo rmdir /run/gai/portal-config.json
  sudo rmdir /run/gai/alertmanager.yml
  sudo rmdir /run/gai/bao-worker.token
  sudo rmdir /run/gai/bao-api-secret-write.token
  sudo ./install.sh --upgrade
  ```

### Upgrade stops with "pull access denied for gai-worker"

- **What it means:** a service that reuses the locally built worker image (`gai-recorder`) was asked to
  download it from the internet, where it does not exist. Fixed on 2026-12-01 (`pull_policy: never`).
- **What to do:** update the code (`git pull`) and run `sudo ./install.sh --upgrade` again. Expected
  output: the upgrade continues past "Pulling" and builds `gai-worker:local` itself.

### Upgrade stops right after "Synchronizing Keycloak realm 'gai'"

- **What it means:** Keycloak reads its settings file (`deploy/keycloak/gai-realm.json`) only when the
  realm is first created. A sign-in client added in a later release (for example `gai-grafana`) was
  missing from a realm made by an older install, and the upgrade stopped looking for it.
- **What to do:** update the code (`git pull`) and run `sudo ./install.sh --upgrade` again. Since the
  2026-12-01 fix the installer creates any missing client and prints
  `[ OK ] Created missing Keycloak client 'gai-grafana' ...`. Existing clients and users are not changed
  apart from the usual sync.

### Upgrade stops with "loki not healthy after 60s"

- **What it means:** Loki (the log store) was probably fine. Its image has no tool for Docker's health
  check, so Docker could never mark it healthy, and the old installer waited only 60 seconds. Loki can
  take about 90 seconds on its first start.
- **What to do:** update the code (`git pull`) and run `sudo ./install.sh --upgrade` again. Since the
  2026-12-01 fix the installer asks Loki directly whether it is ready (for up to 3 minutes) instead.
  `docker ps` no longer shows "(healthy)" next to `gai-loki-1`; that is expected, and `gaictl doctor`
  shows `loki running` and `Loki ready (/ready)` instead. To check Loki by hand:
  ```bash
  sudo docker exec gai-grafana-1 wget -q -O - http://loki:3100/ready
  ```
  Expected output: `ready`. If it prints `503 Service Unavailable` for more than 3 minutes, run
  `sudo gaictl logs loki` and send the last lines.

### "Invalid username or password" for gai-admin

- **What it means:** the `gai-admin` password stored by GAI (`sudo gaictl secret GAI_ADMIN_PASSWORD`) is
  only its first password. If it was changed at a sign-in, the stored one no longer works. After 5 wrong
  tries Keycloak also locks the account for up to 15 minutes and keeps showing the same message.
- **What to do:** run `sudo gaictl user-reset gai-admin`. It clears the lock, re-enables the account if
  needed, and prints a one-time password. Expected output includes `Was locked out: true|false (lock
  cleared)`, `Password check: OK (Keycloak accepts the one-time password below)` and
  `One-time password: ...`. Sign in in a private browser window (so the browser does not fill in an old
  password), paste the one-time password, then choose a new password. The one-time password has no
  look-alike characters (no I, l, O, o, 0 or 1), so it can also be typed.
- **If the password check says OK but sign-in still fails:** the password reaching Keycloak is not the
  one printed. Type it by hand instead of pasting (some terminals add a space or line break when you
  copy), and make sure the username is exactly `gai-admin`. Do not retry more than 4 times: run
  `sudo gaictl user-reset gai-admin` again first, because 5 wrong tries lock the account again.
- **If you installed GAI before December 2026:** the Keycloak sign-in steps made by that install refused
  every account without a second factor (an authenticator app or security key) with this same message,
  even with the right password. `sudo ./install.sh --upgrade` and `sudo gaictl user-reset <user>` both
  repair it, and doing it again changes nothing. To check it worked: `sudo gaictl user-reset gai-admin`,
  then sign in; you should see Keycloak's "Update password" page instead of the error.
- **If it stops with "Keycloak refuses the password it was just given":** Keycloak itself is not
  storing passwords. Run `sudo gaictl logs keycloak` and send the last 50 lines to the GAI team.

### Clone hangs or times out

The network blocks SSH to GitHub. Use a read-only token over HTTPS instead:

1. In GitHub, go to **Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token**.
2. **Repository access:** only `GNOC_AI`. **Permissions → Contents:** `Read-only`. Set an
   expiry date.
3. Copy the token, which is shown only once.
4. On the VM, run
   `sudo git clone https://github.com/hafizumarfarooq88/GNOC_AI.git /opt/gai`.
   - **Username:** `hafizumarfarooq88`
   - **Password:** paste the token. Nothing appears while you paste.

### "Run as root (sudo)"

You forgot `sudo` at the start of the command. Run it again with `sudo`.

### "User gai cannot read /…"

The scheduled FCR jobs run as `GAI_JOBS_USER` (default `gai`), and that user can't open the GAI
folder, usually because GAI was cloned into a home folder. Either clone it to `/opt/gai` (B5),
or set `GAI_JOBS_USER=<your user name>` in `gai.env` and run the installer again.

### "Installing the Python packages failed"

The installer downloads the scripts' Python packages from pypi.org. Check the VM reaches the
internet (`curl -sI https://pypi.org | head -1` should print `HTTP/2 200`). Behind a proxy, set
`export https_proxy=http://<proxy>:<port>` and run `sudo -E ./install.sh --upgrade`.

### "Ubuntu 24.04 required"

The VM runs a different Ubuntu version. Reinstall it with Ubuntu Server 24.04 LTS.

### "Need at least … RAM / vCPU / disk"

Shut down the VM, raise the resources in the hypervisor, start it, and run the installer
again.

### Installer stopped part-way

Fix the reported problem and run `sudo ./install.sh --config gai.env` again. It repairs
and continues; it never deletes data.

### NetBox not healthy right after install

Its first start runs database setup and can take up to 15 minutes on a 4 vCPU VM. Wait,
then run `sudo gaictl doctor` again. If it still fails: `sudo gaictl logs netbox`.

If the log repeats `Waiting on DB...` and the installer stops with
`container gai-netbox-1 is unhealthy`, the NetBox secret key is probably too short
(installers before 2026-10-16 generated 40 characters; NetBox needs at least 50). Pull the
latest code and run `sudo ./install.sh --config gai.env` again: it replaces the short key and
prints `Regenerated NETBOX_SECRET_KEY`.

### "OpenBao: SEALED"

This only happens if `/etc/gai/openbao-init.json` was removed (manual-unseal mode). After a
reboot, the auto-start service then stops with "OpenBao is sealed". From your backup copy of
the file:

1. Run `sudo gaictl unseal`. Paste the **unseal key** (`unseal_keys_b64`), then the **root
   token** (`root_token`). Nothing appears while you paste.
2. Run `sudo gaictl start` and paste the root token again.

`sudo gaictl secret <NAME>` also asks for the root token in this mode.

### "OpenBao is still sealed" or "OpenBao did not start" during install

Installers from before 2026-10-16 had three OpenBao bugs: a duplicated server command,
the `file` storage backend (removed from OpenBao; GAI now uses Raft), and a seal check
that always reported "sealed". Pull the latest code (`git pull`) and run
`sudo ./install.sh --config gai.env` again.

If the VM had a working install on the old `file` storage, its secrets are not carried over:
the installer starts a new, empty Raft vault, writes a new `/etc/gai/openbao-init.json` and
generates new passwords. Databases and NetBox data created with the old passwords then don't
match. Check with `sudo docker volume ls | grep gai_`:

- Only `gai_openbao-data`: nothing else was ever created. Re-running the installer is enough.
- Other `gai_` volumes too, and NetBox or the database fail after the re-run: start clean with
  `sudo ./install.sh --uninstall --purge`, then install again.
  **`--purge` deletes all GAI data**, so ask first on anything but a lab.

---

## Glossary

| Term | Meaning |
| --- | --- |
| **SSH** | Encrypted remote login to the VM. `ssh` connects; `scp` copies files over the same connection |
| **sudo / root** | Root is the administrator account. `sudo` runs a single command as root |
| **apt** | Ubuntu's package manager. It installs and updates software from Ubuntu's servers |
| **Docker** | Runs each service (database, NetBox, …) in its own isolated **container**, built from an **image** (like booting a device from a firmware file) |
| **Docker Compose** | Describes all GAI containers and how they connect, in one file (`deploy/compose/docker-compose.yml`) |
| **Volume** | Where a container keeps its data. Data survives restarts and upgrades; only `--uninstall --purge` deletes it |
| **OpenBao** | The secrets vault. It holds every password; "sealed" means locked |
| **NetBox** | IPAM and inventory: subnets, devices, interfaces, VLANs |
| **Batfish** | Analyzes ASA configs offline: is traffic allowed, which rule matches |
| **ufw** | Ubuntu's built-in firewall on the VM |
| **gaictl** | GAI's own command for status, health, logs and restarts |
