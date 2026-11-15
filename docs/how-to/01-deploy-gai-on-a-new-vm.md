# How to deploy GAI on a new VM

Follow this from top to bottom on a fresh VM, with no prior Linux or Docker knowledge
needed. Every command is explained. Copy commands one block at a time. Lines starting
with `#` are comments and don't need to be typed.

| | |
| --- | --- |
| **Applies to** | GAI foundation release (build step 1) |
| **Time needed** | About 45 minutes, most of it waiting for downloads |
| **You need** | VM console or SSH access, a GitHub login to the GNOC_AI repo, internet access from the VM |
| **Last updated** | 2026-10-21 |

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

### C1. Create your settings file

```bash
sudo cp gai.env.example gai.env
sudo nano gai.env
```

- **Purpose:** copies the example settings, then opens them in `nano`, a simple text
  editor.
- **Using nano:** move with the arrow keys and type to edit. To save, press **Ctrl+O**, then
  **Enter**. To exit, press **Ctrl+X**.

What to set:

| Setting | What it means | Lab value |
| --- | --- | --- |
| `GAI_BIND_ADDR` | `127.0.0.1` makes Caddy (Portal, Auth, NetBox HTTPS) reachable only through an SSH tunnel (safest). The VM's own LAN address (for example `10.0.0.253`, see `hostname -I`) or `0.0.0.0` exposes HTTPS (`80`/`443`) on the LAN via Caddy | `127.0.0.1` to start, or the VM's LAN address |
| `NETBOX_PORT` | Loopback port for NetBox (`127.0.0.1`) | `8000` |
| `GAI_DOMAIN` | Base domain for `portal.<domain>`, `auth.<domain>`, `api.<domain>`, `netbox.<domain>` (use `.internal`, not `.local`) | `gai.internal` |
| `GAI_TLS_MODE` | `internal` (Caddy's built-in root CA), `acme`, or `custom` | `internal` |
| `GAI_PORTAL_MFA` | `optional` (lab default; final approvers still require TOTP) or `required` (production gate) | `optional` |
| `BATFISH_HEAP` | Memory for Batfish | `6g` with 32 GB RAM, `3g` with 16 GB |
| `GAI_REACH_CHECK` | Firewall `ip:port` pairs the installer test-connects to (warnings only) | Your lab FMC `:443` and ASA `:22` |
| `GAI_JOBS_USER` | The user the scheduled FCR jobs run as. `gai` is created for you. It must be able to read the GAI folder: keep `gai` when GAI is in `/opt/gai`; if GAI is in your home folder (some lab VMs), put your own user name | `gai` |

`gai.env` holds no passwords. GAI generates them during install and stores them in
OpenBao.

### C2. Run the installer

```bash
sudo ./install.sh --config gai.env
```

- **Purpose:** installs and starts everything. It runs these stages, printing
  `[ OK ]` after each:
  1. **Preflight:** checks Ubuntu version, CPU, RAM, disk, DNS, clock and firewall
     reachability.
  2. **Base packages and Docker:** installs Docker from Docker's official repository,
     adds the installer user to the `docker` group, and turns on the Ubuntu firewall (`ufw`),
     allowing SSH (and TCP `80`/`443` for Caddy when `GAI_BIND_ADDR` is not `127.0.0.1`).
  3. **OpenBao (secrets):** starts the vault with Raft integrated storage under a bootstrap
     environment, initializes and unseals it, generates every internal password and client secret
     into it, and renders `/run/gai/stack.env` and `/run/gai/tls-mode.caddy` with live secrets.
  4. **Databases & schemas:** starts PostgreSQL and Valkey, creates the `gai`, `netbox`,
     `keycloak`, `temporal`, and `temporal_visibility` databases, builds `gai-tools`, runs
     Alembic migrations for `gai`, and runs `temporal-sql-tool` for Temporal's Postgres schemas.
  5. **Services:** starts NetBox and Batfish, then OPA (policy engine with API authorization),
     Temporal (and registers namespace `gai`) + Temporal UI (`127.0.0.1:8088`), Keycloak (imports
     realm `gai`, creates `gai-ctl-admin`, break-glass `gai-admin`, `gai-doctor-probe`, and syncs
     groups/MFA rules), and Caddy (HTTPS reverse proxy; exports its internal root CA to
     `/etc/gai/caddy-root.crt`). NetBox's first start runs its migrations: about 5 minutes on 8
     vCPU, up to 15 on 4 vCPU.
  6. **`gaictl` and auto-start:** installs the `gaictl` command and a service that starts
     GAI after every reboot.
  7. **Scheduled FCR jobs:** creates the `gai` user and group (and adds you to the group),
     a Python environment for GAI's scripts in `/var/lib/gai-jobs/venv`, the FCR inbox
     `/var/lib/gai-jobs/input/fcr`, and the settings folder `/etc/gai-jobs` with
     `devices.toml` (your devices) and `jobs.env` (their credentials, root only). Both are
     created once and never overwritten. It then turns on two timers: the inbox every minute
     and the NetBox sync every 30 minutes. They do nothing useful until you fill in the two
     files: how-to 07, Part A.
  8. **Health check:** runs `gaictl doctor`.
- It ends with **"GAI foundation is installed."** and a summary.
- Total time is usually 15 to 30 minutes, mostly downloading images. Don't close the SSH
  window. If the connection drops, reconnect and run the same command again; it picks up
  safely.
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
- Expect: `OpenBao: unsealed`, and `running`/`healthy` for `openbao`, `postgres`, `valkey`,
  `netbox`, `netbox-worker`, `batfish`, `opa`, `temporal`, `temporal-ui`, `keycloak`, and `caddy`.

### D2. Health check

```bash
sudo gaictl doctor
```

- **Purpose:** runs every health check and prints `[ OK ]` or `FAILED` for each.
- Expect: `All checks passed`.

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

### D3. Resolve portal hostnames, trust the internal CA, and open NetBox / Portal

NetBox and the new portal services sit behind Caddy HTTPS (`https://portal.<domain>`,
`https://auth.<domain>`, `https://api.<domain>`, `https://netbox.<domain>`). Their raw internal
ports stay on `127.0.0.1` on the VM.

#### 1. Make your laptop resolve the `.internal` hostnames

- **In production / shared lab:** create corporate DNS `A` records pointing `portal.gai.internal`,
  `auth.gai.internal`, `api.gai.internal`, and `netbox.gai.internal` at the VM's LAN IP.
- **Quick test on an engineer's Windows PC:** run Notepad **as Administrator**, open
  `C:\Windows\System32\drivers\etc\hosts`, and add one line (use the VM's LAN IP):

  ```text
  <vm-ip>  portal.gai.internal auth.gai.internal api.gai.internal netbox.gai.internal
  ```

  *(On Linux or macOS, add that same line to `/etc/hosts`.)*

#### 2. Trust `/etc/gai/caddy-root.crt` (when `GAI_TLS_MODE=internal`)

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
- **On Linux (Ubuntu):** copy `caddy-root.crt` to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`. On macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain caddy-root.crt`.

#### 3. Open NetBox (and the Portal placeholder)

- **Via HTTPS (with `GAI_BIND_ADDR` set to your VM's LAN IP or `0.0.0.0`):** open
  **https://netbox.gai.internal** (and **https://portal.gai.internal** for the placeholder).
- **Via SSH tunnel (with `GAI_BIND_ADDR=127.0.0.1`):**

On the VM, get the NetBox admin password (and break-glass portal `gai-admin` password):

```bash
sudo gaictl secret NETBOX_ADMIN_PASSWORD
sudo gaictl secret GAI_ADMIN_PASSWORD
```

On your **laptop**, in PowerShell:

```powershell
ssh -L 8000:127.0.0.1:8000 <your-user>@<vm-ip>
```

- **Purpose:** opens a normal SSH session and also forwards port 8000 on your laptop to
  NetBox on the VM. Keep this window open while you use NetBox.

In your browser, go to **http://localhost:8000** (or **https://netbox.gai.internal** directly) and
log in as `admin` with the password from above.

*(For managing portal users, MFA, and AD LDAPS tests, see [08 – Operate the GAI portal](08-operate-the-portal.md).)*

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

- `git pull` downloads the new code.
- `--upgrade` takes a backup first, then applies database changes, updates the
  containers, updates the scripts' Python packages and the FCR job timers, and runs the health
  check. Your `devices.toml` and `jobs.env` are kept as they are, with one exception below.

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
