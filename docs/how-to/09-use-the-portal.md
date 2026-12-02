# Use the GAI Portal

This guide shows how to use the GAI web portal (`https://portal.<domain>`) task by task, in plain
words, with no prior Linux or Docker knowledge needed.

| | |
| --- | --- |
| **For** | Engineers (`gai-engineer`), approvers (`gai-senior`, `gai-principal`, `gai-hod`), change managers (`gai-change-manager`), auditors (`gai-auditor`), and portal admins (`gai-admin`) |
| **Who does not sign in** | **Requesters do not sign in during Release 1.** Business approval happens by email first, and an engineer uploads the approved Word FCR and approval emails (or drops the Word FCR in the inbox folder). |
| **Changes firewalls** | **No. No portal action changes a firewall in Release 1.** Every action in the portal is read-only on firewalls: it reads configurations, checks flows against them, updates NetBox, and prepares CLI commands that an engineer reviews and applies outside the portal. |
| **Before you start** | Your portal admin has created your account (`sudo gaictl user-add ...`) and sent you your username and one-time password, and your browser trusts GAI's HTTPS certificate (see [01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md)). |
| **Last updated** | 2026-12-01 |

---

## 1. Sign in

![GAI Portal sign-in card](img/09/01-sign-in.png)

1. Open `https://portal.<domain>` in your browser (for example `https://portal.gai.internal`).
2. Click **Sign in with Keycloak**. Your browser redirects to GAI's Keycloak login page
   (`https://auth.<domain>/realms/gai/...`).
3. Enter your **Username** and **Password**, then click **Sign In**.

### First sign-in and two-factor authentication (MFA)

- **Change temporary password (`UPDATE_PASSWORD`):** On your very first sign-in (or after an admin
  password reset), Keycloak asks you to set a permanent password. By GAI's realm policy it must be
  at least **12 characters** long and include at least 1 uppercase letter, 1 lowercase letter, 1
  digit, and 1 special character, must not be your username, and cannot reuse your last 5 passwords.
- **Set up your authenticator app (`CONFIGURE_TOTP`):** Two-factor authentication (6-digit code
  every 30 seconds) is **always mandatory** for approvers (`Senior`, `Principal`, `HOD`) and
  `Admin`, and mandatory for every user when `GAI_PORTAL_MFA=required` is enabled in production.
  When prompted, scan the QR code with an authenticator app (Google Authenticator, Microsoft
  Authenticator, or similar), enter the 6-digit code, give your device a label, and submit.
- **On later sign-ins:** After entering your username and password, enter the current 6-digit code
  from your authenticator app when asked.
- **Step-up MFA confirmation:** Sensitive admin changes (such as saving a Jira API token or enabling
  Jira Cloud under **External Integrations**) ask for a fresh MFA confirmation if your last MFA
  login was more than 5 minutes ago.
- **Session and sign-out:** Your access token stays in browser memory only (never `localStorage`) and
  refreshes silently while you keep working. To sign out cleanly, click your username in the top
  right and choose **Sign out** — this ends both your portal session and your Keycloak SSO session.

### Troubleshooting sign-in errors

| What you see | What it means | What to do |
| --- | --- | --- |
| **`Invalid username or password`** | Either the username or password is wrong, your one-time password was already changed at an earlier sign-in, or **5 wrong attempts** locked your account for up to **15 minutes** (Keycloak keeps showing the same message during a lockout). | Check Caps Lock and your username spelling. If pasting a one-time password, make sure there is no extra space or line break at the end (or type it by hand). Do not keep guessing past 4 tries — wait 15 minutes, or ask an admin to run `sudo gaictl user-reset <username>` (which clears the lock and prints a fresh one-time password). If your account is federated with Active Directory, reset your password in AD. |
| **`Failed to fetch`** (or **`Unable to reach the GAI API`** / **`Authentication initialization failed`**) | Your browser reached the portal page, but a background HTTPS request to `auth.<domain>` (Keycloak) or `api.<domain>` (GAI API) failed. Most often, your laptop does not trust GAI's internal root CA yet (if you clicked past a browser certificate warning on `portal.<domain>`, background `fetch()` calls to `auth.` and `api.` are still blocked). It can also happen if DNS/`hosts` is missing `auth.` or `api.`, or if the VM/API/Keycloak service is down. | 1. If using `GAI_TLS_MODE=internal`, install `/etc/gai/caddy-root.crt` into your laptop's Trusted Root store (how-to 01, D3).<br>2. Confirm `portal.<domain>`, `auth.<domain>`, and `api.<domain>` all resolve to the GAI VM.<br>3. Ask an admin to run `sudo gaictl status` and `sudo gaictl doctor` on the VM, then click **Retry**. |
| **`Access denied` (`403`)** after sign-in | Your Keycloak account signed in, but it does not belong to any `gai-*` role group (ungrouped accounts get zero portal permissions). | Ask a portal admin to check `sudo gaictl user-list` and assign your account to the right role group. |

---

## 2. The home dashboard

After signing in, you land on the **Home** dashboard (`/`). The top bar shows your environment badge
(`LAB` or `PROD`), navigation menus permitted for your role, a quick command palette (**Search** or
`Ctrl+K`), light/dark mode toggle, keyboard shortcuts (`?`), and your username + role badge. Clicking
**System status** opens `/about` with the portal version and live readiness for Database, Keycloak,
and Temporal.

![Home dashboard showing five KPI tiles, Recent Activity, and My FCRs](img/09/02-home-dashboard.png)

### What each tile means

The tiles and **Recent activity** are the same for everyone and can be up to 15 seconds old (the
server reuses them briefly so the page stays fast with many users). **My FCRs** is always current.

| Tile | What it shows | Clicking it opens |
| --- | --- | --- |
| **FCRs this week** (and **open now**) | Number of FCRs received since Monday `00:00` in the server's time zone (named on the tile), plus the count of FCRs currently open (everything except `Implemented`, `Rejected`, `Cancelled`, rolled back, and `No change`). An FCR whose analysis **failed** still counts as open, because someone must act on it, although the queue shows it as `Failed / Rolled back`. | **FCRs this week** opens the FCR queue filtered from Monday (`?date_from=...`); **open now** opens the queue filtered to open FCRs (`?open=true`). |
| **Already allowed** | Percentage of analysed FCRs over the last 30 days whose traffic was already allowed (`numerator of denominator` analysed FCRs). Shows `—` when `0 of 0`. | The FCR queue filtered to `No change` (`no_change_needed`) over the last 30 days. |
| **Median time to plan** | Median elapsed time from FCR intake to the first generated firewall plan over the last 30 days. Shows `—` until at least one FCR has a plan. | The FCR queue filtered to the last 30 days. |
| **Runs failed (24 h)** | Number of execution runs (`fcr_inbox`, `fcr_device`, `netbox_sync`, or `script`) that ended with status `failed` in the last 24 hours, with a status badge (`OK` when `0`, `Failed` when `> 0`). | The Runs list filtered to failed runs (`/runs?status=failed`). |
| **Next NetBox sync** | Expected time of the next scheduled 30-minute NetBox sync (`Running now` while active, or `Not yet` before the first timer sync completes), plus when the last scheduled sync finished. | The **Firewalls** list (`/firewalls`). |

### Activity panels

- **Recent Activity:** Lists the newest 20 execution runs and FCR status updates together, newest
  first. Any active run shows a pulsing **Live** badge and links straight to **Open run console**;
  FCR entries link to **Open FCR**. Click **View all runs** to open `/runs`.
- **My FCRs:** Lists up to 20 recent FCRs that you uploaded, requested, approved, or ran a job on.
  If a run is currently active on one of your FCRs, a **Live run** link takes you straight to its
  console. Click **View FCR queue** to open `/changes`.

---

## 3. Find an FCR

Open **Changes → FCRs** in the top navigation bar (or press `Ctrl+K` and choose **FCRs**) to open
the unified FCR queue (`/changes`).

![FCR queue with filters, search, saved views, and AG Grid](img/09/03-fcr-queue.png)

Every FCR uses the exact same layout and columns regardless of how it entered GAI (**Word upload**,
**Inbox**, or **Jira**):

- **Search by SD ticket, GCR, or GNOC CR (Quick search):** Type an **SD ticket** (e.g. `SD-10002`),
  **GCR** (`GCR-01234`), **GNOC CR** (`GNOC-CR-01234`), FCR number, Jira key, IP address, firewall
  name, rule name, or requester into **Quick search** and click **Search** (or press Enter). Clear
  the box to return to the full page.
- **Filters, sort, and page size:**
  - **Filter by source:** `All sources`, `Word upload`, `Inbox`, or `Jira`.
  - **Filter by status:** `All statuses`, `Uploaded`, `GAI analysis`, `In review`, `No change`, or
    `Implemented`. (When you arrive from a dashboard tile, active filter pills such as **Open FCRs
    only ×** or **Since YYYY-MM-DD ×** appear below the dropdowns; click `×` to clear them.)
  - **Firewall** and **Requester:** narrow down to one firewall hostname or requester name/email.
  - **Sort order** and **Page size (max 200):** choose `25`, `50`, `100`, or `200` rows per page and
    use **Previous** / **Next** at the bottom.
- **Total count wording:** Filtered views show an exact count (e.g. `Total: 3`), or `10,000+` if more
  than 10,000 rows match. Large unfiltered tables show a fast estimate such as `about 100,000`.
- **Running indicator:** Any FCR with an active job shows a pulsing **Running** pill right next to
  its FCR number — click it to jump straight into the live run console.
- **Saved views & CSV export:** Enter a name under **Save current filters as view...** and click
  **Save current view** to save your filter preset in your browser's `IndexedDB` (scoped to your
  signed-in username on that browser). Click **Export CSV** to download `gai-fcrs.csv` for the rows
  currently displayed.

---

## 4. Read an FCR page

Click any FCR number in the queue (or from **My FCRs** / **Recent Activity**) to open its FCR page
(`/changes/<id>`).

![FCR page showing header, network path diagram, and flows with expanded packet-tracer](img/09/04-fcr-page-flows.png)

### Header and references

The top card shows the FCR number, **Source** badge (`Word upload`, `Inbox`, or `Jira`), status badge,
summary, and reference grid (**SD Ticket**, **GCR**, **GNOC CR**, **Jira Key**, **Requester**,
**Rule owner**, clickable **Firewalls** links to `/firewalls/<id>`, **Business reason**, **Access
until** or `Permanent`, **Received (UTC)**, and **Notes**).

- For **Jira** FCRs, the header includes an external link button to open the Jira ticket directly.
- For **Word upload** and **Inbox** FCRs with stored attachments, the header includes a button to
  download the original `.docx` file (SHA-256 verified).
- **Re-run analysis** (engineers and approvers) and **Download all (.zip)** (all roles) also sit in
  the top-right corner of this card.

### Network Path and Flows & Verdicts

- **Network Path:** Shows source segment → firewall(s) → destination segment coloured by the
  aggregated verdict, with a plain-text **Path diagram legend** directly underneath.
- **Flows & Verdicts:** Lists every requested flow (`#`, `Source`, `Destination`, `Service`) and its
  per-firewall verdict:
  - `already allowed by <ACL> line n` — traffic is already permitted.
  - `denied by <ACL> line n: <rule>` — an explicit deny rule blocks this flow on purpose.
  - `needs a rule` — no rule permits it yet, so GAI prepared a permit rule.
  - Warning verdicts when a flow could not be decided cleanly: `not checked: the coverage check
    failed`, `partly allowed: needs a rule for the rest`, `allowed only under conditions: see the
    review`, `cannot be enforced on this firewall`, or `not checked yet`.
  - When a flow crosses more than one firewall, each firewall's verdict is shown on its own line and
    the most severe verdict decides the row colour.
- **Inspect packet-tracer:** Click **Packet-tracer** on any flow row to expand the exact ASA
  `packet-tracer` command, action/drop reason, and phase-by-phase output.

### Submitted files, deliverables, and timeline

![Per-Firewall Deliverables showing read-only Monaco configuration viewer and timeline](img/09/05-fcr-page-deliverables.png)

- **Submitted Files & Approval Emails:** Lists the uploaded `.docx` and each attached approval email
  with its extracted `From`, `Subject`, and `Date` headers and a **Download** button.
- **Per-Firewall Deliverables:** Switch between firewall tabs if the FCR crosses multiple firewalls:
  - Click **View configuration in Monaco** or **View rollback in Monaco** to open the read-only
    Cisco ASA syntax-highlighted viewer on demand (with a one-click **Copy** button).
  - Click **Download config / rollback / review / evidence** to download individual deliverables.
  - Every download is verified against its recorded SHA-256 hash. If the portal shows a **File
    verification error** alert (`changed since it was recorded`), the server refuses to send modified
    bytes — contact an administrator to inspect `gai.audit_log` and restore or re-run the FCR.
- **Timeline:** Shows every event in chronological order (intake, parsed intents, runs with **Open run
  console** links, steps, proposed plans, reviewer decisions, and closure).

---

## 5. Watch a run live

You reach the **Live Run Console** (`/runs/<run_id>`) automatically whenever you submit a Word FCR,
click **Re-run analysis**, click **Sync now**, or start **Check one flow**. You can also open any
active or historical run from **Home → Recent Activity**, the **Running** pill in the FCR queue, an
FCR's **Timeline**, or **System → Runs and logs** (`/runs` or `/system/runs`).

![Live Run Console showing Step Tracker and Streaming Log](img/09/07-live-run-console.png)

- **Step Tracker (left):** Lists every step (`waiting`, `running`, `ok`, `failed`, `partial`,
  `skipped`, or `cancelled`), the exact script command line, and a live **Elapsed** timer.
- **Streaming Log (right):** Prints new output lines within about 1 second as the job runs.
  - **Pause & resume scrolling:** Scroll up inside the log or click **Pause auto-scroll** (badge
    changes to **Paused**) to read older lines without losing your place while new lines buffer. Click
    **Jump to latest** to snap back to the bottom.
  - **Search & download:** Type in **Search inside received log lines...** and use the **Previous
    match** (`↑`) / **Next match** (`↓`) buttons to jump between matches. Click **Download log** to
    save a plain `.log` file.
- **Finished runs & reconnects:** Once a run completes, the **Run result** banner shows its final
  status (`ok`, `partial`, `failed`, or `cancelled`), summary, and total line count. If your network
  drops mid-run, the console reconnects automatically with `Last-Event-ID` and replays any missed
  lines without gaps or duplicates.
- **If you see `Stream limit reached (429)`:** Each user has a limit on simultaneous live console
  streams (`GAI_SSE_MAX_CONNECTIONS_PER_USER`, default `5`). Close another open console tab and
  click **Reconnect**.

---

## 6. Upload an approved FCR from Word

Engineers and approvers (`fcr.submit`) can upload a business-approved Word FCR directly in the
portal without copying files to the server.

Admin, change manager and auditor accounts can't upload. Instead of the button, the queue page shows
"Uploading FCRs needs an engineer account". If you are signed in as the break-glass `gai-admin`,
create yourself an engineer account (`sudo gaictl user-add <username> --role gai-engineer`, see
how-to 08 part B) and sign in with that.

1. Open **Changes → Upload FCR** (or click **Upload FCR** on the FCR queue page `/changes`).

![Upload Approved FCR intake form prefilled from a sample Word document](img/09/06-upload-fcr.png)

2. **Word FCR (.docx) \*:** Choose the `.docx` document (max **10 MB**). GAI checks it immediately
   and prefills **Business reason**, **Rule owner**, and **Access needed until** if the form
   contains them, and displays the detected FCR number, flow count, and requester.
3. **Service Desk ticket \*:** Enter the Jira Service Management key (format like `SD-1234`).
4. **GCR number \*** and **GNOC CR number \*:** Enter both change numbers. As you type **GNOC CR
   number**, GAI checks live for duplicates across Word uploads, Inbox FCRs, and Jira tickets — if
   a match exists, a **Duplicate GNOC CR** alert appears with an **Open existing FCR #\<id>** link
   and disables submission.
5. **Approval email subject \*** (max 500 characters) and **Approval emails (.msg, .eml, .pdf — 1 or
   more) \*:** Attach at least one proof-of-approval email from HOD and InfoSec (max **25 MB** per
   file). You can add multiple files and remove any with its trash button.
6. **Business reason \***, **Rule owner \***, **Access needed until** (pick a date strictly after
   today UTC, or check **Permanent access (no expiry date)**), and optional **Notes**.
7. Click **Submit and run analysis**. GAI stores the files safely under generated UUID names, records
   the intake, starts read-only analysis in the worker, and opens the **Live Run Console** for your
   new run.

### Upload refusal messages and what to do

| Refusal message | Why it was refused | What to do |
| --- | --- | --- |
| `File must be a Word .docx document.` / `File '<name>' must be a Word .docx file.` | The file does not end in `.docx` (for example a legacy `.doc` or PDF). | Open the FCR in Microsoft Word, choose **Save As → Word Document (.docx)**, and upload the `.docx` file. |
| `Word .docx '<name>' exceeds the 10 MB maximum upload size.` | The Word file is larger than 10 MB. | Remove large uncompressed images or embedded objects from the Word document so it is 10 MB or smaller. |
| `Word .docx '<name>' contains macros (...) and is refused.` | The `.docx` contains VBA macros (`vbaProject.bin`, `vbaData.xml`, or `/macros/`). | Save the document as a macro-free `.docx` (never rename a `.docm` to `.docx`). |
| `Word .docx contains external relationship (...) and is refused.` | The document links to an external template or remote file (`TargetMode="External"`). | Break or remove external template/image links in Word, save again, and re-upload. |
| `Word .docx '<name>' looks like an executable (...) and is refused.` / `File looks like an executable and is refused.` | The file begins with an executable header (`MZ`, `ELF`, Mach-O, or `#!`). | Upload a genuine Word `.docx` or email file, never a renamed program or script. |
| `File '<name>' is not a valid Word .docx archive` / `missing required Word .docx structure` / `invalid XML` / `contains forbidden XML entity declarations` / `uncompressed contents exceed safety limits` / `Word .docx '<name>' is empty.` | The `.docx` is empty, corrupted, not a real Office ZIP archive, or exceeds the 100 MB uncompressed zip-bomb guard. | Open and re-save the document cleanly in Microsoft Word and upload the new copy. |
| `Uploaded Word .docx contains no readable firewall flows table.` | No table with Source and Destination flow rows could be parsed from the `.docx`. | Make sure the `.docx` uses the standard FCR table with at least one valid flow row. |
| `Approval email '<name>' must be a .msg, .eml, or .pdf file.` / `exceeds the 25 MB maximum upload size.` / `missing %PDF- header` / `missing OLE2 header` / `does not look like an RFC 5322 .eml email message` / `contains binary NUL bytes` / `is empty` | The attachment is the wrong format, over 25 MB, empty, or does not match the magic bytes of `.msg`, `.eml`, or `.pdf`. | Save the approval email directly from Outlook as `.msg` / `.eml` or export/print it to `.pdf` (25 MB max per file). |
| `Service Desk ticket must match a format like SD-1234.` | The SD ticket does not match uppercase project letters, a hyphen, and digits. | Enter the exact Service Desk key, e.g. `SD-12345`. |
| `Approval email subject is required (max 500 characters).` / `GCR number and GNOC CR number are both required.` / `Attach at least one approval email (.msg, .eml, or .pdf).` / `Business reason and rule owner are both required.` | A required field marked `*` was left blank (or subject > 500 chars). | Fill in every required field and attach at least one approval email. |
| `Access needed until must be strictly after today (UTC), or select Permanent.` | The expiry date entered is today or in the past. | Pick a future date or tick **Permanent access (no expiry date)**. |
| `Duplicate GNOC CR` / `GNOC CR '<cr>' already exists as FCR #<id>.` | Another FCR (Word upload, Inbox, or Jira) already has this GNOC CR number. | Click **Open existing FCR #\<id>** to view it, and use **Re-run analysis** there instead of creating a duplicate. |
| `Request Entity Too Large` (`HTTP 413` from Caddy) | The combined upload request exceeded Caddy's 150 MB upload cap. | Trim or split oversized attachments and submit again. |

---

## 7. Re-run analysis

Open any FCR page (`/changes/<id>`) and click **Re-run analysis** in the top-right header
(available to `Engineer`, `Senior`, `Principal`, and `HOD`).

- GAI reads the **stored intake** (`gai.fcr_intents`) — so re-running works identically for Word
  uploads, Inbox FCRs, and Jira FCRs — runs the read-only analysis scripts in the worker, and opens
  the **Live Run Console**.
- Re-running refreshes flow verdicts and artifacts without rolling back any FCR that has already been
  approved or implemented.
- **If you see `Action refused: Cannot re-run analysis: <target> is busy (held by <user>, run <id>)`:**
  Another job currently holds the lock for that FCR or firewall. Wait for the active run to finish
  and click **Re-run analysis** again.

---

## 8. Check one flow

When you want to test one traffic flow against a firewall without creating an FCR:

1. Open **Devices → Firewalls** and click the firewall (`/firewalls/<id>`).
2. Under **Last NetBox Sync**, click **Check one flow** (available to `Engineer`, `Senior`,
   `Principal`, and `HOD`).
3. Fill in:
   - **Source IP / CIDR \*:** IPv4/IPv6 address, CIDR, or `any` (e.g. `192.0.2.10`).
   - **Destination IP / CIDR \*:** IPv4/IPv6 address, CIDR, or `any` (e.g. `198.51.100.20`).
   - **Service / port \*:** protocol and port or well-known name (e.g. `tcp/443`, `udp/53`, or `HTTPS`).
4. Click **Run flow check**. GAI runs `asa-fcr-coverage-check.py` read-only against that firewall's
   latest collected discovery snapshot (no firewall login or configuration change) and opens the
   **Live Run Console**.

- **If you see `No collected discovery file exists yet for '<name>'. Run Sync now first.`:** Click
  **Sync now** on the same firewall card first so a current discovery snapshot exists on disk.
- **If you see `Device '<name>' is busy (held by <user>, run <id>)`:** Another run holds the lock on
  that firewall; wait for it to finish and retry.
- **If you see `Invalid source/destination IP/network ...` or an invalid service error:** Enter a
  valid IP, CIDR, or `any`, and a port/service such as `tcp/443` or `HTTPS`.

---

## 9. Sync a firewall now

Normally the scheduled `gai-netbox-sync` timer updates NetBox from every firewall every 30 minutes.
To sync one firewall immediately after a change or when onboarding a device:

1. Open **Devices → Firewalls** and click the firewall (`/firewalls/<id>`).
2. Under **Last NetBox Sync**, click **Sync now** (available to `Engineer`, `Senior`, `Principal`,
   and `HOD`).
3. GAI triggers `netbox-devices-sync.py --device <name>` read-only through the worker, acquires the
   per-device lock, collects interfaces, routes, and configuration, updates NetBox IPAM, and opens
   the **Live Run Console**.

- **If you see `Device '<name>' is busy (held by <user>, run <id>)`:** Another sync, analysis, or
  flow check is already using that firewall. Click the run link or wait for it to complete, then
  retry.

---

## 10. The firewall page and Configuration Time Machine

Open **Devices → Firewalls** (`/firewalls`) to search and filter all managed firewalls by name, IP,
platform (`ASA` or `FTD`), or site, then click any firewall name to open `/firewalls/<id>`.

![Firewall page showing header, Last NetBox Sync, Sync now, Check one flow, and Interfaces & DMZs](img/09/08-firewall-page.png)

### Firewall details, NetBox DMZs, and recent FCRs

- **Header:** Shows device name, platform, enabled badge, role, management IP, site, manager (or
  `Standalone / Direct`), HA mode, and **Last Collected (UTC)**.
- **Last NetBox Sync:** Shows the status, timestamp, and summary of the most recent NetBox sync,
  with **Open sync run log**, **Sync now**, and **Check one flow**.
- **Interfaces & DMZs (NetBox):** Shows each interface `Name`, `Prefix`, `Class & Evidence` written
  by `netbox-ipam-sync.py` (for example `Server segment (DMZ)` with `strong: 4 host(s) in ARP`, or
  `not classified` when no classification comment is present), and `VLAN`. If NetBox is down, a
  clear **NetBox is unreachable** notice appears while the rest of the page stays usable.
- **Recent FCRs:** Lists recent FCRs involving this firewall, each linking to `/changes/<id>`.

### Configuration Time Machine

![Configuration Time Machine showing Monaco diff and FCR attribution links](img/09/09-time-machine.png)

- **Pick snapshots or pick dates:** Choose any two recorded snapshots in **Pick snapshots**, or click
  **Pick dates** to select two UTC dates (GAI automatically picks the latest snapshot taken on or
  before each date and names it beneath the picker). Click **Swap from/to** to reverse the diff.
- **Read-only Monaco diff:** Shows added and removed lines side by side (or inline on narrow screens),
  along with `+N added` and `-M removed` badges.
- **Changed Lines & FCR Attribution:** Added lines matching a GAI ACL remark or a `GAI_<FCR>_*`
  object/object-group name link directly to that FCR (`/changes/<id>`). Hand-written lines or
  remarks without a matching FCR show `Manual / not linked`.
- **If you see `Unable to diff snapshots` (`HTTP 413: Snapshot <id> is too large to diff`):** By
  default, the API refuses to diff snapshots larger than 5 MB (`GAI_API_SNAPSHOT_DIFF_MAX_BYTES`) so
  large files cannot exhaust memory. Ask an administrator to check the file under
  `/var/lib/gai/snapshots` or raise `GAI_API_SNAPSHOT_DIFF_MAX_BYTES` in `/etc/gai/gai.env` if a
  legitimate config exceeds 5 MB.

---

## 11. Download all evidence

On any FCR page (`/changes/<id>`), click **Download all (.zip)** in the top-right header (available
to every signed-in role with `fcr.read`).

- GAI streams `<FCR>-evidence.zip` directly from the API and records `file.downloaded` in the audit
  log.
- **What is inside the ZIP:**
  - `artifacts/` — every SHA-256 verified deliverable from the latest run (generated config, rollback,
    Markdown review, Word evidence report, discovery/check/trace JSONs, and step log).
  - `attachments/` — the uploaded Word FCR (`.docx`) and all attached approval emails (`.msg`, `.eml`,
    `.pdf`).
  - `references.txt` — FCR ID/number, source, Jira key, SD ticket, GCR number, GNOC CR number, email
    subject, rule owner, business reason, access until, notes, latest run ID, and extracted approval
    email headers (`From`, `Date`, `Subject`).
  - `manifest.json` — list of every file in the ZIP with its `path`, `kind`, `sha256` hash, byte
    `size`, `run`, and `created` timestamp.
- **If the ZIP download fails with `File verification error` (`HTTP 409`):** One of the files on disk
  changed since it was recorded. Contact an administrator to check `gai.audit_log` and restore the
  intact file from backup or re-run analysis.

---

## 12. Who may do what (Roles × Actions)

The table below comes directly from `ROLE_PERMISSIONS` in `gai/api/rbac.py`. All seven roles exist
in Keycloak realm `gai`; users without a role group receive zero permissions (`403`).

| Action / Capability (`gai/api/rbac.py` permission) | `gai-engineer` (Engineer) | `gai-senior` (Senior) | `gai-principal` (Principal) | `gai-hod` (HOD) | `gai-change-manager` (Change manager) | `gai-auditor` (Auditor) | `gai-admin` (Admin) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Mandatory TOTP MFA** | Optional* | **Always** | **Always** | **Always** | Optional* | Optional* | **Always** |
| **View Home dashboard, FCR queue, FCR page, Run consoles, Download evidence ZIP** (`portal.read`, `fcr.read`) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **View Firewalls, Interfaces/DMZs, Configuration Time Machine** (`device.read`, `ipam.read`) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **View schedules** (`schedule.read`) | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| **Upload an approved FCR from Word** (`fcr.submit`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **Re-run FCR analysis** (`fcr.analyse`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **Sync a firewall with NetBox now** (`netbox.sync`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **Check one flow on a firewall** (`flow.check`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **View External Integrations** (`admin.integrations_read`, `admin.settings_read`) | No | No | No | No | No | Yes (read-only) | Yes |
| **Configure, test & enable Jira Cloud (step-up MFA)** (`admin.integrations_manage`) | No | No | No | No | No | No | **Yes** |
| **View tamper-evident audit log** (`audit.read`) | No | No | No | No | No | Yes | Yes |
| **Export audit log** (`audit.export`) — *Phase 2* | No | No | No | No | No | **Yes** | No |
| **Peer review, status update, routine PIR sign-off** (`fcr.review`, `fcr.status_update`, `pir.sign`) — *Phase 2* | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **Final approval, urgent approval, urgent PIR sign-off** (`fcr.final_approve`, `fcr.urgent_approve`, `pir.urgent_sign`) — *Phase 2* | No | **Yes** | **Yes** | **Yes** | No | No | No |
| **Manage change calendar, windows & freezes** (`schedule.reschedule`, `window.manage`, `freeze.manage`) — *Phase 2* | No | No | No | No | **Yes** | No | No |
| **View GAI defects** (`defects.read`) — *Phase 2* | No | Yes | Yes | Yes | No | Yes | No |
| **Device backups, show commands & IPAM reserve** (`device.backup`, `device.show`, `ipam.reserve`) — *Phase 3 / 3b* | **Yes** | **Yes** | **Yes** | **Yes** | No | No | No |
| **Manage backup schedules & show sets** (`backup.schedule_manage`, `show_set.manage`) — *Phase 3* | No | **Yes** | **Yes** | **Yes** | No | No | No |
| **Manage users, roles, settings & kill switch** (`admin.users_manage`, `admin.roles_manage`, `admin.settings_manage`, `admin.kill_switch`) — *Phase 2* | No | No | No | No | No | No | **Yes** |

*\* In production (`GAI_PORTAL_MFA=required` in `/etc/gai/gai.env`), TOTP MFA is mandatory for every
user regardless of role.*
