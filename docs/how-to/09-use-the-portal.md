# Use the GAI Portal

This guide shows how to use the GAI web portal (`https://portal.<domain>`) task by task, in plain
words, with no prior Linux or Docker knowledge needed.

| | |
| --- | --- |
| **For** | Engineers (`gai-engineer`), approvers (`gai-senior`, `gai-principal`, `gai-hod`), change managers (`gai-change-manager`), auditors (`gai-auditor`), and portal admins (`gai-admin`) |
| **Who does not sign in** | **Requesters do not sign in during Release 1.** Business approval happens by email first, and an engineer uploads the approved Word FCR and approval emails (or drops the Word FCR in the inbox folder). |
| **Changes firewalls** | **No. No portal action changes a firewall in Release 1.** Every action in the portal is read-only on firewalls: it reads configurations, checks flows against them, updates NetBox, and prepares CLI commands that an engineer reviews and applies outside the portal. |
| **Before you start** | Your portal admin has created your account (`sudo gaictl user-add ...`) and sent you your username and one-time password, and your browser trusts GAI's HTTPS certificate (see [01 – Deploy GAI on a new VM](01-deploy-gai-on-a-new-vm.md)). |
| **Last updated** | 2027-01-02 |

---

## 1. Sign in

![GAI Portal sign-in card](img/09/01-sign-in.png)

1. Open `https://portal.<domain>` in your browser (for example `https://portal.gai.internal`).
2. Click **Sign in with Keycloak**. Your browser redirects to GAI's Keycloak login page
   (`https://auth.<domain>/realms/gai/...`).
3. Enter your **Username** and **Password**, then click **Sign In**.
4. If you have two-factor sign-in set up, a second page follows. Its heading still reads
   **Sign In** and your username is already filled in at the top, so it looks much like the first
   page, but it is **not** the password page reloading: your password was accepted. The box on this
   page is labelled **6-digit code from your authenticator app (this is not your password)**. Open
   your authenticator app (Google Authenticator, Microsoft Authenticator or similar), type the current
   6-digit code for **GAI Portal** and click **Sign In**. If you registered a security key instead,
   this page is headed **Passkey login** and asks you to touch the key.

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
| **The page seems to reload and ask for your password again, with no error**, and your username is already filled in at the top | This is not the password page. Your password was accepted and Keycloak is asking for the second step, the 6-digit code from your authenticator app (the box is labelled **6-digit code from your authenticator app (this is not your password)**). Typing your password into this box gives `Invalid authenticator code.` | Type the current 6-digit code from your authenticator app (the **GAI Portal** entry) into the box and click **Sign In**. If the code is refused, check that your phone sets its date and time automatically (Google Authenticator on Android: **Settings → Time correction for codes → Sync now**), and wait for a fresh code before trying again. |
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
| **Next NetBox sync** | Expected time of the next scheduled 30-minute NetBox sync (`Running now` while active, or `Not yet` before the first timer sync completes), plus when the last scheduled sync finished. | The **Devices** inventory (`/devices`). |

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

Change manager and auditor accounts can't upload. Instead of the button, the queue page shows
"Uploading FCRs needs an engineer account". The `gai-admin` account can do everything any role can
(decision of 1 January 2027), including uploading, reviewing and approving; it still can't approve
an FCR it uploaded or reviewed itself, and every action is in the audit log.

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
| `Word .docx '<name>' contains an embedded object or control (...) and is refused.` | The document holds an embedded object (`word/embeddings/`, for example a pasted Excel sheet or OLE package) or an ActiveX control (`word/activeX/`). These can run code when a reviewer opens the stored copy. | Paste the content as plain text or a table (in Word: **Paste Special → Unformatted Text**), delete the object, save and upload again. |
| `Word .docx '<name>' contains a field that opens another file or runs a command (...) and is refused.` / `Word .docx '<name>' contains a nested field inside a field instruction (...) and is refused.` | The document contains a field outside the safe display allowlist (for example `INCLUDETEXT`, `INCLUDEPICTURE`, `LINK`, `DATABASE`, `QUOTE`, or `DDE`/`DDEAUTO`), a `HYPERLINK` to a non-`http`/`https`/`mailto`/bookmark target, or a nested field inside a field instruction. | In Word select all (**Ctrl+A**) and press **Ctrl+Shift+F9** to turn fields into plain text, save and upload again. Safe display fields are fine: page numbers and dates (`PAGE`, `NUMPAGES`, `DATE`), contents and cross-references (`TOC`, `REF`), document details (`DOCPROPERTY`, `FILENAME`, `AUTHOR`, `TITLE`), `SYMBOL` check boxes, form fields, and `http`/`https`/`mailto`/bookmark `HYPERLINK`s. Formula fields (`= ...`) are refused. |
| `Word .docx '<name>' looks like an executable (...) and is refused.` / `File looks like an executable and is refused.` | The file begins with an executable header (`MZ`, `ELF`, Mach-O, or `#!`). | Upload a genuine Word `.docx` or email file, never a renamed program or script. |
| `File '<name>' is not a valid Word .docx archive` / `missing required Word .docx structure` / `invalid XML` / `contains forbidden XML entity declarations` / `uncompressed contents exceed safety limits` / `XML nesting exceeds safety limit` / `Word .docx '<name>' is empty.` | The `.docx` is empty, corrupted, not a real Office ZIP archive, or exceeds the 50 MB / 100x compression zip-bomb or 200-level XML nesting guard. | Open and re-save the document cleanly in Microsoft Word and upload the new copy. |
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

## 9. Sync a device with NetBox now

Normally the scheduled `gai-netbox-sync` timer updates NetBox from managed devices every 30 minutes.
To sync one device immediately after a change or when onboarding it:

1. Open **Devices → All devices** (`/devices`) and click the device name (`/devices/<id>`).
2. Under **Last NetBox Sync**, click **Sync now** (available to `Engineer`, `Senior`, `Principal`,
   and `HOD`).
3. GAI triggers `netbox-devices-sync.py --device <name>` read-only through the worker, acquires the
   per-device lock, collects interfaces, routes, and configuration, updates NetBox IPAM, and opens
   the **Live Run Console**.

- **If you see `Device '<name>' is busy (held by <user>, run <id>)`:** Another sync, backup, or
  flow check is already using that device. Click the run link or wait for it to complete, then retry.

---

## 10. Device detail page and Configuration Time Machine

Open **Devices → All devices** (`/devices`) — old `/firewalls` and `/firewalls/<id>` bookmarks
redirect cleanly — and click any firewall (`ASA`, `FTD`), switch (`NX-OS`, `IOS`, `IOS-XE`,
`ONYX`, `Cumulus`), router, or `FMC` manager to inspect its detail page (`/devices/<id>` or
`/devices/manager/<id>`).

![Device page showing header, Last NetBox Sync, Sync now, Check one flow, and Interfaces & DMZs](img/09/08-firewall-page.png)

### Device details, NetBox DMZs, and recent FCRs

- **Header:** Shows device name, platform badge, enabled badge, role, management IP, site, manager
  (or `Standalone / Direct`), HA mode, **Last Collected (UTC)**, and quick **Back up now** /
  **Run commands** / **Compare device** buttons for authorised roles.
- **Last NetBox Sync:** Shows the status, timestamp, and summary of the most recent NetBox sync,
  with **Open sync run log**, **Sync now**, and **Check one flow**.
- **Interfaces & DMZs (NetBox):** Shows each interface `Name`, `Prefix`, `Class & Evidence` written
  by `netbox-ipam-sync.py` (for example `Server segment (DMZ)` with `strong: 4 host(s) in ARP`, or
  `not classified` when no classification comment is present), and `VLAN`. If NetBox is down, a
  clear **NetBox is unreachable** notice appears while the rest of the page stays usable.
- **Recent FCRs:** Lists recent FCRs involving this device, each linking to `/changes/<id>`.

### Configuration Time Machine (firewalls)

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
  large files cannot exhaust memory. Ask an administrator to raise `GAI_API_SNAPSHOT_DIFF_MAX_BYTES`
  in `/etc/gai/gai.env` if a legitimate config exceeds 5 MB.

---

## 11. Fleet inventory, bulk backups & show jobs

Open **Devices → All devices** (`/devices`) to manage switches, routers, firewalls, and FMC
appliances in one virtualised grid.

![Devices grid showing multi-platform inventory, filters, saved views, and bulk action toolbar](img/09/10-devices-grid.png)

- **Filter and search across thousands of devices:** Filter by **Site**, **Platform** (`NXOS`,
  `IOSXE`, `IOS`, `ONYX`, `ASA`, `FTD`, `CUMULUS`, `FMC`), **Role**, **Unresolved drift only**,
  per-column header text filters, or **Quick search**. Save reusable filter presets under **Saved
  views** (persisted per user in `IndexedDB`).
- **Filtered Select all:** Click the grid header checkbox **Select all** (or the **Select all
  matching** toolbar button) to select *every* row matching your active filter — including rows
  scrolled outside the virtual viewport.
- **Toolbar and per-row actions:**
  - **Back up selected** (`device.backup`): starts a concurrent config backup job (`POST /api/v1/backups`).
    When every filtered device is selected by site/platform/role, GAI submits the portable selector rule
    automatically; otherwise it passes the matching device IDs or names.
  - **Run show commands** (`device.show`): lets you pick an allowlisted command set and execute it
    across selected devices.
  - **Download latest ZIP** (`device.read`): downloads a ZIP bundle with `manifest.json` containing the
    latest backed-up config per selected device.
  - Accounts without `device.backup` or `device.show` (such as `Auditor` and `Change manager`) see an
    explanation banner instead of mutation buttons.
- **Live backup job panel (`/devices/backups`):** Every backup or show job streams worker progress live
  over Server-Sent Events (SSE), displays per-device statuses (`Stored`, `Unchanged`, `Skipped (busy)`,
  `Failed`), lets engineers **Cancel job** while active or **Retry failed devices** with one click once
  finished, and exports the job ZIP archive.

---

## 12. Config version timeline, masked-value compare & show outputs

Scroll down on any device page (`/devices/<id>`) to inspect **Configuration Versions & 30-day backup
timeline** and **Show Command Outputs**.

![Device config version heat strip, linked FCRs, and section-filtered Monaco diff](img/09/11-device-versions-compare.png)

- **30-day backup timeline:** Each square shows that UTC day's backup count and highlights days with
  normal changes or unresolved drift; clicking a day jumps the diff target to that day's latest backup.
- **Version table & linked FCRs:** Every changed backup shows line counts, drift status, linked FCR
  badges (`/changes/<id>`), **From / To** diff pickers, and a **Download** button.
- **Compare options:** Switch **Side by side** or **Inline** view, pick a top-level block in **Section
  filter** (such as `interface Vlan200` or `access-list OUTSIDE_IN`), and tick **Ignore masked
  values** to hide lines that differ only in `<masked sha256:...>` secret digests.
- **Show outputs tab:** Filter collected outputs by **Command set**, inspect the latest output,
  download raw text, or compare any two collected runs with the same side-by-side/inline viewer.

---

## 13. Compare configurations across two devices

Open **Devices → Compare** (`/devices/compare`) to compare two devices side by side or inline.

![Compare Across Devices showing two NX-OS switches filtered to interface Vlan200](img/09/12-compare-devices.png)

1. Choose **Left device**, **Right device**, and **Config kind** (`Running` or `Startup`).
2. Optionally choose or type a **Section filter** (e.g. `interface Vlan200`, `router bgp 65001`, or
   an ACL name) to isolate just that block from both configs via `GET /api/v1/compare`.
3. Toggle **Side by side** / **Inline** or **Ignore masked values** as needed.

---

## 14. Backup schedules & read-only command sets

### Recurring schedules (`/devices/schedules`)

![Schedules page showing active Temporal backup schedules and selector builder](img/09/13-backup-schedules.png)

- Every schedule pairs a dynamic **Target selector** (`sites`, `platforms`, `roles`, `name_glob`, and
  optional `include_unconfigured`) with an `RRULE` recurrence and timezone.
- Engineers can click **Run now** (`device.backup`) on any schedule. Approvers (`Senior`,
  `Principal`, `HOD`) with `backup.schedule_manage` can create, edit, **Pause**, **Resume**, or
  deactivate schedules while previewing the **live matching device count** in the selector builder.

### Read-only show command sets (`/devices/command-sets`)

![Command sets page showing live allowlist validation refusing configure terminal](img/09/14-command-sets.png)

- Browse vetted command sets per platform (`NXOS`, `IOSXE`, `IOS`, `ONYX`, `ASA`, `FTD`).
- Users with `show_set.manage` (`Senior` and above) can create or version custom command sets. Every
  line typed is checked live against `POST /api/v1/command-sets/validate`: read-only `show` commands
  turn green (`Allowed`), while configuration or disruptive commands (`configure terminal`, `reload`,
  `write`) are blocked with an explicit explanation and disable saving.

---

## 15. Reports & resolving unexpected drift

Open **Devices → Reports & Drift** (`/devices/reports`) to review four fleet-wide operational reports:

![Reports and Drift page showing summary counts and Resolve drift workflow](img/09/15-reports-and-drift.png)

1. **Unexpected changes (drift):** Configuration changes detected outside any matched FCR, with
   age indicators (`> 24h` flagged unresolved). Engineers (`fcr.review`) can click **Resolve drift**
   and append an immutable resolution (`Linked to approved FCR` with numeric FCR ID, `Expected change`
   with a mandatory reason, or `Reverted on device`), recorded in PostgreSQL (`gai.api_resolve_drift`)
   and `gai.audit_log`.
2. **Changed since last backup:** Recent versions where normalised config hashes changed, with matched
   FCR links.
3. **Backup failures in the last 24 h:** Recent failed or busy-skipped devices per job.
4. **Devices never backed up:** Enabled devices without any recorded config version yet.

---

## 16. Download all evidence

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

## 17. Who may do what (Roles × Actions)

The table below comes directly from `ROLE_PERMISSIONS` in `gai/api/rbac.py`. All seven roles exist
in Keycloak realm `gai`; users without a role group receive zero permissions (`403`).

| Action / Capability (`gai/api/rbac.py` permission) | `gai-engineer` (Engineer) | `gai-senior` (Senior) | `gai-principal` (Principal) | `gai-hod` (HOD) | `gai-change-manager` (Change manager) | `gai-auditor` (Auditor) | `gai-admin` (Admin) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Mandatory TOTP MFA** | Optional* | **Always** | **Always** | **Always** | Optional* | Optional* | **Always** |
| **View Home dashboard, FCR queue, FCR page, Run consoles, Download evidence ZIP** (`portal.read`, `fcr.read`) | Yes | Yes | Yes | Yes | Yes | Yes | **Yes** |
| **View Devices, Config versions, Show outputs, Compare, Reports, Download ZIPs, Interfaces/DMZs** (`device.read`, `ipam.read`) | Yes | Yes | Yes | Yes | Yes | Yes | **Yes** |
| **View schedules** (`schedule.read`) | Yes | Yes | Yes | Yes | Yes | Yes | **Yes** |
| **Upload an approved FCR from Word** (`fcr.submit`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Re-run FCR analysis** (`fcr.analyse`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Sync a device with NetBox now** (`netbox.sync`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Check one flow on a firewall** (`flow.check`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Trigger config backups, retry/cancel jobs, run show command sets** (`device.backup`, `device.show`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Resolve unexpected configuration drift** (`fcr.review`) | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Create, edit, pause/resume & delete backup schedules; manage command sets** (`backup.schedule_manage`, `show_set.manage`) | No | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **View External Integrations** (`admin.integrations_read`, `admin.settings_read`) | No | No | No | No | No | Yes (read-only) | **Yes** |
| **Configure, test & enable Jira Cloud (step-up MFA)** (`admin.integrations_manage`) | No | No | No | No | No | No | **Yes** |
| **View tamper-evident audit log** (`audit.read`) | No | No | No | No | No | Yes | **Yes** |
| **Export audit log** (`audit.export`) — *Phase 2* | No | No | No | No | No | **Yes** | **Yes** |
| **Peer review, status update, routine PIR sign-off** (`fcr.review`, `fcr.status_update`, `pir.sign`) — *Phase 2* | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Final approval, urgent approval, urgent PIR sign-off** (`fcr.final_approve`, `fcr.urgent_approve`, `pir.urgent_sign`) — *Phase 2* | No | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Manage change calendar, windows & freezes** (`schedule.reschedule`, `window.manage`, `freeze.manage`) — *Phase 2* | No | No | No | No | **Yes** | No | **Yes** |
| **View GAI defects** (`defects.read`) — *Phase 2* | No | Yes | Yes | Yes | No | Yes | **Yes** |
| **IPAM reserve** (`ipam.reserve`) — *Phase 3b* | **Yes** | **Yes** | **Yes** | **Yes** | No | No | **Yes** |
| **Manage users, roles, settings & kill switch** (`admin.users_manage`, `admin.roles_manage`, `admin.settings_manage`, `admin.kill_switch`) — *Phase 2* | No | No | No | No | No | No | **Yes** |

*\* In production (`GAI_PORTAL_MFA=required` in `/etc/gai/gai.env`), TOTP MFA is mandatory for every
user regardless of role.*
