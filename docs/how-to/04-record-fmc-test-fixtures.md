# How to record FMC test fixtures from the lab

This records real responses from the lab FMCs (one on **6.6.4**, one on **7.0.x**), sanitizes
them, and commits them as test fixtures under `tests/fixtures/fmc/`. GAI's tests then run against
what a real FMC returns instead of hand-written samples. Follow it top to bottom. Every command is
explained.

| | |
| --- | --- |
| **Applies to** | Lab VM and lab FMCs only. **Never** record from a customer or production FMC. |
| **Closes** | WP-01 T2 acceptance criterion 4 (FMC part). The ASA recording is a separate step. |
| **Time needed** | About 45 minutes for both FMCs |
| **You need** | Admin access to the FMC web UI, SSH to the lab VM as `gaidev` (how-to 03), the repository in `~/dev/gnoc_ai` with its virtual environment |
| **Changes firewalls** | No. The recorder only reads (GET) and signs in and out. |
| **Last updated** | 2026-10-17 |

**What gets recorded today**

| File | FMC endpoint | Used by |
| --- | --- | --- |
| `server_version.json` | `/info/serverversion` | T3 client, T4 inventory |
| `devices.json` | `/devices/devicerecords?expanded=true` | T4 inventory, T5 licences |
| `ha_pairs.json` | `/devicehapairs/ftddevicehapairs?expanded=true` | T4 inventory |
| `policy_assignments.json` | `/assignment/policyassignments?expanded=true` | T4 inventory |
| `security_zones.json` | `/object/securityzones?expanded=true` | T8 NetBox sync |
| `smart_licenses.json` | `/license/smartlicenses` | T5 licences |

A list longer than one page is saved as `<name>.json`, `<name>_page2.json` and so on, so a fixture
is never a cut-off list.

**Not recorded yet:** interfaces (needed by T8) and the access, NAT and prefilter policies (needed
by T6). The recorder must be extended before those tasks; record again then.

**Conventions:** `<something>` means "replace with your own value". Lines starting with `#` are
comments. `<FMC_ADDR>` is the FMC's management IP; `<FMC_NAME>` is the name in its certificate
(step B4).

---

## Part A: Prepare each FMC (web UI)

Do Part A on **both** FMCs.

### A1. Turn on the REST API

In the FMC web UI: **System › Configuration › REST API Preferences**, tick **Enable REST API**,
**Save**.

- **Purpose:** GAI talks to FMC only through its REST API.
- **Check:** the box stays ticked after you reload the page.

### A2. Create a view-only role

**System › Users › User Roles › Create User Role**. Name it `GAI Read Only` and tick only the
**view** permissions for:

- Devices › Device Management
- Policies › Access Control (Access Control Policy, NAT, Prefilter)
- Object Manager
- System › Licenses

Do **not** tick any *Modify*, *Deploy* or *Administrator* permission. **Save**.

- **Purpose:** even if GAI's own read-only guard failed, FMC itself would refuse a change from this
  user.
- Permission names differ slightly between 6.6 and 7.0. If step B7 later fails with `HTTP 403` on
  one endpoint, add the view permission for that area only.

### A3. Create GAI's API user

**System › Users › Users › Create User**:

- **Username:** `gai-api`
- **Authentication:** internal
- **Password:** a long random one. Keep it in your password manager.
- **User Role Configuration:** `GAI Read Only` only

**Save**.

- **Purpose:** GAI needs a user of its own.
- **Important:** never sign in to the FMC web UI as `gai-api`. FMC ends the API session without
  warning whenever the same user signs in through the web UI, and GAI's runs would fail.

---

## Part B: Record on the lab VM

Sign in to the lab VM as `gaidev` (how-to 03). Parts B1–B3 are done once; B4–B8 are done once per
FMC, first for 6.6.4 and then for 7.0.x.

### B1. Start a branch from the latest `main`

```bash
cd ~/dev/gnoc_ai
git switch main && git pull
git switch -c fixtures/fmc-lab-recording
```

- **Purpose:** the fixtures go in through a pull request like every other change.
- **Expected:** `Switched to a new branch 'fixtures/fmc-lab-recording'`.
- **If it fails** with `Your local changes would be overwritten`: run `git status`, then commit or
  stash those changes first.

### B2. Activate the virtual environment

```bash
source .venv/bin/activate
```

- **Purpose:** makes the recorder's Python libraries and the QA tools (pytest, ruff, mypy)
  available in this terminal.
- **Expected:** your prompt now starts with `(.venv)`.
- **If it fails** with `No such file or directory`: create it as in how-to 03, Part E.
- Without this step, `tools/qa/check.sh` fails every Python gate with `No module named pytest`.

### B3. Check that the VM can reach the FMC

```bash
curl -sk -o /dev/null -w '%{http_code}\n' https://<FMC_ADDR>/api/fmc_platform/v1/info/serverversion
```

- **Purpose:** proves the network path to the FMC's API before you go further.
- **Line by line:** `-s` quiet; `-k` skips the certificate check, **in this test only**; `-o
  /dev/null` throws the body away; `-w` prints just the HTTP status code.
- **Expected:** `401`. The FMC answered and wants a sign-in, which is correct.
- **If it prints `000`:** the VM can't reach the FMC. Check the IP, routing, and that port 443 is
  allowed from the VM to the FMC.

### B4. Trust the FMC's certificate for this terminal

```bash
openssl s_client -connect <FMC_ADDR>:443 </dev/null 2>/dev/null | openssl x509 > ~/fmc66.pem
openssl x509 -in ~/fmc66.pem -noout -subject -ext subjectAltName
export REQUESTS_CA_BUNDLE=~/fmc66.pem
```

- **Purpose:** the recorder always checks the FMC's certificate (it does not read `GAI_VERIFY_TLS`
  yet). A lab FMC usually has a self-signed certificate, so you tell Python to trust that one
  certificate. Certificate checking stays on.
- **Line by line:** download the FMC's certificate into `~/fmc66.pem` (in your home folder, outside
  the repository); print the names it was issued for; tell Python to trust it for this terminal.
- **Expected:** the second command prints a `subject=` line and usually a
  `X509v3 Subject Alternative Name` with a DNS name or IP.
- **Which `--host` to use:** the DNS name or IP shown there is your `<FMC_NAME>`. If it is a name
  the VM can't resolve, add it to `/etc/hosts` (ask an admin, `gaidev` has no `sudo`):
  `<FMC_ADDR>  <FMC_NAME>`.
- For the 7.0.x FMC use `~/fmc70.pem`.

### B5. Load the API user's password without saving it

```bash
read -rp 'FMC API user: ' GAI_CRED_FMC_LAB66_USERNAME
read -rsp 'Password: ' GAI_CRED_FMC_LAB66_PASSWORD; echo
export GAI_CRED_FMC_LAB66_USERNAME GAI_CRED_FMC_LAB66_PASSWORD
```

- **Purpose:** GAI reads credential `fmc-lab66` from exactly these two variables. `read` asks for
  them, so the password never appears on screen or in your shell history.
- **Expected:** two prompts; nothing shows while you type the password.
- For the 7.0.x FMC use `GAI_CRED_FMC_LAB70_USERNAME` / `GAI_CRED_FMC_LAB70_PASSWORD`.

### B6. Dry run

```bash
scripts/fmc-api-responses-record.py --host <FMC_NAME> --cred-ref fmc-lab66 \
  --out tests/fixtures/fmc/6.6/ --dry-run
```

- **Purpose:** checks the command and its options. It contacts nothing and writes nothing.
- **Expected:** a summary with six `would record …` lines; exit code 0 (`echo $?` prints `0`).
- **If it fails** with `Credential 'fmc-lab66' not found in environment`: redo B5 in this same
  terminal.

### B7. Record

```bash
scripts/fmc-api-responses-record.py --host <FMC_NAME> --cred-ref fmc-lab66 \
  --out tests/fixtures/fmc/6.6/ --json -v
```

- **Purpose:** signs in as `gai-api`, reads each endpoint in the table above, sanitizes each
  response in memory and writes only the sanitized copy. The raw response never touches disk. It
  signs out at the end, even after an error.
- **Line by line:** `--json` prints the result as one JSON document; `-v` shows each endpoint as it
  is read.
- **Expected:** `"status": "ok"`, a `changes` list of `recorded server_version.json`, `recorded
  devices.json` and so on, and exit code 0.

**If it fails**

| You see | Meaning | What to do |
| --- | --- | --- |
| `SSLError` / `certificate verify failed` | Python doesn't trust the certificate, or `--host` doesn't match it | Redo B4. `--host` must be exactly the name or IP in the certificate. |
| `hostname ... doesn't match` | Same as above | Use the certificate's name, not the IP (or the other way round). |
| `Failed to authenticate` / HTTP 401 | Wrong user or password, or REST API off | Check A1 and A3, then redo B5. |
| `HTTP 403` on one endpoint | The role can't view that area | Add that view permission to `GAI Read Only` (A2) and run again. |
| `More than one domain returned` | This FMC uses several domains | GAI supports one domain only. Stop and report it. |
| `Refusing output: unmapped public IPv4 address` | The sanitizer found a public IP it couldn't map, so it wrote nothing for that file | **Don't edit the file by hand.** Send the error line to Claude so the sanitizer can be fixed. |

Running B7 again overwrites the same files, which is safe.

### B8. Clear the password, then do the 7.0.x FMC

```bash
unset GAI_CRED_FMC_LAB66_USERNAME GAI_CRED_FMC_LAB66_PASSWORD REQUESTS_CA_BUNDLE
```

- **Purpose:** removes the password and the certificate setting from this terminal.
- **Expected:** no output.

Now repeat **B4 to B8** for the 7.0.x FMC with:

- `~/fmc70.pem`
- `GAI_CRED_FMC_LAB70_USERNAME` / `GAI_CRED_FMC_LAB70_PASSWORD`
- `--cred-ref fmc-lab70`
- `--out tests/fixtures/fmc/7.0/`

---

## Part C: Check, test and commit

### C1. Check the files by eye

```bash
ls tests/fixtures/fmc/6.6 tests/fixtures/fmc/7.0
grep -m1 serverVersion tests/fixtures/fmc/6.6/server_version.json tests/fixtures/fmc/7.0/server_version.json
grep -rniE '<your-real-prefix>|<your-domain>|<a-real-device-name>' tests/fixtures/fmc/
```

- **Purpose:** the raw responses were not kept, so this is the only chance to catch anything the
  sanitizer missed.
- **Expected:**
  - each folder has the six files from the table (plus `_page2` files for long lists);
  - the second command shows `6.6.4…` for the 6.6 folder and `7.0.…` for the 7.0 folder;
  - the `grep` prints **nothing**. Put your real IP prefixes (for example `10\.20\.`), your company
    domain and a few real device names in the pattern.
- In `devices.json` and `ha_pairs.json` you should see your FTDs with names like `NAME_3fa9c1`,
  IPs in `198.51.100.0/24` or `10.0.0.0/8`, and serial numbers as `REDACTED`.
- The older hand-written `serverversion.json` files stay; the recorder writes
  `server_version.json` alongside them. Claude moves the T3 tests to the recorded files later.
- **If the `grep` finds something:** don't commit. Delete that folder's files, report what leaked,
  and record again once the sanitizer is fixed.

### C2. Run the quality gate

```bash
tools/qa/check.sh
```

- **Purpose:** the gate every change must pass. The guard tests (G1) scan the new fixtures for
  secrets and public IPs.
- **Expected:** the summary ends with `RESULT: PASS`.
- **If G1 fails:** it names the file and line. Treat it like a leak in C1.
- **If every Python gate fails with `No module named pytest`:** redo B2.

### C3. Commit and open the pull request

```bash
git add tests/fixtures/fmc/6.6 tests/fixtures/fmc/7.0
git commit -m "fixtures: recorded and sanitized FMC 6.6.4 and 7.0.x responses (WP-01 T2 AC4)"
git push -u origin fixtures/fmc-lab-recording
gh pr create --fill
```

- **Purpose:** stages only the fixture folders, commits them, pushes the branch and opens a pull
  request.
- **Expected:** the last command prints the pull request's URL.
- In the PR description, say: this covers the FMC part of WP-01 T2 criterion 4, and the ASA
  recording is still open. Then give Claude the PR number to audit.

### C4. Clean up

```bash
rm -f ~/fmc66.pem ~/fmc70.pem
deactivate
```

- **Purpose:** removes the downloaded certificates and leaves the virtual environment.
- Keep the `gai-api` user and role on both FMCs. T4 onwards uses them.
