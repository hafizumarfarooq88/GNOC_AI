# WP-20 T12 — Lab gate checklist (device configuration backups)

**Who runs it:** the product owner, in PNETLab, with a second engineer for the last part.
**Prepared by:** Claude, 2026-12-03. **Result goes to:** the "Results" table at the end of this file.

Tick each box. When something does not match the "Expected" line, write what you saw in the Results
table (a screenshot or the exact message helps) and carry on with the next step: Claude turns every
failure into a fix.

GAI never changes a device in this work package. Every step below only **reads** from devices, except
the manual changes **you** make in step 5.

**Guides you will use:** [10 – Add devices in NetBox for backup](../../how-to/10-add-devices-for-backup.md)
and [11 – Manage device backups](../../how-to/11-device-backups.md).

---

## 0. Before you start (about 30 minutes)

- [ ] **Update the lab VM to the latest version.** On the lab VM:

  ```bash
  cd ~/gai          # the folder you install GAI from (your git checkout)
  git pull
  sudo ./install.sh --upgrade
  sudo gaictl doctor
  ```

  Expected: the upgrade ends without `[FAIL]`, and `doctor` shows every line `OK`, including
  `GAI database at latest migration`. If not, see the troubleshooting part of guide 01.

- [ ] **Create the engineer accounts.** The admin account can't run backups (by design). For you and for
  the second engineer:

  ```bash
  sudo gaictl user-add your.name --role gai-engineer
  sudo gaictl user-add second.engineer --role gai-engineer
  ```

  Each person sets a password and two-factor sign-in at first login.

- [ ] **Lab devices.** In PNETLab, at least one of each that the lab images allow:

  | Platform | NetBox platform slug | Have it? |
  | --- | --- | --- |
  | IOS-XE switch or router | `cisco-iosxe` | [ ] |
  | NX-OS switch | `cisco-nxos` | [ ] |
  | ASA firewall | `cisco-asa` | [ ] |
  | FTD 6.6.4 | `cisco-ftd` | [ ] |
  | FTD 7.0.x | `cisco-ftd` | [ ] |
  | FMC (manages the FTDs) | `cisco-fmc` | [ ] |
  | Onyx switch (only if the image exists) | `mellanox-onyx` | [ ] |

## 1. Put the devices into GAI (guide 10, sections 4–6)

- [ ] For each device, save its read-only login in OpenBao: `sudo gaictl cred-put <name>` (for example
  `lab-iosxe`). Use a lab account that can run `show` commands.
- [ ] In NetBox, fill each device: Platform slug, Role, Site, Primary IPv4, and `gai_cred_ref` = the name
  you used above.
- [ ] Run the inventory export, first as a preview, then for real (guide 10 section 6, `--dry-run` then
  `--apply`).
- [ ] In the portal, open **Devices**. Expected: every lab device is listed with the right platform, and
  none says **Not configured**. If one does, hover over it to see why and fix it in NetBox (guide 10
  section 7).

## 2. First backup of everything

- [ ] Sign in as **your engineer account**. Open **Devices**, click **Select all matching**, then
  **Back up selected**.
- [ ] Watch the job panel. Expected: each device ends **Stored**, the FMC ends **Stored** (its policy
  export), and nothing ends **Failed**. Write down any device that does not.
- [ ] **Check the SSH host keys GAI recorded.** On the lab VM run `sudo gaictl ssh-keys`. For two or three
  devices, compare the `SHA256:...` fingerprint with the one the device shows on its own console (guide 11
  section 2). Expected: they match.
- [ ] Open one device's page and click **Download** on its version. Expected: a text file with the
  configuration. Every password, key and SNMP community appears as `<masked sha256:...>` (or `*****` on
  ASA), never in clear.

## 3. No secret stored anywhere (masking)

- [ ] On the lab VM, unpack every stored file into a temporary folder and scan it with Gitleaks:

  ```bash
  sudo rm -rf /tmp/gai-scan && sudo mkdir /tmp/gai-scan
  sudo find /var/lib/gai-jobs/configs -name '*.gz' -exec sh -c \
    'for f; do out="/tmp/gai-scan/${f#/var/lib/gai-jobs/configs/}"; mkdir -p "$(dirname "$out")"; zcat "$f" > "${out%.gz}"; done' _ {} +
  sudo docker run --rm -v /tmp/gai-scan:/scan:ro zricethezav/gitleaks:v8.30.1 dir /scan --redact
  ```

  Expected: `no leaks found`.

- [ ] Search for the real lab passwords you typed into the devices (replace the example word with each
  one, one at a time):

  ```bash
  sudo grep -rl -F 'ExampleLabPassword' /tmp/gai-scan; echo "matches: $?"
  ```

  Expected: no file names printed, then `matches: 1` (1 means "not found", which is what we want).

- [ ] Remove the temporary copy: `sudo rm -rf /tmp/gai-scan`.

## 4. Nothing changed, nothing stored twice

- [ ] Back up everything again right away (step 2 again). Expected: every device ends **Unchanged**, and
  the device pages show no new version.

## 5. A real change is caught

- [ ] On **each** device, make one small harmless change by hand, for example add an interface
  description `description GAI-LAB-TEST` (FTD: change a rule's comment in FMC and deploy).
- [ ] Back up everything again. Expected: each device ends **Stored** with a new version.
- [ ] On each device's page, **Compare** the last two versions. Expected: the diff shows exactly your
  change and nothing else.
- [ ] Open **Devices → Reports & Drift**. Expected: each change is listed under **Unexpected changes
  (drift)**, because no FCR covers it.
- [ ] Resolve three of them, one each way: **Expected change** (with a reason), **Linked to approved FCR**
  (use any FCR id from the queue), and **Reverted on device** (first remove the description on that device,
  back it up, then give the new version's id). Expected: each shows "Resolved by" your name.
- [ ] **Compare two devices:** **Devices → Compare**, pick two switches and a section such as an interface
  name. Expected: only that section is compared.

## 6. Things going wrong end in a clear state

Run each, then read the status in the job panel.

- [ ] **Device switched off during a run:** start **Back up selected** for all, and immediately stop one
  device in PNETLab. Expected: that device ends **Failed** with a timeout or connection message; the
  others finish normally.
- [ ] **Wrong password:** run `sudo gaictl cred-put <name>` for one device with a wrong password, then back
  it up. Expected: **Failed** with an authentication message. Put the right password back afterwards.
- [ ] **Wrong platform:** in NetBox, set one IOS-XE device's platform to `cisco-nxos`, run the inventory
  export with `--apply`, back it up. Expected: **Failed** with a "platform mismatch" message. Set it back
  and run the export again.
- [ ] **Retry:** in a job with a failed device, click **Retry failed devices**. Expected: a new job for
  just those devices.

## 7. Overnight schedule

- [ ] Leave the lab running overnight. The seeded schedule `daily-config-backup` runs at 01:00 site time.
- [ ] Next morning: **Devices → Backup jobs**. Expected: a job started by the schedule, with every
  device **Stored** or **Unchanged**.

## 8. FMC system backup

- [ ] In the lab FMC, schedule a system backup to an SFTP server that GAI can reach.
- [ ] Set the `GAI_FMC_BACKUP_*` settings and record the SFTP server's host key (guide 11 section 10).
- [ ] Run `scripts/fmc-system-backup-check.py --fmc <name> --json` (guide 11 section 10). Expected:
  `"status": "ok"` and an encrypted copy under the FMC backup store.
- [ ] **One question for the follow-up:** in the lab FMC's API Explorer (`https://<fmc>/api/api-explorer`),
  is there a backup *task status* endpoint on 6.6.4 and on 7.0.x? Write **yes** or **no** for each in
  the Results. If yes, Claude plans a small follow-up to read backup status that way too.

## 9. Two engineers try it (UAT)

- [ ] The second engineer signs in with their own account and, without help, backs up one site, compares
  two versions and resolves one drift item, using guide 11.
- [ ] Note anything that confused either of you. Wording problems count too.

---

## Results

| Step | Pass / Fail | What you saw (if it failed) |
| --- | --- | --- |
| 0 Upgrade and accounts | | |
| 1 Devices in GAI | | |
| 2 First backup, host keys, download | | |
| 3 No secrets stored | | |
| 4 Unchanged on repeat | | |
| 5 Change caught, compare, drift resolved | | |
| 6 Failure cases and retry | | |
| 7 Overnight schedule | | |
| 8 FMC system backup (and API task status: 6.6.4 yes/no, 7.0.x yes/no) | | |
| 9 UAT notes | | |

WP-20 is finished when every step passes or each failure has a fix merged and re-tested.
