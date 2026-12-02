# QA audit — device SSH host keys (PR #48, fixes WP-20 T7c finding X1)

**Date:** 2026-12-02 · **Auditor:** Claude · **Builder:** Antigravity · **Verdict:** PASS after two fixes (F1, F2)

## Scope

`gai/sshkeys.py` (verify before login: tofu / strict), Netmiko strict settings in `gai/drivers/ssh.py` and
`gai/asa/session.py`, `tests/guards/test_ssh_host_keys.py`, `gaictl ssh-keys` / `ssh-key-forget`,
`$GAI_JOBS/ssh` in install.sh and compose, gai.env settings, how-to 08 part and how-to 01 note.

## Checks

| # | Check | Result |
|---|-------|--------|
| B1 | Host key fetched with a bare Transport (no auth) before any login; changed key → refused with fingerprint and the replace steps; unknown + strict → refused; unknown + tofu → recorded under a file lock, WARNING with fingerprint | Pass |
| B2 | Then Netmiko runs with `ssh_strict=True`, `alt_key_file` = the same file, no system keys; Paramiko prefers the recorded key type, so the second check agrees with the first | Pass |
| B3 | Guard: every `ConnectHandler` call under `gai/` and `scripts/` must verify first and pass strict settings | Pass |
| B4 | Shared file: it was created `0600` by whichever process wrote first; the worker container and the host jobs run as different users of the jobs group, so the other would fail every login (F1) | Pass after F1 |
| B5 | `gaictl ssh-key-forget` passed a host like `-f…` straight to `ssh-keygen` as an option (F2) | Pass after F2 |
| B6 | Default `tofu` keeps the lab working on upgrade (keys recorded on first contact); how-to 08 explains comparing fingerprints and moving to `strict` | Pass |
| B7 | FCR (ASA) tests unchanged in behaviour; replay mode does no host-key work | Pass |
| — | `check.sh --quick` PASS; Gitleaks clean | Pass |

## Fixes

- **F1** Folder `2770` and file `0660` (group = the jobs group, set by the setgid folder); `gaictl` keeps `0660`.
  Public keys are not secret; what matters is that only GAI's group can change them.
- **F2** `ssh-key-forget` accepts only `[A-Za-z0-9][A-Za-z0-9._:-]*`; tests for `-f/etc/passwd`, `-R` and a
  name with a space.

## CI follow-up

- Trivy failed on the Caddy image: CVE-2026-140044 (HIGH) in busybox 1.37.0-r31, published today, fixed in
  1.37.0-r32. Not caused by this PR. `deploy/caddy/Dockerfile` now also upgrades `busybox`, `busybox-binsh`
  and `ssl_client` (same temporary pattern as the OpenSSL fix); remove when a newer Caddy image ships.
