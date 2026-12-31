# Full QA campaign: status of every finding (updated 2026-12-31 23:30 UTC)

Sources: `claude-findings-C.md` (scripts), `claude-findings-FH.md` (API and security),
`claude-findings-D.md` (live lab, install, writer). Antigravity's independent run stopped early on
its usage quota (see the bottom of this file).

Severity per `docs/qa/QA_AUDIT.md`: S1 blocker, S2 major, S3 minor, S4 note.

## S1 (all fixed)

| ID | What | Fixed in |
|---|---|---|
| QA-H-1 / QA-C-1 | Abbreviated pipe keywords (`| red tftp://…`) passed every read-only guard | #64 (migration 0018) |
| QA-C-2 | IOS secrets missed (VRRP, NHRP, IKEv2 profile, server-key, OSPFv3, VTP) | #75 |
| QA-C-3 | NX-OS secrets missed (MACsec CAK, OSPFv3 IPsec) | #75 |
| QA-C-4 | ASA/FTD type-8, hex PSK, EIGRP, virtual-link keys missed | #75 |
| QA-C-5 | ASA discovery raw outputs written unmasked | #75 |
| QA-C-6 | `run-all --dry-run` deleted the previous run's evidence | #67 |

## S2

| ID | What | Status |
|---|---|---|
| QA-H-2 | `show tech-support file disk0:/x` passed the ASA guard | Fixed #64 |
| QA-H-3 | Non-Latin-1 download names gave HTTP 500 | Fixed #67 |
| QA-H-4 | Word FCR without number stored as the API temp name | Fixed #67 |
| QA-H-6 | Route-policy test saw 1 of 58 routes | Fixed #67 |
| QA-H-7 | Portal unreachable since 2026-12-24 (VM address changed) | Cause fixed in GAI (#66: installer and doctor catch it); **this VM still needs `/etc/gai/gai.env` corrected by Hafiz** |
| QA-B-1 | Changed VM address: silent outage, upgrade failed late | Fixed #66 (verified live: upgrade stops at once, "Nothing was changed") |
| QA-D-1 | No Telnet transport for the Telnet-only lab switches | Fixed #74 (scripts, `devices.toml`) and #83 (database, NetBox, scheduled backups); live on both switches |
| QA-C-7 | Log redaction missed JSON, `*_token=`, URL userinfo, … | Fixed #75 |
| QA-C-9 | Masked tags were unkeyed (weak secrets guessable) | Fixed #78 (per-installation key, no false drift) |
| QA-C-10 | packet-tracer command not checked before login | Fixed #67 |
| QA-C-11 | Exit codes (usage error exited 2, the "partial" code) | Fixed #76 |
| QA-C-23 | Per-script user manual missing | Fixed #65 (guide 13) |
| QA-W-1 | Config diff showed added lines as unchanged context | Fixed #72 (property test, 300 cases) |
| QA-W-2 | Intent ports 0 / >65535 / reversed accepted | Fixed #76 |
| QA-W-3 | Coverage check accepted `--port banana`; dry run wrote output | Fixed #76 |

## S3

| ID | What | Status |
|---|---|---|
| QA-H-5 | Word files with OLE/ActiveX/active fields accepted | Fixed #68 |
| QA-H-8 | Containers: no cap drop / no-new-privileges | Fixed #69 (GAI images cap_drop ALL; core services no-new-privileges) |
| QA-H-9 | Valkey password on the command line | Fixed #69 |
| QA-H-10 | OpenBao TLS off and UI on | **Accepted for now**: UI on 127.0.0.1 only (guide 01 D3a); TLS planned with internal certificates (guide 08 Part V) |
| QA-H-11 | Upload form fields unlimited | Fixed #70 |
| QA-H-12 | OPA policies never queried; roles enforced only in Python | **Open (design decision)**: roles are enforced and tested in `gai/api/rbac.py` on every route (#67 made the route test cover all 58); wiring OPA in or removing it is a product/architecture choice for the WP-12 approvals work |
| QA-H-13 | Portal CSP keeps `style-src 'unsafe-inline'` | **Accepted for now**: Radix dialogs (scroll-lock style singleton) and the Monaco editor inject `<style>` tags at run time, so removing it breaks the portal without per-request nonces; `script-src 'self'` (no inline scripts) is the XSS control and stays strict |
| QA-H-20 | FCR service parser reinterpreted text silently | Fixed #71 |
| QA-C-8 | FMC passphrase/pass/pwd/credential/pkcs12 fields | Fixed #75 |
| QA-C-12 | Partial backup files after a failed write | Fixed #85 |
| QA-C-13 | Folder name collisions | Fixed #77 (device folders); command-file names left as they are (changing them breaks replay fixtures) |
| QA-C-14 / C-15 | Dry runs wrote files; Word dry run failed | Fixed #76, #77 |
| QA-C-16 | Missing previous file read as empty config (false drift) | Fixed #71 |
| QA-C-17 | CSV formula injection in the evidence report | Fixed #71 |
| QA-C-18 | Dry runs did not validate input | Fixed #85 |
| QA-C-19 | `--help` examples did not run as written | Fixed #85 (example command sets) |
| QA-C-21 | `--json` error document had another shape | Fixed #76 |
| QA-C-25 | Replay runs wrote into the live config store | Fixed #71 |
| QA-C-27 | Vague errors (FMC refused shown as auth failure, inbox "None") | Fixed #76, #85 |
| QA-C-29 | Fixture sanitiser let IOS line passwords through (found auditing WP-22 T1 before commit) | Fixed #82 |
| QA-D-2 / D-3 / D-4 | FMC 7.2.5: platform-settings 404 as error; versions outside 6.6/7.0 silent | Fixed #76 (explicit warnings; export ok) |
| QA-D-6 | FMC recorder had no TLS options; misleading message | Fixed #76 |
| QA-D-7 | FMC 429 rate limit gave up within the same minute (found live) | Fixed #76 |
| QA-W-4 | `--reverted-by` accepted an older version | Fixed #76 (migration 0019 trigger) |
| QA-W-5 | NetBox preview said ok for an FTD without an FMC | Fixed #76 |
| QA-W-6 | FMC connection errors called "authentication failed" | Fixed #76 |
| QA-W-7 | Help examples (baseline.txt, replay layout, site case) | Fixed #71, #85 |
| QA-W-8 | Guides said `skipped_busy` exits 2 | Fixed #76 |
| QA-W-9 | Failed flow with empty ERROR column | Fixed #77 |

## S4

| ID | What | Status |
|---|---|---|
| QA-D-5 | Traceback for a user input error | Fixed #76 |
| QA-C-20 | Zero-width/BOM/bidi characters; unlimited length | Fixed #79 (migration 0020) |
| QA-C-22 | Documented `--dry-run` examples need credentials | Fixed #87 |
| QA-C-24 | PEM private-key bodies in IOS/NX-OS/ASA maskers | Fixed #75 |
| QA-C-26 | `discovery-{--host}.json` unsanitised | Fixed #77 |
| QA-H-14 | Caddy error pages lost security headers | Fixed #80 (checked live: a 502 carries every header) |
| QA-H-15 | `/backups/²` gave HTTP 500 | Fixed #70 |
| QA-H-16 | Alloy redaction garbled lines | Fixed #80 |
| QA-H-17 | Live streams outlived the token | Fixed #81 |
| QA-H-18 | Signed-in pre-auth errors logged as "unauthenticated" | Fixed #70 |
| QA-H-19 | Refresh-token rotation off | Fixed #80 |
| QA-H-21 | Running Caddy/Postgres images not traceable by ID | Fixed #86 (`gaictl doctor` reports containers on a removed or replaced image) |
| QA-H-22 | Readiness reported Keycloak down after idle | Fixed #80 |
| QA-H-23 | `%`/`_` acted as wildcards in filters | Fixed #70 |
| QA-W-10 | Replay of another platform reported ok | Fixed #87 (login check refuses non-ASA output) |

## Live lab results (2026-12-31)

| Check | Result |
|---|---|
| IOS router, ASA ×2, FTD 7.2.5, FMC 7.2.5 backups and show commands | ok; secrets masked |
| Both IOS switches over Telnet (after #74) | ok; secrets masked; manifest records `transport: telnet` |
| End-to-end ASA FCR flow on the live ASA (2 flows) | All 8 steps ok; GAI agreed with packet-tracer on action, egress and ACL line |
| Apply GAI's configuration, verify, roll back | Both flows allowed after apply; denied after rollback; running config identical to the backup (0 lines) |
| Lab state after Antigravity's WP-22 T1 session | Router and both ASAs identical to their earlier backups; switch 1 has an empty `Port-channel1` stanza in running config only (startup unchanged) |

## Still blocked

- **B (install, upgrade, restore) and K (WP-10 T10, WP-11 T10, WP-20 T12 lab gates)**: need the
  portal stack running, which needs `/etc/gai/gai.env` corrected on this VM (QA-H-7).
- **Antigravity's independent run**: quota ("Individual quota reached", resets every ~3 h). It now
  runs one job at a time; WP-22 T4 is in progress.
