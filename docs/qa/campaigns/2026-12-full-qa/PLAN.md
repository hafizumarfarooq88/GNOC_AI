# Full QA campaign (started 2026-12-31)

Goal: prove GAI is correct and ready for release, at every level (each script, each API route,
each screen, each end-to-end flow, install/upgrade/restore, security, observability and the
guides). **Every test case below is run by both Claude and Antigravity, independently**, and
each records its own result. A case passes only when both runs pass; any disagreement is
investigated until both agree.

## Rules

- Claude writes results to `claude-results.md`; Antigravity to `agy-results.md`, same case IDs.
  Each line: `ID | PASS/FAIL/BLOCKED | evidence (command, exit code, short output) | finding ID`.
- Findings go to `findings.md` with the `docs/qa/QA_AUDIT.md` severities (S1–S4). Each fix is its
  own pull request (branch `fix/qa-<id>-<slug>`), with a regression test that failed before the fix.
- Lab: only the PNETLab devices in the private lab inventory (outside the repository). Read-only
  tests run at any time. Before any configuration change on a lab device, take the lab lock
  (`flock ~/.config/gai-lab/lab.lock …`), back the device up, and restore it afterwards; attach the
  before/after diff to the result.
- The full gate uses fixed local ports, so run it under the host-wide lock:
  `flock /tmp/gai-check.lock tools/qa/check.sh`.
- No lab address, hostname, credential or captured configuration goes into the repository.
  Captures become fixtures only through `tools/qa/sanitize_fixture.py`.

## Lab (2026-12-31)

| Role | Platform found | Access |
|---|---|---|
| Router | IOS 15.4(2)T4 (IOL) | SSH |
| Switch × 2 | IOS L2 15.1 (IOL L2) | Telnet only |
| ASA × 2 | ASAv 9.12(2) | SSH |
| FTD | FTDv 7.2.5 | SSH |
| FMC | FMCv (version to record) | HTTPS API |

Not in the lab yet: NX-OS, Onyx, Fortinet, MikroTik. Cases for them run on replay fixtures and are
marked `fixture-only`.

## Test cases

### A. Gates and static checks
- A01 `tools/qa/check.sh` full run (not `--quick`): every gate G1–G19 runs and passes; none skipped.
- A02 fwexpert suite: 203 tests pass.
- A03 tests/db against Postgres + pgvector; migrations up → down → up; single Alembic head.
- A04 Worker kill-restart integration (G7a) and OpenBao ACL (G7b).
- A05 Web: `npm ci`, typecheck, lint, unit tests, build, Playwright, axe, Lighthouse.
- A06 Lockfiles verify-compile, licence policy; Trivy fs + every image; gitleaks full history.
- A07 shellcheck on install.sh, gaictl, deploy/lib.sh; compose renders.
- A08 Coverage report: list every module under 80 % line coverage; add tests for the risky ones.
- A09 Mutation spot check on the safety code (`gai/drivers/readonly.py`, masking, OPA policies):
  flip a condition, confirm a test fails.

### B. Install, upgrade, operate (lab VM)
- B01 Fresh install on a clean VM (or a clean container host) following guide 01 word for word.
- B02 `install.sh --upgrade` from the running 8-day-old stack to `main`; re-run is idempotent.
- B03 `gaictl doctor` all OK; every container healthy; versions match `deploy/versions.env`.
- B04 Backup and restore round-trip (WAL, age, OpenBao, Keycloak, NetBox) per guide 08.
- B05 Stop/kill each service in turn: the portal and jobs recover; alerts fire and clear.
- B06 Certificates, ports, firewall rules on the host match the hardening guide.

### C. Every script (42 in `scripts/`), for each one
- C01 `--help` is complete: purpose, "Changes firewalls", prerequisites, examples that run.
- C02 `--dry-run` writes nothing (no files, no DB rows, no device session that changes state).
- C03 Replay run on every fixture for its platform; `--json` output parses and matches the schema.
- C04 Live run on every lab device of its platform (read-only scripts), output masked.
- C05 Error paths: wrong password, unreachable host, wrong host key, slow/dropped session, wrong
  platform, missing credential reference, bad/missing inventory, disk full/output not writable.
  Each gives a clear message, a non-zero exit code, and leaves no partial or unmasked file.
- C06 Write-command refusal: every non-show command (incl. `conf t`, `write`, `copy`, `reload`,
  `| redirect`, `;`, newlines, `do`, abbreviations, unicode look-alikes) is refused before connect.
- C07 Secret masking: every secret form per platform (type 0/5/7/8/9, `key`, `pre-shared-key`,
  SNMP communities, TACACS/RADIUS keys, FTD/FMC tokens) never reaches disk, logs or stdout.
- C08 Script ↔ documentation: each example in `docs/scripts/README.md` and the guides runs as written.

### D. Platform matrix (live where the lab has it, fixtures otherwise)
- D01 IOS router: backup, show commands, diff after a lab change, drift detected and resolved.
- D02 IOS switches (Telnet only): GAI connects or reports clearly; decision recorded.
- D03 ASA ×2: backup (single and multi-context forms), failover state, packet-tracer validation.
- D04 FTD 7.2.5: backup, show commands; scope note (GAI documents 6.6.4 / 7.0.x).
- D05 FMC: policy export, API responses record, system backup check.
- D06 NX-OS, Onyx: fixture-only runs of backup and show scripts.

### E. End-to-end flows (macro)
- E01 FCR from Word → intake → intent validation → ASA change commands → packet-tracer on lab ASA →
  coverage check → reviewer pack/evidence zip; every artefact traceable to the request.
- E02 Same from Jira (mocked Jira; no Jira in the lab) and from the inbox poller.
- E03 Backups: schedule → run on all lab devices → versions → diff → drift → resolve → retention.
- E04 NetBox: devices sync, IPAM sync, IP check, inventory export; wrong platform handled.
- E05 Audit chain: every action audited; `gai-audit-chain-verify.py` detects a tampered row.
- E06 Run history import; evidence report (CSV and HTML) for a date range.

### F. API (45 routes)
- F01 Every route: unauthenticated → 401; wrong role → 403 (OPA); right role → expected result.
- F02 Input validation: oversized, malformed, unicode, path traversal in IDs and filenames.
- F03 IDOR: one user's FCR, run or artefact by ID from another scope.
- F04 Uploads: Word file size, zip bombs, macros, external entities, content-type spoofing.
- F05 Downloads: content type, `Content-Disposition`, no path escape, masked content.
- F06 OpenAPI matches the routes; TypeScript client regenerated without diff.

### G. Portal (every screen)
- G01 Every page per role (viewer, engineer, admin): renders, correct data, no console errors.
- G02 Forms: validation messages, double submit, back button, session expiry, MFA flow.
- G03 Accessibility (axe, keyboard only), narrow screen, dark/light.
- G04 Text on screen matches guide 09 and its screenshots.

### H. Security (aggressive)
- H01 Threat model refresh; OWASP ASVS L2 web/API pen test (authN, session, CSRF, CORS, headers).
- H02 Command injection into device sessions through every user-controlled field.
- H03 Secrets: none in images, logs, Loki, Prometheus labels, browser storage, error pages.
- H04 Containers: non-root, read-only fs where possible, capabilities, no docker socket exposure.
- H05 TLS configuration and certificate handling; Keycloak and OpenBao configuration.
- H06 Supply chain: pinned digests, SBOM, licence policy.

### I. Observability and reliability
- I01 Every job emits its metrics; every alert rule fires on a forced fault and clears.
- I02 Grafana dashboards load with data; Loki has logs from every service, masked.
- I03 Load: read API 100k-FCR benchmark p95 < 300 ms; 20 devices backed up concurrently.

### J. Guides and manuals
- J01 Every command in every `docs/how-to/` guide runs as written on the lab VM; expected output
  matches; each "if it fails" step is tried.
- J02 `00-gai-in-plain-words` .md and .docx say the same thing and match the product.
- J03 The user manual for every script (step by step, examples, troubleshooting) is complete; see
  `docs/how-to/13-run-each-script.md`.

### K. Previous lab gates
- K01 WP-10 T10, K02 WP-11 T10, K03 WP-20 T12 checklists run in full on the lab.
