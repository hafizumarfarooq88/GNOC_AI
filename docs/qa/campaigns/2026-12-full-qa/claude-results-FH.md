# Claude results: sections F (API) and H (security)

Run by Claude (security pentester role) on 2026-12-31, branch `qa/full-campaign-claude`.
Targets: the code in this worktree (FastAPI TestClient with the in-memory fakes from
`tests/api/test_actions_api.py`), the running lab stack on the GAI VM (containers `gai-*`), and a
throwaway Caddy container (`qa-caddy-probe`, removed afterwards) started from the same image and
`deploy/caddy/Caddyfile` because the live Caddy has no network (QA-H-7). Only non-destructive
checks. No lab network device was contacted. Addresses, hostnames and credentials are left out.

New tests (all pass as written; the `xfail(strict=True)` ones turn red when a fix lands, so the
fix PR must remove the marker):

- `tests/api/test_qa_security_readonly.py`: QA-H-1, QA-H-2, plus 7 regression guards
- `tests/api/test_qa_security_downloads_uploads.py`: QA-H-3, QA-H-4, QA-H-5, plus an XXE guard
- `tests/api/test_qa_security_rbac_guard.py`: QA-H-6, plus a correct 58-route permission walk

`pytest -q tests/api/test_qa_security_readonly.py tests/api/test_qa_security_downloads_uploads.py tests/api/test_qa_security_rbac_guard.py`
→ `10 passed, 29 xfailed` (exit 0). `ruff check tests/api/test_qa_security_*.py` → `All checks passed!`.
Existing suite: `pytest -q tests/api` → `462 passed` (exit 0, 157 s).

## F. API

| ID | Result | Evidence | Finding |
|---|---|---|---|
| F01a route inventory | PASS | Walking `_IncludedRouter.original_router` gives 58 operations on 50 paths; OpenAPI also lists 58 operations | |
| F01b every route has a permission | PASS | `test_every_included_route_declares_a_permission`: no route without a guard except health, ready and me | |
| F01c guard test sees every route | FAIL | `tests/api/test_rbac.py:78` only iterates `APIRoute` at top level, and on FastAPI 0.165 that is just `/api/v1/me`. Proof: `test_existing_guard_detects_an_unguarded_included_route` (xfail) | QA-H-6 |
| F01d unauthenticated → 401 (live) | PASS | `curl` to the live API container: `/me`, `/fcrs`, `/admin/integrations`, `/versions/1/download` → 401 `Missing or malformed Bearer token`; `/health` 200; `/docs` and `/metrics` 404 | |
| F01e wrong role → 403 | PASS | Existing role matrices (`test_rbac.py`, `test_actions_api.py::test_action_routes_rbac_across_all_roles`, backups and admin tests), all part of the 462 passed. Step-up is enforced on token save, site-URL change and enable (`integrations.py:552`, `:779`) | |
| F01f OPA enforces roles | FAIL (design) | `grep -rn opa gai scripts` finds no OPA client. Roles are enforced only by `gai/api/rbac.py`; the `deploy/opa/gai/*.rego` policies are never queried | QA-H-12 |
| F01g OPA REST API locked | PASS | Live: PUT policy → 401, GET policies → 401, PUT data → 401 (`--authorization=basic` + `system.authz`) | |
| F02a malformed IDs | PASS (1 note) | `fcr_id`, `version_id`, `attachment_id` are `int`; `run_id` is `uuid.UUID`. But `job_ref` with `'²'` passes `isdigit()` and then `int()` raises, giving HTTP 500 | QA-H-15 |
| F02b form field sizes | FAIL | Upload accepts a 100 000-character `gnoc_cr_number` (202). Each form part is capped only by python-multipart's 1 MB default (`notes` of 5 MB → 400 `Part exceeded maximum size of 1024KB`) | QA-H-11 |
| F02c JSON bodies | PASS | Every request model reviewed has `extra="forbid"` and list/str bounds (backups, command sets, flow-check, integrations); `FlowCheckRequest` IPs go through `ipaddress` | |
| F02d SQL injection | PASS | `read_store.py` builds SQL with `psycopg.sql` and `%s` parameters; sort keys map to fixed `sql.SQL` fragments (`:1129`). Note: user text in the `requester` filter is not escaped for `%`/`_` before `LIKE` | QA-H-23 |
| F03 IDOR | PASS (by design) | No per-user or per-team scoping exists: every holder of `fcr.read` or `device.read` can read every FCR, run, artifact and version. The attachment route checks the `(fcr_id, attachment_id)` pair. No cross-scope rule is defined in the plan, so nothing is breached | |
| F04a macro .docx | PASS | `word/vbaProject.bin` and `VBAPROJECT.BIN` → 422 | |
| F04b external relationships | PASS | `TargetMode="EXTERNAL"` (any case) and UNC targets in `settings.xml.rels` → 422 | |
| F04c XXE / billion laughs | PASS | An external entity pointing at a marker file in `document.xml` is not expanded (prefill does not contain the marker). A 7-level billion laughs finishes in 0.1 s. A UTF-16 `.rels` with a DOCTYPE fails closed (422). Test `test_document_xml_entities_are_not_expanded` | |
| F04d zip bomb | PASS | A 95 MB member compressed to a few KB: preview 200 in 0.1 s (under the 100 MB cap). The declared size is enforced by `zipfile`'s CRC/size check. Note: a member up to 100 MB is still decompressed in the API process | |
| F04e content-type spoofing | PASS | MZ header renamed `.docx` → 422; a `.docx` renamed `.eml` → 422; `.eml` checked for headers and no NUL | |
| F04f path traversal in filename | PASS | `../../etc/x.docx` and `a\x00.docx` stored under a UUID; only the base name is kept as `original_name` | |
| F04g embedded active content | FAIL | `word/embeddings/oleObject1.bin`, `word/activeX/activeX1.bin` and an `INCLUDEPICTURE "http://203.0.113.5/x.png"` field are accepted (200) | QA-H-5 |
| F04h FCR number from upload | FAIL | Word file with no FCR number → stored `fcr_number = gai-intake-<random>` (temp file name); preview shows `gai-preview-<random>` | QA-H-4 |
| F05a downloads: headers | PASS | `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `application/octet-stream` (attachments) or `text/plain` (configs); single `O_NOFOLLOW` fd with SHA-256 checked twice | |
| F05b downloads: path escape | PASS | `resolve_safe_path` containment plus `O_NOFOLLOW`; existing traversal tests in `test_read_api_hardening.py` pass | |
| F05c downloads: non-ASCII name | FAIL | Attachment uploaded as an Arabic file name → download raises `UnicodeEncodeError` in Starlette (`_download.py:179`), HTTP 500, after a `file.downloaded` audit row was already written | QA-H-3 |
| F05d downloads: masked content | PASS | The 9 048 files under the jobs folder hold no lab password and no `password/secret/key <digit> <value>` lines (count 0) | |
| F06 OpenAPI ↔ TS client | PASS | `python -m gai.api.app --dump-openapi` + `openapi-typescript` in the pinned Node image → `diff -q src/api/schema.d.ts` → `IN-SYNC` | |

## H. Security

| ID | Result | Evidence | Finding |
|---|---|---|---|
| H01a JWT validation | PASS | Existing tests (expired, wrong signature, audience, issuer, azp, `alg=none`, HS256 confusion, missing kid, stale step-up) pass; the verifier uses the JWK's algorithm, not the header's (`auth.py:449`) | |
| H01b token storage in browser | PASS | `web/src/auth/oidc.ts:25`: `userStore` is `InMemoryWebStorage`; only the PKCE state is in `sessionStorage`; theme only in `localStorage` | |
| H01c CORS | PASS | Live: preflight from the portal origin → `allow-origin` set; from `https://evil.example.com` and `null` → 400 with no `allow-origin`; `allow_credentials=False` | |
| H01d CSRF | PASS (n/a) | Bearer header only, no auth cookies on the API, so no ambient credentials to forge | |
| H01e security headers (Caddy) | PASS with notes | Probe Caddy: portal has CSP, HSTS, `X-Frame-Options DENY`, nosniff, Referrer-Policy, Permissions-Policy; API adds `default-src 'none'` and `no-store`. CSP keeps `style-src 'unsafe-inline'`; a 502 from the proxy drops HSTS/nosniff and shows `Server: Caddy` | QA-H-13, QA-H-14 |
| H01f Keycloak admin blocked at the edge | PASS | `/admin/`, `/ADMIN/`, `//admin/`, `/realms/master/`, `/realms/gai/../master/`, `/realms/%6daster/` → 403 | |
| H01g Keycloak flows | PASS with note | Live: password grant on `gai-portal` → `unauthorized_client`; bad `redirect_uri` → 400; brute-force protection on (5 failures); PKCE S256; no implicit flow. Refresh token rotation (`revokeRefreshToken`) is off for the public client | QA-H-19 |
| H01h session lifetime | PASS with note | Access token 300 s, SSO idle 1 800 s, max 8 h. An open SSE stream keeps running up to 1 800 s after the token expires or the user signs out | QA-H-17 |
| H01i audit of rejected writes | PASS with note | Authenticated non-GET calls are audited and fail closed (`audit.py:130`). A multipart parse error (400) from a signed-in user is logged as "unauthenticated" and not audited | QA-H-18 |
| H01j SSRF via ticketing URL | PASS | `validate_jira_site_url`: 23 variants tried (IP literals, `0x7f000001`, `2130706433`, `127.1`, `localhost`, internal service names, suffix tricks, ports, userinfo, `\@`, `%2f@`, `http://`). Only `*.atlassian.net` and allowlisted hosts on 443 pass; the Jira client sends `allow_redirects=False` | |
| H02a show allowlist vs abbreviations | FAIL | `| redir`, `| red`, `| t`, `| te`, `| app` pass `gai/drivers/readonly.check`, `gai/configstore/allowlist.check_show_command_allowed`, `gai/asa/session.check_read_only` and the live DB function `gai.show_command_allowed` (`SELECT` returned `t` for the abbreviations, `f` for full `redirect`) | QA-H-1 (S1) |
| H02b ASA file-writing show form | FAIL | `show tech-support file disk0:/x` passes `check_asa_command` | QA-H-2 |
| H02c separators, newlines, look-alikes | PASS | `;`, `\n`, U+2028, NBSP and em-space before a pipe keyword, `sh run`, Cyrillic `ѕhow` → refused (regression tests added) | |
| H02d FCR fields into device commands | PASS with note | `parse_service`/`flows_from_row` turn every malicious service or address (`tcp 443 | redir …`, `tcp/443\nconfigure terminal`, `; reload`, `& reload`) into clean tokens, so `packet-tracer` lines are built from `ipaddress` values and fixed words. The junk is dropped without a warning, and `tcp/-1` becomes port 1 | QA-H-20 |
| H02e device names, command-set names | PASS | Names come from the database (`get_device_by_id`, `resolve_backup_targets`) and are passed as argv list items to allowlisted scripts (`gai.worker.allowlist.validate_script_call` runs in the fake runner) | |
| H03a secrets in images | PASS | `docker image inspect` and `docker history --no-trunc` of `gai-api:local` and `gai-worker:local`: only `GPG_KEY` (the public CPython release key fingerprint). No `.env`, key or `.git` in the API image; `/app` not writable by `gai` | |
| H03b secrets in container logs | PASS | `docker logs` of 11 containers grepped for lab passwords, JWTs, `Bearer`, DSNs with passwords and Vault tokens: 0 real hits (21 Keycloak and 2 Grafana hits were class names) | |
| H03c secrets in Loki | PASS with note | 7-day Loki count over 1.76 M lines for lab passwords, `bearer eyJ`, private keys: only Loki's own log of my query. The Alloy `replace` turns the redacted part into `${1}[REDACTED]${1}[REDACTED]…` | QA-H-16 |
| H03d Prometheus labels | PASS | Label values for `route` are templated paths; `username` only `other`; no tokens or device secrets | |
| H03e secrets in environment | PASS with note | The API and worker get the database DSN with its password and the Valkey password as environment variables (readable by anyone in the `docker` group through `docker inspect`); Valkey's password is on its command line | QA-H-9 |
| H03f error pages | PASS | API errors are JSON `detail` strings without stack traces (`/etc/passwd` traversal → 404 JSON); `docs_url=None`, `redoc_url=None` | |
| H04a non-root | FAIL | `gai`, keycloak, opa, openbao, temporal, grafana, loki, prometheus are non-root; caddy (`uid=0`, default capability set `a80425fb`), valkey (PID 1 and `valkey-server` uid 0), alloy, batfish, netbox, blackbox-exporter run as root | QA-H-8, QA-H-9 |
| H04b capabilities, read-only, no-new-privileges | FAIL | All 20 containers: `CapDrop=[]`, `ReadonlyRootfs=false`, `SecurityOpt=[]`; the compose file has no `cap_drop`, `read_only` or `security_opt` | QA-H-8 |
| H04c docker socket | PASS | No container mounts `/var/run/docker.sock`; Alloy mounts `/var/lib/docker/containers` read-only | |
| H04d host exposure | PASS | Only 22 on all interfaces; OpenBao 8200, Keycloak 8089, Temporal UI 8088 and NetBox 8000 on 127.0.0.1; Caddy 80/443 on the configured bind address | |
| H04e database roles | PASS | `gai_api` has only SELECT, plus INSERT on `audit_log`, `fcrs`, `fcr_intents`, `fcr_attachments` and INSERT/UPDATE on `integration_settings`; no superuser, createrole or bypassrls on any app role | |
| H05a TLS versions | PASS | Probe Caddy: TLS 1.2 (`ECDHE-ECDSA-AES128-GCM-SHA256`) and 1.3; unknown SNI → alert 80; HTTP → 301 to HTTPS | |
| H05b live TLS / portal reachable | FAIL / BLOCKED | Live Caddy has no network attachment; `GaiServiceDown` for `https://caddy:443/` firing since 2026-12-24; Docker reports it `healthy` | QA-H-7 |
| H05c OpenBao | FAIL (hardening) | `openbao.hcl`: `tls_disable = 1`, `ui = true`. Policies are least-privilege: worker `read` on `secret/data/gai/creds/*`, API `create`/`update` on `ticketing-*` | QA-H-10 |
| H06 supply chain | PARTIAL | Live `gai-caddy-1` and `gai-postgres-1` run images that no longer exist by ID (`No such image`), so the running versions can't be matched to `deploy/versions.env`. Trivy, gitleaks and SBOM are in section A06 and were not re-run here | QA-H-21 |
| H-obs readiness | PASS with note | `/api/v1/ready` → 503 `keycloak: fail` on the first call after idle, then 200; a fresh `check_reachable` inside the container → True | QA-H-22 |

Not verified: that the abbreviated pipe commands actually write a file on the lab IOS, ASA and
NX-OS devices (the brief says not to touch the lab devices, and SSH is blocked in this session);
the live portal through the real Caddy (it is down); Trivy, gitleaks and SBOM (section A06).
