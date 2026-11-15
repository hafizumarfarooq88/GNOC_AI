# GAI quality assurance and audit

This is the contract between the builder (Antigravity CLI) and the auditor (Claude). The builder
proves each change with section A before opening a pull request. Claude audits every pull request
with section B, records findings with section C's severities and report format, and runs the
lab checks in section D at each exit gate. Nothing merges with an open S1 or S2 finding.

## A. Builder self-QA (Antigravity, every PR)

Antigravity ticks every line in the PR description (the template in
`.github/pull_request_template.md` repeats this list). An unticked line needs a reason.

**A1. Gates**
- [ ] `tools/qa/check.sh` ends in `RESULT: PASS`; the summary is pasted in the PR.
- [ ] G7 (database) ran, or the PR says why it was skipped. CI runs it regardless.
- [ ] No test, guard or lint rule was skipped, deleted, loosened, or marked xfail/`noqa`/
      `type: ignore` without a one-line reason next to it.

**A2. Acceptance**
- [ ] Every acceptance criterion of the task is listed with the test name(s) that prove it.
- [ ] Every criterion needing the lab is listed under "Needs lab verification" instead.

**A3. Safety**
- [ ] No write call to a firewall, FMC or Jira (guards G1 pass; no `qa: allow-write` added).
- [ ] No credential in code, tests, fixtures, logs, exceptions, URLs or the PR text.
- [ ] Fixtures were produced by `tools/qa/sanitize_fixture.py`, not edited by hand.
- [ ] One failing device or service is reported and the run continues.

**A4. Change hygiene**
- [ ] Only files the task names were changed (list any others and why).
- [ ] No released migration edited; new migrations have a working `downgrade()`.
- [ ] New dependencies are pinned and listed with their licence.
- [ ] Docs updated where the task says so; `docs/how-to/` updated if install/operate changed.

## B. Claude's audit (every PR)

Claude checks out the PR branch, reruns `tools/qa/check.sh` itself (never trusting the pasted
output alone), then reviews in this order. Each item is pass / finding.

**B1. Gate re-run** — all gates pass in Claude's workspace and in CI.

**B2. Spec conformance** — every acceptance criterion is met by a test that would fail if the
behaviour were wrong. Claude mutates the code for the most important criteria (for example
removes the read-only guard, breaks canonicalisation) and confirms a test fails.

**B3. Safety review** (highest weight)
- Read-only guarantees: trace every network call path; confirm the guard sits on the only
  transport the code uses, including inside wrapped fwexpert objects.
- Credentials: follow each credential from `gai.secrets` to its use; confirm it is never
  logged, formatted into a string, stored, or passed to a subprocess on the command line.
- Command injection: ASA commands and any shell/subprocess use are built from allowlisted
  templates, never from device or ticket data.
- Database: parameterised SQL only; one transaction per device; audit row written.
- Untrusted input: Jira and device responses are treated as data (no `eval`, no `yaml.load`
  without `SafeLoader`, no f-string SQL, no path joins from names without sanitising).

**B4. Correctness** — logic read line by line against the spec: idempotency, missing/stale
handling, HA-pair handling, pagination end conditions, version differences (6.6.4 vs 7.0.x),
time zones (all `timestamptz`, UTC), error paths and exit codes.

**B5. Robustness** — one job per firewall (device lock held for the whole session); FMC token revoked and ASA SSH closed on success, error and SIGTERM; timeouts on every network call; bounded retries with backoff; FMC rate
limit respected; partial failures produce exit code 2; no unbounded memory (streams large
configs); re-running after a crash is safe.

**B5a. Runs without AI** — every job in the task is a script in `scripts/` named per
`AGENTS.md`; its `--help` alone is enough for an engineer to run it; it works from files
(`--input`/`--output`) with no agent involved; Claude runs each new script by hand from a
clean shell during the audit.

**B6. Maintainability** — types and models at module boundaries; no duplicated logic that
fwexpert already provides; functions small enough to test; names match the spec; no dead code.

**B7. Tests quality** — tests assert behaviour, not implementation; fixtures cover both FMC
versions; negative tests exist for each guard; no network access in unit tests
(`responses`/mocks only); no sleeps longer than 0.1 s.

**B8. Docs** — `docs/` reflects what the code does; how-to commands were actually run.

**B9. Portal: web, API and worker** (every portal PR; market standard: OWASP ASVS 4.0 Level 2,
WCAG 2.2 AA, OpenAPI contract-first). Claude marks each line pass, finding, or n/a with a reason.

*Authentication and session*
- Every route except `/health` requires a valid Keycloak token. Expired, wrongly signed,
  wrong-audience, wrong-issuer and `alg=none` tokens are rejected, each with a test.
- Tokens are never stored in `localStorage`; refresh is silent; sign-out ends the Keycloak session.
- Step-up MFA (`acr`/`auth_time` claim no older than 5 min) is checked server-side on final
  approval, immediate changes, reservation writes and the kill switch.

*Authorisation*
- Every endpoint declares one permission (`require(...)`), and there is a test **per role** for
  allowed and denied (generated table test: route × role → expected status). A new route without
  an entry in that table fails the guard test.
- Object-level checks (an engineer can't act on an item outside their scope; IDOR tests with
  another user's IDs).
- Separation of duties is enforced in the **database and** the API: the uploader and the reviewer can't
  give the final approval; the second approver of an immediate change is a different person;
  tests for every pair.
- An approval is bound to the plan sha256. Changing any plan byte voids it (DB trigger test).

*Input, files and output*
- Pydantic models with `extra="forbid"` on every request body; limits on sizes, list lengths and
  string lengths; IP/CIDR/VLAN fields are validated with `ipaddress`, not regex.
- Uploads: allowlisted types by magic bytes, not by extension (.docx, .msg, .eml, .pdf); size
  limit; .docx macros and external relationships refused; .msg/.eml parsed in the worker, never
  in the API process; stored under a generated name, never the user's file name.
- Downloads: an artifact is served by ID only, the path is resolved from the database, and
  traversal tests (`../`, encoded, symlink) fail. `Content-Disposition: attachment` and
  `X-Content-Type-Options: nosniff` are set.
- Device output and file content are rendered as text (Monaco read-only); no `dangerouslySetInnerHTML`
  on any data (lint rule).
- Security headers through Caddy: CSP without `unsafe-inline`/`unsafe-eval`, HSTS, frame-ancestors
  none, Referrer-Policy, Permissions-Policy. CORS is limited to the portal origin; cookies are
  `Secure; HttpOnly; SameSite=Strict`; state-changing requests are CSRF-safe.

*Jobs, devices and secrets*
- The API never imports `gai.secrets` or device drivers (guard). Only the worker reaches devices.
- A job runs only allowlisted scripts with arguments built as a list (no shell), validated by
  the script's own parser. Device names and command-set names come from the database, never raw from the request.
- Show commands: each one is matched against the platform allowlist **in the script** (not only in
  the UI); `configure`, `write`, `copy`, `reload`, `delete`, `debug`, `clear`, `|` to `redirect`/`tee`
  and line breaks are refused, each with a test.
- One job per device (joblock), a timeout per device, bounded parallelism. A failed device doesn't stop
  the batch. A cancel stops cleanly and closes the session.
- NetBox writes happen only in the `netbox-*-reserve.py` scripts, re-check under a lock, and
  are idempotent (guard and race test with two concurrent reservers).

*Live updates, performance, reliability*
- SSE streams require auth, are scoped to what the user may read, resume with `Last-Event-ID`
  and close on sign-out.
- Pagination on every list endpoint (max page size); no N+1 queries (query-count test); p95 API
  latency < 300 ms on the seeded data set (k6).
- Temporal workflows are deterministic (no I/O, time or random outside activities; replay
  test). Killing the worker mid-run resumes or fails safe.
- Every non-GET request writes an audit row, which a test checks per mutating endpoint.

*Web UI quality*
- TypeScript `strict`, ESLint (react, hooks, jsx-a11y, security) with zero warnings; the generated
  API client is in sync with the OpenAPI document (CI diff check).
- Every screen has loading, empty, error and permission-denied states (Storybook or component tests).
- The look follows `docs/design/design-system.md`: tokens and `StatusBadge` only (no hand-picked
  hex colours or status classes in pages; grep for `#[0-9a-fA-F]{6}` and `bg-(red|amber|emerald)-`
  outside `globals.css`, `tailwind.config.ts` and `status.ts`); primary actions deep blue, brand red
  only in the logo and active menu; shadcn components added with `shadcn@2.3.0`; the contrast test
  passes in light and dark.
- Playwright covers each user journey named in the task; axe-core has no serious or critical
  violations; it can be operated by keyboard only; it works at 1280 px and tablet width.

*Test strength (applies to Python and TypeScript)*
- Coverage floors: `gai/api`, `gai/worker`, `gai/drivers`, `gai/ipam` ≥ 90 % lines; `web/src` ≥ 80 %.
  Coverage never drops below the floor on `main`.
- **Mutation testing** (mutmut for Python, Stryker for TypeScript) on RBAC, separation of duties,
  approval binding, scheduling and window maths, the show-command allowlist and the IPAM
  free-space maths: mutation score ≥ 80 %, and surviving mutants are listed in the audit.
- Property-based tests (Hypothesis) for subnet/VLAN availability and config normalisation.

*Supply chain*
- Exact versions in `pyproject.toml`, `package-lock.json`, `deploy/versions.env`; Trivy (high and
  above fail), gitleaks, a licence check, Semgrep (`p/owasp-top-ten`, `p/python`, `p/typescript`), and
  a ZAP baseline against the running stack on every release PR.

**B10. Code review** — Claude reads every changed line as a senior reviewer: logic errors,
off-by-one and boundary cases, error handling and exit codes, resource leaks (sessions, files,
DB connections), concurrency and race conditions, time zones, idempotency, dead or duplicated
code, naming and readability. Each bug Claude fixes gets a regression test in the same commit
that fails without the fix.

Claude then fixes what it finds: code errors and bugs are fixed by Claude on the PR branch,
each with a regression test and a note per finding. Missing features, missing acceptance
criteria and larger rework go back to Antigravity as a numbered fix list in the same format as
a work-package task. If Antigravity fails the same finding twice, Claude may take the task over
and records "Escalated to Claude: reason, date" in the work package.

## C. Findings: severity, report and merge rule

| Severity | Meaning | Example | Merge? |
| --- | --- | --- | --- |
| **S1 Blocker** | Could change a firewall, leak a credential, corrupt data, or break install | a POST path that bypasses the read-only guard; password in a log line | No. Fixed before anything else. |
| **S2 Major** | Wrong result or missing acceptance criterion | HA pair stored as two devices; second run not idempotent | No |
| **S3 Minor** | Works, but fragile or unclear | missing timeout on one call; vague error message | Yes, with a tracked follow-up |
| **S4 Note** | Style or suggestion | naming, small refactor | Yes |

**Audit report** (Claude posts it as a PR review and keeps a copy in
`docs/qa/audits/WP-NN-TNN.md`):

```
# Audit WP-NN TNN — <PR title> (#<PR number>)
Date: YYYY-MM-DD   Commit audited: <sha>   Result: PASS | PASS WITH FOLLOW-UPS | FAIL

## Gate re-run
<check.sh summary from Claude's workspace>

## Acceptance criteria
| # | Criterion | Proven by | Verdict |

## Findings
| ID | Severity | Area (B1–B10) | File:line | Finding | Fix | Status (fixed by Claude / returned / follow-up) |

## Code review (B10)
| ID | File:line | Bug or error | Fix commit | Regression test |

## Portal checklist (B9, portal PRs only)
| Item | Verdict | Evidence (test name, report link) |

## Mutation checks
| Mutation | Expected failing test | Result |

Mutation score (tool run): <score> — surviving mutants: <list or none>

## Follow-ups carried forward
```

**Merge rule:** a PR merges only when the audit result is PASS or PASS WITH FOLLOW-UPS, CI is
green, and Hafiz approves.

## D. Lab audits (exit gates)

**D1. Install health (Step 1 gate).** From Hafiz's support bundle Claude checks: every container
healthy and restart count 0; database at the latest migration; NetBox API answers with the
generated token; Batfish answers a test question; OpenBao unsealed and its init file backed up;
the second install run finished without changes to data; no secret in the bundle.

**D2. WP-01 acceptance sheet** (`docs/qa/evidence/WP-01/acceptance.md`):

```
| Device | Field | Firewall UI / CLI value | GAI value | NetBox value | Match? |
| --- | --- | --- | --- | --- | --- |
| lab-ftd-66 | ACP UUID | ... | ... | n/a | yes |
| lab-ftd-66 | licence caps | BASE | {BASE} | n/a | yes |
| lab-ftd-66 | inside interface IP | 10.10.10.1/24 | ... | ... | yes |
```

Claude audits the sheet against the sanitized run JSONs and the database, confirms run 2 had
zero changes, confirms the deliberate lab change produced exactly one snapshot, and writes the
final `docs/qa/audits/WP-01-final.md`. WP-01 is complete when that report says PASS.
