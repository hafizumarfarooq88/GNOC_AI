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

Claude then fixes what it finds: small fixes are committed to the PR branch with a note per
finding; larger ones go back to Antigravity as a numbered fix list in the same format as a
work-package task.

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
| ID | Severity | Area (B1–B8) | File:line | Finding | Fix | Status (fixed by Claude / returned / follow-up) |

## Mutation checks
| Mutation | Expected failing test | Result |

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
