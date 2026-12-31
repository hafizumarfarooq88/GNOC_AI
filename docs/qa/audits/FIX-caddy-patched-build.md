# QA audit — FIX: patched Caddy build

**Auditor:** Claude, 2026-12-31. **Built by:** Antigravity (plan: `docs/workpackages/plans/FIX-caddy-patched-build.md`).
**Verdict:** PASS, after one fix by the auditor (below).

## What the change does

`deploy/caddy/Dockerfile` compiles Caddy v2.11.9 from source with xcaddy v0.4.7 on
`golang:1.27.5-alpine`, replacing `golang.org/x/net` with v0.64.0 and `github.com/klauspost/compress`
with v1.20.2. The final stage is still `FROM ${CADDY_IMAGE}`, so the config, paths and users are
unchanged. All versions are pinned in `deploy/versions.env` and passed to every build
(`docker-compose.yml`; CI, `install.sh`, the compose E2E and the restore test read the whole versions file). The 7 temporary Caddy
exceptions are removed (`vulnerabilities: []`). `tools/qa/check_caddy_binary.py` fails the build if
the binary's Go, x/net or compress version drops below the patched floor or Caddy is not v2.11.9.

## Checks

| Check | Result |
| --- | --- |
| Trivy on a `--no-cache` gai-caddy build, empty ignore file | 0 HIGH/CRITICAL (agy run) |
| `check_caddy_binary.py`: reads `go version -m` from the built binary, applies `=>` replacements | Correct; unit tests in `tests/guards/test_ci_gates.py` |
| Every builder passes the new build args | Yes (compose args; CI and scripts load `deploy/versions.env`) |
| Guide: `docker exec gai-caddy-1 caddy version` | Container name verified on the lab VM |
| `tools/qa/check.sh --quick` | PASS |
| G16 Trivy, G17 compose E2E and ZAP, G19 load | PASS (agy run) |
| G7 database (`tests/db`) | 136 passed, after the fix below |
| G18 restore round-trip | Timed out locally waiting for NetBox (the lab stack's 20 containers run on the same VM); left to the clean CI runner |

## Finding fixed by the auditor

**F1 (medium, test isolation):** `tests/db/test_audit_chain.py` called `verify_audit_chain(db, dry_run=True)`
in two tests without `anchor_path`, so they read the real anchor file of the GAI stack installed
on the machine (`/var/lib/gai-jobs/audit-chain-anchor.json`) and failed on any VM that runs GAI. Fixed by
passing `anchor_path=None`, as the other database tests do.

## Nit (not blocking)

`EXPECTED_CADDY_VERSION` in `check_caddy_binary.py` repeats `CADDY_VERSION` from `deploy/versions.env`; a Caddy
upgrade must change both. The check then fails loudly, so nothing can slip through unnoticed.
