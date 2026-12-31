# Implementation Plan — FIX-caddy-patched-build

## Goal

Compile Caddy `v2.11.9` from source inside `deploy/caddy/Dockerfile` using a pinned Go `1.27.5` Alpine builder image, pinned `xcaddy`, and patched Go module versions (`golang.org/x/net@v0.64.0`, `github.com/klauspost/compress@v1.20.2`) so `gai-caddy` has zero `HIGH`/`CRITICAL` CVEs in Trivy (`aquasec/trivy:0.76.2 --ignore-unfixed`) and the 7 temporary Caddy exceptions in `deploy/qa/trivy-ignore.yml` can be removed cleanly.

## Pinned Versions (added to `deploy/versions.env`)

- `CADDY_GO_IMAGE=golang:1.27.5-alpine` (verified via Docker Hub manifest and container `go version`: `go1.27.5 linux/amd64`)
- `XCADDY_VERSION=v0.4.7` (verified on `proxy.golang.org/github.com/caddyserver/xcaddy/@latest`)
- `CADDY_VERSION=v2.11.9` (matches upstream `CADDY_IMAGE=caddy:2.11.9-alpine`)
- `CADDY_X_NET_VERSION=v0.64.0` (fixes `CVE-2026-78661` and `CVE-2026-97044`)
- `CADDY_COMPRESS_VERSION=v1.20.2` (fixes `CVE-2026-116591`)

## Build Design

1. `deploy/caddy/Dockerfile`:
   - Keep stage 1 (`web-build` on `FROM ${NODE_IMAGE}`) untouched.
   - Add stage 2 (`caddy-build` on `FROM ${CADDY_GO_IMAGE} AS caddy-build`):
     - `ENV CGO_ENABLED=0`
     - `go install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}"`
     - `xcaddy build "${CADDY_VERSION}" --replace "golang.org/x/net=golang.org/x/net@${CADDY_X_NET_VERSION}" --replace "github.com/klauspost/compress=github.com/klauspost/compress@${CADDY_COMPRESS_VERSION}" --output /tmp/caddy`
     - Note: `--replace` is used instead of `--with` because `golang.org/x/net` and `github.com/klauspost/compress` have no root Go package; `--replace` updates `go.mod` without adding blank imports or extra plugins, keeping only Caddy's standard modules (`github.com/caddyserver/caddy/v2/modules/standard`).
   - Keep final stage (`FROM ${CADDY_IMAGE}` + `RUN apk upgrade --no-cache libcrypto3 libssl3 busybox busybox-binsh ssl_client`), and add `COPY --from=caddy-build --chmod=0755 /tmp/caddy /usr/bin/caddy` before `COPY --from=web-build /app/web/dist /srv/portal`.
2. Build args propagation:
   - `deploy/compose/docker-compose.yml` (`services.caddy.build.args`): add `CADDY_GO_IMAGE`, `XCADDY_VERSION`, `CADDY_VERSION`, `CADDY_X_NET_VERSION`, `CADDY_COMPRESS_VERSION` from `${...}`. This covers `install.sh` (`compose build api caddy worker`), `tools/qa/ci-compose-e2e.sh` (`dc build ... caddy`), and `tools/qa/ci-restore-test.sh` (`compose build ... caddy`), all of which load `deploy/versions.env`.
   - `tools/qa/check.sh` (`trivy_gate`): read the new variables from `deploy/versions.env` and pass them as `--build-arg` to `docker build -t gai-caddy:qa-scan`, then run `python3 tools/qa/check_caddy_binary.py --image gai-caddy:qa-scan --go-image "$caddy_go_image"`.
   - `.github/workflows/ci.yml` (`trivy` job): pass all new `--build-arg` flags to `docker build -t gai-caddy:qa-scan` and run `python3 tools/qa/check_caddy_binary.py --image gai-caddy:qa-scan --go-image "$CADDY_GO_IMAGE"`.

## Trivy Allowlist & Verification Checks

1. `deploy/qa/trivy-ignore.yml`: remove all 7 Caddy CVE entries, leaving `vulnerabilities: []`. `tools/qa/check_trivy_allowlist.py` already handles empty `vulnerabilities: []` lists cleanly (`0 active entries`) while continuing to reject missing `vulnerabilities`, missing/invalid fields, or expired dates.
2. `tools/qa/check_caddy_binary.py`:
   - Parses `caddy version` output and `go version -m` output (correctly resolving `=>` replacement lines after `dep` lines).
   - Asserts Go >= `1.27.5`, `golang.org/x/net` >= `v0.64.0`, `github.com/klauspost/compress` >= `v1.20.2`, and `caddy version` starts with `v2.11.9`.
   - Extracts `/usr/bin/caddy` via `docker create` + `docker cp` and runs `go version -m` inside the pinned `CADDY_GO_IMAGE`.
3. `tests/guards/test_ci_gates.py`:
   - Tests that `deploy/versions.env` pins `CADDY_GO_IMAGE` (>= `1.27.5`), `XCADDY_VERSION`, `CADDY_VERSION`, `CADDY_X_NET_VERSION`, and `CADDY_COMPRESS_VERSION` without `:latest`.
   - Tests that `deploy/qa/trivy-ignore.yml` is empty (`active_ids == []`) and `check_trivy_allowlist.py` accepts an explicit `vulnerabilities: []` file while still rejecting expired/missing-reason entries.
   - Tests `check_caddy_binary.check_caddy_build_info()` on patched `go version -m` output (both direct and `=>` replace forms) and on planted vulnerable outputs (`go1.27.3`, `x/net v0.60.0`, `klauspost/compress v1.20.1`, wrong `caddy version`).
   - Tests that `deploy/compose/docker-compose.yml`, `tools/qa/check.sh`, and `.github/workflows/ci.yml` pass `CADDY_GO_IMAGE` and `XCADDY_VERSION` (and invoke `check_caddy_binary.py`).

## Documentation Updates

- `docs/how-to/01-deploy-gai-on-a-new-vm.md`: explain in plain words under the portal services list and Part E why GAI builds Caddy from source, and document checking the running binary with `docker exec gai-caddy-1 caddy version` (expected output `v2.11.9 ...` and failure steps).
- `docs/how-to/08-operate-the-portal.md`: replace the stale note about 7 accepted Caddy CVEs in Part I with the compiled-Caddy fix and post-upgrade `docker exec gai-caddy-1 caddy version` verification step.

## Files to Touch

- `docs/workpackages/plans/FIX-caddy-patched-build.md` (this plan)
- `deploy/versions.env`
- `deploy/caddy/Dockerfile`
- `deploy/compose/docker-compose.yml`
- `deploy/qa/trivy-ignore.yml`
- `tools/qa/check_caddy_binary.py`
- `tools/qa/check.sh`
- `.github/workflows/ci.yml`
- `tests/guards/test_ci_gates.py`
- `docs/how-to/01-deploy-gai-on-a-new-vm.md`
- `docs/how-to/08-operate-the-portal.md`

## Blocked

The patched Caddy implementation, empty `deploy/qa/trivy-ignore.yml`, `tools/qa/check_caddy_binary.py`, guard tests, fresh `--no-cache` Trivy scan (`G16`), `tools/qa/check.sh --quick`, and live compose Playwright + ZAP (`G17`) all pass. Full `tools/qa/check.sh` returned `RESULT: FAIL` on two unrelated pre-existing gates on this lab VM:

1. **`G7 database` (`tests/db/test_audit_chain.py::test_trigger_fills_chain_and_overwrites_spoofed_values` and `test_repeatable_read_blocks_fork_with_unique_error`):** both tests call `verify_audit_chain(db, dry_run=True)` without an `anchor_path` override, so `gai/db.py` falls back to `/var/lib/gai-jobs/audit-chain-anchor.json` (present on this host from the running lab stack) and fails against the ephemeral 2-row `gai_test` database. Setting an isolated `GAI_AUDIT_ANCHOR_FILE` in `tools/qa/check.sh` (`db_gate`) or removing the host file is outside this task's Caddy scope and host rules.
2. **`G18 restore round-trip` (`tools/qa/ci-restore-test.sh`):** fails at `wait_healthy netbox 360` (`[FAIL] netbox not healthy after 360s (state: starting)`) both inside `tools/qa/check.sh` and when `ci-restore-test.sh` is run standalone, because NetBox `v4.7.2` initial Django migrations (`Removing stale content types`, `Running trace_paths`) take more than 360s while the 20-container installed `gai-*` lab stack is running on this VM. Raising `ci-restore-test.sh`'s NetBox timeout or touching the lab stack is outside this task's scope.
