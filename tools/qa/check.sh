#!/usr/bin/env bash
# GAI quality gate. Every change (by Antigravity, Claude or Hafiz) must pass this before a PR.
#
#   tools/qa/check.sh            run every gate
#   tools/qa/check.sh --quick    skip the database gate (no Docker needed)
#
# The database gate starts a throwaway pgvector container on port 55432 and removes it
# afterwards. It never touches the GAI stack installed under /opt/gai.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1
QUICK=0
[[ "${1:-}" == "--quick" ]] && QUICK=1

PASS=(); FAIL=(); SKIP=()
gate() {   # gate "<name>" <command...>
  local name="$1"; shift
  printf '\n=== %s ===\n' "$name"
  if "$@"; then PASS+=("$name"); else FAIL+=("$name"); fi
}
skip() { printf '\n=== %s === SKIPPED: %s\n' "$1" "$2"; SKIP+=("$1"); }
have() { command -v "$1" >/dev/null 2>&1; }
docker_up() { have docker && docker info >/dev/null 2>&1; }

# G1. Repository guards: no LLM calls in the deterministic path, no secrets, read-only collectors.
gate "G1 guard tests" python3 -m pytest -q tests/guards

# G2. Cisco Firewall Expert toolkit must keep every existing test passing.
gate "G2 fwexpert tests" bash -c 'cd fwexpert && python3 -m pytest -q'

# G3. GAI package unit and API tests (exist from WP-01 onwards).
if [[ -d tests/unit ]]; then
  gate "G3 unit tests" python3 -m pytest -q tests/unit
else
  skip "G3 unit tests" "tests/unit does not exist yet"
fi
if [[ -d tests/api ]]; then
  gate "G3a API tests" python3 -m pytest -q tests/api
fi
if [[ -d tests/worker ]]; then
  gate "G3b worker tests" python3 -m pytest -q tests/worker --ignore=tests/worker/test_kill_restart_integration.py
fi

# G4. Lint and type checks on the gai package (fwexpert is imported unchanged, so it is excluded).
if [[ -d gai ]]; then
  if have ruff; then gate "G4 ruff" ruff check gai tests; else FAIL+=("G4 ruff (not installed: pip install ruff)"); fi
  if have mypy; then gate "G4 mypy" mypy gai; else FAIL+=("G4 mypy (not installed: pip install mypy)"); fi
else
  skip "G4 lint" "gai/ package does not exist yet"
fi

# G5. Shell scripts.
if have shellcheck; then
  gate "G5 shellcheck" shellcheck -x -P . -s bash install.sh bin/gaictl deploy/lib.sh tools/qa/check.sh \
    tools/qa/ci-compose-e2e.sh tools/qa/ci-load-test.sh deploy/systemd/user/install-timers.sh deploy/systemd/gai-job
else
  FAIL+=("G5 shellcheck (not installed: sudo apt-get install -y shellcheck)")
fi

# G6. Compose file renders with dummy secrets.
compose_ok() {
  ( set -a
    # shellcheck source=deploy/versions.env
    . deploy/versions.env
    for v in POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD GAI_API_DB_PASSWORD GAI_WORKER_DB_PASSWORD NETBOX_DB_PASSWORD VALKEY_PASSWORD \
             NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER NETBOX_ADMIN_PASSWORD \
             KEYCLOAK_DB_PASSWORD TEMPORAL_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD \
             GRAFANA_ADMIN_PASSWORD KEYCLOAK_GRAFANA_CLIENT_SECRET; do export "$v=qa"; done
    docker compose -f deploy/compose/docker-compose.yml --profile tools config --quiet )
}
if have docker; then gate "G6 compose config" compose_ok; else skip "G6 compose config" "docker not available"; fi

# G7. Database: all migrations up, down and up again, then the schema tests.
db_gate() {
  local name=gai-qa-pg rc=0 image
  image=$(grep '^POSTGRES_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker rm -f "$name" >/dev/null 2>&1
  docker run -d --name "$name" -e POSTGRES_PASSWORD=qa -e POSTGRES_DB=gai_test \
    -p 127.0.0.1:55432:5432 "$image" >/dev/null || return 1
  for _ in $(seq 1 60); do docker exec "$name" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
  sleep 2
  export GAI_TEST_DATABASE_URL="postgresql+psycopg://postgres:qa@127.0.0.1:55432/gai_test"
  export GAI_DATABASE_URL="$GAI_TEST_DATABASE_URL"
  {
    printf "SELECT set_config('gai.api_db_pw', 'qa', false);\n"
    cat db/ensure_gai_api_role.sql
    printf "SELECT set_config('gai.worker_db_pw', 'qa', false);\n"
    cat db/ensure_gai_worker_role.sql
  } | docker exec -i "$name" psql -v ON_ERROR_STOP=1 -U postgres -d gai_test -q >/dev/null || rc=1
  ( cd db && alembic upgrade head && alembic downgrade base && alembic upgrade head ) || rc=1
  python3 -m pytest -q tests/db || rc=1
  docker rm -f "$name" >/dev/null 2>&1
  return $rc
}
if (( QUICK )); then skip "G7 database" "--quick"
elif docker_up; then gate "G7 database" db_gate
else skip "G7 database" "Docker daemon not reachable (CI runs this gate on every PR)"; fi

# G7a. Worker kill-restart integration against real Temporal dev server + Postgres.
worker_integration_gate() {
  local pg_name=gai-qa-pg-worker tm_name=gai-qa-temporal rc=0 pg_image tm_image
  pg_image=$(grep '^POSTGRES_IMAGE=' deploy/versions.env | cut -d= -f2)
  tm_image=$(grep '^TEMPORAL_ADMIN_TOOLS_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker rm -f "$pg_name" "$tm_name" >/dev/null 2>&1 || true
  docker run -d --name "$pg_name" -e POSTGRES_PASSWORD=qa -e POSTGRES_DB=gai_test \
    -p 127.0.0.1:55432:5432 "$pg_image" >/dev/null || return 1
  docker run -d --name "$tm_name" --entrypoint temporal -p 127.0.0.1:57233:7233 \
    "$tm_image" server start-dev --ip 0.0.0.0 --port 7233 --namespace gai --headless >/dev/null || {
    docker rm -f "$pg_name" >/dev/null 2>&1
    return 1
  }
  for _ in $(seq 1 60); do docker exec "$pg_name" pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
  python3 - <<'PY' || rc=1
import socket, time
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", 57233), timeout=1):
            raise SystemExit(0)
    except OSError:
        time.sleep(0.5)
raise SystemExit(1)
PY
  if (( rc == 0 )); then
    export GAI_TEST_DATABASE_URL="postgresql+psycopg://postgres:qa@127.0.0.1:55432/gai_test"
    export GAI_DATABASE_URL="$GAI_TEST_DATABASE_URL"
    export GAI_TEST_TEMPORAL_ADDRESS="127.0.0.1:57233"
    export GAI_TEST_TEMPORAL_NAMESPACE="gai"
    {
      printf "SELECT set_config('gai.api_db_pw', 'qa', false);\n"
      cat db/ensure_gai_api_role.sql
      printf "SELECT set_config('gai.worker_db_pw', 'qa', false);\n"
      cat db/ensure_gai_worker_role.sql
    } | docker exec -i "$pg_name" psql -v ON_ERROR_STOP=1 -U postgres -d gai_test -q >/dev/null || rc=1
    ( cd db && alembic upgrade head ) || rc=1
    if (( rc == 0 )); then
      python3 -m pytest -v -rs tests/worker/test_kill_restart_integration.py || rc=1
    fi
  fi
  docker rm -f "$pg_name" "$tm_name" >/dev/null 2>&1 || true
  return $rc
}
if (( QUICK )); then skip "G7a worker integration" "--quick"
elif docker_up; then gate "G7a worker integration" worker_integration_gate
else skip "G7a worker integration" "Docker daemon and Temporal dev server not available (never auto-passed)"; fi

# G7b. OpenBao write-only ACL verification against real OpenBao dev server (WP-10 T11).
openbao_acl_gate() {
  local ob_name=gai-qa-openbao rc=0 ob_image
  ob_image=$(grep '^OPENBAO_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker rm -f "$ob_name" >/dev/null 2>&1 || true
  docker run -d --name "$ob_name" -e BAO_DEV_ROOT_TOKEN_ID=qa-root -e BAO_DEV_LISTEN_ADDRESS=0.0.0.0:8200 \
    -p 127.0.0.1:58200:8200 "$ob_image" server -dev >/dev/null || return 1
  local tok
  tok="$(python3 - <<'PY'
import json, pathlib, time, urllib.request
addr = "http://127.0.0.1:58200"
root_headers = {"X-Vault-Token": "qa-root", "Content-Type": "application/json"}
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    try:
        urllib.request.urlopen(f"{addr}/v1/sys/health", timeout=1)
        break
    except Exception:
        time.sleep(0.3)
else:
    raise SystemExit("OpenBao dev server did not become ready")
hcl = pathlib.Path("deploy/openbao/gai-api-secret-write.hcl").read_text(encoding="utf-8")
req = urllib.request.Request(
    f"{addr}/v1/sys/policies/acl/gai-api-secret-write",
    data=json.dumps({"policy": hcl}).encode("utf-8"),
    headers=root_headers,
    method="PUT",
)
urllib.request.urlopen(req, timeout=5)
tok_req = urllib.request.Request(
    f"{addr}/v1/auth/token/create",
    data=json.dumps({"policies": ["gai-api-secret-write"], "no_parent": True}).encode("utf-8"),
    headers=root_headers,
    method="POST",
)
with urllib.request.urlopen(tok_req, timeout=5) as resp:
    print(json.loads(resp.read())["auth"]["client_token"])
PY
)" || rc=1
  if (( rc == 0 )) && [[ -n "$tok" ]]; then
    export GAI_TEST_OPENBAO_ADDR="http://127.0.0.1:58200"
    export GAI_TEST_OPENBAO_WRITE_TOKEN="$tok"
    python3 -m pytest -v -rs tests/unit/test_secret_sink.py -k openbao_dev || rc=1
  else
    rc=1
  fi
  docker rm -f "$ob_name" >/dev/null 2>&1 || true
  return $rc
}
if (( QUICK )); then skip "G7b openbao ACL policy" "--quick"
elif docker_up; then gate "G7b openbao ACL policy" openbao_acl_gate
else skip "G7b openbao ACL policy" "Docker daemon not available (CI runs this gate on every PR)"; fi

# G8. How-to guide rule: install/operate changes must update docs/how-to in the same change.
howto_gate() {
  local base changed
  base=$(git merge-base HEAD origin/main 2>/dev/null) || { echo "no origin/main to compare; skipped"; return 0; }
  changed=$(git diff --name-only "$base"...HEAD; git diff --name-only; git diff --name-only --cached)
  if grep -qE '^(install\.sh|bin/gaictl|deploy/)' <<<"$changed" && ! grep -q '^docs/how-to/' <<<"$changed"; then
    echo "install.sh, gaictl or deploy/ changed but docs/how-to/ did not."; return 1
  fi
}
gate "G8 how-to updated" howto_gate

# G9. OPA policy tests (gai.approval and system.authz).
opa_gate() {
  local opa_image
  opa_image=$(grep '^OPA_IMAGE=' deploy/versions.env | cut -d= -f2)
  if have opa; then
    opa test -v deploy/opa
  else
    docker run --rm -v "$ROOT/deploy/opa:/policies:ro" --entrypoint /opa "$opa_image" test -v /policies
  fi
}
if have opa || docker_up; then gate "G9 opa policy tests" opa_gate
else skip "G9 opa policy tests" "opa CLI and Docker daemon not available"; fi

# G9a. Observability config & Prometheus alert unit tests (`promtool` / `amtool`).
observability_gate() {
  local prom_image am_image tmp_dir rc=0
  prom_image=$(grep '^PROMETHEUS_IMAGE=' deploy/versions.env | cut -d= -f2)
  am_image=$(grep '^ALERTMANAGER_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker run --rm --entrypoint promtool -v "$ROOT/deploy/prometheus:/etc/prometheus:ro" \
    "$prom_image" check config /etc/prometheus/prometheus.yml || return 1
  docker run --rm --entrypoint promtool -v "$ROOT/deploy/prometheus:/etc/prometheus:ro" \
    "$prom_image" test rules /etc/prometheus/alerts_test.yml || return 1
  tmp_dir="$(mktemp -d)"
  bash -c 'source "$1"; GAI_SMTP_HOST="" render_alertmanager_config "$2"' _ "$ROOT/deploy/lib.sh" "$tmp_dir" || rc=1
  if (( rc == 0 )); then
    docker run --rm --entrypoint amtool -v "$tmp_dir/alertmanager.yml:/etc/am/alertmanager.yml:ro" \
      "$am_image" check-config /etc/am/alertmanager.yml || rc=1
  fi
  rm -rf "$tmp_dir"
  return "$rc"
}
if docker_up; then gate "G9a observability & promtool alerts" observability_gate
else skip "G9a observability & promtool alerts" "Docker daemon not available"; fi

# G10. Web design-system guard (always runs, including with --quick).
gate "G10 web design guard" bash tools/qa/web-design-guard.sh

# G11. Web lint, typecheck, Vitest coverage, Vite build & OpenAPI sync (pinned NODE_IMAGE).
web_node_gate() {
  local node_image rc=0
  node_image=$(grep '^NODE_IMAGE=' deploy/versions.env | cut -d= -f2)
  python3 -m gai.api.app --dump-openapi "$ROOT/web/.qa-openapi.json" || return 1
  docker run --rm -u "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/web -e HOME=/tmp "$node_image" \
    bash -lc '
      set -euo pipefail
      if [[ ! -d node_modules || package-lock.json -nt node_modules/.package-lock.json ]]; then
        npm ci
      fi
      ./node_modules/.bin/openapi-typescript .qa-openapi.json -o .qa-schema.d.ts
      diff -u src/api/schema.d.ts .qa-schema.d.ts
      npm run lint
      npm run typecheck
      npm run test:coverage
      npm run build
    ' || rc=1
  rm -f "$ROOT/web/.qa-openapi.json" "$ROOT/web/.qa-schema.d.ts"
  return "$rc"
}
if (( QUICK )); then skip "G11 web lint, typecheck, unit & build" "--quick"
elif docker_up; then gate "G11 web lint, typecheck, unit & build" web_node_gate
else FAIL+=("G11 web lint, typecheck, unit & build (Docker daemon not reachable)"); fi

# G12. Web Playwright E2E, axe-core WCAG 2.2 AA & Lighthouse >= 90 (pinned PLAYWRIGHT_IMAGE).
web_playwright_gate() {
  local pw_image
  pw_image=$(grep '^PLAYWRIGHT_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker run --rm --ipc=host -u "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/web -e HOME=/tmp \
    -e PLAYWRIGHT_BROWSERS_PATH=/ms-playwright "$pw_image" \
    bash -lc 'set -euo pipefail; ./node_modules/.bin/playwright test && node e2e/lighthouse.mjs'
}
if (( QUICK )); then skip "G12 web E2E, axe & Lighthouse" "--quick"
elif docker_up; then gate "G12 web E2E, axe & Lighthouse" web_playwright_gate
else FAIL+=("G12 web E2E, axe & Lighthouse (Docker daemon not reachable)"); fi

# G13. Hashed Python requirement lockfiles (api, worker, tools).
lockfiles_gate() {
  python3 tools/qa/check_locks.py || return 1
  if (( QUICK )); then
    return 0
  fi
  if have uv; then
    local rc=0
    python3 tools/qa/check_locks.py --verify-compile || rc=$?
    if (( rc == 2 )); then
      skip "G13a lockfile uv compile diff" "uv compile unreachable (PyPI offline)"
      return 0
    elif (( rc != 0 )); then
      return 1
    fi
  else
    skip "G13a lockfile uv compile diff" "uv CLI not installed"
  fi
}
gate "G13 lockfiles" lockfiles_gate

# G14. Dependency copyleft/unknown licence check.
licenses_gate() {
  local rc=0
  python3 tools/qa/check_licenses.py || rc=$?
  if (( rc == 0 )); then
    return 0
  elif (( rc == 2 )); then
    skip "G14a full resolved PyPI licenses" "not all lockfile Python packages installed in local venv"
    python3 tools/qa/check_licenses.py --allow-uninstalled-pypi || return 1
    return 0
  fi
  return 1
}
gate "G14 licenses" licenses_gate

# G15. Gitleaks secret scan over full git history (pinned GITLEAKS_IMAGE).
gitleaks_gate() {
  local gl_image
  gl_image=$(grep '^GITLEAKS_IMAGE=' deploy/versions.env | cut -d= -f2)
  docker run --rm -v "$ROOT:/repo:ro" "$gl_image" git /repo \
    --log-opts="--all" \
    --gitleaks-ignore-path=/repo/.gitleaksignore \
    --config=/repo/deploy/qa/gitleaks.toml \
    --redact
}
if (( QUICK )); then skip "G15 gitleaks history" "--quick"
elif docker_up; then gate "G15 gitleaks history" gitleaks_gate
else skip "G15 gitleaks history" "Docker daemon not available"; fi

# G16. Trivy vulnerability scan (allowlist expiry always checked; images + fs when Docker available).
gate "G16a trivy allowlist" python3 tools/qa/check_trivy_allowlist.py
trivy_gate() {
  local trivy_image py_image node_image caddy_image caddy_go_image xcaddy_version caddy_version caddy_x_net_version caddy_compress_version tmp_ign cache_dir rc=0
  trivy_image=$(grep '^TRIVY_IMAGE=' deploy/versions.env | cut -d= -f2)
  py_image=$(grep '^PYTHON_BASE_IMAGE=' deploy/versions.env | cut -d= -f2)
  node_image=$(grep '^NODE_IMAGE=' deploy/versions.env | cut -d= -f2)
  caddy_image=$(grep '^CADDY_IMAGE=' deploy/versions.env | cut -d= -f2)
  caddy_go_image=$(grep '^CADDY_GO_IMAGE=' deploy/versions.env | cut -d= -f2)
  xcaddy_version=$(grep '^XCADDY_VERSION=' deploy/versions.env | cut -d= -f2)
  caddy_version=$(grep '^CADDY_VERSION=' deploy/versions.env | cut -d= -f2)
  caddy_x_net_version=$(grep '^CADDY_X_NET_VERSION=' deploy/versions.env | cut -d= -f2)
  caddy_compress_version=$(grep '^CADDY_COMPRESS_VERSION=' deploy/versions.env | cut -d= -f2)

  tmp_ign="$(mktemp /tmp/gai-trivy-ign.XXXXXX)"
  cache_dir="${TRIVY_CACHE_DIR:-/tmp/gai-trivy-cache}"
  mkdir -p "$cache_dir"
  python3 tools/qa/check_trivy_allowlist.py --emit-ignorefile "$tmp_ign" || { rm -f "$tmp_ign"; return 1; }

  # Build GAI images under qa-scan tags: never retag the lab stack's gai-*:local images.
  docker build -q -t gai-api:qa-scan --build-arg "BASE_IMAGE=$py_image" -f deploy/api/Dockerfile . >/dev/null || rc=1
  docker build -q -t gai-worker:qa-scan --build-arg "BASE_IMAGE=$py_image" -f deploy/worker/Dockerfile . >/dev/null || rc=1
  docker build -q -t gai-tools:qa-scan --build-arg "BASE_IMAGE=$py_image" -f deploy/tools/Dockerfile deploy/tools >/dev/null || rc=1
  docker build -q -t gai-caddy:qa-scan \
    --build-arg "NODE_IMAGE=$node_image" \
    --build-arg "CADDY_IMAGE=$caddy_image" \
    --build-arg "CADDY_GO_IMAGE=$caddy_go_image" \
    --build-arg "XCADDY_VERSION=$xcaddy_version" \
    --build-arg "CADDY_VERSION=$caddy_version" \
    --build-arg "CADDY_X_NET_VERSION=$caddy_x_net_version" \
    --build-arg "CADDY_COMPRESS_VERSION=$caddy_compress_version" \
    -f deploy/caddy/Dockerfile . >/dev/null || rc=1

  if (( rc == 0 )); then
    python3 tools/qa/check_caddy_binary.py --image gai-caddy:qa-scan --go-image "$caddy_go_image" || rc=1
  fi

  if (( rc == 0 )); then
    local fs_out
    if ! fs_out="$(docker run --rm -v "$ROOT:/repo:ro" -v "$tmp_ign:/tmp/trivy.ignore:ro" -v "$cache_dir:/root/.cache/trivy" \
        "$trivy_image" fs --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
        --ignorefile /tmp/trivy.ignore --skip-dirs /repo/.venv --skip-dirs /repo/web/node_modules /repo 2>&1)"; then
      if grep -qiE "DB error|failed to download vulnerability DB|timeout|connection refused|temporary failure" <<<"$fs_out" \
          && [[ ! -f "$cache_dir/db/trivy.db" ]]; then
        printf '%s\n' "$fs_out" >&2
        rm -f "$tmp_ign"
        return 2
      fi
      printf '%s\n' "$fs_out" >&2
      rc=1
    fi
  fi

  if (( rc == 0 )); then
    for img in gai-api:qa-scan gai-worker:qa-scan gai-tools:qa-scan gai-caddy:qa-scan; do
      docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
        -v "$tmp_ign:/tmp/trivy.ignore:ro" -v "$cache_dir:/root/.cache/trivy" \
        "$trivy_image" image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 \
        --ignorefile /tmp/trivy.ignore "$img" || { rc=1; break; }
    done
  fi

  # Planted-problem self-test: Trivy must exit non-zero on synthetic vulnerable SBOM fixture.
  if (( rc == 0 )); then
    if docker run --rm -v "$ROOT/tests/fixtures/qa:/fx:ro" -v "$cache_dir:/root/.cache/trivy" \
        "$trivy_image" sbom --severity HIGH,CRITICAL --exit-code 1 /fx/vulnerable-sbom.cdx.json >/dev/null 2>&1; then
      echo "Planted Trivy SBOM CVE fixture unexpectedly passed!" >&2
      rc=1
    fi
  fi

  rm -f "$tmp_ign"
  return "$rc"
}
if (( QUICK )); then skip "G16 trivy scan" "--quick"
elif docker_up; then
  printf '\n=== %s ===\n' "G16 trivy scan"
  trivy_rc=0
  trivy_gate || trivy_rc=$?
  if (( trivy_rc == 0 )); then PASS+=("G16 trivy scan")
  elif (( trivy_rc == 2 )); then skip "G16 trivy scan" "Trivy vulnerability DB unavailable offline"
  else FAIL+=("G16 trivy scan"); fi
else skip "G16 trivy scan" "Docker daemon not available"; fi

# G17. Isolated Compose-stack Playwright E2E + OWASP ZAP baseline through Caddy.
if (( QUICK )); then skip "G17 compose E2E & ZAP" "--quick"
elif docker_up; then gate "G17 compose E2E & ZAP" bash tools/qa/ci-compose-e2e.sh
else skip "G17 compose E2E & ZAP" "Docker daemon not available"; fi

# G18. Isolated Backup & Restore round-trip gate (pgBackRest WAL + age encryption + OpenBao + Keycloak + NetBox).
if (( QUICK )); then skip "G18 restore round-trip" "--quick"
elif docker_up; then gate "G18 restore round-trip" bash tools/qa/ci-restore-test.sh
else skip "G18 restore round-trip" "Docker daemon not available"; fi

# G19. 100k-FCR Read API Locust load benchmark (50 concurrent users, p95 < 300 ms).
if (( QUICK )); then skip "G19 read api 100k load test" "--quick"
elif docker_up; then gate "G19 read api 100k load test" bash tools/qa/ci-load-test.sh
else skip "G19 read api 100k load test" "Docker daemon not available"; fi

printf '\n================ QA SUMMARY ================\n'
for g in "${PASS[@]}"; do printf 'PASS  %s\n' "$g"; done
for g in "${SKIP[@]}"; do printf 'SKIP  %s\n' "$g"; done
for g in "${FAIL[@]}"; do printf 'FAIL  %s\n' "$g"; done
(( ${#FAIL[@]} == 0 )) || { echo "RESULT: FAIL"; exit 1; }
echo "RESULT: PASS"
