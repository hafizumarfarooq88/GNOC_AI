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
    deploy/systemd/user/install-timers.sh deploy/systemd/gai-job
else
  FAIL+=("G5 shellcheck (not installed: sudo apt-get install -y shellcheck)")
fi

# G6. Compose file renders with dummy secrets.
compose_ok() {
  ( set -a
    # shellcheck source=deploy/versions.env
    . deploy/versions.env
    for v in POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD GAI_API_DB_PASSWORD NETBOX_DB_PASSWORD VALKEY_PASSWORD \
             NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER NETBOX_ADMIN_PASSWORD \
             KEYCLOAK_DB_PASSWORD TEMPORAL_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD; do export "$v=qa"; done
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
  } | docker exec -i "$name" psql -v ON_ERROR_STOP=1 -U postgres -d gai_test -q >/dev/null || rc=1
  ( cd db && alembic upgrade head && alembic downgrade base && alembic upgrade head ) || rc=1
  python3 -m pytest -q tests/db || rc=1
  docker rm -f "$name" >/dev/null 2>&1
  return $rc
}
if (( QUICK )); then skip "G7 database" "--quick"
elif docker_up; then gate "G7 database" db_gate
else skip "G7 database" "Docker daemon not reachable (CI runs this gate on every PR)"; fi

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

printf '\n================ QA SUMMARY ================\n'
for g in "${PASS[@]}"; do printf 'PASS  %s\n' "$g"; done
for g in "${SKIP[@]}"; do printf 'SKIP  %s\n' "$g"; done
for g in "${FAIL[@]}"; do printf 'FAIL  %s\n' "$g"; done
(( ${#FAIL[@]} == 0 )) || { echo "RESULT: FAIL"; exit 1; }
echo "RESULT: PASS"
