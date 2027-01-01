#!/usr/bin/env bash
# Isolated non-sudo Docker Compose E2E (Playwright + OWASP ZAP baseline) runner for WP-10 T7.
# Condition C1: Refuses COMPOSE_PROJECT_NAME=gai, uses -p gai-e2e only, no host ports, no /run/gai mounts.
# Condition C2: Injects E2E user + TOTP credential at runtime via Keycloak Admin CLI; realm JSON stays clean.
set -Eeuo pipefail

if [[ "${COMPOSE_PROJECT_NAME:-}" == "gai" ]]; then
  echo "ERROR: COMPOSE_PROJECT_NAME=gai is forbidden; E2E uses an isolated -p gai-e2e project." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

set -a
# shellcheck source=deploy/versions.env
. "$ROOT/deploy/versions.env"
set +a

E2E_PROJECT="gai-e2e"
E2E_RUN_DIR="$(mktemp -d /tmp/gai-e2e.XXXXXX)"
E2E_ENV_FILE="$E2E_RUN_DIR/stack.env"

cleanup() {
  local rc=$?
  set +e
  docker compose -p "$E2E_PROJECT" \
    --env-file "$E2E_ENV_FILE" \
    --project-directory "$ROOT/deploy/compose" \
    -f "$ROOT/deploy/compose/docker-compose.yml" \
    -f "$ROOT/deploy/compose/docker-compose.e2e.yml" \
    --profile tools --profile e2e \
    down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$E2E_RUN_DIR"
  exit "$rc"
}
trap cleanup EXIT

dc() {
  docker compose -p "$E2E_PROJECT" \
    --env-file "$E2E_ENV_FILE" \
    --project-directory "$ROOT/deploy/compose" \
    -f "$ROOT/deploy/compose/docker-compose.yml" \
    -f "$ROOT/deploy/compose/docker-compose.e2e.yml" \
    "$@"
}

wait_healthy() {
  local svc="$1" timeout="${2:-180}" cid state
  cid="gai-e2e-${svc}-1"
  for _ in $(seq 1 "$timeout"); do
    state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || true)"
    if [[ "$state" == "healthy" ]]; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: Service $cid not healthy after ${timeout}s (state=${state:-missing})" >&2
  docker logs --tail 60 "$cid" >&2 || true
  return 1
}

echo "=== [E2E] Preparing isolated run dir $E2E_RUN_DIR ==="
chmod 755 "$E2E_RUN_DIR"
mkdir -p "$E2E_RUN_DIR/custom-tls" "$E2E_RUN_DIR/empty-logs" "$E2E_RUN_DIR/uploads" "$E2E_RUN_DIR/metrics" \
  "$E2E_RUN_DIR/pgbackrest-conf" "$E2E_RUN_DIR/pgbackrest-repo"
chmod 777 "$E2E_RUN_DIR/uploads" "$E2E_RUN_DIR/empty-logs"
touch "$E2E_RUN_DIR/pgbackrest-conf/disabled"
chmod 755 "$E2E_RUN_DIR/pgbackrest-conf" "$E2E_RUN_DIR/pgbackrest-repo"
chmod 644 "$E2E_RUN_DIR/pgbackrest-conf/disabled"

cat > "$E2E_RUN_DIR/tls-mode.caddy" <<'EOF'
(gai_tls) {
	tls internal
}
EOF
cat > "$E2E_RUN_DIR/portal-config.json" <<'EOF'
{"authHost":"auth.gai.internal","apiHost":"api.gai.internal","clientId":"gai-portal","envLabel":"E2E","version":"0.1.0-e2e"}
EOF
cat > "$E2E_RUN_DIR/alertmanager.yml" <<'EOF'
route:
  receiver: gai-local
receivers:
  - name: gai-local
EOF
touch "$E2E_RUN_DIR/bao-worker.token" "$E2E_RUN_DIR/bao-api-secret-write.token"
chmod 644 "$E2E_RUN_DIR/portal-config.json" "$E2E_RUN_DIR/tls-mode.caddy" \
  "$E2E_RUN_DIR/alertmanager.yml" "$E2E_RUN_DIR/bao-worker.token" "$E2E_RUN_DIR/bao-api-secret-write.token"

# Generate ephemeral self-signed TLS cert for mock-jira.example.com.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$E2E_RUN_DIR/mock-jira.key" \
  -out "$E2E_RUN_DIR/mock-jira.crt" \
  -subj "/CN=mock-jira.example.com" \
  -addext "subjectAltName=DNS:mock-jira.example.com" >/dev/null 2>&1
cp "$E2E_RUN_DIR/mock-jira.crt" "$E2E_RUN_DIR/jira-ca.crt"
chmod 644 "$E2E_RUN_DIR/mock-jira.crt" "$E2E_RUN_DIR/mock-jira.key" "$E2E_RUN_DIR/jira-ca.crt"

# Generate throwaway per-run secrets (never static).
gen_hex() { openssl rand -hex 24; }
gen_pw()  { printf 'E2e!%sAa9' "$(openssl rand -hex 8)"; }

E2E_USERNAME="e2e-admin"
E2E_PASSWORD="$(gen_pw)"
E2E_TOTP_SECRET="$(openssl rand -hex 12)"

POSTGRES_SUPERUSER_PASSWORD="$(gen_hex)"
GAI_DB_PASSWORD="$(gen_hex)"
GAI_API_DB_PASSWORD="$(gen_hex)"
GAI_WORKER_DB_PASSWORD="$(gen_hex)"
NETBOX_DB_PASSWORD="$(gen_hex)"
VALKEY_PASSWORD="$(gen_hex)"
NETBOX_SECRET_KEY="$(openssl rand -hex 32)"
NETBOX_API_TOKEN_PEPPER="$(openssl rand -hex 32)"
NETBOX_ADMIN_PASSWORD="$(gen_hex)"
KEYCLOAK_DB_PASSWORD="$(gen_hex)"
TEMPORAL_DB_PASSWORD="$(gen_hex)"
KEYCLOAK_ADMIN_PASSWORD="$(gen_hex)"
KEYCLOAK_ADMIN_CLIENT_SECRET="$(openssl rand -hex 32)"
KEYCLOAK_API_CLIENT_SECRET="$(openssl rand -hex 32)"
GRAFANA_ADMIN_PASSWORD="$(gen_hex)"
KEYCLOAK_GRAFANA_CLIENT_SECRET="$(openssl rand -hex 32)"
GAI_ADMIN_PASSWORD="$(gen_pw)"

umask 077
{
  grep -vE '^\s*(#|$)' "$ROOT/deploy/versions.env"
  cat <<EOF
E2E_RUN_DIR=$E2E_RUN_DIR
GAI_DOMAIN=gai.internal
GAI_PORTAL_HOST=portal.gai.internal
GAI_AUTH_HOST=auth.gai.internal
GAI_API_HOST=api.gai.internal
GAI_NETBOX_HOST=netbox.gai.internal
GAI_GRAFANA_HOST=grafana.gai.internal
GAI_TLS_MODE=internal
GAI_PORTAL_MFA=optional
POSTGRES_SUPERUSER_PASSWORD=$POSTGRES_SUPERUSER_PASSWORD
GAI_DB_PASSWORD=$GAI_DB_PASSWORD
GAI_API_DB_PASSWORD=$GAI_API_DB_PASSWORD
GAI_WORKER_DB_PASSWORD=$GAI_WORKER_DB_PASSWORD
NETBOX_DB_PASSWORD=$NETBOX_DB_PASSWORD
VALKEY_PASSWORD=$VALKEY_PASSWORD
NETBOX_SECRET_KEY=$NETBOX_SECRET_KEY
NETBOX_API_TOKEN_PEPPER=$NETBOX_API_TOKEN_PEPPER
NETBOX_ADMIN_PASSWORD=$NETBOX_ADMIN_PASSWORD
KEYCLOAK_DB_PASSWORD=$KEYCLOAK_DB_PASSWORD
TEMPORAL_DB_PASSWORD=$TEMPORAL_DB_PASSWORD
KEYCLOAK_ADMIN_PASSWORD=$KEYCLOAK_ADMIN_PASSWORD
KEYCLOAK_ADMIN_CLIENT_SECRET=$KEYCLOAK_ADMIN_CLIENT_SECRET
KEYCLOAK_API_CLIENT_SECRET=$KEYCLOAK_API_CLIENT_SECRET
GRAFANA_ADMIN_PASSWORD=$GRAFANA_ADMIN_PASSWORD
KEYCLOAK_GRAFANA_CLIENT_SECRET=$KEYCLOAK_GRAFANA_CLIENT_SECRET
GAI_ADMIN_PASSWORD=$GAI_ADMIN_PASSWORD
EOF
} > "$E2E_ENV_FILE"
umask 022

echo "=== [E2E] Building tools, postgres, api, worker, and caddy images ==="
dc --profile tools build tools
dc build postgres api worker caddy

echo "=== [E2E] Starting OpenBao and provisioning tokens ==="
dc up -d openbao
for _ in $(seq 1 60); do
  _bao_json="$(docker exec -e BAO_ADDR=http://127.0.0.1:8200 gai-e2e-openbao-1 bao status -format=json 2>/dev/null || true)"
  if [[ "$_bao_json" == *'"initialized"'* ]]; then
    break
  fi
  sleep 1
done

INIT_JSON="$(docker exec -e BAO_ADDR=http://127.0.0.1:8200 gai-e2e-openbao-1 bao operator init -key-shares=1 -key-threshold=1 -format=json)"
UNSEAL_KEY="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["unseal_keys_b64"][0])' <<<"$INIT_JSON")"
ROOT_TOKEN="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["root_token"])' <<<"$INIT_JSON")"

docker exec -e BAO_ADDR=http://127.0.0.1:8200 gai-e2e-openbao-1 bao operator unseal "$UNSEAL_KEY" >/dev/null
docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT_TOKEN" gai-e2e-openbao-1 \
  bao secrets enable -path=secret -version=2 kv >/dev/null

docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT_TOKEN" gai-e2e-openbao-1 \
  bao policy write gai-api-secret-write - < "$ROOT/deploy/openbao/gai-api-secret-write.hcl" >/dev/null
printf 'path "secret/data/gai/creds/*" {\n  capabilities = ["read"]\n}\n' \
  | docker exec -i -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT_TOKEN" gai-e2e-openbao-1 \
      bao policy write gai-jobs-read - >/dev/null

docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT_TOKEN" gai-e2e-openbao-1 \
  bao token create -orphan -period=4h -policy=gai-api-secret-write -field=token \
  > "$E2E_RUN_DIR/bao-api-secret-write.token"
docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$ROOT_TOKEN" gai-e2e-openbao-1 \
  bao token create -orphan -period=4h -policy=gai-jobs-read -field=token \
  > "$E2E_RUN_DIR/bao-worker.token"
chmod 644 "$E2E_RUN_DIR/bao-api-secret-write.token" "$E2E_RUN_DIR/bao-worker.token"

echo "=== [E2E] Starting Postgres & Valkey, creating DB roles & running migrations ==="
dc up -d postgres valkey
wait_healthy postgres 120
wait_healthy valkey 60

docker exec -i gai-e2e-postgres-1 psql -v ON_ERROR_STOP=1 -U postgres -q \
  -v gai_pw="$GAI_DB_PASSWORD" -v netbox_pw="$NETBOX_DB_PASSWORD" \
  -v keycloak_pw="$KEYCLOAK_DB_PASSWORD" -v temporal_pw="$TEMPORAL_DB_PASSWORD" <<'SQL'
CREATE ROLE gai LOGIN PASSWORD :'gai_pw';
CREATE ROLE netbox LOGIN PASSWORD :'netbox_pw';
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_pw';
CREATE ROLE temporal LOGIN PASSWORD :'temporal_pw';
CREATE DATABASE gai OWNER gai;
CREATE DATABASE netbox OWNER netbox;
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE temporal OWNER temporal;
CREATE DATABASE temporal_visibility OWNER temporal;
\c gai
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
SQL

{
  printf '\\getenv _api_pw GAI_API_DB_PW\n'
  printf "SELECT set_config('gai.api_db_pw', :'_api_pw', false) \\g /dev/null\n"
  cat "$ROOT/db/ensure_gai_api_role.sql"
} | GAI_API_DB_PW="$GAI_API_DB_PASSWORD" docker exec -i -e GAI_API_DB_PW gai-e2e-postgres-1 \
      psql -v ON_ERROR_STOP=1 -U postgres -d gai -q

{
  printf '\\getenv _worker_pw GAI_WORKER_DB_PW\n'
  printf "SELECT set_config('gai.worker_db_pw', :'_worker_pw', false) \\g /dev/null\n"
  cat "$ROOT/db/ensure_gai_worker_role.sql"
} | GAI_WORKER_DB_PW="$GAI_WORKER_DB_PASSWORD" docker exec -i -e GAI_WORKER_DB_PW gai-e2e-postgres-1 \
      psql -v ON_ERROR_STOP=1 -U postgres -d gai -q

dc --profile tools run --rm tools alembic -c db/alembic.ini upgrade head
dc --profile tools run --rm tools sh -c 'psql -h postgres -U gai -d gai -v ON_ERROR_STOP=1 -q -f db/seed/settings.sql'

dc --profile tools run --rm -T temporal-admin \
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db temporal setup-schema -v 0.0
dc --profile tools run --rm -T temporal-admin \
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db temporal update-schema -d /etc/temporal/schema/postgresql/v12/temporal/versioned
dc --profile tools run --rm -T temporal-admin \
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db temporal_visibility setup-schema -v 0.0
dc --profile tools run --rm -T temporal-admin \
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db temporal_visibility update-schema -d /etc/temporal/schema/postgresql/v12/visibility/versioned

echo "=== [E2E] Starting Temporal, OPA, Keycloak & mock-jira ==="
dc --profile e2e up -d opa temporal keycloak mock-jira
wait_healthy opa 60
wait_healthy temporal 180
dc --profile tools run --rm -T temporal-admin temporal operator namespace create --namespace gai --retention 30d >/dev/null
wait_healthy keycloak 240

echo "=== [E2E] Configuring Keycloak E2E user + TOTP credential (Condition C2) ==="
docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://127.0.0.1:8080 --realm master --user admin --password "$KEYCLOAK_ADMIN_PASSWORD" >/dev/null

# Disable sslRequired on realm gai ONLY inside E2E if internal HTTP tests hit keycloak directly;
# external portal OIDC traffic goes over HTTPS through Caddy.
docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh update \
  authentication/required-actions/CONFIGURE_TOTP -r gai -s enabled=true -s defaultAction=false >/dev/null

# Ensure gai-portal has Keycloak 26's built-in "basic" default client scope (required for the `sub` claim)
# and realm role scope mappings (matching install.sh setup_keycloak).
PORTAL_CID="$(docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh get clients -r gai -q clientId=gai-portal \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
BASIC_SCOPE_ID="$(docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh get client-scopes -r gai \
  | python3 -c 'import json,sys; print(next(s["id"] for s in json.load(sys.stdin) if s["name"]=="basic"))')"
docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh update \
  "clients/${PORTAL_CID}/default-client-scopes/${BASIC_SCOPE_ID}" -r gai -s "" >/dev/null 2>&1 || true

docker exec gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh add-roles -r gai \
  --cclientid gai-portal --rolename gai-admin --rolename gai-auditor --rolename gai-engineer \
  --rolename gai-senior --rolename gai-principal --rolename gai-hod \
  --rolename gai-change-manager --rolename final-approver >/dev/null 2>&1 || true

# Provision isolated E2E user with password + OTP credential via partialImport (C2: never committed to gai-realm.json).
python3 - "$E2E_USERNAME" "$E2E_PASSWORD" "$E2E_TOTP_SECRET" <<'PY' \
  | docker exec -i gai-e2e-keycloak-1 /opt/keycloak/bin/kcadm.sh create partialImport -r gai -f - >/dev/null
import json, sys
username, password, totp_secret = sys.argv[1:4]
payload = {
    "ifResourceExists": "OVERWRITE",
    "users": [
        {
            "username": username,
            "email": f"{username}@example.com",
            "firstName": "E2E",
            "lastName": "Admin",
            "enabled": True,
            "emailVerified": True,
            "requiredActions": [],
            "groups": ["/gai-admin"],
            "credentials": [
                {
                    "type": "password",
                    "value": password,
                    "temporary": False,
                },
                {
                    "type": "otp",
                    "userLabel": "E2E TOTP",
                    "secretData": json.dumps({"value": totp_secret}),
                    "credentialData": json.dumps(
                        {
                            "subType": "totp",
                            "digits": 6,
                            "counter": 0,
                            "period": 30,
                            "algorithm": "HmacSHA1",
                        }
                    ),
                },
            ],
        }
    ],
}
print(json.dumps(payload))
PY

echo "=== [E2E] Starting API, worker & Caddy ==="
dc --profile e2e up -d api worker caddy
wait_healthy api 90
wait_healthy worker 90
wait_healthy caddy 90

# Extract Caddy internal root CA (triggering lazy PKI init if needed).
for _ in $(seq 1 15); do
  if docker exec gai-e2e-caddy-1 test -s /data/caddy/pki/authorities/local/root.crt 2>/dev/null; then
    break
  fi
  docker exec gai-e2e-api-1 python3 -c "import ssl,urllib.request; urllib.request.urlopen('https://portal.gai.internal/', context=ssl._create_unverified_context(), timeout=2)" >/dev/null 2>&1 || true
  sleep 1
done
docker cp gai-e2e-caddy-1:/data/caddy/pki/authorities/local/root.crt "$E2E_RUN_DIR/caddy-root.crt"
chmod 644 "$E2E_RUN_DIR/caddy-root.crt"

# Ensure web/node_modules exists (reuse cached install or npm ci via pinned NODE_IMAGE).
if [[ ! -d "$ROOT/web/node_modules" ]]; then
  docker run --rm -u "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/web -e HOME=/tmp "$NODE_IMAGE" npm ci
fi

echo "=== [E2E] Running Playwright compose tests against live Caddy ==="
if ! docker run --rm --ipc=host --network gai_e2e_core \
  -v "$ROOT:/work" -v "$E2E_RUN_DIR:/run/e2e:ro" -w /work/web \
  -e PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
  -e NODE_EXTRA_CA_CERTS=/run/e2e/caddy-root.crt \
  -e GAI_E2E_PORTAL_URL="https://portal.gai.internal" \
  -e GAI_E2E_USERNAME="$E2E_USERNAME" \
  -e GAI_E2E_PASSWORD="$E2E_PASSWORD" \
  -e GAI_E2E_TOTP_SECRET="$E2E_TOTP_SECRET" \
  "$PLAYWRIGHT_IMAGE" \
  bash -lc '
    set -euo pipefail
    cp /run/e2e/caddy-root.crt /usr/local/share/ca-certificates/gai-e2e-caddy.crt
    update-ca-certificates >/dev/null
    spki_of_pem() {
      openssl x509 -pubkey -noout \
        | openssl pkey -pubin -outform der \
        | openssl dgst -sha256 -binary \
        | base64 -w0
    }
    spkis=()
    spkis+=("$(spki_of_pem < /run/e2e/caddy-root.crt)")
    for h in portal.gai.internal auth.gai.internal api.gai.internal; do
      spkis+=("$(echo | openssl s_client -connect "${h}:443" -servername "$h" 2>/dev/null | spki_of_pem)")
    done
    GAI_E2E_SPKI_LIST="$(IFS=,; echo "${spkis[*]}")"
    export GAI_E2E_SPKI_LIST
    ./node_modules/.bin/playwright test --config playwright.compose.config.ts || {
      cat /tmp/gai-pw-results/*/error-context.md 2>/dev/null || true
      exit 1
    }
  '; then
  docker logs --tail 40 gai-e2e-api-1 2>/dev/null || true
  docker logs --tail 40 gai-e2e-worker-1 2>/dev/null || true
  docker logs --tail 40 gai-e2e-keycloak-1 2>/dev/null || true
  exit 1
fi

echo "=== [E2E] Running OWASP ZAP baseline against live Caddy ==="
# ZAP gets its own work dir holding only the rules and its reports: never the run dir with the stack's
# throwaway secrets. ZAP runs as its own image user (uid 1000), which differs from the CI runner's uid,
# so the dir is world-writable; it lives inside the 0755 run dir and is removed with it.
ZAP_WRK="$E2E_RUN_DIR/zap-wrk"
mkdir -p "$ZAP_WRK"
chmod 777 "$ZAP_WRK"
cp "$ROOT/deploy/qa/zap-rules.tsv" "$ZAP_WRK/zap-rules.tsv"
chmod 644 "$ZAP_WRK/zap-rules.tsv"
docker run --rm --network gai_e2e_core \
  -v "$ZAP_WRK:/zap/wrk:rw" \
  "$ZAP_IMAGE" \
  zap-baseline.py -t https://portal.gai.internal/ -c zap-rules.tsv -J zap-portal.json -I
python3 "$ROOT/tools/qa/check_zap_report.py" "$ZAP_WRK/zap-portal.json"

docker run --rm --network gai_e2e_core \
  -v "$ZAP_WRK:/zap/wrk:rw" \
  "$ZAP_IMAGE" \
  zap-baseline.py -t https://api.gai.internal/api/v1/health -c zap-rules.tsv -J zap-api.json -I
python3 "$ROOT/tools/qa/check_zap_report.py" "$ZAP_WRK/zap-api.json"

if [[ -n "${ZAP_ARTIFACT_DIR:-}" ]]; then
  mkdir -p "$ZAP_ARTIFACT_DIR"
  cp "$ZAP_WRK/zap-portal.json" "$ZAP_WRK/zap-api.json" "$ZAP_ARTIFACT_DIR/"
fi

echo "=== [E2E] Compose Playwright + OWASP ZAP baseline passed cleanly ==="
