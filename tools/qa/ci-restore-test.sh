#!/usr/bin/env bash
# Isolated non-sudo Backup & Restore Round-Trip Gate (WP-10 T8 Gate G18).
# Reuses WP-10 T7 isolation: refuses COMPOSE_PROJECT_NAME=gai, uses -p gai-restore only,
# zero host ports, zero /run/gai / /opt/gai / /etc/gai mounts, custom gai-restore-* image tags.
set -Eeuo pipefail

if [[ "${COMPOSE_PROJECT_NAME:-}" == "gai" ]]; then
  echo "ERROR: COMPOSE_PROJECT_NAME=gai is forbidden; restore gate uses isolated -p gai-restore." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

RESTORE_RUN_DIR="$(mktemp -d /tmp/gai-restore.XXXXXX)"
export RESTORE_RUN_DIR
chmod 755 "$RESTORE_RUN_DIR"
mkdir -p "$RESTORE_RUN_DIR/etc" "$RESTORE_RUN_DIR/run/custom-tls" "$RESTORE_RUN_DIR/empty-logs" \
  "$RESTORE_RUN_DIR/jobs/metrics" "$RESTORE_RUN_DIR/jobs/output/fcr" "$RESTORE_RUN_DIR/backups/pgbackrest" \
  "$RESTORE_RUN_DIR/backups/snapshots"

# shellcheck source=deploy/lib.sh
. "$ROOT/deploy/lib.sh"

# Override all host directories & project variables cleanly so host /etc/gai / /opt/gai / gai-* are untouched.
# shellcheck disable=SC2034
{
  GAI_PROJECT_NAME="gai-restore"
  GAI_COMPOSE_EXTRA_FILE="$ROOT/deploy/compose/docker-compose.restore-test.yml"
  GAI_ETC="$RESTORE_RUN_DIR/etc"
  GAI_LIB="$RESTORE_RUN_DIR"
  GAI_RUN="$RESTORE_RUN_DIR/run"
  GAI_JOBS="$RESTORE_RUN_DIR/jobs"
  GAI_BAO_INIT="$RESTORE_RUN_DIR/etc/openbao-init.json"
  GAI_STACK_ENV="$RESTORE_RUN_DIR/run/stack.env"
  GAI_LOCK_FILE="$RESTORE_RUN_DIR/run/backup.lock"
}

cleanup() {
  local rc=$?
  set +e
  docker compose -p gai-restore \
    --env-file "$RESTORE_RUN_DIR/run/.cleanup.env" \
    --project-directory "$ROOT/deploy/compose" \
    -f "$ROOT/deploy/compose/docker-compose.yml" \
    -f "$ROOT/deploy/compose/docker-compose.restore-test.yml" \
    --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
  if [[ -d "$RESTORE_RUN_DIR" ]]; then
    # Clean any root/UID-999 owned test files via helper container before rm -rf cleanly on non-root CI.
    docker run --rm -v "$RESTORE_RUN_DIR:/wipe" --entrypoint sh gai-restore-tools:test \
      -c 'rm -rf /wipe/backups /wipe/jobs /wipe/run /wipe/etc' >/dev/null 2>&1 || true
    rm -rf "$RESTORE_RUN_DIR"
  fi
  exit "$rc"
}
trap cleanup EXIT

set -a
# shellcheck source=deploy/versions.env
. "$ROOT/deploy/versions.env"
set +a

{
  grep -vE '^\s*(#|$)' "$ROOT/deploy/versions.env"
  for v in POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD GAI_API_DB_PASSWORD GAI_WORKER_DB_PASSWORD \
           NETBOX_DB_PASSWORD VALKEY_PASSWORD NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER \
           NETBOX_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD TEMPORAL_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD \
           KEYCLOAK_ADMIN_CLIENT_SECRET GAI_ADMIN_PASSWORD KEYCLOAK_API_CLIENT_SECRET \
           GRAFANA_ADMIN_PASSWORD KEYCLOAK_GRAFANA_CLIENT_SECRET; do
    echo "$v=cleanup"
  done
  echo "RESTORE_RUN_DIR=$RESTORE_RUN_DIR"
  echo "GAI_BACKUP_DIR=$RESTORE_RUN_DIR/backups"
} > "$RESTORE_RUN_DIR/run/.cleanup.env"

# Ensure no stale containers/volumes remain from any previously interrupted test run.
docker compose -p gai-restore \
  --env-file "$RESTORE_RUN_DIR/run/.cleanup.env" \
  --project-directory "$ROOT/deploy/compose" \
  -f "$ROOT/deploy/compose/docker-compose.yml" \
  -f "$ROOT/deploy/compose/docker-compose.restore-test.yml" \
  --profile tools down -v --remove-orphans >/dev/null 2>&1 || true

cat > "$GAI_ETC/gai.env" <<EOF
GAI_DOMAIN=gai.internal
GAI_TLS_MODE=internal
GAI_PORTAL_MFA=optional
GAI_BACKUP_DIR=$RESTORE_RUN_DIR/backups
GAI_BACKUP_RETENTION_DAYS=14
EOF
chmod 600 "$GAI_ETC/gai.env"
load_config "$GAI_ETC/gai.env"

echo "=== [G18] Building isolated gai-restore-tools and gai-restore-postgres images ==="
compose --profile tools build tools
compose build postgres caddy

# Fix container-writeable ownership for pgbackrest dir cleanly when running non-root in CI.
docker run --rm -u 0 -v "$RESTORE_RUN_DIR/backups/pgbackrest:/p" --entrypoint chown gai-restore-tools:test 999:999 /p
# The jobs dir belongs to whoever runs this gate (uid 1000 locally, 1001 on GitHub runners): a fixed
# 1000 hands it to another user on CI, and the chmod and canary writes below then fail.
docker run --rm -u 0 -v "$RESTORE_RUN_DIR/jobs:/j" --entrypoint chown gai-restore-tools:test -R "$(id -u):$(id -g)" /j
chmod 755 "$RESTORE_RUN_DIR/jobs" "$RESTORE_RUN_DIR/jobs/metrics" "$RESTORE_RUN_DIR/jobs/output"

echo "=== [G18] Generating throwaway age keypairs (good + wrong) ==="
GOOD_KEY="$RESTORE_RUN_DIR/good-id.key"
WRONG_KEY="$RESTORE_RUN_DIR/wrong-id.key"
GOOD_REC="$(compose --profile tools run --rm -T --no-deps --entrypoint bash -v "$RESTORE_RUN_DIR:/k" tools \
  -c 'set -euo pipefail; age-keygen -o /k/good-id.key 2>/tmp/pub; chmod 644 /k/good-id.key; grep "^age1" /k/good-id.key || age-keygen -y /k/good-id.key')"
compose --profile tools run --rm -T --no-deps --entrypoint bash -v "$RESTORE_RUN_DIR:/k" tools \
  -c 'set -euo pipefail; age-keygen -o /k/wrong-id.key >/dev/null 2>&1; chmod 644 /k/wrong-id.key'
[[ "$GOOD_REC" =~ ^age1[0-9a-z]+$ ]] || die "Failed to generate valid age public recipient (got: $GOOD_REC)"

echo "=== [G18] Planted negative test: backup without recipient must be refused ==="
GAI_BACKUP_AGE_RECIPIENT=""
if ( gai_backup_run ) >/dev/null 2>&1; then
  die "Planted negative test FAILED: backup with empty recipient succeeded!"
fi
grep -q 'gai_backup_enabled 0' "$GAI_JOBS/metrics/backup.prom" || die "Expected gai_backup_enabled 0 when recipient unset"

echo "=== [G18] Booting source gai-restore stack (OpenBao, Postgres, Valkey, Keycloak, NetBox, Caddy) ==="
printf 'GAI_BACKUP_AGE_RECIPIENT=%s\n' "$GOOD_REC" >> "$GAI_ETC/gai.env"
load_config "$GAI_ETC/gai.env"

export GAI_PGBACKREST_ALLOW_WORLD_READ=1
ensure_backup_dirs
docker run --rm -u 0 -v "$RESTORE_RUN_DIR/backups/pgbackrest:/p" --entrypoint chown gai-restore-tools:test 999:999 /p
render_pgbackrest_conf

GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
wait_for_bao
( umask 077; bao_exec operator init -key-shares=1 -key-threshold=1 -format=json > "$GAI_BAO_INIT" )
chmod 600 "$GAI_BAO_INIT"
bao_unseal
bao_login_token
bao_exec secrets enable -path=secret kv-v2 >/dev/null

for name in "${GAI_SECRETS[@]}"; do
  secret_put "$name" "$(gen_named_secret "$name")"
done
render_stack_env

compose up -d postgres valkey
wait_healthy postgres 180
wait_healthy valkey 60

docker exec -i gai-restore-postgres-1 psql -v ON_ERROR_STOP=1 -U postgres -q \
  -v gai_pw="$(secret_get GAI_DB_PASSWORD)" -v netbox_pw="$(secret_get NETBOX_DB_PASSWORD)" \
  -v keycloak_pw="$(secret_get KEYCLOAK_DB_PASSWORD)" -v temporal_pw="$(secret_get TEMPORAL_DB_PASSWORD)" <<'SQL'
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
} | GAI_API_DB_PW="$(secret_get GAI_API_DB_PASSWORD)" docker exec -i -e GAI_API_DB_PW gai-restore-postgres-1 \
      psql -v ON_ERROR_STOP=1 -U postgres -d gai -q

{
  printf '\\getenv _worker_pw GAI_WORKER_DB_PW\n'
  printf "SELECT set_config('gai.worker_db_pw', :'_worker_pw', false) \\g /dev/null\n"
  cat "$ROOT/db/ensure_gai_worker_role.sql"
} | GAI_WORKER_DB_PW="$(secret_get GAI_WORKER_DB_PASSWORD)" docker exec -i -e GAI_WORKER_DB_PW gai-restore-postgres-1 \
      psql -v ON_ERROR_STOP=1 -U postgres -d gai -q

compose --profile tools run --rm tools alembic -c db/alembic.ini upgrade head >/dev/null
compose --profile tools run --rm tools sh -c 'psql -h postgres -U gai -d gai -v ON_ERROR_STOP=1 -q -f db/seed/settings.sql'

compose up -d keycloak netbox caddy
wait_healthy keycloak 240
wait_healthy netbox 900
wait_healthy caddy 90

echo "=== [G18] Seeding Keycloak user, audit rows, NetBox IP + media, OpenBao token, Caddy CA ==="
ALICE_PW="RestoreAlice!2026#9"
ALICE_EMAIL="restore-alice@example.com"
PLANTED_JIRA_TOKEN="PLANTED-RESTORE-JIRA-SECRET-TOKEN-99412"

# Configure Keycloak client & user restore-alice.
docker exec gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh config credentials \
  --server http://127.0.0.1:8080 --realm master --user admin --password "$(secret_get KEYCLOAK_ADMIN_PASSWORD)" >/dev/null

PORTAL_CID="$(docker exec gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh get clients -r gai -q clientId=gai-portal \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
BASIC_SCOPE_ID="$(docker exec gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh get client-scopes -r gai \
  | python3 -c 'import json,sys; print(next(s["id"] for s in json.load(sys.stdin) if s["name"]=="basic"))')"
docker exec gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh update \
  "clients/${PORTAL_CID}/default-client-scopes/${BASIC_SCOPE_ID}" -r gai -f /dev/null >/dev/null 2>&1 || true

# Allow direct access grants on gai-portal inside E2E/restore test ONLY to verify password->token issuance cleanly.
docker exec gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh update \
  "clients/${PORTAL_CID}" -r gai -s directAccessGrantsEnabled=true >/dev/null

python3 - "$ALICE_EMAIL" "$ALICE_PW" <<'PY' \
  | docker exec -i gai-restore-keycloak-1 /opt/keycloak/bin/kcadm.sh create partialImport -r gai -f - >/dev/null
import json, sys
email, pw = sys.argv[1:3]
print(json.dumps({
    "ifResourceExists": "OVERWRITE",
    "users": [{
        "username": "restore-alice",
        "email": email,
        "firstName": "Restore",
        "lastName": "Alice",
        "enabled": True,
        "emailVerified": True,
        "requiredActions": [],
        "groups": ["/gai-engineer"],
        "credentials": [{"type": "password", "value": pw, "temporary": False}],
    }],
}))
PY

# Confirm Alice gets an access token pre-backup.
compose --profile tools run --rm -T --no-deps tools python - "$ALICE_PW" <<'PY'
import json, sys, urllib.parse, urllib.request
data = urllib.parse.urlencode({
    "grant_type": "password",
    "client_id": "gai-portal",
    "username": "restore-alice",
    "password": sys.argv[1],
}).encode("utf-8")
req = urllib.request.Request("http://keycloak:8080/realms/gai/protocol/openid-connect/token", data=data, method="POST")
with urllib.request.urlopen(req, timeout=15) as resp:
    tok = json.loads(resp.read())
assert tok.get("access_token"), f"Missing access_token: {tok}"
PY

# Seed hash-chained audit rows.
compose --profile tools run --rm -T tools python - <<'PY'
from gai.db import audit, connect
with connect() as conn:
    with conn.transaction():
        audit(conn, "restore-test", "backup.seed.initial", object_type="system", object_id="seed-1", actor_type="system")
        audit(conn, "restore-test", "backup.seed.second", object_type="system", object_id="seed-2", actor_type="system")
PY
compose --profile tools run --rm -T -e PYTHONPATH=/gai -v "$GAI_JOBS:$GAI_JOBS" tools python scripts/gai-audit-chain-verify.py \
  --anchor-file "$GAI_JOBS/audit-chain-anchor.json" --metrics-file "$GAI_JOBS/metrics/audit_chain.prom" >/dev/null

# Seed NetBox IP object + media marker file.
docker exec -i gai-restore-netbox-1 /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell -c \
  "from ipam.models import IPAddress; IPAddress.objects.get_or_create(address='198.51.100.77/32')" >/dev/null
docker exec gai-restore-netbox-1 sh -c 'mkdir -p /opt/netbox/netbox/media/gai-test && echo "netbox-media-canary-77" > /opt/netbox/netbox/media/gai-test/canary.txt'

# Seed output artefact, upload attachment canary & record Caddy root CA fingerprint.
printf 'jobs-output-canary-01\n' > "$GAI_JOBS/output/fcr/canary.txt"
install -d -m 2770 "$GAI_JOBS/uploads"
printf 'From: hod@example.com\nSubject: Restore Canary\n\nApproved.\n' > "$GAI_JOBS/uploads/upload-canary-01.eml"
for _ in $(seq 1 15); do
  docker exec gai-restore-caddy-1 test -s /data/caddy/pki/authorities/local/root.crt 2>/dev/null && break
  docker exec gai-restore-caddy-1 sh -c 'wget -q --no-check-certificate -O /dev/null https://127.0.0.1/ || true'
  sleep 1
done
PRE_CADDY_SHA="$(docker exec gai-restore-caddy-1 sha256sum /data/caddy/pki/authorities/local/root.crt | awk '{print $1}')"

# Seed Jira token inside OpenBao.
cred_put ticketing-jira-cloud-main "bot@example.com" "$PLANTED_JIRA_TOKEN"

echo "=== [G18] Running encrypted full backup ==="
gai_backup_run
SNAP_DIR="$(find "$GAI_BACKUP_DIR/snapshots" -mindepth 1 -maxdepth 1 -type d -name '20*Z' | sort | tail -1)"
[[ -d "$SNAP_DIR" ]] || die "No snapshot directory produced under $GAI_BACKUP_DIR/snapshots"

# Confirm WAL cipher passphrase exists and grab for C8/plaintext checks (never printed).
CIPHER_PASS="$(tr -d '[:space:]' < "$GAI_ETC/pgbackrest-cipher.pass")"

echo "=== [G18] Writing post-base-backup row and switching WAL (RPO recovery proof) ==="
compose --profile tools run --rm -T tools python - <<'PY'
from gai.db import audit, connect
with connect() as conn:
    with conn.transaction():
        audit(conn, "restore-test", "restore.wal.canary", object_type="system", object_id="wal-recovery-canary-01", actor_type="system")
PY
docker exec -u postgres gai-restore-postgres-1 psql -U postgres -d postgres -tAc "SELECT pg_switch_wal();" >/dev/null
# Allow pgbackrest archive-push up to 10s to finish copying the switched segment.
for _ in $(seq 1 20); do
  wal_cnt="$(docker exec -u postgres gai-restore-postgres-1 psql -U postgres -d postgres -tAc \
    "SELECT COUNT(*) FROM pg_stat_archiver WHERE archived_count >= 1 AND last_archived_time IS NOT NULL;" | tr -d '[:space:]')"
  [[ "${wal_cnt:-0}" -ge 1 ]] && break
  sleep 0.5
done

echo "=== [G18] Asserting zero plaintext markers anywhere on backup storage ==="
python3 - "$GAI_BACKUP_DIR" "$ALICE_EMAIL" "$PLANTED_JIRA_TOKEN" "$CIPHER_PASS" "wal-recovery-canary-01" <<'PY'
import pathlib, sys
bdir = pathlib.Path(sys.argv[1])
markers = [s.encode("utf-8") for s in sys.argv[2:]]
for p in bdir.rglob("*"):
    if not p.is_file():
        continue
    data = p.read_bytes()
    for m in markers:
        if m in data:
            raise AssertionError(f"PLAINTEXT LEAK detected in backup artefact {p}: {m!r}")
print(f"Plaintext scan clean across {sum(1 for p in bdir.rglob('*') if p.is_file())} backup files")
PY

echo "=== [G18] Planted negative tests: wrong identity and tampered artefact must fail ==="
if ( gai_restore_run "$SNAP_DIR" --identity "$WRONG_KEY" --yes ) >/dev/null 2>&1; then
  die "Planted negative test FAILED: restore with wrong age identity succeeded!"
fi

TAMPER_DIR="$RESTORE_RUN_DIR/tampered-snap"
cp -a "$SNAP_DIR" "$TAMPER_DIR"
python3 - "$TAMPER_DIR/openbao-snapshot.snap.age" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
b = bytearray(p.read_bytes())
b[-1] ^= 0xFF
p.write_bytes(bytes(b))
PY
if ( gai_restore_run "$TAMPER_DIR" --identity "$GOOD_KEY" --repo "$GAI_BACKUP_DIR/pgbackrest" --yes ) >/dev/null 2>&1; then
  die "Planted negative test FAILED: restore on tampered artefact succeeded!"
fi
rm -rf "$TAMPER_DIR"

echo "=== [G18] Wiping all Docker volumes & host state (simulating fresh target VM) ==="
compose --profile tools down -v >/dev/null
rm -rf "$GAI_ETC/openbao-init.json" "$GAI_ETC/pgbackrest-cipher.pass" "$GAI_JOBS/output/fcr/canary.txt" "$GAI_JOBS/uploads/upload-canary-01.eml"

# Initialize fresh OpenBao on the simulated new VM (different keys, simulating fresh install.sh).
GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
wait_for_bao
( umask 077; bao_exec operator init -key-shares=1 -key-threshold=1 -format=json > "$GAI_BAO_INIT" )
chmod 600 "$GAI_BAO_INIT"

echo "=== [G18] Running full restore via gai_restore_run (capturing logs for C8 secret check) ==="
RESTORE_LOG="$RESTORE_RUN_DIR/restore.log"
GAI_RESTORE_SERVICES="valkey netbox keycloak caddy" \
  gai_restore_run "$SNAP_DIR" --identity "$GOOD_KEY" --yes >"$RESTORE_LOG" 2>&1 || {
    cat "$RESTORE_LOG" >&2
    die "gai_restore_run failed!"
  }
cat "$RESTORE_LOG"

wait_healthy valkey 60
wait_healthy keycloak 240
wait_healthy netbox 900
wait_healthy caddy 90

echo "=== [G18] Verifying C8 no secret leakage in restore output ==="
if grep -qF -- "$PLANTED_JIRA_TOKEN" "$RESTORE_LOG" || grep -qF -- "$CIPHER_PASS" "$RESTORE_LOG"; then
  die "Condition C8 FAILED: secret found in restore log output!"
fi

echo "=== [G18] Verifying restored portal users, audit chain + WAL canary, NetBox, OpenBao & Caddy ==="
# 1. Keycloak user can obtain an access token cleanly.
compose --profile tools run --rm -T --no-deps tools python - "$ALICE_PW" <<'PY'
import json, sys, urllib.parse, urllib.request
data = urllib.parse.urlencode({
    "grant_type": "password",
    "client_id": "gai-portal",
    "username": "restore-alice",
    "password": sys.argv[1],
}).encode("utf-8")
req = urllib.request.Request("http://keycloak:8080/realms/gai/protocol/openid-connect/token", data=data, method="POST")
with urllib.request.urlopen(req, timeout=15) as resp:
    tok = json.loads(resp.read())
assert tok.get("access_token"), f"Restored user restore-alice failed to get token: {tok}"
PY

# 2. Audit hash-chain verifies cleanly AND post-base-backup WAL canary row is present.
compose --profile tools run --rm -T -e PYTHONPATH=/gai -v "$GAI_JOBS:$GAI_JOBS" tools python scripts/gai-audit-chain-verify.py \
  --anchor-file "$GAI_JOBS/audit-chain-anchor.json" --metrics-file "$GAI_JOBS/metrics/audit_chain.prom" >/dev/null
WAL_CANARY="$(docker exec gai-restore-postgres-1 psql -U postgres -d gai -tAc \
  "SELECT COUNT(*) FROM gai.audit_log WHERE object_id = 'wal-recovery-canary-01';" | tr -d '[:space:]')"
[[ "$WAL_CANARY" == "1" ]] || die "Post-backup WAL row missing after restore! (count=$WAL_CANARY)"

# 3. NetBox IP object + netbox-media restored cleanly.
NB_OK="$(docker exec -i gai-restore-netbox-1 /opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell -c \
  "from ipam.models import IPAddress; print('NB_CANARY=' + str(IPAddress.objects.filter(address='198.51.100.77/32').count()))" \
  | grep '^NB_CANARY=' | cut -d= -f2 | tr -d '[:space:]')"
[[ "$NB_OK" == "1" ]] || die "NetBox IP object missing after restore! (count=$NB_OK)"
NB_MEDIA="$(docker exec gai-restore-netbox-1 cat /opt/netbox/netbox/media/gai-test/canary.txt | tr -d '[:space:]')"
[[ "$NB_MEDIA" == "netbox-media-canary-77" ]] || die "NetBox media file missing after restore!"

# 4. OpenBao Jira secret restored cleanly.
RESTORED_JIRA_TOKEN="$(cred_get_json ticketing-jira-cloud-main | jq -er '.data.data.password')"
[[ "$RESTORED_JIRA_TOKEN" == "$PLANTED_JIRA_TOKEN" ]] || die "OpenBao ticketing token mismatch after restore!"

# 5. Caddy CA and jobs output restored cleanly.
POST_CADDY_SHA="$(docker exec gai-restore-caddy-1 sha256sum /data/caddy/pki/authorities/local/root.crt | awk '{print $1}')"
[[ "$POST_CADDY_SHA" == "$PRE_CADDY_SHA" ]] || die "Caddy root CA changed after restore!"
grep -q 'jobs-output-canary-01' "$GAI_JOBS/output/fcr/canary.txt" || die "jobs/output canary missing!"
grep -q 'Restore Canary' "$GAI_JOBS/uploads/upload-canary-01.eml" || die "jobs/uploads canary missing after restore!"

echo "=== [G18] Encrypted backup & restore round-trip gate PASSED cleanly ==="
