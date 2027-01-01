#!/usr/bin/env bash
# Isolated 100k-FCR Read API load test gate (WP-11 T3: 50 concurrent users, p95 < 300 ms).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PG_NAME="gai-qa-pg-load"
PG_PORT="55433"
API_PORT="58080"
JWKS_PORT="58089"
TMP_DIR="$(mktemp -d /tmp/gai-load.XXXXXX)"
JWKS_PID=""
API_PID=""

cleanup() {
  if [[ -n "$API_PID" ]]; then kill "$API_PID" >/dev/null 2>&1 || true; fi
  if [[ -n "$JWKS_PID" ]]; then kill "$JWKS_PID" >/dev/null 2>&1 || true; fi
  docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

PG_IMAGE="$(grep '^POSTGRES_IMAGE=' deploy/versions.env | cut -d= -f2)"
docker rm -f "$PG_NAME" >/dev/null 2>&1 || true
docker run -d --name "$PG_NAME" -e POSTGRES_PASSWORD=qa -e POSTGRES_DB=gai_load \
  -p "127.0.0.1:${PG_PORT}:5432" "$PG_IMAGE" >/dev/null

for _ in $(seq 1 60); do
  docker exec "$PG_NAME" pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done
sleep 1

export GAI_DATABASE_URL="postgresql+psycopg://postgres:qa@127.0.0.1:${PG_PORT}/gai_load"
{
  printf "SELECT set_config('gai.api_db_pw', 'qa', false);\n"
  cat db/ensure_gai_api_role.sql
  printf "SELECT set_config('gai.worker_db_pw', 'qa', false);\n"
  cat db/ensure_gai_worker_role.sql
} | docker exec -i "$PG_NAME" psql -v ON_ERROR_STOP=1 -U postgres -d gai_load -q >/dev/null

( cd db && alembic upgrade head >/dev/null )

echo "=== [LOAD] Seeding 100,000 FCRs + intents ==="
SEED_JSON="$(python3 tests/load/seed.py --count 100000)"
echo "Seed summary: $SEED_JSON"

read -r FCR_MIN FCR_MAX < <(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["min_id"], d["max_id"])' "$SEED_JSON")

# Generate ephemeral RSA signing key, local JWKS JSON, and RS256 Bearer token.
python3 - <<'PY' "$TMP_DIR"
import datetime, json, pathlib, sys
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from jwt.algorithms import RSAAlgorithm

tmp = pathlib.Path(sys.argv[1])
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
jwk["kid"] = "load-key-1"
jwk["use"] = "sig"
jwk["alg"] = "RS256"
(tmp / "jwks.json").write_text(json.dumps({"keys": [jwk]}), encoding="utf-8")

now = datetime.datetime.now(datetime.UTC)
token = jwt.encode(
    {
        "sub": "load-user-1",
        "preferred_username": "load.engineer",
        "email": "load.engineer@example.com",
        "iss": "https://auth.example.com/realms/gai",
        "aud": "gai-api",
        "azp": "gai-portal",
        "realm_access": {"roles": ["gai-engineer"]},
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(hours=1)).timestamp()),
    },
    priv,
    algorithm="RS256",
    headers={"kid": "load-key-1"},
)
(tmp / "jwt.txt").write_text(token, encoding="utf-8")
PY

python3 -m http.server "$JWKS_PORT" --bind 127.0.0.1 --directory "$TMP_DIR" >/dev/null 2>&1 &
JWKS_PID=$!

export GAI_DATABASE_URL="postgresql+psycopg://gai_api:qa@127.0.0.1:${PG_PORT}/gai_load"
export GAI_OIDC_ISSUER="https://auth.example.com/realms/gai"
export GAI_OIDC_JWKS_URL="http://127.0.0.1:${JWKS_PORT}/jwks.json"
export GAI_API_METRICS_ENABLED="false"
export GAI_API_JOBS_OUTPUT_DIR="$TMP_DIR/output"
export GAI_API_SNAPSHOTS_DIR="$TMP_DIR/snapshots"
mkdir -p "$GAI_API_JOBS_OUTPUT_DIR" "$GAI_API_SNAPSHOTS_DIR"

uvicorn gai.api.app:app --host 127.0.0.1 --port "$API_PORT" --workers 4 --log-level warning \
  >"$TMP_DIR/api.log" 2>&1 &
API_PID=$!

# Four workers on a busy CI runner can take well over 20 s to import the app; wait up to 90 s and
# show the API's own log if it never answers (a bare "connection refused" hid the cause).
api_up=0
for _ in $(seq 1 180); do
  if python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${API_PORT}/api/v1/health', timeout=1)" >/dev/null 2>&1; then
    api_up=1
    break
  fi
  if ! kill -0 "$API_PID" 2>/dev/null; then break; fi
  sleep 0.5
done
if (( api_up == 0 )); then
  echo "=== [LOAD] API did not start; its log follows ===" >&2
  tail -n 80 "$TMP_DIR/api.log" >&2 || true
  exit 1
fi

export GAI_LOAD_JWT
GAI_LOAD_JWT="$(cat "$TMP_DIR/jwt.txt")"
export GAI_LOAD_FCR_MIN_ID="$FCR_MIN"
export GAI_LOAD_FCR_MAX_ID="$FCR_MAX"

# Sanity-check authenticated 200 OK before benchmarking.
python3 - <<'PY' "$API_PORT" "$GAI_LOAD_JWT"
import json, sys, urllib.request
req = urllib.request.Request(
    f"http://127.0.0.1:{sys.argv[1]}/api/v1/fcrs?limit=1",
    headers={"Authorization": f"Bearer {sys.argv[2]}"},
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200, resp.status
    data = json.loads(resp.read())
    assert data["total"] >= 100000, data
PY

echo "=== [LOAD] Running Locust: 50 users for 20s ==="
locust -f tests/load/locustfile.py \
  --headless -u 50 -r 10 --run-time 20s \
  --host "http://127.0.0.1:${API_PORT}" \
  --csv "$TMP_DIR/locust" \
  --only-summary

python3 - <<'PY' "$TMP_DIR/locust_stats.csv"
import csv, sys

path = sys.argv[1]
rows = list(csv.DictReader(open(path, encoding="utf-8")))
assert rows, "No Locust stats produced"
for row in rows:
    name = row["Name"]
    reqs = int(row["Request Count"])
    fails = int(row["Failure Count"])
    p95 = float(row["95%"])
    p50 = float(row["50%"])
    print(f"LOAD METRIC {name}: reqs={reqs} fails={fails} p50={p50}ms p95={p95}ms")
    if fails != 0:
        raise SystemExit(f"Non-zero failures on {name}: {fails}")
    if reqs == 0:
        raise SystemExit(f"Zero requests recorded on {name}")
    if p95 >= 300.0:
        raise SystemExit(f"p95 >= 300 ms on {name}: {p95} ms")
PY
