#!/usr/bin/env bash
# Shared helpers for install.sh and gaictl. Source it; do not run it.
# shellcheck disable=SC2034  # variables here are used by the scripts that source this file

GAI_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GAI_ETC=/etc/gai
GAI_LIB=/var/lib/gai
GAI_LOG_DIR=/var/log/gai
GAI_RUN=/run/gai
GAI_STACK_ENV="$GAI_RUN/stack.env"
GAI_BAO_INIT="$GAI_ETC/openbao-init.json"
COMPOSE_FILE="$GAI_ROOT/deploy/compose/docker-compose.yml"
# Scheduled FCR jobs (fcr-inbox-poll.py, netbox-devices-sync.py): settings, work folders, Python.
GAI_JOBS_ETC=/etc/gai-jobs              # jobs.env (root only), devices.toml, bao-jobs.token
GAI_JOBS=/var/lib/gai-jobs              # input/fcr (the inbox) and output/
GAI_VENV="$GAI_JOBS/venv"
GAI_JOBS_GROUP=gai                      # the job user and the engineers who drop FCRs
GAI_JOB_TIMERS=(gai-fcr-inbox gai-netbox-sync gai-audit-chain-verify)

# Secrets GAI generates and keeps in OpenBao (kv path secret/gai/<name>, field "value").
GAI_SECRETS=(
  POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD GAI_API_DB_PASSWORD GAI_WORKER_DB_PASSWORD
  NETBOX_DB_PASSWORD VALKEY_PASSWORD NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER
  NETBOX_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD TEMPORAL_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD
  KEYCLOAK_ADMIN_CLIENT_SECRET GAI_ADMIN_PASSWORD KEYCLOAK_API_CLIENT_SECRET
  GRAFANA_ADMIN_PASSWORD KEYCLOAK_GRAFANA_CLIENT_SECRET
)

GAI_ROLES=(gai-engineer gai-senior gai-principal gai-hod gai-change-manager gai-auditor gai-admin)
GAI_FINAL_APPROVER_ROLES=(gai-senior gai-principal gai-hod)

# Minimum length of each generated secret. NetBox refuses to start when its SECRET_KEY or
# API token pepper is shorter than 50 characters.
secret_min_length() {
  case "$1" in
    NETBOX_SECRET_KEY|NETBOX_API_TOKEN_PEPPER|KEYCLOAK_ADMIN_CLIENT_SECRET|KEYCLOAK_API_CLIENT_SECRET|KEYCLOAK_GRAFANA_CLIENT_SECRET) echo 50 ;;
    *) echo 0 ;;
  esac
}
secret_length() {
  case "$1" in
    NETBOX_SECRET_KEY|NETBOX_API_TOKEN_PEPPER|KEYCLOAK_ADMIN_CLIENT_SECRET|KEYCLOAK_API_CLIENT_SECRET|KEYCLOAK_GRAFANA_CLIENT_SECRET) echo 64 ;;
    *) echo 40 ;;
  esac
}

validate_gai_username() {
  [[ "${1:-}" =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]]
}

validate_gai_role() {
  local role="${1:-}" r
  for r in "${GAI_ROLES[@]}"; do
    [[ "$role" == "$r" ]] && return 0
  done
  return 1
}

is_final_approver_role() {
  local role="${1:-}" r
  for r in "${GAI_FINAL_APPROVER_ROLES[@]}"; do
    [[ "$role" == "$r" ]] && return 0
  done
  return 1
}

portal_env_defaults() {
  GAI_DOMAIN="${GAI_DOMAIN:-gai.internal}"
  GAI_PORTAL_HOST="${GAI_PORTAL_HOST:-portal.${GAI_DOMAIN}}"
  GAI_AUTH_HOST="${GAI_AUTH_HOST:-auth.${GAI_DOMAIN}}"
  GAI_API_HOST="${GAI_API_HOST:-api.${GAI_DOMAIN}}"
  GAI_NETBOX_HOST="${GAI_NETBOX_HOST:-netbox.${GAI_DOMAIN}}"
  GAI_GRAFANA_HOST="${GAI_GRAFANA_HOST:-grafana.${GAI_DOMAIN}}"
  GAI_TLS_MODE="${GAI_TLS_MODE:-internal}"
  GAI_PORTAL_MFA="${GAI_PORTAL_MFA:-optional}"
  GAI_ENV_LABEL="${GAI_ENV_LABEL:-LAB}"
  GAI_VERSION="${GAI_VERSION:-}"
  GAI_ACME_EMAIL="${GAI_ACME_EMAIL:-}"
  GAI_ACME_CA="${GAI_ACME_CA:-}"
  TEMPORAL_UI_PORT="${TEMPORAL_UI_PORT:-8088}"
  KEYCLOAK_ADMIN_PORT="${KEYCLOAK_ADMIN_PORT:-8089}"
}

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_ylw=$'\e[33m'; c_off=$'\e[0m'
log()  { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
ok()   { printf '%s  %s[ OK ]%s %s\n' "$(date +%H:%M:%S)" "$c_grn" "$c_off" "$*"; }
warn() { printf '%s  %s[WARN]%s %s\n' "$(date +%H:%M:%S)" "$c_ylw" "$c_off" "$*" >&2; }
die()  { printf '%s  %s[FAIL]%s %s\n' "$(date +%H:%M:%S)" "$c_red" "$c_off" "$*" >&2; exit 1; }

require_root() { [[ $EUID -eq 0 ]] || die "Run as root (sudo)."; }

load_config() {
  local cfg="${1:-$GAI_ETC/gai.env}"
  [[ -f "$cfg" ]] || die "Config file not found: $cfg (copy gai.env.example and edit it)."
  set -a
  # shellcheck source=/dev/null
  . "$cfg"
  # shellcheck source=deploy/versions.env
  . "$GAI_ROOT/deploy/versions.env"
  set +a
  portal_env_defaults
}

render_caddy_tls() {
  local run_dir="${1:-$GAI_RUN}"
  portal_env_defaults
  install -d -m 755 "$run_dir/custom-tls"
  local tmp
  tmp="$(mktemp "$run_dir/.tls.XXXXXX")"
  chmod 644 "$tmp"
  case "$GAI_TLS_MODE" in
    internal)
      printf '(gai_tls) {\n\ttls internal\n}\n' > "$tmp"
      ;;
    acme)
      [[ -n "$GAI_ACME_EMAIL" ]] || die "GAI_TLS_MODE=acme requires GAI_ACME_EMAIL in gai.env."
      if [[ -n "$GAI_ACME_CA" ]]; then
        printf '(gai_tls) {\n\ttls %s {\n\t\tca %s\n\t}\n}\n' "$GAI_ACME_EMAIL" "$GAI_ACME_CA" > "$tmp"
      else
        printf '(gai_tls) {\n\ttls %s\n}\n' "$GAI_ACME_EMAIL" > "$tmp"
      fi
      ;;
    custom)
      [[ -s "$GAI_ETC/tls/fullchain.pem" && -s "$GAI_ETC/tls/privkey.pem" ]] \
        || die "GAI_TLS_MODE=custom requires $GAI_ETC/tls/fullchain.pem and privkey.pem."
      install -m 644 "$GAI_ETC/tls/fullchain.pem" "$run_dir/custom-tls/fullchain.pem"
      install -m 600 "$GAI_ETC/tls/privkey.pem" "$run_dir/custom-tls/privkey.pem"
      printf '(gai_tls) {\n\ttls /etc/caddy/custom-tls/fullchain.pem /etc/caddy/custom-tls/privkey.pem\n}\n' > "$tmp"
      ;;
    *)
      rm -f "$tmp"
      die "Invalid GAI_TLS_MODE=$GAI_TLS_MODE (expected: internal, acme, or custom)."
      ;;
  esac
  mv "$tmp" "$run_dir/tls-mode.caddy"
}

render_portal_config() {
  local run_dir="${1:-$GAI_RUN}"
  portal_env_defaults
  install -d -m 755 "$run_dir"
  local env_label="LAB"
  [[ "${GAI_ENV_LABEL^^}" == "PROD" ]] && env_label="PROD"
  local version="${GAI_VERSION:-}"
  if [[ -z "$version" ]]; then
    version="$(git -C "$GAI_ROOT" describe --tags --always 2>/dev/null || echo 0.1.0)"
  fi
  local tmp
  tmp="$(mktemp "$run_dir/.portal-config.XXXXXX")"
  chmod 644 "$tmp"
  jq -n \
    --arg auth "$GAI_AUTH_HOST" \
    --arg api "$GAI_API_HOST" \
    --arg env "$env_label" \
    --arg ver "$version" \
    '{authHost: $auth, apiHost: $api, clientId: "gai-portal", envLabel: $env, version: $ver}' > "$tmp"
  mv "$tmp" "$run_dir/portal-config.json"
}

render_alertmanager_config() {
  local run_dir="${1:-$GAI_RUN}" tmp smtp_host smtp_port smtp_from smtp_to smtp_user smtp_pass cred_json
  install -d -m 755 "$run_dir" 2>/dev/null || true
  smtp_host="${GAI_SMTP_HOST:-}"
  smtp_port="${GAI_SMTP_PORT:-587}"
  smtp_from="${GAI_SMTP_FROM:-gai-alerts@${GAI_DOMAIN:-gai.internal}}"
  smtp_to="${GAI_SMTP_TO:-}"
  smtp_user="${GAI_SMTP_USER:-}"
  smtp_pass="${GAI_SMTP_PASSWORD:-}"
  if [[ -n "$smtp_host" && -z "$smtp_pass" && -n "${BAO_TOKEN:-}" ]]; then
    cred_json="$(cred_get_json alertmanager-smtp 2>/dev/null || true)"
    if [[ -n "$cred_json" ]]; then
      smtp_pass="$(jq -r '.data.data.password // empty' <<<"$cred_json" 2>/dev/null || true)"
      [[ -z "$smtp_user" ]] && smtp_user="$(jq -r '.data.data.username // empty' <<<"$cred_json" 2>/dev/null || true)"
    fi
  fi

  tmp="$(mktemp "$run_dir/.am.XXXXXX")"
  chmod 644 "$tmp"
  if [[ -n "$smtp_host" && -n "$smtp_to" ]]; then
    python3 - "$tmp" "$smtp_host" "$smtp_port" "$smtp_from" "$smtp_to" "$smtp_user" "$smtp_pass" <<'PY'
import sys, yaml
out_path, host, port, mail_from, mail_to, user, password = sys.argv[1:8]
email_cfg = {
    "to": mail_to,
    "from": mail_from,
    "smarthost": f"{host}:{port}",
    "require_tls": True,
    "send_resolved": True,
}
if user:
    email_cfg["auth_username"] = user
if password:
    email_cfg["auth_password"] = password
doc = {
    "route": {
        "group_by": ["alertname", "job"],
        "group_wait": "10s",
        "group_interval": "5m",
        "repeat_interval": "4h",
        "receiver": "gai-email",
    },
    "receivers": [
        {"name": "gai-email", "email_configs": [email_cfg]},
        {"name": "gai-local"},
    ],
}
with open(out_path, "w", encoding="utf-8") as handle:
    yaml.safe_dump(doc, handle, sort_keys=False)
PY
  else
    cat > "$tmp" <<'EOF'
route:
  group_by:
    - alertname
    - job
  group_wait: 10s
  group_interval: 5m
  repeat_interval: 4h
  receiver: gai-local

receivers:
  - name: gai-local
EOF
  fi
  mv "$tmp" "$run_dir/alertmanager.yml"
}

compose() {
  portal_env_defaults
  local args=(--project-directory "$GAI_ROOT/deploy/compose" -f "$COMPOSE_FILE")
  if [[ "${GAI_BOOTSTRAP_OPENBAO:-0}" != "1" && -f "$GAI_STACK_ENV" ]]; then
    args+=(--env-file "$GAI_STACK_ENV")
  else
    local boot_dir="$GAI_RUN"
    install -d -m 700 "$boot_dir" 2>/dev/null || boot_dir="${TMPDIR:-/tmp}/gai-run"
    install -d -m 700 "$boot_dir" 2>/dev/null || true
    install -d -m 755 "$boot_dir/custom-tls" 2>/dev/null || true
    [[ -f "$boot_dir/tls-mode.caddy" ]] || printf '(gai_tls) {\n\ttls internal\n}\n' > "$boot_dir/tls-mode.caddy"
    [[ -f "$boot_dir/portal-config.json" ]] || printf '{"authHost":"%s","apiHost":"%s","clientId":"gai-portal","envLabel":"LAB","version":"0.1.0"}\n' "$GAI_AUTH_HOST" "$GAI_API_HOST" > "$boot_dir/portal-config.json"
    [[ -f "$boot_dir/bao-worker.token" ]] || touch "$boot_dir/bao-worker.token"
    [[ -f "$boot_dir/bao-api-secret-write.token" ]] || touch "$boot_dir/bao-api-secret-write.token"
    [[ -f "$boot_dir/alertmanager.yml" ]] || render_alertmanager_config "$boot_dir"
    local boot_env="$boot_dir/.bootstrap.env"
    local tmp; tmp="$(mktemp "$boot_dir/.boot.XXXXXX" 2>/dev/null || mktemp)"
    chmod 600 "$tmp"
    {
      grep -vE '^\s*(#|$)' "$GAI_ROOT/deploy/versions.env"
      echo "GAI_BIND_ADDR=${GAI_BIND_ADDR:-127.0.0.1}"
      echo "NETBOX_PORT=${NETBOX_PORT:-8000}"
      echo "TEMPORAL_UI_PORT=${TEMPORAL_UI_PORT}"
      echo "KEYCLOAK_ADMIN_PORT=${KEYCLOAK_ADMIN_PORT}"
      echo "GAI_DOMAIN=${GAI_DOMAIN}"
      echo "GAI_PORTAL_HOST=${GAI_PORTAL_HOST}"
      echo "GAI_AUTH_HOST=${GAI_AUTH_HOST}"
      echo "GAI_API_HOST=${GAI_API_HOST}"
      echo "GAI_NETBOX_HOST=${GAI_NETBOX_HOST}"
      echo "GAI_GRAFANA_HOST=${GAI_GRAFANA_HOST}"
      echo "GAI_TLS_MODE=${GAI_TLS_MODE}"
      echo "GAI_PORTAL_MFA=${GAI_PORTAL_MFA}"
      echo "GAI_ACME_EMAIL=${GAI_ACME_EMAIL}"
      echo "GAI_ACME_CA=${GAI_ACME_CA}"
      echo "BATFISH_HEAP=${BATFISH_HEAP:-6g}"
      local s
      for s in "${GAI_SECRETS[@]}"; do
        echo "$s=bootstrap"
      done
    } > "$tmp"
    mv "$tmp" "$boot_env"
    args+=(--env-file "$boot_env")
  fi
  docker compose "${args[@]}" "$@"
}

# ---------------------------------------------------------------- OpenBao
bao_exec() {
  # Run the bao CLI inside the openbao container. Stdin is attached only with --stdin, so a
  # status check can't swallow input piped to gaictl (an unseal key, for example). BAO_TOKEN is
  # passed by name, so its value never appears in a process list.
  local io=() env=(-e BAO_ADDR=http://127.0.0.1:8200)
  if [[ "${1:-}" == "--stdin" ]]; then io=(-i); shift; fi
  [[ -n "${BAO_TOKEN:-}" ]] && env+=(-e BAO_TOKEN)
  if (( ${#io[@]} )); then
    docker exec "${env[@]}" "${io[@]}" gai-openbao-1 bao "$@"
  else
    docker exec "${env[@]}" gai-openbao-1 bao "$@" </dev/null
  fi
}

bao_status_json() { bao_exec status -format=json 2>/dev/null || true; }
bao_initialized() {
  local status; status="$(bao_status_json)"
  [[ -n "$status" && "$(jq -r '.initialized' <<<"$status" 2>/dev/null)" == "true" ]]
}
bao_sealed() {
  local status; status="$(bao_status_json)"
  [[ -z "$status" ]] && return 0
  [[ "$(jq -r '.sealed' <<<"$status" 2>/dev/null)" != "false" ]]
}

wait_for_bao() {
  local state
  for _ in $(seq 1 60); do
    state="$(docker inspect -f '{{.State.Status}}' gai-openbao-1 2>/dev/null || true)"
    if [[ "$state" == "running" && -n "$(bao_status_json)" ]]; then
      return 0
    fi
    sleep 1
  done
  die "OpenBao did not start. Check: docker logs gai-openbao-1"
}

bao_unseal() {
  bao_sealed || return 0
  local key
  if [[ -f "$GAI_BAO_INIT" ]]; then
    key="$(jq -r '.unseal_keys_b64[0]' "$GAI_BAO_INIT")"
  else
    # Manual-unseal mode: the key file is kept offline. Read from the terminal or from stdin.
    read -r -s -p "OpenBao unseal key: " key \
      || die "OpenBao is sealed and $GAI_BAO_INIT is not on this VM: run 'sudo gaictl unseal' and enter the unseal key."
    echo >&2
  fi
  # Through OpenBao's HTTP API (published on 127.0.0.1 only) with the key on curl's stdin, so it
  # never appears in a process list. printf is a shell builtin.
  printf '{"key":"%s"}' "$key" \
    | curl -sf -X PUT --data-binary @- http://127.0.0.1:8200/v1/sys/unseal >/dev/null \
    || die "Unseal failed."
  for _ in $(seq 1 15); do
    bao_sealed || { ok "OpenBao unsealed"; return 0; }
    sleep 1
  done
  die "OpenBao is still sealed."
}

bao_login_token() {
  # Token for reading GAI's secrets: BAO_TOKEN when already set, else the root token from the
  # init file (automatic-unseal mode), else asked for (manual-unseal mode, key file offline).
  if [[ -z "${BAO_TOKEN:-}" ]]; then
    if [[ -f "$GAI_BAO_INIT" ]]; then
      BAO_TOKEN="$(jq -r '.root_token' "$GAI_BAO_INIT")"
    else
      read -r -s -p "OpenBao root token: " BAO_TOKEN \
        || die "No $GAI_BAO_INIT on this VM: enter the root token from your offline copy, or set BAO_TOKEN."
      echo >&2
    fi
  fi
  export BAO_TOKEN
}

secret_get() { bao_exec kv get -field=value "secret/gai/$1" 2>/dev/null; }
secret_put() { printf '%s' "$2" | bao_exec --stdin kv put "secret/gai/$1" value=- >/dev/null; }

# Device credentials the scripts read (gai/secrets.py, GAI_SECRETS_BACKEND=openbao):
# secret/gai/creds/<ref> with the fields username and password.
cred_put() {
  local ref="$1" user="$2" pass="$3"
  # The password goes in on stdin (printf is a builtin), never on a command line.
  printf '%s' "$pass" | jq -Rs --arg u "$user" '{username: $u, password: .}' \
    | bao_exec --stdin kv put "secret/gai/creds/$ref" - >/dev/null
}
cred_get_json() { bao_exec kv get -format=json "secret/gai/creds/$1" 2>/dev/null; }
cred_list() { bao_exec kv list -format=json secret/gai/creds 2>/dev/null | jq -r '.[]' || true; }

# A token that may only read secret/gai/creds/*, for the scheduled jobs. Periodic: each job run
# renews it (deploy/systemd/gai-job), so it lasts while the timers run; if it lapses (VM off for
# 30 days), install.sh --upgrade makes a new one.
bao_jobs_token() {
  local file="$1" owner="$2"
  printf 'path "secret/data/gai/creds/*" {\n  capabilities = ["read"]\n}\n' \
    | bao_exec --stdin policy write gai-jobs-read - >/dev/null
  if [[ -s "$file" ]] && printf 'X-Vault-Token: %s\n' "$(<"$file")" \
       | curl -sf -H @- http://127.0.0.1:8200/v1/auth/token/lookup-self >/dev/null; then
    return 0
  fi
  ( umask 077; bao_exec token create -orphan -period=720h -policy=gai-jobs-read \
      -display-name=gai-jobs -field=token > "$file" )
  chown "$owner" "$file"
  chmod 600 "$file"
}

# Write-only OpenBao token for gai-api to save ticketing integration credentials without read/list.
bao_api_secret_write_token() {
  local file="$1" owner="$2"
  bao_exec --stdin policy write gai-api-secret-write - < "$GAI_ROOT/deploy/openbao/gai-api-secret-write.hcl" >/dev/null
  if [[ -s "$file" ]] && printf 'X-Vault-Token: %s\n' "$(<"$file")" \
       | curl -sf -H @- http://127.0.0.1:8200/v1/auth/token/lookup-self >/dev/null; then
    return 0
  fi
  ( umask 077; bao_exec token create -orphan -period=720h -policy=gai-api-secret-write \
      -display-name=gai-api-secret-write -field=token > "$file" )
  chown "$owner" "$file"
  chmod 600 "$file"
}

# Twice as many random bytes as characters needed, so enough remain after removing + / =.
gen_secret() { openssl rand -base64 $(( ${1:-40} * 2 )) | tr -dc 'A-Za-z0-9' | head -c "${1:-40}"; }

# N random characters from a tr character set, read from /dev/urandom.
rand_chars() { LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null | head -c "$2" || true; }

# 20-character password that meets the realm gai passwordPolicy (length >= 12, upper, lower,
# digit, special). The special set puts '-' last: inside the set it would make a reversed range.
gen_policy_password() {
  printf '%s%s%s%s%s' "$(rand_chars 'A-Z' 2)" "$(rand_chars 'a-z' 2)" "$(rand_chars '0-9' 2)" \
    "$(rand_chars '@#%_+=-' 2)" "$(rand_chars 'A-Za-z0-9' 12)"
}

# True when $1 meets the realm gai passwordPolicy (Keycloak refuses any other password).
meets_kc_password_policy() {
  local p="${1:-}"
  (( ${#p} >= 12 )) && [[ "$p" =~ [A-Z] && "$p" =~ [a-z] && "$p" =~ [0-9] && "$p" =~ [^A-Za-z0-9] ]]
}

# Generate the value for one GAI_SECRETS entry. GAI_ADMIN_PASSWORD is a Keycloak user password,
# so it must meet the realm password policy; everything else is a plain alphanumeric secret.
gen_named_secret() {
  case "$1" in
    GAI_ADMIN_PASSWORD) gen_policy_password ;;
    *) gen_secret "$(secret_length "$1")" ;;
  esac
}

# NetBox is bound to 127.0.0.1 since WP-10 T1. Rewrite a NETBOX_URL that still points at the
# old LAN binding (http://<vm-ip>:<port>) in a jobs env file. Prints the old URL when changed.
migrate_netbox_url_to_loopback() {
  local file="$1" port="${2:-8000}" cur
  cur="$(grep -E '^[[:space:]]*NETBOX_URL=' "$file" | tail -1 | sed -E 's/^[[:space:]]*NETBOX_URL=//')" || return 0
  [[ "$cur" =~ ^http://([^/:]+):${port}/?$ ]] || return 0
  [[ "${BASH_REMATCH[1]}" == "127.0.0.1" || "${BASH_REMATCH[1]}" == "localhost" ]] && return 0
  sed -i -E "s#^([[:space:]]*NETBOX_URL=).*#\\1http://127.0.0.1:${port}#" "$file"
  printf '%s\n' "$cur"
}

render_stack_env() {
  # Write the secrets compose needs to /run/gai (tmpfs: RAM only, gone on reboot).
  [[ -z "${BAO_TOKEN:-}" ]] && bao_login_token
  portal_env_defaults
  install -d -m 700 "$GAI_RUN"
  render_caddy_tls "$GAI_RUN"
  render_portal_config "$GAI_RUN"
  render_alertmanager_config "$GAI_RUN"
  install -d -m 755 "$GAI_JOBS/metrics" 2>/dev/null || true
  bao_jobs_token "$GAI_RUN/bao-worker.token" "1000:1000"
  bao_api_secret_write_token "$GAI_RUN/bao-api-secret-write.token" "1000:1000"
  local tmp; tmp="$(mktemp "$GAI_RUN/.stack.XXXXXX")"
  chmod 600 "$tmp"
  {
    grep -vE '^\s*(#|$)' "$GAI_ROOT/deploy/versions.env"
    echo "GAI_BIND_ADDR=${GAI_BIND_ADDR:-127.0.0.1}"
    echo "NETBOX_PORT=${NETBOX_PORT:-8000}"
    echo "TEMPORAL_UI_PORT=${TEMPORAL_UI_PORT}"
    echo "KEYCLOAK_ADMIN_PORT=${KEYCLOAK_ADMIN_PORT}"
    echo "GAI_DOMAIN=${GAI_DOMAIN}"
    echo "GAI_PORTAL_HOST=${GAI_PORTAL_HOST}"
    echo "GAI_AUTH_HOST=${GAI_AUTH_HOST}"
    echo "GAI_API_HOST=${GAI_API_HOST}"
    echo "GAI_NETBOX_HOST=${GAI_NETBOX_HOST}"
    echo "GAI_GRAFANA_HOST=${GAI_GRAFANA_HOST}"
    echo "GAI_TLS_MODE=${GAI_TLS_MODE}"
    echo "GAI_PORTAL_MFA=${GAI_PORTAL_MFA}"
    echo "GAI_ACME_EMAIL=${GAI_ACME_EMAIL}"
    echo "GAI_ACME_CA=${GAI_ACME_CA}"
    echo "GAI_JIRA_ALLOWED_HOSTS=${GAI_JIRA_ALLOWED_HOSTS:-}"
    echo "GAI_JIRA_CA_BUNDLE=${GAI_JIRA_CA_BUNDLE:-}"
    echo "BATFISH_HEAP=${BATFISH_HEAP:-6g}"
    local name val
    for name in "${GAI_SECRETS[@]}"; do
      val="$(secret_get "$name")" || die "Secret $name missing in OpenBao."
      echo "$name=$val"
    done
  } > "$tmp"
  mv "$tmp" "$GAI_STACK_ENV"
  rm -f "$GAI_RUN/.bootstrap.env" 2>/dev/null || true
}

start_core() {
  # OpenBao up and unsealed, and /run/gai/stack.env rendered. Leaves BAO_TOKEN set in this shell.
  install -d -m 700 "$GAI_RUN"
  GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
  wait_for_bao
  bao_unseal
  render_stack_env
}

wait_healthy() {
  local svc="$1" timeout="${2:-300}" state
  for _ in $(seq 1 "$timeout"); do
    state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "gai-$svc-1" 2>/dev/null || true)"
    [[ "$state" == "healthy" || ( "$state" == "running" && "$svc" == "batfish" ) ]] && return 0
    sleep 1
  done
  die "$svc not healthy after ${timeout}s (state: ${state:-missing}). Check: gaictl logs $svc"
}

# ---------------------------------------------------------------- Keycloak Admin REST (loopback, stdin auth)
kc_admin_url() {
  portal_env_defaults
  printf 'http://127.0.0.1:%s' "$KEYCLOAK_ADMIN_PORT"
}

kc_client_token() {
  local url secret resp
  url="$(kc_admin_url)"
  [[ -z "${BAO_TOKEN:-}" ]] && bao_login_token
  secret="$(secret_get KEYCLOAK_ADMIN_CLIENT_SECRET)" || return 1
  resp="$(printf 'data-urlencode = "grant_type=client_credentials"\ndata-urlencode = "client_id=gai-ctl-admin"\ndata-urlencode = "client_secret=%s"\n' "$secret" \
    | curl -fsS -K - "$url/realms/master/protocol/openid-connect/token" 2>/dev/null)" || return 1
  jq -er '.access_token' <<<"$resp"
}

kc_password_token() {
  local url pw resp
  url="$(kc_admin_url)"
  [[ -z "${BAO_TOKEN:-}" ]] && bao_login_token
  pw="$(secret_get KEYCLOAK_ADMIN_PASSWORD)" || die "KEYCLOAK_ADMIN_PASSWORD missing in OpenBao."
  resp="$(printf 'data-urlencode = "grant_type=password"\ndata-urlencode = "client_id=admin-cli"\ndata-urlencode = "username=admin"\ndata-urlencode = "password=%s"\n' "$pw" \
    | curl -fsS -K - "$url/realms/master/protocol/openid-connect/token" 2>/dev/null)" || return 1
  jq -er '.access_token' <<<"$resp"
}

# Call Keycloak Admin REST API with token via process-substitution fd and body via stdin
# (neither bearer token nor any password/secret ever appears in host ps output).
# Usage: kc_api <TOKEN> <METHOD> <PATH> [json_body]
kc_api() {
  local token="$1" method="$2" path="$3" url
  url="$(kc_admin_url)"
  if (( $# >= 4 )); then
    printf '%s' "$4" | curl -fsS -X "$method" -H 'Content-Type: application/json' \
      -K <(printf 'header = "Authorization: Bearer %s"\n' "$token") --data-binary @- "${url}${path}"
  else
    curl -fsS -X "$method" -K <(printf 'header = "Authorization: Bearer %s"\n' "$token") "${url}${path}"
  fi
}

kc_group_id() {
  local token="$1" name="$2"
  kc_api "$token" GET "/admin/realms/gai/groups?search=${name}&exact=true" \
    | jq -er --arg n "$name" '.[] | select(.name == $n) | .id' | head -n1
}

kc_user_id() {
  local token="$1" username="$2"
  kc_api "$token" GET "/admin/realms/gai/users?username=${username}&exact=true" \
    | jq -r --arg u "$username" '.[] | select(.username == $u) | .id' | head -n1
}

kc_user_has_mfa() {
  local token="$1" uid="$2" creds
  creds="$(kc_api "$token" GET "/admin/realms/gai/users/${uid}/credentials")" || return 1
  jq -e '[.[] | select(.type == "otp" or .type == "webauthn" or .type == "webauthn-passwordless")] | length > 0' <<<"$creds" >/dev/null
}

kc_ensure_configure_totp() {
  local token="$1" uid="$2" user_json req_actions
  user_json="$(kc_api "$token" GET "/admin/realms/gai/users/${uid}")" || return 1
  if jq -e '.requiredActions | index("CONFIGURE_TOTP") != null' <<<"$user_json" >/dev/null; then
    return 0
  fi
  req_actions="$(jq -c '{requiredActions: ((.requiredActions // []) + ["CONFIGURE_TOTP"] | unique)}' <<<"$user_json")"
  kc_api "$token" PUT "/admin/realms/gai/users/${uid}" "$req_actions" >/dev/null
}
