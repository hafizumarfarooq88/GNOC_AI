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
GAI_JOB_TIMERS=(gai-fcr-inbox gai-netbox-sync gai-audit-chain-verify gai-backup gai-backup-wal gai-fmc-backup-check)
GAI_PROJECT_NAME="${GAI_PROJECT_NAME:-gai}"

# Secrets GAI generates and keeps in OpenBao (kv path secret/gai/<name>, field "value").
GAI_SECRETS=(
  POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD GAI_API_DB_PASSWORD GAI_WORKER_DB_PASSWORD
  NETBOX_DB_PASSWORD VALKEY_PASSWORD NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER
  NETBOX_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD TEMPORAL_DB_PASSWORD KEYCLOAK_ADMIN_PASSWORD
  KEYCLOAK_ADMIN_CLIENT_SECRET GAI_ADMIN_PASSWORD KEYCLOAK_API_CLIENT_SECRET
  GRAFANA_ADMIN_PASSWORD KEYCLOAK_GRAFANA_CLIENT_SECRET
  GAI_MASK_KEY GAI_MASK_KEY_SINCE
)

GAI_ROLES=(gai-engineer gai-senior gai-principal gai-hod gai-change-manager gai-auditor gai-admin)
GAI_FINAL_APPROVER_ROLES=(gai-senior gai-principal gai-hod gai-admin)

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
  GAI_BACKUP_DIR="${GAI_BACKUP_DIR:-/var/lib/gai/backups}"
  GAI_BACKUP_RETENTION_DAYS="${GAI_BACKUP_RETENTION_DAYS:-14}"
  GAI_BACKUP_AGE_RECIPIENT="${GAI_BACKUP_AGE_RECIPIENT:-}"
  GAI_SSH_HOST_KEY_MODE="${GAI_SSH_HOST_KEY_MODE:-tofu}"
  GAI_ALLOW_TELNET="${GAI_ALLOW_TELNET:-0}"
  GAI_VERIFY_TLS="${GAI_VERIFY_TLS:-true}"
  GAI_SSH_KNOWN_HOSTS="${GAI_SSH_KNOWN_HOSTS:-/var/lib/gai-jobs/ssh/known_hosts}"
}

c_red=$'\e[31m'; c_grn=$'\e[32m'; c_ylw=$'\e[33m'; c_off=$'\e[0m'
log()  { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
ok()   { printf '%s  %s[ OK ]%s %s\n' "$(date +%H:%M:%S)" "$c_grn" "$c_off" "$*"; }
warn() { printf '%s  %s[WARN]%s %s\n' "$(date +%H:%M:%S)" "$c_ylw" "$c_off" "$*" >&2; }
die()  { printf '%s  %s[FAIL]%s %s\n' "$(date +%H:%M:%S)" "$c_red" "$c_off" "$*" >&2; exit 1; }

# The address Caddy publishes ports 80/443 on (GAI_BIND_ADDR) must belong to this host. QA-B-1: a
# DHCP change left the portal with no listener for a week while every container said "healthy".
host_addresses() {
  ip -o -4 addr show scope global 2>/dev/null \
    | awk '$2 !~ /^(docker|br-|veth)/ {split($4, a, "/"); print a[1]}' | paste -sd' ' -
}
# GAI_BIND_ADDR=auto (the default for new installs): the IPv4 address of the network card that
# carries the default route, worked out again at every start and upgrade, so GAI works on any VM
# and follows a DHCP change. A fixed address or 0.0.0.0 can still be set for special networks.
detect_primary_ipv4() {
  local addr
  addr="$(ip -4 route get 192.0.2.1 2>/dev/null \
    | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')"
  if [[ -z "$addr" ]]; then  # no default route: first global address outside Docker's bridges
    addr="$(host_addresses | awk '{print $1}')"
  fi
  printf '%s' "$addr"
}
resolve_bind_addr() {
  GAI_BIND_ADDR_SETTING="${GAI_BIND_ADDR:-127.0.0.1}"
  if [[ "${GAI_BIND_ADDR_SETTING,,}" == "auto" ]]; then
    GAI_BIND_ADDR="$(detect_primary_ipv4)"
    [[ -n "$GAI_BIND_ADDR" ]] || die "GAI_BIND_ADDR=auto: no IPv4 address found on this VM's network cards (ip -4 addr). Connect the network or set GAI_BIND_ADDR to an address in ${GAI_ETC}/gai.env."
  fi
  export GAI_BIND_ADDR GAI_BIND_ADDR_SETTING
}
bind_addr_on_host() {
  local addr="${GAI_BIND_ADDR:-127.0.0.1}"
  [[ "$addr" == "127.0.0.1" || "$addr" == "0.0.0.0" ]] && return 0
  ip -o addr show 2>/dev/null | awk '{split($4, a, "/"); print a[1]}' | grep -qxF "$addr"
}
require_bind_addr_on_host() {
  bind_addr_on_host && return 0
  die "GAI_BIND_ADDR=${GAI_BIND_ADDR} in ${GAI_ETC}/gai.env is not an address of this VM (this VM has: $(host_addresses)). The VM's address probably changed. Nothing was changed. Fix: set GAI_BIND_ADDR=auto in ${GAI_ETC}/gai.env so GAI finds the address itself (guide 08, section 'The VM's address changed'), then run this again."
}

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
  resolve_bind_addr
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
  export GAI_JOBS
  if [[ -z "${GAI_JOBS_GID:-}" ]]; then
    GAI_JOBS_GID="$(getent group "${GAI_JOBS_GROUP:-gai}" 2>/dev/null | cut -d: -f3 || true)"
    GAI_JOBS_GID="${GAI_JOBS_GID:-1000}"
  fi
  export GAI_JOBS_GID
  local args=(-p "$GAI_PROJECT_NAME" --project-directory "$GAI_ROOT/deploy/compose" -f "$COMPOSE_FILE")
  if [[ -n "${GAI_COMPOSE_EXTRA_FILE:-}" ]]; then
    args+=(-f "$GAI_COMPOSE_EXTRA_FILE")
  fi
  if [[ "${GAI_BOOTSTRAP_OPENBAO:-0}" != "1" && -f "$GAI_STACK_ENV" ]]; then
    args+=(--env-file "$GAI_STACK_ENV")
  else
    local boot_dir="$GAI_RUN"
    install -d -m 700 "$boot_dir" 2>/dev/null || boot_dir="${TMPDIR:-/tmp}/gai-run"
    install -d -m 700 "$boot_dir" 2>/dev/null || true
    install -d -m 755 "$boot_dir/custom-tls" 2>/dev/null || true
    clear_docker_made_dirs "$boot_dir"
    [[ -f "$boot_dir/tls-mode.caddy" ]] || printf '(gai_tls) {\n\ttls internal\n}\n' > "$boot_dir/tls-mode.caddy"
    [[ -f "$boot_dir/portal-config.json" ]] || printf '{"authHost":"%s","apiHost":"%s","clientId":"gai-portal","envLabel":"LAB","version":"0.1.0"}\n' "$GAI_AUTH_HOST" "$GAI_API_HOST" > "$boot_dir/portal-config.json"
    [[ -f "$boot_dir/bao-worker.token" ]] || touch "$boot_dir/bao-worker.token"
    [[ -f "$boot_dir/bao-api-secret-write.token" ]] || touch "$boot_dir/bao-api-secret-write.token"
    [[ -f "$boot_dir/alertmanager.yml" ]] || render_alertmanager_config "$boot_dir"
    if [[ ! -d "$boot_dir/pgbackrest" ]]; then
      render_pgbackrest_conf "$boot_dir/pgbackrest" "$GAI_ETC/pgbackrest-cipher.pass" 2>/dev/null || {
        install -d -m 755 "$boot_dir/pgbackrest" 2>/dev/null || true
        : > "$boot_dir/pgbackrest/disabled"
      }
    fi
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
      echo "GAI_BACKUP_DIR=${GAI_BACKUP_DIR}"
      echo "GAI_JOBS_GID=${GAI_JOBS_GID:-1000}"
      echo "GAI_SSH_HOST_KEY_MODE=${GAI_SSH_HOST_KEY_MODE}"
      echo "GAI_ALLOW_TELNET=${GAI_ALLOW_TELNET}"
      echo "GAI_VERIFY_TLS=${GAI_VERIFY_TLS}"
      echo "GAI_SSH_KNOWN_HOSTS=${GAI_SSH_KNOWN_HOSTS}"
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
    docker exec "${env[@]}" "${io[@]}" "${GAI_PROJECT_NAME}-openbao-1" bao "$@"
  else
    docker exec "${env[@]}" "${GAI_PROJECT_NAME}-openbao-1" bao "$@" </dev/null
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
    state="$(docker inspect -f '{{.State.Status}}' "${GAI_PROJECT_NAME}-openbao-1" 2>/dev/null || true)"
    if [[ "$state" == "running" && -n "$(bao_status_json)" ]]; then
      return 0
    fi
    sleep 1
  done
  die "OpenBao did not start. Check: docker logs ${GAI_PROJECT_NAME}-openbao-1"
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
  # Unseal inside the openbao container via `bao write sys/unseal -` with JSON on stdin, so
  # the unseal key never appears in process args and requires no host port.
  printf '{"key":"%s"}\n' "$key" \
    | bao_exec --stdin write sys/unseal - >/dev/null \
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
  if [[ -s "$file" ]] && BAO_TOKEN="$(<"$file")" bao_exec token lookup >/dev/null 2>&1; then
    return 0
  fi
  ( umask 077; bao_exec token create -orphan -period=720h -policy=gai-jobs-read \
      -display-name=gai-jobs -field=token > "$file" )
  chown "$owner" "$file" 2>/dev/null || true
  chmod 600 "$file"
}

# Write-only OpenBao token for gai-api to save ticketing integration credentials without read/list.
bao_api_secret_write_token() {
  local file="$1" owner="$2"
  bao_exec --stdin policy write gai-api-secret-write - < "$GAI_ROOT/deploy/openbao/gai-api-secret-write.hcl" >/dev/null
  if [[ -s "$file" ]] && BAO_TOKEN="$(<"$file")" bao_exec token lookup >/dev/null 2>&1; then
    return 0
  fi
  ( umask 077; bao_exec token create -orphan -period=720h -policy=gai-api-secret-write \
      -display-name=gai-api-secret-write -field=token > "$file" )
  chown "$owner" "$file" 2>/dev/null || true
  chmod 600 "$file"
}

# Twice as many random bytes as characters needed, so enough remain after removing + / =.
gen_secret() { openssl rand -base64 $(( ${1:-40} * 2 )) | tr -dc 'A-Za-z0-9' | head -c "${1:-40}"; }

# N random characters from a tr character set, read from /dev/urandom.
rand_chars() { LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null | head -c "$2" || true; }

# 20-character password that meets the realm gai passwordPolicy (length >= 12, upper, lower,
# digit, special). People type it from a terminal, so it leaves out look-alike characters
# (I, l, O, o, 0, 1) and uses only '@#%-' as specials ('-' last, or it would make a range).
gen_policy_password() {
  printf '%s%s%s%s%s' "$(rand_chars 'A-HJ-NP-Z' 2)" "$(rand_chars 'a-km-np-z' 2)" "$(rand_chars '2-9' 2)" \
    "$(rand_chars '@#%-' 2)" "$(rand_chars 'A-HJ-NP-Za-km-np-z2-9' 12)"
}

# Ask Keycloak whether user $1 can sign in with password $2, without a browser (direct grant
# through realm gai's built-in admin-cli client). Prints one word:
#   ok       the password is right (a one-time password answers "Account is not fully set up")
#   wrong    Keycloak refuses this password
#   unknown  the check could not run (admin-cli missing or direct sign-in turned off)
kc_password_check() {
  local username="$1" pw="$2" resp desc
  resp="$(printf '%s' "$pw" | curl -sS -X POST "$(kc_admin_url)/realms/gai/protocol/openid-connect/token" \
    --data-urlencode 'grant_type=password' --data-urlencode 'client_id=admin-cli' \
    --data-urlencode "username=${username}" --data-urlencode 'password@-' 2>/dev/null)" || true
  desc="$(jq -r '(.error_description // "") + "|" + (.error // "") + "|" + (if .access_token then "token" else "" end)' \
    <<<"$resp" 2>/dev/null)" || desc=""
  case "$desc" in
    *"not fully set up"*|*"|token") echo ok ;;
    *"Invalid user credentials"*) echo wrong ;;
    *) echo unknown ;;
  esac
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
    # QA-C-9: key for masked-secret tags, and when it was created (not secret; kept with the key).
    GAI_MASK_KEY_SINCE) date -u +%Y-%m-%dT%H:%M:%SZ ;;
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

# The device list the NetBox sync logs in to (/etc/gai-jobs/devices.toml). A new install gets the
# example with every [[device]] block commented out: the example's addresses are placeholders, and
# a sync against them fails every 30 minutes. Prints the commented example.
render_empty_devices_toml() {
  awk '/^\[\[device\]\]/{d=1} {print (d && $0 != "" ? "# " $0 : $0)}' "$1"
}

# Create the device list once, empty. On upgrade, an untouched copy of the shipped example (still
# the placeholder devices) is swapped for the empty list; an edited list is never changed.
# Usage: ensure_devices_toml <dest> <example>. Prints "created" or "emptied" when it changes the file.
# sha256 of every earlier version of deploy/devices.example.toml. An installed copy of one of them
# holds only placeholder devices (T12 lab gate D-10: the NetBox sync failed every 30 minutes on an
# old copy), so it is emptied like a copy of the current example. Add a line when the example changes.
GAI_PAST_DEVICE_EXAMPLES=(
  5bdb02d84f46bdbfb9170028c96b09eeb0ca76955a778c1bdeecbfa3e0245284
)

devices_toml_is_example() {
  local dest="$1" example="$2" sum h
  cmp -s "$dest" "$example" && return 0
  sum="$(sha256sum "$dest" | cut -d' ' -f1)"
  for h in "${GAI_PAST_DEVICE_EXAMPLES[@]}"; do [[ "$sum" == "$h" ]] && return 0; done
  return 1
}

ensure_devices_toml() {
  local dest="$1" example="$2" tmp
  if [[ -f "$dest" ]] && ! devices_toml_is_example "$dest" "$example"; then
    return 0
  fi
  tmp="$(mktemp)"
  render_empty_devices_toml "$example" >"$tmp"
  if [[ -f "$dest" ]]; then
    # Overwrite in place: the worker bind-mounts this file, and a new inode would not reach it.
    cat "$tmp" >"$dest"
    rm -f "$tmp"
    printf 'emptied\n'
    return 0
  fi
  install -m 640 "$tmp" "$dest"
  rm -f "$tmp"
  chgrp "$GAI_JOBS_GROUP" "$dest" 2>/dev/null || true
  printf 'created\n'
}

# Files under /run/gai that compose bind-mounts one by one. /run is emptied on reboot; if Docker
# restarts a container before GAI renders these again, Docker creates an empty directory at each
# missing path. Rendering then fails ("Is a directory") or `mv` drops the file inside it.
GAI_RUN_MOUNTED_FILES=(tls-mode.caddy portal-config.json alertmanager.yml bao-worker.token
  bao-api-secret-write.token)

clear_docker_made_dirs() {
  # Remove the empty directories Docker left where a mounted file belongs. Never removes a
  # directory with content (rmdir refuses), so nothing real can be lost.
  local run_dir="${1:-$GAI_RUN}" f
  for f in "${GAI_RUN_MOUNTED_FILES[@]}"; do
    if [[ -d "$run_dir/$f" && ! -L "$run_dir/$f" ]]; then
      rmdir "$run_dir/$f" 2>/dev/null && warn "Removed an empty directory Docker made at $run_dir/$f"
    fi
  done
  return 0
}

render_stack_env() {
  # Write the secrets compose needs to /run/gai (tmpfs: RAM only, gone on reboot).
  [[ -z "${BAO_TOKEN:-}" ]] && bao_login_token
  portal_env_defaults
  install -d -m 700 "$GAI_RUN"
  clear_docker_made_dirs "$GAI_RUN"
  render_caddy_tls "$GAI_RUN"
  render_portal_config "$GAI_RUN"
  render_alertmanager_config "$GAI_RUN"
  ensure_backup_dirs
  render_pgbackrest_conf
  install -d -m 2775 "$GAI_JOBS/metrics" 2>/dev/null || true
  chgrp "${GAI_JOBS_GROUP:-gai}" "$GAI_JOBS/metrics" 2>/dev/null || true
  chmod 2775 "$GAI_JOBS/metrics" 2>/dev/null || true
  install -d -m 755 "$GAI_JOBS_ETC/certs" 2>/dev/null || true
  install -d -m 2770 "$GAI_JOBS/uploads" 2>/dev/null || mkdir -p "$GAI_JOBS/uploads"
  install -d -m 2770 "$GAI_JOBS/ssh" 2>/dev/null || mkdir -p "$GAI_JOBS/ssh"
  local jobs_gid="1000"
  jobs_gid="$(getent group "${GAI_JOBS_GROUP:-gai}" | cut -d: -f3 2>/dev/null || true)"
  [[ -n "$jobs_gid" ]] || jobs_gid="1000"
  if [[ ! -f "$GAI_JOBS/metrics/backup.prom" || -z "${GAI_BACKUP_AGE_RECIPIENT:-}" ]]; then
    gai_backup_metrics_init
  fi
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
    echo "GAI_BACKUP_DIR=${GAI_BACKUP_DIR}"
    echo "GAI_JOBS_GID=${jobs_gid}"
    echo "GAI_SSH_HOST_KEY_MODE=${GAI_SSH_HOST_KEY_MODE}"
    echo "GAI_ALLOW_TELNET=${GAI_ALLOW_TELNET}"
    echo "GAI_VERIFY_TLS=${GAI_VERIFY_TLS}"
    echo "GAI_SSH_KNOWN_HOSTS=${GAI_SSH_KNOWN_HOSTS}"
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
  clear_docker_made_dirs "$GAI_RUN"
  ensure_backup_dirs
  render_pgbackrest_conf
  GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
  wait_for_bao
  bao_unseal
  render_stack_env
}

wait_healthy() {
  local svc="$1" timeout="${2:-300}" state
  for _ in $(seq 1 "$timeout"); do
    state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "${GAI_PROJECT_NAME}-$svc-1" 2>/dev/null || true)"
    [[ "$state" == "healthy" || ( "$state" == "running" && "$svc" == "batfish" ) ]] && return 0
    sleep 1
  done
  die "$svc not healthy after ${timeout}s (state: ${state:-missing}). Check: gaictl logs $svc"
}

wait_http_ready() {
  # For images with no shell or HTTP tool (Loki): poll URL $3 from service $2, which has wget.
  local svc="$1" probe="$2" url="$3" timeout="${4:-120}"
  for _ in $(seq 1 "$timeout"); do
    compose exec -T "$probe" wget -q -O /dev/null "$url" >/dev/null 2>&1 && return 0
    sleep 1
  done
  die "$svc not ready after ${timeout}s ($url). Check: gaictl logs $svc"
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

kc_ensure_client() {
  # Create realm 'gai' client $2 from deploy/keycloak/gai-realm.json if it does not exist yet.
  local token="$1" client_id="$2" found def
  found="$(kc_api "$token" GET "/admin/realms/gai/clients?clientId=${client_id}" \
    | jq -r --arg c "$client_id" '[.[] | select(.clientId == $c)] | length')"
  [[ "$found" != "0" ]] && return 0
  def="$(jq -ce --arg c "$client_id" '.clients[] | select(.clientId == $c) | del(.secret, .id)' \
    "$GAI_ROOT/deploy/keycloak/gai-realm.json")" || die "Client $client_id is not in gai-realm.json."
  kc_api "$token" POST "/admin/realms/gai/clients" "$def" >/dev/null \
    || die "Keycloak refused to create client $client_id (see: sudo gaictl logs keycloak)."
  ok "Created missing Keycloak client '$client_id' (added in a release after this realm was made)"
}

kc_group_id() {
  local token="$1" name="$2"
  kc_api "$token" GET "/admin/realms/gai/groups?search=${name}&exact=true" \
    | jq -er --arg n "$name" '.[] | select(.name == $n) | .id' | head -n1
}

# Realm 'gai' made by an older install nests the optional second factor in a subflow
# (gai-mfa-optional -> gai-mfa-factors-optional). Keycloak 26 then fails sign-in for every user
# with no second factor (gai-admin after user-reset included) with "Invalid username or password".
# Put OTP and WebAuthn straight into gai-mfa-optional, like Keycloak's own "Conditional 2FA".
kc_fix_mfa_optional_flow() {
  local token="$1" base="/admin/realms/gai/authentication/flows/gai-mfa-optional/executions"
  local execs sub_id provider exec_json
  execs="$(kc_api "$token" GET "$base")" || return 1
  sub_id="$(jq -r '.[] | select(.level == 0 and .authenticationFlow == true) | .id' <<<"$execs" | head -n1)"
  [[ -n "$sub_id" ]] || return 0
  for provider in auth-otp-form webauthn-authenticator; do
    jq -e --arg p "$provider" '.[] | select(.level == 0 and .providerId == $p)' <<<"$execs" >/dev/null \
      || kc_api "$token" POST "${base}/execution" "$(jq -nc --arg p "$provider" '{provider: $p}')" >/dev/null
  done
  kc_api "$token" DELETE "/admin/realms/gai/authentication/executions/${sub_id}" >/dev/null
  execs="$(kc_api "$token" GET "$base")" || return 1
  for provider in auth-otp-form webauthn-authenticator; do
    exec_json="$(jq -c --arg p "$provider" '.[] | select(.level == 0 and .providerId == $p)' <<<"$execs" | head -n1)"
    kc_api "$token" PUT "$base" "$(jq -c '.requirement = "ALTERNATIVE"' <<<"$exec_json")" >/dev/null
  done
}

# After a correct password Keycloak shows a second page that still reads "Sign In", keeps the
# username filled in and has one box labelled only "One-time code": users take it for the password
# page reloading and type the password again (2027-01-02). GAI owns the realm's English text
# overrides: make them exactly .localizationTexts.en of gai-realm.json. Keycloak imports that file
# only when the realm is first made, so existing realms get the texts here. Setting a value that is
# already there is a no-op, so this is safe on every install, upgrade and user reset. Returns 1 if the
# realm file cannot be read or Keycloak refuses a change.
kc_ensure_login_texts() {
  local token="$1" realm_file="$GAI_ROOT/deploy/keycloak/gai-realm.json" url want have row key value
  url="$(kc_admin_url)/admin/realms/gai/localization/en"
  want="$(jq -ce '.localizationTexts.en // {} | if type == "object" then . else error("not an object") end' \
    "$realm_file")" || return 1
  have="$(kc_api "$token" GET "/admin/realms/gai/localization/en")" || return 1
  # Remove overrides that the realm file no longer sets (an older release's wording).
  for key in $(jq -r --argjson w "$want" 'keys[] | select(. as $k | $w | has($k) | not) | @uri' <<<"$have"); do
    kc_api "$token" DELETE "/admin/realms/gai/localization/en/${key}" >/dev/null || return 1
  done
  # One base64 row per text keeps tabs, quotes, backslashes and newlines intact.
  for row in $(jq -r 'to_entries[] | @base64' <<<"$want"); do
    key="$(base64 -d <<<"$row" | jq -r '.key | @uri')" || return 1
    value="$(base64 -d <<<"$row" | jq -r '.value')" || return 1
    printf '%s' "$value" | curl -fsS -X PUT -H 'Content-Type: text/plain; charset=utf-8' \
      -K <(printf 'header = "Authorization: Bearer %s"\n' "$token") --data-binary @- \
      "${url}/${key}" >/dev/null || return 1
  done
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

# ---------------------------------------------------------------- Backup, WAL & Restore (WP-10 T8)
_gai_host_python() {
  if [[ -x /usr/bin/python3 ]]; then
    printf '/usr/bin/python3'
  else
    command -v python3
  fi
}

_gai_age_recipient_valid() {
  [[ "${1:-}" =~ ^age1[0-9a-z]{20,}$ ]]
}

ensure_backup_dirs() {
  portal_env_defaults
  install -d -m 750 "$GAI_BACKUP_DIR" 2>/dev/null || mkdir -p "$GAI_BACKUP_DIR"
  install -d -m 750 "$GAI_BACKUP_DIR/pgbackrest" 2>/dev/null || mkdir -p "$GAI_BACKUP_DIR/pgbackrest"
  install -d -m 700 "$GAI_BACKUP_DIR/snapshots" 2>/dev/null || mkdir -p "$GAI_BACKUP_DIR/snapshots"
  if [[ $EUID -eq 0 ]]; then
    chown 999:999 "$GAI_BACKUP_DIR/pgbackrest" 2>/dev/null || true
  fi
}

ensure_wal_passphrase() {
  local pass_file="${1:-$GAI_ETC/pgbackrest-cipher.pass}"
  install -d -m 700 "$(dirname "$pass_file")" 2>/dev/null || mkdir -p "$(dirname "$pass_file")"
  if [[ ! -s "$pass_file" ]]; then
    ( umask 077; openssl rand -hex 32 > "$pass_file" )
    chmod 600 "$pass_file"
  fi
}

render_pgbackrest_conf() {
  portal_env_defaults
  local out_dir="${1:-$GAI_RUN/pgbackrest}"
  local pass_file="${2:-$GAI_ETC/pgbackrest-cipher.pass}"
  local repo_in_container="${3:-/var/lib/pgbackrest}"
  install -d -m 755 "$out_dir"
  if [[ $EUID -eq 0 ]]; then
    chown 0:999 "$out_dir" 2>/dev/null || true
    chmod 750 "$out_dir"
  fi

  if [[ -z "${GAI_BACKUP_AGE_RECIPIENT:-}" ]]; then
    rm -f "$out_dir/pgbackrest.conf"
    : > "$out_dir/disabled"
    chmod 644 "$out_dir/disabled"
    return 0
  fi

  ensure_wal_passphrase "$pass_file"
  local cipher_pass
  cipher_pass="$(tr -d '[:space:]' < "$pass_file")"
  [[ -n "$cipher_pass" ]] || die "Empty pgBackRest cipher passphrase in $pass_file"
  [[ "${GAI_BACKUP_RETENTION_DAYS:-14}" =~ ^[1-9][0-9]*$ ]] \
    || die "GAI_BACKUP_RETENTION_DAYS must be a positive integer (got: ${GAI_BACKUP_RETENTION_DAYS:-})"

  rm -f "$out_dir/disabled"
  local tmp; tmp="$(mktemp "$out_dir/.pgbr.XXXXXX")"
  {
    printf '[global]\n'
    printf 'repo1-path=%s\n' "$repo_in_container"
    printf 'repo1-cipher-type=aes-256-cbc\n'
    printf 'repo1-cipher-pass=%s\n' "$cipher_pass"
    printf 'repo1-retention-full-type=time\n'
    printf 'repo1-retention-full=%s\n' "$GAI_BACKUP_RETENTION_DAYS"
    printf 'process-max=2\n'
    printf 'start-fast=y\n'
    printf 'log-level-console=warn\n\n'
    printf '[gai]\n'
    printf 'pg1-path=/var/lib/postgresql/data\n'
    printf 'pg1-port=5432\n'
    printf 'pg1-user=postgres\n'
  } > "$tmp"
  if [[ $EUID -eq 0 ]]; then
    chown 0:999 "$tmp" 2>/dev/null || true
    chmod 440 "$tmp"
  elif [[ "${GAI_PGBACKREST_ALLOW_WORLD_READ:-0}" == "1" ]]; then
    chmod 644 "$tmp"
  else
    chmod 640 "$tmp"
  fi
  mv "$tmp" "$out_dir/pgbackrest.conf"
}

gai_backup_metrics_update() {
  local enabled="$1" last_success_ts="$2" last_run_ok="$3"
  local py_bin metrics_dir backup_prom
  py_bin="$(_gai_host_python)"
  metrics_dir="$GAI_JOBS/metrics"
  backup_prom="$metrics_dir/backup.prom"
  install -d -m 2775 "$metrics_dir" 2>/dev/null || mkdir -p "$metrics_dir"
  PYTHONPATH="$GAI_ROOT" "$py_bin" -m gai.metrics_textfile backup \
    --metrics-file "$backup_prom" \
    --enabled "$enabled" \
    --last-success-ts "$last_success_ts" \
    --last-run-ok "$last_run_ok"
}

_gai_read_existing_backup_success_ts() {
  local backup_prom="$GAI_JOBS/metrics/backup.prom"
  if [[ -f "$backup_prom" ]]; then
    awk '/^gai_backup_last_success_timestamp_seconds[[:space:]]+/ { print $2; exit }' "$backup_prom" 2>/dev/null || echo 0
  else
    echo 0
  fi
}

gai_backup_metrics_init() {
  portal_env_defaults
  local enabled=0 prev_ts
  [[ -n "${GAI_BACKUP_AGE_RECIPIENT:-}" ]] && enabled=1
  prev_ts="$(_gai_read_existing_backup_success_ts)"
  gai_backup_metrics_update "$enabled" "${prev_ts:-0}" 1
}

gai_wal_metrics_refresh() {
  portal_env_defaults
  local py_bin metrics_dir wal_prom arch_row archived_ep=0 fail_cnt=0 failed_ep=0 ok_flag=1
  py_bin="$(_gai_host_python)"
  metrics_dir="$GAI_JOBS/metrics"
  wal_prom="$metrics_dir/backup_wal.prom"
  install -d -m 2775 "$metrics_dir" 2>/dev/null || mkdir -p "$metrics_dir"

  if [[ -z "${GAI_BACKUP_AGE_RECIPIENT:-}" ]]; then
    return 0
  fi

  arch_row="$(docker exec "${GAI_PROJECT_NAME}-postgres-1" psql -U postgres -d postgres -tAc \
    "SELECT COALESCE(EXTRACT(EPOCH FROM last_archived_time)::bigint, 0), COALESCE(failed_count, 0), COALESCE(EXTRACT(EPOCH FROM last_failed_time)::bigint, 0) FROM pg_stat_archiver;" \
    2>/dev/null | tr -d '[:space:]' || true)"
  if [[ -n "$arch_row" && "$arch_row" == *"|"* ]]; then
    IFS='|' read -r archived_ep fail_cnt failed_ep <<<"$arch_row"
  else
    ok_flag=0
  fi

  if (( failed_ep > archived_ep )) && (( fail_cnt > 0 )); then
    ok_flag=0
  fi

  PYTHONPATH="$GAI_ROOT" "$py_bin" -m gai.metrics_textfile wal \
    --metrics-file "$wal_prom" \
    --last-archived-ts "${archived_ep:-0}" \
    --ok "$ok_flag"
}

_gai_age_encrypt_stream() {
  local recipient="$1" out_file="$2"
  local out_dir out_name
  out_dir="$(dirname "$out_file")"
  out_name="$(basename "$out_file")"
  # shellcheck disable=SC2016
  compose --profile tools run --rm -T --no-deps --entrypoint bash \
    -e "GAI_AGE_REC=$recipient" -e "GAI_AGE_OUT=/work-out/$out_name" \
    -e "GAI_OUT_UID=$(id -u)" -e "GAI_OUT_GID=$(id -g)" \
    -v "$out_dir:/work-out" tools \
    -c 'set -euo pipefail; age -r "$GAI_AGE_REC" -o "$GAI_AGE_OUT"; chmod 600 "$GAI_AGE_OUT"; chown "$GAI_OUT_UID:$GAI_OUT_GID" "$GAI_AGE_OUT"'
}

_gai_age_encrypt_dir_tar() {
  local recipient="$1" src_dir="$2" out_file="$3"
  local out_dir out_name
  out_dir="$(dirname "$out_file")"
  out_name="$(basename "$out_file")"
  # shellcheck disable=SC2016
  compose --profile tools run --rm -T --no-deps --entrypoint bash \
    -e "GAI_AGE_REC=$recipient" -e "GAI_AGE_OUT=/work-out/$out_name" \
    -e "GAI_OUT_UID=$(id -u)" -e "GAI_OUT_GID=$(id -g)" \
    -v "$src_dir:/work-src:ro" -v "$out_dir:/work-out" \
    tools -c 'set -euo pipefail; tar czf - -C /work-src . | age -r "$GAI_AGE_REC" -o "$GAI_AGE_OUT"; chmod 600 "$GAI_AGE_OUT"; chown "$GAI_OUT_UID:$GAI_OUT_GID" "$GAI_AGE_OUT"'
}

_gai_age_encrypt_volume_tar() {
  local recipient="$1" vol_name="$2" out_file="$3"
  local out_dir out_name
  out_dir="$(dirname "$out_file")"
  out_name="$(basename "$out_file")"
  # shellcheck disable=SC2016
  compose --profile tools run --rm -T --no-deps --entrypoint bash \
    -e "GAI_AGE_REC=$recipient" -e "GAI_AGE_OUT=/work-out/$out_name" \
    -e "GAI_OUT_UID=$(id -u)" -e "GAI_OUT_GID=$(id -g)" \
    -v "${vol_name}:/work-src:ro" -v "$out_dir:/work-out" \
    tools -c 'set -euo pipefail; tar czf - -C /work-src . | age -r "$GAI_AGE_REC" -o "$GAI_AGE_OUT"; chmod 600 "$GAI_AGE_OUT"; chown "$GAI_OUT_UID:$GAI_OUT_GID" "$GAI_AGE_OUT"'
}

_gai_age_decrypt_file() {
  local identity_file="$1" src_age="$2" dst_file="$3"
  local id_abs src_dir src_name dst_dir dst_name
  id_abs="$(readlink -f "$identity_file")"
  src_dir="$(dirname "$src_age")"
  src_name="$(basename "$src_age")"
  dst_dir="$(dirname "$dst_file")"
  dst_name="$(basename "$dst_file")"
  # shellcheck disable=SC2016
  compose --profile tools run --rm -T --no-deps --entrypoint bash \
    -e "GAI_AGE_IN=/work-in/$src_name" -e "GAI_AGE_OUT=/work-out/$dst_name" \
    -e "GAI_OUT_UID=$(id -u)" -e "GAI_OUT_GID=$(id -g)" \
    -v "$id_abs:/run/age-id:ro" \
    -v "$src_dir:/work-in:ro" \
    -v "$dst_dir:/work-out" \
    tools -c 'set -euo pipefail; age -d -i /run/age-id -o "$GAI_AGE_OUT" "$GAI_AGE_IN"; chmod 600 "$GAI_AGE_OUT"; chown "$GAI_OUT_UID:$GAI_OUT_GID" "$GAI_AGE_OUT"'
}

# shellcheck disable=SC2120
gai_backup_run() (
  portal_env_defaults
  local rotate_wal_key=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --rotate-wal-key) rotate_wal_key=1; shift ;;
      *) die "Unknown option for gaictl backup: $1" ;;
    esac
  done

  if [[ -z "${GAI_BACKUP_AGE_RECIPIENT:-}" ]]; then
    gai_backup_metrics_update 0 "$(_gai_read_existing_backup_success_ts)" 0 2>/dev/null || true
    die "GAI_BACKUP_AGE_RECIPIENT is not set in $GAI_ETC/gai.env. Generate a keypair offline (age-keygen), set GAI_BACKUP_AGE_RECIPIENT=age1... in $GAI_ETC/gai.env, and retry."
  fi
  _gai_age_recipient_valid "$GAI_BACKUP_AGE_RECIPIENT" \
    || die "Invalid GAI_BACKUP_AGE_RECIPIENT (expected age1... public key)."

  install -d -m 700 "$GAI_RUN" 2>/dev/null || mkdir -p "$GAI_RUN"
  local lock_file="${GAI_LOCK_FILE:-$GAI_RUN/backup.lock}"
  exec 9>"$lock_file"
  flock -n 9 || die "Another GAI backup or restore is already running ($lock_file)."

  ensure_backup_dirs
  if (( rotate_wal_key )) && [[ -d "$GAI_BACKUP_DIR/pgbackrest" ]]; then
    local archived_repo
    archived_repo="$GAI_BACKUP_DIR/pgbackrest.pre-rotate.$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$GAI_BACKUP_DIR/pgbackrest" "$archived_repo"
    install -d -m 750 "$GAI_BACKUP_DIR/pgbackrest"
    if [[ $EUID -eq 0 ]]; then chown 999:999 "$GAI_BACKUP_DIR/pgbackrest" 2>/dev/null || true; fi
    rm -f "$GAI_ETC/pgbackrest-cipher.pass"
  fi
  render_pgbackrest_conf

  local ts staging="" tmp_work="" prev_success_ts
  prev_success_ts="$(_gai_read_existing_backup_success_ts)"
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  staging="$GAI_BACKUP_DIR/snapshots/.staging-${ts}-$$"
  tmp_work="$(mktemp -d "$GAI_RUN/backup-work.XXXXXX")"
  install -d -m 700 "$staging"
  chmod 700 "$tmp_work"

  _gai_bkp_staging="$staging"
  _gai_bkp_tmp="$tmp_work"
  _gai_bkp_prev_ts="${prev_success_ts:-0}"
  trap '
    _rc=$?
    set +e
    [[ -n "${_gai_bkp_tmp:-}" ]] && rm -rf "$_gai_bkp_tmp"
    [[ -n "${_gai_bkp_staging:-}" && -d "$_gai_bkp_staging" ]] && rm -rf "$_gai_bkp_staging"
    if (( _rc != 0 )); then
      gai_backup_metrics_update 1 "${_gai_bkp_prev_ts:-0}" 0 2>/dev/null || true
    fi
  ' EXIT

  # Test age encryption cleanly with empty payload before modifying anything.
  printf '' | _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$tmp_work/probe.age" \
    || die "Failed testing age recipient '$GAI_BACKUP_AGE_RECIPIENT'."
  rm -f "$tmp_work/probe.age"

  ! bao_sealed || die "OpenBao is sealed (unseal first with: sudo gaictl unseal)."
  bao_login_token

  log "Initializing / checking pgBackRest stanza 'gai'"
  docker exec -u postgres "${GAI_PROJECT_NAME}-postgres-1" \
    pgbackrest --config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai stanza-create >/dev/null
  docker exec -u postgres "${GAI_PROJECT_NAME}-postgres-1" \
    pgbackrest --config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai check >/dev/null

  log "Taking consistent PostgreSQL full backup via pgBackRest (AES-256-CBC encrypted)"
  docker exec -u postgres "${GAI_PROJECT_NAME}-postgres-1" \
    pgbackrest --config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai backup --type=full >/dev/null

  local info_json="$tmp_work/pgbackrest-info.json" backup_label py_bin
  docker exec -u postgres "${GAI_PROJECT_NAME}-postgres-1" \
    pgbackrest --config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai info --output=json > "$info_json"
  py_bin="$(_gai_host_python)"
  backup_label="$(compose --profile tools run --rm -T --no-deps -e PYTHONPATH=/gai \
    -v "$tmp_work:/work-tmp:ro" tools python -m gai.backup.manifest latest-label --info-file /work-tmp/pgbackrest-info.json)"
  _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/pgbackrest-info.json.age" < "$info_json"
  rm -f "$info_json"

  log "Backing up pgBackRest cipher passphrase (age-encrypted)"
  _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/pgbackrest-cipher.pass.age" < "$GAI_ETC/pgbackrest-cipher.pass"

  log "Taking consistent OpenBao Raft snapshot (age-encrypted)"
  compose --profile tools run --rm -T --no-deps -e BAO_TOKEN tools python - <<'PY' \
    | _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/openbao-snapshot.snap.age"
import os, shutil, sys, urllib.request
req = urllib.request.Request(
    "http://openbao:8200/v1/sys/storage/raft/snapshot",
    headers={"X-Vault-Token": os.environ["BAO_TOKEN"]},
    method="GET",
)
with urllib.request.urlopen(req, timeout=120) as resp:
    shutil.copyfileobj(resp, sys.stdout.buffer)
PY

  local openbao_init_included=false
  if [[ -s "$GAI_BAO_INIT" ]]; then
    _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/openbao-init.json.age" < "$GAI_BAO_INIT"
    openbao_init_included=true
  fi

  log "Exporting Keycloak realm 'gai' with users and credentials (age-encrypted)"
  local kc_dir="$tmp_work/kc"
  install -d -m 777 "$kc_dir"
  if [[ $EUID -eq 0 ]]; then chown 1000:1000 "$kc_dir" 2>/dev/null || true; fi
  compose run --rm -T --no-deps --entrypoint /opt/keycloak/bin/kc.sh \
    -e KC_CACHE=local -e KC_HTTP_ENABLED=false \
    -v "$kc_dir:/export" \
    keycloak export --realm gai --users same_file --file /export/gai-realm.json >/dev/null
  [[ -s "$kc_dir/gai-realm.json" ]] || die "Keycloak realm export failed to produce gai-realm.json"
  _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/keycloak-gai-realm.json.age" < "$kc_dir/gai-realm.json"
  rm -rf "$kc_dir"

  log "Backing up GAI jobs output, uploads, NetBox persistent volumes, Caddy TLS data, and gai.env"
  install -d -m 755 "$GAI_JOBS/output" 2>/dev/null || mkdir -p "$GAI_JOBS/output"
  _gai_age_encrypt_dir_tar "$GAI_BACKUP_AGE_RECIPIENT" "$GAI_JOBS/output" "$staging/gai-jobs-output.tgz.age"
  install -d -m 2770 "$GAI_JOBS/uploads" 2>/dev/null || mkdir -p "$GAI_JOBS/uploads"
  _gai_age_encrypt_dir_tar "$GAI_BACKUP_AGE_RECIPIENT" "$GAI_JOBS/uploads" "$staging/gai-jobs-uploads.tgz.age"

  local vol
  for vol in caddy-data netbox-media netbox-reports netbox-scripts; do
    if docker volume inspect "${GAI_PROJECT_NAME}_${vol}" >/dev/null 2>&1; then
      _gai_age_encrypt_volume_tar "$GAI_BACKUP_AGE_RECIPIENT" "${GAI_PROJECT_NAME}_${vol}" "$staging/${vol}.tgz.age"
    fi
  done

  if [[ -s "$GAI_ETC/gai.env" ]]; then
    _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/gai.env.age" < "$GAI_ETC/gai.env"
  fi

  local gai_ver manifest_json
  gai_ver="$(git -C "$GAI_ROOT" describe --tags --always 2>/dev/null || echo unknown)"
  manifest_json="$tmp_work/manifest.json"
  (
    cd "$staging" || exit 1
    sha256sum -- *.age > SHA256SUMS
    chmod 600 SHA256SUMS
  )
  PYTHONPATH="$GAI_ROOT" "$py_bin" - "$staging" "$manifest_json" "$ts" "$gai_ver" "$backup_label" "$openbao_init_included" <<'PY'
import hashlib, json, pathlib, sys
staging, out_path, ts, gai_ver, label, bao_inc = sys.argv[1:7]
root = pathlib.Path(staging)
artefacts = []
for p in sorted(root.glob("*.age")):
    data = p.read_bytes()
    artefacts.append({"filename": p.name, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)})
doc = {
    "schema_version": 1,
    "created_at_utc": ts,
    "gai_version": gai_ver,
    "pgbackrest_stanza": "gai",
    "pgbackrest_backup_label": label,
    "openbao_init_included": bao_inc == "true",
    "artefacts": artefacts,
}
pathlib.Path(out_path).write_text(json.dumps(doc, indent=2), encoding="utf-8")
PY
  _gai_age_encrypt_stream "$GAI_BACKUP_AGE_RECIPIENT" "$staging/manifest.json.age" < "$manifest_json"
  rm -f "$manifest_json"
  chmod -R go-rwx "$staging"

  local final_dir="$GAI_BACKUP_DIR/snapshots/$ts"
  mv "$staging" "$final_dir"
  staging=""

  # Retention pruning (C5): pgBackRest uses repo1-retention-full-type=time + repo1-retention-full=<days>.
  log "Pruning expired snapshots and pgBackRest backups (retention=${GAI_BACKUP_RETENTION_DAYS}d)"
  docker exec -u postgres "${GAI_PROJECT_NAME}-postgres-1" \
    pgbackrest --config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai expire >/dev/null \
    || warn "pgBackRest expire failed: old backups and WAL were not pruned; check free space under $GAI_BACKUP_DIR"

  local snap_names=() old_snap
  while IFS= read -r old_snap; do
    [[ -n "$old_snap" ]] && snap_names+=("$old_snap")
  done < <(find "$GAI_BACKUP_DIR/snapshots" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | grep -E '^[0-9]{8}T[0-9]{6}Z$' || true)
  if (( ${#snap_names[@]} > 1 )); then
    while IFS= read -r prune_name; do
      [[ -n "$prune_name" ]] && rm -rf "$GAI_BACKUP_DIR/snapshots/$prune_name"
    done < <(compose --profile tools run --rm -T --no-deps -e PYTHONPATH=/gai \
      tools python -m gai.backup.manifest prune-list --retention-days "$GAI_BACKUP_RETENTION_DAYS" "${snap_names[@]}")
  fi

  local now_ts
  now_ts="$(date +%s)"
  gai_backup_metrics_update 1 "$now_ts" 1
  gai_wal_metrics_refresh || true
  trap - EXIT
  rm -rf "$tmp_work"
  ok "Encrypted backup complete: $final_dir (pgBackRest label: $backup_label)"
)

pre_upgrade_backup() {
  portal_env_defaults
  if [[ -z "${GAI_BACKUP_AGE_RECIPIENT:-}" ]]; then
    warn "Skipping pre-upgrade backup: GAI_BACKUP_AGE_RECIPIENT is not set in $GAI_ETC/gai.env."
    warn "To enable encrypted backups, generate an offline age keypair and set GAI_BACKUP_AGE_RECIPIENT=age1... in $GAI_ETC/gai.env."
    gai_backup_metrics_update 0 "$(_gai_read_existing_backup_success_ts)" 1 2>/dev/null || true
    return 0
  fi
  if ! docker exec "${GAI_PROJECT_NAME}-postgres-1" sh -c 'command -v pgbackrest >/dev/null 2>&1' 2>/dev/null; then
    warn "Upgrading PostgreSQL service container to gai-postgres:local (~1 min restart for WAL archiving) before taking pre-upgrade backup..."
    compose --profile tools build tools
    compose build postgres
    render_pgbackrest_conf
    ensure_backup_dirs
    compose up -d postgres
    wait_healthy postgres 180
  fi
  # shellcheck disable=SC2119
  gai_backup_run
}

gai_restore_run() (
  portal_env_defaults
  local snap_dir="" identity_file="" until_ts="" repo_dir="" assume_yes=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --identity) identity_file="${2:-}"; shift 2 ;;
      --until)    until_ts="${2:-}"; shift 2 ;;
      --repo)     repo_dir="${2:-}"; shift 2 ;;
      --yes|-y)   assume_yes=1; shift ;;
      -*)         die "Unknown option for gaictl restore: $1" ;;
      *)
        [[ -z "$snap_dir" ]] || die "Unexpected argument: $1"
        snap_dir="$1"; shift ;;
    esac
  done

  [[ -n "$snap_dir" && -d "$snap_dir" ]] || die "Usage: gaictl restore <backup-snapshot-dir> --identity <age-key-file> [--until <UTC-timestamp>] [--repo <pgbackrest-repo>] [--yes]"
  [[ -n "$identity_file" && -s "$identity_file" ]] || die "Missing --identity <age-key-file>."

  snap_dir="$(readlink -f "$snap_dir")"
  if [[ -z "$repo_dir" ]]; then
    repo_dir="$(readlink -f "$snap_dir/../../pgbackrest")"
  else
    repo_dir="$(readlink -f "$repo_dir")"
  fi
  [[ -d "$repo_dir" ]] || die "pgBackRest repository not found beside snapshot ($repo_dir). Pass --repo <dir> or copy all of GAI_BACKUP_DIR."

  install -d -m 700 "$GAI_RUN" 2>/dev/null || mkdir -p "$GAI_RUN"
  local lock_file="${GAI_LOCK_FILE:-$GAI_RUN/backup.lock}"
  exec 9>"$lock_file"
  flock -n 9 || die "Another GAI backup or restore is already running ($lock_file)."

  # Tmpfs-only decrypted workspace (C8: always deleted on exit, never on persistent storage).
  local tmp_base="$GAI_RUN"
  [[ -d "$tmp_base" && -w "$tmp_base" ]] || tmp_base="/dev/shm"
  local tmp_restore
  tmp_restore="$(mktemp -d "$tmp_base/gai-restore.XXXXXX")"
  chmod 700 "$tmp_restore"
  trap 'set +e; [[ -n "${tmp_restore:-}" ]] && rm -rf "$tmp_restore"' EXIT

  log "Pre-flight: verifying SHA256SUMS and decrypting manifest into tmpfs"
  [[ -f "$snap_dir/SHA256SUMS" ]] || die "SHA256SUMS missing in $snap_dir"
  ( cd "$snap_dir" && sha256sum -c SHA256SUMS >/dev/null ) || die "Checksum verification failed in $snap_dir (tampered or corrupt artefact)."
  [[ -s "$snap_dir/manifest.json.age" ]] || die "manifest.json.age missing in $snap_dir"

  _gai_age_decrypt_file "$identity_file" "$snap_dir/manifest.json.age" "$tmp_restore/manifest.json" \
    || die "Failed to decrypt manifest.json.age (wrong identity key or tampered file)."

  local backup_label openbao_init_inc
  compose --profile tools run --rm -T --no-deps -e PYTHONPATH=/gai \
    -v "$snap_dir:/work-snap:ro" -v "$tmp_restore:/work-tmp:ro" tools python - <<'PY'
import sys
from pathlib import Path
from gai.backup.manifest import BackupManifest, verify_manifest_and_checksums
manifest = BackupManifest.model_validate_json(Path("/work-tmp/manifest.json").read_text(encoding="utf-8"))
verify_manifest_and_checksums(Path("/work-snap"), manifest)
PY
  backup_label="$(jq -er '.pgbackrest_backup_label' "$tmp_restore/manifest.json")"
  openbao_init_inc="$(jq -er '.openbao_init_included' "$tmp_restore/manifest.json")"

  # Decrypt all artefacts inside tmpfs BEFORE stopping any service cleanly catching wrong key / corruption early.
  local age_file base_out
  for age_file in "$snap_dir"/*.age; do
    base_out="$(basename "$age_file" .age)"
    [[ "$base_out" == "manifest.json" ]] && continue
    _gai_age_decrypt_file "$identity_file" "$age_file" "$tmp_restore/$base_out" \
      || die "Failed to decrypt $(basename "$age_file")."
  done
  [[ -s "$tmp_restore/pgbackrest-cipher.pass" ]] || die "pgbackrest-cipher.pass missing from backup"
  [[ -s "$tmp_restore/openbao-snapshot.snap" ]] || die "openbao-snapshot.snap missing from backup"

  # Render temporary pgBackRest restore config in tmpfs and verify backup label + PITR range against repo (C2).
  local pgbr_tmp="$tmp_restore/pgbr"
  install -d -m 755 "$pgbr_tmp"
  if [[ $EUID -eq 0 ]]; then chown 0:999 "$pgbr_tmp" 2>/dev/null || true; fi
  local cipher_pass
  cipher_pass="$(tr -d '[:space:]' < "$tmp_restore/pgbackrest-cipher.pass")"
  {
    printf '[global]\n'
    printf 'repo1-path=/repo\n'
    printf 'repo1-cipher-type=aes-256-cbc\n'
    printf 'repo1-cipher-pass=%s\n' "$cipher_pass"
    printf 'log-level-console=warn\n\n'
    printf '[gai]\n'
    printf 'pg1-path=/var/lib/postgresql/data\n'
  } > "$pgbr_tmp/pgbackrest.conf"
  if [[ $EUID -eq 0 ]]; then
    chown 0:999 "$pgbr_tmp" "$pgbr_tmp/pgbackrest.conf" 2>/dev/null || true
    chmod 750 "$pgbr_tmp"
    chmod 440 "$pgbr_tmp/pgbackrest.conf"
  else
    chmod 755 "$pgbr_tmp"
    chmod 644 "$pgbr_tmp/pgbackrest.conf"
  fi

  local repo_info="$tmp_restore/repo-info.json"
  compose run --rm -T --no-deps --entrypoint pgbackrest \
    -u postgres \
    -v "$pgbr_tmp:/run/pgbr:ro" \
    -v "$repo_dir:/repo:ro" \
    postgres --config=/run/pgbr/pgbackrest.conf --stanza=gai info --output=json > "$repo_info" \
    || die "Failed to read pgBackRest repository $repo_dir with backup's cipher passphrase."

  compose --profile tools run --rm -T --no-deps -e PYTHONPATH=/gai \
    -v "$tmp_restore:/work-tmp:ro" tools python -m gai.backup.manifest verify-preflight \
    --info-file /work-tmp/repo-info.json \
    --expected-label "$backup_label" \
    --until "${until_ts:-}" \
    || die "Restore pre-flight failed for label=$backup_label in $repo_dir."

  # Verify tarballs before confirmation / stopping anything cleanly.
  local tgz
  for tgz in "$tmp_restore"/*.tgz; do
    [[ -f "$tgz" ]] || continue
    tar tzf "$tgz" >/dev/null || die "Corrupt tar archive inside backup: $(basename "$tgz")"
  done

  if (( ! assume_yes )); then
    [[ -t 0 ]] || die "Refusing non-interactive restore without --yes."
    local confirm=""
    read -r -p "This will OVERWRITE all GAI databases, OpenBao secrets, NetBox media, and TLS certs on this host. Type 'restore' to continue: " confirm
    [[ "$confirm" == "restore" ]] || die "Restore aborted by operator."
  fi

  log "Stopping GAI services cleanly (keeping Docker volumes)"
  compose --profile tools down >/dev/null

  ensure_backup_dirs
  if [[ "$repo_dir" != "$(readlink -f "$GAI_BACKUP_DIR/pgbackrest")" ]]; then
    log "Copying pgBackRest repository into $GAI_BACKUP_DIR/pgbackrest"
    find "$GAI_BACKUP_DIR/pgbackrest" -mindepth 1 -delete
    cp -a "$repo_dir"/. "$GAI_BACKUP_DIR/pgbackrest/"
    if [[ $EUID -eq 0 ]]; then chown -R 999:999 "$GAI_BACKUP_DIR/pgbackrest" 2>/dev/null || true; fi
  fi
  install -d -m 700 "$GAI_ETC" 2>/dev/null || mkdir -p "$GAI_ETC"
  install -m 600 "$tmp_restore/pgbackrest-cipher.pass" "$GAI_ETC/pgbackrest-cipher.pass"
  ( GAI_BACKUP_AGE_RECIPIENT="${GAI_BACKUP_AGE_RECIPIENT:-restore-only}" render_pgbackrest_conf )

  log "Restoring PostgreSQL cluster via pgBackRest (set=$backup_label${until_ts:+, until=$until_ts})"
  local pgbr_restore_args=(--config=/run/gai-pgbackrest/pgbackrest.conf --stanza=gai restore --archive-mode=preserve)
  if [[ -n "$until_ts" ]]; then
    pgbr_restore_args+=(--type=time "--target=$until_ts" --target-action=promote)
  else
    pgbr_restore_args+=(--set="$backup_label")
  fi
  compose run --rm -T --no-deps --entrypoint bash \
    -u postgres \
    postgres -c 'set -euo pipefail; find /var/lib/postgresql/data -mindepth 1 -delete; exec pgbackrest "$@"' \
    _ "${pgbr_restore_args[@]}"

  local restored_items=("postgresql(pgbackrest:$backup_label${until_ts:+,until=$until_ts})")

  # Restore tarballs safely (C4).
  local vol
  for vol in caddy-data netbox-media netbox-reports netbox-scripts; do
    if [[ -f "$tmp_restore/${vol}.tgz" ]]; then
      log "Restoring Docker volume ${GAI_PROJECT_NAME}_${vol}"
      compose --profile tools run --rm -T --no-deps --entrypoint bash \
        -v "${GAI_PROJECT_NAME}_${vol}:/data" \
        -v "$tmp_restore:/restore-in:ro" \
        tools -c "set -euo pipefail; tar tzf /restore-in/${vol}.tgz >/dev/null && find /data -mindepth 1 -delete && tar xzf /restore-in/${vol}.tgz -C /data"
      restored_items+=("$vol")
    fi
  done

  if [[ -f "$tmp_restore/gai-jobs-output.tgz" ]]; then
    log "Restoring $GAI_JOBS/output"
    install -d -m 755 "$GAI_JOBS/output" 2>/dev/null || mkdir -p "$GAI_JOBS/output"
    tar tzf "$tmp_restore/gai-jobs-output.tgz" >/dev/null
    find "$GAI_JOBS/output" -mindepth 1 -delete
    tar xzf "$tmp_restore/gai-jobs-output.tgz" -C "$GAI_JOBS/output"
    restored_items+=("gai-jobs-output")
  fi

  if [[ -f "$tmp_restore/gai-jobs-uploads.tgz" ]]; then
    log "Restoring $GAI_JOBS/uploads"
    install -d -m 2770 -g "${GAI_JOBS_GROUP:-gai}" "$GAI_JOBS/uploads" 2>/dev/null || mkdir -p "$GAI_JOBS/uploads"
    tar tzf "$tmp_restore/gai-jobs-uploads.tgz" >/dev/null
    find "$GAI_JOBS/uploads" -mindepth 1 -delete
    tar xzf "$tmp_restore/gai-jobs-uploads.tgz" -C "$GAI_JOBS/uploads"
    restored_items+=("gai-jobs-uploads")
  fi

  log "Restoring OpenBao Raft snapshot"
  GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
  wait_for_bao
  BAO_TOKEN=""
  bao_unseal
  bao_login_token
  compose --profile tools run --rm -T --no-deps -e BAO_TOKEN \
    -v "$tmp_restore:/work-in:ro" tools python - <<'PY'
import os, pathlib, urllib.request
payload = pathlib.Path("/work-in/openbao-snapshot.snap").read_bytes()
req = urllib.request.Request(
    "http://openbao:8200/v1/sys/storage/raft/snapshot-force",
    data=payload,
    headers={"X-Vault-Token": os.environ["BAO_TOKEN"]},
    method="POST",
)
with urllib.request.urlopen(req, timeout=120) as resp:
    if resp.status not in (200, 204):
        raise SystemExit(f"Unexpected OpenBao snapshot restore HTTP {resp.status}")
PY
  restored_items+=("openbao-raft")

  compose restart openbao
  wait_for_bao
  BAO_TOKEN=""
  if [[ "$openbao_init_inc" == "true" && -s "$tmp_restore/openbao-init.json" ]]; then
    install -m 600 "$tmp_restore/openbao-init.json" "$GAI_BAO_INIT"
    bao_unseal
    bao_login_token
    restored_items+=("openbao-init(auto-unseal)")
  else
    rm -f "$GAI_BAO_INIT" 2>/dev/null || true
    log "Manual-unseal backup detected: enter SOURCE VM OpenBao unseal key and root token."
    bao_unseal
    bao_login_token
    restored_items+=("openbao-unseal(manual)")
  fi

  render_stack_env

  log "Starting PostgreSQL cleanly to complete WAL recovery"
  compose up -d postgres
  wait_healthy postgres 180
  render_pgbackrest_conf

  if [[ -n "${GAI_RESTORE_SERVICES:-}" ]]; then
    # Allow isolated test harness to start the targeted subset cleanly.
    # shellcheck disable=SC2086
    compose up -d $GAI_RESTORE_SERVICES
  else
    compose up -d
    local svc
    for svc in valkey netbox opa temporal keycloak api worker gai-recorder caddy prometheus blackbox-exporter alertmanager loki alloy grafana; do
      wait_healthy "$svc" 300
    done
    if [[ "$GAI_TLS_MODE" == "internal" ]] && docker exec "${GAI_PROJECT_NAME}-caddy-1" test -s /data/caddy/pki/authorities/local/root.crt 2>/dev/null; then
      docker cp "${GAI_PROJECT_NAME}-caddy-1:/data/caddy/pki/authorities/local/root.crt" "$GAI_ETC/caddy-root.crt"
      chmod 644 "$GAI_ETC/caddy-root.crt"
      if [[ $EUID -eq 0 && -d /usr/local/share/ca-certificates ]]; then
        install -m 644 "$GAI_ETC/caddy-root.crt" /usr/local/share/ca-certificates/gai-caddy-root.crt
        update-ca-certificates >/dev/null 2>&1 || true
      fi
    fi
    "$GAI_ROOT/bin/gaictl" audit-verify
    "$GAI_ROOT/bin/gaictl" doctor
  fi

  ok "Restore complete. Restored artefacts: ${restored_items[*]}"
)
