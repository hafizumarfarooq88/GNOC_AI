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

# Secrets GAI generates and keeps in OpenBao (kv path secret/gai/<name>, field "value").
GAI_SECRETS=(POSTGRES_SUPERUSER_PASSWORD GAI_DB_PASSWORD NETBOX_DB_PASSWORD VALKEY_PASSWORD
             NETBOX_SECRET_KEY NETBOX_API_TOKEN_PEPPER NETBOX_ADMIN_PASSWORD)

# Minimum length of each generated secret. NetBox refuses to start when its SECRET_KEY or
# API token pepper is shorter than 50 characters.
secret_min_length() {
  case "$1" in
    NETBOX_SECRET_KEY|NETBOX_API_TOKEN_PEPPER) echo 50 ;;
    *) echo 0 ;;
  esac
}
secret_length() {
  case "$1" in
    NETBOX_SECRET_KEY|NETBOX_API_TOKEN_PEPPER) echo 64 ;;
    *) echo 40 ;;
  esac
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
}

compose() {
  local args=(--project-directory "$GAI_ROOT/deploy/compose" -f "$COMPOSE_FILE")
  if [[ -f "$GAI_STACK_ENV" ]]; then
    args+=(--env-file "$GAI_STACK_ENV")
  else
    local boot_dir="$GAI_RUN"
    install -d -m 700 "$boot_dir" 2>/dev/null || boot_dir="${TMPDIR:-/tmp}/gai-run"
    install -d -m 700 "$boot_dir" 2>/dev/null || true
    local boot_env="$boot_dir/.bootstrap.env"
    if [[ ! -f "$boot_env" ]]; then
      local tmp; tmp="$(mktemp "$boot_dir/.boot.XXXXXX" 2>/dev/null || mktemp)"
      chmod 600 "$tmp"
      {
        grep -vE '^\s*(#|$)' "$GAI_ROOT/deploy/versions.env"
        echo "GAI_BIND_ADDR=${GAI_BIND_ADDR:-127.0.0.1}"
        echo "NETBOX_PORT=${NETBOX_PORT:-8000}"
        echo "BATFISH_HEAP=${BATFISH_HEAP:-6g}"
        local s
        for s in "${GAI_SECRETS[@]}"; do
          echo "$s=bootstrap"
        done
      } > "$tmp"
      mv "$tmp" "$boot_env"
    fi
    args+=(--env-file "$boot_env")
  fi
  docker compose "${args[@]}" "$@"
}

# ---------------------------------------------------------------- OpenBao
bao_exec() {
  # Run the bao CLI inside the openbao container. BAO_TOKEN is passed only when set.
  local env=(-e BAO_ADDR=http://127.0.0.1:8200)
  [[ -n "${BAO_TOKEN:-}" ]] && env+=(-e "BAO_TOKEN=$BAO_TOKEN")
  docker exec "${env[@]}" -i gai-openbao-1 bao "$@"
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
    read -r -s -p "OpenBao unseal key: " key; echo
  fi
  bao_exec operator unseal "$key" >/dev/null || die "Unseal failed."
  for _ in $(seq 1 15); do
    bao_sealed || { ok "OpenBao unsealed"; return 0; }
    sleep 1
  done
  die "OpenBao is still sealed."
}

bao_login_token() {
  # Root token for install-time administration. Read from the init file when present.
  [[ -f "$GAI_BAO_INIT" ]] || die "No $GAI_BAO_INIT; set BAO_TOKEN in the environment."
  BAO_TOKEN="$(jq -r '.root_token' "$GAI_BAO_INIT")"
  export BAO_TOKEN
}

secret_get() { bao_exec kv get -field=value "secret/gai/$1" 2>/dev/null; }
secret_put() { printf '%s' "$2" | bao_exec kv put "secret/gai/$1" value=- >/dev/null; }

# Twice as many random bytes as characters needed, so enough remain after removing + / =.
gen_secret() { openssl rand -base64 $(( ${1:-40} * 2 )) | tr -dc 'A-Za-z0-9' | head -c "${1:-40}"; }

render_stack_env() {
  # Write the secrets compose needs to /run/gai (tmpfs: RAM only, gone on reboot).
  [[ -z "${BAO_TOKEN:-}" ]] && bao_login_token
  install -d -m 700 "$GAI_RUN"
  local tmp; tmp="$(mktemp "$GAI_RUN/.stack.XXXXXX")"
  chmod 600 "$tmp"
  {
    grep -vE '^\s*(#|$)' "$GAI_ROOT/deploy/versions.env"
    echo "GAI_BIND_ADDR=${GAI_BIND_ADDR:-127.0.0.1}"
    echo "NETBOX_PORT=${NETBOX_PORT:-8000}"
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

wait_healthy() {
  local svc="$1" timeout="${2:-300}" state
  for _ in $(seq 1 "$timeout"); do
    state="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "gai-$svc-1" 2>/dev/null || true)"
    [[ "$state" == "healthy" || "$state" == "running" && "$svc" == "batfish" ]] && return 0
    sleep 1
  done
  die "$svc not healthy after ${timeout}s (state: ${state:-missing}). Check: gaictl logs $svc"
}
