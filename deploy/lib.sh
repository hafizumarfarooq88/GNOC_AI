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

start_core() {
  # OpenBao up and unsealed, and /run/gai/stack.env rendered. Leaves BAO_TOKEN set in this shell.
  install -d -m 700 "$GAI_RUN"
  compose up -d openbao
  wait_for_bao
  bao_unseal
  render_stack_env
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
