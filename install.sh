#!/usr/bin/env bash
# GAI installer. Run on a fresh Ubuntu 24.04 VM:
#   sudo ./install.sh --config gai.env       first install (safe to re-run: it repairs)
#   sudo ./install.sh --upgrade              after `git pull`: back up, migrate, restart
#   sudo ./install.sh --backup               database + OpenBao data to /var/lib/gai/backups
#   sudo ./install.sh --uninstall [--purge]  stop and remove; --purge also deletes all data
set -Eeuo pipefail

# shellcheck source=deploy/lib.sh
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/deploy/lib.sh"

MODE=install
CONFIG=""
PURGE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --config)    CONFIG="$2"; shift 2 ;;
    --upgrade)   MODE=upgrade; shift ;;
    --backup)    MODE=backup; shift ;;
    --uninstall) MODE=uninstall; shift ;;
    --purge)     PURGE=1; shift ;;
    -h|--help)   sed -n '2,7p' "$0"; exit 0 ;;
    *)           die "Unknown option: $1" ;;
  esac
done

require_root
install -d -m 755 "$GAI_LOG_DIR"
LOG_FILE="$GAI_LOG_DIR/install-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$LOG_FILE") 2>&1
trap 'die "Stopped at line $LINENO. Full log: $LOG_FILE"' ERR
log "GAI installer ($MODE) from $GAI_ROOT, version $(git -C "$GAI_ROOT" describe --tags --always 2>/dev/null || echo unknown)"

# ---------------------------------------------------------------- 1. preflight
preflight() {
  log "Preflight checks"
  . /etc/os-release
  [[ "$ID" == "ubuntu" && "$VERSION_ID" == "24.04" ]] || die "Ubuntu 24.04 required (found $PRETTY_NAME)."
  local cpus mem_gb disk_gb
  cpus=$(nproc); mem_gb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
  disk_gb=$(df -BG --output=avail /var/lib | tail -1 | tr -dc 0-9)
  (( cpus >= 4 ))     || die "Need at least 4 vCPU (found $cpus; 8 recommended)."
  (( mem_gb >= 15 ))  || die "Need at least 16 GB RAM (found ${mem_gb} GB; 32 recommended)."
  (( disk_gb >= 50 )) || die "Need at least 50 GB free under /var/lib (found ${disk_gb} GB; 200 recommended)."
  (( cpus >= 8 ))     || warn "8 vCPU recommended (found $cpus)."
  (( mem_gb >= 30 ))  || warn "32 GB RAM recommended (found ${mem_gb} GB)."
  getent hosts github.com >/dev/null || warn "DNS cannot resolve github.com; installs need registry access (or the offline bundle)."
  timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes || warn "System clock is not NTP-synchronized; FMC tokens and logs depend on correct time."

  # Reachability of the firewalls listed in gai.env (warnings only: the lab may be partly built).
  local entry host port
  for entry in ${GAI_REACH_CHECK:-}; do
    host="${entry%:*}"; port="${entry##*:}"
    if timeout 3 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then ok "Reachable: $host:$port"
    else warn "Not reachable: $host:$port"; fi
  done
  ok "Preflight passed"
}

# ---------------------------------------------------------------- 2. base packages
install_base() {
  log "Installing base packages and Docker"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -q
  apt-get install -y -q ca-certificates curl gnupg jq git ufw openssl python3-venv
  if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    . /etc/os-release
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $VERSION_CODENAME stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update -q
    apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  fi
  systemctl enable --now docker
  ok "Docker $(docker version --format '{{.Server.Version}}') with Compose $(docker compose version --short)"

  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    usermod -aG docker "$SUDO_USER" 2>/dev/null || true
  fi

  ufw allow OpenSSH >/dev/null
  if [[ "${GAI_BIND_ADDR:-127.0.0.1}" != "127.0.0.1" ]]; then
    ufw allow "${NETBOX_PORT:-8000}/tcp" >/dev/null
  fi
  ufw --force enable >/dev/null
  ok "Firewall (ufw) enabled: SSH$( [[ "${GAI_BIND_ADDR:-127.0.0.1}" != "127.0.0.1" ]] && echo " and NetBox port ${NETBOX_PORT:-8000}")"
}

# ---------------------------------------------------------------- 3. secrets
setup_openbao() {
  log "Starting OpenBao (secrets)"
  install -d -m 700 "$GAI_ETC" "$GAI_RUN"
  install -d -m 750 "$GAI_LIB"
  compose up -d openbao
  wait_for_bao
  if ! bao_initialized; then
    log "Initializing OpenBao"
    ( umask 077; bao_exec operator init -key-shares=1 -key-threshold=1 -format=json > "$GAI_BAO_INIT" )
    chmod 600 "$GAI_BAO_INIT"
    warn "OpenBao unseal key and root token saved to $GAI_BAO_INIT (root-only)."
    warn "GNOC decision pending: keep this file for automatic unseal, or move it offline and unseal by hand (gaictl unseal)."
  fi
  bao_unseal
  bao_login_token
  if ! bao_exec secrets list -format=json | jq -e '."secret/"' >/dev/null; then
    bao_exec secrets enable -path=secret kv-v2 >/dev/null
    ok "Enabled kv-v2 secrets engine at secret/"
  fi
  local name val created=0 replaced=0
  for name in "${GAI_SECRETS[@]}"; do
    if ! val="$(secret_get "$name")"; then
      secret_put "$name" "$(gen_secret "$(secret_length "$name")")"; created=$((created + 1))
    elif (( ${#val} < $(secret_min_length "$name") )); then
      # Installers before 2026-10-16 made these 40 characters long; NetBox never started with them.
      secret_put "$name" "$(gen_secret "$(secret_length "$name")")"; replaced=$((replaced + 1))
      warn "Regenerated $name: it was shorter than NetBox's minimum of $(secret_min_length "$name") characters."
    fi
  done
  ok "Secrets ready in OpenBao ($created generated, $replaced regenerated, $(( ${#GAI_SECRETS[@]} - created - replaced )) existing)"
  render_stack_env
}

# ---------------------------------------------------------------- 4. databases
setup_databases() {
  log "Starting PostgreSQL and Valkey"
  compose up -d postgres valkey
  wait_healthy postgres 180
  wait_healthy valkey 120
  local gai_pw netbox_pw
  gai_pw="$(secret_get GAI_DB_PASSWORD)"; netbox_pw="$(secret_get NETBOX_DB_PASSWORD)"
  # Roles and databases; idempotent, and passwords are re-applied so OpenBao stays the source of truth.
  docker exec -i gai-postgres-1 psql -v ON_ERROR_STOP=1 -U postgres -q \
    -v gai_pw="$gai_pw" -v netbox_pw="$netbox_pw" <<'SQL'
SELECT 'CREATE ROLE gai LOGIN'    WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gai')    \gexec
SELECT 'CREATE ROLE netbox LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'netbox') \gexec
ALTER ROLE gai    PASSWORD :'gai_pw';
ALTER ROLE netbox PASSWORD :'netbox_pw';
SELECT 'CREATE DATABASE gai OWNER gai'       WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'gai')    \gexec
SELECT 'CREATE DATABASE netbox OWNER netbox' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'netbox') \gexec
\c gai
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
SQL
  ok "Databases gai and netbox ready"

  log "Building gai-tools and running database migrations"
  compose --profile tools build tools
  compose --profile tools run --rm tools alembic -c db/alembic.ini upgrade head
  compose --profile tools run --rm tools \
    sh -c 'psql -h postgres -U gai -d gai -v ON_ERROR_STOP=1 -q -f db/seed/settings.sql'
  ok "GAI schema at $(compose --profile tools run --rm tools alembic -c db/alembic.ini current 2>/dev/null | tail -1)"
}

# ---------------------------------------------------------------- 5. NetBox and Batfish
setup_services() {
  log "Starting NetBox (first start runs its migrations; can take up to 15 minutes)"
  # NetBox alone first: `up` of the worker would give up as soon as NetBox reports unhealthy.
  compose up -d netbox
  wait_healthy netbox 900
  compose up -d netbox-worker
  ok "NetBox is up"
  log "Starting Batfish"
  compose up -d batfish
  wait_healthy batfish 120
  ok "Batfish is running"
}

# ---------------------------------------------------------------- 6. scheduled FCR jobs
setup_automation() {
  log "Setting up the scheduled FCR jobs (inbox every minute, NetBox sync every 30 minutes)"
  local user="${GAI_JOBS_USER:-gai}" req t nb_addr
  getent group "$GAI_JOBS_GROUP" >/dev/null || groupadd --system "$GAI_JOBS_GROUP"
  if ! id "$user" >/dev/null 2>&1; then
    [[ "$user" == gai ]] || die "GAI_JOBS_USER=$user (gai.env) is not a user on this VM."
    useradd --system --gid "$GAI_JOBS_GROUP" --home-dir "$GAI_JOBS" --no-create-home \
      --shell /usr/sbin/nologin gai
  fi
  usermod -aG "$GAI_JOBS_GROUP" "$user"
  # The engineer running the installer may drop FCRs in the inbox and read the results.
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then usermod -aG "$GAI_JOBS_GROUP" "$SUDO_USER"; fi
  runuser -u "$user" -- test -r "$GAI_ROOT/scripts/fcr-inbox-poll.py" \
    || die "User $user cannot read $GAI_ROOT. Set GAI_JOBS_USER=<your user> in gai.env (GAI in a home folder), or keep GAI in a folder everyone can read, such as /opt/gai."

  install -d -m 2770 -o "$user" -g "$GAI_JOBS_GROUP" "$GAI_JOBS" "$GAI_JOBS/input" "$GAI_JOBS/input/fcr" \
    "$GAI_JOBS/output"
  install -d -m 750 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS_ETC"

  # Python for the scripts, with the versions pinned in pyproject.toml.
  [[ -x "$GAI_VENV/bin/python" ]] || python3 -m venv "$GAI_VENV"
  req="$(mktemp)"
  python3 -c 'import sys, tomllib; print("\n".join(tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"]))' \
    "$GAI_ROOT/pyproject.toml" > "$req"
  "$GAI_VENV/bin/pip" install -q --disable-pip-version-check -r "$req" \
    || die "Installing the Python packages failed (internet or proxy access to pypi.org needed)."
  rm -f "$req"
  ok "Python for the scripts in $GAI_VENV"

  # Settings, created once and never overwritten.
  if [[ ! -f "$GAI_JOBS_ETC/devices.toml" ]]; then
    install -m 640 -o root -g "$GAI_JOBS_GROUP" "$GAI_ROOT/deploy/devices.example.toml" "$GAI_JOBS_ETC/devices.toml"
    warn "List your devices in $GAI_JOBS_ETC/devices.toml (the example's addresses are placeholders)."
  fi
  if [[ ! -f "$GAI_JOBS_ETC/jobs.env" ]]; then
    # NetBox listens on GAI_BIND_ADDR; 0.0.0.0 (every interface) includes 127.0.0.1.
    nb_addr="${GAI_BIND_ADDR:-127.0.0.1}"
    [[ "$nb_addr" == "0.0.0.0" ]] && nb_addr=127.0.0.1
    ( umask 077; sed -e "s/@NETBOX_ADDR@/$nb_addr/" -e "s/@NETBOX_PORT@/${NETBOX_PORT:-8000}/" \
        "$GAI_ROOT/deploy/jobs.env.example" > "$GAI_JOBS_ETC/jobs.env" )
    warn "Fill in the credentials in $GAI_JOBS_ETC/jobs.env (root only)."
  fi
  chown root:root "$GAI_JOBS_ETC/jobs.env"
  chmod 600 "$GAI_JOBS_ETC/jobs.env"

  # A read-only OpenBao token for the day the credentials move there (how-to 07 Part F).
  bao_jobs_token "$GAI_JOBS_ETC/bao-jobs.token" "$user"

  for t in "${GAI_JOB_TIMERS[@]}"; do
    sed -e "s#@GAI_ROOT@#$GAI_ROOT#g" -e "s#@GAI_JOBS_USER@#$user#g" -e "s#@GAI_JOBS_ETC@#$GAI_JOBS_ETC#g" \
        -e "s#@GAI_JOBS@#$GAI_JOBS#g" -e "s#@GAI_VENV@#$GAI_VENV#g" \
        "$GAI_ROOT/deploy/systemd/$t.service" > "/etc/systemd/system/$t.service"
    install -m 644 "$GAI_ROOT/deploy/systemd/$t.timer" "/etc/systemd/system/$t.timer"
  done
  systemctl daemon-reload
  for t in "${GAI_JOB_TIMERS[@]}"; do systemctl enable --now "$t.timer" >/dev/null; done
  ok "Timers on: gai-fcr-inbox (every minute), gai-netbox-sync (every 30 minutes), running as $user"
  if [[ -n "${SUDO_USER:-}" && -e "$(getent passwd "$SUDO_USER" | cut -d: -f6)/.config/systemd/user/gai-fcr-inbox.timer" ]]; then
    warn "$SUDO_USER also has the lab's own timers: remove them so only one inbox runs: deploy/systemd/user/install-timers.sh --remove"
  fi
}

# ---------------------------------------------------------------- 7. health check
health_check() {
  log "Health check"
  "$GAI_ROOT/bin/gaictl" doctor
}

summary() {
  local addr="${GAI_BIND_ADDR:-127.0.0.1}"
  [[ "$addr" == "0.0.0.0" ]] && addr="$(hostname -I | awk '{print $1}')"
  cat <<EOF

GAI foundation is installed.
  NetBox:        http://$addr:${NETBOX_PORT:-8000}   (user: admin, password: sudo gaictl secret NETBOX_ADMIN_PASSWORD)
  FCR inbox:     $GAI_JOBS/input/fcr   (results in $GAI_JOBS/output/fcr; how-to 07)
  Devices:       $GAI_JOBS_ETC/devices.toml   Credentials: $GAI_JOBS_ETC/jobs.env (root only)
  Job logs:      journalctl -u gai-fcr-inbox -f
  Status:        sudo gaictl status
  Health:        sudo gaictl doctor
  Install log:   $LOG_FILE
EOF
}

install_gaictl() {
  ln -sf "$GAI_ROOT/bin/gaictl" /usr/local/bin/gaictl
  install -m 644 "$GAI_ROOT/deploy/systemd/gai.service" /etc/systemd/system/gai.service
  sed -i "s#@GAI_ROOT@#$GAI_ROOT#g" /etc/systemd/system/gai.service
  systemctl daemon-reload
  systemctl enable gai.service >/dev/null
}

do_backup() {
  local dir
  dir="$GAI_LIB/backups/$(date +%Y%m%d-%H%M%S)"
  install -d -m 700 "$dir"
  log "Backing up to $dir"
  docker exec gai-postgres-1 pg_dumpall -U postgres --clean --if-exists | gzip > "$dir/postgres.sql.gz"
  docker run --rm -v gai_openbao-data:/data:ro -v "$dir":/backup alpine:3.22 \
    tar czf /backup/openbao-data.tgz -C /data .
  cp "$GAI_ETC/gai.env" "$dir/" 2>/dev/null || true
  git -C "$GAI_ROOT" rev-parse HEAD > "$dir/gai-version.txt" 2>/dev/null || true
  chmod -R go-rwx "$dir"
  ok "Backup complete: $dir (restore procedure: docs/operations.md)"
}

# ---------------------------------------------------------------- main
case "$MODE" in
  install)
    if [[ -n "$CONFIG" ]]; then
      install -d -m 700 "$GAI_ETC"
      [[ "$(realpath "$CONFIG")" == "$GAI_ETC/gai.env" ]] || install -m 600 "$CONFIG" "$GAI_ETC/gai.env"
    fi
    load_config
    preflight
    install_base
    setup_openbao
    setup_databases
    setup_services
    install_gaictl
    setup_automation
    health_check
    summary
    ;;
  upgrade)
    load_config
    log "Upgrading to $(git -C "$GAI_ROOT" describe --tags --always 2>/dev/null || echo unknown)"
    # In this process, so the OpenBao token it loads is still set for setup_databases.
    start_core
    do_backup
    setup_databases
    compose pull --quiet
    setup_services
    install_gaictl
    setup_automation
    health_check
    ok "Upgrade complete"
    ;;
  backup)
    load_config
    do_backup
    ;;
  uninstall)
    load_config
    if (( PURGE )); then
      read -r -p "Delete ALL GAI data (databases, NetBox, secrets)? Type 'delete everything': " answer
      [[ "$answer" == "delete everything" ]] || die "Aborted."
      compose --profile tools down -v
      rm -rf "$GAI_RUN" "$GAI_BAO_INIT"
    else
      compose --profile tools down
    fi
    for t in "${GAI_JOB_TIMERS[@]}"; do
      systemctl disable --now "$t.timer" 2>/dev/null || true
      rm -f "/etc/systemd/system/$t.service" "/etc/systemd/system/$t.timer"
    done
    systemctl disable --now gai.service 2>/dev/null || true
    rm -f /usr/local/bin/gaictl /etc/systemd/system/gai.service
    # Kept: the FCRs and their results ($GAI_JOBS), the settings ($GAI_JOBS_ETC), the gai user.
    ok "GAI removed$( (( PURGE )) && echo ' with all data' || echo '; data volumes kept')"
    ;;
esac
