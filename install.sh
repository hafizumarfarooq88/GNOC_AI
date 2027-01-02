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

ensure_firewall_ports() {
  if [[ "${GAI_BIND_ADDR:-127.0.0.1}" != "127.0.0.1" ]] && command -v ufw >/dev/null 2>&1; then
    ufw allow 80/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
  fi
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
  ensure_firewall_ports
  ufw --force enable >/dev/null
  ok "Firewall (ufw) enabled: SSH$( [[ "${GAI_BIND_ADDR:-127.0.0.1}" != "127.0.0.1" ]] && echo " and Caddy HTTP/HTTPS ports 80, 443")"
}

# ---------------------------------------------------------------- 3. secrets
setup_openbao() {
  log "Starting OpenBao (secrets)"
  install -d -m 700 "$GAI_ETC" "$GAI_RUN"
  install -d -m 750 "$GAI_LIB"
  GAI_BOOTSTRAP_OPENBAO=1 compose up -d openbao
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
      secret_put "$name" "$(gen_named_secret "$name")"; created=$((created + 1))
    elif (( ${#val} < $(secret_min_length "$name") )); then
      # Installers before 2026-10-16 made NetBox secrets 40 chars; longer keys/client secrets are required.
      secret_put "$name" "$(gen_named_secret "$name")"; replaced=$((replaced + 1))
      warn "Regenerated $name: it was shorter than minimum of $(secret_min_length "$name") characters."
    elif [[ "$name" == GAI_ADMIN_PASSWORD ]] && ! meets_kc_password_policy "$val"; then
      # Only the first password of gai-admin (changed at first sign-in); Keycloak refuses
      # one without a special character, and the user is never created with it.
      secret_put "$name" "$(gen_named_secret "$name")"; replaced=$((replaced + 1))
      warn "Regenerated $name: it did not meet the Keycloak password policy."
    fi
  done
  ok "Secrets ready in OpenBao ($created generated, $replaced regenerated, $(( ${#GAI_SECRETS[@]} - created - replaced )) existing)"
  render_stack_env
}

# ---------------------------------------------------------------- 4. databases
setup_temporal_schema() {
  log "Ensuring Temporal PostgreSQL schemas (temporal and temporal_visibility)"
  local db schema_dir has_ver
  for db in temporal temporal_visibility; do
    if [[ "$db" == "temporal" ]]; then
      schema_dir="/etc/temporal/schema/postgresql/v12/temporal/versioned"
    else
      schema_dir="/etc/temporal/schema/postgresql/v12/visibility/versioned"
    fi
    has_ver="$(docker exec gai-postgres-1 psql -U postgres -d "$db" -tAc \
      "SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name='schema_version'" | tr -d '[:space:]')"
    if [[ "$has_ver" != "1" ]]; then
      compose --profile tools run --rm -T temporal-admin \
        temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db "$db" setup-schema -v 0.0
    fi
    compose --profile tools run --rm -T temporal-admin \
      temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db "$db" update-schema -d "$schema_dir"
  done
  ok "Temporal schemas ready"
}

setup_databases() {
  log "Building gai-postgres and gai-tools images and starting PostgreSQL and Valkey"
  compose build postgres
  compose --profile tools build tools
  compose up -d postgres valkey
  wait_healthy postgres 180
  wait_healthy valkey 120
  local gai_pw gai_api_pw gai_worker_pw netbox_pw keycloak_pw temporal_pw
  gai_pw="$(secret_get GAI_DB_PASSWORD)"
  gai_api_pw="$(secret_get GAI_API_DB_PASSWORD)"
  gai_worker_pw="$(secret_get GAI_WORKER_DB_PASSWORD)"
  netbox_pw="$(secret_get NETBOX_DB_PASSWORD)"
  keycloak_pw="$(secret_get KEYCLOAK_DB_PASSWORD)"
  temporal_pw="$(secret_get TEMPORAL_DB_PASSWORD)"
  # Roles and databases; idempotent, and passwords are re-applied so OpenBao stays the source of truth.
  docker exec -i gai-postgres-1 psql -v ON_ERROR_STOP=1 -U postgres -q \
    -v gai_pw="$gai_pw" -v netbox_pw="$netbox_pw" \
    -v keycloak_pw="$keycloak_pw" -v temporal_pw="$temporal_pw" <<'SQL'
SELECT 'CREATE ROLE gai LOGIN'      WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'gai')      \gexec
SELECT 'CREATE ROLE netbox LOGIN'   WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'netbox')   \gexec
SELECT 'CREATE ROLE keycloak LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'keycloak') \gexec
SELECT 'CREATE ROLE temporal LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'temporal') \gexec
ALTER ROLE gai      PASSWORD :'gai_pw';
ALTER ROLE netbox   PASSWORD :'netbox_pw';
ALTER ROLE keycloak PASSWORD :'keycloak_pw';
ALTER ROLE temporal PASSWORD :'temporal_pw';
SELECT 'CREATE DATABASE gai OWNER gai'                         WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'gai')                 \gexec
SELECT 'CREATE DATABASE netbox OWNER netbox'                   WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'netbox')              \gexec
SELECT 'CREATE DATABASE keycloak OWNER keycloak'               WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'keycloak')            \gexec
SELECT 'CREATE DATABASE temporal OWNER temporal'               WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'temporal')            \gexec
SELECT 'CREATE DATABASE temporal_visibility OWNER temporal'    WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'temporal_visibility') \gexec
\c gai
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
SQL
  {
    printf '\\getenv _api_pw GAI_API_DB_PW\n'
    printf "SELECT set_config('gai.api_db_pw', :'_api_pw', false) \\g /dev/null\n"
    cat "$GAI_ROOT/db/ensure_gai_api_role.sql"
  } | GAI_API_DB_PW="$gai_api_pw" docker exec -i -e GAI_API_DB_PW gai-postgres-1 \
        psql -v ON_ERROR_STOP=1 -U postgres -d gai -q
  {
    printf '\\getenv _worker_pw GAI_WORKER_DB_PW\n'
    printf "SELECT set_config('gai.worker_db_pw', :'_worker_pw', false) \\g /dev/null\n"
    cat "$GAI_ROOT/db/ensure_gai_worker_role.sql"
  } | GAI_WORKER_DB_PW="$gai_worker_pw" docker exec -i -e GAI_WORKER_DB_PW gai-postgres-1 \
        psql -v ON_ERROR_STOP=1 -U postgres -d gai -q
  ok "Databases gai, netbox, keycloak, temporal, temporal_visibility ready"

  log "Building gai-tools, API, worker, and portal web shell images and running database migrations"
  compose --profile tools build tools
  compose build api caddy worker
  compose --profile tools run --rm tools alembic -c db/alembic.ini upgrade head
  compose --profile tools run --rm tools \
    sh -c 'psql -h postgres -U gai -d gai -v ON_ERROR_STOP=1 -q -f db/seed/settings.sql'
  ok "GAI schema at $(compose --profile tools run --rm tools alembic -c db/alembic.ini current 2>/dev/null | tail -1)"

  setup_temporal_schema
}

# ---------------------------------------------------------------- 5. Services (NetBox, Batfish, OPA, Temporal, Keycloak, Caddy)
setup_temporal_namespace() {
  if ! compose --profile tools run --rm -T temporal-admin \
      temporal operator namespace describe --namespace gai >/dev/null 2>&1; then
    compose --profile tools run --rm -T temporal-admin \
      temporal operator namespace create --namespace gai --retention 30d >/dev/null
    ok "Temporal namespace 'gai' created (30d retention)"
  else
    ok "Temporal namespace 'gai' already exists"
  fi
}

setup_keycloak_master_ctl_client() {
  local token="$1" ctl_secret cid payload sa_uid admin_role scope_id
  ctl_secret="$(secret_get KEYCLOAK_ADMIN_CLIENT_SECRET)" || die "KEYCLOAK_ADMIN_CLIENT_SECRET missing."
  cid="$(kc_api "$token" GET "/admin/realms/master/clients?clientId=gai-ctl-admin" \
    | jq -r '.[] | select(.clientId == "gai-ctl-admin") | .id' | head -n1)"
  payload="$(jq -n --arg sec "$ctl_secret" '{
    clientId: "gai-ctl-admin",
    name: "GAI CLI Admin Client",
    enabled: true,
    protocol: "openid-connect",
    publicClient: false,
    clientAuthenticatorType: "client-secret",
    standardFlowEnabled: false,
    implicitFlowEnabled: false,
    directAccessGrantsEnabled: false,
    serviceAccountsEnabled: true,
    defaultClientScopes: ["basic", "roles", "kc-admin-api"],
    optionalClientScopes: [],
    attributes: {"client.use.lightweight.access.token.enabled": "true"},
    secret: $sec
  }')"
  if [[ -z "$cid" ]]; then
    kc_api "$token" POST "/admin/realms/master/clients" "$payload" >/dev/null
    cid="$(kc_api "$token" GET "/admin/realms/master/clients?clientId=gai-ctl-admin" \
      | jq -er '.[] | select(.clientId == "gai-ctl-admin") | .id' | head -n1)"
  else
    kc_api "$token" PUT "/admin/realms/master/clients/${cid}" "$payload" >/dev/null
  fi
  if ! kc_api "$token" GET "/admin/realms/master/clients/${cid}/default-client-scopes" \
      | jq -e '.[] | select(.name == "kc-admin-api")' >/dev/null; then
    scope_id="$(kc_api "$token" GET "/admin/realms/master/client-scopes" \
      | jq -er '.[] | select(.name == "kc-admin-api") | .id' | head -n1)"
    kc_api "$token" PUT "/admin/realms/master/clients/${cid}/default-client-scopes/${scope_id}" "{}" >/dev/null
  fi
  sa_uid="$(kc_api "$token" GET "/admin/realms/master/clients/${cid}/service-account-user" | jq -er '.id')"
  admin_role="$(kc_api "$token" GET "/admin/realms/master/roles/admin" | jq -c '{id, name}')"
  if ! kc_api "$token" GET "/admin/realms/master/users/${sa_uid}/role-mappings/realm" \
      | jq -e '.[] | select(.name == "admin")' >/dev/null; then
    kc_api "$token" POST "/admin/realms/master/users/${sa_uid}/role-mappings/realm" "[$admin_role]" >/dev/null
  fi
}

setup_keycloak() {
  log "Synchronizing Keycloak realm 'gai', groups, clients, and MFA rules"
  portal_env_defaults
  local token
  if ! token="$(kc_client_token)" || ! kc_api "$token" GET "/admin/realms/gai" >/dev/null 2>&1; then
    token="$(kc_password_token)" || die "Failed to authenticate to Keycloak admin API on $(kc_admin_url)."
  fi
  setup_keycloak_master_ctl_client "$token"
  token="$(kc_client_token)" || die "Failed to authenticate using gai-ctl-admin client credentials."

  # 1. Realm security headers, token lifetimes, LoA map, single gai-browser flow.
  local realm_json realm_patch csp
  realm_json="$(kc_api "$token" GET "/admin/realms/gai")"
  csp="frame-src 'self'; frame-ancestors 'self' https://${GAI_PORTAL_HOST}; object-src 'none';"
  realm_patch="$(jq -c --arg csp "$csp" '
    .accessTokenLifespan = 300
    | .ssoSessionIdleTimeout = 1800
    | .ssoSessionMaxLifespan = 28800
    | .browserFlow = "gai-browser"
    | .bruteForceProtected = true
    | .revokeRefreshToken = true
    | .refreshTokenMaxReuse = 0
    | .browserSecurityHeaders = ((.browserSecurityHeaders // {}) + {
        xFrameOptions: "SAMEORIGIN",
        contentSecurityPolicy: $csp,
        xContentTypeOptions: "nosniff",
        referrerPolicy: "strict-origin-when-cross-origin",
        strictTransportSecurity: "max-age=31536000; includeSubDomains"
      })
    | .attributes = ((.attributes // {}) + {"acr.loa.map": "{\"loa-1\":1,\"gai-step-up\":2}"})
  ' <<<"$realm_json")"
  kc_api "$token" PUT "/admin/realms/gai" "$realm_patch" >/dev/null

  # 2. Required action CONFIGURE_TOTP defaultAction follows GAI_PORTAL_MFA=optional|required.
  local totp_default="false" totp_cfg totp_patch
  [[ "$GAI_PORTAL_MFA" == "required" ]] && totp_default="true"
  totp_cfg="$(kc_api "$token" GET "/admin/realms/gai/authentication/required-actions/CONFIGURE_TOTP")"
  totp_patch="$(jq -c --argjson def "$totp_default" '.enabled = true | .defaultAction = $def' <<<"$totp_cfg")"
  kc_api "$token" PUT "/admin/realms/gai/authentication/required-actions/CONFIGURE_TOTP" "$totp_patch" >/dev/null

  # 3. Ensure default-roles-gai grants zero realm roles so ungrouped users get zero role claims (AC 3).
  local default_composites
  default_composites="$(kc_api "$token" GET "/admin/realms/gai/roles/default-roles-gai/composites")"
  if jq -e 'length > 0' <<<"$default_composites" >/dev/null; then
    kc_api "$token" DELETE "/admin/realms/gai/roles/default-roles-gai/composites" "$default_composites" >/dev/null
  fi

  # 4. Ensure all 7 GAI roles + final-approver exist, and 7 groups have expected role mappings.
  local role
  for role in "${GAI_ROLES[@]}" final-approver; do
    if ! kc_api "$token" GET "/admin/realms/gai/roles/${role}" >/dev/null 2>&1; then
      kc_api "$token" POST "/admin/realms/gai/roles" "$(jq -n --arg r "$role" '{name: $r}')" >/dev/null
    fi
  done

  local gid role_obj fa_obj current_roles
  fa_obj="$(kc_api "$token" GET "/admin/realms/gai/roles/final-approver" | jq -c '{id, name}')"
  for role in "${GAI_ROLES[@]}"; do
    gid="$(kc_group_id "$token" "$role" || true)"
    if [[ -z "$gid" ]]; then
      kc_api "$token" POST "/admin/realms/gai/groups" "$(jq -n --arg g "$role" '{name: $g}')" >/dev/null
      gid="$(kc_group_id "$token" "$role")"
    fi
    role_obj="$(kc_api "$token" GET "/admin/realms/gai/roles/${role}" | jq -c '{id, name}')"
    current_roles="$(kc_api "$token" GET "/admin/realms/gai/groups/${gid}/role-mappings/realm")"
    if ! jq -e --arg r "$role" '.[] | select(.name == $r)' <<<"$current_roles" >/dev/null; then
      kc_api "$token" POST "/admin/realms/gai/groups/${gid}/role-mappings/realm" "[$role_obj]" >/dev/null
    fi
    if is_final_approver_role "$role"; then
      if ! jq -e '.[] | select(.name == "final-approver")' <<<"$current_roles" >/dev/null; then
        kc_api "$token" POST "/admin/realms/gai/groups/${gid}/role-mappings/realm" "[$fa_obj]" >/dev/null
      fi
    fi
  done

  # 4b. Create any client from gai-realm.json that the realm lacks. Keycloak imports the realm file
  # only when the realm is first created, so clients added in later releases (gai-grafana, WP-10 T5)
  # never reach a realm made by an earlier install. Created without the file's placeholder secret;
  # the steps below set the real secret, hosts and scopes.
  local want_client
  for want_client in gai-portal gai-api gai-grafana; do
    kc_ensure_client "$token" "$want_client"
  done
  # A realm made before 2026-12 refuses every user with no second factor; repair its MFA step.
  kc_fix_mfa_optional_flow "$token" || die "Could not repair the Keycloak sign-in flow (see: sudo gaictl logs keycloak)."
  # Label the code page so it is not taken for the password page reloading (see kc_ensure_login_texts).
  kc_ensure_login_texts "$token" || warn "Could not set the sign-in page labels (see: sudo gaictl logs keycloak)."

  # 5. Sync gai-portal redirect URIs / web origins and gai-api client secret from OpenBao.
  local portal_cid portal_json portal_patch api_cid api_secret api_json api_patch
  portal_cid="$(kc_api "$token" GET "/admin/realms/gai/clients?clientId=gai-portal" \
    | jq -er '.[] | select(.clientId == "gai-portal") | .id' | head -n1)"
  portal_json="$(kc_api "$token" GET "/admin/realms/gai/clients/${portal_cid}")"
  portal_patch="$(jq -c --arg h "https://${GAI_PORTAL_HOST}" '
    .rootUrl = $h
    | .redirectUris = [$h + "/*"]
    | .webOrigins = [$h]
    | .fullScopeAllowed = false
    | .attributes = ((.attributes // {}) + {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": ($h + "/*")})
  ' <<<"$portal_json")"
  kc_api "$token" PUT "/admin/realms/gai/clients/${portal_cid}" "$portal_patch" >/dev/null

  # gai-portal needs Keycloak 26's built-in "basic" scope for the `sub` claim required by gai-api.
  local basic_scope_id
  if ! kc_api "$token" GET "/admin/realms/gai/clients/${portal_cid}/default-client-scopes" \
      | jq -e '.[] | select(.name == "basic")' >/dev/null; then
    basic_scope_id="$(kc_api "$token" GET "/admin/realms/gai/client-scopes" \
      | jq -er '.[] | select(.name == "basic") | .id' | head -n1)"
    kc_api "$token" PUT "/admin/realms/gai/clients/${portal_cid}/default-client-scopes/${basic_scope_id}" "{}" >/dev/null
  fi

  # gai-portal has fullScopeAllowed=false, so only realm roles in its scope reach the token's
  # realm_access.roles (what T3 authorises on). Without this every user has zero roles.
  local want_scope have_scope missing_scope
  want_scope="$(for role in "${GAI_ROLES[@]}" final-approver; do
      kc_api "$token" GET "/admin/realms/gai/roles/${role}"; done | jq -sc '[.[] | {id, name}]')"
  have_scope="$(kc_api "$token" GET "/admin/realms/gai/clients/${portal_cid}/scope-mappings/realm")"
  missing_scope="$(jq -c --argjson have "$have_scope" \
    '[.[] | select(.name as $n | ($have | map(.name) | index($n)) == null)]' <<<"$want_scope")"
  if jq -e 'length > 0' <<<"$missing_scope" >/dev/null; then
    kc_api "$token" POST "/admin/realms/gai/clients/${portal_cid}/scope-mappings/realm" "$missing_scope" >/dev/null
  fi

  api_cid="$(kc_api "$token" GET "/admin/realms/gai/clients?clientId=gai-api" \
    | jq -er '.[] | select(.clientId == "gai-api") | .id' | head -n1)"
  api_secret="$(secret_get KEYCLOAK_API_CLIENT_SECRET)" || die "KEYCLOAK_API_CLIENT_SECRET missing."
  api_json="$(kc_api "$token" GET "/admin/realms/gai/clients/${api_cid}")"
  api_patch="$(jq -c --arg sec "$api_secret" '.publicClient = false | .secret = $sec' <<<"$api_json")"
  kc_api "$token" PUT "/admin/realms/gai/clients/${api_cid}" "$api_patch" >/dev/null

  local graf_cid graf_secret graf_json graf_patch graf_want_scope graf_have_scope graf_missing_scope
  graf_cid="$(kc_api "$token" GET "/admin/realms/gai/clients?clientId=gai-grafana" \
    | jq -er '.[] | select(.clientId == "gai-grafana") | .id' | head -n1)"
  graf_secret="$(secret_get KEYCLOAK_GRAFANA_CLIENT_SECRET)" || die "KEYCLOAK_GRAFANA_CLIENT_SECRET missing."
  graf_json="$(kc_api "$token" GET "/admin/realms/gai/clients/${graf_cid}")"
  graf_patch="$(jq -c --arg h "https://${GAI_GRAFANA_HOST}" --arg sec "$graf_secret" '
    .publicClient = false
    | .secret = $sec
    | .fullScopeAllowed = false
    | .rootUrl = $h
    | .redirectUris = [$h + "/login/generic_oauth"]
    | .webOrigins = [$h]
    | .attributes = ((.attributes // {}) + {"post.logout.redirect.uris": ($h + "/*")})
  ' <<<"$graf_json")"
  kc_api "$token" PUT "/admin/realms/gai/clients/${graf_cid}" "$graf_patch" >/dev/null
  graf_want_scope="$(for role in gai-auditor gai-admin; do
      kc_api "$token" GET "/admin/realms/gai/roles/${role}"; done | jq -sc '[.[] | {id, name}]')"
  graf_have_scope="$(kc_api "$token" GET "/admin/realms/gai/clients/${graf_cid}/scope-mappings/realm")"
  graf_missing_scope="$(jq -c --argjson have "$graf_have_scope" \
    '[.[] | select(.name as $n | ($have | map(.name) | index($n)) == null)]' <<<"$graf_want_scope")"
  if jq -e 'length > 0' <<<"$graf_missing_scope" >/dev/null; then
    kc_api "$token" POST "/admin/realms/gai/clients/${graf_cid}/scope-mappings/realm" "$graf_missing_scope" >/dev/null
  fi

  # 6. Create break-glass gai-admin user ONCE if absent (never reset existing user password/MFA).
  # One POST with the password and the group: Keycloak creates all of it or nothing, so a refused
  # password can't leave a gai-admin with no password and no group that later runs skip.
  local ga_uid ga_pw
  ga_uid="$(kc_user_id "$token" "gai-admin")"
  if [[ -z "$ga_uid" ]]; then
    ga_pw="$(secret_get GAI_ADMIN_PASSWORD)" || die "GAI_ADMIN_PASSWORD missing."
    kc_api "$token" POST "/admin/realms/gai/users" "$(jq -n --arg pw "$ga_pw" '{
        username: "gai-admin", enabled: true,
        requiredActions: ["UPDATE_PASSWORD", "CONFIGURE_TOTP"],
        groups: ["gai-admin"],
        credentials: [{type: "password", value: $pw, temporary: false}]
      }')" >/dev/null || die "Keycloak refused to create gai-admin (see: sudo gaictl logs keycloak)."
    ok "Created break-glass Keycloak user 'gai-admin' (requires password change + TOTP on first login)"
  fi

  # 7. Ensure dedicated disabled ungrouped probe user gai-doctor-probe exists with zero groups/creds.
  local probe_uid probe_groups g_rem
  probe_uid="$(kc_user_id "$token" "gai-doctor-probe")"
  if [[ -z "$probe_uid" ]]; then
    kc_api "$token" POST "/admin/realms/gai/users" \
      '{"username":"gai-doctor-probe","enabled":false,"requiredActions":[]}' >/dev/null
    probe_uid="$(kc_user_id "$token" "gai-doctor-probe")"
  else
    kc_api "$token" PUT "/admin/realms/gai/users/${probe_uid}" '{"enabled":false,"requiredActions":[]}' >/dev/null
    probe_groups="$(kc_api "$token" GET "/admin/realms/gai/users/${probe_uid}/groups")"
    for g_rem in $(jq -r '.[].id' <<<"$probe_groups"); do
      kc_api "$token" DELETE "/admin/realms/gai/users/${probe_uid}/groups/${g_rem}" >/dev/null
    done
  fi

  # 8. Condition 5: re-apply CONFIGURE_TOTP to every final-approver group member lacking OTP/WebAuthn.
  local fa_uid updated_fa=0
  for role in "${GAI_FINAL_APPROVER_ROLES[@]}"; do
    gid="$(kc_group_id "$token" "$role")"
    while IFS= read -r fa_uid; do
      [[ -z "$fa_uid" ]] && continue
      if ! kc_user_has_mfa "$token" "$fa_uid"; then
        kc_ensure_configure_totp "$token" "$fa_uid"
        updated_fa=$((updated_fa + 1))
      fi
    done < <(kc_api "$token" GET "/admin/realms/gai/groups/${gid}/members?max=500" \
      | jq -r '.[].id')
  done

  # 9. Keep disabled LDAPS federation config aligned with gai.env (never enabling it automatically).
  local ldap_comp ldap_id ldap_patch
  ldap_comp="$(kc_api "$token" GET "/admin/realms/gai/components?type=org.keycloak.storage.UserStorageProvider" \
    | jq -c '[.[] | select(.name == "ad-ldaps")][0] // empty')"
  if [[ -n "$ldap_comp" ]] && [[ -n "${GAI_AD_URL:-}${GAI_AD_BASE_DN:-}${GAI_AD_BIND_DN:-}" ]]; then
    ldap_id="$(jq -r '.id' <<<"$ldap_comp")"
    ldap_patch="$(jq -c \
      --arg url "${GAI_AD_URL:-ldaps://ad.example.com:636}" \
      --arg base "${GAI_AD_BASE_DN:-OU=Users,DC=example,DC=com}" \
      --arg bind "${GAI_AD_BIND_DN:-CN=svc-gai-ldap,OU=ServiceAccounts,DC=example,DC=com}" '
      .config.enabled = ["false"]
      | .config.connectionUrl = [$url]
      | .config.usersDn = [$base]
      | .config.bindDn = [$bind]
    ' <<<"$ldap_comp")"
    kc_api "$token" PUT "/admin/realms/gai/components/${ldap_id}" "$ldap_patch" >/dev/null
  fi

  ok "Keycloak realm 'gai' synced (MFA mode: ${GAI_PORTAL_MFA}, final-approvers checked: ${updated_fa} requiring TOTP)"
}

export_caddy_root_ca() {
  portal_env_defaults
  [[ "$GAI_TLS_MODE" == "internal" ]] || return 0
  local cid="gai-caddy-1" crt="/data/caddy/pki/authorities/local/root.crt" caddy_ip="${GAI_BIND_ADDR:-127.0.0.1}"
  [[ "$caddy_ip" == "0.0.0.0" ]] && caddy_ip="127.0.0.1"
  # Ensure Caddy has initialized its local root CA (a TLS probe triggers creation if lazy).
  for _ in $(seq 1 15); do
    if docker exec "$cid" test -s "$crt" 2>/dev/null; then
      break
    fi
    curl -sk --max-time 2 --resolve "${GAI_PORTAL_HOST}:443:${caddy_ip}" "https://${GAI_PORTAL_HOST}/" >/dev/null 2>&1 || true
    sleep 1
  done
  docker exec "$cid" test -s "$crt" 2>/dev/null || die "Caddy internal root CA not found at $crt."
  docker cp "${cid}:${crt}" "$GAI_ETC/caddy-root.crt"
  chmod 644 "$GAI_ETC/caddy-root.crt"
  install -m 644 "$GAI_ETC/caddy-root.crt" /usr/local/share/ca-certificates/gai-caddy-root.crt
  update-ca-certificates >/dev/null
  ok "Exported Caddy internal root CA to $GAI_ETC/caddy-root.crt and system trust store"
}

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

  log "Starting OPA, Temporal, Temporal UI, Keycloak, and Caddy"
  compose up -d opa temporal
  wait_healthy opa 60
  wait_healthy temporal 240
  setup_temporal_namespace
  compose up -d temporal-ui keycloak
  wait_healthy temporal-ui 60
  wait_healthy keycloak 240
  setup_keycloak
  bao_api_secret_write_token "$GAI_RUN/bao-api-secret-write.token" "1000:1000"
  getent group "$GAI_JOBS_GROUP" >/dev/null || groupadd --system "$GAI_JOBS_GROUP"
  install -d -m 2770 -o "${GAI_JOBS_USER:-root}" -g "$GAI_JOBS_GROUP" "$GAI_JOBS" \
    "$GAI_JOBS/output" "$GAI_JOBS/uploads" "$GAI_JOBS/ssh" \
    "$GAI_JOBS/runs-spool" "$GAI_JOBS/runs-spool/done" "$GAI_JOBS/runs-spool/failed" 2>/dev/null || \
    install -d -m 2770 -g "$GAI_JOBS_GROUP" "$GAI_JOBS" \
      "$GAI_JOBS/output" "$GAI_JOBS/uploads" "$GAI_JOBS/ssh" \
      "$GAI_JOBS/runs-spool" "$GAI_JOBS/runs-spool/done" "$GAI_JOBS/runs-spool/failed"
  install -d -m 2750 -o "${GAI_JOBS_USER:-root}" -g "$GAI_JOBS_GROUP" "$GAI_JOBS/configs" 2>/dev/null || \
    install -d -m 2750 -g "$GAI_JOBS_GROUP" "$GAI_JOBS/configs"
  chmod 2770 "$GAI_JOBS/uploads" "$GAI_JOBS/ssh" 2>/dev/null || true
  chmod 2750 "$GAI_JOBS/configs" 2>/dev/null || true
  # The worker mounts devices.toml as a file. Create it before the worker starts, or Docker
  # would create an empty folder with that name instead.
  install -d -m 750 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS_ETC"
  install -d -m 755 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS_ETC/certs"
  install -d -m 2775 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chown root:"$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chmod 2775 "$GAI_JOBS/metrics"
  case "$(ensure_devices_toml "$GAI_JOBS_ETC/devices.toml" "$GAI_ROOT/deploy/devices.example.toml")" in
    created) warn "List your devices in $GAI_JOBS_ETC/devices.toml (it starts empty; until then the NetBox sync has nothing to do)." ;;
    emptied) ok "Removed the placeholder example devices from $GAI_JOBS_ETC/devices.toml (the NetBox sync failed on them); list your devices there." ;;
  esac
  compose up -d api worker gai-recorder
  wait_healthy api 60
  wait_healthy worker 60
  wait_healthy gai-recorder 60
  render_portal_config "$GAI_RUN"
  render_alertmanager_config "$GAI_RUN"
  install -d -m 2775 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chown root:"$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chmod 2775 "$GAI_JOBS/metrics"
  compose up -d caddy prometheus blackbox-exporter alertmanager loki alloy grafana
  wait_healthy caddy 60
  wait_healthy prometheus 60
  wait_healthy blackbox-exporter 60
  wait_healthy alertmanager 60
  wait_healthy alloy 60
  wait_healthy grafana 90
  # Loki's image has no HTTP tool; ask from grafana (its busybox wget resolves service names;
  # prometheus's does not). First start can take over a minute before /ready says "ready".
  wait_http_ready loki grafana http://loki:3100/ready 180
  export_caddy_root_ca
  ok "Platform stack (OPA, Temporal, Keycloak, API, worker, Caddy, Observability) is up"
}

# ---------------------------------------------------------------- 6. scheduled FCR jobs
ensure_netbox_custom_fields() {
  # Adds GAI's device custom fields to NetBox with the API token GAI's jobs already use (credential
  # "netbox"). It never creates or deletes NetBox tokens (QA WP-20 T2 F2). Without that credential,
  # or if the token may not create custom fields, it warns; how-to 10 explains the manual step.
  local nb_url="http://127.0.0.1:${NETBOX_PORT:-8000}" nb_token="" cred_json=""
  if cred_json="$(cred_get_json netbox 2>/dev/null)" && [[ -n "$cred_json" ]]; then
    nb_token="$(jq -r '.data.data.password // empty' <<<"$cred_json" 2>/dev/null || true)"
  fi
  if [[ -z "$nb_token" ]]; then
    warn "NetBox custom fields not added yet: no 'netbox' API credential (see docs/how-to/10-add-devices-for-backup.md)."
    return 0
  fi
  if PYTHONPATH="$GAI_ROOT" NETBOX_URL="$nb_url" GAI_SECRETS_BACKEND=env \
       GAI_CRED_NETBOX_USERNAME=api GAI_CRED_NETBOX_PASSWORD="$nb_token" \
       "$GAI_VENV/bin/python" "$GAI_ROOT/deploy/netbox/ensure_custom_fields.py" >/dev/null; then
    ok "NetBox device custom fields ensured (gai_cred_ref, gai_enable_ref, gai_backup, gai_port, gai_transport, gai_mgmt_host)"
  else
    warn "Could not add the NetBox custom fields automatically (see docs/how-to/10-add-devices-for-backup.md)."
  fi
}

setup_automation() {
  log "Setting up the scheduled FCR jobs (inbox every minute, NetBox sync every 30 minutes)"
  local user="${GAI_JOBS_USER:-gai}" req t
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
    || die "User $user cannot read $GAI_ROOT. Make $GAI_ROOT readable by gai, or set GAI_JOBS_USER=<your user> in /etc/gai/gai.env (see docs/how-to/01-deploy-gai-on-a-new-vm.md)."

  install -d -m 2770 -o "$user" -g "$GAI_JOBS_GROUP" "$GAI_JOBS" "$GAI_JOBS/input" "$GAI_JOBS/input/fcr" \
    "$GAI_JOBS/output" "$GAI_JOBS/uploads" "$GAI_JOBS/ssh" "$GAI_JOBS/runs-spool" "$GAI_JOBS/runs-spool/done" "$GAI_JOBS/runs-spool/failed"
  install -d -m 2750 -o "$user" -g "$GAI_JOBS_GROUP" "$GAI_JOBS/configs"
  chown "$user:$GAI_JOBS_GROUP" "$GAI_JOBS/configs"
  chmod 2750 "$GAI_JOBS/configs"
  chown "$user:$GAI_JOBS_GROUP" "$GAI_JOBS/ssh"
  chmod 2770 "$GAI_JOBS/ssh"
  chown -R "$user:$GAI_JOBS_GROUP" "$GAI_JOBS/runs-spool"
  chmod 2770 "$GAI_JOBS/runs-spool" "$GAI_JOBS/runs-spool/done" "$GAI_JOBS/runs-spool/failed"
  install -d -m 2775 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chown root:"$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"
  chmod 2775 "$GAI_JOBS/metrics"
  install -d -m 750 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS_ETC"
  install -d -m 755 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS_ETC/certs"

  # Python for the scripts, with the versions pinned in pyproject.toml.
  [[ -x "$GAI_VENV/bin/python" ]] || python3 -m venv "$GAI_VENV"
  req="$(mktemp)"
  python3 -c 'import sys, tomllib; print("\n".join(tomllib.load(open(sys.argv[1], "rb"))["project"]["dependencies"]))' \
    "$GAI_ROOT/pyproject.toml" > "$req"
  "$GAI_VENV/bin/pip" install -q --disable-pip-version-check -r "$req" \
    || die "Installing the Python packages failed (internet or proxy access to pypi.org needed)."
  rm -f "$req"
  ok "Python for the scripts in $GAI_VENV"
  ensure_netbox_custom_fields

  # Settings, created once and never overwritten.
  case "$(ensure_devices_toml "$GAI_JOBS_ETC/devices.toml" "$GAI_ROOT/deploy/devices.example.toml")" in
    created) warn "List your devices in $GAI_JOBS_ETC/devices.toml (it starts empty; until then the NetBox sync has nothing to do)." ;;
    emptied) ok "Removed the placeholder example devices from $GAI_JOBS_ETC/devices.toml (the NetBox sync failed on them); list your devices there." ;;
  esac
  if [[ ! -f "$GAI_JOBS_ETC/jobs.env" ]]; then
    # NetBox is bound on loopback 127.0.0.1:${NETBOX_PORT:-8000}.
    ( umask 077; sed -e "s/@NETBOX_ADDR@/127.0.0.1/" -e "s/@NETBOX_PORT@/${NETBOX_PORT:-8000}/" \
        "$GAI_ROOT/deploy/jobs.env.example" > "$GAI_JOBS_ETC/jobs.env" )
    warn "Fill in the credentials in $GAI_JOBS_ETC/jobs.env (root only)."
  else
    # Installs before WP-10 T1 pointed the jobs at NetBox on the LAN address, which is now closed.
    local old_nb
    old_nb="$(migrate_netbox_url_to_loopback "$GAI_JOBS_ETC/jobs.env" "${NETBOX_PORT:-8000}")"
    [[ -z "$old_nb" ]] || warn "jobs.env: NETBOX_URL changed from $old_nb to http://127.0.0.1:${NETBOX_PORT:-8000} (NetBox now listens on loopback only)."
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
  gai_backup_metrics_init
  ok "Timers on: gai-fcr-inbox (1m), gai-netbox-sync (30m), gai-backup (02:15 nightly), gai-backup-wal (5m), gai-fmc-backup-check (06:30, skipped until an FMC SFTP target is set)"
  # The audit-log check runs as root through gaictl; run it now so doctor sees a fresh result.
  if systemctl start gai-audit-chain-verify.service; then
    ok "Audit-log hash chain verified (daily at 03:15: gai-audit-chain-verify.timer)"
  else
    warn "Audit-log check failed: journalctl -u gai-audit-chain-verify.service -n 25 (docs/how-to/07 Part F)"
  fi
  # Warn only when a lab user timer is enabled (its timers.target.wants link exists): a disabled
  # timer's leftover unit file runs nothing and needs no warning.
  local wants
  if [[ -n "${SUDO_USER:-}" ]]; then
    wants="$(getent passwd "$SUDO_USER" | cut -d: -f6)/.config/systemd/user/timers.target.wants"
    for t in gai-fcr-inbox gai-netbox-sync; do
      if [[ -e "$wants/$t.timer" || -L "$wants/$t.timer" ]]; then
        warn "$SUDO_USER also has the lab's own $t timer enabled: remove the lab timers so only one runs: deploy/systemd/user/install-timers.sh --remove"
      fi
    done
  fi
}

# ---------------------------------------------------------------- 7. health check
health_check() {
  log "Health check"
  "$GAI_ROOT/bin/gaictl" doctor
}

summary() {
  portal_env_defaults
  cat <<EOF

GAI platform stack is installed.
  Portal:        https://${GAI_PORTAL_HOST}
  Grafana:       https://${GAI_GRAFANA_HOST}   (OIDC SSO: gai-admin -> Admin, gai-auditor -> Viewer)
  Auth (OIDC):   https://${GAI_AUTH_HOST}/realms/gai/.well-known/openid-configuration
  NetBox:        https://${GAI_NETBOX_HOST}   (user: admin, password: sudo gaictl secret NETBOX_ADMIN_PASSWORD)
  Break-glass:   gai-admin (password: sudo gaictl secret GAI_ADMIN_PASSWORD)
  Root CA cert:  $GAI_ETC/caddy-root.crt   (when GAI_TLS_MODE=internal)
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
  # shellcheck disable=SC2119
  gai_backup_run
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
    require_bind_addr_on_host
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
    require_bind_addr_on_host
    log "Upgrading to $(git -C "$GAI_ROOT" describe --tags --always 2>/dev/null || echo unknown)"
    ensure_firewall_ports
    # In this process, so OpenBao generates any newly added secrets and renders stack.env before DB setup.
    setup_openbao
    pre_upgrade_backup
    setup_databases
    compose pull --quiet --ignore-buildable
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
