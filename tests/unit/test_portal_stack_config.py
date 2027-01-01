"""Offline unit tests for WP-10 T1 portal platform configuration and scripts."""
from __future__ import annotations

import json
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _load_versions() -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (ROOT / "deploy" / "versions.env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _load_compose() -> dict[str, object]:
    return yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))



def _assert_portal_csp_scripts_strict(caddyfile: str) -> None:
    """Portal CSP: scripts strictly 'self'. Inline *styles* only, because Radix dialogs
    (react-remove-scroll) inject <style> elements (QA PR #17 F1); web/e2e/shell.spec.ts runs the
    bundle under this exact CSP and fails on any violation."""
    assert "unsafe-eval" not in caddyfile
    portal_csp = re.search(r'Content-Security-Policy "([^"]+)"', caddyfile)
    assert portal_csp is not None
    directives = {d.split()[0]: d.split()[1:] for d in portal_csp.group(1).split(";") if d.strip()}
    assert directives["default-src"] == ["'self'"]
    assert directives["script-src"] == ["'self'"]
    assert directives["style-src"] == ["'self'", "'unsafe-inline'"]
    for name, sources in directives.items():
        if name != "style-src":
            assert "'unsafe-inline'" not in sources, name


def test_versions_env_pins_all_portal_images_without_latest() -> None:
    versions = _load_versions()
    required = [
        "CADDY_IMAGE",
        "KEYCLOAK_IMAGE",
        "TEMPORAL_IMAGE",
        "TEMPORAL_UI_IMAGE",
        "TEMPORAL_ADMIN_TOOLS_IMAGE",
        "OPA_IMAGE",
    ]
    for key in required:
        assert key in versions, f"{key} missing from deploy/versions.env"
        val = versions[key]
        assert ":" in val, f"{key} must have an explicit version tag: {val}"
        assert not val.endswith(":latest"), f"{key} must not use :latest"
        assert "auto-setup" not in val, f"{key} must not use temporalio/auto-setup"


def test_compose_network_split_isolates_netbox_from_temporal_and_opa() -> None:
    compose = _load_compose()
    networks = compose["networks"]  # type: ignore[index]
    assert "core" in networks
    assert "netbox" in networks
    assert "gai" not in networks

    services = compose["services"]  # type: ignore[index]
    for svc in ("openbao", "batfish", "tools", "keycloak", "temporal", "temporal-ui", "opa", "temporal-admin"):
        nets = services[svc]["networks"]
        assert "core" in nets, f"{svc} must join core network"
        assert "netbox" not in nets, f"{svc} must not join netbox network"

    for svc in ("netbox", "netbox-worker", "valkey"):
        nets = services[svc]["networks"]
        assert "netbox" in nets, f"{svc} must join netbox network"
        assert "core" not in nets, f"{svc} must not join core network (Temporal/OPA isolation)"

    for svc in ("caddy", "postgres", "worker"):
        nets = services[svc]["networks"]
        assert {"core", "netbox"}.issubset(set(nets)), f"{svc} must join both core and netbox"


def test_compose_exposes_only_caddy_public_ports_and_defines_healthchecks_and_limits() -> None:
    compose = _load_compose()
    services = compose["services"]  # type: ignore[index]

    caddy_ports = services["caddy"].get("ports", [])
    assert any(":80:80" in str(p) for p in caddy_ports)
    assert any(":443:443" in str(p) for p in caddy_ports)

    for svc, port in (
        ("openbao", "8200"),
        ("netbox", ":8080"),
        ("temporal-ui", ":8080"),
        ("keycloak", ":8080"),
    ):
        ports = [str(p) for p in services[svc].get("ports", [])]
        assert ports and all(p.startswith("127.0.0.1:") for p in ports), f"{svc} must bind only 127.0.0.1: {ports}"
        assert any(port in p for p in ports)

    for svc in ("postgres", "valkey", "batfish", "netbox-worker", "temporal", "opa"):
        assert not services[svc].get("ports"), f"{svc} must not expose host ports"

    kc_env = services["keycloak"]["environment"]
    assert kc_env.get("KC_HTTP_ENABLED") == "true"
    assert kc_env.get("KC_HEALTH_ENABLED") == "true"
    assert kc_env.get("KC_PROXY_HEADERS") == "xforwarded"
    assert kc_env.get("KC_HOSTNAME_ADMIN") == "http://127.0.0.1:${KEYCLOAK_ADMIN_PORT:-8089}"
    assert "HTTP/1.1 200" in " ".join(str(x) for x in services["keycloak"]["healthcheck"]["test"])

    opa_cmd = " ".join(str(x) for x in services["opa"]["command"])
    assert "--authorization=basic" in opa_cmd
    assert "--skip-version-check" in opa_cmd

    for svc in ("caddy", "keycloak", "temporal", "temporal-ui", "opa"):
        assert "mem_limit" in services[svc], f"{svc} missing mem_limit"
        assert "cpus" in services[svc], f"{svc} missing cpus"
        assert "healthcheck" in services[svc], f"{svc} missing healthcheck"


def test_caddyfile_redirects_http_blocks_admin_bypass_probes_serves_netbox_and_sets_security_headers() -> None:
    caddyfile = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    for host_var in ("{$GAI_PORTAL_HOST}", "{$GAI_AUTH_HOST}", "{$GAI_API_HOST}", "{$GAI_NETBOX_HOST}"):
        assert f"http://{host_var}" in caddyfile
        assert host_var in caddyfile
    assert "redir https://{host}{uri} permanent" in caddyfile
    assert "reverse_proxy netbox:8080" in caddyfile
    assert "reverse_proxy keycloak:8080" in caddyfile

    for header in (
        "-Server",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Content-Security-Policy",
        "X-Frame-Options",
    ):
        assert header in caddyfile

    _assert_portal_csp_scripts_strict(caddyfile)

    assert "@kc_admin" in caddyfile
    assert "respond @kc_admin 403" in caddyfile
    for blocked in ("/admin", "/admin/*", "/realms/master", "/realms/master/*"):
        assert blocked in caddyfile

    web_index = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    assert "GAI Portal" in web_index
    assert not re.search(r"<script(?![^>]*\bsrc=)", web_index, re.I)
    assert "<style" not in web_index.lower()


def test_keycloak_realm_json_structure_mfa_stepup_tokens_and_security() -> None:
    raw = (ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8")
    realm = json.loads(raw)

    assert realm["realm"] == "gai"
    assert realm["enabled"] is True
    assert realm["sslRequired"] == "external"
    assert realm["bruteForceProtected"] is True
    assert realm["accessTokenLifespan"] == 300
    assert realm["ssoSessionIdleTimeout"] == 1800
    assert realm["ssoSessionMaxLifespan"] == 28800
    assert "length(12)" in realm["passwordPolicy"]
    assert "passwordHistory(5)" in realm["passwordPolicy"]

    headers = realm["browserSecurityHeaders"]
    for key in ("xFrameOptions", "contentSecurityPolicy", "xContentTypeOptions", "referrerPolicy", "strictTransportSecurity"):
        assert headers.get(key), f"missing browserSecurityHeaders.{key}"

    assert not realm.get("defaultRoles"), "no default roles should be auto-granted on realm gai"

    expected_groups = {
        "gai-engineer",
        "gai-senior",
        "gai-principal",
        "gai-hod",
        "gai-change-manager",
        "gai-auditor",
        "gai-admin",
    }
    groups = {g["name"]: g for g in realm["groups"]}
    assert set(groups) == expected_groups

    for name in expected_groups:
        assert name in groups[name].get("realmRoles", [])

    final_approver_groups = {name for name, g in groups.items() if "final-approver" in g.get("realmRoles", [])}
    assert final_approver_groups == {"gai-senior", "gai-principal", "gai-hod", "gai-admin"}

    clients = {c["clientId"]: c for c in realm["clients"]}
    portal = clients["gai-portal"]
    assert portal["publicClient"] is True
    assert portal["standardFlowEnabled"] is True
    assert portal["directAccessGrantsEnabled"] is False
    assert portal["attributes"]["pkce.code.challenge.method"] == "S256"
    assert portal["fullScopeAllowed"] is False

    mapper_names = {m["name"] for m in portal["protocolMappers"]}
    assert {"realm roles", "groups", "gai-api-audience", "acr", "auth_time"}.issubset(mapper_names)
    roles_mapper = next(m for m in portal["protocolMappers"] if m["name"] == "realm roles")
    assert roles_mapper["config"]["claim.name"] == "realm_access.roles"

    api_client = clients["gai-api"]
    assert api_client["publicClient"] is False
    assert api_client["directAccessGrantsEnabled"] is False
    assert "secret" not in api_client

    assert realm["browserFlow"] == "gai-browser"
    loa_map = json.loads(realm["attributes"]["acr.loa.map"])
    assert loa_map == {"loa-1": 1, "gai-step-up": 2}

    flows = {f["alias"]: f for f in realm["authenticationFlows"]}
    assert "gai-browser" in flows
    assert "gai-step-up" not in flows, "step-up uses a single gai-browser flow with LoA conditions"
    all_auths = {
        ex.get("authenticator")
        for f in realm["authenticationFlows"]
        for ex in f.get("authenticationExecutions", [])
    }
    assert {"conditional-level-of-authentication", "auth-username-password-form", "auth-otp-form", "webauthn-authenticator"}.issubset(all_auths)
    loa2_configs = [
        ac["config"]
        for ac in realm["authenticatorConfig"]
        if ac["config"].get("loa-condition-level") == "2"
    ]
    assert loa2_configs and loa2_configs[0]["loa-max-age"] == "300"

    ldaps = realm["components"]["org.keycloak.storage.UserStorageProvider"]
    assert len(ldaps) == 1
    assert ldaps[0]["config"]["enabled"] == ["false"]
    assert ldaps[0]["config"]["useTruststoreSpi"] == ["always"]
    assert ldaps[0]["config"]["editMode"] == ["READ_ONLY"]
    assert ldaps[0]["config"]["connectionUrl"][0].startswith("ldaps://")
    mappers = ldaps[0]["subComponents"]["org.keycloak.storage.ldap.mappers.LDAPStorageMapper"]
    assert len([m for m in mappers if m["providerId"] == "group-ldap-mapper"]) >= 7


def test_temporal_server_config_and_dynamicconfig() -> None:
    server_text = (ROOT / "deploy" / "temporal" / "config" / "server.yaml").read_text(encoding="utf-8")
    assert server_text.startswith("# enable-template: true")
    assert "postgres12" in server_text
    assert 'env "TEMPORAL_DB_PASSWORD"' in server_text
    assert 'env "BIND_ON_IP"' in server_text
    assert ".Env." not in server_text
    assert "temporal_visibility" in server_text

    dyn = yaml.safe_load((ROOT / "deploy" / "temporal" / "dynamicconfig" / "gai.yaml").read_text(encoding="utf-8"))
    assert isinstance(dyn, dict) and dyn


def test_deploy_lib_secrets_include_portal_secrets_and_no_secrets_in_examples() -> None:
    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    for secret_name in (
        "KEYCLOAK_DB_PASSWORD",
        "TEMPORAL_DB_PASSWORD",
        "KEYCLOAK_ADMIN_PASSWORD",
        "KEYCLOAK_ADMIN_CLIENT_SECRET",
        "GAI_ADMIN_PASSWORD",
        "KEYCLOAK_API_CLIENT_SECRET",
    ):
        assert secret_name in lib_text

    env_ex = (ROOT / "gai.env.example").read_text(encoding="utf-8")
    assert re.search(r"^GAI_DOMAIN=gai\.internal$", env_ex, re.M)
    assert re.search(r"^GAI_TLS_MODE=internal$", env_ex, re.M)
    assert re.search(r"^GAI_PORTAL_MFA=optional$", env_ex, re.M)
    assert "gai.local" not in env_ex

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    for marker in (
        "gai-doctor-probe",
        "CONFIGURE_TOTP",
        "final-approver",
        "setup_temporal_schema",
        "kc-admin-api",
    ):
        assert marker in inst_text

    gaictl_text = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert 'caddy_ip="${GAI_BIND_ADDR:-127.0.0.1}"' in gaictl_text
    assert 'local host="$1"; shift' in gaictl_text
    assert '"$@"' in gaictl_text


def test_portal_client_scope_maps_every_gai_role_into_the_token() -> None:
    # QA WP-10 T1: gai-portal has fullScopeAllowed=false and no scope mappings, so Keycloak put no
    # realm role in any token (realm_access was null even for a gai-engineer member).
    realm = json.loads((ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8"))
    portal = next(c for c in realm["clients"] if c["clientId"] == "gai-portal")
    assert portal["fullScopeAllowed"] is False
    mapped = {r for m in realm.get("scopeMappings", []) if m.get("client") == "gai-portal" for r in m["roles"]}
    realm_roles = {r["name"] for r in realm["roles"]["realm"]}
    expected = {
        "gai-engineer", "gai-senior", "gai-principal", "gai-hod",
        "gai-change-manager", "gai-auditor", "gai-admin", "final-approver",
    }
    assert mapped == expected
    assert expected <= realm_roles
    # install.sh re-applies the mappings on existing realms (--import-realm skips them).
    install = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "/scope-mappings/realm" in install


def _dummy_secret_list(text: str) -> set[str]:
    m = re.search(r"for v in (.*?); do export", text, re.S)
    assert m, "dummy-secret loop not found"
    return set(m.group(1).replace("\\", " ").split())


def test_ci_and_check_sh_export_every_required_compose_variable() -> None:
    """Regression (PR #9 CI): every ${VAR:?} in compose must get a dummy value in CI and G6."""
    compose = (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    required = set(re.findall(r"\$\{([A-Z0-9_]+):\?", compose))
    assert required
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    check = (ROOT / "tools" / "qa" / "check.sh").read_text(encoding="utf-8")
    assert required <= _dummy_secret_list(ci), f"ci.yml missing {required - _dummy_secret_list(ci)}"
    assert required <= _dummy_secret_list(check), f"check.sh missing {required - _dummy_secret_list(check)}"


def test_api_container_deployment_caddy_proxy_and_doctor_check() -> None:
    """WP-10 T3 deployment contract: pinned base image, core-only API container, Caddy proxy, doctor check."""
    versions = _load_versions()
    assert "PYTHON_BASE_IMAGE" in versions
    py_img = versions["PYTHON_BASE_IMAGE"]
    assert ":" in py_img and not py_img.endswith(":latest")

    compose = _load_compose()
    services = compose["services"]  # type: ignore[index]
    api_svc = services["api"]
    assert set(api_svc["networks"]) == {"core", "events"}
    assert "netbox" not in api_svc["networks"]
    assert not api_svc.get("ports")
    assert "mem_limit" in api_svc and "cpus" in api_svc and "healthcheck" in api_svc
    assert api_svc["environment"]["GAI_OIDC_JWKS_URL"].startswith("http://keycloak:8080/")
    assert api_svc["environment"]["GAI_TEMPORAL_ADDRESS"] == "temporal:7233"

    dockerfile = (ROOT / "deploy" / "api" / "Dockerfile").read_text(encoding="utf-8")
    assert "uvicorn" in dockerfile
    assert "gai.api.app:app" in dockerfile

    caddyfile = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "reverse_proxy api:8000" in caddyfile
    assert "GAI API skeleton is deployed in WP-10 T3" not in caddyfile

    inst = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "compose build api" in inst or "compose build tools api" in inst
    assert "wait_healthy api" in inst

    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "api" in re.search(r"^SERVICES=\(([^)]+)\)", gaictl, re.M).group(1).split()  # type: ignore[union-attr]
    assert "/api/v1/ready" in gaictl
    assert "is_healthy" in gaictl


def test_api_db_role_secrets_shared_sql_installer_compose_and_doctor() -> None:
    """WP-10 T12: single SQL source for gai_api, OpenBao secret, Compose least-priv DSN, doctor."""
    role_sql = (ROOT / "db" / "ensure_gai_api_role.sql").read_text(encoding="utf-8")
    assert "CREATE ROLE gai_api" in role_sql
    for flag in ("LOGIN", "NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOINHERIT", "NOBYPASSRLS"):
        assert flag in role_sql

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "GAI_API_DB_PASSWORD" in lib_text

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "ensure_gai_api_role.sql" in inst_text
    assert "GAI_API_DB_PASSWORD" in inst_text

    compose = _load_compose()
    api_env = compose["services"]["api"]["environment"]  # type: ignore[index]
    assert "gai_api:${GAI_API_DB_PASSWORD:?run via gaictl}" in api_env["GAI_DATABASE_URL"]
    assert "GAI_DB_PASSWORD" not in str(api_env)
    tools_env = compose["services"]["tools"]["environment"]  # type: ignore[index]
    assert "gai:${GAI_DB_PASSWORD:?run via gaictl}" in tools_env["GAI_DATABASE_URL"]

    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "api_db_role_ok" in gaictl
    assert "API database account is least-privilege" in gaictl

    check_sh = (ROOT / "tools" / "qa" / "check.sh").read_text(encoding="utf-8")
    assert "ensure_gai_api_role.sql" in check_sh
    assert "GAI_API_DB_PASSWORD" in check_sh

    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "ensure_gai_api_role.sql" in ci_yml
    assert "GAI_API_DB_PASSWORD" in ci_yml


def test_versions_env_pins_node_and_playwright_images_without_latest() -> None:
    versions = _load_versions()
    for key in ("NODE_IMAGE", "PLAYWRIGHT_IMAGE"):
        assert key in versions, f"{key} missing from deploy/versions.env"
        val = versions[key]
        assert ":" in val, f"{key} must have an explicit version tag: {val}"
        assert not val.endswith(":latest"), f"{key} must not use :latest"


def test_caddy_serves_web_shell_and_runtime_config_without_unsafe_csp() -> None:
    """WP-10 T4 deployment contract: multi-stage Caddy SPA build, /config.json, SPA fallback, doctor."""
    dockerfile = (ROOT / "deploy" / "caddy" / "Dockerfile").read_text(encoding="utf-8")
    assert "NODE_IMAGE" in dockerfile
    assert "CADDY_IMAGE" in dockerfile
    assert "npm ci" in dockerfile
    assert "npm run build" in dockerfile
    assert "/srv/portal" in dockerfile

    compose = _load_compose()
    caddy_svc = compose["services"]["caddy"]  # type: ignore[index]
    assert caddy_svc["build"]["dockerfile"] == "deploy/caddy/Dockerfile"
    assert caddy_svc["build"]["args"]["NODE_IMAGE"] == "${NODE_IMAGE}"
    assert caddy_svc["build"]["args"]["CADDY_IMAGE"] == "${CADDY_IMAGE}"
    vols = [str(v) for v in caddy_svc["volumes"]]
    assert any("/run/gai/portal-config.json:/etc/caddy/portal-config.json:ro" in v for v in vols)
    assert not any("portal-placeholder" in v for v in vols)

    caddyfile = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "/srv/portal" in caddyfile
    assert "try_files {path} /index.html" in caddyfile
    assert "handle /config.json" in caddyfile
    assert "/portal-config.json" in caddyfile
    assert "portal-placeholder" not in caddyfile
    _assert_portal_csp_scripts_strict(caddyfile)

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "render_portal_config" in lib_text
    assert "portal-config.json" in lib_text

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "compose build api caddy" in inst_text or "compose build caddy" in inst_text
    assert "render_portal_config" in inst_text
    assert "placeholder until WP-10 T4" not in inst_text

    gaictl_text = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "/config.json" in gaictl_text
    assert '<div id="root">' in gaictl_text
    assert "HTTPS portal web shell responds" in gaictl_text


def test_worker_container_deployment_networks_secrets_and_doctor_check() -> None:
    """WP-10 T6 deployment contract: worker service, least-privilege DB role, Valkey env, PID 1, OpenBao RO token."""
    versions = _load_versions()
    assert "PYTHON_BASE_IMAGE" in versions

    compose = _load_compose()
    worker = compose["services"]["worker"]  # type: ignore[index]
    assert set(worker["networks"]) == {"core", "netbox"}
    assert not worker.get("ports")
    assert worker.get("init") is None, "C2: worker Python must run as PID 1 without tini/init"
    assert "mem_limit" in worker and "cpus" in worker and "healthcheck" in worker
    assert worker["build"]["dockerfile"] == "deploy/worker/Dockerfile"

    env = worker["environment"]
    assert "gai_worker:${GAI_WORKER_DB_PASSWORD:?run via gaictl}" in env["GAI_DATABASE_URL"]
    assert "GAI_DB_PASSWORD" not in str(env)
    assert env["GAI_TEMPORAL_ADDRESS"] == "temporal:7233"
    assert env["GAI_TEMPORAL_TASK_QUEUE"] == "gai-scripts"
    assert env["GAI_VALKEY_PASSWORD"] == "${VALKEY_PASSWORD:?run via gaictl}"
    assert "VALKEY_PASSWORD" not in env.get("GAI_VALKEY_HOST", "")
    assert env["GAI_SECRETS_BACKEND"] == "openbao"
    assert env["BAO_TOKEN_FILE"] == "/run/gai/bao-worker.token"
    # T11: jira-connection-check.py runs in the worker, so it needs the same host allowlist and CA
    # bundle as the API that validated the saved site URL.
    api_env = compose["services"]["api"]["environment"]  # type: ignore[index]
    for name in ("GAI_JIRA_ALLOWED_HOSTS", "GAI_JIRA_CA_BUNDLE"):
        assert env[name] == api_env[name] == f"${{{name}:-}}"
    vols = [str(v) for v in worker["volumes"]]
    assert any("/run/gai/bao-worker.token:/run/gai/bao-worker.token:ro" in v for v in vols)

    dockerfile = (ROOT / "deploy" / "worker" / "Dockerfile").read_text(encoding="utf-8")
    assert 'CMD ["python", "-m", "gai.worker.main"]' in dockerfile
    assert "USER gai" in dockerfile

    role_sql = (ROOT / "db" / "ensure_gai_worker_role.sql").read_text(encoding="utf-8")
    assert "CREATE ROLE gai_worker" in role_sql
    for flag in ("LOGIN", "NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOINHERIT", "NOBYPASSRLS"):
        assert flag in role_sql

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "GAI_WORKER_DB_PASSWORD" in lib_text
    assert "bao-worker.token" in lib_text

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "ensure_gai_worker_role.sql" in inst_text
    assert "GAI_WORKER_DB_PASSWORD" in inst_text
    assert "wait_healthy worker" in inst_text

    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "worker" in re.search(r"^SERVICES=\(([^)]+)\)", gaictl, re.M).group(1).split()  # type: ignore[union-attr]
    assert "worker_db_role_ok" in gaictl
    assert "Worker database account is least-privilege" in gaictl

    check_sh = (ROOT / "tools" / "qa" / "check.sh").read_text(encoding="utf-8")
    assert "ensure_gai_worker_role.sql" in check_sh
    assert "GAI_WORKER_DB_PASSWORD" in check_sh
    assert "tests/worker" in check_sh

    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "ensure_gai_worker_role.sql" in ci_yml
    assert "GAI_WORKER_DB_PASSWORD" in ci_yml


def test_external_integrations_openbao_policy_worker_allowlist_and_api_sse_network() -> None:
    """WP-10 T11 deployment contract: write-only OpenBao ACL, isolated events network for API SSE, and worker scripts."""
    compose = _load_compose()
    networks = compose["networks"]  # type: ignore[index]
    assert "events" in networks

    services = compose["services"]  # type: ignore[index]
    api_svc = services["api"]
    valkey_svc = services["valkey"]
    assert set(api_svc["networks"]) == {"core", "events"}
    assert set(valkey_svc["networks"]) == {"netbox", "events"}

    api_env = api_svc["environment"]
    assert api_env["BAO_API_WRITE_TOKEN_FILE"] == "/run/gai/bao-api-secret-write.token"
    assert api_env["GAI_VALKEY_HOST"] == "valkey"
    api_vols = [str(v) for v in api_svc["volumes"]]
    assert any("/run/gai/bao-api-secret-write.token:/run/gai/bao-api-secret-write.token:ro" in v for v in api_vols)

    hcl = (ROOT / "deploy" / "openbao" / "gai-api-secret-write.hcl").read_text(encoding="utf-8")
    assert 'secret/data/gai/creds/ticketing-*' in hcl
    assert '"create"' in hcl and '"update"' in hcl
    assert '"read"' not in hcl
    assert '"list"' not in hcl

    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert "api_bao_write_only_ok" in gaictl
    assert "bao-api-secret-write.token" in (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "bao-api-secret-write.token" in (ROOT / "install.sh").read_text(encoding="utf-8")


def test_ssh_host_key_deploy_wiring_and_docs() -> None:
    """SSH host-key folder, worker mount/env, gai.env.example, and how-to docs stay wired."""
    compose = _load_compose()
    worker = compose["services"]["worker"]  # type: ignore[index]
    env = worker["environment"]
    assert env["GAI_SSH_KNOWN_HOSTS"] == "${GAI_SSH_KNOWN_HOSTS:-/var/lib/gai-jobs/ssh/known_hosts}"
    assert env["GAI_SSH_HOST_KEY_MODE"] == "${GAI_SSH_HOST_KEY_MODE:-tofu}"
    vols = [str(v) for v in worker["volumes"]]
    assert any(
        "${GAI_JOBS:-/var/lib/gai-jobs}/ssh:/var/lib/gai-jobs/ssh" in v and not v.endswith(":ro")
        for v in vols
    ), vols

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "$GAI_JOBS/ssh" in inst_text
    assert 'chmod 2770 "$GAI_JOBS/ssh"' in inst_text or '2770' in inst_text

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "GAI_SSH_HOST_KEY_MODE" in lib_text
    assert "GAI_SSH_KNOWN_HOSTS" in lib_text

    env_ex = (ROOT / "gai.env.example").read_text(encoding="utf-8")
    assert "GAI_SSH_HOST_KEY_MODE=tofu" in env_ex
    assert "GAI_SSH_KNOWN_HOSTS=/var/lib/gai-jobs/ssh/known_hosts" in env_ex

    doc08 = (ROOT / "docs" / "how-to" / "08-operate-the-portal.md").read_text(encoding="utf-8")
    assert "Device SSH host keys" in doc08
    assert "show crypto key mypubkey rsa" in doc08
    assert "show ssh key" in doc08
    assert "ssh-key-forget" in doc08
    assert "ssh-keys" in doc08

    doc01 = (ROOT / "docs" / "how-to" / "01-deploy-gai-on-a-new-vm.md").read_text(encoding="utf-8")
    assert "GAI_SSH_HOST_KEY_MODE" in doc01
    assert "GAI_SSH_KNOWN_HOSTS" in doc01


def test_d8_worker_receives_gai_verify_tls_and_certs_mount_never_insecure() -> None:
    """D-8: worker passes GAI_VERIFY_TLS (default true), mounts certs ro (never /etc/gai/tls)."""
    compose = _load_compose()
    worker = compose["services"]["worker"]  # type: ignore[index]
    env = worker["environment"]
    assert env["GAI_VERIFY_TLS"] == "${GAI_VERIFY_TLS:-true}"

    vols = [str(v) for v in worker["volumes"]]
    assert any(
        "${GAI_JOBS_ETC:-/etc/gai-jobs}/certs:/etc/gai-jobs/certs:ro" in v
        for v in vols
    ), vols
    assert not any("/etc/gai/tls" in v for v in vols), "worker must never mount Caddy's /etc/gai/tls private key dir"

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert 'GAI_VERIFY_TLS="${GAI_VERIFY_TLS:-true}"' in lib_text
    assert 'echo "GAI_VERIFY_TLS=${GAI_VERIFY_TLS}"' in lib_text
    assert "$GAI_JOBS_ETC/certs" in lib_text

    inst_text = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "$GAI_JOBS_ETC/certs" in inst_text

    env_ex = (ROOT / "gai.env.example").read_text(encoding="utf-8")
    assert "GAI_VERIFY_TLS=true" in env_ex
    assert "/etc/gai-jobs/certs" in env_ex





