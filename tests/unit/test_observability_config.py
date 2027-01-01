"""Offline configuration tests for WP-10 T5 Observability & C1-C6."""
from __future__ import annotations

import json
import pathlib
import re
import subprocess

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


def test_observability_images_pinned_and_resources_bounded() -> None:
    versions = _load_versions()
    required = [
        "PROMETHEUS_IMAGE",
        "ALERTMANAGER_IMAGE",
        "GRAFANA_IMAGE",
        "LOKI_IMAGE",
        "ALLOY_IMAGE",
        "BLACKBOX_EXPORTER_IMAGE",
    ]
    for key in required:
        assert key in versions, f"{key} missing from deploy/versions.env"
        val = versions[key]
        assert ":" in val and not val.endswith(":latest"), f"{key} must use an explicit version tag"

    compose = _load_compose()
    services = compose["services"]  # type: ignore[index]
    for svc in ("prometheus", "alertmanager", "loki", "alloy", "grafana", "blackbox-exporter"):
        cfg = services[svc]
        assert not cfg.get("ports"), f"{svc} must not expose host ports"
        assert "mem_limit" in cfg and "cpus" in cfg, f"{svc} missing resource limits"
        assert "healthcheck" in cfg, f"{svc} missing healthcheck"


def test_no_docker_socket_mounted_and_every_service_has_logging_anchor() -> None:
    """C1: Never mount docker.sock; every non-profiled service writes json-file logs with compose service label."""
    compose_text = (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "docker.sock" not in compose_text, "C1 forbids mounting docker.sock anywhere"

    compose = yaml.safe_load(compose_text)
    services = compose["services"]  # type: ignore[index]
    for name, svc in services.items():
        if svc.get("profiles"):
            continue
        logging_cfg = svc.get("logging") or {}
        assert logging_cfg.get("driver") == "json-file", f"{name} must use json-file logging driver"
        opts = logging_cfg.get("options") or {}
        assert "com.docker.compose.service" in str(opts.get("labels", "")), (
            f"{name} logging options must preserve com.docker.compose.service label"
        )


def test_every_non_profiled_compose_service_watched_by_gai_service_down() -> None:
    """C2: Every long-running compose service is covered in prometheus.yml (scrape or blackbox) or netbox-worker probe."""
    compose = _load_compose()
    services = compose["services"]  # type: ignore[index]
    prom = yaml.safe_load((ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))

    # Collect all targets/instances referenced by prometheus.yml scrape_configs.
    referenced_hosts: set[str] = set()
    for job in prom["scrape_configs"]:
        for sc in job.get("static_configs", []):
            for tgt in sc.get("targets", []):
                host = str(tgt).split("://")[-1].split("/", 1)[0].split(":", 1)[0]
                referenced_hosts.add(host)

    # Services watched indirectly (explicitly verified):
    # - netbox-worker has no HTTP/TCP port; covered by gai_netbox_rq_workers (Valkey rq:workers) in gai-worker.
    indirectly_watched = {"netbox-worker"}
    worker_py = (ROOT / "gai" / "worker" / "metrics.py").read_text(encoding="utf-8")
    assert "gai_netbox_rq_workers" in worker_py
    alerts_txt = (ROOT / "deploy" / "prometheus" / "alerts.yml").read_text(encoding="utf-8")
    assert "gai_netbox_rq_workers == 0" in alerts_txt

    for name, svc in services.items():
        if svc.get("profiles"):
            continue
        if name in indirectly_watched:
            continue
        lookup = "localhost" if name == "prometheus" else name
        assert lookup in referenced_hosts or name in referenced_hosts, (
            f"Compose service {name!r} has no scrape job or blackbox target in deploy/prometheus/prometheus.yml"
        )


def test_grafana_oidc_hardened_env_and_strict_role_mapping() -> None:
    """C5: Verify Grafana disables login form/basic auth/analytics/explore-for-viewers and enforces strict OIDC."""
    compose = _load_compose()
    grafana = compose["services"]["grafana"]  # type: ignore[index]
    env = grafana["environment"]

    expected = {
        "GF_AUTH_DISABLE_LOGIN_FORM": "true",
        "GF_AUTH_BASIC_ENABLED": "false",
        "GF_ANALYTICS_REPORTING_ENABLED": "false",
        "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
        "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES": "false",
        "GF_NEWS_NEWS_FEED_ENABLED": "false",
        "GF_SECURITY_COOKIE_SECURE": "true",
        "GF_SECURITY_DISABLE_GRAVATAR": "true",
        "GF_SERVER_ROOT_URL": "https://${GAI_GRAFANA_HOST:-grafana.gai.internal}/",
        "GF_SNAPSHOTS_EXTERNAL_ENABLED": "false",
        "GF_USERS_VIEWERS_CAN_EDIT": "false",
        "GF_USERS_ALLOW_SIGN_UP": "false",
        "GF_AUTH_GENERIC_OAUTH_ENABLED": "true",
        "GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT": "true",
        "GF_AUTH_GENERIC_OAUTH_ALLOW_ASSIGN_GRAFANA_ADMIN": "false",
    }
    for k, v in expected.items():
        assert str(env.get(k)).lower() == v.lower(), f"Grafana env {k}={env.get(k)!r} != {v!r}"

    role_expr = str(env["GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH"])
    assert "gai-admin" in role_expr and "'Admin'" in role_expr
    assert "gai-auditor" in role_expr and "'Viewer'" in role_expr

    lib_text = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    assert "GRAFANA_ADMIN_PASSWORD" in lib_text
    assert "KEYCLOAK_GRAFANA_CLIENT_SECRET" in lib_text
    realm = json.loads((ROOT / "deploy" / "keycloak" / "gai-realm.json").read_text(encoding="utf-8"))
    client_ids = {c["clientId"] for c in realm["clients"]}
    assert "gai-grafana" in client_ids


def test_caddy_blocks_metrics_and_internal_ports_and_hardens_grafana_site() -> None:
    """C6: Caddy routes Grafana securely, blocks /metrics, and never proxies Prometheus/Loki/Alertmanager/:9101/:9102."""
    caddyfile = (ROOT / "deploy" / "caddy" / "Caddyfile").read_text(encoding="utf-8")
    assert "{$GAI_GRAFANA_HOST}" in caddyfile
    assert "reverse_proxy grafana:3000" in caddyfile
    assert "respond @blocked_metrics 404" in caddyfile

    for forbidden in (":9101", ":9102", "prometheus:", "loki:", "alertmanager:", "alloy:", "blackbox-exporter:"):
        assert forbidden not in caddyfile, f"Caddyfile must never expose {forbidden}"

    # Verify the first CSP in Caddyfile remains the portal CSP (so T4's portalCspFromCaddyfile stays valid).
    first_csp = re.search(r'Content-Security-Policy "([^"]+)"', caddyfile)
    assert first_csp is not None
    assert "default-src 'self'" in first_csp.group(1)

    # Extract Grafana block and verify frame-ancestors 'none' + X-Frame-Options DENY + common headers.
    graf_idx = caddyfile.index("{$GAI_GRAFANA_HOST}")
    graf_block = caddyfile[graf_idx:]
    assert "import gai_common_headers" in graf_block
    assert "frame-ancestors 'none'" in graf_block or 'X-Frame-Options "DENY"' in graf_block


def test_alloy_pipeline_collects_json_file_logs_and_masks_sensitive_lines() -> None:
    alloy_cfg = (ROOT / "deploy" / "alloy" / "config.alloy").read_text(encoding="utf-8")
    assert "docker.sock" not in alloy_cfg
    assert "local.file_match" in alloy_cfg
    assert "/var/lib/docker/containers/*/*-json.log" in alloy_cfg
    assert "loki.source.file" in alloy_cfg
    assert "com.docker.compose.service" in alloy_cfg
    assert "stage.output" in alloy_cfg
    assert "stage.drop" in alloy_cfg
    assert "PREVIEW" in alloy_cfg
    assert "Authorization" in alloy_cfg
    assert "Cookie" in alloy_cfg


def test_grafana_dashboards_valid_json_and_datasource_uids() -> None:
    ds_doc = yaml.safe_load(
        (ROOT / "deploy" / "grafana" / "provisioning" / "datasources" / "datasources.yml").read_text(encoding="utf-8")
    )
    uids = {d["uid"] for d in ds_doc["datasources"]}
    assert {"gai-prometheus", "gai-loki", "gai-alertmanager"} <= uids

    dash_dir = ROOT / "deploy" / "grafana" / "dashboards"
    expected_files = {"gai-platform-overview.json", "gai-worker-jobs.json", "gai-logs-explorer.json"}
    assert {p.name for p in dash_dir.glob("*.json")} == expected_files
    for name in expected_files:
        doc = json.loads((dash_dir / name).read_text(encoding="utf-8"))
        assert doc.get("title")
        assert len(doc.get("panels", [])) >= 3


def test_alertmanager_render_with_and_without_smtp_and_group_wait(tmp_path: pathlib.Path) -> None:
    """C2: render_alertmanager_config renders group_wait: 10s, handles missing SMTP cleanly, and injects SMTP when set."""
    run_no_smtp = tmp_path / "run_none"
    run_no_smtp.mkdir()
    res1 = subprocess.run(
        [
            "bash",
            "-lc",
            f'source "{ROOT}/deploy/lib.sh"; GAI_SMTP_HOST="" render_alertmanager_config "{run_no_smtp}"',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res1.returncode == 0
    cfg1 = yaml.safe_load((run_no_smtp / "alertmanager.yml").read_text(encoding="utf-8"))
    assert cfg1["route"]["group_wait"] == "10s"
    assert cfg1["route"]["receiver"] == "gai-local"

    run_with_smtp = tmp_path / "run_smtp"
    run_with_smtp.mkdir()
    subprocess.run(
        [
            "bash",
            "-lc",
            f'source "{ROOT}/deploy/lib.sh"; '
            'GAI_SMTP_HOST=smtp.example.com GAI_SMTP_PORT=587 '
            'GAI_SMTP_FROM=alerts@example.com GAI_SMTP_TO=noc@example.com '
            f'render_alertmanager_config "{run_with_smtp}"',
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    cfg2 = yaml.safe_load((run_with_smtp / "alertmanager.yml").read_text(encoding="utf-8"))
    assert cfg2["route"]["group_wait"] == "10s"
    assert cfg2["route"]["receiver"] == "gai-email"
    assert cfg2["receivers"][0]["email_configs"][0]["to"] == "noc@example.com"


def test_install_sh_and_systemd_audit_timer_ensure_fresh_install_metrics() -> None:
    """C4: audit-chain verify runs daily (<=24h) and is invoked by install.sh on install and --upgrade."""
    timer = (ROOT / "deploy" / "systemd" / "gai-audit-chain-verify.timer").read_text(encoding="utf-8")
    assert "OnCalendar=*-*-* 03:15:00" in timer

    inst = (ROOT / "install.sh").read_text(encoding="utf-8")
    assert "gai-audit-chain-verify.service" in inst
    # Verify both install and upgrade branches invoke setup_automation (which starts gai-audit-chain-verify.service).
    assert inst.count("setup_automation") >= 3  # definition + install + upgrade
    assert "metrics" in (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8") or "metrics" in inst


def test_gaictl_includes_observability_services_and_four_doctor_checks() -> None:
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    services_match = re.search(r"^SERVICES=\(([^)]+)\)", gaictl, re.M)
    assert services_match is not None
    services = set(services_match.group(1).split())
    for svc in ("prometheus", "alertmanager", "loki", "alloy", "grafana", "blackbox-exporter"):
        assert svc in services, f"{svc} missing from gaictl SERVICES"

    for fn in ("prometheus_ready_ok", "prometheus_targets_up_ok", "loki_ready_ok", "grafana_https_ok"):
        assert fn in gaictl


def test_prometheus_alerts_and_test_rules_cover_all_seven_alerts_and_t8_absence() -> None:
    alerts = yaml.safe_load((ROOT / "deploy" / "prometheus" / "alerts.yml").read_text(encoding="utf-8"))
    rule_names = {
        rule["alert"]
        for group in alerts["groups"]
        for rule in group["rules"]
        if "alert" in rule
    }
    assert rule_names == {
        "GaiServiceDown",
        "GaiApiHighErrorRate",
        "GaiWorkerJobFailed",
        "GaiAuditChainBroken",
        "GaiBackupStale",
        "GaiCertificateExpiringSoon",
        "GaiWalArchivingBroken",
        "GaiFmcBackupStale",
    }

    tests_doc = yaml.safe_load((ROOT / "deploy" / "prometheus" / "alerts_test.yml").read_text(encoding="utf-8"))
    tested_alerts = {
        exp["alertname"]
        for test in tests_doc["tests"]
        for exp in test.get("alert_rule_test", [])
        if "alertname" in exp
    }
    assert tested_alerts == rule_names

    ops_doc = (ROOT / "docs" / "how-to" / "08-operate-the-portal.md").read_text(encoding="utf-8")
    assert "What this does not catch" in ops_doc
    assert "reset-admin-password" in ops_doc
    assert "GaiWalArchivingBroken" in ops_doc
    assert "GaiFmcBackupStale" in ops_doc


def test_prometheus_accepts_no_pushed_samples_and_scrapes_textfiles() -> None:
    """QA PR #20 F2: a remote-write receiver lets any core-network container forge
    gai_audit_chain_verify_ok=1 and silence the tamper alert. Prometheus must pull only."""
    compose_txt = (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "remote-write-receiver" not in compose_txt
    assert "remote_write" not in (ROOT / "deploy" / "alloy" / "config.alloy").read_text(encoding="utf-8")

    prom = yaml.safe_load((ROOT / "deploy" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    jobs = {job["job_name"]: job for job in prom["scrape_configs"]}
    textfiles = jobs["gai-textfiles"]
    assert textfiles["metrics_path"] == "/api/v0/component/prometheus.exporter.unix.gai_textfiles/metrics"
    assert textfiles["static_configs"][0]["targets"] == ["alloy:12345"]


def test_alloy_drop_rule_matches_real_preview_lines() -> None:
    """QA PR #20 F4: the drop rule must match the line shape jira-connection-check.py emits."""
    alloy_cfg = (ROOT / "deploy" / "alloy" / "config.alloy").read_text(encoding="utf-8")
    m = re.search(r'stage\.drop \{.*?expression\s*=\s*"((?:[^"\\]|\\.)*)"', alloy_cfg, re.S)
    assert m is not None
    pattern = re.compile(m.group(1).encode().decode("unicode_escape"))
    assert pattern.search('PREVIEW {"rows": [{"value": "x"}]}')
    assert pattern.search('    | PREVIEW {"rows": []}')
    assert not pattern.search("STEP {\"id\": \"auth\"}")
    assert not pattern.search("Rendering previews for dashboard")


def test_d9_worker_mounts_metrics_and_installer_uses_group_writable_mode() -> None:
    """D-9: worker mounts $GAI_JOBS/metrics rw and installer/lib/gaictl set 2775 root:$GAI_JOBS_GROUP."""
    compose = _load_compose()
    worker_vols = [str(v) for v in compose["services"]["worker"]["volumes"]]  # type: ignore[index]
    assert any(
        "${GAI_JOBS:-/var/lib/gai-jobs}/metrics:/var/lib/gai-jobs/metrics" in v
        and not v.endswith(":ro")
        for v in worker_vols
    ), worker_vols

    inst = (ROOT / "install.sh").read_text(encoding="utf-8")
    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    gaictl = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
    assert 'install -d -m 2775 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"' in inst
    assert '755 -o root -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"' not in inst
    assert 'install -d -m 2775 "$GAI_JOBS/metrics"' in lib
    assert 'install -d -m 2775 "$metrics_dir"' in lib
    assert 'install -d -m 2775 -g "$GAI_JOBS_GROUP" "$GAI_JOBS/metrics"' in gaictl

