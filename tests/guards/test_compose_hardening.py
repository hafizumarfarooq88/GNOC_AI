"""QA-H-8 / QA-H-9: container hardening in the platform compose file must not regress."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "deploy/compose/docker-compose.yml").read_text())
SERVICES = COMPOSE["services"]


def test_gai_images_drop_all_capabilities_and_privilege_gain() -> None:
    for name in ("api", "worker", "gai-recorder"):
        svc = SERVICES[name]
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert svc.get("cap_drop") == ["ALL"], name
        assert not svc.get("cap_add"), name
        assert not svc.get("privileged"), name


def test_core_services_block_privilege_gain() -> None:
    for name in ("openbao", "postgres", "valkey", "caddy", "keycloak", "opa"):
        assert "no-new-privileges:true" in SERVICES[name].get("security_opt", []), name


def test_no_service_is_privileged_or_mounts_the_docker_socket() -> None:
    for name, svc in SERVICES.items():
        assert not svc.get("privileged"), name
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol), f"{name} mounts the Docker socket"


def test_valkey_password_is_not_on_a_command_line() -> None:
    svc = SERVICES["valkey"]
    command = " ".join(svc["command"]) if isinstance(svc["command"], list) else svc["command"]
    assert "--requirepass" not in command
    assert "-a " not in " ".join(svc["healthcheck"]["test"])
