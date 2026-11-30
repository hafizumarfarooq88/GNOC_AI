"""Guards enforcing WP-10 T8 backup/restore compose isolation and image pinning (C7, G18)."""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess

import pytest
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


def test_postgres_dockerfile_and_base_compose_preserve_volume_and_pin_tools_c7(tmp_path: pathlib.Path) -> None:
    """C7: gai-postgres:local upgrades cleanly keeping pgvector PG16 major version and postgres-data volume."""
    pg_df = (ROOT / "deploy" / "postgres" / "Dockerfile").read_text(encoding="utf-8")
    assert "pgbackrest=2.60.1-1.pgdg12+1" in pg_df
    assert "curl | sh" not in pg_df and "curl|sh" not in pg_df
    assert "pgvector/pgvector:0.8.7-pg16-bookworm" in pg_df

    tools_df = (ROOT / "deploy" / "tools" / "Dockerfile").read_text(encoding="utf-8")
    assert "age=1.1.1-1+b3" in tools_df

    for rel in ("install.sh", "bin/gaictl", "deploy/lib.sh", "deploy/versions.env", "docs/operations.md", "docs/how-to/08-operate-the-portal.md"):
        assert "alpine:3.22" not in (ROOT / rel).read_text(encoding="utf-8"), f"{rel} still references alpine:3.22"

    base = yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    pg_svc = base["services"]["postgres"]
    assert pg_svc["image"] == "gai-postgres:local"
    assert any(str(v).startswith("postgres-data:/var/lib/postgresql/data") for v in pg_svc["volumes"])


def test_restore_compose_override_is_completely_isolated_from_host_stack(tmp_path: pathlib.Path) -> None:
    """G18 isolation: gai-restore renames networks, removes ports, drops host paths, uses gai-restore-* images."""
    base = yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))
    base_net_names = {
        str(cfg.get("name", k))
        for k, cfg in (base.get("networks") or {}).items()
    }
    base_gai_images = {
        str(cfg["image"])
        for cfg in (base.get("services") or {}).values()
        if str(cfg.get("image", "")).startswith("gai-")
    }
    assert "gai-postgres:local" in base_gai_images

    restore_script = (ROOT / "tools" / "qa" / "ci-restore-test.sh").read_text(encoding="utf-8")
    assert 'COMPOSE_PROJECT_NAME:-}" == "gai"' in restore_script or 'COMPOSE_PROJECT_NAME}" == "gai"' in restore_script
    assert "-p gai-restore" in restore_script

    refusal = subprocess.run(
        ["bash", str(ROOT / "tools" / "qa" / "ci-restore-test.sh")],
        env={**os.environ, "COMPOSE_PROJECT_NAME": "gai"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert refusal.returncode != 0
    assert "gai" in (refusal.stderr + refusal.stdout).lower()

    if shutil.which("docker") is None:
        pytest.skip("docker CLI not installed to evaluate merged restore compose config")

    versions = _load_versions()
    dummy_env = {**os.environ, **versions}
    for var in re.findall(
        r"\$\{([A-Z0-9_]+):\?",
        (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"),
    ):
        dummy_env[var] = "restore-dummy"
    dummy_env["RESTORE_RUN_DIR"] = str(tmp_path)

    res = subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "gai-restore",
            "-f",
            str(ROOT / "deploy" / "compose" / "docker-compose.yml"),
            "-f",
            str(ROOT / "deploy" / "compose" / "docker-compose.restore-test.yml"),
            "config",
        ],
        env=dummy_env,
        capture_output=True,
        text=True,
        check=True,
    )
    merged = yaml.safe_load(res.stdout)
    for net_key, net_cfg in (merged.get("networks") or {}).items():
        merged_name = str(net_cfg.get("name", net_key))
        assert merged_name not in base_net_names, f"Network {net_key} keeps host name {merged_name}"

    for svc_name, svc_cfg in (merged.get("services") or {}).items():
        assert svc_cfg.get("image") not in base_gai_images, (
            f"Restore test service {svc_name} reuses lab image name {svc_cfg.get('image')}"
        )
        assert not svc_cfg.get("ports"), f"Restore test service {svc_name} publishes host ports: {svc_cfg.get('ports')}"
        for vol in svc_cfg.get("volumes") or []:
            src = str(vol.get("source") if isinstance(vol, dict) else str(vol).split(":")[0])
            for forbidden_prefix in ("/run/gai", "/opt/gai", "/etc/gai", "/var/lib/gai"):
                assert not src.startswith(forbidden_prefix), (
                    f"Restore test service {svc_name} mounts forbidden host path {src}"
                )


def test_pgbackrest_pin_resolves_from_the_permanent_pgdg_archive() -> None:
    """The exact pgBackRest pin must keep building after PGDG drops it from its main suite (QA PR #22)."""
    dockerfile = (ROOT / "deploy" / "postgres" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"pgbackrest=\d+\.\d+(\.\d+)?-\S+", dockerfile), "pgbackrest must be pinned to an exact version"
    assert "https://apt-archive.postgresql.org/pub/repos/apt bookworm-pgdg-archive main" in dockerfile
    assert "signed-by=/usr/local/share/keyrings/postgres.gpg.asc" in dockerfile
    # The archive is HTTPS-only: ca-certificates must be installed before the archive list is added,
    # or apt silently ignores the source.
    assert dockerfile.index("ca-certificates") < dockerfile.index("apt-archive.postgresql.org")
