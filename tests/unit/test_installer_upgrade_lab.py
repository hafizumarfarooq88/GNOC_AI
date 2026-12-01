"""Lab upgrade failures of 2026-12-01 (installer bugs found on the lab VM, fixed by Claude).

1. After a reboot, Docker restarted containers before GAI re-rendered /run/gai and created empty
   directories where single files are bind-mounted; the upgrade then stopped with "Is a directory".
2. `compose pull --ignore-buildable` tried to pull gai-worker:local for gai-recorder, which reuses the
   worker image without a build section, so the upgrade stopped with "pull access denied".
"""
from __future__ import annotations

import pathlib
import re
import subprocess

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _compose() -> dict:
    return yaml.safe_load((ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8"))


def test_every_locally_built_image_is_built_or_never_pulled() -> None:
    services = _compose()["services"]
    for name, svc in services.items():
        image = str(svc.get("image", ""))
        if image.endswith(":local"):
            assert "build" in svc or svc.get("pull_policy") == "never", (
                f"{name} uses {image}, which is on no registry: give it a build section or "
                "pull_policy: never, or `compose pull` fails the upgrade"
            )


def test_every_single_file_mount_from_run_gai_is_cleared_when_docker_made_it_a_directory() -> None:
    compose_text = (ROOT / "deploy" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    mounted = set(re.findall(r"- /run/gai/([A-Za-z0-9._-]+\.[A-Za-z0-9]+):", compose_text))
    lib = (ROOT / "deploy" / "lib.sh").read_text(encoding="utf-8")
    listed = re.search(r"GAI_RUN_MOUNTED_FILES=\(([^)]*)\)", lib)
    assert listed is not None
    assert mounted <= set(listed.group(1).split()), mounted - set(listed.group(1).split())


def test_clear_docker_made_dirs_removes_only_empty_directories(tmp_path: pathlib.Path) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "tls-mode.caddy").mkdir()  # what Docker leaves behind
    (run / "portal-config.json").mkdir()
    (run / "portal-config.json" / "keep").write_text("x", encoding="utf-8")  # not empty: never removed
    (run / "alertmanager.yml").write_text("route: {}\n", encoding="utf-8")  # a real file stays
    res = subprocess.run(
        ["bash", "-c", f'source "{ROOT}/deploy/lib.sh"; clear_docker_made_dirs "{run}"'],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert not (run / "tls-mode.caddy").exists()
    assert (run / "portal-config.json" / "keep").is_file()
    assert (run / "alertmanager.yml").read_text(encoding="utf-8") == "route: {}\n"
    assert "tls-mode.caddy" in res.stderr
