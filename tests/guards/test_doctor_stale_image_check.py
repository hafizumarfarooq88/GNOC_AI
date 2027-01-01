"""T12 lab gate D-11: doctor's stale-image check must not fail a container that runs the current
content after a same-content rebuild (Docker 29 containerd store), and must still catch a container
whose image was really replaced. Runs bin/gaictl's container_image_current with a fake docker."""
from __future__ import annotations

import os
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GAICTL = (ROOT / "bin" / "gaictl").read_text(encoding="utf-8")
FUNC = re.search(r"^container_image_current\(\) \{.*?^\}\n", GAICTL, re.S | re.M)

FAKE_DOCKER = r"""#!/usr/bin/env bash
# Fake docker: answers from env vars. IMAGE_EXISTS=1 means the recorded image ID still exists.
args="$*"
case "$args" in
  *"{{.Image}}"*) echo "sha256:index-old" ;;
  "image inspect sha256:index-old"*) [[ "$IMAGE_EXISTS" == 1 ]] || exit 1 ;;
  *"{{.Config.Image}}"*) echo "gai-worker:local" ;;
  *"{{.Digest}}"*) echo "$RUN_MANIFEST" ;;
  *"{{.OS}}/{{.Architecture}}"*) [[ -n "$RUN_MANIFEST" ]] && echo "linux/amd64" ;;
  "image inspect --platform linux/amd64 -f {{.Id}} gai-worker:local") echo "$CURRENT_MANIFEST" ;;
  *) echo "unexpected: $args" >&2; exit 2 ;;
esac
"""


def _run(tmp_path: pathlib.Path, *, exists: str, running: str, current: str) -> int:
    assert FUNC, "container_image_current() not found in bin/gaictl"
    fake = tmp_path / "docker"
    fake.write_text(FAKE_DOCKER, encoding="utf-8")
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "IMAGE_EXISTS": exists,
           "RUN_MANIFEST": running, "CURRENT_MANIFEST": current}
    script = FUNC.group(0) + '\ncontainer_image_current gai-worker-1\n'
    return subprocess.run(["bash", "-c", script], env=env, check=False).returncode


@pytest.mark.parametrize(
    ("exists", "running", "current", "expected"),
    [
        ("1", "", "", 0),                              # recorded image still installed
        ("0", "sha256:m-88d6", "sha256:m-88d6", 0),    # same-content rebuild (D-11): current
        ("0", "sha256:m-old", "sha256:m-new", 1),      # really replaced: stale
        ("0", "", "sha256:m-new", 1),                  # no manifest recorded: stale
    ],
)
def test_container_image_current(tmp_path: pathlib.Path, exists: str, running: str, current: str,
                                 expected: int) -> None:
    assert (_run(tmp_path, exists=exists, running=running, current=current) == 0) == (expected == 0)
