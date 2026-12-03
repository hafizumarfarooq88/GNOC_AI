"""The API image and the Temporal workflow sandbox must not import the SSH driver stack.

The API image ships without Netmiko, Paramiko and PyYAML, and the workflow sandbox refuses
``requests``/``urllib3``. WP-20 T9 broke both (the API container stayed unhealthy and the worker
failed "validating workflow ScriptRun") because package ``__init__`` files imported everything.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

_BLOCKER = textwrap.dedent(
    """
    import sys

    BLOCKED = {blocked!r}

    class _Block:
        def find_spec(self, name, path=None, target=None):
            if name.split(".")[0] in BLOCKED:
                raise ImportError(f"{{name}} is not installed in this image")
            return None

    sys.meta_path.insert(0, _Block())
    """
)


def _run(code: str, *, cwd: Path = REPO_ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_api_app_imports_without_ssh_stack(tmp_path: Path) -> None:
    """Like deploy/api/Dockerfile: only ``gai/`` is copied (no fwexpert/), no SSH stack installed."""
    shutil.copytree(REPO_ROOT / "gai", tmp_path / "gai", ignore=shutil.ignore_patterns("__pycache__"))
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(tmp_path)
    blocked = {"netmiko", "paramiko", "yaml", "fwexpert"}
    code = _BLOCKER.format(blocked=blocked) + "import gai.api.app\nprint('ok')\n"
    result = _run(code, cwd=tmp_path, env=env)
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("ok")


def test_workflows_pass_temporal_sandbox_validation() -> None:
    """Same check the worker runs at start-up ("Failed validating workflow ScriptRun")."""
    code = textwrap.dedent(
        """
        import asyncio
        from temporalio import workflow
        from temporalio.worker.workflow_sandbox import SandboxedWorkflowRunner
        import gai.worker.workflows as wf

        async def main():
            runner = SandboxedWorkflowRunner()
            names = []
            for obj in vars(wf).values():
                defn = workflow._Definition.from_class(obj) if isinstance(obj, type) else None
                if defn is not None:
                    runner.prepare_workflow(defn)
                    names.append(defn.name)
            print(",".join(sorted(names)))

        asyncio.run(main())
        """
    )
    result = _run(code)
    assert result.returncode == 0, result.stderr[-3000:]
    validated = set(result.stdout.strip().split(","))
    assert {"ScriptRun", "BackupJob"} <= validated, validated


def test_lazy_package_exports_still_resolve() -> None:
    import gai.backups
    import gai.drivers
    import gai.fmc

    for name in gai.drivers.__all__:
        assert getattr(gai.drivers, name) is not None, name
    for name in gai.backups.__all__:
        assert getattr(gai.backups, name) is not None, name
    for name in gai.fmc.__all__:
        assert getattr(gai.fmc, name) is not None, name
