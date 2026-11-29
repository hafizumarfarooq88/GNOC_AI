"""Guard enforcing API secret-isolation and write-only secret_sink guarantees."""
from __future__ import annotations

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]


def _imports(path: pathlib.Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    mods: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.append((node.lineno, a.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.append((node.lineno, node.module))
    return mods


def test_api_never_imports_gai_secrets_or_drivers_and_secret_sink_is_write_only() -> None:
    """gai/api imports no credentials/drivers (only secret_sink), and secret_sink has no read/list calls."""
    offenders: list[str] = []
    forbidden_prefixes = ("gai.secrets", "gai.asa", "gai.fmc", "gai.ftd", "netmiko", "paramiko")
    api_dir = ROOT / "gai" / "api"
    for path in sorted(api_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        for lineno, mod in _imports(path):
            if any(mod == p or mod.startswith(p + ".") for p in forbidden_prefixes):
                offenders.append(f"{rel}:{lineno}: imports forbidden module {mod}")

    sink_path = ROOT / "gai" / "integrations" / "secret_sink.py"
    if sink_path.is_file():
        src = sink_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(sink_path))
        for _lineno, mod in _imports(sink_path):
            if mod == "gai.secrets" or mod.startswith("gai.secrets."):
                # Only validate_ref is permitted; never OpenBaoProvider or get().
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom) and node.module == "gai.secrets":
                        names = {a.name for a in node.names}
                        if not names <= {"SecretError", "validate_ref"}:
                            offenders.append(f"secret_sink.py:{node.lineno}: forbidden gai.secrets import {names}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"get", "head", "options", "list"} and isinstance(
                    node.func.value, ast.Name
                ) and node.func.value.id in {"requests", "httpx", "session"}:
                    offenders.append(f"secret_sink.py:{node.lineno}: HTTP {node.func.attr} forbidden")
            if isinstance(node, ast.FunctionDef) and node.name in {"get", "read", "list", "fetch"}:
                offenders.append(f"secret_sink.py:{node.lineno}: read/list method {node.name} forbidden")

    assert not offenders, "Secret sink boundary violations:\n" + "\n".join(offenders)
