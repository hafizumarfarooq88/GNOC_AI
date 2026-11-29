"""Guard ensuring code outside gai/ticketing/<provider>/ uses only the provider registry."""
from __future__ import annotations

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
PROVIDER_NAMES = {"jira_cloud"}


def _imported_modules(path: pathlib.Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.lineno, node.module))
    return found


def test_code_outside_provider_and_scripts_uses_registry_only() -> None:
    """Nothing in gai/ (outside gai/ticketing/) or other packages imports provider submodules directly."""
    offenders: list[str] = []
    gai_dir = ROOT / "gai"
    for path in sorted(gai_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        # Provider packages and gai/ticketing/__init__.py registration hook may touch provider modules.
        if len(rel.parts) >= 3 and rel.parts[0] == "gai" and rel.parts[1] == "ticketing":
            if rel.name == "__init__.py" or rel.parts[2] in PROVIDER_NAMES:
                continue
        for lineno, mod in _imported_modules(path):
            for pname in PROVIDER_NAMES:
                prefix = f"gai.ticketing.{pname}"
                if mod == prefix or mod.startswith(prefix + "."):
                    offenders.append(f"{rel}:{lineno}: imports {mod} directly (use gai.ticketing.base)")
    assert not offenders, "Direct ticketing provider imports outside registry:\n" + "\n".join(offenders)
