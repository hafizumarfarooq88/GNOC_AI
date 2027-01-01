"""AST guard forbidding direct vendor module imports in gai/netchange and gai/netstate (WP-22 T7)."""
from __future__ import annotations

import ast
import pathlib
from collections.abc import Iterable

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VENDOR_ISOLATED_DIRS = ("gai/netchange", "gai/netstate")


def _iter_py_files(root: pathlib.Path, dirs: Iterable[str] = VENDOR_ISOLATED_DIRS) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for rel_dir in dirs:
        base = root / rel_dir
        if base.is_dir():
            files.extend(
                sorted(p for p in base.rglob("*.py") if "__pycache__" not in p.parts)
            )
    return files


def _resolve_import_from(node: ast.ImportFrom, *, rel_posix: str) -> str | None:
    if node.level == 0:
        return node.module
    pkg_parts = rel_posix.split("/")[:-1]
    if node.level > len(pkg_parts):
        return node.module
    base = pkg_parts[: len(pkg_parts) - (node.level - 1)]
    if node.module:
        return ".".join([*base, node.module])
    return ".".join(base)


def _is_vendor_module(mod: str) -> bool:
    return mod == "gai.vendors" or mod.startswith("gai.vendors.")


def find_vendor_import_violations(
    paths: Iterable[pathlib.Path], *, root: pathlib.Path = ROOT
) -> list[str]:
    """Return violations where ``gai/netchange`` or ``gai/netstate`` imports ``gai.vendors``."""
    offenders: list[str] = []
    for path in paths:
        rel_posix = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_vendor_module(alias.name):
                        offenders.append(f"{rel_posix}:{node.lineno}: imports {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                resolved = _resolve_import_from(node, rel_posix=rel_posix)
                names = [alias.name for alias in node.names]
                if resolved and _is_vendor_module(resolved):
                    offenders.append(f"{rel_posix}:{node.lineno}: imports from {resolved!r}")
                elif resolved == "gai" and any(
                    n == "vendors" or n.startswith("vendors.") for n in names
                ):
                    offenders.append(
                        f"{rel_posix}:{node.lineno}: imports vendor package via 'from gai import vendors'"
                    )
            elif (
                isinstance(node, ast.Call)
                and (
                    (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
                    or (isinstance(node.func, ast.Name) and node.func.id in ("import_module", "__import__"))
                )
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and _is_vendor_module(node.args[0].value)
            ):
                offenders.append(
                    f"{rel_posix}:{node.lineno}: dynamically imports {node.args[0].value!r}"
                )
    return offenders


def test_netchange_and_netstate_never_import_vendors() -> None:
    files = _iter_py_files(ROOT)
    assert files, "Expected files under gai/netchange and gai/netstate"
    violations = find_vendor_import_violations(files, root=ROOT)
    assert not violations, "Direct vendor imports outside gai/vendors:\n" + "\n".join(violations)


@pytest.mark.parametrize(
    ("rel_path", "snippet"),
    [
        ("gai/netchange/bad_vendor_import.py", "import gai.vendors\n"),
        ("gai/netchange/bad_vendor_ios.py", "import gai.vendors.ios\n"),
        ("gai/netchange/bad_vendor_from.py", "from gai.vendors.ios import parse\n"),
        ("gai/netchange/bad_vendor_gai.py", "from gai import vendors\n"),
        ("gai/netchange/bad_vendor_rel.py", "from ..vendors.ios import parse\n"),
        ("gai/netchange/bad_vendor_dyn.py", "import importlib\nimportlib.import_module('gai.vendors.nxos')\n"),
        ("gai/netstate/bad_vendor_import.py", "from gai.vendors import get_vendor\n"),
    ],
)
def test_planted_vendor_import_fails(
    tmp_path: pathlib.Path, rel_path: str, snippet: str
) -> None:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snippet, encoding="utf-8")
    hits = find_vendor_import_violations([target], root=tmp_path)
    assert hits, f"Expected AST guard violation for {rel_path}: {snippet!r}"
