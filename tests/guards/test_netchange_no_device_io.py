"""AST and dependency-isolation guards for WP-22 packages (rules G-1, G-2, G-10)."""
from __future__ import annotations

import ast
import pathlib
import re
from collections.abc import Iterable

import pytest
from test_repo_guards import find_llm_import_violations

ROOT = pathlib.Path(__file__).resolve().parents[2]
NEW_PACKAGES = ("gai/netstate", "gai/netchange", "gai/vendors", "gai/plans")
REFRESH_REL_PATH = "gai/netstate/refresh.py"

# AUDIT-T4-5: every way to open a device session, not only Netmiko and Paramiko.
FORBIDDEN_IO_LIBS = ("netmiko", "paramiko", "socket", "telnetlib", "asyncssh", "scrapli", "pexpect", "ncclient")
FORBIDDEN_API_DEPS = frozenset({"openpyxl", "defusedxml", "textfsm", "ntc-templates"})
_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.-]+)")


def _iter_package_py_files(root: pathlib.Path, dirs: Iterable[str] = NEW_PACKAGES) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for rel_dir in dirs:
        base = root / rel_dir
        if base.is_dir():
            files.extend(
                sorted(p for p in base.rglob("*.py") if "__pycache__" not in p.parts)
            )
    return files


def _resolve_import_from_module(node: ast.ImportFrom, *, rel_posix: str) -> str | None:
    if node.level == 0:
        return node.module
    pkg_parts = rel_posix.split("/")[:-1]
    if node.level > len(pkg_parts):
        return node.module
    base = pkg_parts[: len(pkg_parts) - (node.level - 1)]
    if node.module:
        return ".".join([*base, node.module])
    return ".".join(base)


def _is_forbidden_io_module(
    mod: str,
    *,
    rel_posix: str,
    imported_names: Iterable[str] | None = None,
) -> str | None:
    if any(mod == lib or mod.startswith(lib + ".") for lib in FORBIDDEN_IO_LIBS):
        return f"imports forbidden device I/O library {mod!r}"
    if (mod == "gai.backups" or mod.startswith("gai.backups.")) and rel_posix != REFRESH_REL_PATH:
        return f"imports the backup runner {mod!r} outside {REFRESH_REL_PATH}"
    if mod == "gai.drivers" or mod.startswith("gai.drivers."):
        if rel_posix == REFRESH_REL_PATH and mod == "gai.drivers.readonly":
            if imported_names is not None:
                disallowed = [name for name in imported_names if name != "check"]
                if disallowed:
                    return (
                        "imports disallowed names from gai.drivers.readonly in "
                        f"{REFRESH_REL_PATH}: {disallowed!r} (only 'check' is allowed)"
                    )
            return None
        return f"imports forbidden driver module {mod!r}"
    return None


def find_device_io_violations(
    paths: Iterable[pathlib.Path], *, root: pathlib.Path = ROOT
) -> list[str]:
    """Return AST violations for device I/O or driver imports in WP-22 packages."""
    offenders: list[str] = []
    for path in paths:
        rel_posix = path.relative_to(root).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if reason := _is_forbidden_io_module(alias.name, rel_posix=rel_posix):
                        offenders.append(f"{rel_posix}:{node.lineno}: {reason}")
            elif isinstance(node, ast.ImportFrom):
                resolved = _resolve_import_from_module(node, rel_posix=rel_posix)
                names = [alias.name for alias in node.names]
                if resolved and (
                    reason := _is_forbidden_io_module(
                        resolved, rel_posix=rel_posix, imported_names=names
                    )
                ):
                    offenders.append(f"{rel_posix}:{node.lineno}: {reason}")
                elif resolved == "gai" and any(
                    n == "drivers" or n.startswith("drivers.") for n in names
                ):
                    offenders.append(
                        f"{rel_posix}:{node.lineno}: imports forbidden driver package via 'from gai import drivers'"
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
            ):
                if reason := _is_forbidden_io_module(node.args[0].value, rel_posix=rel_posix):
                    offenders.append(f"{rel_posix}:{node.lineno}: {reason} via import_module")
    return offenders


def find_forbidden_api_deps(req_in_path: pathlib.Path) -> list[str]:
    """Return any parser or Excel dependencies found in an API requirements.in file."""
    offenders: list[str] = []
    for lineno, raw in enumerate(req_in_path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = _REQ_NAME_RE.match(line)
        if not m:
            continue
        norm = m.group(1).lower().replace("_", "-")
        if norm in FORBIDDEN_API_DEPS:
            offenders.append(f"{req_in_path.name}:{lineno}: forbidden API dependency {norm!r}")
    return offenders


def test_new_packages_have_no_device_io_imports() -> None:
    files = _iter_package_py_files(ROOT)
    assert files, "Expected WP-22 package files under gai/netstate or gai/netchange"
    violations = find_device_io_violations(files, root=ROOT)
    assert not violations, "Device I/O / driver import violations:\n" + "\n".join(violations)


def test_planted_llm_import_in_netchange_fails(tmp_path: pathlib.Path) -> None:
    bad = tmp_path / "gai" / "netchange" / "planted_llm.py"
    bad.parent.mkdir(parents=True)
    bad.write_text("import openai\n", encoding="utf-8")
    hits = find_llm_import_violations([bad], root=tmp_path)
    assert hits and "openai" in hits[0]


@pytest.mark.parametrize(
    ("rel_path", "snippet"),
    [
        ("gai/netchange/bad_netmiko.py", "import netmiko\n"),
        ("gai/netchange/bad_paramiko.py", "import paramiko\n"),
        ("gai/netchange/bad_drivers_pkg.py", "import gai.drivers\n"),
        ("gai/netchange/bad_create_driver.py", "from gai.drivers import create_driver\n"),
        ("gai/netchange/bad_base_ssh.py", "from gai.drivers.ssh import BaseSshDriver\n"),
        ("gai/netchange/bad_registry.py", "import gai.drivers.registry\n"),
        ("gai/netchange/bad_registry_from.py", "from gai.drivers.registry import create_driver\n"),
        ("gai/netchange/bad_readonly.py", "from gai.drivers.readonly import check\n"),
        ("gai/netstate/bad_readonly.py", "from gai.drivers.readonly import check\n"),
        ("gai/vendors/ios/bad_readonly.py", "from gai.drivers.readonly import check\n"),
        ("gai/plans/bad_readonly.py", "from gai.drivers.readonly import check\n"),
        ("gai/netstate/refresh.py", "import gai.drivers\n"),
        ("gai/netstate/refresh.py", "from gai.drivers import create_driver\n"),
        ("gai/netstate/refresh.py", "from gai.drivers.ssh import BaseSshDriver\n"),
        ("gai/netstate/refresh.py", "import gai.drivers.registry\n"),
        ("gai/netstate/refresh.py", "import paramiko\n"),
        ("gai/netstate/refresh.py", "import netmiko\n"),
        ("gai/netstate/refresh.py", "from gai.drivers.readonly import *\n"),
        ("gai/netchange/bad_rel_drivers.py", "from ..drivers import create_driver\n"),
        ("gai/netchange/bad_rel_readonly.py", "from ..drivers.readonly import check\n"),
        ("gai/netchange/bad_from_gai.py", "from gai import drivers\n"),
    ],
)
def test_planted_device_io_imports_fail(
    tmp_path: pathlib.Path, rel_path: str, snippet: str
) -> None:
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snippet, encoding="utf-8")
    hits = find_device_io_violations([target], root=tmp_path)
    assert hits, f"Expected violation for {rel_path}: {snippet!r}"


def test_refresh_allows_readonly_check_only(tmp_path: pathlib.Path) -> None:
    refresh = tmp_path / "gai" / "netstate" / "refresh.py"
    refresh.parent.mkdir(parents=True)
    refresh.write_text("from gai.drivers.readonly import check\n", encoding="utf-8")
    assert find_device_io_violations([refresh], root=tmp_path) == []


def test_api_requirements_exclude_parser_and_excel_libs(tmp_path: pathlib.Path) -> None:
    api_req = ROOT / "deploy" / "api" / "requirements.in"
    assert api_req.is_file()
    assert find_forbidden_api_deps(api_req) == []

    for pkg in sorted(FORBIDDEN_API_DEPS):
        bad_req = tmp_path / "requirements.in"
        bad_req.write_text(f"fastapi==0.165.0\n{pkg}==1.0.0\n", encoding="utf-8")
        hits = find_forbidden_api_deps(bad_req)
        assert hits, f"Expected guard to reject {pkg!r} in API requirements.in"
