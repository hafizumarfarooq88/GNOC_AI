"""Guard enforcing API and web secret-isolation and write-only secret_sink guarantees."""
from __future__ import annotations

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]

API_FORBIDDEN_PREFIXES = (
    "gai.secrets",
    "gai.asa",
    "gai.fmc",
    "gai.ftd",
    "gai.collectors",
    "gai.ipam_sync",
    "fwexpert",
    "netmiko",
    "paramiko",
)

WEB_FORBIDDEN_PATTERNS = (
    re.compile(r"\bgai[./]secrets\b"),
    re.compile(r"\bGAI_CRED_[A-Z0-9_]+\b"),
    re.compile(r"/run/gai/"),
    re.compile(r"\bbao-worker\.token\b"),
    re.compile(r"\bbao-api-secret-write\.token\b"),
    re.compile(r"\bBAO_TOKEN\b"),
    re.compile(r"\b(netmiko|paramiko)\b"),
)

_API_DYNAMIC_SECRET_RE = re.compile(r"\bGAI_CRED_[A-Z0-9_]+\b")
_WEB_SCAN_DIRS = ("src", "e2e")
_WEB_SCAN_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".mts", ".html"}


def _imports(path: pathlib.Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    mods: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.append((node.lineno, a.name))
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.append((node.lineno, node.module))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            mods.append((node.lineno, node.args[0].value))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "__import__"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            mods.append((node.lineno, node.args[0].value))
    return mods


def find_api_secret_violations(paths: list[pathlib.Path], *, root: pathlib.Path = ROOT) -> list[str]:
    """Return any forbidden secret/driver imports or credential references under ``gai/api``."""
    offenders: list[str] = []
    for path in paths:
        if "__pycache__" in path.parts or not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
        src = path.read_text(encoding="utf-8")
        for lineno, mod in _imports(path):
            if any(mod == p or mod.startswith(p + ".") for p in API_FORBIDDEN_PREFIXES):
                offenders.append(f"{rel}:{lineno}: imports forbidden module {mod}")
        for lineno, line in enumerate(src.splitlines(), 1):
            if _API_DYNAMIC_SECRET_RE.search(line):
                offenders.append(f"{rel}:{lineno}: references GAI_CRED_* credential env var")
    return offenders


def find_web_secret_violations(paths: list[pathlib.Path], *, root: pathlib.Path = ROOT) -> list[str]:
    """Return any forbidden references to GAI secrets or firewall credentials under ``web/``."""
    offenders: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for pat in WEB_FORBIDDEN_PATTERNS:
                if pat.search(line):
                    offenders.append(f"{rel}:{lineno}: matches forbidden secret pattern {pat.pattern}")
    return offenders


def _web_files(web_root: pathlib.Path) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    index_html = web_root / "index.html"
    if index_html.is_file():
        files.append(index_html)
    for sub in _WEB_SCAN_DIRS:
        base = web_root / sub
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                if p.is_file() and p.suffix in _WEB_SCAN_EXTS:
                    files.append(p)
    return files


def test_api_never_imports_gai_secrets_or_drivers_and_secret_sink_is_write_only() -> None:
    """gai/api & web import no credentials/drivers (only secret_sink), and secret_sink is write-only."""
    api_files = sorted((ROOT / "gai" / "api").rglob("*.py"))
    offenders = find_api_secret_violations(api_files, root=ROOT)
    offenders.extend(find_web_secret_violations(_web_files(ROOT / "web"), root=ROOT))

    # Only gai/integrations/secret_sink.py may write to secret/data/gai/creds/ or import validate_ref for API.
    for path in sorted((ROOT / "gai").rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = path.relative_to(ROOT)
        if rel == pathlib.Path("gai/integrations/secret_sink.py"):
            continue
        if rel.parts[:2] == ("gai", "api"):
            for _lineno, mod in _imports(path):
                if mod == "gai.secrets" or mod.startswith("gai.secrets."):
                    offenders.append(f"{rel}: direct gai.secrets import only allowed in secret_sink.py")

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
                            offenders.append(
                                f"secret_sink.py:{node.lineno}: forbidden gai.secrets import {names}"
                            )
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"get", "head", "options", "list"} and isinstance(
                    node.func.value, ast.Name
                ) and node.func.value.id in {"requests", "httpx", "session"}:
                    offenders.append(f"secret_sink.py:{node.lineno}: HTTP {node.func.attr} forbidden")
            if isinstance(node, ast.FunctionDef) and node.name in {"get", "read", "list", "fetch"}:
                offenders.append(f"secret_sink.py:{node.lineno}: read/list method {node.name} forbidden")

    assert not offenders, "Secret sink boundary violations:\n" + "\n".join(offenders)
