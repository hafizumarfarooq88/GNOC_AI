"""Guard tests enforcing strict SFTP host key verification and opaque tar handling.

1. Never use paramiko.AutoAddPolicy or paramiko.WarningPolicy anywhere under gai/ or scripts/.
2. Never import tarfile in gai/fmc/backup_check.py (FMC system backup tars are never opened/parsed).
"""
from __future__ import annotations

import ast
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
FORBIDDEN_POLICY_RE = re.compile(r"\b(AutoAddPolicy|WarningPolicy)\b")


def _iter_python_files(*dirs: str) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for d in dirs:
        base = ROOT / d
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*.py")):
            if "__pycache__" not in p.parts:
                files.append(p)
    return files


def test_no_permissive_sftp_host_key_policies() -> None:
    """Reject AutoAddPolicy and WarningPolicy everywhere in gai/ and scripts/."""
    offenders: list[str] = []
    for path in _iter_python_files("gai", "scripts"):
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            match = FORBIDDEN_POLICY_RE.search(line)
            if match:
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {match.group(1)}")
    assert not offenders, (
        "Permissive SSH host key policies are forbidden in gai/ and scripts/:\n"
        + "\n".join(offenders)
    )


def test_fmc_backup_check_never_parses_tar() -> None:
    """FMC system backup .tar archives must never be opened or parsed."""
    target = ROOT / "gai" / "fmc" / "backup_check.py"
    if not target.exists():
        return
    tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    assert "tarfile" not in imports, "gai/fmc/backup_check.py must never import tarfile"
