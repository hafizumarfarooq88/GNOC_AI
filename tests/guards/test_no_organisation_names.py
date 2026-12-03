"""The repository is public: it must not name the organisation that runs GAI.

The forbidden words are stored only as SHA-256 hashes of their lowercase form, so this guard does
not itself contain them. Every word of every tracked text file is hashed and compared, and so are
the text parts inside tracked Office/zip files. Use "GNOC" or "the operator" instead.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

FORBIDDEN_WORD_SHA256 = frozenset(
    {
        "0f2eb5178ea42ec8660b4d88015b5c50c52dcb3d455658eb652048d426d880a3",
    }
)

_WORD_RE = re.compile(r"[a-z]+")
_ZIP_SUFFIXES = (".docx", ".xlsx", ".pptx", ".odt", ".zip")
_SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".gz", ".age", ".pdf")


def _tracked_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True
    ).stdout
    return [p for p in out.decode().split("\0") if p]


def _hits(text: str) -> set[str]:
    words = set(_WORD_RE.findall(text.lower()))
    return {w for w in words if hashlib.sha256(w.encode()).hexdigest() in FORBIDDEN_WORD_SHA256}


def test_no_organisation_names_in_tracked_files() -> None:
    offenders: list[str] = []
    for rel in _tracked_files():
        path = REPO_ROOT / rel
        if not path.is_file():
            continue
        low = rel.lower()
        if _hits(rel):
            offenders.append(f"{rel} (file name)")
        if low.endswith(_SKIP_SUFFIXES):
            continue
        if low.endswith(_ZIP_SUFFIXES):
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    if _hits(zf.read(name).decode("utf-8", errors="ignore")):
                        offenders.append(f"{rel}:{name}")
            continue
        data = path.read_bytes()
        if b"\0" in data[:4096]:
            continue
        if _hits(data.decode("utf-8", errors="ignore")):
            offenders.append(rel)
    assert not offenders, "Organisation name found (the repo is public); remove it from: " + ", ".join(offenders)
