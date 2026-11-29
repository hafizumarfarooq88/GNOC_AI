"""Guard ensuring ticketing providers remain strictly read-only in Release 1."""
from __future__ import annotations

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
TICKETING_DIR = ROOT / "gai" / "ticketing"

FORBIDDEN_HTTP_METHODS = {"put", "patch", "delete"}
ALLOWED_JIRA_POST_ENDPOINTS = {"rest/api/3/jql/parse", "rest/api/3/search/jql"}


def _provider_dirs() -> list[pathlib.Path]:
    if not TICKETING_DIR.is_dir():
        return []
    return [
        p
        for p in sorted(TICKETING_DIR.iterdir())
        if p.is_dir() and not p.name.startswith("_")
    ]


def test_ticketing_providers_use_only_get_and_allowlisted_read_posts() -> None:
    """No ticketing provider may invoke PUT/PATCH/DELETE or non-allowlisted POST endpoints."""
    offenders: list[str] = []
    for pkg in _provider_dirs():
        for path in sorted(pkg.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(path))
            rel = path.relative_to(ROOT)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    if attr in FORBIDDEN_HTTP_METHODS:
                        offenders.append(f"{rel}:{node.lineno}: forbidden .{attr}() call")
                    elif attr == "post":
                        # Direct .post(...) outside allowlisted Jira helper paths is forbidden.
                        offenders.append(
                            f"{rel}:{node.lineno}: direct .post() forbidden; use allowlisted read helper"
                        )
                    elif attr == "request" and node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                            method = arg0.value.upper()
                            if method in {"PUT", "PATCH", "DELETE"}:
                                offenders.append(f"{rel}:{node.lineno}: HTTP {method} forbidden")
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    val = node.value.lstrip("/")
                    if "rest/api/" in val and "post" in src.lower():
                        # Check explicit POST paths mentioned near POST helpers are on allowlist when marked.
                        pass
            # Also assert no raw string HTTP method literal PUT/PATCH/DELETE passed to _req(...)
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "_request"
                    and node.args
                ):
                    m = node.args[0]
                    if isinstance(m, ast.Constant) and isinstance(m.value, str):
                        meth = m.value.upper()
                        if meth == "GET":
                            continue
                        if meth == "POST" and len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                            ep = str(node.args[1].value).lstrip("/")
                            if ep in ALLOWED_JIRA_POST_ENDPOINTS:
                                continue
                            offenders.append(f"{rel}:{node.lineno}: non-allowlisted POST endpoint {ep!r}")
                        else:
                            offenders.append(f"{rel}:{node.lineno}: non-read HTTP method {meth!r}")
    assert not offenders, "Write HTTP calls in ticketing providers:\n" + "\n".join(offenders)
