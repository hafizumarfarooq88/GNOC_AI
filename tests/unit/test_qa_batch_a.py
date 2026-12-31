"""QA campaign batch A: W-2, W-3, W-5, W-6/D-6, D-2/D-3, D-5, D-7, C-11, C-21."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import requests

from gai.asa.flow import Flow
from gai.fcr.intent import _valid_port_text

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(("port", "ok"), [("443", True), ("0", False), ("65536", False), ("99999", False),
                                          ("8000-8080", True), ("9000-8000", False), ("1-65535", True)])
def test_intent_port_bounds(port: str, ok: bool) -> None:
    assert _valid_port_text(port) is ok


@pytest.mark.parametrize("port", ["banana", "0", "70000", "9000-8000"])
def test_flow_refuses_bad_ports(port: str) -> None:
    with pytest.raises(ValueError):
        Flow(source="192.0.2.10", destination="198.51.100.20", protocol="tcp", port=port)


@pytest.mark.parametrize("port", ["443", "https", "8000-8080", "any"])
def test_flow_accepts_good_ports(port: str) -> None:
    assert Flow(source="192.0.2.10", destination="198.51.100.20", protocol="tcp", port=port).port == port


@pytest.mark.parametrize(
    ("exc", "needle"),
    [
        (requests.exceptions.SSLError("CERTIFICATE_VERIFY_FAILED"), "TLS certificate"),
        (requests.exceptions.ConnectTimeout("t"), "no answer"),
        (requests.exceptions.ConnectionError("[Errno 111] Connection refused"), "connection refused"),
    ],
)
def test_fmc_login_error_names_the_cause(exc: Exception, needle: str) -> None:
    from gai.fmc.client import _auth_error_cause

    assert needle in _auth_error_cause(exc, "fmc.example.com", 30)


def test_fmc_version_warning_for_unsupported_versions() -> None:
    from gai.fmc.export import _version_warning
    from gai.fmc.models import FmcVersion

    def v(major: str, minor: str) -> Any:
        return FmcVersion.model_construct(major=major, minor=minor, patch="0", build="1",
                                          server_version=f"{major}.{minor}.0", sru=None, vdb=None)

    assert _version_warning(v("7", "0")) is None
    assert _version_warning(v("6", "6")) is None
    assert "outside the supported" in (_version_warning(v("7", "2")) or "")


def _script(*args: str) -> subprocess.CompletedProcess[str]:
    env = {"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin", "GAI_CRED_X_USERNAME": "u", "GAI_CRED_X_PASSWORD": "p"}
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "ios-config-backup.py"), *args],
                          capture_output=True, text=True, env=env, timeout=60, check=False)


def test_usage_error_exits_1_with_one_json_document() -> None:
    r = _script("--no-such-option", "--json")
    assert r.returncode == 1
    doc = json.loads(r.stdout)
    assert doc["collector"] == "ios-config-backup" and doc["results"][0]["status"] == "failed"


def test_input_error_is_one_line_without_traceback(tmp_path: Path) -> None:
    r = _script("--host", "192.0.2.10", "--platform", "ios", "--cred-ref", "BAD_REF",
                "--output", str(tmp_path / "out"), "--json")
    assert r.returncode == 1
    assert "Traceback" not in r.stderr
    doc = json.loads(r.stdout)
    assert doc["status"] == "error" and "started_at" in doc and doc["collector"] == "ios-config-backup"


def test_fmc_429_backs_off_and_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    from gai.fmc import client as fc

    sleeps: list[float] = []
    monkeypatch.setattr(fc.time, "sleep", lambda s: sleeps.append(s))
    answers = iter([429, 429, 429, 429, 200])

    class Resp:
        def __init__(self, code: int) -> None:
            self.status_code = code
            self.headers: dict[str, str] = {}

    monkeypatch.setattr(fc.requests, "get", lambda *a, **k: Resp(next(answers)))
    c = fc.FmcClient.__new__(fc.FmcClient)
    c._token = "t"  # type: ignore[attr-defined]
    c.verify = False  # type: ignore[attr-defined]
    c.timeout = 5  # type: ignore[attr-defined]
    c._rate_limiter = fc.TokenBucket(capacity=20.0, refill_rate=100.0)  # type: ignore[attr-defined]
    resp = c._request_get("https://fmc.example.com/api/x")
    assert resp.status_code == 200
    assert sleeps[:4] == [2, 4, 8, 16]
