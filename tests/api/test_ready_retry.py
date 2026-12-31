"""QA-H-22: one retry when the Keycloak readiness probe hits a stale keep-alive connection."""
from __future__ import annotations

from typing import Any

import httpx

from gai.api.auth import JwksClient


class _Http:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.calls = 0

    def get(self, *_a: Any, **_k: Any) -> httpx.Response:
        self.calls += 1
        out = self.outcomes.pop(0)
        if isinstance(out, Exception):
            raise out
        return out


def _client(outcomes: list[Any]) -> tuple[JwksClient, _Http]:
    c = JwksClient.__new__(JwksClient)
    http = _Http(outcomes)
    c._http = http  # type: ignore[attr-defined]
    c._jwks_url = "https://auth.example.test/realms/gai/protocol/openid-connect/certs"  # type: ignore[attr-defined]
    return c, http


def test_retry_once_after_a_dropped_connection() -> None:
    ok = httpx.Response(200, json={"keys": []})
    c, http = _client([httpx.RemoteProtocolError("server closed"), ok])
    assert c.check_reachable(1.0) is True
    assert http.calls == 2


def test_two_transport_errors_report_down() -> None:
    c, http = _client([httpx.ConnectError("x"), httpx.ConnectError("x")])
    assert c.check_reachable(1.0) is False
    assert http.calls == 2


def test_a_bad_status_is_not_retried() -> None:
    c, http = _client([httpx.Response(503)])
    assert c.check_reachable(1.0) is False
    assert http.calls == 1
