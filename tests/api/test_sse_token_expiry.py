"""QA-H-17: a live run stream never outlives the bearer token."""
from __future__ import annotations

import time

from gai.api.auth import _int_claim
from gai.api.models import Principal
from gai.api.routes.runs import _stream_budget


def _p(exp: int | None) -> Principal:
    return Principal(subject="s", username="eng1", roles=("gai-engineer",), expires_at=exp)


def test_stream_ends_at_token_expiry() -> None:
    budget = _stream_budget(1800.0, _p(int(time.time()) + 120))
    assert 100 <= budget <= 120


def test_stream_keeps_the_configured_limit_when_the_token_lives_longer() -> None:
    assert _stream_budget(60.0, _p(int(time.time()) + 3600)) == 60.0


def test_expired_token_gets_a_minimal_budget() -> None:
    assert _stream_budget(1800.0, _p(int(time.time()) - 10)) == 1.0


def test_no_exp_claim_keeps_the_configured_limit() -> None:
    assert _stream_budget(1800.0, _p(None)) == 1800.0


def test_int_claim() -> None:
    assert _int_claim(5) == 5 and _int_claim(True) is None and _int_claim("5") is None
