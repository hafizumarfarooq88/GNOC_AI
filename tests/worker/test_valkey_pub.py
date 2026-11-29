"""Tests for Valkey step-line publisher channel naming, ordering, and secret redaction."""
from __future__ import annotations

import json

import pytest

from gai.logging import register_secret
from gai.worker.allowlist import ScriptValidationError
from gai.worker.models import ValkeyStepEvent
from gai.worker.valkey_pub import ValkeyStepPublisher, channel_for_run


class _FakeValkeyClient:
    def __init__(self) -> None:
        self.published: list[tuple[str, str]] = []

    def publish(self, channel: str, message: str) -> int:
        self.published.append((channel, message))
        return 1


def test_valkey_channel_name_validates_run_id() -> None:
    """Channel name follows gai:run:{run_id} and rejects invalid characters."""
    assert channel_for_run("run-42_abc:1") == "gai:run:run-42_abc:1"
    for bad in ("", "run 1", "run/1", "a" * 200):
        with pytest.raises(ScriptValidationError):
            channel_for_run(bad)


def test_valkey_publisher_emits_sequential_ordered_json_and_redacts_secrets() -> None:
    """Published Valkey messages preserve sequential seq and redact secrets."""
    fake_client = _FakeValkeyClient()
    register_secret("supersecret-netbox-token-9876")
    publisher = ValkeyStepPublisher(client=fake_client)  # type: ignore[arg-type]
    chan = channel_for_run("wf-123")

    for seq, text in (
        (1, "=== Step 1: check"),
        (2, "using token supersecret-netbox-token-9876"),
        (3, "    -> OK"),
    ):
        publisher.publish(
            chan,
            ValkeyStepEvent(
                seq=seq,
                type="line",
                run_id="wf-123",
                attempt=1,
                script="netbox-ip-address-check.py",
                ts="2026-11-29T15:45:00Z",
                text=text,
            ),
        )

    assert [c for c, _ in fake_client.published] == [chan, chan, chan]
    decoded = [json.loads(msg) for _, msg in fake_client.published]
    assert [d["seq"] for d in decoded] == [1, 2, 3]
    assert "supersecret-netbox-token-9876" not in fake_client.published[1][1]
    assert "[REDACTED]" in decoded[1]["text"]


def test_valkey_publisher_uses_auth_password_without_embedding_in_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valkey client passes password argument directly rather than building a secret URL."""
    captured: dict[str, object] = {}

    class _RecordingValkey:
        def __init__(self, **kwargs: object) -> None:
            captured.update(kwargs)

        def publish(self, channel: str, message: str) -> int:
            return 1

    import gai.worker.valkey_pub as valkey_pub

    monkeypatch.setattr(valkey_pub.valkey, "Valkey", _RecordingValkey)
    publisher = ValkeyStepPublisher.from_params(
        host="valkey",
        port=6379,
        db=0,
        password="test-valkey-secret-value",
    )
    assert publisher is not None
    assert captured["host"] == "valkey"
    assert captured["port"] == 6379
    assert captured["password"] == "test-valkey-secret-value"
