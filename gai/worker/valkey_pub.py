"""Ordered Valkey Pub/Sub step-line publisher (namespace ``gai:run:<run_id>``)."""
from __future__ import annotations

from typing import Protocol

import valkey

from gai.logging import get_logger, redact_text, register_secret
from gai.worker.allowlist import validate_run_id
from gai.worker.models import ValkeyStepEvent

logger = get_logger("gai.worker.valkey")


def channel_for_run(run_id: str) -> str:
    """Return the Valkey Pub/Sub channel name for a script run.

    Valkey Pub/Sub channels are server-wide regardless of Redis DB number, so the
    ``gai:run:`` prefix isolates GAI run streams from NetBox on the shared Valkey server.
    """
    return f"gai:run:{validate_run_id(run_id)}"


class StepPublisher(Protocol):
    """Sink for ordered run step events."""

    def publish(self, channel: str, event: ValkeyStepEvent) -> None:
        """Publish one ordered event onto ``channel``."""
        ...


class ValkeyStepPublisher:
    """Publishes redacted JSON step events sequentially to a Valkey Pub/Sub channel."""

    def __init__(self, client: valkey.Valkey) -> None:
        self._client = client

    @classmethod
    def from_params(
        cls,
        *,
        host: str,
        port: int = 6379,
        db: int = 0,
        password: str | None = None,
    ) -> ValkeyStepPublisher:
        """Create a Valkey client passing password directly (never embedded in a URL)."""
        if password:
            register_secret(password)
        client = valkey.Valkey(
            host=host,
            port=port,
            db=db,
            password=password,
            decode_responses=True,
            socket_timeout=2.0,
            socket_connect_timeout=2.0,
            retry_on_timeout=False,
        )
        return cls(client=client)

    def publish(self, channel: str, event: ValkeyStepEvent) -> None:
        """Redact any secret patterns in ``event.text`` and publish JSON to Valkey."""
        safe_event = event.model_copy(update={"text": redact_text(event.text)})
        self._client.publish(channel, safe_event.model_dump_json())


class MemoryStepPublisher:
    """In-memory step-event sink used in offline unit and activity tests."""

    def __init__(self) -> None:
        self.events: list[tuple[str, ValkeyStepEvent]] = []

    def publish(self, channel: str, event: ValkeyStepEvent) -> None:
        """Record redacted event in insertion order."""
        safe_event = event.model_copy(update={"text": redact_text(event.text)})
        self.events.append((channel, safe_event))


class NullStepPublisher:
    """No-op step publisher used when Valkey is intentionally unconfigured in dev/tests."""

    def publish(self, channel: str, event: ValkeyStepEvent) -> None:
        return None
