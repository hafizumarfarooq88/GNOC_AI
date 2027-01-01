"""Prometheus metrics for NetState parsing observability (WP-22 T8/T9/T21)."""
from __future__ import annotations

from prometheus_client import REGISTRY, Counter

PARSE_FAILURES_TOTAL = Counter(
    "gai_netstate_parse_failures_total",
    "Total network state parse failures by vendor and command",
    ["vendor", "command"],
    registry=REGISTRY,
)


def record_parse_failure(vendor: str, command: str) -> None:
    """Increment ``gai_netstate_parse_failures_total`` for ``(vendor, command)``."""
    PARSE_FAILURES_TOTAL.labels(vendor=vendor, command=command).inc()


def get_parse_failure_count(vendor: str, command: str) -> float:
    """Return the current counter value for ``(vendor, command)`` from the default registry."""
    val = REGISTRY.get_sample_value(
        "gai_netstate_parse_failures_total",
        {"vendor": vendor, "command": command},
    )
    return float(val or 0.0)
