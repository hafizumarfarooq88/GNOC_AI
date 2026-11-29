"""Prometheus metrics collector and internal HTTP exporter for the GAI worker (WP-10 T5)."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any, cast
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from prometheus_client import REGISTRY, CollectorRegistry, Counter, Gauge, Histogram, make_wsgi_app

from gai.logging import get_logger
from gai.worker.allowlist import ALLOWED_SCRIPTS

logger = get_logger("gai.worker.metrics")

WORKER_OUTCOMES = ("succeeded", "failed", "interrupted", "refused")


class WorkerMetrics:
    """Prometheus metrics for worker script executions, heartbeat, and NetBox RQ workers."""

    def __init__(
        self,
        registry: CollectorRegistry | None = None,
        *,
        rq_workers_probe: Callable[[], int] | None = None,
    ) -> None:
        self.registry: CollectorRegistry = registry or CollectorRegistry()
        self._rq_workers_probe = rq_workers_probe
        self.activities_started_total = Counter(
            "gai_worker_activities_started_total",
            "Total Temporal worker script activities started",
            ["script"],
            registry=self.registry,
        )
        self.activities_completed_total = Counter(
            "gai_worker_activities_completed_total",
            "Total Temporal worker script activities completed by outcome",
            ["script", "outcome"],
            registry=self.registry,
        )
        self.activities_in_flight = Gauge(
            "gai_worker_activities_in_flight",
            "Number of worker script activities currently running",
            ["script"],
            registry=self.registry,
        )
        self.activity_duration_seconds = Histogram(
            "gai_worker_activity_duration_seconds",
            "Duration of worker script executions in seconds",
            ["script"],
            buckets=(0.1, 0.5, 1.0, 2.5, 5.0, 15.0, 30.0, 60.0, 180.0, 600.0),
            registry=self.registry,
        )
        self.heartbeat_timestamp_seconds = Gauge(
            "gai_worker_heartbeat_timestamp_seconds",
            "Unix timestamp of the latest worker liveness heartbeat",
            registry=self.registry,
        )
        self.netbox_rq_workers = Gauge(
            "gai_netbox_rq_workers",
            "Number of active NetBox RQ workers registered in Valkey DB 0",
            registry=self.registry,
        )

        # C3: Pre-create every allowlisted script x outcome at 0 so increase() detects the first failure.
        for script_name in ALLOWED_SCRIPTS:
            self.activities_started_total.labels(script=script_name)
            self.activities_in_flight.labels(script=script_name).set(0.0)
            for outcome in WORKER_OUTCOMES:
                self.activities_completed_total.labels(script=script_name, outcome=outcome)

        # Also pre-create the fallback label for refused unknown scripts so it stays bounded.
        self.activities_completed_total.labels(script="__disallowed__", outcome="refused")

    def record_started(self, script: str) -> None:
        """Increment started counter and in-flight gauge for an allowlisted script."""
        self.activities_started_total.labels(script=script).inc()
        self.activities_in_flight.labels(script=script).inc()

    def record_completed(self, script: str, outcome: str, elapsed_seconds: float | None = None) -> None:
        """Record terminal outcome and duration for an allowlisted script."""
        self.activities_completed_total.labels(script=script, outcome=outcome).inc()
        self.activities_in_flight.labels(script=script).dec()
        if elapsed_seconds is not None:
            self.activity_duration_seconds.labels(script=script).observe(max(0.0, elapsed_seconds))

    def record_refused(self, script: str) -> None:
        """Record a refused/rejected script invocation using bounded script labels."""
        label_script = script if script in ALLOWED_SCRIPTS else "__disallowed__"
        self.activities_completed_total.labels(script=label_script, outcome="refused").inc()

    def record_heartbeat(self, ts: float | None = None) -> None:
        """Update the worker heartbeat gauge timestamp."""
        self.heartbeat_timestamp_seconds.set(time.time() if ts is None else ts)

    def refresh_rq_workers(self) -> None:
        """Poll NetBox RQ active worker count from Valkey DB 0 (C2)."""
        if self._rq_workers_probe is None:
            return
        try:
            count = int(self._rq_workers_probe())
        except Exception as exc:  # noqa: BLE001 - metric probe failure must not crash worker loop
            logger.warning("Failed to probe NetBox RQ worker count: %s", exc)
            return
        self.netbox_rq_workers.set(max(0, count))


def make_valkey_rq_probe(
    *,
    host: str | None,
    port: int,
    password: str | None,
    timeout_seconds: float = 2.0,
) -> Callable[[], int] | None:
    """Build a synchronous Valkey DB 0 ``SCARD rq:workers`` probe for NetBox worker monitoring."""
    if not host:
        return None
    import valkey  # local import keeps core dependency clean when Valkey host is unset

    client = valkey.Valkey(
        host=host,
        port=port,
        db=0,
        password=password or None,
        socket_connect_timeout=timeout_seconds,
        socket_timeout=timeout_seconds,
        decode_responses=True,
    )

    def _probe() -> int:
        return int(cast(int, client.scard("rq:workers")))

    return _probe


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("worker-metrics-http: " + format, *args)


class WorkerMetricsServer:
    """Daemon WSGI server exposing ``/metrics`` for the worker container."""

    def __init__(self, server: WSGIServer, thread: threading.Thread) -> None:
        self._server = server
        self._thread = thread

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def start_worker_metrics_server(
    port: int,
    metrics: WorkerMetrics | None = None,
    *,
    host: str = "0.0.0.0",  # noqa: S104 - container-only network, blocked externally by Caddy
) -> WorkerMetricsServer:
    """Start the internal Prometheus metrics server for the worker."""
    target_registry = metrics.registry if metrics is not None else REGISTRY
    prom_app = make_wsgi_app(target_registry)

    def _wsgi(environ: dict[str, Any], start_response: Any) -> Any:
        if metrics is not None:
            metrics.refresh_rq_workers()
        path = str(environ.get("PATH_INFO", "/"))
        if path not in ("/metrics", "/metrics/", "/"):
            start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
            return [b"not found\n"]
        return prom_app(environ, start_response)

    server = make_server(host, port, _wsgi, handler_class=_QuietHandler)
    thread = threading.Thread(
        target=server.serve_forever,
        name=f"gai-worker-metrics-{port}",
        daemon=True,
    )
    thread.start()
    logger.info("GAI worker internal metrics server listening on %s:%s", host, port)
    return WorkerMetricsServer(server, thread)
