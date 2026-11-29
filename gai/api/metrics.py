"""Prometheus metrics middleware and internal metrics HTTP server for GAI API (WP-10 T5)."""
from __future__ import annotations

import logging
import threading
import time
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from prometheus_client import REGISTRY, CollectorRegistry, Counter, Histogram, make_wsgi_app
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gai.logging import get_logger

logger = get_logger("gai.api.metrics")

_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})


class ApiMetrics:
    """Prometheus counters and histograms for GAI API requests."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry: CollectorRegistry = registry or CollectorRegistry()
        self.http_requests_total = Counter(
            "gai_http_requests_total",
            "Total HTTP requests processed by the GAI API",
            ["method", "route", "status_class"],
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "gai_http_request_duration_seconds",
            "HTTP request latency in seconds",
            ["method", "route"],
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
            registry=self.registry,
        )


_default_api_metrics: ApiMetrics | None = None


def get_default_api_metrics() -> ApiMetrics:
    """Return the process-wide ``ApiMetrics`` bound to the default Prometheus registry."""
    global _default_api_metrics
    if _default_api_metrics is None:
        _default_api_metrics = ApiMetrics(registry=REGISTRY)
    return _default_api_metrics


def _normalize_method(raw_method: object) -> str:
    method = str(raw_method or "UNKNOWN").upper()
    return method if method in _ALLOWED_METHODS else "OTHER"


def _status_class(status_code: int) -> str:
    if 100 <= status_code <= 599:
        return f"{status_code // 100}xx"
    return "other"


def _collect_route_paths(routes: Any, prefix: str = "", out: dict[int, str] | None = None) -> dict[int, str]:
    """Recursively map FastAPI route objects (including ``_IncludedRouter``) to full templated paths."""
    mapping = {} if out is None else out
    for route in routes:
        if hasattr(route, "effective_route_contexts") and hasattr(route, "original_router"):
            ctx_prefix = str(getattr(getattr(route, "include_context", None), "prefix", "") or "")
            _collect_route_paths(route.original_router.routes, prefix + ctx_prefix, mapping)
        elif hasattr(route, "routes"):
            sub_prefix = str(getattr(route, "prefix", "") or "")
            _collect_route_paths(route.routes, prefix + sub_prefix, mapping)
        elif hasattr(route, "path"):
            path = getattr(route, "path", None)
            if isinstance(path, str) and path:
                mapping[id(route)] = f"{prefix}{path}"
    return mapping


def _route_label(scope: Scope, cache: dict[int, str]) -> str:
    """Return the bounded FastAPI route template path or ``unmatched`` (C7)."""
    route = scope.get("route")
    if route is None:
        return "unmatched"
    rid = id(route)
    if rid not in cache:
        app_obj = scope.get("app")
        app_routes = getattr(app_obj, "routes", None)
        if app_routes is not None:
            cache.clear()
            cache.update(_collect_route_paths(app_routes))
    if rid in cache:
        return cache[rid]
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return "unmatched"


class MetricsMiddleware:
    """ASGI middleware recording request count, status class, and latency per matched route."""

    def __init__(self, app: ASGIApp, *, metrics: ApiMetrics) -> None:
        self.app = app
        self.metrics = metrics
        self._route_cache: dict[int, str] = {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = _normalize_method(scope.get("method"))
        start = time.perf_counter()
        status_code = 500

        async def _send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 500))
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
        finally:
            elapsed = max(0.0, time.perf_counter() - start)
            route = _route_label(scope, self._route_cache)
            self.metrics.http_requests_total.labels(
                method=method,
                route=route,
                status_class=_status_class(status_code),
            ).inc()
            self.metrics.http_request_duration_seconds.labels(
                method=method,
                route=route,
            ).observe(elapsed)


def create_metrics_app(registry: CollectorRegistry | None = None) -> Any:
    """Return a WSGI app serving Prometheus metrics strictly for the internal metrics port."""
    target_registry = registry if registry is not None else get_default_api_metrics().registry
    prom_app = make_wsgi_app(target_registry)

    def _wsgi(environ: dict[str, Any], start_response: Any) -> Any:
        path = str(environ.get("PATH_INFO", "/"))
        if path not in ("/metrics", "/metrics/", "/"):
            start_response("404 Not Found", [("Content-Type", "text/plain; charset=utf-8")])
            return [b"not found\n"]
        return prom_app(environ, start_response)

    return _wsgi


class _QuietHandler(WSGIRequestHandler):
    """Suppress per-scrape stdout/stderr logging on the internal Prometheus endpoint."""

    def log_message(self, format: str, *args: object) -> None:
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug("metrics-http: " + format, *args)


class _ThreadingMetricsServer:
    """Manage the daemon WSGI server exposing ``/metrics`` on an internal-only port."""

    def __init__(self, server: WSGIServer, thread: threading.Thread) -> None:
        self._server = server
        self._thread = thread

    def stop(self) -> None:
        """Stop the HTTP listener cleanly on shutdown."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def start_metrics_server(
    port: int,
    *,
    registry: CollectorRegistry | None = None,
    host: str = "0.0.0.0",  # noqa: S104 - container-only network, blocked externally by Caddy
) -> _ThreadingMetricsServer:
    """Start a background daemon HTTP server serving ``/metrics`` on ``host:port``."""
    wsgi_app = create_metrics_app(registry)
    server = make_server(host, port, wsgi_app, handler_class=_QuietHandler)
    thread = threading.Thread(
        target=server.serve_forever,
        name=f"gai-api-metrics-{port}",
        daemon=True,
    )
    thread.start()
    logger.info("GAI API internal metrics server listening on %s:%s", host, port)
    return _ThreadingMetricsServer(server, thread)
