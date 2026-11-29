"""Test helpers for WP-10 T6 worker tests (offline fake NetBox server)."""
from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar


class FakeNetBoxHandler(BaseHTTPRequestHandler):
    """Minimal read-only NetBox 4 REST API responder for IP check tests."""

    requests_seen: ClassVar[list[str]] = []

    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        type(self).requests_seen.append(self.path)
        if self.path.startswith("/api/extras/tags/"):
            self._send_json(200, {"count": 1, "results": [{"id": 1, "slug": "gai-managed"}]})
            return
        if self.path.startswith("/api/ipam/prefixes/"):
            self._send_json(
                200,
                {
                    "count": 1,
                    "results": [
                        {
                            "id": 10,
                            "prefix": "192.0.2.0/24",
                            "status": {"value": "active"},
                            "scope": {"name": "DC1"},
                            "vlan": {"vid": 120},
                        }
                    ],
                },
            )
            return
        if self.path.startswith("/api/ipam/ip-addresses/"):
            self._send_json(
                200,
                {
                    "count": 1,
                    "results": [
                        {
                            "id": 20,
                            "address": "192.0.2.1/24",
                            "status": {"value": "active"},
                            "assigned_object_type": "dcim.interface",
                            "assigned_object": {"id": 30, "device": {"name": "fw-dc1-asa1"}},
                        }
                    ],
                },
            )
            return
        if self.path.startswith("/api/dcim/interfaces/30/"):
            self._send_json(
                200,
                {
                    "id": 30,
                    "name": "GigabitEthernet0/1.120",
                    "label": "dmz-app",
                    "description": "nameif dmz-app security-level 50",
                    "enabled": True,
                    "device": {"id": 40, "name": "fw-dc1-asa1"},
                },
            )
            return
        if self.path.startswith("/api/dcim/devices/40/"):
            self._send_json(200, {"id": 40, "name": "fw-dc1-asa1", "site": {"name": "DC1"}})
            return
        self._send_json(404, {"detail": f"Unhandled test path: {self.path}"})

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@contextmanager
def fake_netbox_server() -> Iterator[tuple[str, list[str]]]:
    """Run an in-process fake NetBox HTTP server on 127.0.0.1 and yield (url, requests_seen)."""
    FakeNetBoxHandler.requests_seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeNetBoxHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address[:2]
        yield f"http://{host}:{port}", FakeNetBoxHandler.requests_seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
