#!/usr/bin/env python3
"""Minimal offline HTTPS Jira Cloud mock server for compose E2E (WP-10 T7)."""
from __future__ import annotations

import argparse
import json
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse


class MockJiraHandler(BaseHTTPRequestHandler):
    """Read-only Jira Cloud REST v3 responder supporting connection checks and field discovery."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, body: Any) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/rest/api/3/myself":
            self._send_json(
                200,
                {
                    "accountId": "e2e-svc",
                    "emailAddress": "gai-bot@example.com",
                    "displayName": "GAI Service Account",
                    "active": True,
                },
            )
            return
        if path == "/rest/api/3/project/SD":
            self._send_json(200, {"id": "10001", "key": "SD", "name": "Service Desk"})
            return
        if path == "/rest/api/3/project/SD/statuses":
            self._send_json(
                200,
                [
                    {
                        "name": "Change",
                        "statuses": [
                            {"id": "1", "name": "Open"},
                            {"id": "2", "name": "Business Approved"},
                            {"id": "3", "name": "Done"},
                        ],
                    }
                ],
            )
            return
        if path == "/rest/api/3/issuetype/project":
            self._send_json(200, [{"id": "1001", "name": "Change"}, {"id": "1002", "name": "Task"}])
            return
        if path == "/rest/api/3/field":
            self._send_json(
                200,
                [
                    {
                        "id": "customfield_10010",
                        "name": "Source CIDR",
                        "custom": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "id": "customfield_10011",
                        "name": "Destination CIDR",
                        "custom": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "id": "customfield_10012",
                        "name": "Ports / Service",
                        "custom": True,
                        "schema": {"type": "string"},
                    },
                    {
                        "id": "customfield_10013",
                        "name": "Protocol",
                        "custom": True,
                        "schema": {"type": "string"},
                    },
                ],
            )
            return
        if path.startswith("/rest/api/3/issue/SD-42"):
            self._send_json(
                200,
                {
                    "key": "SD-42",
                    "fields": {
                        "customfield_10010": "198.51.100.42/32",
                        "customfield_10011": "203.0.113.10/32",
                        "customfield_10012": "tcp/443",
                    },
                },
            )
            return
        if path == "/rest/api/3/mypermissions":
            self._send_json(
                200,
                {
                    "permissions": {
                        "BROWSE_PROJECTS": {"havePermission": True},
                        "ADD_COMMENTS": {"havePermission": True},
                        "EDIT_ISSUES": {"havePermission": True},
                        "TRANSITION_ISSUES": {"havePermission": True},
                        "CREATE_ATTACHMENTS": {"havePermission": True},
                    }
                },
            )
            return
        self._send_json(404, {"errorMessages": [f"Unhandled mock path {path}"]})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except ValueError:
            body = {}
        if path == "/rest/api/3/jql/parse":
            queries = body.get("queries") if isinstance(body, dict) else []
            self._send_json(
                200,
                {
                    "queries": [
                        {"query": q, "structure": {}, "errors": []}
                        for q in (queries if isinstance(queries, list) else [])
                    ]
                },
            )
            return
        if path == "/rest/api/3/search/jql":
            self._send_json(200, {"issues": [], "isLast": True})
            return
        self._send_json(404, {"errorMessages": [f"Unhandled mock POST path {path}"]})


def main() -> int:
    parser = argparse.ArgumentParser(description="HTTPS mock Jira Cloud server for compose E2E.")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()

    httpd = ThreadingHTTPServer(("0.0.0.0", args.port), MockJiraHandler)  # noqa: S104
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
