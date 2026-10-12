#!/usr/bin/env python3
"""
mock_fmc_server.py -- an in-memory, HTTPS-speaking stand-in for a real Cisco FMC's REST API,
covering exactly the endpoint surface scripts/fmc_toolkit.py's FMCToolkit class calls: auth,
server version, object/group CRUD (network + service), security zones, NAT policy listing,
Manual/Auto NAT rule bulk-create + read-back, and policy lock/unlock.

WHY THIS EXISTS
    Used for a pre-demo dry run of the 9 scripts/standalone/*.py migration scripts against
    something that behaves like a real FMC, when no real lab FMC is reachable from this
    environment. This is NOT a unit-test fixture (nothing here is imported by tests/test_*.py) --
    it's a standalone process the REAL, unmodified step1-step7 scripts connect to exactly as they
    would a real FMC (same HTTPS, same bulk-create batching, same lock/unlock calls), so every
    prompt, batch-approval flow, and duplicate-prevention check gets genuinely exercised.

WHAT IT DELIBERATELY GETS RIGHT (so a real FMC-side rejection can be reproduced faithfully)
    Manual/Twice NAT bulk-create rejects an ENTIRE batch with HTTP 400 if any item in it has
    natType == "DYNAMIC" and unidirectional is not True -- this mirrors the real FMC's own
    business-rule validation ("The Dynamic NAT cannot be a bi-directional option"), including
    returning the offending item's index in the batch. Every other endpoint is intentionally
    permissive (no auth check beyond "some credentials were sent", no server-side name collision
    detection) since this is a stand-in for exercising the CLIENT's behavior, not an FMC clone.

HOW TO RUN IT
    python tests/mock_fmc_server.py --cert <cert.pem> --key <key.pem> [--port 443]
        [--enforce-bidirectional-rule / --no-enforce-bidirectional-rule]

    Runs in the foreground, logging every request to stdout, until Ctrl-C. State is entirely
    in-memory -- restarting the process resets the mock FMC to empty (plus its seeded NAT policy
    and security zones).
"""
import argparse
import json
import re
import ssl
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DOMAIN_UUID = "e276abec-0000-11ee-8169-000000000001"

OBJECT_TYPE_BY_SEGMENT = {
    "hosts": "Host",
    "networks": "Network",
    "ranges": "Range",
    "fqdns": "FQDN",
    "tcpportobjects": "TCPPortObject",
    "udpportobjects": "UDPPortObject",
    "icmpv4objects": "ICMPV4Object",
    "icmpv6objects": "ICMPV6Object",
    "protocolportobjects": "ProtocolPortObject",
    "networkgroups": "NetworkGroup",
    "portobjectgroups": "PortObjectGroup",
}

SEED_ZONES = ["Inside_Zone", "Outside_Zone"]
SEED_NAT_POLICY = {"id": "nat-policy-lab-0001", "name": "Lab_NAT_Policy", "type": "FTDNatPolicy"}


class Store:
    """In-memory FMC object database. One lock guards everything -- this mock is nowhere near
    hot enough a path to need finer-grained locking, and correctness (never losing a create to a
    race between two batches) matters far more than throughput here."""

    def __init__(self, enforce_bidirectional_rule=True):
        self.lock = threading.Lock()
        self.enforce_bidirectional_rule = enforce_bidirectional_rule
        self.objects = {t: {} for t in set(OBJECT_TYPE_BY_SEGMENT.values())}
        self.zones = {}
        for zname in SEED_ZONES:
            zid = str(uuid.uuid4())
            self.zones[zid] = {"id": zid, "name": zname, "type": "SecurityZone"}
        self.nat_policies = {SEED_NAT_POLICY["id"]: dict(SEED_NAT_POLICY)}
        self.manual_nat_rules = {}  # policy_id -> {rule_id: rule_dict}
        self.auto_nat_rules = {}    # policy_id -> {rule_id: rule_dict}
        self.request_log = []

    def log(self, method, path, status, note=""):
        self.request_log.append(f"{method} {path} -> {status} {note}".rstrip())


def _new_id():
    return str(uuid.uuid4())


class Handler(BaseHTTPRequestHandler):
    server_version = "MockFMC/1.0"
    protocol_version = "HTTP/1.1"

    # silence the default stderr access log; the Store keeps its own structured log instead
    def log_message(self, fmt, *args):
        pass

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if not length:
            return None
        raw = self.rfile.read(length)
        if not raw:
            return None
        return json.loads(raw.decode("utf-8"))

    def _send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()

    # ---- routing -----------------------------------------------------------------------------
    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _route(self, method):
        store: Store = self.server.store
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        try:
            if path == "/api/fmc_platform/v1/auth/generatetoken" and method == "POST":
                return self._handle_generatetoken()
            if path == "/api/fmc_platform/v1/auth/refreshtoken" and method == "POST":
                return self._handle_refreshtoken()
            if path == "/api/fmc_platform/v1/info/serverinfo" and method == "GET":
                return self._send_json(200, [{"serverVersion": "7.4.1"}])

            m = re.match(r"^/api/fmc_config/v1/domain/[^/]+/object/([a-z0-9]+)$", path)
            if m:
                segment = m.group(1)
                if segment == "securityzones":
                    return self._handle_zones(method)
                if segment in OBJECT_TYPE_BY_SEGMENT:
                    return self._handle_objects(method, OBJECT_TYPE_BY_SEGMENT[segment], query)

            if path == "/api/fmc_config/v1/domain/" \
                    + self._domain_from_path() + "/policy/ftdnatpolicies" and method == "GET":
                return self._handle_list_nat_policies()

            m = re.match(r"^/api/fmc_config/v1/domain/[^/]+/policy/ftdnatpolicies/([^/]+)/"
                         r"(manualnatrules|autonatrules)$", path)
            if m:
                policy_id, kind = m.group(1), m.group(2)
                return self._handle_nat_rules(method, policy_id, kind, query)

            if path == "/api/fmc_config/v1/domain/" \
                    + self._domain_from_path() + "/policy/operational/policylocks" and method == "POST":
                return self._handle_policylocks()

            store.log(method, self.path, 404, "unhandled route")
            self._send_json(404, {"error": f"mock FMC: no route for {method} {path}"})
        except Exception as e:  # noqa: BLE001 -- surfaced to the client as a 500, logged either way
            store.log(method, self.path, 500, f"EXCEPTION: {e}")
            self._send_json(500, {"error": f"mock FMC internal error: {e}"})

    def _domain_from_path(self):
        return DOMAIN_UUID

    # ---- auth ---------------------------------------------------------------------------------
    def _handle_generatetoken(self):
        store: Store = self.server.store
        # Mock lab: any credentials are accepted, matching "self-signed lab FMC" realism -- the
        # point of this mock is exercising the CLIENT's batching/prompt/dedup behavior, not
        # re-implementing FMC's own auth backend.
        token = f"mock-token-{uuid.uuid4().hex}"
        refresh = f"mock-refresh-{uuid.uuid4().hex}"
        store.log("POST", self.path, 204, "issued token")
        self._send_json(204, {}, extra_headers={
            "X-auth-access-token": token,
            "X-auth-refresh-token": refresh,
            "DOMAIN_UUID": DOMAIN_UUID,
        })

    def _handle_refreshtoken(self):
        store: Store = self.server.store
        token = f"mock-token-{uuid.uuid4().hex}"
        refresh = f"mock-refresh-{uuid.uuid4().hex}"
        store.log("POST", self.path, 200, "refreshed token")
        self._send_json(200, {}, extra_headers={
            "X-auth-access-token": token,
            "X-auth-refresh-token": refresh,
        })

    # ---- security zones -------------------------------------------------------------------------
    def _handle_zones(self, method):
        store: Store = self.server.store
        with store.lock:
            if method == "GET":
                items = list(store.zones.values())
                store.log("GET", self.path, 200, f"{len(items)} zone(s)")
                return self._send_json(200, {"items": items, "links": {}})
        store.log(method, self.path, 405)
        self._send_json(405, {"error": "security zones are read-only in this mock"})

    # ---- generic object/group endpoints ----------------------------------------------------------
    def _handle_objects(self, method, fmc_type, query):
        store: Store = self.server.store
        with store.lock:
            bucket = store.objects[fmc_type]
            if method == "GET":
                items = list(bucket.values())
                store.log("GET", self.path, 200, f"{len(items)} {fmc_type}(s)")
                return self._send_json(200, {"items": items, "links": {}})

            # POST -- bulk create (post_objects_bulk() always appends ?bulk=true, but this mock
            # treats any POST to an object endpoint as a bulk create, array body expected).
            body = self._read_json_body()
            if not isinstance(body, list):
                store.log("POST", self.path, 400, "expected a JSON array body")
                return self._send_json(400, {"error": "expected a JSON array (bulk create)"})
            created = []
            for item in body:
                item = dict(item)
                item["id"] = _new_id()
                item.setdefault("type", fmc_type)
                bucket[item["id"]] = item
                created.append(item)
            store.log("POST", self.path, 201, f"created {len(created)} {fmc_type}(s)")
            return self._send_json(201, created)

        store.log(method, self.path, 405)
        self._send_json(405, {"error": "method not allowed"})

    # ---- NAT policies ---------------------------------------------------------------------------
    def _handle_list_nat_policies(self):
        store: Store = self.server.store
        with store.lock:
            items = list(store.nat_policies.values())
        store.log("GET", self.path, 200, f"{len(items)} NAT polic(ies)")
        self._send_json(200, {"items": items, "links": {}})

    # ---- NAT rules ------------------------------------------------------------------------------
    def _handle_nat_rules(self, method, policy_id, kind, query):
        store: Store = self.server.store
        bucket_root = store.manual_nat_rules if kind == "manualnatrules" else store.auto_nat_rules
        with store.lock:
            bucket = bucket_root.setdefault(policy_id, {})

            if method == "GET":
                items = list(bucket.values())
                store.log("GET", self.path, 200, f"{len(items)} {kind} on policy {policy_id}")
                return self._send_json(200, {"items": items, "links": {}})

            body = self._read_json_body()
            if not isinstance(body, list):
                store.log("POST", self.path, 400, "expected a JSON array body")
                return self._send_json(400, {"error": "expected a JSON array (bulk create)"})

            if kind == "manualnatrules" and store.enforce_bidirectional_rule:
                for idx, item in enumerate(body):
                    if item.get("natType") == "DYNAMIC" and not item.get("unidirectional"):
                        store.log("POST", self.path, 400,
                                  f"REJECTED batch: item {idx} is DYNAMIC without unidirectional=true")
                        return self._send_json(400, {
                            "error": {
                                "category": "FRAMEWORK",
                                "severity": "ERROR",
                                "messages": [{
                                    "description": "The Dynamic NAT cannot be a bi-directional option",
                                    "bulkPayloadIndex": idx,
                                    "location": f"/dtos/{idx}/unidirectional",
                                }],
                            }
                        })

            fmc_rule_type = "FTDManualNatRule" if kind == "manualnatrules" else "FTDAutoNatRule"
            created = []
            for item in body:
                item = dict(item)
                item["id"] = _new_id()
                item.setdefault("type", fmc_rule_type)
                bucket[item["id"]] = item
                created.append(item)
            store.log("POST", self.path, 201, f"created {len(created)} {kind} on policy {policy_id}")
            return self._send_json(201, created)

        store.log(method, self.path, 405)
        self._send_json(405, {"error": "method not allowed"})

    # ---- policy lock/unlock -----------------------------------------------------------------------
    def _handle_policylocks(self):
        store: Store = self.server.store
        body = self._read_json_body() or {}
        policies = body.get("policies", [])
        result = []
        for p in policies:
            lock = str(p.get("lock", "")).lower() == "true"
            result.append({
                "status": "LOCKED" if lock else "UNLOCKED",
                "policy": p.get("policy"),
                "metadata": {"lockedByUser": {"name": "mock_lab_admin"}},
            })
        store.log("POST", self.path, 200, f"{'locked' if policies and str(policies[0].get('lock')).lower()=='true' else 'unlocked'}")
        self._send_json(200, {"policies": result})


def main():
    parser = argparse.ArgumentParser(description="Run the mock FMC HTTPS server.")
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--enforce-bidirectional-rule", dest="enforce_bidirectional_rule",
                         action="store_true", default=True)
    parser.add_argument("--no-enforce-bidirectional-rule", dest="enforce_bidirectional_rule",
                         action="store_false")
    args = parser.parse_args()

    store = Store(enforce_bidirectional_rule=args.enforce_bidirectional_rule)
    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    httpd.store = store

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    print(f"Mock FMC listening on https://{args.bind}:{args.port}  "
          f"(bidirectional-rule enforcement: {args.enforce_bidirectional_rule})", flush=True)
    print(f"Seeded NAT policy: {SEED_NAT_POLICY['name']} ({SEED_NAT_POLICY['id']})", flush=True)
    print(f"Seeded security zones: {SEED_ZONES}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
