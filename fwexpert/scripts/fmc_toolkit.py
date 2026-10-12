#!/usr/bin/env python3
"""
fmc_toolkit.py -- Shared engine for the standalone per-category ASA -> FMC migration scripts
(step1_migrate_network_objects.py ... step7_validate_migration.py).

This file is a NEW file. It does not import or modify scripts/replicate_config.py,
migrate_plan.py, migrate_apply.py, or migrate_wizard.py -- those stay exactly as they are today.
The proven pure-translation logic below (translate_*_to_fmc, expand_literal_*, the _asa_*_signature
builders, sanitize_fmc_name/_dedupe_name) is copied verbatim from replicate_config.py, because it
is correct and already well-exercised. The FMC-facing engine (FMCToolkit, formerly FMCReplicator)
is copied and then deliberately modified in a few places -- each change is marked with a
"STANDALONE FIX" comment explaining exactly what was wrong in the original and why this differs.

Do not import this from replicate_config.py or vice versa -- these are two independent, parallel
implementations by design, so nothing about this new toolkit can ever destabilize the tool you
already have working.
"""
import os
import re
import sys
import math
import json
import time
import hashlib
import getpass
import argparse
import requests
import urllib3
import ipaddress
import logging
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger("fmc_toolkit")
logger.setLevel(logging.DEBUG)
_handler = logging.StreamHandler(sys.stdout)
_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
logger.addHandler(_handler)


# ---------------------------------------------------------------------------------------------
# Company API-deployment policy -- identical to replicate_config.py's constants, duplicated here
# (not imported) so this file has zero runtime dependency on replicate_config.py.
# ---------------------------------------------------------------------------------------------
DTA_NAME_PREFIX = "DTA_"
DTA_DESCRIPTION = "Deployed_Through_API"
FMC_NAME_MAX_LEN = 64
MAX_BATCH_SIZE = 10          # default batch size, suggested at the connect_interactive() prompt
MAX_BATCH_SIZE_CEILING = 1000   # Cisco FMC's own documented max entries per bulk-POST call --
                                 # the operator can raise batch_size up to this, never beyond it
TOKEN_REFRESH_AFTER_SECONDS = 1200   # STANDALONE FIX: 20 min, not 25 -- see _refresh_token_if_needed()

_FMC_NAME_SANITIZE_RE = re.compile(r'[^A-Za-z0-9_\-]')

# STANDALONE FIX: Cisco ASA's `eq <name>` clause accepts a fixed vocabulary of well-known service
# names (see the ASA command reference for `service-object tcp|udp destination eq ?`) -- FMC's
# ProtocolPortObject "port" field, in contrast, only accepts a NUMERIC value (0-65535); confirmed
# live against a real FMC (7.2.5): POSTing port="https" is rejected outright ("Invalid Port...
# Enter a valid port value between 0-65535"), port="443" with protocol="TCP" succeeds. The parser
# passes the ASA token through completely unchanged (parse_cisco_config.py:671-691), so without
# this lookup, every named-port `eq` clause -- not just an occasional edge case -- would fail this
# exact way on live push. `range` clauses are unaffected: ASA does not support named ranges, only
# numeric ones, so port_value from a `range` operator is always already numeric.
ASA_NAMED_TCP_PORTS = {
    "aol": "5190", "bgp": "179", "chargen": "19", "citrix-ica": "1494", "cmd": "514",
    "ctiqbe": "2748", "daytime": "13", "discard": "9", "domain": "53", "echo": "7",
    "exec": "512", "finger": "79", "ftp": "21", "ftp-data": "20", "gopher": "70",
    "h323": "1720", "hostname": "101", "http": "80", "https": "443", "ident": "113",
    "imap4": "143", "irc": "194", "kerberos": "750", "klogin": "543", "kshell": "544",
    "ldap": "389", "ldaps": "636", "login": "513", "lotusnotes": "1352", "lpd": "515",
    "netbios-ssn": "139", "nfs": "2049", "nntp": "119", "pcanywhere-data": "5631",
    "pim-auto-rp": "496", "pop2": "109", "pop3": "110", "pptp": "1723", "rsh": "514",
    "rtsp": "554", "sip": "5060", "smtp": "25", "sqlnet": "1521", "ssh": "22",
    "sunrpc": "111", "tacacs": "49", "talk": "517", "telnet": "23", "uucp": "540",
    "whois": "43", "www": "80", "xdmcp": "177",
}
ASA_NAMED_UDP_PORTS = {
    "biff": "512", "bootpc": "68", "bootps": "67", "discard": "9", "dnsix": "195",
    "domain": "53", "echo": "7", "isakmp": "500", "mobile-ip": "434", "nameserver": "42",
    "netbios-dgm": "138", "netbios-ns": "137", "ntp": "123", "pim-auto-rp": "496",
    "radius": "1645", "radius-acct": "1646", "rip": "520", "secureid-udp": "5510",
    "snmp": "161", "snmptrap": "162", "sunrpc": "111", "syslog": "514", "tacacs": "49",
    "talk": "517", "tftp": "69", "time": "37", "vxlan": "4789", "who": "513",
    "xdmcp": "177",
}


def _resolve_asa_named_port(port_value, protocol, context_name="", context_label="service object"):
    """Resolve an ASA `eq` clause's port token to the numeric string FMC's ProtocolPortObject API
    requires. Already-numeric values (including a `range` operator's "N-M" form) pass through
    unchanged. An unrecognized name is left as-is but logged loudly -- never silently guessed --
    so a live FMC rejection for it is traceable back to a specific source object instead of
    appearing as an opaque, unexplained 400 error.
    """
    if port_value is None:
        return port_value
    if port_value.replace("-", "").isdigit():
        return port_value
    table = ASA_NAMED_TCP_PORTS if protocol == "tcp" else ASA_NAMED_UDP_PORTS
    numeric = table.get(port_value.lower())
    if numeric is None:
        logger.warning(f"  [{context_label}] '{context_name}': named {protocol.upper()} port "
                        f"'{port_value}' is not in this tool's known ASA port-name table -- "
                        f"sent to FMC as-is and will likely be rejected (FMC's ProtocolPortObject "
                        f"'port' field only accepts a numeric value). Add it to "
                        f"ASA_NAMED_{protocol.upper()}_PORTS in fmc_toolkit.py if it's a real "
                        f"named service, or fix the source config if it's a typo.")
        return port_value
    return numeric


def mask_secret(value):
    """Mask any secret (FMC password, bearer token, pre-shared key) for anything that might end
    up in a log line, exception message, or report file -- shows only first 2 and last 2 chars.
    STANDALONE FIX: replicate_config.py's mask_psk() only covered VPN pre-shared keys. Every
    script in this toolkit uses this same function for the FMC password and the X-auth token too,
    so neither secret can ever appear in full in anything this toolkit writes or prints.
    """
    if not value or len(value) <= 4:
        return "****"
    return f"{value[:2]}{'*' * (len(value) - 4)}{value[-2:]}"


class _SecretRedactingFilter(logging.Filter):
    """Logging filter: scrubs the live password/token (if currently held by a toolkit instance)
    out of every log record before it's ever formatted or printed. A defense-in-depth backstop --
    normal code paths never log a secret directly -- for the case a future code path accidentally
    tries to.
    """
    def __init__(self, toolkit):
        super().__init__()
        self._toolkit = toolkit

    def filter(self, record):
        secrets = []
        if getattr(self._toolkit, "password", None):
            secrets.append(self._toolkit.password)
        if getattr(self._toolkit, "token", None):
            secrets.append(self._toolkit.token)
        if secrets and isinstance(record.msg, str):
            msg = record.msg
            for s in secrets:
                if s and s in msg:
                    msg = msg.replace(s, mask_secret(s))
            record.msg = msg
        return True



def _dedupe_name(base, reserved_names):
    """Given a base candidate name and a set of names already claimed, return a name guaranteed
    NOT to be in reserved_names, appending a numeric suffix ("_2", "_3", ...) if `base` itself is
    already taken, and respecting FMC's 64-character name limit. Adds the chosen name to
    reserved_names before returning. Returns (name, was_deduplicated).

    Shared by sanitize_fmc_name() (de-colliding a name that needed character/length sanitizing)
    and detect_same_name_value_mismatches()'s caller in sanitize_parsed_names() (force-renaming a
    name that needed NO sanitizing but whose FMC same-name object has a different definition).
    """
    candidate = base
    deduped = False
    if candidate in reserved_names:
        deduped = True
        n = 2
        while True:
            suffix = f"_{n}"
            candidate = base[:64 - len(suffix)] + suffix
            if candidate not in reserved_names:
                break
            n += 1
    reserved_names.add(candidate)
    return candidate, deduped


def sanitize_fmc_name(name, reserved_names=None):
    """Sanitize an ASA object name for FMC compatibility.

    FMC rejects names with special characters (@ . / : etc.) and names > 64 chars. Invalid
    characters are replaced with '_'; names over 64 characters are truncated to 64.

    If `reserved_names` is given (a mutable set the caller shares across every name it sanitizes
    in the same run -- both names already configured on the live FMC and names already assigned
    earlier in this same pass), and the sanitized result collides with something already in that
    set even though the ORIGINAL name was different, a numeric suffix ("_2", "_3", ...) is
    appended until the result is unique (via _dedupe_name()), and the final chosen name is added
    to `reserved_names` before returning.

    This exists because two different ASA object names that happen to sanitize to the identical
    64-char (or shorter) FMC name -- extremely common with long auto-generated names that only
    differ after character 64, or two names containing different invalid characters in the same
    position -- would otherwise silently collide: whichever is processed second overwrites the
    first in parsed_data's dict before either payload is even built, permanently losing the first
    object's definition and silently redirecting every NAT/ACL/group reference to it onto the
    second object's value instead.

    A name that needs NO sanitizing (unchanged, <=64 chars) is never de-collided HERE even if
    it's already in reserved_names -- by itself that's the normal "this exact object already
    exists on FMC, reuse it" case, handled elsewhere via uuid_map lookup. But see
    sanitize_parsed_names()'s `value_mismatch_names` parameter: an unchanged name IS force-renamed
    (via _dedupe_name() directly, bypassing this function) when the existing FMC object of that
    exact name turns out to have a DIFFERENT value/membership than the ASA source -- reusing it
    in that case would be silently wrong, not a legitimate reuse. See
    detect_same_name_value_mismatches().

    Returns (sanitized_name, was_changed, was_deduplicated). was_deduplicated is True only when a
    numeric de-collision suffix had to be appended.
    """
    base = _FMC_NAME_SANITIZE_RE.sub('_', name)
    if len(base) > 64:
        base = base[:64]

    if reserved_names is None or base == name:
        return base, base != name, False

    candidate, deduped = _dedupe_name(base, reserved_names)
    return candidate, candidate != name, deduped


def _resolve_placeholders(value, placeholder_map):
    """Recursively walk a wire payload (dict/list/scalar) and replace any string that exactly
    matches a "pending-uuid-<name>" placeholder with the real FMC UUID it now resolves to.

    A plan-mode run freezes forward references (e.g. a network group's member "id", or a NAT
    rule's originalSource/translatedNetwork "id") as f"pending-uuid-{fmc_name}" placeholders,
    because the real UUID doesn't exist yet -- the referenced object hasn't been created. At
    apply time (see FMCReplicator.apply_push_batches()), batches are replayed in the exact same
    order they were planned in, so by the time a batch referencing an earlier placeholder is
    sent, that earlier batch has (assuming it was approved and pushed, possibly in a prior,
    resumed run) already been created and its real UUID is known -- this substitutes it in place
    of the placeholder, everywhere it appears in the payload, before the batch is sent.

    Only strings present as keys in placeholder_map are touched; a real UUID (already-existing,
    reused-by-name FMC object) or a placeholder for a batch that hasn't been pushed yet (a bug,
    or a payload referencing something out of POST order) is left exactly as-is -- the latter
    will simply fail against the live FMC with a clear "invalid reference" error rather than
    silently sending a bogus "pending-uuid-..." string.
    """
    if isinstance(value, dict):
        return {k: _resolve_placeholders(v, placeholder_map) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_placeholders(v, placeholder_map) for v in value]
    if isinstance(value, str) and value in placeholder_map:
        return placeholder_map[value]
    return value


def _asa_network_object_signature(obj):
    """Build the same 'Type:value' signature string FMCReplicator.pre_fetch_existing_objects()
    builds for an existing FMC Host/Network/Range/FQDN object, from an ASA parsed_data
    network_objects[name] entry -- so the two can be compared directly for
    detect_same_name_value_mismatches(). Returns None if the object has no comparable value.
    """
    obj_type = obj.get("type")
    if obj_type == "host":
        val = obj.get("value")
        return f"Host:{val}" if val else None
    if obj_type == "subnet":
        ip, mask = obj.get("ip"), obj.get("mask")
        if not ip or not mask:
            return None
        try:
            cidr = ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen
            return f"Network:{ip}/{cidr}"
        except (ValueError, TypeError, ipaddress.AddressValueError):
            return f"Network:{ip}/{mask}"
    if obj_type == "range":
        start, end = obj.get("start"), obj.get("end")
        return f"Range:{start}-{end}" if start and end else None
    if obj_type == "fqdn":
        val = obj.get("value")
        return f"FQDN:{val}" if val else None
    return None


def _asa_service_object_signature(obj):
    """Same idea as _asa_network_object_signature() but for parsed_data service_objects[name],
    matching the "ProtocolPortObject:PROTO:port" / "ICMPV4Object:type:code" /
    "ProtocolPortObject:protocol" key format pre_fetch_existing_objects()/_object_value_key() use
    (STANDALONE FIX: TCP/UDP ports are both "ProtocolPortObject" on FMC, keyed by protocol+port --
    see those functions' docstrings). Returns None for anything with no single-object FMC
    equivalent (e.g. protocol tcp-udp, or an incomplete spec) -- those can never legitimately
    match an existing FMC object 1:1 anyway.
    """
    proto_l = (obj.get("protocol") or "").lower()
    if proto_l in ("tcp", "udp"):
        op, val = obj.get("port_operator"), obj.get("port_value")
        if not op or val is None:
            return None
        port_val = val.replace(" ", "-") if op == "range" else _resolve_asa_named_port(val, proto_l)
        return f"ProtocolPortObject:{proto_l.upper()}:{port_val}"
    if proto_l in ("icmp", "icmp6"):
        fmc_type = "ICMPV4Object" if proto_l == "icmp" else "ICMPV6Object"
        return f"{fmc_type}:{obj.get('icmp_type')}:{obj.get('icmp_code')}"
    if proto_l and proto_l != "tcp-udp":
        return f"ProtocolPortObject:{obj.get('protocol')}"
    return None


def _asa_group_member_signature(members):
    """Build the same sorted 'object:name' / 'literal:Type:value' signature string
    pre_fetch_existing_objects() builds for an existing FMC NetworkGroup/PortObjectGroup's
    "objects"/"literals" arrays, from an ASA parsed_data object_groups[name] member list (network
    groups) or service_groups[name]["items"] (service groups, expected to already be normalized
    to "object"/"group" entries by expand_literal_service_group_members()). FMC's own signature
    building doesn't distinguish a plain object reference from a nested-group reference (both just
    land in "objects"), so "object" and "group" ASA member types map to the same "object:<name>"
    entry here to match.
    """
    sig = []
    for m in members:
        m_type = m.get("type")
        if m_type in ("object", "group"):
            sig.append(f"object:{m.get('value')}")
        elif m_type == "host":
            sig.append(f"literal:Host:{m.get('value')}")
        elif m_type == "subnet":
            ip, mask = m.get("ip"), m.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen
                sig.append(f"literal:Network:{ip}/{cidr}")
            except (ValueError, TypeError, ipaddress.AddressValueError):
                sig.append(f"literal:Network:{ip}/{mask}")
    sig.sort()
    return ",".join(sig)


def _object_value_key(payload):
    """STANDALONE addition. Given an FMC object payload as produced by
    translate_network_objects_to_fmc()/translate_service_objects_to_fmc() -- BEFORE DTA_-tagging,
    i.e. still carrying its original ASA-derived name -- return (fmc_type, value_key_suffix) in
    the exact key format FMCToolkit.pre_fetch_existing_objects() builds for value_map/
    dta_value_map (see that method's obj_type branches). The two formats must match
    byte-for-byte, or resolve_existing_by_fingerprint()/classify_objects()'s same-name-same-value
    check silently misses matches that are actually identical. Returns (fmc_type, None) for a
    payload type with no single-value FMC identity (shouldn't occur for anything the translate_*
    functions above actually emit).
    """
    fmc_type = payload.get("type")
    if fmc_type in ("Host", "Network", "Range", "FQDN"):
        val = payload.get("value")
        return (fmc_type, val) if val not in (None, "") else (fmc_type, None)
    if fmc_type in ("ICMPV4Object", "ICMPV6Object"):
        return (fmc_type, f"{payload.get('icmpType')}:{payload.get('code')}")
    if fmc_type == "ProtocolPortObject":
        # STANDALONE FIX: TCP/UDP ports and protocol-only objects (esp/gre/eigrp/...) share this
        # one FMC type -- a TCP port object and a protocol-only object for the same protocol
        # string ("TCP") must never collide under the same key, and a TCP port 443 object must
        # never collide with a TCP port 80 object either. Key on protocol+port when a port is
        # present (an actual port object); protocol alone otherwise (a protocol-only object, e.g.
        # ESP/GRE, which has no port field at all).
        proto = payload.get("protocol")
        port = payload.get("port")
        if proto in (None, ""):
            return (fmc_type, None)
        return (fmc_type, f"{proto}:{port}" if port not in (None, "") else proto)
    return (fmc_type, None)


def _group_payload_signature(payload):
    """STANDALONE addition. Given an FMC group payload as produced by
    translate_network_groups_to_fmc()/translate_service_groups_to_fmc() -- BEFORE
    _resolve_group_object_ids() rewrites "objects" entries from name-based to id-based -- return
    the same sorted 'object:name' / 'literal:Type:value' signature string
    pre_fetch_existing_objects() builds for an existing FMC group's current "objects"/"literals"
    arrays. MUST be called before _resolve_group_object_ids() runs on this payload, since that
    function drops the "name" key this reads. Returns "" for a group with no members.
    """
    sig = []
    for obj in payload.get("objects", []) or []:
        sig.append(f"object:{obj.get('name')}")
    for lit in payload.get("literals", []) or []:
        sig.append(f"literal:{lit.get('type')}:{lit.get('value')}")
    sig.sort()
    return ",".join(sig)


def _group_dependency_layers(payloads, group_type_name):
    """STANDALONE addition -- Kahn's-algorithm topological layering of group payloads by
    nested-group dependency, factored out of _post_groups_in_dependency_order() so
    classify_groups()/validate_groups() can use the exact same ordering. Those two need it for a
    different reason than the actual push does: a group's *fingerprint signature* can only be
    trusted once every nested-group member it references has ALREADY been resolved to a real FMC
    identity (either because it already existed, or because an earlier layer in this same pass
    just matched/created it) -- see _group_payload_signature_resolved(). Processing name-only
    payloads in dependency order, layer by layer, is what makes that possible without anything
    having been pushed yet.

    Returns a list of layers (each a list of payloads) such that no payload in layer N nests
    another payload from `payloads` that appears in layer N or later.
    """
    remaining = {p["name"]: p for p in payloads}
    layers = []
    while remaining:
        ready = []
        for name, payload in remaining.items():
            deps = [o.get("name") for o in payload.get("objects", []) if o.get("type") == group_type_name]
            unmet = [d for d in deps if d in remaining and d != name]
            if not unmet:
                ready.append(name)
        if not ready:
            # Circular/unexpected shape -- same fallback _post_groups_in_dependency_order() always
            # used: process everything left as one final layer rather than hang.
            ready = list(remaining.keys())
        layers.append([remaining.pop(name) for name in ready])
    return layers


def _group_payload_signature_resolved(payload, toolkit):
    """STANDALONE addition -- id-based equivalent of _group_payload_signature(), used everywhere a
    NOT-YET-PUSHED payload's member signature needs to be compared against an EXISTING FMC group
    (the fingerprint matching classify_groups()/validate_groups() do). Every named member
    ("objects" entry) is resolved through toolkit.uuid_map to its actual current FMC id before the
    signature is built -- see pre_fetch_existing_objects()'s STANDALONE FIX comment for why
    comparing raw ASA names directly never works once a referenced object/group has been
    DTA_-renamed by an earlier run.

    Call this in dependency order (see _group_dependency_layers()) so a nested-group member that
    was itself just matched/resolved earlier in the SAME pass is already in toolkit.uuid_map by the
    time its parent's signature is built. A member that can't be resolved gets a distinct
    "!unresolved!<name>" marker instead of silently falling back to its raw name -- guaranteeing
    this signature can never accidentally equal a real id-based signature, so an unresolved member
    correctly prevents any fingerprint match rather than risking a false one.
    """
    sig = []
    for obj in payload.get("objects", []) or []:
        name = obj.get("name")
        uuid = toolkit.uuid_map.get(name)
        sig.append(f"object:{uuid}" if uuid else f"object:!unresolved!{name}")
    for lit in payload.get("literals", []) or []:
        sig.append(f"literal:{lit.get('type')}:{lit.get('value')}")
    sig.sort()
    return ",".join(sig)


def _group_payload_signature_from_ids(payload):
    """STANDALONE addition -- id-based signature for a payload whose 'objects' entries have
    ALREADY been rewritten to {'id': ..., 'type': ...} by _resolve_group_object_ids(). This is the
    post-resolution counterpart to _group_payload_signature_resolved(): by the point
    _post_groups_in_dependency_order() calls post_objects_bulk() for a given layer, every member
    (including a nested group created earlier in this SAME dependency-ordered push) already carries
    its real id directly on the payload, so no separate toolkit.uuid_map lookup is needed -- this is
    what step2/step4's live-push dedup_check_fn uses.
    """
    sig = []
    for obj in payload.get("objects", []) or []:
        sig.append(f"object:{obj.get('id')}")
    for lit in payload.get("literals", []) or []:
        sig.append(f"literal:{lit.get('type')}:{lit.get('value')}")
    sig.sort()
    return ",".join(sig)


def translate_network_objects_to_fmc(parsed_data):
    payloads = []
    for name, obj in parsed_data.get("network_objects", {}).items():
        obj_type = obj.get("type")
        val = obj.get("value")
        fmc_type = "Host"
        fmc_val = val

        if obj_type == "subnet":
            fmc_type = "Network"
            ip = obj.get("ip")
            mask = obj.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}").prefixlen
                fmc_val = f"{ip}/{cidr}"
            except (ValueError, TypeError, ipaddress.AddressValueError):
                fmc_val = f"{ip}/24"
        elif obj_type == "range":
            fmc_type = "Range"
            fmc_val = f"{obj.get('start')}-{obj.get('end')}"
        elif obj_type == "fqdn":
            fmc_type = "FQDN"
            fmc_val = val

        # Name is already sanitized if sanitize_parsed_names() was called
        payloads.append({
            "name": name,
            "type": fmc_type,
            "value": fmc_val,
            "description": f"Replicated from source configuration"
        })
    return payloads



def translate_service_objects_to_fmc(parsed_data):
    """Translate parsed_data['service_objects'] (both ASA-named objects and the synthesized
    literal-derived ones added by expand_literal_service_group_members()) into FMC object
    payloads.

    Previously this silently `continue`d (dropped) anything that wasn't TCP or UDP -- ICMP
    objects and any other IP-protocol service object (esp, gre, eigrp, a raw protocol number,
    etc.) vanished with no log entry at all. Now every protocol the parser recognizes gets a
    best-effort FMC payload; the only remaining silent-ish case (standalone `object service`
    with protocol tcp-udp) is explicitly logged rather than dropped quietly, because it has no
    single FMC object equivalent under this tool's 1-name-to-1-object mapping.
    """
    payloads = []
    for name, obj in parsed_data.get("service_objects", {}).items():
        proto_l = (obj.get("protocol") or "").lower()

        if proto_l in ("tcp", "udp"):
            op = obj.get("port_operator")
            val = obj.get("port_value")
            if not op or val is None:
                # e.g. a bare "service tcp" with no destination clause -- nothing to build a
                # meaningful FMC port object from.
                logger.warning(f"  [SERVICE OBJECT] '{name}': {proto_l} with no destination port "
                                f"clause has no FMC port-object equivalent and was NOT migrated.")
                continue
            # STANDALONE FIX: FMC has no "TCPPortObject"/"UDPPortObject" type at all -- confirmed
            # live against a real FMC (7.2.5): both endpoints 404. TCP and UDP ports are a single
            # unified "ProtocolPortObject" type, distinguished by an explicit "protocol" field;
            # its "port" value must be numeric, so an `eq <name>` clause (e.g. "https") needs
            # resolving first -- see _resolve_asa_named_port()'s docstring for why.
            port_val = val.replace(" ", "-") if op == "range" else _resolve_asa_named_port(
                val, proto_l, context_name=name, context_label="SERVICE OBJECT")
            payloads.append({
                "name": name,
                "type": "ProtocolPortObject",
                "protocol": proto_l.upper(),
                "port": port_val,
                "description": "Replicated from source configuration"
            })
        elif proto_l in ("icmp", "icmp6"):
            fmc_type = "ICMPV4Object" if proto_l == "icmp" else "ICMPV6Object"
            payload = {
                "name": name,
                "type": fmc_type,
                "description": "Replicated from source configuration"
            }
            if obj.get("icmp_type") not in (None, ""):
                payload["icmpType"] = obj["icmp_type"]
            if obj.get("icmp_code") not in (None, ""):
                payload["code"] = obj["icmp_code"]
            payloads.append(payload)
        elif proto_l == "tcp-udp":
            # A standalone `object service` (not a group member) with protocol tcp-udp has no
            # single FMC object type -- it would need two objects (TCP + UDP), and every
            # NAT/ACL/group reference to this one ASA name would need to fan out to both, which
            # this tool's simple name->single-UUID mapping does not support. Flagged rather than
            # guessed. (Inside an object-group service, the same case IS handled correctly --
            # see expand_literal_service_group_members, which fans a tcp-udp member out to two
            # separate group entries.)
            logger.warning(f"  [SERVICE OBJECT] '{name}' uses protocol tcp-udp as a standalone "
                            f"object service -- FMC has no single equivalent object type; this "
                            f"was NOT migrated. Split it into separate TCP/UDP objects if needed.")
        elif proto_l:
            payloads.append({
                "name": name,
                "type": "ProtocolPortObject",
                "protocol": obj.get("protocol"),
                "description": "Replicated from source configuration"
            })
    return payloads



def translate_network_groups_to_fmc(parsed_data):
    payloads = []
    for group_name, members in parsed_data.get("object_groups", {}).items():
        objects_list = []
        literals_list = []
        
        for m in members:
            m_type = m.get("type")
            m_val = m.get("value")
            
            if m_type == "object":
                objects_list.append({
                    "name": m_val,
                    "type": "Host" 
                })
            elif m_type == "host":
                literals_list.append({
                    "type": "Host",
                    "value": m_val
                })
            elif m_type == "subnet":
                ip = m.get("ip")
                mask = m.get("mask")
                try:
                    cidr = ipaddress.ip_network(f"{ip}/{mask}").prefixlen
                    val_str = f"{ip}/{cidr}"
                except (ValueError, TypeError, ipaddress.AddressValueError):
                    val_str = f"{ip}/24"
                literals_list.append({
                    "type": "Network",
                    "value": val_str
                })
            elif m_type == "group":
                objects_list.append({
                    "name": m_val,
                    "type": "NetworkGroup"
                })
                
        payload = {
            "name": group_name,
            "type": "NetworkGroup",
            "description": f"Replicated from source configuration"
        }
        if objects_list:
            payload["objects"] = objects_list
        if literals_list:
            payload["literals"] = literals_list
            
        payloads.append(payload)
    return payloads



def translate_service_groups_to_fmc(parsed_data):
    """Translate parsed_data['service_groups'] into FMC PortObjectGroup payloads.

    Previously this only handled the "group" (nested group-object) member type -- "port"
    (port-object eq/range) and "service" (service-object ... destination ...) members, which
    make up the vast majority of real object-group service definitions, were silently ignored,
    so any group containing them was pushed to FMC as an empty PortObjectGroup.

    This function now expects to run AFTER expand_literal_service_group_members(), which
    rewrites every literal "port"/"service" member (and the "service_ref" named-reference
    member) into a uniform {"type": "object", "value": <name>} reference -- exactly like a
    "group" member, just pointing at a TCPPortObject/UDPPortObject/ICMPV4Object/ICMPV6Object/
    ProtocolPortObject instead of another PortObjectGroup. That means every member type the
    parser produces ends up handled here via exactly two branches: "object" and "group".

    Member references are emitted here as {"name": ..., "type": ...}; push_to_fmc() resolves
    "name" to the real FMC "id" via _resolve_group_object_ids() once the referenced objects have
    actually been created (FMC's PortObjectGroup API requires id-based references, not name).
    """
    payloads = []
    for group_name, group_info in parsed_data.get("service_groups", {}).items():
        objects_list = []
        for item in group_info.get("items", []):
            i_type = item.get("type")
            if i_type == "group":
                objects_list.append({
                    "name": item.get("value"),
                    "type": "PortObjectGroup"
                })
            elif i_type == "object":
                ref_name = item.get("value")
                objects_list.append({
                    "name": ref_name,
                    "type": _resolve_fmc_service_type(parsed_data, ref_name)
                })
            # Any other item shape at this point was already logged as unresolved by
            # expand_literal_service_group_members() and is intentionally omitted here rather
            # than guessed at.
        payload = {
            "name": group_name,
            "type": "PortObjectGroup",
            "description": "Replicated from source configuration"
        }
        if objects_list:
            payload["objects"] = objects_list

        payloads.append(payload)
    return payloads



def _resolve_fmc_object_type(parsed_data, name):
    """Return the correct FMC object 'type' string (Host/Network/Range/FQDN/NetworkGroup) for
    an ASA object/group name, based on how it was actually parsed.

    This must never be guessed from the object's *name string* (e.g. checking whether "host"
    appears as a substring) — ASA object names are typically auto-generated as "obj_<ip>" and
    essentially never contain the word "host", so a name-substring heuristic silently mis-types
    nearly every reference as "Network" even when the underlying object is a Host. For NAT rule
    references specifically, a type mismatch against the real FMC object type is a correctness
    bug that can cause the API to reject the payload or misapply the rule.
    """
    obj = parsed_data.get("network_objects", {}).get(name)
    if obj:
        return {"host": "Host", "subnet": "Network", "range": "Range", "fqdn": "FQDN"}.get(obj.get("type"), "Network")
    if name in parsed_data.get("object_groups", {}):
        return "NetworkGroup"
    # Object not found in parsed data — shouldn't normally happen since the caller only reaches
    # here after a successful uuid_map lookup keyed by the same name, but fall back safely.
    logger.warning(f"  [TYPE] Could not resolve FMC object type for '{name}' from parsed data; defaulting to 'Network'.")
    return "Network"



def _service_value_key_from_object(obj):
    """Build the same value-based dedup key used by expand_literal_service_group_members() for
    an already-named parsed_data['service_objects'] entry, so a literal group member that
    matches an existing named object's value reuses that name instead of creating a duplicate.
    """
    protocol = (obj.get("protocol") or "").lower()
    if protocol in ("tcp", "udp"):
        op, val = obj.get("port_operator"), obj.get("port_value")
        if op and val is not None:
            return f"{protocol.upper()}:{op}:{val}"
        return None
    if protocol in ("icmp", "icmp6"):
        return f"{protocol.upper()}:{obj.get('icmp_type')}:{obj.get('icmp_code')}"
    if protocol:
        return f"PROTO:{protocol}"
    return None



def _synth_service_name(fmc_kind, spec):
    """Deterministic, FMC-safe name for an auto-materialized service object (see
    expand_literal_service_group_members). Prefixed with AUTO_SVC_ so it's never mistaken for a
    name that came from the source ASA config.
    """
    protocol = (spec.get("protocol") or "unk").upper()
    if fmc_kind in ("TCPPortObject", "UDPPortObject"):
        op = (spec.get("port_operator") or "eq").upper()
        val = str(spec.get("port_value") or "").replace(" ", "_").replace("-", "_")
        base = f"AUTO_SVC_{protocol}_{op}_{val}"
    elif fmc_kind in ("ICMPV4Object", "ICMPV6Object"):
        t = spec.get("icmp_type") or "any"
        c = spec.get("icmp_code")
        suffix = f"_{t}_{c}" if c else f"_{t}"
        base = f"AUTO_SVC_ICMP{'6' if fmc_kind == 'ICMPV6Object' else ''}{suffix}"
    else:
        base = f"AUTO_SVC_PROTO_{protocol}"
    return sanitize_fmc_name(base)[0]



def expand_literal_service_group_members(parsed_data):
    """Materialize a named, deduplicated FMC service object for every LITERAL (unnamed) member
    of every `object-group service` group, and rewrite the member in place to a
    {"type": "object", "value": <name>} reference -- exactly like an ASA `service-object object
    X` reference.

    Why this exists: ASA `object-group service` groups can contain inline literal specs --
    `port-object eq/range ...` (only inside a tcp/udp/tcp-udp-qualified group) and
    `service-object <protocol> [source ...] [destination ...]` / `service-object icmp[6] [...]`
    (inside an unqualified group) -- with no backing named object anywhere in the source config.
    FMC's PortObjectGroup API has no literal-member equivalent: every member must be a reference
    (id + type) to a separately-created, named TCPPortObject / UDPPortObject / ICMPV4Object /
    ICMPV6Object / ProtocolPortObject (confirmed against Cisco's own accepted PortObjectGroup POST
    body, which only ever contains an "objects" array of {id, type} references -- unlike
    NetworkGroup, there is no "literals" array for this endpoint). Previously,
    translate_service_groups_to_fmc() only handled the "group" (nested group-object) member type
    and silently dropped every "port"/"service" literal -- this function is what makes those
    members translatable at all, by giving them a real, referenceable FMC object first.

    Must run BEFORE sanitize_parsed_names() and before translate_service_objects_to_fmc() /
    translate_service_groups_to_fmc(). Mutates parsed_data in place. Returns a list of
    (group_name, item) pairs that could not be confidently translated (e.g. a source-port-only
    clause with no FMC port-object equivalent) -- these are logged loudly, never silently
    dropped.
    """
    service_objects = parsed_data.setdefault("service_objects", {})
    service_groups = parsed_data.get("service_groups", {})
    if not service_groups:
        return []

    value_to_name = {}
    for name, obj in service_objects.items():
        vk = _service_value_key_from_object(obj)
        if vk:
            value_to_name.setdefault(vk, name)

    unresolved = []

    def get_or_create(value_key, fmc_kind, spec):
        existing = value_to_name.get(value_key)
        if existing:
            return existing
        base = _synth_service_name(fmc_kind, spec)
        synth_name = base
        n = 2
        while synth_name in service_objects:
            synth_name = f"{base}_{n}"
            n += 1
        service_objects[synth_name] = spec
        value_to_name[value_key] = synth_name
        return synth_name

    def blank_spec(protocol, **overrides):
        spec = {
            "protocol": protocol, "port_operator": None, "port_value": None,
            "source_operator": None, "source_value": None,
            "icmp_type": None, "icmp_code": None,
        }
        spec.update(overrides)
        return spec

    for group_name, group_info in service_groups.items():
        group_protocol = (group_info.get("protocol") or "").lower()
        if group_protocol == "mixed":
            group_protocol = ""
        new_items = []

        for item in group_info.get("items", []):
            i_type = item.get("type")

            if i_type in ("object", "group"):
                new_items.append(item)
                continue

            if i_type == "service_ref":
                new_items.append({"type": "object", "value": item.get("value")})
                continue

            if i_type == "port":
                # Only valid inside a protocol-qualified group (tcp/udp/tcp-udp header).
                protocols = ["tcp", "udp"] if group_protocol == "tcp-udp" else [group_protocol or "tcp"]
                op, val = item.get("operator"), item.get("value")
                for proto in protocols:
                    vk = f"{proto.upper()}:{op}:{val}"
                    fmc_kind = "TCPPortObject" if proto == "tcp" else "UDPPortObject"
                    spec = blank_spec(proto, port_operator=op, port_value=val)
                    new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                continue

            if i_type == "service":
                protocol = (item.get("protocol") or "").lower()
                dst_op, dst_val = item.get("operator"), item.get("value")
                src_op, src_val = item.get("source_operator"), item.get("source_value")
                icmp_type, icmp_code = item.get("icmp_type"), item.get("icmp_code")

                if protocol in ("tcp", "udp", "tcp-udp"):
                    if not dst_op and src_op:
                        logger.warning(
                            f"  [SERVICE GROUP] '{group_name}': service-object with a SOURCE port "
                            f"only ({protocol} source {src_op} {src_val}) has no FMC port-object "
                            f"equivalent and was NOT migrated -- review manually.")
                        unresolved.append((group_name, item))
                        continue
                    protocols = ["tcp", "udp"] if protocol == "tcp-udp" else [protocol]
                    for proto in protocols:
                        fmc_kind = "TCPPortObject" if proto == "tcp" else "UDPPortObject"
                        if dst_op:
                            vk = f"{proto.upper()}:{dst_op}:{dst_val}"
                            spec = blank_spec(proto, port_operator=dst_op, port_value=dst_val)
                        else:
                            # Bare protocol, no ports at all (matches any tcp/udp port). FMC has
                            # no "any port" literal here; the closest faithful equivalent is a
                            # ProtocolPortObject for that protocol.
                            vk = f"PROTO:{proto}"
                            fmc_kind = "ProtocolPortObject"
                            spec = blank_spec(proto)
                        new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                    continue

                if protocol in ("icmp", "icmp6"):
                    vk = f"{protocol.upper()}:{icmp_type}:{icmp_code}"
                    fmc_kind = "ICMPV4Object" if protocol == "icmp" else "ICMPV6Object"
                    spec = blank_spec(protocol, icmp_type=icmp_type, icmp_code=icmp_code)
                    new_items.append({"type": "object", "value": get_or_create(vk, fmc_kind, spec)})
                    continue

                # Any other named/numbered IP protocol (esp, gre, ah, eigrp, ospf, ip, 50, ...).
                vk = f"PROTO:{protocol}"
                spec = blank_spec(protocol)
                new_items.append({"type": "object", "value": get_or_create(vk, "ProtocolPortObject", spec)})
                continue

            logger.warning(f"  [SERVICE GROUP] '{group_name}': unrecognized member {item!r} was "
                            f"NOT migrated -- review manually.")
            unresolved.append((group_name, item))

        group_info["items"] = new_items

    if unresolved:
        affected_groups = len({g for g, _ in unresolved})
        logger.warning(f"[SERVICE GROUP] {len(unresolved)} service-group member(s) across "
                        f"{affected_groups} group(s) could not be translated to an FMC object -- "
                        f"see warnings above. Those groups will be created on FMC with FEWER "
                        f"members than the source ASA config.")
    return unresolved



def _resolve_fmc_service_type(parsed_data, name):
    """Return the FMC object 'type' string for an ASA service-object/group name, based on how it
    was parsed (mirrors _resolve_fmc_object_type() for network objects/groups).
    """
    obj = parsed_data.get("service_objects", {}).get(name)
    if obj:
        proto = (obj.get("protocol") or "").lower()
        # STANDALONE FIX: TCP and UDP ports are both "ProtocolPortObject" on FMC -- see
        # translate_service_objects_to_fmc()'s matching comment for the live-confirmed reason.
        if proto in ("tcp", "udp"):
            return "ProtocolPortObject"
        if proto == "icmp":
            return "ICMPV4Object"
        if proto == "icmp6":
            return "ICMPV6Object"
        if proto:
            return "ProtocolPortObject"
    if name in parsed_data.get("service_groups", {}):
        return "PortObjectGroup"
    logger.warning(f"  [TYPE] Could not resolve FMC service-object type for '{name}' from parsed "
                    f"data; defaulting to 'ProtocolPortObject'.")
    return "ProtocolPortObject"



def _resolve_group_object_ids(payloads, uuid_map, label):
    """FMC group 'objects' array members must be referenced by id, not name (confirmed against
    Cisco's own accepted PortObjectGroup POST body: {"type": "...", "id": "..."} -- no "literals"
    or name-only form exists for that endpoint). translate_network_groups_to_fmc() and
    translate_service_groups_to_fmc() build their "objects" list with "name" (needed by the
    offline Terraform/Ansible output, which addresses resources by name) — this resolves each
    member's real FMC id from uuid_map (populated by the object-creation step that always runs
    immediately before group creation in push_to_fmc) before the payload is POSTed.

    A member whose id can't be resolved (its underlying object failed to create, or was skipped)
    is dropped from the group instead of being posted with a dangling/invalid reference, and
    logged loudly so the gap is visible in the migration report instead of causing an opaque
    FMC 400 error or a group that's silently missing a member.
    """
    for payload in payloads:
        objs = payload.get("objects")
        if not objs:
            continue
        resolved = []
        for o in objs:
            ref_name = o.get("name")
            uuid = uuid_map.get(ref_name)
            if not uuid:
                logger.warning(f"  [{label}] Group '{payload.get('name')}': member '{ref_name}' "
                                f"has no FMC UUID (its object was not created) -- omitted from "
                                f"the group instead of posted with a dangling reference.")
                continue
            resolved.append({"id": uuid, "type": o.get("type")})
        if resolved:
            payload["objects"] = resolved
        else:
            payload.pop("objects", None)
    return payloads



def classify_objects(toolkit, payloads, category):
    """STANDALONE addition -- the shared create-vs-reuse decision every step1/step3 script needs,
    written once here instead of four times. Call this AFTER translate_network_objects_to_fmc()/
    translate_service_objects_to_fmc(), BEFORE post_objects_bulk() (its result is what
    post_objects_bulk() should actually be given).

    Every payload lands in exactly one of four buckets, each recorded in toolkit.log_summary so
    nothing is silently skipped or silently renamed:

      1. SAME NAME, SAME VALUE already on FMC (any origin -- not just this toolkit's own earlier
         output) -- SKIPPED, the existing object's UUID is reused. This is what makes a fresh run
         against an FMC that already has matching hand-configured objects safe, not just a resume.
      2. SAME NAME, DIFFERENT VALUE already on FMC -- this name is already claimed by something
         else. Reusing it would silently attach the wrong value to every NAT/ACL/group that
         references this name; overwriting it would silently corrupt whatever else owns it.
         Neither is safe, so the payload is renamed (same numeric-suffix mechanism
         sanitize_fmc_name()/_dedupe_name() use elsewhere) and queued to CREATE under the new
         name -- loudly: a RENAMED_DUE_TO_CONFLICT entry plus a logger.warning(), never silent.
      3. DIFFERENT NAME, but a value-identical object already exists on FMC bearing this
         toolkit's own DTA_/Deployed_Through_API fingerprint -- SKIPPED, reused. This is the
         resume-safety case: an earlier run of this exact category already created it.
      4. Nothing on FMC matches this name or this fingerprinted value -- queued to CREATE under
         its original name (DTA_ prefix + description tag are applied later, inside
         post_objects_bulk()).

    Returns (to_create, skipped): to_create is the payload list to hand to post_objects_bulk();
    skipped is a list of (orig_name, fmc_name, uuid) tuples for anything reused instead of sent,
    for a caller that wants its own extra reporting beyond toolkit.log_summary.
    """
    to_create = []
    skipped = []
    reserved_names = set(toolkit.uuid_map.keys())

    for payload in payloads:
        orig_name = payload.get("name")
        fmc_type, value_suffix = _object_value_key(payload)
        this_sig = f"{fmc_type}:{value_suffix}"

        existing_uuid = toolkit.uuid_map.get(orig_name) if orig_name else None
        if existing_uuid is not None:
            existing_sig = toolkit.existing_object_signatures.get(orig_name)
            if existing_sig == this_sig:
                skipped.append((orig_name, orig_name, existing_uuid))
                toolkit.log_summary[category].append({
                    "status": "SKIPPED", "name": orig_name, "fmc_name": orig_name,
                    "type": fmc_type, "uuid": existing_uuid,
                    "detail": "An object with this exact name and the same value already "
                              "exists on FMC -- reused, not recreated.",
                })
            else:
                new_name, _ = _dedupe_name(orig_name, reserved_names)
                renamed = dict(payload)
                renamed["name"] = new_name
                to_create.append(renamed)
                toolkit.log_summary[category].append({
                    "status": "RENAMED_DUE_TO_CONFLICT", "name": orig_name, "fmc_name": new_name,
                    "type": fmc_type, "uuid": None,
                    "detail": f"An FMC object already named '{orig_name}' has a DIFFERENT value "
                              f"({existing_sig or 'unknown'}) than this one ({this_sig}) -- NOT "
                              f"reused and NOT overwritten. Created instead as '{new_name}'; "
                              f"every reference to '{orig_name}' in this migration now points at "
                              f"'{new_name}'.",
                })
                logger.warning(f"  [{category}] '{orig_name}': name conflict with an existing "
                                f"FMC object of a different value -- creating as '{new_name}' "
                                f"instead. Review this before deploying.")
            continue

        if value_suffix is not None:
            fp_match = toolkit.resolve_existing_by_fingerprint(fmc_type, value_suffix)
            if fp_match:
                fmc_name, uuid = fp_match
                if orig_name:
                    toolkit.uuid_map[orig_name] = uuid
                    toolkit.newly_created_names[orig_name] = fmc_name
                skipped.append((orig_name, fmc_name, uuid))
                toolkit.log_summary[category].append({
                    "status": "SKIPPED", "name": orig_name, "fmc_name": fmc_name,
                    "type": fmc_type, "uuid": uuid,
                    "detail": "Already present on FMC as this toolkit's own earlier output "
                              "(recognized by value + DTA_/Deployed_Through_API fingerprint), "
                              "not recreated.",
                })
                continue

        to_create.append(payload)
        if orig_name:
            reserved_names.add(orig_name)

    return to_create, skipped


def classify_groups(toolkit, payloads, category, fmc_group_type):
    """STANDALONE addition -- group-level equivalent of classify_objects(). Call this AFTER
    translate_network_groups_to_fmc()/translate_service_groups_to_fmc(), BEFORE
    _resolve_group_object_ids()/_post_groups_in_dependency_order() -- this reads
    payload["objects"][*]["name"], which _resolve_group_object_ids() overwrites/removes.

    Same four-bucket logic as classify_objects(), except a group's "same value" match requires
    its FULL, exact member signature to match -- a partial member overlap is deliberately treated
    as bucket 2 (a conflicting same-name group: renamed and created, never silently skipped --
    that would hide a missing member -- and never silently unioned/overwritten -- that would
    silently change membership someone else owns).

    STANDALONE FIX: `payloads` is now processed in nested-group DEPENDENCY ORDER (see
    _group_dependency_layers()), and each group's member signature is built with
    _group_payload_signature_resolved() (id-based) instead of the raw name-based
    _group_payload_signature(). Every object/group this toolkit creates is always given a
    DTA_-prefixed wire name, so a group nesting a named object or another group would otherwise
    NEVER be recognized as already-migrated on a fresh process/cold restart (its member
    signature would compare "OBJ_APP_SERVER" against the live FMC's actual "DTA_OBJ_APP_SERVER")
    -- silently recreating the same group over and over. Processing in dependency order also
    means a nested group matched/resolved earlier in this same pass is already in
    toolkit.uuid_map by the time the group that nests it is classified.

    fmc_group_type is "NetworkGroup" or "PortObjectGroup", passed explicitly rather than read per
    payload since every payload in one call is the same kind (one call per category).

    Returns (to_create, skipped), same shape as classify_objects().
    """
    to_create = []
    skipped = []
    reserved_names = set(toolkit.uuid_map.keys())

    for layer in _group_dependency_layers(payloads, fmc_group_type):
        for payload in layer:
            orig_name = payload.get("name")
            this_sig = _group_payload_signature_resolved(payload, toolkit)

            existing_uuid = toolkit.uuid_map.get(orig_name) if orig_name else None
            if existing_uuid is not None:
                existing_sig = toolkit.existing_group_id_signatures.get(orig_name)
                if existing_sig == this_sig:
                    skipped.append((orig_name, orig_name, existing_uuid))
                    toolkit.log_summary[category].append({
                        "status": "SKIPPED", "name": orig_name, "fmc_name": orig_name,
                        "type": fmc_group_type, "uuid": existing_uuid,
                        "detail": "A group with this exact name and identical membership already "
                                  "exists on FMC -- reused, not recreated.",
                    })
                else:
                    new_name, _ = _dedupe_name(orig_name, reserved_names)
                    renamed = dict(payload)
                    renamed["name"] = new_name
                    to_create.append(renamed)
                    toolkit.log_summary[category].append({
                        "status": "RENAMED_DUE_TO_CONFLICT", "name": orig_name, "fmc_name": new_name,
                        "type": fmc_group_type, "uuid": None,
                        "detail": f"An FMC group already named '{orig_name}' has DIFFERENT members "
                                  f"than this one (a partial overlap does not count as a match) -- "
                                  f"NOT reused and NOT overwritten. Created instead as '{new_name}'; "
                                  f"every reference to '{orig_name}' in this migration now points at "
                                  f"'{new_name}'.",
                    })
                    logger.warning(f"  [{category}] '{orig_name}': name conflict with an existing "
                                    f"FMC group of different membership -- creating as '{new_name}' "
                                    f"instead. Review this before deploying.")
                continue

            if this_sig:
                fp_match = toolkit.resolve_existing_group_by_fingerprint(fmc_group_type, this_sig)
                if fp_match:
                    fmc_name, uuid = fp_match
                    if orig_name:
                        toolkit.uuid_map[orig_name] = uuid
                        toolkit.newly_created_names[orig_name] = fmc_name
                    skipped.append((orig_name, fmc_name, uuid))
                    toolkit.log_summary[category].append({
                        "status": "SKIPPED", "name": orig_name, "fmc_name": fmc_name,
                        "type": fmc_group_type, "uuid": uuid,
                        "detail": "Already present on FMC as this toolkit's own earlier output "
                                  "(recognized by full member signature + "
                                  "DTA_/Deployed_Through_API fingerprint), not recreated.",
                    })
                    continue

            to_create.append(payload)
            if orig_name:
                reserved_names.add(orig_name)

    return to_create, skipped


def resolve_object_references(toolkit, parsed_data, names, kinds=("network",)):
    """STANDALONE addition -- used by step2/step4 to answer "does this leaf object this group
    references actually exist on the FMC?" for a name that this script run did NOT itself just
    create (e.g. it was created by an earlier run of step1/step3, in a completely separate
    process, and this script has no memory of that run beyond what's on the FMC right now).

    For every name in `names` not already in toolkit.uuid_map (pre_fetch_existing_objects()
    already covers the "an object of this exact name exists on FMC" case), this looks the name up
    in parsed_data (network_objects and/or service_objects, per `kinds`), translates it the same
    way translate_network_objects_to_fmc()/translate_service_objects_to_fmc() would, and checks
    resolve_existing_by_fingerprint() for a value-identical object carrying this toolkit's own
    DTA_/Deployed_Through_API tag -- exactly the same recognition step1/step3 already validated
    for the plain create-vs-skip case, just applied here to resolve a REFERENCE instead of
    deciding on a create. Every name resolved this way is seeded into toolkit.uuid_map so
    _resolve_group_object_ids() finds it later.

    Returns the set of names that could NOT be resolved either way -- i.e. that really do appear
    to be missing from the target FMC. Callers must only pass names that are actually SUPPOSED to
    be leaf objects of one of `kinds` (e.g. a network group's "object"-type members, never its
    "group"-type/nested-group members -- see step2/step4, which filter by member type before
    calling this). Given that contract, a name not found in parsed_data under any of `kinds`
    either is just as genuinely missing as one that IS defined there but doesn't resolve on the
    FMC -- there's no third possibility once the caller has already filtered out nested-group
    references, so both cases land in the returned set. STANDALONE FIX: an earlier version of
    this function silently treated "not found in parsed_data at all" as "not my problem, don't
    report it" -- which meant a group referencing a member object that was never defined ANYWHERE
    in the source file (a typo, or an object dropped from the config) sailed through un-flagged
    and got built with that member silently missing by _resolve_group_object_ids() -- exactly the
    silent gap this whole check exists to prevent.
    """
    missing = set()
    translators = {
        "network": ("network_objects", translate_network_objects_to_fmc),
        "service": ("service_objects", translate_service_objects_to_fmc),
    }
    for name in names:
        if name in toolkit.uuid_map:
            continue
        resolved = False
        for kind in kinds:
            spec = translators.get(kind)
            if not spec:
                continue
            collection_key, translate_fn = spec
            obj = parsed_data.get(collection_key, {}).get(name)
            if obj is None:
                continue
            payload = translate_fn({collection_key: {name: obj}})
            if not payload:
                continue
            fmc_type, value_suffix = _object_value_key(payload[0])
            if value_suffix is None:
                continue
            match = toolkit.resolve_existing_by_fingerprint(fmc_type, value_suffix)
            if match:
                fmc_name, uuid = match
                toolkit.uuid_map[name] = uuid
                resolved = True
                break
        if not resolved:
            missing.add(name)

    return missing


def find_groups_with_missing_members(group_payloads, missing_names):
    """STANDALONE addition -- {group_name: [missing_member_name, ...]} for every group in
    group_payloads that references a member (leaf object OR nested group -- caller decides what
    goes into `missing_names`) this run cannot resolve. A group with ANY missing member is meant
    to be excluded from creation entirely by the caller, not built incomplete -- building it
    anyway would silently drop that one member (see _resolve_group_object_ids(), which only logs
    a warning and continues), which is exactly the kind of silent gap this toolkit's validation
    philosophy forbids. Naming the group AND the missing member explicitly, before anything is
    sent, is the whole point of calling this ahead of _post_groups_in_dependency_order().
    """
    result = {}
    for payload in group_payloads:
        objs = payload.get("objects") or []
        missing_here = [o.get("name") for o in objs if o.get("name") in missing_names]
        if missing_here:
            result[payload.get("name")] = missing_here
    return result


def validate_objects(toolkit, payloads):
    """STANDALONE addition -- step7_validate_migration.py's read-only Cisco-grounded PASS/WARN/
    FAIL check for a list of translated object payloads (from translate_network_objects_to_fmc()/
    translate_service_objects_to_fmc()) against the live FMC's CURRENT state (toolkit.uuid_map/
    existing_object_signatures/value_map/dta_value_map, already populated by a fresh
    pre_fetch_existing_objects() call made THIS run -- never a cached/prior-run value). Never
    mutates toolkit state and never sends anything to the FMC -- validation only ever reads.

    Returns a list of {"name", "type", "verdict", "detail"} dicts. `verdict` is one of:
      PASS -- present on FMC with the correct value, either under its original ASA name, or
              under this toolkit's own DTA_-tagged name (recognized by value + fingerprint).
      WARN -- a value-matching object exists on FMC under a DIFFERENT name that does NOT carry
              this toolkit's fingerprint -- functionally present (references to it would still
              work if repointed), but not provably this migration's own output. Matches the
              "partially migrated" tier of Cisco's own Secure Firewall Migration Tool report
              taxonomy: present, but worth a human glance rather than an automatic pass.
      FAIL -- missing entirely, or an object of the exact expected name exists with a DIFFERENT
              value (something else owns that name) -- the "not migrated" tier.
    """
    results = []
    for payload in payloads:
        name = payload.get("name")
        fmc_type, value_suffix = _object_value_key(payload)
        expected_sig = f"{fmc_type}:{value_suffix}"

        if name in toolkit.uuid_map:
            existing_sig = toolkit.existing_object_signatures.get(name)
            if existing_sig == expected_sig:
                results.append({"name": name, "type": fmc_type, "verdict": "PASS",
                                 "detail": "Present on FMC under its original name with the correct value."})
            else:
                results.append({"name": name, "type": fmc_type, "verdict": "FAIL",
                                 "detail": f"An FMC object named '{name}' exists but its value "
                                           f"({existing_sig or 'unknown'}) does not match the "
                                           f"source config ({expected_sig})."})
            continue

        if value_suffix is not None:
            fp_match = toolkit.resolve_existing_by_fingerprint(fmc_type, value_suffix)
            if fp_match:
                fmc_name, _uuid = fp_match
                results.append({"name": name, "type": fmc_type, "verdict": "PASS",
                                 "detail": f"Present on FMC as '{fmc_name}' (this toolkit's own "
                                           f"earlier output, recognized by value + fingerprint)."})
                continue
            value_match = toolkit.value_map.get(f"{fmc_type}:{value_suffix}")
            if value_match:
                fmc_name, _uuid = value_match
                results.append({"name": name, "type": fmc_type, "verdict": "WARN",
                                 "detail": f"A value-matching object exists on FMC as '{fmc_name}', "
                                           f"but doesn't carry this toolkit's DTA_ tag -- present, "
                                           f"but not provably from this migration. Verify it's correct."})
                continue

        results.append({"name": name, "type": fmc_type, "verdict": "FAIL",
                         "detail": "Not found on FMC by name or by value -- appears to be missing."})
    return results


def validate_groups(toolkit, payloads, fmc_group_type):
    """STANDALONE addition -- group-level equivalent of validate_objects(). `payloads` must be
    the RAW output of translate_network_groups_to_fmc()/translate_service_groups_to_fmc(), BEFORE
    _resolve_group_object_ids() rewrites "objects" entries from name-based to id-based (same
    ordering requirement as classify_groups()).

    STANDALONE FIX: the caller MUST resolve every named LEAF member into toolkit.uuid_map before
    calling this (e.g. via resolve_object_references() -- see step7_validate_migration.py), and
    `payloads` must include every group of this type from the source file in one call so nested
    dependencies resolve within the pass. Groups are now processed in dependency order (see
    _group_dependency_layers()) using an id-based member signature
    (_group_payload_signature_resolved()) instead of a raw name-based one -- the same fix
    classify_groups() got, for the same reason: every object/group this toolkit creates is always
    DTA_-renamed, so comparing an ASA-original-name-based signature against the live FMC's actual
    (renamed) membership silently never matches for a group with a named member. A PASS here
    additionally seeds toolkit.uuid_map for the matched group (read-only bookkeeping, no FMC
    request sent) so a later group in this SAME pass that nests it can resolve it too.
    """
    results = []
    for layer in _group_dependency_layers(payloads, fmc_group_type):
        for payload in layer:
            name = payload.get("name")
            this_sig = _group_payload_signature_resolved(payload, toolkit)

            if name in toolkit.uuid_map:
                existing_sig = toolkit.existing_group_id_signatures.get(name)
                if existing_sig == this_sig:
                    results.append({"name": name, "type": fmc_group_type, "verdict": "PASS",
                                     "detail": "Present on FMC under its original name with identical membership."})
                else:
                    results.append({"name": name, "type": fmc_group_type, "verdict": "FAIL",
                                     "detail": f"An FMC group named '{name}' exists but its membership "
                                               f"does not match the source config."})
                continue

            if this_sig:
                fp_match = toolkit.resolve_existing_group_by_fingerprint(fmc_group_type, this_sig)
                if fp_match:
                    fmc_name, uuid = fp_match
                    toolkit.uuid_map[name] = uuid
                    results.append({"name": name, "type": fmc_group_type, "verdict": "PASS",
                                     "detail": f"Present on FMC as '{fmc_name}' (this toolkit's own "
                                               f"earlier output, recognized by full member signature "
                                               f"+ fingerprint)."})
                    continue
                value_match = toolkit.group_value_map.get(f"{fmc_group_type}:{this_sig}")
                if value_match:
                    fmc_name, _uuid = value_match
                    results.append({"name": name, "type": fmc_group_type, "verdict": "WARN",
                                     "detail": f"A membership-matching group exists on FMC as "
                                               f"'{fmc_name}', but doesn't carry this toolkit's DTA_ "
                                               f"tag -- present, but not provably from this migration."})
                    continue

            results.append({"name": name, "type": fmc_group_type, "verdict": "FAIL",
                             "detail": "Not found on FMC by name or by membership -- appears to be missing."})
    return results


def validate_nat_rules(payloads, existing_signatures, label_prefix, skipped_detail=None):
    """STANDALONE addition -- NAT-specific equivalent of validate_objects(), using the exact same
    value-based signature match step5_migrate_nat_rules.py's duplicate-prevention relies on (see
    _nat_rule_signature()/fetch_existing_nat_rule_signatures()) -- there is no fingerprint tier
    here (NAT rules have no name to tag), so the verdict set is just PASS/FAIL, plus INFO for
    anything that was never translatable in the first place (see translate_twice_nat_to_fmc()/
    translate_object_nat_to_fmc()'s `skipped` return value).
    """
    results = []
    for i, payload in enumerate(payloads):
        label = f"{label_prefix} #{i + 1}"
        sig = _nat_rule_signature(payload)
        if sig in existing_signatures:
            results.append({"name": label, "type": payload.get("type"), "verdict": "PASS",
                             "detail": "Present on FMC, matched by value (every referenced "
                                       "object/zone/service and option identical)."})
        else:
            results.append({"name": label, "type": payload.get("type"), "verdict": "FAIL",
                             "detail": "Not found on FMC by value -- appears to be missing."})
    for s in (skipped_detail or []):
        results.append({"name": f"{label_prefix} (source line {s['index']})", "type": None,
                         "verdict": "INFO",
                         "detail": f"Never migrated -- untranslatable: {s['reason']}. Raw: {s['raw']}"})
    return results


def _window_batch_state(resume_state, persist_fn, offset, layer_payloads, batch_size):
    """STANDALONE addition, shared by _post_groups_in_dependency_order() and
    post_objects_by_type() -- both split ONE logical category (a category label, e.g. "Network
    Objects") across several SEPARATE post_objects_bulk() calls (dependency layers for groups;
    one call per FMC sub-type -- Host/Network/Range/FQDN, or TCPPortObject/UDPPortObject/
    ICMPV4Object/etc -- for plain objects), and post_objects_bulk() numbers batches 0..N-1
    independently *within each call it's given*. Left unadjusted, a second/third/... call's batch
    0 would silently overwrite an earlier call's batch-0 record in the one shared state file
    (same "batches" dict, same key) -- not just losing history, but making a resumed run seed
    uuid_map from the WRONG call's created-object records for that key.

    This slices resume_state down to just the batch indices that belong to THIS call (re-based to
    0..N-1, exactly what post_objects_bulk() expects to see) and wraps persist_fn so records this
    call persists are written back at their true global batch_index. The caller is responsible
    for tracking the running offset across its own sequence of calls (each call's contribution is
    ceil(len(layer_payloads) / batch_size) batches) and incrementing it by the returned
    layer_batch_count after each call.

    Returns (windowed_resume_state, windowed_persist_fn, layer_batch_count).
    """
    layer_batch_count = math.ceil(len(layer_payloads) / batch_size) if layer_payloads else 0

    windowed_resume_state = None
    if resume_state:
        windowed_batches = {}
        for key, val in (resume_state.get("batches") or {}).items():
            try:
                k = int(key)
            except (TypeError, ValueError):
                continue
            if offset <= k < offset + layer_batch_count:
                windowed_batches[str(k - offset)] = val
        windowed_resume_state = {"batches": windowed_batches}

    windowed_persist_fn = None
    if persist_fn:
        def _windowed(record, _offset=offset, _persist_fn=persist_fn):
            record = dict(record)
            record["batch_index"] = record.get("batch_index", 0) + _offset
            _persist_fn(record)
        windowed_persist_fn = _windowed

    return windowed_resume_state, windowed_persist_fn, layer_batch_count


def post_objects_by_type(toolkit, payloads, type_endpoint_map, category, resume_state=None,
                          persist_fn=None, dedup_check_fn=None, batch_json_dir="output"):
    """STANDALONE addition -- shared by step1_migrate_network_objects.py and
    step3_migrate_service_objects.py. A single ASA object category actually maps to SEVERAL
    different FMC object types, each with its OWN bulk-create endpoint (Host/Network/Range/FQDN
    for network objects; TCPPortObject/UDPPortObject/ICMPV4Object/ICMPV6Object/ProtocolPortObject
    for service objects) -- post_objects_bulk() only ever POSTs to one endpoint per call, so this
    groups `payloads` by their "type" field and issues one post_objects_bulk() call per group,
    threading resume_state/persist_fn through _window_batch_state() so every sub-type's batches
    get a stable, globally unique slot in the one state file for this category (see
    _window_batch_state()'s docstring for why that matters).

    type_endpoint_map: {"Host": "/api/.../object/hosts", "Network": "/api/.../object/networks", ...}
    A payload whose "type" isn't a key in type_endpoint_map is skipped and logged loudly (never
    silently dropped) -- this should only happen if a translate_*_to_fmc() function is ever
    extended to emit a new FMC type this map hasn't been updated for.

    Iterates type_endpoint_map in insertion order (Python dicts preserve it) so the batch-index
    layout in the state file is deterministic run-to-run for the same caller -- callers should
    pass an explicitly-ordered dict, not build one from a set.
    """
    grouped = {}
    for p in payloads:
        grouped.setdefault(p.get("type"), []).append(p)

    unknown_types = set(grouped) - set(type_endpoint_map)
    for bad_type in unknown_types:
        items = grouped.pop(bad_type)
        for p in items:
            logger.warning(f"  [{category}] '{p.get('name')}': FMC type '{bad_type}' has no known "
                            f"bulk-create endpoint configured -- NOT sent.")
            toolkit.log_summary[category].append({
                "status": "FAILED", "name": p.get("name"), "type": bad_type, "uuid": None,
                "detail": f"No bulk-create endpoint configured for FMC type '{bad_type}' -- not sent.",
            })

    offset = 0
    for fmc_type, endpoint_path in type_endpoint_map.items():
        type_payloads = grouped.get(fmc_type)
        if not type_payloads:
            continue
        windowed_resume_state, windowed_persist_fn, layer_batch_count = _window_batch_state(
            resume_state, persist_fn, offset, type_payloads, toolkit.batch_size)
        toolkit.post_objects_bulk(endpoint_path, type_payloads, category,
                                   resume_state=windowed_resume_state,
                                   persist_fn=windowed_persist_fn,
                                   dedup_check_fn=dedup_check_fn,
                                   batch_json_dir=batch_json_dir)
        offset += layer_batch_count
        if toolkit.apply_aborted:
            break


def _post_groups_in_dependency_order(replicator, payloads, endpoint_path, category, group_type_name,
                                      resume_state=None, persist_fn=None, dedup_check_fn=None,
                                      batch_json_dir="output"):
    """POST group payloads in dependency order so a group that nests another NEW group of the
    same kind (a network group containing a "group-object" reference to another network group,
    or a service group nesting another service group) is only created after that nested group
    already has a real FMC UUID.

    Without this, a single bulk POST of every new group at once can't satisfy
    _resolve_group_object_ids() for a group that references a *sibling* new group, because
    id-resolution has to happen before any of them are actually posted -- the referenced
    sibling's UUID simply doesn't exist yet. That previously showed up as a silently dropped
    nested-group member (found via TestServiceObjectGroupTranslation while fixing the
    port/service-literal drop bug: OG_SVC_MIXED_2 nests OG_OTHER_SVC_GROUP_2, both new).

    ASA does not allow a group to reference itself directly or indirectly, so the nesting graph
    among `payloads` is a DAG; this does a simple layered topological sort (Kahn's algorithm) and
    issues one bulk POST per layer, so every dependency is resolved by the time its dependents
    are posted.

    STANDALONE FIX: this used to call replicator.post_objects_bulk() with only 3 positional
    arguments, silently dropping resume_state/persist_fn/dedup_check_fn for every nested-group
    dependency batch -- meaning a config with nested groups got NO resumability and NO
    fingerprint dedup for its group creation, even though step2/step4 asked for both. Each
    dependency layer is still a SEPARATE call to post_objects_bulk() (it has to be -- the next
    layer can't be built/posted until the previous one's real UUIDs exist), and that method
    numbers batches 0..N-1 *within its own call*. Left unadjusted, layer 2's batch 0 would
    silently overwrite layer 1's batch-0 record in the shared state file (same "batches" dict,
    same key) -- not just losing history, but making a resumed run seed uuid_map from the WRONG
    layer's created-object records for that key. A running batch_index_offset is threaded across
    layers so every batch in the whole dependency-ordered post gets a globally unique index in
    the persisted state file; dedup_check_fn is passed through unchanged to every layer so the
    value+fingerprint safety net (the correctness guarantee -- resume_state is only a fast-path
    optimization on top of it) applies to nested-group batches too, not just the first layer.
    """
    remaining = {p["name"]: p for p in payloads}
    batch_num = 0
    batch_index_offset = 0
    while remaining:
        batch_num += 1
        ready = []
        for name, payload in remaining.items():
            deps = [o.get("name") for o in payload.get("objects", []) if o.get("type") == group_type_name]
            unmet = [d for d in deps if d in remaining and d != name]
            if not unmet:
                ready.append(name)
        if not ready:
            # A cycle (shouldn't happen for a valid ASA config) or an unexpected payload shape --
            # post everything left as-is rather than hang, and say so loudly.
            logger.warning(f"  [{category}] {len(remaining)} group(s) have unresolved circular "
                            f"nested-group references and will be posted as-is (some nested "
                            f"members may not resolve): {list(remaining.keys())}")
            ready = list(remaining.keys())

        batch_payloads = [remaining.pop(name) for name in ready]
        _resolve_group_object_ids(batch_payloads, replicator.uuid_map, category)
        if batch_num > 1:
            logger.info(f"  [{category}] Posting nested-group dependency batch {batch_num} "
                        f"({len(batch_payloads)} group(s))...")

        windowed_resume_state, windowed_persist_fn, layer_batch_count = _window_batch_state(
            resume_state, persist_fn, batch_index_offset, batch_payloads, replicator.batch_size)

        replicator.post_objects_bulk(endpoint_path, batch_payloads, category,
                                      resume_state=windowed_resume_state,
                                      persist_fn=windowed_persist_fn,
                                      dedup_check_fn=dedup_check_fn,
                                      batch_json_dir=batch_json_dir)

        batch_index_offset += layer_batch_count

        if replicator.apply_aborted:
            # post_objects_bulk's own top-of-function check already makes any LATER layer's call
            # a no-op (everything logged NOT_ATTEMPTED) once apply_aborted is set, but there's no
            # reason to keep spinning through the remaining dependency layers just to hit that
            # no-op path -- stop here.
            break



def _looks_like_ip_literal(value):
    """True if value parses as a bare IPv4/IPv6 address or CIDR network (not a name)."""
    if not value:
        return False
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False



def expand_literal_nat_addresses(parsed_data):
    """Auto-materialize a named FMC Host/Network object for every INLINE IP-address literal used
    directly in a `nat` command's mapped/real address (e.g. Object NAT's
    `nat (inside,outside) static 10.2.2.2 dns`), instead of a named object/group reference.

    ASA allows an inline IP literal here (see "Configuring Static NAT..." in the Network Object
    NAT guide: "mapped_inline_ip"). FMC's Auto/Manual NAT rule schema does not -- originalNetwork/
    translatedNetwork/originalSource/etc. are always {id, type} references to a real object,
    never an inline value (confirmed against the FMC API's AutoNatRules/ManualNatRules classes,
    whose original_network()/translated_source()/etc. helpers only ever resolve objects by name).
    Without this, any object NAT rule using an inline mapped IP (a common, concise ASA idiom) would
    have no object to reference and would be silently skipped by push_to_fmc's uuid_map lookup.

    Must run BEFORE sanitize_parsed_names() and before push_to_fmc() resolves NAT rule endpoints.
    Mutates parsed_data in place: adds synthesized Host objects to network_objects, and rewrites
    the *_address/mapped_src/mapped_dst fields that were literals to reference them by name
    instead -- exactly like any other named object reference from here on.
    """
    net_objs = parsed_data.setdefault("network_objects", {})
    value_to_name = {}
    for name, obj in net_objs.items():
        if obj.get("type") == "host":
            value_to_name.setdefault(f"Host:{obj.get('value')}", name)

    def get_or_create(ip_literal):
        key = f"Host:{ip_literal}"
        existing = value_to_name.get(key)
        if existing:
            return existing
        base = sanitize_fmc_name(f"AUTO_NAT_HOST_{ip_literal}")[0]
        name = base
        n = 2
        while name in net_objs:
            name = f"{base}_{n}"
            n += 1
        net_objs[name] = {"type": "host", "value": ip_literal}
        value_to_name[key] = name
        return name

    def maybe_replace(entry, kind_key, value_key):
        if entry.get(kind_key) == "object" and _looks_like_ip_literal(entry.get(value_key)):
            entry[value_key] = get_or_create(entry[value_key])

    for nat in parsed_data.get("object_nat", []):
        maybe_replace(nat, "mapped_kind", "mapped_address")

    for nat in parsed_data.get("twice_nat", []):
        maybe_replace(nat, "mapped_src_kind", "mapped_src")
        maybe_replace(nat, "mapped_dst_kind", "mapped_dst")
        # real_src/real_dst are documented as object/group/"any" only (never an inline literal)
        # for Twice NAT, but resolved defensively for robustness in case a source config uses one
        # anyway -- treated the same way if it happens to parse as a bare IP.
        if _looks_like_ip_literal(nat.get("real_src")):
            nat["real_src"] = get_or_create(nat["real_src"])
        if _looks_like_ip_literal(nat.get("real_dst")):
            nat["real_dst"] = get_or_create(nat["real_dst"])



def _resolve_nat_service_pair(parsed_data, token1, token2, is_dynamic):
    """Determine which of the two positional service-object tokens in a Twice NAT `service`
    clause is the REAL port spec and which is the MAPPED port spec, and whether this is a
    source-port or destination-port translation.

    The ASA CLI syntax is genuinely ambiguous by position alone (Cisco's own docs: "you should
    specify either the source or the destination port for both service objects"); this resolves
    it by inspecting how each referenced service object was actually DEFINED (source vs
    destination clause -- see CiscoConfigParser._parse_service_spec), matching Cisco's own
    documented convention that objects used for source-port translation are defined with a
    `service tcp source ...` clause and objects used for destination-port translation are defined
    with `service tcp destination ...` (see "(Optional) Adding Service Objects for Real and
    Mapped Ports" in the ASA Twice NAT configuration guide).

    Dynamic source NAT never supports source port translation (per the same guide: "Source
    Dynamic NAT/PAT does not support port translation"), so a `service` clause on a dynamic rule
    is always destination-port translation, order (mapped, real).

    Returns (is_source_translation, real_token, mapped_token), or None if neither token resolves
    to a known service object at all (can't determine intent -- caller should skip and warn
    rather than guess).
    """
    svc_objs = parsed_data.get("service_objects", {})
    obj1 = svc_objs.get(token1)
    obj2 = svc_objs.get(token2)
    if obj1 is None and obj2 is None:
        return None

    def is_source_spec(o):
        return bool(o) and o.get("source_operator") and not o.get("port_operator")

    if not is_dynamic and (is_source_spec(obj1) or is_source_spec(obj2)):
        return True, token1, token2  # service real_obj mapped_obj
    return False, token2, token1      # service mapped_obj real_obj (also the sole dynamic case)



def _build_pat_options(parsed_data, replicator, pool_name, opts):
    """Build an FMC patOptions dict from a parsed pat-pool clause. Returns None if the pool
    object itself doesn't have a resolvable FMC UUID yet (caller should skip and warn).
    """
    pool_uuid = replicator.uuid_map.get(pool_name)
    if not pool_uuid:
        return None
    pool_type = _resolve_fmc_object_type(parsed_data, pool_name)
    opts = opts or {}
    return {
        "patPoolAddress": {"id": pool_uuid, "type": pool_type},
        "interfacePat": False,
        "includeReserve": bool(opts.get("include_reserve")),
        "roundRobin": bool(opts.get("round_robin")),
        "extendedPat": bool(opts.get("extended")),
        "flatPortRange": bool(opts.get("flat")),
    }


def _resolve_zone_uuid_factory(zone_name_map, toolkit):
    """STANDALONE addition -- module-level version of push_to_fmc()'s inline `_resolve_zone_uuid`
    closure in replicate_config.py, extracted so step5_migrate_nat_rules.py can use the exact same
    two-stage, case-insensitive, warn-once-per-interface resolution: ASA interface name (e.g.
    "INSIDE") -> FMC zone NAME (via `zone_name_map`, built interactively -- see
    build_zone_map_interactive()) -> FMC zone UUID (via toolkit.zone_map, populated by
    pre_fetch_existing_objects()). An interface with no mapping, or a mapped zone name not found
    on the live FMC, resolves to None (rule created with NO zone restriction) with a warning
    printed the FIRST time that specific interface/zone name is hit, not on every single NAT rule
    that references it.
    """
    zone_map_ci = {k.lower(): v for k, v in (zone_name_map or {}).items()}
    fmc_zone_map_ci = {k.lower(): v for k, v in toolkit.zone_map.items()}
    warned = set()

    def _resolve(intf):
        if not intf or intf.lower() == "any":
            return None
        if not zone_name_map:
            if intf not in warned:
                logger.warning(f"  [ZONE] No interface-to-zone mapping supplied -- NAT rules "
                                f"referencing interface '{intf}' will be created with NO zone "
                                f"restriction (applies to any zone) instead of being scoped like "
                                f"the source ASA rule.")
                warned.add(intf)
            return None
        fmc_zone_name = zone_map_ci.get(intf.lower())
        if not fmc_zone_name:
            if intf not in warned:
                logger.warning(f"  [ZONE] Interface '{intf}' has no zone mapping -- affected NAT "
                                f"rules will have NO zone restriction.")
                warned.add(intf)
            return None
        zone_uuid = fmc_zone_map_ci.get(fmc_zone_name.lower())
        if not zone_uuid:
            if fmc_zone_name not in warned:
                logger.warning(f"  [ZONE] '{intf}' is mapped to '{fmc_zone_name}', but no "
                                f"security zone by that name was found on the target FMC -- "
                                f"affected NAT rules will have NO zone restriction. Check for a "
                                f"typo/case mismatch against the FMC's actual zone name.")
                warned.add(fmc_zone_name)
            return None
        return zone_uuid

    return _resolve


def translate_twice_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid):
    """STANDALONE extraction of push_to_fmc()'s Twice/Manual NAT rule-building logic (Sections 1
    and 3), rewritten as a pure(ish) function -- takes `toolkit` only to read uuid_map (already
    populated by pre_fetch_existing_objects() plus whatever step5 has created earlier in this same
    run), never mutates it. Every field mapping, skip condition, and comment explaining WHY each
    one exists is preserved unchanged from the original -- this logic already survived a real
    production incident (natType/enabled hardcoding, source-only rules) and is not being
    reinterpreted here, only relocated and made independently callable/testable.

    Must run AFTER expand_literal_nat_addresses() and after every object/group this rule could
    reference has already been created (or recognized as already existing) -- an unresolvable
    reference means the rule is skipped, never sent with a dangling/missing field.

    Returns (rules_before, rules_after, skipped) -- rules_before/rules_after are FTDManualNatRule
    payload lists (ASA "after-auto" section 3 rules land in rules_after, everything else in
    rules_before -- FMC's manualnatrules endpoint takes a `section=after_auto` query parameter for
    the former, a separate POST from the default section). skipped is a list of
    {"index", "raw", "reason"} dicts -- NAT rules have no "name" field, so this raw-line +
    1-based-index pairing is the only way to point an operator at exactly which source line a
    skip refers to.
    """
    rules_before, rules_after, skipped = [], [], []

    for index, nat in enumerate(parsed_data.get("twice_nat", [])):
        src_zone_uuid = resolve_zone_uuid(nat.get("src_interface"))
        dst_zone_uuid = resolve_zone_uuid(nat.get("dst_interface"))

        nat_payload = {
            "type": "FTDManualNatRule",
            "natType": "DYNAMIC" if nat.get("nat_type") == "dynamic" else "STATIC",
            "enabled": not nat.get("inactive", False),
        }
        skip_reason = None

        real_src = nat.get("real_src")
        if real_src and real_src.lower() != "any":
            real_src_uuid = toolkit.uuid_map.get(real_src)
            if not real_src_uuid:
                skip_reason = f"real source '{real_src}' has no FMC UUID"
            else:
                nat_payload["originalSource"] = {
                    "id": real_src_uuid, "type": _resolve_fmc_object_type(parsed_data, real_src)
                }

        if not skip_reason:
            src_kind = nat.get("mapped_src_kind") or ("object" if nat.get("mapped_src") else None)
            if src_kind == "interface":
                nat_payload["interfaceInTranslatedSource"] = True
                if nat.get("src_interface_ipv6"):
                    nat_payload["interfaceIpv6"] = True
            elif src_kind == "pat-pool":
                pat_opts = _build_pat_options(parsed_data, toolkit, nat.get("mapped_src"),
                                               nat.get("src_pat_pool_options"))
                if not pat_opts:
                    skip_reason = f"PAT pool '{nat.get('mapped_src')}' has no FMC UUID"
                else:
                    nat_payload["patOptions"] = pat_opts
                    nat_payload["natType"] = "DYNAMIC"
            elif src_kind == "object":
                mapped_src_uuid = toolkit.uuid_map.get(nat.get("mapped_src"))
                if not mapped_src_uuid:
                    skip_reason = f"mapped source '{nat.get('mapped_src')}' has no FMC UUID"
                else:
                    nat_payload["translatedSource"] = {
                        "id": mapped_src_uuid,
                        "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_src"))
                    }
            if src_kind and nat.get("src_interface_pat_fallback"):
                nat_payload["fallThrough"] = True

        dst_kind = nat.get("mapped_dst_kind") or ("object" if nat.get("mapped_dst") else None)
        if not skip_reason and nat.get("real_dst"):
            real_dst = nat.get("real_dst")
            real_dst_uuid = toolkit.uuid_map.get(real_dst) if real_dst else None
            if not real_dst_uuid:
                skip_reason = f"destination real object '{real_dst}' has no FMC UUID"
            else:
                nat_payload["originalDestination"] = {
                    "id": real_dst_uuid, "type": _resolve_fmc_object_type(parsed_data, real_dst)
                }
                if dst_kind == "interface":
                    nat_payload["interfaceInOriginalDestination"] = True
                    if nat.get("dst_interface_ipv6"):
                        nat_payload["interfaceIpv6"] = True
                else:
                    mapped_dst_uuid = toolkit.uuid_map.get(nat.get("mapped_dst"))
                    if not mapped_dst_uuid:
                        skip_reason = f"mapped destination '{nat.get('mapped_dst')}' has no FMC UUID"
                    else:
                        nat_payload["translatedDestination"] = {
                            "id": mapped_dst_uuid,
                            "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_dst"))
                        }
        elif not skip_reason and nat.get("dns"):
            nat_payload["dns"] = True

        if not skip_reason and nat.get("service_token_1") and nat.get("service_token_2"):
            resolved = _resolve_nat_service_pair(
                parsed_data, nat["service_token_1"], nat["service_token_2"],
                is_dynamic=(nat.get("nat_type") == "dynamic"))
            if not resolved:
                skip_reason = (f"service objects '{nat['service_token_1']}'/"
                                f"'{nat['service_token_2']}' could not be resolved")
            else:
                is_src_xlate, real_tok, mapped_tok = resolved
                real_svc_uuid = toolkit.uuid_map.get(real_tok)
                mapped_svc_uuid = toolkit.uuid_map.get(mapped_tok)
                if not (real_svc_uuid and mapped_svc_uuid):
                    skip_reason = f"service objects '{real_tok}'/'{mapped_tok}' have no FMC UUID"
                else:
                    real_ref = {"id": real_svc_uuid, "type": _resolve_fmc_service_type(parsed_data, real_tok)}
                    mapped_ref = {"id": mapped_svc_uuid, "type": _resolve_fmc_service_type(parsed_data, mapped_tok)}
                    if is_src_xlate:
                        nat_payload["originalSourcePort"] = real_ref
                        nat_payload["translatedSourcePort"] = mapped_ref
                    else:
                        nat_payload["originalDestinationPort"] = mapped_ref
                        nat_payload["translatedDestinationPort"] = real_ref

        if skip_reason:
            logger.warning(f"  [TWICE NAT] Skipping rule {index + 1}: {skip_reason}. Raw: {nat.get('raw')}")
            skipped.append({"index": index + 1, "raw": nat.get("raw"), "reason": skip_reason})
            continue

        if nat.get("net_to_net"):
            nat_payload["netToNet"] = True
        # STANDALONE FIX: root cause of the live "The Dynamic NAT cannot be a bi-directional
        # option" rejection. `unidirectional` here was previously only set from the ASA source's
        # own literal `unidirectional` keyword (see parse_cisco_config.py) -- but that keyword is
        # basically never present in real ASA configs (confirmed against the actual ~6,500-rule
        # production file: 0 of 468 Dynamic Manual NAT rules had it), so the payload silently
        # defaulted to bidirectional. FMC rejects that combination outright for ANY natType
        # DYNAMIC Manual/Twice NAT rule -- dynamic translations are inherently one-directional
        # (there's no deterministic reverse mapping for a pool/PAT translation), so this is not a
        # per-rule quirk to special-case, it's a hard FMC-side requirement for the whole natType.
        # Force it here regardless of the source keyword whenever natType has resolved to DYNAMIC
        # (including the pat-pool override above, which runs before this point).
        if nat.get("unidirectional") or nat_payload.get("natType") == "DYNAMIC":
            nat_payload["unidirectional"] = True
        if nat.get("no_proxy_arp"):
            nat_payload["noProxyArp"] = True
        if nat.get("route_lookup"):
            nat_payload["routeLookup"] = True
        if src_zone_uuid:
            nat_payload["sourceInterface"] = {"id": src_zone_uuid, "type": "SecurityZone"}
        if dst_zone_uuid:
            nat_payload["destinationInterface"] = {"id": dst_zone_uuid, "type": "SecurityZone"}

        if nat.get("section") == "after-auto":
            rules_after.append(nat_payload)
        else:
            rules_before.append(nat_payload)

    return rules_before, rules_after, skipped


def translate_object_nat_to_fmc(parsed_data, toolkit, resolve_zone_uuid):
    """STANDALONE extraction of push_to_fmc()'s Object/Auto NAT rule-building logic (Section 2) --
    see translate_twice_nat_to_fmc()'s docstring; same relocation-not-reinterpretation approach.

    Returns (payloads, skipped) -- payloads is an FTDAutoNatRule payload list; skipped is a list
    of {"index", "raw", "reason"} dicts (see translate_twice_nat_to_fmc()).
    """
    payloads, skipped = [], []

    for index, nat in enumerate(parsed_data.get("object_nat", [])):
        if nat.get("inactive"):
            reason = ("FMC Auto NAT rules have no inactive/disabled state to mirror this ASA "
                      "rule's `inactive` flag")
            logger.warning(f"  [OBJECT NAT] Skipping inactive rule for '{nat.get('object_name')}': "
                            f"{reason}. Raw: {nat.get('raw')}")
            skipped.append({"index": index + 1, "raw": nat.get("raw"), "reason": reason})
            continue

        real_name = nat.get("object_name")
        real_uuid = toolkit.uuid_map.get(real_name)
        if not real_uuid:
            reason = f"object '{real_name}' was not created on FMC"
            logger.warning(f"  [OBJECT NAT] Skipping rule for '{real_name}': {reason}. Raw: {nat.get('raw')}")
            skipped.append({"index": index + 1, "raw": nat.get("raw"), "reason": reason})
            continue

        payload = {
            "type": "FTDAutoNatRule",
            "natType": "STATIC" if nat.get("nat_type") == "static" else "DYNAMIC",
            "originalNetwork": {"id": real_uuid, "type": _resolve_fmc_object_type(parsed_data, real_name)},
            "dns": bool(nat.get("dns")),
            "routeLookup": bool(nat.get("route_lookup")),
            "noProxyArp": bool(nat.get("no_proxy_arp")),
            "netToNet": bool(nat.get("net_to_net")),
        }

        kind = nat.get("mapped_kind")
        skip_reason = None
        if kind == "interface":
            payload["interfaceInTranslatedNetwork"] = True
            if nat.get("interface_ipv6"):
                payload["interfaceIpv6"] = True
        elif kind == "pat-pool":
            pat_opts = _build_pat_options(parsed_data, toolkit, nat.get("mapped_address"),
                                           nat.get("pat_pool_options"))
            if not pat_opts:
                skip_reason = f"PAT pool '{nat.get('mapped_address')}' has no FMC UUID"
            else:
                payload["patOptions"] = pat_opts
                payload["natType"] = "DYNAMIC"
        else:
            mapped_uuid = toolkit.uuid_map.get(nat.get("mapped_address"))
            if not mapped_uuid:
                skip_reason = f"mapped object '{nat.get('mapped_address')}' has no FMC UUID"
            else:
                payload["translatedNetwork"] = {
                    "id": mapped_uuid, "type": _resolve_fmc_object_type(parsed_data, nat.get("mapped_address"))
                }

        if skip_reason:
            logger.warning(f"  [OBJECT NAT] Skipping rule for '{real_name}': {skip_reason}. Raw: {nat.get('raw')}")
            skipped.append({"index": index + 1, "raw": nat.get("raw"), "reason": skip_reason})
            continue

        if nat.get("interface_pat_fallback"):
            payload["fallThrough"] = True
        if nat.get("service_protocol") and nat.get("real_port") and nat.get("mapped_port"):
            payload["serviceProtocol"] = nat["service_protocol"].upper()
            payload["originalPort"] = nat["real_port"]
            payload["translatedPort"] = nat["mapped_port"]

        src_zone_uuid = resolve_zone_uuid(nat.get("src_interface"))
        dst_zone_uuid = resolve_zone_uuid(nat.get("dst_interface"))
        if src_zone_uuid:
            payload["sourceInterface"] = {"id": src_zone_uuid, "type": "SecurityZone"}
        if dst_zone_uuid:
            payload["destinationInterface"] = {"id": dst_zone_uuid, "type": "SecurityZone"}

        payloads.append(payload)

    return payloads, skipped


def split_nat_rules_by_type(payloads):
    """STANDALONE addition -- split a list of translated NAT rule payloads (FTDManualNatRule or
    FTDAutoNatRule -- both shapes always carry "natType": "STATIC"|"DYNAMIC", set by
    translate_twice_nat_to_fmc()/translate_object_nat_to_fmc() above) into (static, dynamic) lists,
    preserving each list's original relative order.

    Used by step5a_migrate_static_nat_rules.py/step5b_migrate_dynamic_nat_rules.py to run Static
    and Dynamic NAT rules as fully independent pushes. The reason this matters in practice: FMC's
    bulk-create is all-or-nothing per batch -- one rule the live FMC rejects (found in production:
    a specific Dynamic NAT rule FMC rejected with "The Dynamic NAT cannot be a bi-directional
    option", value-specific to that one rule, not a translation bug) fails the WHOLE batch it's
    in, which under the combined step5_migrate_nat_rules.py script could be sitting next to
    perfectly good Static rules -- and since step5 stops the entire run at the first failed batch,
    every rule of EITHER type queued after it (in that run) never even gets attempted. Splitting by
    type means a bad Dynamic rule only ever blocks other Dynamic rules, never Static ones (and
    vice versa) -- isolating exactly what still needs to be fixed instead of stalling everything.
    """
    static_list = [p for p in payloads if p.get("natType") == "STATIC"]
    dynamic_list = [p for p in payloads if p.get("natType") == "DYNAMIC"]
    return static_list, dynamic_list


def _nat_rule_signature(payload):
    """STANDALONE addition -- the NAT-specific equivalent of the value+fingerprint check
    objects/groups use for duplicate prevention. FMC's FTDManualNatRule/FTDAutoNatRule schema has
    NO "name" field (confirmed against the payloads translate_twice_nat_to_fmc()/
    translate_object_nat_to_fmc() build above), so the DTA_-name-prefix tagging mechanism cannot
    apply to NAT rules at all -- there is nothing to tag. This is the alternative: every field
    that describes what the rule actually DOES (object/zone/service references, by id+type; NAT
    type; every boolean flag) is normalized and joined into one comparable string. Two rules with
    an identical signature perform the exact same translation, regardless of which run (or which
    machine) created either one -- which is what makes a value-based match here just as safe a
    cold-restart guarantee as the fingerprint check gives objects/groups, without needing any tag.

    Works identically whether `payload` is one WE are about to send (id references already
    resolved via toolkit.uuid_map/zone_map) or one FMC just returned from a GET against the live
    NAT policy (an "expanded" response, whose nested reference dicts carry extra fields like
    "name"/"overridable" a freshly-built payload never has) -- only "id"+"type" are kept from any
    nested reference dict, so both shapes normalize to the same form.

    STANDALONE FIX: "description" is also ignored now. translate_twice_nat_to_fmc()/
    translate_object_nat_to_fmc() never set it -- it's stamped onto the wire body unconditionally,
    for every payload type including NAT rules, only at the single DTA-tagging choke point inside
    post_objects_bulk() (see its "wire[\"description\"] = DTA_DESCRIPTION" line), which a freshly
    translated (not-yet-pushed) payload never goes through. Leaving "description" in the comparable
    signature meant a rule already on FMC (always carrying DTA_DESCRIPTION once pushed) could never
    match a freshly-translated payload (which never carries it) -- found via full end-to-end
    pipeline testing: step5 reported success creating both rules, but step7 then reported a false
    FAIL on both of them, purely because of this one extra key. NAT rule matching is meant to be
    pure VALUE-based (see this function's own docstring/validate_nat_rules() -- there's no
    fingerprint/tag tier for NAT rules at all), so a bookkeeping-only field like "description" was
    never supposed to be part of the comparison in the first place.
    """
    ignore_keys = {"id", "version", "metadata", "links", "description"}

    def normalize(v):
        if isinstance(v, dict):
            if "id" in v:
                return f"id:{v.get('id')}|type:{v.get('type')}"
            return "{" + ",".join(f"{k}:{normalize(v2)}" for k, v2 in sorted(v.items())) + "}"
        if isinstance(v, list):
            return "[" + ",".join(sorted(normalize(item) for item in v)) + "]"
        return str(v)

    # STANDALONE FIX: confirmed live against a real FMC -- every optional boolean flag
    # (netToNet/unidirectional/noProxyArp/routeLookup/dns/fallThrough/interfaceIpv6/
    # interfaceInTranslatedSource/interfaceInOriginalDestination) is OMITTED from a freshly-built
    # payload when False (translate_twice_nat_to_fmc()/translate_object_nat_to_fmc() only ever set
    # these keys when truthy), but FMC's own GET response always echoes the full schema, including
    # every one of these as an explicit "flag: false". A missing key and an explicit False mean the
    # exact same thing (the option is off) but produced different signature strings, so every
    # single NAT rule -- not an edge case, all of them -- looked "missing" to step7 even though it
    # was created correctly. `payload[key] is False` (not just falsy) is skipped on both sides so
    # the two shapes always normalize identically.
    parts = [f"{k}={normalize(payload[k])}" for k in sorted(payload.keys())
             if k not in ignore_keys and payload[k] is not False]
    return "|".join(parts)


def fetch_existing_nat_rule_signatures(toolkit, endpoint_path):
    """STANDALONE addition -- fetch every rule currently on the live FMC at `endpoint_path`
    (a manualnatrules or autonatrules endpoint for one specific NAT policy) and return the set of
    their _nat_rule_signature() values, for translate_twice_nat_to_fmc()/
    translate_object_nat_to_fmc() output to be checked against BEFORE anything is sent -- this is
    what makes a from-scratch re-run (no state file at all) recognize NAT rules this toolkit (or
    anyone/anything else) already created and skip them, instead of creating a duplicate.
    """
    items = toolkit.get_all_items(f"{endpoint_path}?expanded=true")
    return {_nat_rule_signature(item) for item in items}


def make_nat_dedup_fn(existing_signatures):
    """STANDALONE addition -- post_objects_bulk()'s dedup_check_fn contract is
    payload -> (fmc_name, uuid) or None; NAT rule payloads have no "name" (see
    _nat_rule_signature()'s docstring), so the (fmc_name, uuid) returned on a match is a display
    placeholder only -- post_objects_bulk() only ever writes it into uuid_map/newly_created_names
    when the payload's own "name" is truthy, which is never true for a NAT rule, so this never
    corrupts uuid_map.
    """
    def _dedup(payload):
        if _nat_rule_signature(payload) in existing_signatures:
            return ("(already on FMC, matched by value)", "existing-nat-rule")
        return None
    return _dedup


def list_nat_policies(toolkit):
    """Return every FTDNatPolicy on the connected FMC as a list of {"id", "name"} dicts."""
    domain = toolkit.domain_uuid
    items = toolkit.get_all_items(f"/api/fmc_config/v1/domain/{domain}/policy/ftdnatpolicies")
    return [{"id": i.get("id"), "name": i.get("name")} for i in items if i.get("id")]


def select_nat_policy_interactive(toolkit):
    """Prompt the operator to pick the target NAT policy from what's actually configured on the
    connected FMC -- never accepts a UUID typed blind, so a copy-paste mistake can't silently
    target the wrong policy. Exits the process if there are no NAT policies to choose from, or if
    the operator doesn't pick a valid one after a few tries.
    """
    policies = list_nat_policies(toolkit)
    if not policies:
        print("\nNo NAT policies were found on this FMC. Create one in the FMC UI first (Devices > "
              "NAT), then re-run this script.")
        sys.exit(1)
    print("\n  Available NAT policies on this FMC:")
    for i, p in enumerate(policies, 1):
        print(f"    {i}. {p['name']}")
    for _ in range(3):
        choice = ask(f"Pick the target NAT policy (1-{len(policies)})")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(policies):
                return policies[idx]["id"], policies[idx]["name"]
        except (TypeError, ValueError):
            pass
        print("  Not a valid choice -- try again.")
    print("\nNo valid NAT policy selected. Exiting without sending anything.")
    sys.exit(1)


def collect_nat_referenced_names(parsed_data):
    """Every object/group/service-object name any NAT rule in `parsed_data` references on either
    side (real/mapped source/destination, plus Twice NAT's service tokens and Object NAT's own
    object_name) -- "any"/empty excluded. This is exactly the set resolve_nat_references() needs
    to seed toolkit.uuid_map for before translate_twice_nat_to_fmc()/translate_object_nat_to_fmc()
    run, whether that's step5 (which may be migrating these very objects/groups earlier in this
    SAME run) or step7 (which never creates anything, and is validating NAT rules against objects/
    groups that were only ever created by a completely separate, earlier step1-step4 run).
    """
    names = set()
    for nat in parsed_data.get("twice_nat", []):
        for key in ("real_src", "mapped_src", "real_dst", "mapped_dst",
                    "service_token_1", "service_token_2"):
            v = nat.get(key)
            if v and v.lower() != "any":
                names.add(v)
    for nat in parsed_data.get("object_nat", []):
        for key in ("object_name", "mapped_address"):
            v = nat.get(key)
            if v and v.lower() != "any":
                names.add(v)
    return names


def _resolve_named_group_reference(toolkit, parsed_data, name, fmc_group_type, _seen=None):
    """STANDALONE addition -- resolve a group name (an parsed_data `object_groups`/`service_groups`
    key) referenced DIRECTLY by something outside the group system (a NAT rule -- see
    resolve_nat_references()) to its real FMC uuid, by recursively resolving every one of the
    group's OWN members first (leaf objects via resolve_existing_by_fingerprint(), nested groups
    via this same function) into toolkit.uuid_map, then matching the group's own id-based member
    signature against toolkit.dta_group_value_map.

    This exists because _asa_group_member_signature() (the ASA-original-name-based signature) has
    the exact same fundamental problem _group_payload_signature() had for classify_groups()/
    validate_groups(): every object/group this toolkit creates is always DTA_-renamed, so a group's
    OWN members almost never keep their original ASA name on the live FMC, and a signature built
    from those original names silently never matches. Building the signature from each member's
    RESOLVED id instead (recursing into nested groups as needed) is what actually works, exactly
    like _group_payload_signature_resolved() does for a payload -- this is the parsed_data-only
    equivalent, since a NAT rule's referenced group was never itself translated into a payload here.

    Populates toolkit.uuid_map[name] on success. Returns the matched uuid, or None if any member --
    at any nesting depth -- can't be resolved, or no group with this exact signature exists on FMC.
    _seen guards against a circular/malformed source file (ASA itself forbids a group referencing
    itself, but a hand-edited config is not assumed impossible).
    """
    if name in toolkit.uuid_map:
        return toolkit.uuid_map[name]
    _seen = _seen if _seen is not None else set()
    if name in _seen:
        return None
    _seen.add(name)

    if fmc_group_type == "NetworkGroup":
        members = parsed_data.get("object_groups", {}).get(name)
        collection_key, translate_fn = "network_objects", translate_network_objects_to_fmc
    else:
        group_info = parsed_data.get("service_groups", {}).get(name)
        members = group_info.get("items", []) if group_info else None
        collection_key, translate_fn = "service_objects", translate_service_objects_to_fmc
    if members is None:
        return None

    sig_parts = []
    for m in members:
        m_type = m.get("type")
        if m_type == "host":
            sig_parts.append(f"literal:Host:{m.get('value')}")
            continue
        if m_type == "subnet":
            ip, mask = m.get("ip"), m.get("mask")
            try:
                cidr = ipaddress.ip_network(f"{ip}/{mask}", strict=False).prefixlen
                sig_parts.append(f"literal:Network:{ip}/{cidr}")
            except (ValueError, TypeError, ipaddress.AddressValueError):
                sig_parts.append(f"literal:Network:{ip}/{mask}")
            continue
        if m_type not in ("object", "group"):
            # Unrecognized member shape -- can't build a trustworthy signature; treat the whole
            # group as unresolvable rather than guess.
            return None

        ref_name = m.get("value")
        if m_type == "group":
            member_uuid = _resolve_named_group_reference(toolkit, parsed_data, ref_name, fmc_group_type, _seen)
        else:
            member_uuid = toolkit.uuid_map.get(ref_name)
            if member_uuid is None:
                obj = parsed_data.get(collection_key, {}).get(ref_name)
                if obj is not None:
                    payload = translate_fn({collection_key: {ref_name: obj}})
                    if payload:
                        obj_type, value_suffix = _object_value_key(payload[0])
                        if value_suffix is not None:
                            match = toolkit.resolve_existing_by_fingerprint(obj_type, value_suffix)
                            if match:
                                _fmc_name, member_uuid = match
                                toolkit.uuid_map[ref_name] = member_uuid
        if member_uuid is None:
            return None
        sig_parts.append(f"object:{member_uuid}")

    sig_parts.sort()
    sig = ",".join(sig_parts)
    if not sig:
        return None
    match = toolkit.resolve_existing_group_by_fingerprint(fmc_group_type, sig)
    if not match:
        return None
    _fmc_name, uuid = match
    toolkit.uuid_map[name] = uuid
    return uuid


def resolve_nat_references(toolkit, parsed_data, names):
    """STANDALONE addition -- seeds toolkit.uuid_map for every name in `names` (see
    collect_nat_referenced_names()) that already exists on the live FMC but NOT under its
    original ASA name -- i.e. it was created by an earlier, separate run of step1-step4 under
    this toolkit's DTA_-tagged name. pre_fetch_existing_objects() alone only populates uuid_map by
    EXACT NAME, so without this, translate_twice_nat_to_fmc()/translate_object_nat_to_fmc() would
    report every such reference as "has no FMC UUID" and skip the rule entirely, even though the
    object/group is genuinely present -- just under a different name than the ASA source uses.

    Tries, in order, for each name not already in uuid_map: a plain network or service OBJECT
    (value + fingerprint, via resolve_existing_by_fingerprint() -- same mechanism
    resolve_object_references() uses), then a network or service GROUP (full member signature +
    fingerprint, via resolve_existing_group_by_fingerprint() -- NAT rules, unlike object-group
    members, CAN reference a group directly on either side of a Twice NAT rule, so this is checked
    here where resolve_object_references() deliberately does not).

    Returns the set of names that could not be resolved any way -- translate_twice_nat_to_fmc()/
    translate_object_nat_to_fmc() will report these as skipped (missing UUID) themselves, exactly
    as if they were genuinely absent from the FMC.
    """
    missing = set()
    for name in names:
        if name in toolkit.uuid_map:
            continue
        resolved = False

        for collection_key, translate_fn in (
            ("network_objects", translate_network_objects_to_fmc),
            ("service_objects", translate_service_objects_to_fmc),
        ):
            obj = parsed_data.get(collection_key, {}).get(name)
            if obj is None:
                continue
            payload = translate_fn({collection_key: {name: obj}})
            if payload:
                fmc_type, value_suffix = _object_value_key(payload[0])
                if value_suffix is not None:
                    match = toolkit.resolve_existing_by_fingerprint(fmc_type, value_suffix)
                    if match:
                        _fmc_name, uuid = match
                        toolkit.uuid_map[name] = uuid
                        resolved = True
            break

        if not resolved:
            if name in parsed_data.get("object_groups", {}):
                resolved = _resolve_named_group_reference(toolkit, parsed_data, name, "NetworkGroup") is not None
            elif name in parsed_data.get("service_groups", {}):
                resolved = _resolve_named_group_reference(toolkit, parsed_data, name, "PortObjectGroup") is not None

        if not resolved:
            missing.add(name)

    return missing


def collect_asa_nat_interfaces(parsed_data):
    """Every distinct ASA interface name (nameif) referenced by any NAT rule's src/dst interface
    field in this source file, excluding "any"/empty -- the exact set step5 needs a zone mapping
    for. Returns a sorted list for deterministic prompt ordering.
    """
    names = set()
    for nat in parsed_data.get("twice_nat", []) + parsed_data.get("object_nat", []):
        for key in ("src_interface", "dst_interface"):
            v = nat.get(key)
            if v and v.lower() != "any":
                names.add(v)
    return sorted(names)


def build_zone_map_interactive(toolkit, asa_interfaces):
    """Prompt the operator, once per distinct ASA interface referenced by this file's NAT rules,
    for the matching FMC security zone -- picked by NUMBER from a printed list of what's actually
    configured on the connected FMC, never typed/copy-pasted blind (same select-by-number pattern
    as select_nat_policy_interactive(), and the original combined step5 script's zone prompt --
    restored here after the first standalone cut regressed to a free-text copy/paste prompt, which
    is exactly the kind of thing a zone name with a typo already baked into it on the live FMC
    -- e.g. "FTD-2_OUTDIDE" -- makes easy to get wrong). Entering 0 or leaving the prompt blank
    means "no zone restriction for this interface" -- explicit, not a silent default. Returns
    {asa_interface_name: fmc_zone_name}.
    """
    if not asa_interfaces:
        return {}
    zone_names = sorted(toolkit.zone_map.keys())
    print(f"\n  This file's NAT rules reference {len(asa_interfaces)} ASA interface(s): "
          f"{asa_interfaces}")
    if zone_names:
        print("  Security zones configured on this FMC:")
        print("    0. (no zone restriction)")
        for i, z in enumerate(zone_names, 1):
            print(f"    {i}. {z}")
    else:
        print("  No security zones were found on this FMC -- every mapping below will be left "
              "unrestricted unless you create zones first.")
    zone_map = {}
    for intf in asa_interfaces:
        if not zone_names:
            # Nothing to pick from -- keep this interface unrestricted without prompting for a
            # number that has no valid non-zero answer anyway.
            continue
        for attempt in range(5):
            choice = ask(f"FMC security zone for ASA interface '{intf}' "
                         f"(0-{len(zone_names)}, blank = no zone restriction)", default="0")
            if choice in ("", "0"):
                break
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(zone_names):
                    zone_map[intf] = zone_names[idx]
                    break
            except (TypeError, ValueError):
                pass
            print("  Not a valid choice -- try again.")
        else:
            print(f"  No valid selection for '{intf}' after several tries -- leaving it "
                  f"unrestricted (you can re-run this script to change it before anything is "
                  f"pushed).")
    return zone_map


def _compute_batch_signature(batch):
    """STANDALONE FIX -- identity check for post_objects_bulk()'s state-file fast-resume path.

    Found live: every one of the 9 standalone scripts computes its "still needs creating" payload
    list via an upfront live-FMC check (classify_objects()/classify_groups() for objects/groups,
    a value-signature dedup for NAT rules) BEFORE ever reaching post_objects_bulk(). That list
    shrinks and re-indexes from 0 every time some -- but not all -- of a category's items are
    already on the FMC, which is exactly what happens after ANY resume from a run that pushed some
    batches before being interrupted. post_objects_bulk()'s fast-skip used to trust a state file's
    "batch index N was PUSHED" record purely by index -- but batch index N on a resumed run can
    now hold a COMPLETELY DIFFERENT set of items than it held when that record was written,
    because the items already confirmed on FMC were removed from the front of the list, shifting
    everything after them. The old code would silently skip these never-actually-sent batches,
    counting them as created. Confirmed against a real lab FMC run: after an interrupted-then-
    resumed step1_migrate_network_objects.py run, 95 of 687 network objects were silently never
    created -- exactly this failure mode, at exactly this scale.

    Fix: every persisted PUSHED/PARTIAL record now carries a content signature of the batch it
    actually refers to (computed here, from the payload as it looked BEFORE DTA_-tagging/wire
    mutation -- i.e. the same shape classify_objects()/classify_groups()/the NAT dedup functions
    already produce, so it's stable across runs given the same source config and live FMC state).
    The fast-skip path recomputes this same signature for whatever is CURRENTLY at that index and
    only trusts the "already pushed" record if the two match. A mismatch (or an older state file
    written before this fix, which has no signature at all) falls through to actually attempting
    the batch -- always safe, never a duplicate-creation risk, because the caller's own upfront
    dedup already guarantees nothing already on the FMC is in this payload list to begin with.
    """
    parts = sorted(json.dumps(item, sort_keys=True, default=str) for item in batch)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


class FMCToolkit:
    def __init__(self, host, username, password, port=443, verify=True, dry_run=False,
                 rollback_on_fail=False, plan_mode=False, batch_size=MAX_BATCH_SIZE,
                 confirm_batches=False, reauth_password_fn=None):
        """
        batch_size caps how many objects/object-groups/NAT rules post_objects_bulk() sends to the
        FMC in a single bulk-create API call -- clamped to between 1 and MAX_BATCH_SIZE_CEILING
        (1000, Cisco FMC's own documented max entries per bulk-POST call). Defaults to
        MAX_BATCH_SIZE (10) if not given. connect_interactive() prompts the operator for this
        value on every run rather than assuming a fixed number.

        confirm_batches, when True (only meaningful on a real live push -- dry_run=False), makes
        post_objects_bulk() pause and require an explicit human go-ahead after every batch before
        sending the next one. Defaults to False here so direct/library/test use of FMCReplicator
        is never unexpectedly blocked on stdin; the CLI entry points that perform an actual live
        push (migrate_apply.py, migrate_wizard.py's live push, replicate_config.py --push without
        --dry-run) explicitly pass confirm_batches=True.

        verify controls TLS certificate validation:
          - True (default): validate against the system CA store.
          - a string path: validate against a specific CA bundle (--ca-bundle).
          - False: disable validation entirely (--insecure). Only for lab/self-signed FMCs.

        plan_mode (used together with dry_run=True -- see migrate_plan.py) performs REAL
        read-only calls against the live FMC (authenticate, pre-fetch existing objects/zones,
        look up existing NAT rule references) so that name sanitization/collision detection runs
        against the FMC's ACTUAL current state, while every WRITE (object/rule creation, policy
        lock, deploy) remains fully simulated exactly like a normal dry run. This is what lets a
        "plan" step compute the true proposed set of renames/creates -- including the same-name/
        different-value detection, which otherwise requires a live FMC to mean anything at all --
        without writing a single thing to the FMC. Plain dry_run=True (plan_mode=False, the
        default) skips ALL network calls, including reads, and remains the fast/offline path used
        by tests and --dry-run.
        """
        self.host = host
        self.username = username
        self.password = password
        # STANDALONE FIX: kept for the rare case a token refresh fails deep into a long run (see
        # _refresh_token_if_needed()/_reauthenticate_interactive() below). This is NOT a secret --
        # it's just a display label ("... for user jsmith") -- the password itself is still wiped
        # from self.password immediately after the first successful authenticate(), same as
        # before. reauth_password_fn is an optional callable() -> str the caller can supply to
        # get a fresh password when that happens; defaults to an interactive getpass() prompt.
        self._username_label = username
        self._reauth_password_fn = reauth_password_fn or self._default_reauth_prompt
        self.plan_mode = plan_mode
        self.port = port
        self.verify = verify
        self.base_url = f"https://{host}:{port}"
        self.dry_run = dry_run
        self.rollback_on_fail = rollback_on_fail
        self.batch_size = max(1, min(int(batch_size or MAX_BATCH_SIZE), MAX_BATCH_SIZE_CEILING))
        self.confirm_batches = confirm_batches
        # Every DTA_-prefixed name assigned so far in this run, so two different newly-created
        # objects can never collide after tagging -- see _assign_dta_name().
        self.dta_assigned_names = set()
        # original_name -> fmc_name for every object/group actually CREATED (not reused) so far
        # in this run. Used by the migration/plan report to show, per NAT rule, whether each
        # object it references is newly-created (DTA_-tagged) or an existing FMC object being
        # reused as-is.
        self.newly_created_names = {}
        # Set True the moment an operator declines to continue past a batch (see
        # _confirm_next_batch()). Every subsequent post_objects_bulk() call in this run --
        # including later categories and later NAT policies -- then marks its items
        # NOT_ATTEMPTED and makes no further API calls, for the rest of this run.
        self.apply_aborted = False
        # Populated only when plan_mode is True: one entry per batch post_objects_bulk() would
        # send, in POST order, with the exact wire payloads (already DTA_-tagged) and a
        # human-readable preview -- this is the frozen, ready-to-push configuration that
        # migrate_plan.py persists into the plan JSON and migrate_apply.py's apply_push_batches()
        # replays batch-by-batch (showing this exact preview and asking for approval BEFORE each
        # send, not after -- see post_objects_bulk() below). Left empty for plain dry-run/live
        # runs -- only a plan run needs to freeze this.
        self.planned_batches = []

        if self.verify is False:
            # Only suppress the InsecureRequestWarning when THIS instance actually opted into
            # --insecure mode, rather than unconditionally at module import time (which used to
            # silently disable the warning for every other module/thread in the same process).
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            logger.warning("TLS certificate verification is DISABLED (--insecure). "
                            "Traffic to the FMC could be intercepted. Use --ca-bundle for production.")

        self.token = None
        self.refresh_token = None
        self.token_time = None
        self.domain_uuid = None
        self.headers = {}
        
        # Maps name -> UUID for all FMC objects
        self.uuid_map = {}
        # Maps zone name -> Zone UUID
        self.zone_map = {}
        # Maps value_key -> (name, uuid) for value-based deduplication
        self.value_map = {}
        # Maps group_member_signature -> (name, uuid)
        self.group_value_map = {}
        # STANDALONE ADDITIONS: subsets of value_map/group_value_map, restricted to objects that
        # carry BOTH the DTA_ name prefix AND the Deployed_Through_API description -- i.e.
        # provably this toolkit's own earlier output, not a coincidental value match against an
        # unrelated pre-existing FMC object. See pre_fetch_existing_objects() and
        # resolve_existing_by_fingerprint()/resolve_existing_group_by_fingerprint(). This is what
        # makes a cold restart (no local state file at all) safe against recreating duplicates.
        self.dta_value_map = {}
        self.dta_group_value_map = {}
        # Maps an EXISTING FMC object/group name -> a comparable signature of its current
        # definition (value for Host/Network/Range/FQDN/port objects, sorted member signature for
        # NetworkGroup/PortObjectGroup). Used to detect the case where an ASA object/group has the
        # exact same name as something already on the FMC, but a DIFFERENT definition -- see
        # detect_same_name_value_mismatches().
        self.existing_object_signatures = {}
        # STANDALONE ADDITION: id-based counterpart to existing_object_signatures, groups only --
        # maps an EXISTING FMC group's name -> a sorted signature built from its members' actual
        # FMC ids (never names). See pre_fetch_existing_objects()'s STANDALONE FIX comment and
        # _group_payload_signature_resolved() for why a name-based group signature silently never
        # matches once a member has been DTA_-renamed by an earlier run, and why ids are the only
        # coordinate system that stays consistent between an ASA config and the live FMC.
        self.existing_group_id_signatures = {}

        self.fmc_version = "Unknown"
        
        # Track created objects for rollback (stack of tuples: (path, name))
        self.created_objects = []
        
        # Migration tracking logs
        self.log_summary = {
            "Network Objects": [],
            "Service Objects": [],
            "Network Groups": [],
            "Service Groups": [],
            "NAT Rules": [],
            "Object NAT Rules": [],
            # STANDALONE addition: step4_migrate_service_object_groups.py creates a small number
            # of extra service objects on the fly for inline literal group members with no named
            # object behind them (see expand_literal_service_group_members()) -- these are tracked
            # under their OWN category, deliberately separate from "Service Objects" (step3's
            # normal output), so a synthesized object is never confused with one step3 created
            # from an actual `object service` definition in the source file.
            "Synthesized Service Objects": [],
            # STANDALONE addition: step5_migrate_nat_rules.py creates a small number of extra
            # network Host objects on the fly for inline IP-literal NAT addresses with no named
            # object behind them (see expand_literal_nat_addresses()) -- tracked separately from
            # "Network Objects" (step1's normal output) for the same reason as above.
            "Synthesized NAT Objects": [],
            # STANDALONE addition: step5a_migrate_static_nat_rules.py / step5b_migrate_dynamic_nat_rules.py
            # split the original combined "NAT Rules" / "Object NAT Rules" categories above by
            # natType (see split_nat_rules_by_type()) so a live FMC rejection of one type (e.g. the
            # real-world "Dynamic NAT cannot be a bi-directional option" error) can never block or
            # get confused with the other type's rules in the summary report. The original combined
            # "NAT Rules" / "Object NAT Rules" categories are left untouched above for
            # step5_migrate_nat_rules.py (the still-available combined script) to keep using as-is.
            "NAT Rules (Static)": [],
            "Object NAT Rules (Static)": [],
            "NAT Rules (Dynamic)": [],
            "Object NAT Rules (Dynamic)": [],
        }

    def authenticate(self):
        if self.dry_run and not self.plan_mode:
            logger.info("[DRY-RUN] Simulating authentication to FMC...")
            self.domain_uuid = "mock-domain-uuid-1234"
            self.fmc_version = "7.2.4 (Simulated)"
            return True

        url = f"{self.base_url}/api/fmc_platform/v1/auth/generatetoken"
        logger.info(f"Authenticating to FMC at {self.base_url}...")
        try:
            response = requests.post(
                url,
                auth=(self.username, self.password),
                verify=self.verify,
                timeout=15
            )
            response.raise_for_status()
            self.token = response.headers.get("X-auth-access-token")
            self.domain_uuid = response.headers.get("DOMAIN_UUID")
            if not self.domain_uuid and response.json().get("domains"):
                self.domain_uuid = response.json()["domains"][0]["uuid"]
            
            if not self.token or not self.domain_uuid:
                logger.error("Failed to extract token or Domain UUID.")
                return False
                
            self.headers = {
                "X-auth-access-token": self.token,
                "Content-Type": "application/json"
            }
            self.refresh_token = response.headers.get("X-auth-refresh-token")
            self.token_time = time.time()
            # Security: clear credentials from memory now that we have a token. Unchanged from
            # replicate_config.py -- this part was always correct. What was missing was a working
            # fallback for when the refresh token eventually runs out on a long run; see
            # _reauthenticate_interactive() below, which is what actually fixes that.
            self.password = None
            self.username = None
            logger.info(f"Authenticated successfully. Domain UUID: {self.domain_uuid}")
            return True
        except Exception as e:
            logger.error(f"FMC authentication failed: {e}")
            return False

    @staticmethod
    def _default_reauth_prompt(username_label, host):
        print(f"\n  Your FMC session needs to be renewed (this can happen on a long-running "
              f"migration once FMC's refresh token itself expires -- this is expected, not an "
              f"error). Please re-enter the password for '{username_label}' on {host}.")
        return getpass.getpass("FMC password (hidden as you type): ")

    def _reauthenticate_interactive(self):
        """STANDALONE FIX for a real bug in replicate_config.py: when a token refresh eventually
        fails (FMC's refresh token has a limited number of uses before it demands a fresh login),
        the original fallback blindly called self.authenticate() -- but by then self.username/
        self.password were already wiped (see authenticate() above), so that call silently failed
        (auth=(None, None)), authenticate() returned False, and the caller never checked that
        return value. The run then continued on a now-invalid token until the next request came
        back 401, at which point the whole apply died with no clear explanation. This is the
        likely root cause of the original 970-NAT-rule migration breaking partway through.

        Fix: re-prompt for the password right here, use it for exactly one re-auth call, and wipe
        it again immediately after -- so the password's exposure window is always "the instant
        it's actively needed," never the whole run. Loud on purpose (prints why this is
        happening) rather than silent, since it's the sort of thing an operator watching a long
        live push should see happening.
        """
        self.password = self._reauth_password_fn(self._username_label, self.host)
        self.username = self._username_label
        ok = self.authenticate()
        self.password = None  # re-wiped immediately after use, whether or not it succeeded
        if not ok:
            logger.error("Re-authentication failed. Check the password and try again -- this "
                          "run cannot continue against the FMC until that succeeds.")
        return ok

    def _refresh_token_if_needed(self):
        """Refresh FMC auth token before it expires. STANDALONE FIX: refreshes at 20 minutes
        (TOKEN_REFRESH_AFTER_SECONDS), not 25 -- the original 25-minute margin didn't account for
        time spent waiting on an operator's per-batch approval between requests, which on a large
        migration (up to ~97 batches for 970 NAT rules) can itself eat many minutes uncounted.
        On a genuine refresh failure, calls _reauthenticate_interactive() instead of the original's
        silent, broken self.authenticate() fallback -- see that method's docstring for why.
        """
        if (self.dry_run and not self.plan_mode) or not self.token_time:
            return
        elapsed = time.time() - self.token_time
        if elapsed < TOKEN_REFRESH_AFTER_SECONDS:
            return
        logger.info("Refreshing FMC auth token...")
        try:
            url = f"{self.base_url}/api/fmc_platform/v1/auth/refreshtoken"
            headers = {
                "X-auth-access-token": self.token,
                "X-auth-refresh-token": self.refresh_token
            }
            response = requests.post(url, headers=headers, verify=self.verify, timeout=15)
            if response.status_code == 401:
                # STANDALONE FIX: an unambiguous "refresh token exhausted" signal -- go straight
                # to interactive re-auth rather than raise_for_status()'s generic exception path.
                logger.warning("FMC refused the token refresh (401) -- the refresh token has "
                                "likely reached FMC's reuse limit. Renewing the session now.")
                self._reauthenticate_interactive()
                return
            response.raise_for_status()
            self.token = response.headers.get("X-auth-access-token")
            self.refresh_token = response.headers.get("X-auth-refresh-token")
            self.token_time = time.time()
            self.headers["X-auth-access-token"] = self.token
            logger.info("Token refreshed successfully.")
        except Exception as e:
            logger.warning(f"Token refresh failed: {e}.")
            self._reauthenticate_interactive()

    def _request_with_retry(self, method, url, max_retries=5, **kwargs):
        """Execute an HTTP request with exponential backoff on 429/503/transient network errors.
        STANDALONE FIX: the original only caught requests.exceptions.ConnectionError here -- a
        plain read timeout (requests.exceptions.ReadTimeout) is a SIBLING exception, not a
        subclass, so it skipped retry entirely and failed immediately instead of backing off.
        Broadened to the base requests.exceptions.RequestException, which covers ConnectionError,
        Timeout/ReadTimeout, ChunkedEncodingError, and other transient transport failures alike.
        """
        self._refresh_token_if_needed()
        for attempt in range(max_retries):
            try:
                response = method(url, headers=self.headers, verify=self.verify, **kwargs)
                if response.status_code in (429, 503):
                    retry_after = response.headers.get("Retry-After")
                    if retry_after:
                        wait = int(retry_after)
                    else:
                        wait = min(2 ** attempt * 2, 60)  # 2, 4, 8, 16, 32 sec
                    logger.warning(f"Rate-limited ({response.status_code}). Retrying in {wait}s (attempt {attempt+1}/{max_retries})...")
                    time.sleep(wait)
                    continue
                return response
            except requests.exceptions.RequestException as e:
                wait = min(2 ** attempt * 2, 60)
                logger.warning(f"Transient network error ({type(e).__name__}): {e}. Retrying in {wait}s (attempt {attempt+1}/{max_retries})...")
                time.sleep(wait)
        # Final attempt without catching
        return method(url, headers=self.headers, verify=self.verify, **kwargs)

    def get_fmc_version(self):
        if self.dry_run and not self.plan_mode:
            return self.fmc_version

        # STANDALONE FIX: "/info/serverinfo" is not a real FMC endpoint (confirmed live, 404) --
        # the real path is "/info/serverversion" (this is also what SYSTEM_INSTRUCTIONS.md itself
        # already documented -- this code just never matched it). It returns a paginated
        # {"items": [{"serverVersion": ...}], ...} shape, not a bare list or bare dict.
        url = f"{self.base_url}/api/fmc_platform/v1/info/serverversion"
        logger.info("Checking target FMC version and system details...")
        try:
            response = requests.get(url, headers=self.headers, verify=self.verify, timeout=15)
            response.raise_for_status()
            server_info = response.json()
            version = None
            if isinstance(server_info, dict) and isinstance(server_info.get("items"), list) \
                    and server_info["items"]:
                version = server_info["items"][0].get("serverVersion")
            elif isinstance(server_info, list) and len(server_info) > 0:
                version = server_info[0].get("serverVersion")
            elif isinstance(server_info, dict):
                version = server_info.get("serverVersion")
                
            if version:
                logger.info(f"Target FMC version detected: {version}")
                match = re.match(r'^(\d+)\.(\d+)', version)
                if match:
                    major = int(match.group(1))
                    minor = int(match.group(2))
                    if major < 6 or (major == 6 and minor < 6):
                        logger.warning(f"FMC version {version} is older than v6.6. Some API features may not be supported.")
                return version
            else:
                logger.warning("Could not extract FMC version from serverinfo response.")
                return "Unknown"
        except Exception as e:
            logger.warning(f"Failed to retrieve FMC version info: {e}")
            return "Unknown"

    def get_all_items(self, path):
        if self.dry_run and not self.plan_mode:
            return []

        items = []
        url = f"{self.base_url}{path}"
        separator = "&" if "?" in path else "?"
        url += f"{separator}limit=1000"

        while url:
            try:
                response = self._request_with_retry(requests.get, url, timeout=15)
                if response.status_code == 200:
                    data = response.json()
                    items.extend(data.get("items", []))
                    next_link = self._next_page_url(data)
                    if next_link:
                        if next_link.startswith("http"):
                            url = next_link
                        else:
                            url = f"{self.base_url}{next_link}"
                    else:
                        url = None
                else:
                    logger.warning(f"GET {url} returned {response.status_code}")
                    url = None
            except Exception as e:
                logger.error(f"Error fetching items from {url}: {e}")
                url = None
        return items

    @staticmethod
    def _next_page_url(data):
        """STANDALONE FIX: this used to only check data["links"]["next"] (a single string) --
        confirmed live against a real FMC (7.2.5) that every paginated endpoint tested (objects,
        NAT rules) actually returns the next-page pointer under data["paging"]["next"] instead, as
        a LIST of every remaining page's full URL, and "links" never has a "next" key at all. This
        silently truncated any category with more than one page (limit=1000) of results -- found
        because it truncated a 2,513-rule NAT policy fetch to exactly 1000, which made step7 (and
        any resumed run's own live-FMC dedup check) blind to two-thirds of what was actually there.
        A category under 1000 items (true for every object/group category actually pushed here)
        never triggered a second page at all, which is why this went unnoticed until NAT rules.

        Checks, in order: the original "links.next" (kept in case some FMC version/endpoint really
        does use it), then "paging.next" (a list -- take the first URL), then a manually-computed
        next-page URL from paging.offset/limit/count as a last-resort fallback that only relies on
        the three fields Cisco's own FMC API pagination contract actually guarantees -- so this
        keeps working even against an FMC that supplies neither hint field at all.
        """
        next_link = data.get("links", {}).get("next")
        if next_link:
            return next_link
        paging_next = data.get("paging", {}).get("next")
        if isinstance(paging_next, list) and paging_next:
            return paging_next[0]
        if isinstance(paging_next, str) and paging_next:
            return paging_next
        paging = data.get("paging") or {}
        offset, limit, count = paging.get("offset"), paging.get("limit"), paging.get("count")
        if None not in (offset, limit, count) and offset + limit < count:
            self_url = data.get("links", {}).get("self", "")
            if self_url and "offset=" in self_url:
                return re.sub(r"offset=\d+", f"offset={offset + limit}", self_url)
        return None

    def get_single_item(self, path):
        """GET a single (non-paginated) JSON object from the FMC API -- e.g. a specific
        assignment/policyassignments/{policyUUID} resource, which returns one object rather than
        an {"items": [...]} page. Returns None on any failure or in dry-run mode (no network
        calls), so callers should treat a None result as "couldn't verify" rather than "empty".
        """
        if self.dry_run and not self.plan_mode:
            return None
        url = f"{self.base_url}{path}"
        try:
            response = self._request_with_retry(requests.get, url, timeout=15)
            if response.status_code == 200:
                return response.json()
            logger.warning(f"GET {url} returned {response.status_code}")
        except Exception as e:
            logger.warning(f"Error fetching {url}: {e}")
        return None

    def deploy(self):
        """Trigger an FMC deployment of staged changes to every device with pending changes.

        Uses the FMC deployment API:
          GET  /api/fmc_config/v1/domain/{domainUUID}/deployment/deployabledevices
          POST /api/fmc_config/v1/domain/{domainUUID}/deployment/deploymentrequests

        NOTE: this method was called from main() (the --deploy flag) but was never actually
        defined anywhere on this class — every live run of `--deploy` would raise
        AttributeError: 'FMCReplicator' object has no attribute 'deploy' immediately after the
        push otherwise succeeded. Found while building an automated test around the migration
        wizard's "deploy now?" step.

        Returns True on a successful (or simulated, or no-op-because-nothing-pending) deployment
        request, False if it could not be fetched/submitted.
        """
        if self.dry_run:
            logger.info("[DRY-RUN] Simulating FMC deployment (no devices actually deployed).")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deployabledevices"
        try:
            response = self._request_with_retry(requests.get, url, timeout=30)
            if response.status_code != 200:
                logger.error(f"Could not fetch deployable devices: {response.status_code} - {response.text}")
                return False
            items = response.json().get("items", [])
        except Exception as e:
            logger.error(f"Error fetching deployable devices: {e}")
            return False

        if not items:
            logger.info("No devices have pending changes to deploy.")
            return True

        device_list = []
        version = None
        for item in items:
            device_uuid = (item.get("device") or {}).get("id") or item.get("id")
            if device_uuid:
                device_list.append(device_uuid)
            if not version:
                version = item.get("version")

        logger.info(f"Deploying pending changes to {len(device_list)} device(s)...")
        deploy_url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deploymentrequests"
        payload = {
            "type": "DeploymentRequest",
            "forceDeploy": True,
            "ignoreWarning": True,
            "version": version,
            "deviceList": device_list
        }
        try:
            response = self._request_with_retry(requests.post, deploy_url, json=payload, timeout=30)
            if response.status_code in (200, 201, 202):
                logger.info("Deployment request accepted by FMC.")
                return True
            logger.error(f"Deployment request failed: {response.status_code} - {response.text}")
            return False
        except Exception as e:
            logger.error(f"Error triggering deployment: {e}")
            return False

    def pre_fetch_existing_objects(self):
        if self.dry_run and not self.plan_mode:
            # No live FMC to query in plain dry-run mode, so there is nothing to pre-fetch.
            # value_map/uuid_map/group_value_map are intentionally left empty here rather than
            # pre-populated with fabricated "existing object" entries: hardcoding a specific
            # customer's object names/UUIDs (as this used to do) would silently trigger fake
            # value-based deduplication for any other customer's config that happens to
            # reference the same literal IP addresses, renaming their objects to match an
            # unrelated environment. Callers that want to exercise the dedup path in a dry run
            # should populate replicator.value_map/group_value_map explicitly with the specific
            # scenario they're testing (see tests/test_replication.py for an example).
            #
            # plan_mode is the deliberate exception: it performs this exact fetch for REAL (a
            # read-only call) so a "plan" step can compute true renames/collisions against the
            # FMC's actual current state, while every WRITE later in push_to_fmc() still stays
            # fully simulated because dry_run is still True. See FMCReplicator.__init__.
            logger.info("[DRY-RUN] Skipping pre-fetch of existing FMC objects (no live FMC in dry-run mode).")
            return
        if self.plan_mode:
            logger.info("[PLAN MODE] Pre-fetching existing objects/zones from the live FMC "
                        "(read-only -- nothing will be written).")

        domain = self.domain_uuid
        endpoints = {
            "Host": f"/api/fmc_config/v1/domain/{domain}/object/hosts?expanded=true",
            "Network": f"/api/fmc_config/v1/domain/{domain}/object/networks?expanded=true",
            "Range": f"/api/fmc_config/v1/domain/{domain}/object/ranges?expanded=true",
            "FQDN": f"/api/fmc_config/v1/domain/{domain}/object/fqdns?expanded=true",
            # STANDALONE FIX: "tcpportobjects"/"udpportobjects" are not real FMC endpoints --
            # confirmed live (both 404 on a real FMC). TCP/UDP ports come back from
            # /object/protocolportobjects like every other ProtocolPortObject, handled below.
            "ICMPV4Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv4objects?expanded=true",
            "ICMPV6Object": f"/api/fmc_config/v1/domain/{domain}/object/icmpv6objects?expanded=true",
            "ProtocolPortObject": f"/api/fmc_config/v1/domain/{domain}/object/protocolportobjects?expanded=true",
            "NetworkGroup": f"/api/fmc_config/v1/domain/{domain}/object/networkgroups?expanded=true",
            "PortObjectGroup": f"/api/fmc_config/v1/domain/{domain}/object/portobjectgroups?expanded=true",
            "SecurityZone": f"/api/fmc_config/v1/domain/{domain}/object/securityzones"
        }
        
        logger.info("Pre-fetching existing objects and zones from FMC to optimize migration...")
        for obj_type, path in endpoints.items():
            items = self.get_all_items(path)
            for item in items:
                name = item.get("name")
                uuid = item.get("id") or item.get("uuid")
                if name and uuid:
                    if obj_type == "SecurityZone":
                        self.zone_map[name] = uuid
                    else:
                        self.uuid_map[name] = uuid
                        
                    # Map values for deduplication, and record a comparable signature of this
                    # object's CURRENT definition keyed by name (existing_object_signatures) --
                    # used to detect an ASA object/group that has the exact same name as this one
                    # but a different value/membership, which must never be silently reused.
                    # STANDALONE FIX: also index this object by its FMC "fingerprint" -- the
                    # DTA_ name prefix AND the Deployed_Through_API description together -- into
                    # a SEPARATE map (dta_value_map / dta_group_value_map), independent of
                    # value_map above. value_map matches ANY existing object with a matching
                    # value, regardless of who created it; the fingerprint maps below only ever
                    # match objects THIS toolkit itself created in an earlier run (proven by the
                    # tag, not guessed from the value alone), which is the only case it's safe to
                    # auto-skip recreating even on a cold restart with no local state file at all
                    # -- see resolve_existing_by_fingerprint()/resolve_existing_group_by_fingerprint().
                    is_dta_fingerprint = (
                        isinstance(name, str) and name.startswith(DTA_NAME_PREFIX)
                        and item.get("description") == DTA_DESCRIPTION
                    )

                    if obj_type in ["Host", "Network", "Range", "FQDN"]:
                        val = item.get("value")
                        if val:
                            self.value_map[f"{obj_type}:{val}"] = (name, uuid)
                            self.existing_object_signatures[name] = f"{obj_type}:{val}"
                            if is_dta_fingerprint:
                                self.dta_value_map[f"{obj_type}:{val}"] = (name, uuid)
                    elif obj_type in ["ICMPV4Object", "ICMPV6Object"]:
                        key = f"{obj_type}:{item.get('icmpType')}:{item.get('code')}"
                        self.value_map[key] = (name, uuid)
                        self.existing_object_signatures[name] = key
                        if is_dta_fingerprint:
                            self.dta_value_map[key] = (name, uuid)
                    elif obj_type == "ProtocolPortObject":
                        # STANDALONE FIX: must match _object_value_key()'s ProtocolPortObject
                        # branch byte-for-byte (see that function's docstring) -- a TCP port
                        # object and a protocol-only object for the same protocol, or two port
                        # objects for the same protocol but different ports, must never collide.
                        proto = item.get("protocol")
                        port = item.get("port")
                        key = (f"ProtocolPortObject:{proto}:{port}" if port not in (None, "")
                               else f"ProtocolPortObject:{proto}")
                        self.value_map[key] = (name, uuid)
                        self.existing_object_signatures[name] = key
                        if is_dta_fingerprint:
                            self.dta_value_map[key] = (name, uuid)
                    elif obj_type in ("NetworkGroup", "PortObjectGroup"):
                        # Two signatures are built for every existing group's CURRENT membership.
                        # Both group types' member arrays use the same "objects: [{name, type,
                        # id}]" / "literals: [{type, value}]" shape, so one branch covers both.
                        #
                        # sig_str (name-based) is kept only for the "exact same ASA name already
                        # claimed by something else on FMC" bucket-1 comparison in
                        # classify_groups()/validate_groups().
                        #
                        # sig_by_id (STANDALONE FIX) is what dedup/fingerprint matching actually
                        # uses. Every object/group this toolkit creates is ALWAYS given a
                        # DTA_-prefixed wire name (see _assign_dta_name()) -- so a nested member's
                        # *name*, as read back here from the live FMC, is essentially never the
                        # same string a freshly-translated ASA payload would reference it by
                        # ("DTA_OBJ_APP_SERVER" vs "OBJ_APP_SERVER"). Matching on names therefore
                        # silently never recognizes a group that nests a named object/group as
                        # already migrated -- a real bug found via full end-to-end pipeline
                        # testing: steps 1-5 all reported success, but step7 then reported false
                        # FAILs on every group with a named member, and a cold restart of
                        # step2/step4 would have silently recreated the exact same groups again
                        # instead of recognizing them. A member's FMC id never changes no matter
                        # what it's currently named, so ids are the only coordinate system that
                        # stays consistent between how the ASA config names things and how the
                        # live FMC currently names things -- see
                        # _group_payload_signature_resolved()/_group_payload_signature_from_ids(),
                        # which build this same id-based format for a not-yet-pushed payload.
                        #
                        # group_value_map is now populated for BOTH group types and namespaced by
                        # obj_type (it used to be built for NetworkGroup only, and unnamespaced --
                        # a service group's value-only WARN match in validate_groups() could never
                        # fire, and two different-typed groups with a coincidentally identical
                        # member signature could have cross-matched).
                        sig = []
                        sig_by_id = []
                        for obj in item.get("objects", []):
                            sig.append(f"object:{obj.get('name')}")
                            sig_by_id.append(f"object:{obj.get('id')}")
                        for lit in item.get("literals", []):
                            lit_entry = f"literal:{lit.get('type')}:{lit.get('value')}"
                            sig.append(lit_entry)
                            sig_by_id.append(lit_entry)
                        sig.sort()
                        sig_by_id.sort()
                        sig_str = ",".join(sig)
                        sig_id_str = ",".join(sig_by_id)
                        self.existing_object_signatures[name] = sig_str
                        self.existing_group_id_signatures[name] = sig_id_str
                        if sig_by_id:
                            group_key = f"{obj_type}:{sig_id_str}"
                            self.group_value_map[group_key] = (name, uuid)
                            if is_dta_fingerprint:
                                self.dta_group_value_map[group_key] = (name, uuid)

        logger.info(f"Cached {len(self.uuid_map)} objects/groups and {len(self.zone_map)} zones from FMC "
                    f"({len(self.dta_value_map)} object(s) and {len(self.dta_group_value_map)} group(s) "
                    f"recognized as this toolkit's own earlier output).")

    def resolve_existing_by_fingerprint(self, fmc_type, value_key_suffix):
        """The core duplicate-prevention check (STANDALONE addition, not in replicate_config.py).
        Returns (name, uuid) if an object with this exact value already exists on FMC AND carries
        this toolkit's own DTA_/Deployed_Through_API fingerprint -- i.e. it's provably this
        toolkit's own earlier output, safe to reuse even with no local state file at all. Returns
        None otherwise (including when a same-value object exists but was NOT created by this
        toolkit -- that case is deliberately left alone, never silently adopted).
        """
        return self.dta_value_map.get(f"{fmc_type}:{value_key_suffix}")

    def resolve_existing_group_by_fingerprint(self, fmc_type, member_signature):
        """Group equivalent of resolve_existing_by_fingerprint() -- member_signature must be the
        FULL, exact, id-based signature (see _group_payload_signature_resolved()/
        _group_payload_signature_from_ids()/_resolve_named_group_reference(), depending on the
        caller) for this to match; a partial overlap is deliberately NOT treated as a match (see
        fmc_toolkit's step2/step4 callers, which report a partial match as a WARN-worthy mismatch
        instead of silently skipping or silently recreating it).
        """
        return self.dta_group_value_map.get(f"{fmc_type}:{member_signature}")

    @staticmethod
    def _display_name_for_payload(payload, category, index):
        """Named objects (hosts/networks/groups/ports) carry a "name" field the API echoes
        back. Rule-type payloads (e.g. FTDManualNatRule) do not — FMC's schema has no "name"
        property for NAT rules — so without a fallback, every NAT rule collapses into a single
        indistinguishable "None" entry in both the dry-run log and uuid_map (a real key
        collision: uuid_map[None] gets overwritten by each subsequent rule). Build a readable,
        unique label from the rule's own content instead.
        """
        name = payload.get("name")
        if name:
            return name
        src = (payload.get("originalSource") or payload.get("originalNetwork") or {}).get("id") \
            or payload.get("sourceNetworks")
        dst = (payload.get("originalDestination") or payload.get("translatedNetwork") or {}).get("id") \
            or payload.get("destinationNetworks")
        if src or dst:
            return f"{category} #{index+1} ({src or '?'} -> {dst or '?'})"
        return f"{category} #{index+1}"

    def _summarize_wire_item(self, category, orig_name, wire_payload):
        """Build a short, human-readable one-line preview of a single wire payload -- the exact
        body that would be sent to the FMC -- for the pre-push approval screen
        (apply_push_batches() in migrate_apply.py / migrate_wizard.py) and for the plan report.
        Written from the operator's point of view (original ASA name -> FMC name actually sent),
        unlike _display_name_for_payload() above which exists for internal dry-run logging.
        """
        wire_name = wire_payload.get("name")
        obj_type = wire_payload.get("type") or category
        if wire_name:
            if orig_name and orig_name != wire_name:
                return f"[{obj_type}] {orig_name}  ->  {wire_name}"
            return f"[{obj_type}] {wire_name}"
        # NAT rule payloads have no "name" field at all -- describe by source/destination
        # reference instead, same fallback fields _display_name_for_payload() uses.
        src = (wire_payload.get("originalSource") or wire_payload.get("originalNetwork") or {}).get("id") \
            or wire_payload.get("sourceNetworks")
        dst = (wire_payload.get("originalDestination") or wire_payload.get("translatedNetwork") or {}).get("id") \
            or wire_payload.get("destinationNetworks")
        if src or dst:
            return f"[{obj_type}] {category} rule ({src or '?'} -> {dst or '?'})"
        return f"[{obj_type}] {category} rule"

    def _assign_dta_name(self, original_name):
        """Compute the DTA_-prefixed name actually sent to the FMC for a newly-created
        object/group. Never applied to objects/groups this run only REUSES (matched by exact
        name against the live FMC) -- those are filtered out in push_to_fmc() before ever
        reaching post_objects_bulk(), so they're never touched here.

        STANDALONE FIX: this used to prefix+truncate the ORIGINAL ASA name verbatim, with no
        character sanitization -- a very common real-world ASA name like "obj_10.131.125.181"
        (see the user's own worked example) contains periods, which FMC's object-name validation
        rejects outright, so the live create would fail with an FMC 400 error the very first time
        a real config was pushed. Every invalid character (anything that isn't alphanumeric,
        underscore, or hyphen -- see _FMC_NAME_SANITIZE_RE) is now replaced with '_' BEFORE the
        DTA_ prefix is applied, same rule sanitize_fmc_name() uses elsewhere.

        Truncated so the result never exceeds FMC's FMC_NAME_MAX_LEN (64) characters, and
        de-collided (via the same numeric-suffix mechanism sanitize_fmc_name() uses) against both
        every name already claimed on the live FMC (self.uuid_map) and every DTA_ name already
        assigned earlier in this same run -- so two different new objects can never end up with
        the same wire name just because they agree on their first 60 sanitized characters.
        """
        budget = FMC_NAME_MAX_LEN - len(DTA_NAME_PREFIX)
        sanitized = _FMC_NAME_SANITIZE_RE.sub('_', original_name)
        base = f"{DTA_NAME_PREFIX}{sanitized[:budget]}"
        reserved = set(self.uuid_map.keys()) | self.dta_assigned_names
        name, _ = _dedupe_name(base, reserved)
        self.dta_assigned_names.add(name)
        return name

    def _confirm_next_batch(self, category, batch_num, total_batches):
        """Pause after a live batch has been pushed and require an explicit human go-ahead
        before sending the next one -- company policy: never push more than the operator's
        chosen batch_size objects/groups/NAT rules without a manual review step in between.
        Returns True to proceed with the next batch, False to stop here for the rest of this
        apply run (see post_objects_bulk()/self.apply_aborted).
        """
        print(f"\n---- '{category}': batch {batch_num}/{total_batches} pushed. "
              f"See the [CREATED]/[FAILED] lines just printed above for exactly what happened. ----")
        try:
            val = input(f"Press Enter to push batch {batch_num + 1}/{total_batches}, "
                        f"or type 'stop' to halt this apply run here: ").strip().lower()
        except EOFError:
            val = "stop"
        return val not in ("stop", "n", "no")

    def post_objects_bulk(self, path, payloads, category, lock_policy_uuid=None, lock_policy_type=None,
                           resume_state=None, persist_fn=None, dedup_check_fn=None, batch_json_dir="output"):
        """STANDALONE REWRITE of replicate_config.py's post_objects_bulk(). Same job (batch, tag,
        send) but differs in three deliberate ways -- each is a direct fix for something diagnosed
        in the original 970-NAT-rule migration break:

        1. dedup_check_fn(payload) -> (fmc_name, uuid) or None, if given, is called BEFORE any
           batching/DTA-tagging -- anything it recognizes (via value + DTA_/Deployed_Through_API
           fingerprint, see resolve_existing_by_fingerprint()) is marked SKIPPED and never
           resent, whether that's because a previous run of this exact script already created it,
           or because retrying after a connection failure would otherwise risk sending it twice
           (see the exception handling below -- the SAME dedup_check_fn call is what makes a
           retry-after-an-ambiguous-failure safe, not a separate mechanism).
        2. Approval happens BEFORE a batch is sent (via _confirm_batch_before_push(), already
           used by apply_push_batches() below), not after -- the original version here asked
           "continue to the next batch?" only once a batch was already live.
        3. resume_state/persist_fn: exactly the same resumable-state contract
           apply_push_batches() uses (batch_index -> {"status": "PUSHED", "created": [...]}) --
           a batch already recorded PUSHED is skipped with no FMC contact; every batch's outcome
           is persisted immediately via persist_fn, not just at the end.
        4. Every successful response is verified item-by-item: if FMC confirms fewer created
           items than were sent (a partial-success response), the shortfall is logged explicitly
           and those specific items are recorded as needing another attempt, never silently
           counted as created.

        lock_policy_uuid/lock_policy_type are accepted for interface compatibility with the NAT
        call sites but are not used to lock/unlock here -- step5_migrate_nat_rules.py locks the
        NAT policy once for its whole run rather than per-batch, since every batch in a single
        script run targets the same policy.
        """
        if not payloads:
            return

        if dedup_check_fn:
            still_needed = []
            for x in payloads:
                match = dedup_check_fn(x)
                if match:
                    fmc_name, uuid = match
                    orig_name = x.get("name")
                    if orig_name:
                        self.uuid_map[orig_name] = uuid
                        self.newly_created_names[orig_name] = fmc_name
                    self.log_summary[category].append({
                        "status": "SKIPPED",
                        "name": orig_name,
                        "fmc_name": fmc_name,
                        "type": x.get("type"),
                        "uuid": uuid,
                        "detail": "Already present on FMC -- recognized by value + "
                                  "DTA_/Deployed_Through_API fingerprint from an earlier run, "
                                  "not recreated.",
                    })
                    logger.info(f"  [{category}] [SKIPPED] {orig_name or '(unnamed)'} -> "
                                f"already exists as {fmc_name} (fingerprint match)")
                else:
                    still_needed.append(x)
            payloads = still_needed
            if not payloads:
                return

        resume_batches = {}
        for key, val in (resume_state or {}).get("batches", {}).items():
            try:
                resume_batches[int(key)] = val
            except (TypeError, ValueError):
                continue

        if self.apply_aborted:
            for x in payloads:
                self.log_summary[category].append({
                    "status": "NOT_ATTEMPTED",
                    "name": x.get("name"),
                    "type": x.get("type"),
                    "uuid": None,
                    "detail": "Not sent: the operator stopped this apply run at an earlier batch."
                })
            logger.warning(f"  [{category}] {len(payloads)} item(s) NOT sent -- this apply run "
                            f"was stopped by the operator at an earlier batch.")
            return

        # Company policy: never more than self.batch_size (operator-chosen, see
        # connect_interactive()) objects/groups/NAT rules in one bulk-create call. Applied
        # identically in dry-run/plan mode too, so a PLAN report shows the exact same batch
        # breakdown the live apply will actually use.
        batch_size = self.batch_size
        total_batches = math.ceil(len(payloads) / batch_size)

        for batch_num, start in enumerate(range(0, len(payloads), batch_size), start=1):
            batch_index = start // batch_size
            batch = payloads[start:start + batch_size]

            # STANDALONE: fast resume -- a batch already recorded PUSHED in a previous run of
            # THIS exact script against THIS exact source file is skipped entirely, no FMC
            # contact, seeding uuid_map from what was recorded so later categories that reference
            # these objects (e.g. a group referencing an object from an earlier batch) resolve
            # correctly without needing to re-fetch anything.
            #
            # STANDALONE FIX: the index alone is NOT enough -- see _compute_batch_signature()'s
            # docstring for the real, live-confirmed bug this closes (a resumed run silently
            # skipped 95 of 687 never-actually-created objects because they were reindexed to the
            # same batch numbers a PRIOR, unrelated set of items once occupied). Only trust a
            # PUSHED record if this batch's actual content, right now, matches what was recorded.
            prior = resume_batches.get(batch_index)
            prior_matches = bool(prior) and prior.get("batch_signature") == _compute_batch_signature(batch)
            if prior and prior.get("status") == "PUSHED" and not prior_matches:
                logger.warning(f"  [{category}] Batch {batch_num}/{total_batches}: the state file "
                                f"has a PUSHED record at this index, but its content doesn't match "
                                f"what's actually here now (this category was re-filtered by a "
                                f"different amount since that record was written -- see the "
                                f"resume documentation) -- NOT trusting it. Attempting this batch "
                                f"for real instead; this is always safe, never a duplicate-creation "
                                f"risk, since this payload list has already been checked against "
                                f"the live FMC before reaching this point.")
            if prior and prior.get("status") == "PUSHED" and prior_matches:
                logger.info(f"  [{category}] Batch {batch_num}/{total_batches} was already "
                            f"pushed in a previous run of this script -- skipping, not "
                            f"recontacting the FMC.")
                for rec in prior.get("created", []):
                    orig_name, fmc_name, uuid = rec.get("orig_name"), rec.get("fmc_name"), rec.get("uuid")
                    if orig_name and uuid:
                        self.uuid_map[orig_name] = uuid
                        self.newly_created_names[orig_name] = fmc_name
                    self.log_summary[category].append({
                        "status": "CREATED", "name": orig_name, "fmc_name": fmc_name,
                        "type": rec.get("type"), "uuid": uuid,
                        "detail": "Already created in a previous, resumed run of this script.",
                    })
                continue

            # Tag every payload in this batch: DTA_-prefix the name (objects/groups only -- NAT
            # rule payloads never have a "name" field to begin with) and set the description to
            # DTA_DESCRIPTION. This is the single choke point every create -- object, group, or
            # NAT rule -- passes through, and everything reaching this function is, by
            # construction of push_to_fmc()'s create-vs-reuse split, something about to be
            # CREATED, never something merely reused. Internal bookkeeping (uuid_map, rollback,
            # group/NAT reference resolution elsewhere in push_to_fmc) always keys off the
            # ORIGINAL name captured here as orig_name -- only the literal wire body sent to the
            # FMC, and the human-facing "fmc_name" report field, use the tagged name.
            wire_batch = []
            orig_names = []
            for x in batch:
                orig_name = x.get("name")
                wire = dict(x)
                if orig_name:
                    wire["name"] = self._assign_dta_name(orig_name)
                wire["description"] = DTA_DESCRIPTION
                wire_batch.append(wire)
                orig_names.append(orig_name)

            if self.dry_run:
                # status stays "CREATED" regardless of plan_mode (reconcile_migration.py, the
                # migration report, and existing tests all key off this exact status string) --
                # only the cosmetic uuid placeholder and log tag change, so a plan-mode report
                # reads as "this WOULD be created" rather than implying a dry-run fabrication.
                tag = "[PLAN]" if self.plan_mode else "[DRY-RUN]"
                uuid_prefix = "pending-uuid" if self.plan_mode else "mock-uuid"
                detail = "Will be created on apply (plan mode -- not yet written to FMC)" if self.plan_mode \
                    else "Successfully simulated creation in bulk"
                for idx, (orig_name, wire) in enumerate(zip(orig_names, wire_batch)):
                    display_name = self._display_name_for_payload(wire, category, start + idx)
                    uuid = f"{uuid_prefix}-{display_name}"
                    key = orig_name or display_name
                    self.uuid_map[key] = uuid
                    if orig_name:
                        self.newly_created_names[orig_name] = wire.get("name")
                    logger.info(f"{tag} [CREATED] {display_name} (UUID: {uuid})")
                    self.log_summary[category].append({
                        "status": "CREATED",
                        "name": key,
                        "fmc_name": wire.get("name"),
                        "type": wire.get("type"),
                        "uuid": uuid,
                        "detail": detail
                    })
                if total_batches > 1:
                    logger.info(f"  [{category}] (plan) batch {batch_num}/{total_batches} computed "
                                f"({len(batch)} item(s)) -- the live apply will push this many per "
                                f"batch and pause for approval between batches.")

                if self.plan_mode:
                    # Freeze this batch exactly as computed -- apply_push_batches() replays these
                    # in order at apply time instead of recomputing the plan, so what the operator
                    # approved in Step 2 is byte-for-byte what gets sent in Step 3.
                    self.planned_batches.append({
                        "batch_index": len(self.planned_batches),
                        "category": category,
                        "path": path,
                        "wire_batch": wire_batch,
                        "orig_names": orig_names,
                        "preview": [self._summarize_wire_item(category, o, w)
                                    for o, w in zip(orig_names, wire_batch)],
                        "lock_policy_uuid": lock_policy_uuid,
                        "lock_policy_type": lock_policy_type,
                    })
                continue

            # STANDALONE: approval BEFORE sending, not after. Reuses the same preview/JSON-file/
            # prompt mechanism apply_push_batches() already uses below, so the on-screen
            # experience is identical to the plan/apply workflow's batch review.
            if self.confirm_batches:
                preview_batch = {
                    "batch_index": batch_index,
                    "category": category,
                    "path": path,
                    "preview": [self._summarize_wire_item(category, o, w)
                                for o, w in zip(orig_names, wire_batch)],
                }
                if not self._confirm_batch_before_push(preview_batch, wire_batch, batch_json_dir):
                    remaining = payloads[start:]
                    for x in remaining:
                        self.log_summary[category].append({
                            "status": "NOT_ATTEMPTED",
                            "name": x.get("name"),
                            "type": x.get("type"),
                            "uuid": None,
                            "detail": "Not sent: the operator declined this batch before it was sent."
                        })
                    self.apply_aborted = True
                    record = {"batch_index": batch_index, "category": category, "status": "REJECTED",
                              "detail": "Operator declined this batch before it was sent."}
                    if persist_fn:
                        persist_fn(record)
                    logger.warning(f"  [{category}] Batch {batch_num}/{total_batches} declined by "
                                    f"operator BEFORE being sent. Stopping this run here -- "
                                    f"{len(remaining)} remaining item(s) in this category, and "
                                    f"anything in a later category, will NOT be sent.")
                    return

            url = f"{self.base_url}{path}"
            separator = "&" if "?" in path else "?"
            url += f"{separator}bulk=true"

            logger.info(f"  [{category}] Pushing batch {batch_num}/{total_batches} "
                        f"({len(wire_batch)} item(s), max {batch_size} per batch)...")
            try:
                response = self._request_with_retry(requests.post, url, json=wire_batch, timeout=30)
            except requests.exceptions.RequestException as e:
                # STANDALONE: _request_with_retry() already exhausted its own backoff attempts
                # internally -- reaching here means every attempt failed at the transport level,
                # so we genuinely don't know whether the LAST attempt's write landed server-side
                # before the connection dropped. Deliberately do NOT try to verify this batch
                # in-place -- rely on the SAME dedup_check_fn mechanism this method already runs
                # at the top on every call: mark this batch as not-yet-verified (FAILED, not
                # PUSHED) and stop the run, exactly like any other failure. The next run of this
                # script re-checks every one of these items by value+fingerprint BEFORE resending
                # anything -- so if this write actually landed despite the dropped connection, the
                # resume run recognizes it and skips it; if it didn't land, the resume run
                # recreates it. Either way, nothing gets duplicated, and no bespoke recovery logic
                # is needed here beyond what already exists at the top of this function.
                err_msg = str(e)
                logger.error(f"  [{category}] Batch {batch_num}/{total_batches}: connection to "
                             f"the FMC failed after retries ({err_msg}). This batch's true state "
                             f"on the FMC is unknown from here -- re-running this same script will "
                             f"safely re-check (not blindly resend) every item in it before doing "
                             f"anything further.")
                for orig_name, wire in zip(orig_names, wire_batch):
                    self.log_summary[category].append({
                        "status": "FAILED", "name": orig_name, "fmc_name": wire.get("name"),
                        "type": wire.get("type"), "uuid": None,
                        "detail": f"Connection failed after retries, outcome unverified: {err_msg}",
                    })
                self.apply_aborted = True
                record = {"batch_index": batch_index, "category": category, "status": "FAILED",
                          "detail": f"Connection failed after retries: {err_msg}"}
                if persist_fn:
                    persist_fn(record)
                if self.rollback_on_fail:
                    self.rollback()
                    sys.exit(1)
                return

            if response.status_code in (200, 201, 202):
                res_data = response.json()
                created_items = []
                if isinstance(res_data, list):
                    created_items = res_data
                elif isinstance(res_data, dict):
                    created_items = res_data.get("items", [])

                # STANDALONE: verify item-by-item instead of trusting the status code alone. FMC's
                # bulk-create contract is 201 for a fully-successful batch, 200 for a PARTIAL
                # success -- but even a 201 is checked here, defensively, rather than assumed.
                if len(created_items) < len(wire_batch):
                    logger.warning(f"  [{category}] Batch {batch_num}/{total_batches}: FMC "
                                    f"returned {response.status_code} but only confirmed "
                                    f"{len(created_items)}/{len(wire_batch)} item(s) created -- "
                                    f"{len(wire_batch) - len(created_items)} item(s) NOT verified. "
                                    f"Treating the unverified ones as not created, not as a "
                                    f"silent success.")

                created_records = []
                for idx, item in enumerate(created_items):
                    uuid = item.get("id") or item.get("uuid")
                    obj_type = item.get("type")
                    if not uuid:
                        continue
                    orig_name = orig_names[idx] if idx < len(orig_names) else None
                    fmc_name = item.get("name")
                    if not fmc_name and idx < len(wire_batch):
                        fmc_name = self._display_name_for_payload(wire_batch[idx], category, start + idx)
                    key = orig_name or fmc_name or uuid
                    self.uuid_map[key] = uuid
                    if orig_name:
                        self.newly_created_names[orig_name] = fmc_name
                    self.created_objects.append((f"{path}/{uuid}", fmc_name or key))
                    logger.info(f"  [{category}] [CREATED] {fmc_name or key} (UUID: {uuid})")
                    self.log_summary[category].append({
                        "status": "CREATED", "name": key, "fmc_name": fmc_name,
                        "type": obj_type, "uuid": uuid, "detail": "Successfully created in bulk",
                    })
                    created_records.append({"orig_name": orig_name, "fmc_name": fmc_name,
                                             "uuid": uuid, "type": obj_type})

                # Anything beyond what FMC actually confirmed is explicitly NOT recorded as
                # created -- named individually, never just folded into a summary count.
                for idx in range(len(created_items), len(wire_batch)):
                    orig_name = orig_names[idx] if idx < len(orig_names) else None
                    self.log_summary[category].append({
                        "status": "FAILED", "name": orig_name, "fmc_name": wire_batch[idx].get("name"),
                        "type": wire_batch[idx].get("type"), "uuid": None,
                        "detail": "FMC did not confirm this item as created (partial-success "
                                  "bulk response) -- not recorded as created, safe to retry.",
                    })

                batch_fully_ok = len(created_items) >= len(wire_batch)
                record = {
                    "batch_index": batch_index, "category": category,
                    "status": "PUSHED" if batch_fully_ok else "PARTIAL",
                    "created": created_records,
                    # STANDALONE FIX: see _compute_batch_signature()'s docstring -- lets a future
                    # resumed run verify this index still refers to the same items before trusting
                    # the fast-skip path.
                    "batch_signature": _compute_batch_signature(batch),
                }
                if persist_fn:
                    persist_fn(record)
                if not batch_fully_ok:
                    # A partial batch is NOT recorded PUSHED -- a resume run will re-examine the
                    # whole original batch through dedup_check_fn, which correctly skips the items
                    # that DID get confirmed and only re-attempts the ones that didn't.
                    self.apply_aborted = True
                    logger.error(f"  [{category}] Stopping this run here due to the partial batch "
                                 f"above -- re-run this same script to safely retry only what's "
                                 f"still missing.")
                    if self.rollback_on_fail:
                        self.rollback()
                        sys.exit(1)
                    return
            else:
                err_msg = f"{response.status_code} - {response.text}"
                logger.error(f"  [{category}] Batch {batch_num}/{total_batches}: bulk creation "
                             f"failed: {err_msg}")
                for orig_name, wire in zip(orig_names, wire_batch):
                    self.log_summary[category].append({
                        "status": "FAILED", "name": orig_name or wire.get("name"),
                        "fmc_name": wire.get("name"), "type": wire.get("type"), "uuid": None,
                        "detail": f"Bulk creation failed: {err_msg}",
                    })
                self.apply_aborted = True
                record = {"batch_index": batch_index, "category": category, "status": "FAILED",
                          "detail": f"Bulk creation failed: {err_msg}"}
                if persist_fn:
                    persist_fn(record)
                if self.rollback_on_fail:
                    self.rollback()
                    sys.exit(1)
                logger.error(f"  [{category}] Stopping this run here -- nothing after this batch "
                             f"was sent. Fix the problem and re-run this same script to retry from "
                             f"exactly this batch.")
                return

    @staticmethod
    def _batch_json_filename(batch):
        """Filename for the full-JSON-payload preview file for one push batch -- stable and
        predictable (derived from batch_index + category) so a resumed run's already-written
        preview files aren't confusingly renamed, and so an operator can find "the file for batch
        3" without hunting through a timestamped list.
        """
        idx = batch.get("batch_index", 0)
        slug = re.sub(r'[^A-Za-z0-9]+', '_', str(batch.get("category") or "batch")).strip('_').lower()
        return f"apply_batch_{idx + 1:03d}_{slug or 'batch'}.json"

    def _confirm_batch_before_push(self, batch, resolved_wire_batch, batch_json_dir="output"):
        """Show the operator EXACTLY what this batch is about to send to the live FMC, and
        require an explicit go-ahead BEFORE it is sent -- never after. This is the corrected
        replacement for the old post-push _confirm_next_batch() flow when replaying a frozen
        plan: the operator must approve the configuration itself, not just whether to continue to
        the next batch after it's already live.

        Shows a readable one-line-per-item summary on-screen (from the plan's precomputed
        "preview" list) AND writes the exact, full JSON request body to a file for closer
        review -- both, not just one, per the operator's own choice of preview format.

        Returns True to push this batch now, False to stop this entire apply run here (nothing
        in this batch, or any batch after it, gets sent).
        """
        idx = batch.get("batch_index", 0)
        category = batch.get("category")
        os.makedirs(batch_json_dir, exist_ok=True)
        json_path = os.path.join(batch_json_dir, self._batch_json_filename(batch))
        try:
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump({
                    "batch_index": idx,
                    "category": category,
                    "endpoint": batch.get("path"),
                    "payload": resolved_wire_batch,
                }, f, indent=2)
        except OSError as e:
            logger.warning(f"Could not write batch preview JSON to {json_path}: {e}")
            json_path = None

        print(f"\n---- Ready to push batch {idx + 1}: '{category}' "
              f"({len(resolved_wire_batch)} item(s)) -- NOT SENT YET ----")
        for line in batch.get("preview") or []:
            print(f"    {line}")
        if json_path:
            print(f"Full JSON payload for this batch (exactly what will be POSTed): {json_path}")
        try:
            val = input("Type 'yes' to push this batch to the LIVE FMC now, or anything else to "
                        "STOP this entire apply run here (nothing in this batch or any later "
                        "batch will be sent): ").strip().lower()
        except EOFError:
            val = "stop"
        return val in ("y", "yes")

    def _post_single_batch(self, path, wire_batch):
        """POST one already-built, already-batched, already-DTA_-tagged wire payload list to the
        FMC (or simulate it in dry-run mode) -- the low-level send used by apply_push_batches().
        Unlike post_objects_bulk(), this never re-batches or re-tags: the batch was already fully
        computed and frozen at plan time, and by the time this runs the operator has already
        approved this exact payload via _confirm_batch_before_push().

        Returns (ok, created_items, error_message).
        """
        if self.dry_run:
            created = []
            for idx, item in enumerate(wire_batch):
                display_name = self._display_name_for_payload(item, "", idx)
                created.append({**item, "id": f"mock-uuid-{display_name}"})
            return True, created, None

        url = f"{self.base_url}{path}"
        separator = "&" if "?" in path else "?"
        url += f"{separator}bulk=true"
        try:
            response = self._request_with_retry(requests.post, url, json=wire_batch, timeout=30)
            if response.status_code in (200, 201, 202):
                res_data = response.json()
                if isinstance(res_data, list):
                    created_items = res_data
                elif isinstance(res_data, dict):
                    created_items = res_data.get("items", [])
                else:
                    created_items = []
                return True, created_items, None
            return False, [], f"{response.status_code} - {response.text}"
        except Exception as e:
            return False, [], str(e)

    def apply_push_batches(self, push_batches, resume_state=None, persist_fn=None,
                            batch_json_dir="output"):
        """Replay a frozen, plan-time-computed list of push batches against the LIVE FMC --
        one batch at a time, showing the operator exactly what's about to be sent and requiring
        an explicit approval BEFORE it is sent (see _confirm_batch_before_push()), resuming
        cleanly from wherever a prior run of this exact plan left off, and stopping the entire
        run the moment the operator rejects a batch or the FMC itself rejects/fails one.

        This is what migrate_apply.py's live apply and migrate_wizard.py's run_live_push() both
        call now, instead of push_to_fmc() directly -- push_to_fmc() (with plan_mode=True,
        dry_run=True) is only ever used to COMPUTE the frozen plan (see push_to_fmc()'s
        "push_batches" return value / FMCReplicator.planned_batches); this method is the only
        thing that ever actually WRITES a previously-computed plan to a live FMC.

        push_batches: the exact list frozen by a plan_mode run -- each entry has batch_index,
            category, path, wire_batch, orig_names, preview, lock_policy_uuid, lock_policy_type.
            Order matters: batches are replayed in exactly this order, because a later batch's
            wire_batch may contain "pending-uuid-<name>" forward-reference placeholders for
            objects an earlier batch creates (see _resolve_placeholders()).

        resume_state: optional {"batches": {batch_index: {"status": "PUSHED", "created": [
            {"orig_name", "fmc_name", "uuid"}, ...]}, ...}} describing what a PRIOR run of this
            exact plan already sent. Batches recorded there as PUSHED are skipped entirely -- no
            FMC contact, no re-prompt -- and their recorded "created" items seed the
            placeholder-resolution map, so a later (not-yet-pushed) batch that forward-references
            something an earlier, already-applied batch created still resolves correctly without
            ever re-deriving "already exists" from FMC name-matching. This is the resume fix for
            the bug that motivated this whole design: name-matching against DTA_-tagged names
            doesn't work, so resume must be driven by this tool's own persisted record instead.

        persist_fn: optional callable(batch_result_dict) invoked immediately after EVERY batch is
            attempted (pushed, failed, rejected, or skipped-as-already-done) -- lets the caller
            write the resumable state file to disk after each individual batch, not just at the
            end, so a mid-run crash never loses track of what was actually sent.

        Returns {"status": "COMPLETED" | "STOPPED_BY_OPERATOR" | "FAILED", "batches": [...one
        result record per batch in push_batches, in order...]}.
        """
        resume_batches = {}
        for key, val in (resume_state or {}).get("batches", {}).items():
            try:
                resume_batches[int(key)] = val
            except (TypeError, ValueError):
                continue

        placeholder_map = {}
        # Seed the placeholder map from every batch a PRIOR run already pushed, so this run can
        # resolve forward references to them without recontacting the FMC.
        for record in resume_batches.values():
            if record.get("status") != "PUSHED":
                continue
            for created in record.get("created", []):
                fmc_name = created.get("fmc_name")
                uuid = created.get("uuid")
                orig_name = created.get("orig_name")
                if fmc_name and uuid:
                    placeholder_map[f"pending-uuid-{fmc_name}"] = uuid
                if orig_name and uuid:
                    self.uuid_map[orig_name] = uuid
                    self.newly_created_names[orig_name] = fmc_name

        results = []
        run_status = "COMPLETED"

        for batch in push_batches:
            idx = batch.get("batch_index", len(results))
            category = batch.get("category")

            prior = resume_batches.get(idx)
            if prior and prior.get("status") == "PUSHED":
                logger.info(f"  [{category}] Batch {idx + 1} was already pushed in a previous "
                            f"run (resuming) -- skipping, not recontacting the FMC.")
                record = dict(prior)
                record.setdefault("batch_index", idx)
                record.setdefault("category", category)
                results.append(record)
                continue

            if self.apply_aborted:
                record = {
                    "batch_index": idx, "category": category, "status": "NOT_ATTEMPTED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": "Not sent: this apply run was stopped at an earlier batch.",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                continue

            resolved_wire_batch = [_resolve_placeholders(item, placeholder_map)
                                    for item in batch.get("wire_batch", [])]

            if not self._confirm_batch_before_push(batch, resolved_wire_batch, batch_json_dir):
                self.apply_aborted = True
                run_status = "STOPPED_BY_OPERATOR"
                record = {
                    "batch_index": idx, "category": category, "status": "REJECTED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": "Operator declined this batch before it was sent. Nothing in this "
                              "batch, or any later batch, was sent to the FMC.",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                logger.warning(f"  [{category}] Batch {idx + 1} rejected by operator BEFORE "
                                f"being sent. Stopping this entire apply run here -- every "
                                f"remaining batch below will be recorded as NOT_ATTEMPTED.")
                continue

            lock_uuid = batch.get("lock_policy_uuid")
            lock_type = batch.get("lock_policy_type") or "FTDNatPolicy"
            locked = False
            if lock_uuid:
                locked = self.lock_policy(lock_uuid, lock_type)
                if not locked and not self.dry_run:
                    logger.warning(f"Could not acquire {lock_type} lock for batch {idx + 1}. "
                                    f"Proceeding without lock -- concurrent edits may conflict.")
            try:
                ok, created_items, err = self._post_single_batch(batch.get("path"), resolved_wire_batch)
            finally:
                if locked:
                    self.unlock_policy(lock_uuid, lock_type)

            if not ok:
                self.apply_aborted = True
                run_status = "FAILED"
                record = {
                    "batch_index": idx, "category": category, "status": "FAILED",
                    "orig_names": batch.get("orig_names", []),
                    "detail": f"FMC rejected this batch: {err}",
                }
                results.append(record)
                if persist_fn:
                    persist_fn(record)
                logger.error(f"  [{category}] Batch {idx + 1} FAILED against the live FMC: {err}. "
                             f"Stopping this entire apply run here -- nothing after this point "
                             f"was sent. Fix the problem and resume this same apply run to "
                             f"retry from exactly this batch. Every remaining batch below will be "
                             f"recorded as NOT_ATTEMPTED.")
                continue

            orig_names = batch.get("orig_names", [])
            created_records = []
            for i, item in enumerate(created_items):
                uuid = item.get("id") or item.get("uuid")
                orig_name = orig_names[i] if i < len(orig_names) else None
                fmc_name = item.get("name")
                if not fmc_name and i < len(resolved_wire_batch):
                    fmc_name = resolved_wire_batch[i].get("name")
                if not uuid:
                    continue
                if fmc_name:
                    placeholder_map[f"pending-uuid-{fmc_name}"] = uuid
                if orig_name:
                    self.uuid_map[orig_name] = uuid
                    self.newly_created_names[orig_name] = fmc_name
                self.created_objects.append((f"{batch.get('path')}/{uuid}", fmc_name or orig_name or uuid))
                key = orig_name or fmc_name or uuid
                self.log_summary.setdefault(category, []).append({
                    "status": "CREATED",
                    "name": key,
                    "fmc_name": fmc_name,
                    "type": item.get("type"),
                    "uuid": uuid,
                    "detail": "Successfully created in bulk (applied from a previously-approved plan)",
                })
                logger.info(f"  [{category}] [CREATED] {fmc_name or key} (UUID: {uuid})")
                created_records.append({"orig_name": orig_name, "fmc_name": fmc_name, "uuid": uuid})

            record = {
                "batch_index": idx, "category": category, "status": "PUSHED",
                "orig_names": orig_names, "created": created_records,
            }
            results.append(record)
            if persist_fn:
                persist_fn(record)

        return {"status": run_status, "batches": results}

    def rollback(self):
        if not self.created_objects:
            logger.info("No objects to roll back.")
            return

        logger.info("\n======================================================================")
        logger.error("Initiating transactional rollback...")
        logger.info("======================================================================")
        
        while self.created_objects:
            path, name = self.created_objects.pop()
            if self.dry_run:
                logger.info(f"[DRY-RUN] [ROLLBACK] Deleted object: {name}")
                continue

            url = f"{self.base_url}{path}"
            try:
                response = requests.delete(url, headers=self.headers, verify=self.verify, timeout=10)
                if response.status_code in [200, 204]:
                    logger.info(f"[ROLLBACK] Successfully deleted: {name}")
                else:
                    logger.error(f"[ROLLBACK] Failed to delete: {name} ({response.status_code} - {response.text})")
            except Exception as e:
                logger.error(f"[ROLLBACK] Error deleting: {name} ({e})")
        logger.info("Rollback sequence completed.")

    def trigger_deployment(self):
        if self.dry_run:
            logger.info("[DRY-RUN] Simulating policy deployment commit...")
            return

        domain = self.domain_uuid
        url_devices = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deployabledevices"
        try:
            res = requests.get(url_devices, headers=self.headers, verify=self.verify, timeout=15)
            res.raise_for_status()
            devices = res.json().get("items", [])
            if not devices:
                logger.info("No pending changes to deploy.")
                return
            
            device_uuids = [d.get("id") or d.get("uuid") for d in devices]
            logger.info(f"Pending changes detected on {len(device_uuids)} devices. Committing changes...")
            
            url_deploy = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/deployment/deploymentrequests"
            payload = {
                "type": "DeploymentRequest",
                "version": str(int(time.time())),
                "deviceList": device_uuids,
                "forceDeploy": True
            }
            
            deploy_res = requests.post(url_deploy, headers=self.headers, json=payload, verify=self.verify, timeout=15)
            if deploy_res.status_code not in [200, 201, 202]:
                logger.error(f"Failed to trigger deployment: {deploy_res.text}")
                return
                
            task_info = deploy_res.json()
            task_uuid = task_info.get("metadata", {}).get("task", {}).get("id") or task_info.get("metadata", {}).get("task", {}).get("uuid")
            if not task_uuid:
                logger.info("Deployment triggered but could not retrieve task UUID.")
                return
                
            logger.info(f"Deployment task triggered. Task UUID: {task_uuid}. Polling status...")
            
            url_task = f"{self.base_url}/api/fmc_platform/v1/tasks/{task_uuid}"
            while True:
                time.sleep(10)
                task_res = requests.get(url_task, headers=self.headers, verify=self.verify, timeout=15)
                if task_res.status_code == 200:
                    status_info = task_res.json()
                    status = status_info.get("status")
                    progress = status_info.get("progress", 0)
                    logger.info(f"Deployment Progress: {progress}% (Status: {status})")
                    
                    if status == "SUCCEEDED":
                        logger.info("Policy deployment completed successfully on FTD sensors!")
                        break
                    elif status in ["FAILED", "REJECTED"]:
                        logger.error(f"Deployment failed! Details: {status_info.get('message')}")
                        break
                else:
                    logger.warning(f"Could not retrieve task status ({task_res.status_code})")
        except Exception as e:
            logger.error(f"Error during deployment orchestration: {e}")

    def lock_policy(self, policy_id, policy_type="AccessPolicy"):
        """Acquire an exclusive lock on an FMC policy to prevent concurrent edits.

        Uses the FMC policylocks API:
        POST /api/fmc_config/v1/domain/{domainUUID}/policy/operational/policylocks

        Returns True if the lock was acquired (or dry-run), False otherwise.
        """
        if self.dry_run:
            logger.info(f"[DRY-RUN] Simulating policy lock on {policy_type} {policy_id}")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/policy/operational/policylocks"
        payload = {
            "policies": [
                {
                    "lock": "true",
                    "policy": {
                        "id": policy_id,
                        "type": policy_type
                    }
                }
            ]
        }

        try:
            self._refresh_token_if_needed()
            response = self._request_with_retry(requests.post, url, json=payload, timeout=15)
            if response.status_code in [200, 201]:
                res_data = response.json()
                policies = res_data.get("policies", [])
                for p in policies:
                    status = p.get("status", "")
                    locked_by = p.get("metadata", {}).get("lockedByUser", {}).get("name", "unknown")
                    if status == "LOCKED":
                        logger.info(f"Policy lock acquired on {policy_type} {policy_id} by '{locked_by}'")
                        return True
                    else:
                        logger.warning(f"Policy lock response status: {status} (locked by: {locked_by})")
                        return False
                # If policies list is empty but status was 200, treat as success
                logger.info(f"Policy lock request accepted for {policy_type} {policy_id}")
                return True
            elif response.status_code == 409:
                # 409 Conflict = already locked by another user
                logger.error(f"Policy {policy_id} is already locked by another user. "
                           f"Cannot acquire lock. Response: {response.text}")
                return False
            else:
                logger.error(f"Failed to lock policy {policy_id}: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            logger.error(f"Error acquiring policy lock on {policy_id}: {e}")
            return False

    def unlock_policy(self, policy_id, policy_type="AccessPolicy"):
        """Release an exclusive lock on an FMC policy.

        Uses the FMC policylocks API with lock=false.
        Returns True if unlocked successfully (or dry-run), False otherwise.
        Always logs but never raises — safe to call in finally blocks.
        """
        if self.dry_run:
            logger.info(f"[DRY-RUN] Simulating policy unlock on {policy_type} {policy_id}")
            return True

        domain = self.domain_uuid
        url = f"{self.base_url}/api/fmc_config/v1/domain/{domain}/policy/operational/policylocks"
        payload = {
            "policies": [
                {
                    "lock": "false",
                    "policy": {
                        "id": policy_id,
                        "type": policy_type
                    }
                }
            ]
        }

        try:
            self._refresh_token_if_needed()
            response = self._request_with_retry(requests.post, url, json=payload, timeout=15)
            if response.status_code in [200, 201]:
                logger.info(f"Policy lock released on {policy_type} {policy_id}")
                return True
            else:
                logger.warning(f"Failed to unlock policy {policy_id}: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            logger.warning(f"Error releasing policy lock on {policy_id}: {e}")
            return False



# =================================================================================================
# Module-level helpers shared by every step*.py script (resumable state, interactive setup,
# progress-file plumbing). All STANDALONE additions -- nothing here exists in replicate_config.py.
# =================================================================================================

def state_path_for(script_name, source_path, output_dir="output"):
    """Every step script gets its own resumable state file, namespaced by BOTH the script name
    and the source config file -- so step1 and step5 never share state, and running the same
    script against two different ASA config files never mixes up their progress. Deliberately
    does NOT include the FMC host in the filename (unlike migrate_apply.py's plan-based naming) --
    the value+fingerprint check in resolve_existing_by_fingerprint() is what keeps a run against
    the wrong FMC safe, not the state filename; see fmc_toolkit.py's connect_interactive(), which
    always asks for and displays the target FMC host before anything is sent.
    """
    base = os.path.splitext(os.path.basename(source_path))[0]
    base = re.sub(r'[^A-Za-z0-9_\-]+', '_', base)
    return os.path.join(output_dir, f"standalone_state_{script_name}_{base}.json")


def load_state(state_path):
    """Load a previous run's resumable state for this exact (script, source file) pair, if any.
    A corrupt/unparseable state file is reported and a fresh state is started rather than crashing
    the whole script -- the old file is left on disk untouched in case it needs inspecting.
    """
    if os.path.isfile(state_path):
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except json.JSONDecodeError as e:
            print(f"\n  WARNING: could not parse existing state file {state_path} ({e}) -- "
                  f"starting fresh. The old file is left on disk untouched.")
    return {"schema_version": 1, "batches": {}}


def save_state(state_path, state):
    """Atomic write (temp file + rename) so a crash mid-write can never leave a half-written,
    unparseable state file behind -- same pattern migrate_apply.py already uses.
    """
    out_dir = os.path.dirname(state_path) or "."
    os.makedirs(out_dir, exist_ok=True)
    tmp_path = state_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp_path, state_path)


def make_persist_fn(state_path, state):
    """Returns a callable(record) that merges one batch's outcome into `state` and immediately
    saves it -- passed as post_objects_bulk()'s persist_fn so every batch is durable the instant
    it's attempted, not just at the end of the run.
    """
    def _persist(record):
        state.setdefault("batches", {})[str(record["batch_index"])] = record
        save_state(state_path, state)
    return _persist


def ask(prompt, default=None):
    suffix = f" [{default}]" if default else ""
    try:
        val = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        val = ""
    return val or default


def ask_yes_no(prompt, default_no=True):
    hint = "y/N" if default_no else "Y/n"
    try:
        val = input(f"{prompt} ({hint}): ").strip().lower()
    except EOFError:
        val = ""
    if not val:
        return not default_no
    return val in ("y", "yes")


def ask_int(prompt, default, minimum, maximum):
    """Prompt for an integer, re-asking on anything invalid or out of [minimum, maximum].
    Empty input (just pressing Enter) accepts default. EOF (non-interactive stdin) also falls
    back to default rather than hanging, same fallback behavior as ask()/ask_yes_no().
    """
    while True:
        try:
            raw = input(f"{prompt} [{minimum}-{maximum}, default {default}]: ").strip()
        except EOFError:
            return default
        if not raw:
            return default
        try:
            val = int(raw)
        except ValueError:
            print(f"  Please enter a whole number between {minimum} and {maximum}.")
            continue
        if not (minimum <= val <= maximum):
            print(f"  Must be between {minimum} and {maximum}.")
            continue
        return val


def step_header(n, title):
    print("\n" + "=" * 70)
    print(f"STEP {n}: {title}")
    print("=" * 70)


def connect_interactive(purpose="This run WILL write changes to the FMC once you approve each batch.",
                         ask_batch_size=True):
    """Prompt for FMC host/username/password (getpass, hidden, never a flag or env var -- see
    fmc_toolkit.py's credential-handling design) and return an authenticated FMCToolkit. Every
    step script uses this exact same connection flow, so the operator experience is identical
    across all of them.

    ask_batch_size=False skips the batch-size prompt for read-only callers (step7_validate_migration.py)
    that never push anything, so it never asks a question with no effect on that run.
    """
    step_header(2, "Connect to the target FMC")
    print(f"  {purpose}")
    fmc_host = ask("FMC hostname or IP address")
    fmc_user = ask("FMC username")
    fmc_pass = getpass.getpass("FMC password (hidden as you type): ")
    insecure = ask_yes_no("Does this FMC use a self-signed certificate? (lab FMCs usually do)", default_no=False)
    batch_size = MAX_BATCH_SIZE
    if ask_batch_size:
        batch_size = ask_int(
            "Batch size (objects/groups/NAT rules per API call, still approved individually "
            "before each send)", default=MAX_BATCH_SIZE, minimum=1, maximum=MAX_BATCH_SIZE_CEILING)

    toolkit = FMCToolkit(host=fmc_host, username=fmc_user, password=fmc_pass,
                          dry_run=False, verify=(not insecure), confirm_batches=True,
                          batch_size=batch_size)
    try:
        authed = toolkit.authenticate()
    except Exception as e:
        print(f"\nCould not reach or authenticate to that FMC: {e}")
        sys.exit(1)
    if not authed:
        print("\nAuthentication failed. Double-check the hostname, username, and password and try again.")
        sys.exit(1)
    print(f"Connected. (Domain UUID: {toolkit.domain_uuid})")
    try:
        toolkit.fmc_version = toolkit.get_fmc_version()
    except Exception:
        pass
    return toolkit, fmc_host


def load_source(source_path):
    """Parse an ASA source file (a full running-config OR one of extract_vpn_config.py's per-peer
    extracts -- both are plain ASA syntax, see docs/standalone_migration_scripts_plan.md #3) with
    the existing, untouched CiscoConfigParser. Every step script calls this itself; nothing is
    cached or shared between scripts, so each one is fully independent and safe to run alone.
    """
    sys.path.insert(0, os.path.dirname(__file__))
    from parse_cisco_config import CiscoConfigParser
    if not os.path.isfile(source_path):
        print(f"\nSource file not found: {source_path}")
        sys.exit(1)
    with open(source_path, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    return CiscoConfigParser(text).parse()


def print_run_summary(toolkit, category_names):
    """STANDALONE FIX: the original version of this only counted CREATED/SKIPPED/FAILED/
    NOT_ATTEMPTED -- it silently dropped REJECTED (an operator declining a batch before it was
    sent, see post_objects_bulk()) and RENAMED_DUE_TO_CONFLICT (classify_objects()/
    classify_groups() bucket 2 -- a same-name-different-value conflict) from the on-screen
    summary entirely, even though both are exactly the kind of thing this toolkit's validation
    philosophy says must never go silent. Every status that ever lands in toolkit.log_summary is
    now accounted for in the printed line.
    """
    print("\n" + "-" * 70)
    print("Summary")
    print("-" * 70)
    any_activity = False
    for cat in category_names:
        items = toolkit.log_summary.get(cat, [])
        created = sum(1 for x in items if x["status"] == "CREATED")
        skipped = sum(1 for x in items if x["status"] == "SKIPPED")
        renamed = sum(1 for x in items if x["status"] == "RENAMED_DUE_TO_CONFLICT")
        blocked = sum(1 for x in items if x["status"] == "BLOCKED_MISSING_MEMBER")
        failed = sum(1 for x in items if x["status"] == "FAILED")
        rejected = sum(1 for x in items if x["status"] == "REJECTED")
        not_attempted = sum(1 for x in items if x["status"] == "NOT_ATTEMPTED")
        if created or skipped or renamed or blocked or failed or rejected or not_attempted:
            any_activity = True
            line = (f"  {cat}: {created} created, {skipped} already existed (skipped), "
                    f"{failed} failed")
            if renamed:
                line += f", {renamed} renamed due to a name conflict (review these)"
            if blocked:
                line += f", {blocked} blocked -- missing member(s) (review these)"
            if rejected:
                line += f", {rejected} declined by operator"
            if not_attempted:
                line += f", {not_attempted} not sent (stopped early)"
            print(line)
    if not any_activity:
        print("  Nothing to do -- every item in this category already exists on the FMC, or "
              "none were found in the source file.")
    return any_activity
