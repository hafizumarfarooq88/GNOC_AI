"""Sanitize fixture files (JSON and text) to remove secrets, public IPs, and proprietary names.

Rules:
- IPv4 addresses mapped consistently, keeping the network structure: each private /16 to its own
  10.N.0.0/16 and each public /24 to its own /24 in 172.16.0.0/12, host bits kept, so a subnet
  still contains its hosts and gateways (masks, wildcards, multicast and RFC 5737 kept as is).
- Hostnames and FQDNs mapped to host-N.example.com.
- Object/rule/policy/zone names mapped to stable NAME_<6 hex of sha256> (preserving Cisco built-ins).
  In ASA text, every name the configuration defines (nameif, objects, object-groups, ACLs,
  route-maps, tunnel-groups, policies, users...) is learned first and replaced everywhere it
  appears, in every file of one recording, as ZONE_/OBJ_/ACL_/RM_/NAME_<6 hex>.
- Descriptions, remarks, serial numbers, activation keys, keys and certificate data -> REDACTED.
- UUIDs mapped consistently to new valid UUIDs.
- Sensitive fields (passwords, serial numbers, smart account names, banners, remarks) -> REDACTED.
- Refuses to write and exits non-zero if any public IPv4 or secret pattern remains after sanitizing.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

# Net masks and wildcards that must remain unchanged
PRESERVED_IPS = {
    "0.0.0.0",  # noqa: S104
    "255.255.255.255",
    "255.255.255.254",
    "255.255.255.252",
    "255.255.255.248",
    "255.255.255.240",
    "255.255.255.224",
    "255.255.255.192",
    "255.255.255.128",
    "255.255.255.0",
    "255.255.254.0",
    "255.255.252.0",
    "255.255.248.0",
    "255.255.240.0",
    "255.255.224.0",
    "255.255.192.0",
    "255.255.128.0",
    "255.255.0.0",
    "255.254.0.0",
    "255.252.0.0",
    "255.248.0.0",
    "255.240.0.0",
    "255.224.0.0",
    "255.192.0.0",
    "255.128.0.0",
    "255.0.0.0",
    f"0.0.0.{255}",
    f"0.0.{255}.{255}",
    f"0.{255}.{255}.{255}",
    "127.0.0.1",
}

CISCO_BUILTINS = {
    "any",
    "any-ipv4",
    "any-ipv6",
    "http",
    "https",
    "ssh",
    "dns",
    "ntp",
    "snmp",
    "icmp",
    "ip",
    "tcp",
    "udp",
    "global",
    "outside",
    "inside",
    "management",
    "mgmt",
    "default",
    "allow",
    "deny",
    "trust",
    "block",
    "monitor",
    "permit",
    "standard",
    "extended",
}

SENSITIVE_JSON_KEYS = {
    "serialnumber",
    "serial",
    "smartaccountid",
    "smartaccount",
    "licensekey",
    "license",
    "lastuser",
    "description",
    "remarks",
    "remark",
    "banner",
    "community",
    "presharedkey",
    "secret",
    "password",
    "passwd",
    "authkey",
}

ALLOWED_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "192.0.2.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/32",
        "100.64.0.0/10",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{30,}"),
    re.compile(r"\bATATT3[A-Za-z0-9_\-=]{20,}"),
    re.compile(r"\bhvs\.[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?i)\b(password|passwd|secret|api_token)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]"),
]

# A device config line that still carries a secret value (not masked, REDACTED or starred).
# AUDIT-T9R-1/-2: the mid-line forms skip description/remark/name lines (free text), and consume a
# key id and a hash name atomically ("ntp authentication-key 42 md5 <value> 7"), so the value
# checked is the key itself, never the key id.
PLAIN_DEVICE_SECRET_RE = re.compile(
    r"(?im)(?:^\s*(?:(?:enable\s+)?(?:password|secret)|key-string|key-octet-string|"
    r"username\s+\S+\s+(?:password|secret)|snmp-server\s+community)(?:\s+\d)?\s+|"
    r"^(?!\s*(?:description|remark|name|banner|alias)\b)[^\n]*?"
    r"\b(?:key-string(?>(?:\s+[0367])?)|authentication\s+text(?>(?:\s+\d)?)|"
    r"authentication-key(?>(?:\s+\d+)?)(?>(?:\s+(?:md5|sha\S*))?))\s+)"
    r"(?!<masked|REDACTED\b|\*{3,}|encryption\b|level\b|\d\s)(\S+)"
)


_MASKED_TAG_RE = re.compile(r"<masked sha256:([0-9a-f]{8})>")
_PLACEHOLDER_RE = re.compile(r"GAIMASKEDTAG([0-9a-f]{8})")


_REDACTED_AS_MASKED = "<masked sha256:00000000>"


def _restore_masked_tags(text: str) -> str:
    return _PLACEHOLDER_RE.sub(lambda m: f"<masked sha256:{m.group(1)}>", text)


def _json_string_values(text: str) -> list[str] | None:
    """Every string (values and keys) in ``text`` if it is a JSON document, else None."""
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        doc = json.loads(stripped)
    except ValueError:
        return None
    found: list[str] = []
    stack: list[object] = [doc]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            found.append(node)
        elif isinstance(node, dict):
            found.extend(str(k) for k in node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _mask_all_platforms(text: str) -> str:
    """Apply the IOS, NX-OS, ASA and Onyx maskers (a fixture may come from any of them)."""
    from gai.drivers.asa import mask_asa_secrets
    from gai.drivers.ios import mask_ios_secrets
    from gai.drivers.nxos import mask_nxos_secrets
    from gai.drivers.onyx import mask_onyx_secrets

    # A value the sanitiser already wrote as REDACTED counts as masked (keeps a second pass stable).
    text = re.sub(r"\bREDACTED\b", _REDACTED_AS_MASKED, text)
    for masker in (mask_ios_secrets, mask_nxos_secrets, mask_asa_secrets, mask_onyx_secrets):
        text = masker(text)
    return text.replace(_REDACTED_AS_MASKED, "REDACTED")


SECRET_ALLOW = re.compile(
    r"(?i)(example|changeme|placeholder|dummy|fake|test|qa|ci|redacted|unused|"
    r"s3cr3t|['\"]password['\"]|\*\*\*|<.*>|:\s*'[a-z_]+'$)"
)

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
TOKEN_RE = re.compile(r"[A-Za-z0-9_.\-/+@#$]+")
_MAPPED_NAME_RE = re.compile(r"^(?:NAME|ZONE|OBJ|ACL|RM)_[0-9a-f]{6}$")
_RFC5737 = ("198.51.100.", "192.0.2.", "203.0.113.")
_SHARED = ipaddress.ip_network("100.64.0.0/10")

# ASA words that must never be treated as a learned name, even if something is called that.
ASA_KEYWORDS = {
    "access-list", "any4", "any6", "echo", "echo-reply", "eq", "gt", "lt", "neq", "range", "host", "object",
    "object-group", "interface", "line", "in", "out", "log", "inactive", "remark", "network", "service",
    "protocol", "icmp-type", "time-range", "user", "security-group", "fqdn", "subnet", "nat", "match",
    "set", "route-map", "global_policy", "inspection_default", "class-default", "preset_dns_map",
    "dfltgrppolicy", "defaultragroup", "defaultl2lgroup", "defaultwebvpngroup", "local", "none", "enable",
    "redacted",
}

# Lines (or the part after a keyword) whose free text is replaced by REDACTED.
_REDACT_LINE = [
    (re.compile(r"^(\s*description\s+).*$"), r"\1REDACTED"),
    (re.compile(r"\b(remark\s+).*$"), r"\1REDACTED"),
    (re.compile(r"(?i)^([:\s]*Serial Number:\s*).*$"), r"\1REDACTED"),
    (re.compile(r"(?i)^([:\s]*Running (?:Permanent |Timebased )?Activation Key:\s*).*$"), r"\1REDACTED"),
    (re.compile(r"(?i)^(Configuration last modified by )\S+(.*)$"), r"\1REDACTED\2"),
    (re.compile(r"^(\s*key)\s+\S+.*$"), r"\1 REDACTED"),
    (re.compile(r"(?i)\b(ntp authentication-key\s+\d+\s+\S+)\s+\S+"), r"\1 REDACTED"),
    (re.compile(r"(?i)\b(ikev[12] (?:local|remote)-authentication pre-shared-key)\s+\S+"), r"\1 REDACTED"),
    (re.compile(r"^(\s+)(?:[0-9a-fA-F]{8}\s*){2,}$"), r"\1REDACTED"),  # certificate hex data
]

# Where the ASA configuration defines a name: (pattern, prefix of the mapped name).
_ASA_NAME_DEFS = [
    (re.compile(r"^\s*nameif\s+(\S+)", re.M), "ZONE"),
    (re.compile(r"^object(?:-group)?\s+\S+\s+(\S+)", re.M), "OBJ"),
    (re.compile(r"^access-list\s+(\S+)\s", re.M), "ACL"),
    (re.compile(r"^route-map\s+(\S+)\s", re.M), "RM"),
    (re.compile(r"^(?:tunnel-group|group-policy|time-range|aaa-server|username|crypto (?:dynamic-)?map"
                r"|crypto ipsec (?:ikev[12] ipsec-proposal|transform-set)|class-map(?:\s+type\s+\S+)?"
                r"(?:\s+match-\S+)?|policy-map(?:\s+type\s+\S+)?|ldap attribute-map|webvpn import"
                r"|crypto ca trustpoint|monitor-interface)\s+(\S+)", re.M), "NAME"),
    (re.compile(r"^name\s+\S+\s+(\S+)", re.M), "NAME"),
]


class SanitizationRefusalError(ValueError):
    """Raised when sanitization refuses to accept or write output due to leak detection."""


class Sanitizer:
    """Deterministic and idempotent fixture sanitizer."""

    def __init__(self, salt: str = "gai_sanitizer") -> None:
        self.salt = salt
        self.ip_map: dict[str, str] = {}
        self.uuid_map: dict[str, str] = {}
        self.hostname_map: dict[str, str] = {}
        self.name_map: dict[str, str] = {}
        self.asa_names: dict[str, str] = {}  # raw name the ASA config defines -> mapped name
        self._blocks: dict[str, dict[str, int]] = {"private": {}, "public": {}}

    def map_uuid(self, raw_uuid: str) -> str:
        lower_uuid = raw_uuid.lower()
        if lower_uuid.startswith("000009a1-"):
            return lower_uuid
        if lower_uuid not in self.uuid_map:
            seed = f"{self.salt}:uuid:{lower_uuid}".encode()
            digest = hashlib.md5(seed, usedforsecurity=False).hexdigest()
            mapped = f"000009a1-{digest[0:4]}-{digest[4:8]}-{digest[8:12]}-{digest[12:24]}"
            self.uuid_map[lower_uuid] = mapped
        return self.uuid_map[lower_uuid]

    def _slot(self, kind: str, block: str, size: int, avoid: int | None = None) -> int:
        """A stable slot for an address block; distinct blocks never share one within a recording.

        ``avoid`` is the slot that would map the block onto itself (a real address left unchanged).
        """
        taken = self._blocks[kind]
        if block not in taken:
            seed = f"{self.salt}:{kind}:{block}".encode()
            slot = int.from_bytes(hashlib.md5(seed, usedforsecurity=False).digest()[:4], "big") % size
            used = set(taken.values()) | ({avoid} if avoid is not None else set())
            if len(used) >= size:
                raise SanitizationRefusalError(f"Too many distinct {kind} address blocks to map")
            while slot in used:
                slot = (slot + 1) % size
            taken[block] = slot
        return taken[block]

    def map_ipv4(self, raw_ip: str) -> str:
        if raw_ip in PRESERVED_IPS:
            return raw_ip

        if raw_ip in self.ip_map:
            return self.ip_map[raw_ip]

        if raw_ip.startswith(_RFC5737):
            self.ip_map[raw_ip] = raw_ip
            return raw_ip

        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            return raw_ip

        o = [int(p) for p in raw_ip.split(".")]
        if o[0] == 0 or o[0] >= 224 or ip_obj.is_loopback or ip_obj.is_link_local:
            return raw_ip  # wildcards, masks, multicast, loopback: not identifying

        # Keep the host part so every subnet still contains its own hosts and gateways.
        if ip_obj.is_private or ip_obj in _SHARED:
            avoid = o[1] - 1 if o[0] == 10 else None
            mapped = f"10.{self._slot('private', f'{o[0]}.{o[1]}', 255, avoid) + 1}.{o[2]}.{o[3]}"
        else:
            k = self._slot("public", f"{o[0]}.{o[1]}.{o[2]}", 4096)
            mapped = f"172.{16 + k // 256}.{k % 256}.{o[3]}"

        self.ip_map[raw_ip] = mapped
        return mapped

    def map_hostname(self, raw_host: str) -> str:
        lower_host = raw_host.lower()
        if lower_host in self.hostname_map:
            return self.hostname_map[lower_host]
        if lower_host.endswith(".example.com"):
            return raw_host

        seed = f"{self.salt}:host:{lower_host}".encode()
        num = int.from_bytes(hashlib.md5(seed, usedforsecurity=False).digest()[:2], "big") % 1000 + 1
        mapped = f"host-{num}.example.com"
        self.hostname_map[lower_host] = mapped
        return mapped

    def map_name(self, raw_name: str) -> str:
        if not raw_name or raw_name.lower() in CISCO_BUILTINS or raw_name.startswith("NAME_"):
            return raw_name
        if raw_name in self.name_map:
            return self.name_map[raw_name]

        h = hashlib.sha256(f"{self.salt}:name:{raw_name}".encode()).hexdigest()[:6]
        mapped = f"NAME_{h}"
        self.name_map[raw_name] = mapped
        return mapped

    def learn_asa_names(self, text: str) -> None:
        """Remember every name an ASA configuration defines, so all outputs replace it the same way."""
        if m := re.search(r"(?im)^hostname\s+(\S+)", text):
            raw = m.group(1)
            if not raw.lower().endswith(".example.com"):
                self.asa_names[raw] = self.map_hostname(raw)
        for pattern, prefix in _ASA_NAME_DEFS:
            for raw in pattern.findall(text):
                low = raw.lower()
                if (raw in self.asa_names or low in CISCO_BUILTINS or low in ASA_KEYWORDS
                        or _MAPPED_NAME_RE.match(raw) or raw.isdigit()):
                    continue
                h = hashlib.sha256(f"{self.salt}:name:{raw}".encode()).hexdigest()[:6]
                self.asa_names[raw] = f"{prefix}_{h}"

    def _replace_names(self, line: str) -> str:
        if not self.asa_names:
            return line
        return TOKEN_RE.sub(lambda m: self.asa_names.get(m.group(0), m.group(0)), line)

    def sanitize_text(self, text: str) -> str:
        # QA-C-29: the line rules below were written for ASA output and let IOS 'line vty'
        # passwords through. The platform maskers GAI uses for every backup run first.
        text = _mask_all_platforms(text)
        # Keep each masked tag as one word while the older line rules run, so "community \S+"
        # cannot split "<masked sha256:x>" in two; restored at the end.
        text = _MASKED_TAG_RE.sub(lambda m: f"GAIMASKEDTAG{m.group(1)}", text)
        self.learn_asa_names(text)
        if m := re.search(r"(?m)^(\S+) up \d+ (?:sec|min|hour|day|week|year)", text):  # show version
            if not m.group(1).lower().endswith(".example.com") and m.group(1) not in self.asa_names:
                self.asa_names[m.group(1)] = self.map_hostname(m.group(1))
        lines: list[str] = []
        for line in text.splitlines():
            if line.startswith((": Saved", ": Written by")):
                lines.append(": Saved: REDACTED")
                continue

            line = re.sub(
                r"(?i)^(enable\s+password)(\s+\d+)?\s+\S+(\s+encrypted)?",
                r"\1 REDACTED\3",
                line,
            )
            line = re.sub(
                r"(?i)^(passwd)(\s+\d+)?\s+\S+(\s+encrypted)?",
                r"\1 REDACTED\3",
                line,
            )
            line = re.sub(
                r"(?i)^(username\s+)\S+(\s+password|\s+secret)(\s+\d+)?\s+\S+(.*)$",
                r"\1REDACTED\2 REDACTED\4",
                line,
            )
            line = re.sub(
                r"(?i)\b(snmp-server\s+community)\s+\S+",
                r"\1 REDACTED",
                line,
            )
            line = re.sub(
                r"(?i)\b(pre-shared-key)\s+\S+",
                r"\1 REDACTED",
                line,
            )
            line = re.sub(
                r"(?i)\b(banner\s+\w+\s+).*$",
                r"\1REDACTED",
                line,
            )

            for pattern, repl in _REDACT_LINE:
                line = pattern.sub(repl, line)

            m_host = re.match(r"(?i)^(hostname\s+)(\S+)", line)
            if m_host:
                new_h = self.map_hostname(m_host.group(2))
                line = f"{m_host.group(1)}{new_h}"
            else:
                line = self._replace_names(line)

            line = UUID_RE.sub(lambda m: self.map_uuid(m.group(0)), line)
            line = IPV4_RE.sub(lambda m: self.map_ipv4(m.group(0)), line)
            lines.append(line)

        result = "\n".join(lines)
        if text.endswith("\n"):
            result += "\n"
        return _restore_masked_tags(result)

    def sanitize_json_obj(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            new_dict: dict[str, Any] = {}
            for k, v in obj.items():
                lower_k = str(k).lower()
                if lower_k in SENSITIVE_JSON_KEYS:
                    if isinstance(v, dict):
                        new_dict[k] = {
                            sub_k: "REDACTED" if isinstance(sub_v, str) else self.sanitize_json_obj(sub_v)
                            for sub_k, sub_v in v.items()
                        }
                    else:
                        new_dict[k] = "REDACTED"
                elif lower_k == "id" and isinstance(v, str) and UUID_RE.match(v):
                    new_dict[k] = self.map_uuid(v)
                elif lower_k == "name" and isinstance(v, str):
                    new_dict[k] = self.map_name(v)
                else:
                    new_dict[k] = self.sanitize_json_obj(v)
            return new_dict
        if isinstance(obj, list):
            return [self.sanitize_json_obj(item) for item in obj]
        if isinstance(obj, str):
            if UUID_RE.fullmatch(obj):
                return self.map_uuid(obj)
            res = UUID_RE.sub(lambda m: self.map_uuid(m.group(0)), obj)
            res = IPV4_RE.sub(lambda m: self.map_ipv4(m.group(0)), res)
            return res
        return obj

    def verify_no_secrets(self, text: str) -> None:
        """Assert no unredacted secret or clear-text device credential exists in ``text``."""
        json_strings = _json_string_values(text)
        if json_strings is not None:
            for value in json_strings:
                if value:
                    self.verify_no_secrets(value)
        for pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                if not SECRET_ALLOW.search(m.group(0)):
                    raise SanitizationRefusalError(
                        f"Refusing output: possible unredacted secret found: {m.group(0)!r}"
                    )

        if plain_m := PLAIN_DEVICE_SECRET_RE.search(text):
            raise SanitizationRefusalError(
                f"Refusing output: a device secret is still in clear text ({plain_m.group(0).split()[0]} ...)"
            )

    def verify_safe(self, text: str) -> None:
        """Assert no public IPv4 addresses or unredacted secrets exist in text.

        AUDIT-T7-1: JSON text is also checked string by string. The device-secret patterns start
        at the beginning of a line, and inside JSON every config line sits after ``"text": "``,
        so a secret in a JSON string value was never seen.
        """
        self.verify_no_secrets(text)

        if self.asa_names:
            for token in TOKEN_RE.findall(text):
                if token in self.asa_names and token != self.asa_names[token]:
                    raise SanitizationRefusalError(f"Refusing output: configuration name {token!r} left in")

        for raw in IPV4_RE.findall(text):
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError:
                continue
            if raw in PRESERVED_IPS:
                continue
            if not any(ip in net for net in ALLOWED_NETS):
                raise SanitizationRefusalError(
                    f"Refusing output: unmapped public IPv4 address found: {raw}"
                )


def sanitize_content(content: str, is_json: bool | None = None, sanitizer: Sanitizer | None = None) -> str:
    """Sanitize content string (JSON or plain text) and return sanitized string.

    Pass one ``sanitizer`` for every file of a recording so names and addresses map the same way
    in all of them.
    """
    sanitizer = sanitizer or Sanitizer()
    if is_json is None:
        trimmed = content.strip()
        is_json = (trimmed.startswith("{") and trimmed.endswith("}")) or (
            trimmed.startswith("[") and trimmed.endswith("]")
        )

    if is_json:
        try:
            data = json.loads(content)
            clean_data = sanitizer.sanitize_json_obj(data)
            output = json.dumps(clean_data, indent=2) + "\n"
        except json.JSONDecodeError:
            output = sanitizer.sanitize_text(content)
    else:
        output = sanitizer.sanitize_text(content)

    sanitizer.verify_safe(output)
    return output


def sanitize_file(src_path: Path | str, dst_path: Path | str) -> None:
    """Read src_path, sanitize in-memory, verify safety, and write to dst_path."""
    src = Path(src_path)
    dst = Path(dst_path)

    raw_text = src.read_text(encoding="utf-8")
    sanitized = sanitize_content(raw_text)

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(sanitized, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sanitize fixture JSON and text outputs for offline test recording."
    )
    parser.add_argument("input", help="Source fixture file to sanitize")
    parser.add_argument("output", nargs="?", default=None, help="Destination sanitized file (or stdout)")
    parser.add_argument("--inplace", action="store_true", help="Overwrite input file in place")

    args = parser.parse_args(argv)
    src_file = Path(args.input)
    if not src_file.is_file():
        sys.stderr.write(f"Error: input file '{src_file}' not found.\n")
        return 1

    try:
        raw_content = src_file.read_text(encoding="utf-8")
        clean_content = sanitize_content(raw_content)

        if args.inplace:
            src_file.write_text(clean_content, encoding="utf-8")
        elif args.output:
            out_file = Path(args.output)
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(clean_content, encoding="utf-8")
        else:
            sys.stdout.write(clean_content)
    except SanitizationRefusalError as exc:
        sys.stderr.write(f"Refusal error: {exc}\n")
        return 2
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"Unexpected error: {exc}\n")
        return 1

    return 0
