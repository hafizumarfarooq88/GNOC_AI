"""Sanitize fixture files (JSON and text) to remove secrets, public IPs, and proprietary names.

Rules:
- IPv4 addresses mapped consistently into 198.51.100.0/24 or 10.0.0.0/8 (preserving masks and wildcards).
- Hostnames and FQDNs mapped to host-N.example.com.
- Object/rule/policy/zone names mapped to stable NAME_<6 hex of sha256> (preserving Cisco built-ins).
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

SECRET_ALLOW = re.compile(
    r"(?i)(example|changeme|placeholder|dummy|fake|test|qa|ci|redacted|unused|"
    r"s3cr3t|['\"]password['\"]|\*\*\*|<.*>|:\s*'[a-z_]+'$)"
)

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")


class SanitizationRefusalError(Exception):
    """Raised when sanitization refuses to accept or write output due to leak detection."""


class Sanitizer:
    """Deterministic and idempotent fixture sanitizer."""

    def __init__(self, salt: str = "gai_sanitizer") -> None:
        self.salt = salt
        self.ip_map: dict[str, str] = {}
        self.uuid_map: dict[str, str] = {}
        self.hostname_map: dict[str, str] = {}
        self.name_map: dict[str, str] = {}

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

    def map_ipv4(self, raw_ip: str) -> str:
        if raw_ip in PRESERVED_IPS:
            return raw_ip

        if raw_ip in self.ip_map:
            return self.ip_map[raw_ip]

        if raw_ip.startswith(("198.51.100.", "192.0.2.", "203.0.113.", "10.254.")):
            self.ip_map[raw_ip] = raw_ip
            return raw_ip

        try:
            ip_obj = ipaddress.ip_address(raw_ip)
        except ValueError:
            return raw_ip

        seed = f"{self.salt}:ip:{raw_ip}".encode()
        num = int.from_bytes(hashlib.md5(seed, usedforsecurity=False).digest()[:4], "big")
        octets = [int(p) for p in raw_ip.split(".")]
        last_octet = octets[3]

        if ip_obj.is_private:
            o3 = (num >> 8) % 254 + 1
            mapped = f"10.254.{o3}.{last_octet}"
        else:
            mapped = f"198.51.100.{last_octet if 1 <= last_octet <= 254 else (num % 240) + 10}"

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

    def sanitize_text(self, text: str) -> str:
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

            m_host = re.match(r"(?i)^(hostname\s+)(\S+)", line)
            if m_host:
                new_h = self.map_hostname(m_host.group(2))
                line = f"{m_host.group(1)}{new_h}"

            line = UUID_RE.sub(lambda m: self.map_uuid(m.group(0)), line)
            line = IPV4_RE.sub(lambda m: self.map_ipv4(m.group(0)), line)
            lines.append(line)

        result = "\n".join(lines)
        if text.endswith("\n"):
            result += "\n"
        return result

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

    def verify_safe(self, text: str) -> None:
        """Assert no public IPv4 addresses or unredacted secrets exist in text."""
        for pat in SECRET_PATTERNS:
            for line in text.splitlines():
                m = pat.search(line)
                if m and not SECRET_ALLOW.search(m.group(0)):
                    raise SanitizationRefusalError(
                        f"Refusing output: possible unredacted secret found: {m.group(0)!r}"
                    )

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


def sanitize_content(content: str, is_json: bool | None = None) -> str:
    """Sanitize content string (JSON or plain text) and return sanitized string."""
    sanitizer = Sanitizer()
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
