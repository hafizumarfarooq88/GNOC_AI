"""Typed input safety validators for switch and router changes (SR-10, G-7)."""
from __future__ import annotations

import ipaddress
import re

from gai.netstate.ifnames import InterfaceNameError, normalize_interface_name
from gai.netstate.vlanset import MAX_VLAN_ID, MIN_VLAN_ID

_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
_VLAN_ID_STR_RE = re.compile(r"^[1-9][0-9]{0,3}$")
_VLAN_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_VRF_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.:-]{0,62}[A-Za-z0-9])?$")
# AUDIT-T4-4: '?' opens CLI help over SSH; '$' starts NX-OS CLI variables ($(var)).
_DESC_FORBIDDEN_RE = re.compile(r"[;|!#?$]")


class InputValidationError(ValueError):
    """Raised when an input fails SR-10 or injection-safety validation."""


def _require_printable_ascii(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise InputValidationError(f"{field_name} must be a string, got {type(value).__name__}")
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in value):
        raise InputValidationError(
            f"{field_name} contains control or non-ASCII characters and is refused"
        )
    return value


def validate_device_name(value: str) -> str:
    """Validate a hostname/device reference (no spaces, slashes, '..', or CLI metacharacters)."""
    text = _require_printable_ascii(value, "device")
    if ".." in text:
        raise InputValidationError("device name must not contain '..'")
    if not _DEVICE_NAME_RE.fullmatch(text):
        raise InputValidationError(
            f"device name {text!r} must match [A-Za-z0-9._-] (1..128 chars, alphanumeric ends)"
        )
    return text


def validate_vlan_id(value: int | str) -> int:
    """Validate an IEEE 802.1Q VLAN ID as an integer in 1..4094 (rejects booleans & underscores)."""
    if isinstance(value, bool):
        raise InputValidationError("vlan_id must be an integer in 1..4094, not bool")
    if isinstance(value, int):
        if value < MIN_VLAN_ID or value > MAX_VLAN_ID:
            raise InputValidationError(f"vlan_id {value} must be in {MIN_VLAN_ID}..{MAX_VLAN_ID}")
        return value
    if isinstance(value, str):
        _require_printable_ascii(value, "vlan_id")
        if not _VLAN_ID_STR_RE.fullmatch(value):
            raise InputValidationError(
                f"vlan_id {value!r} must be an integer in {MIN_VLAN_ID}..{MAX_VLAN_ID}"
            )
        parsed = int(value)
        if parsed < MIN_VLAN_ID or parsed > MAX_VLAN_ID:
            raise InputValidationError(f"vlan_id {parsed} must be in {MIN_VLAN_ID}..{MAX_VLAN_ID}")
        return parsed
    raise InputValidationError(f"vlan_id must be an integer in {MIN_VLAN_ID}..{MAX_VLAN_ID}")


def validate_vlan_name(value: str) -> str:
    """Validate a VLAN name per SR-10: `[A-Za-z0-9_-]{1,32}`."""
    text = _require_printable_ascii(value, "vlan_name")
    if not _VLAN_NAME_RE.fullmatch(text):
        raise InputValidationError(
            f"vlan_name {text!r} must match [A-Za-z0-9_-]{{1,32}}"
        )
    return text


def validate_description(value: str) -> str:
    """Validate a CLI description per SR-10: printable ASCII <= 80 chars without ; | ! #."""
    text = _require_printable_ascii(value, "description").strip(" ")
    if not text:
        raise InputValidationError("description cannot be blank")
    if len(text) > 80:
        raise InputValidationError("description must be at most 80 characters")
    if _DESC_FORBIDDEN_RE.search(text):
        raise InputValidationError("description cannot contain ';', '|', '!', or '#'")
    return text


def validate_interface_name(value: str) -> str:
    """Validate and normalise an interface name via `gai.netstate.ifnames`."""
    try:
        return normalize_interface_name(value)
    except InterfaceNameError as exc:
        raise InputValidationError(str(exc)) from exc


def validate_vrf_name(value: str) -> str:
    """Validate a VRF name (no spaces, ';', '|', newlines, '..', or control chars)."""
    text = _require_printable_ascii(value, "vrf")
    if ".." in text:
        raise InputValidationError("vrf name must not contain '..'")
    if not _VRF_NAME_RE.fullmatch(text):
        raise InputValidationError(
            f"vrf name {text!r} must match [A-Za-z0-9_.:-] (1..64 chars, alphanumeric ends)"
        )
    return text


def validate_prefix(value: str) -> str:
    """Validate a CIDR network prefix via `ipaddress.ip_network(..., strict=True)`."""
    text = _require_printable_ascii(value, "prefix")
    if "/" not in text or "%" in text or " " in text:
        raise InputValidationError(
            f"prefix {text!r} must be a strict CIDR network without spaces or zone IDs"
        )
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise InputValidationError(f"invalid CIDR prefix {text!r}: {exc}") from exc
    return str(net)


def validate_next_hop(value: str) -> str:
    """Validate a static-route next-hop IP address via `ipaddress.ip_address`."""
    text = _require_printable_ascii(value, "next_hop")
    if "%" in text or " " in text:
        raise InputValidationError(f"next_hop {text!r} must be a plain IP address without spaces or zone IDs")
    try:
        addr = ipaddress.ip_address(text)
    except ValueError as exc:
        raise InputValidationError(f"invalid next_hop IP {text!r}: {exc}") from exc
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        raise InputValidationError(
            f"next_hop {text!r} cannot be unspecified, multicast, or loopback"
        )
    return str(addr)


def validate_reason(value: str) -> str:
    """Validate a non-blank audit/override reason without control chars or newlines."""
    text = _require_printable_ascii(value, "reason").strip(" ")
    if not text:
        raise InputValidationError("reason cannot be blank")
    if len(text) > 500:
        raise InputValidationError("reason must be at most 500 characters")
    return text
