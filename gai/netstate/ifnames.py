"""Canonical network interface name normalisation across IOS, IOS-XE, NX-OS, and ASA."""
from __future__ import annotations

import re


class InterfaceNameError(ValueError):
    """Raised when an interface name is invalid, unrecognised, or fails safety checks."""


# Alias (lowercased, no trailing spaces) -> (canonical prefix, number-category)
_PREFIX_MAP: dict[str, tuple[str, str]] = {
    "gi": ("GigabitEthernet", "slot"),
    "gig": ("GigabitEthernet", "slot"),
    "gige": ("GigabitEthernet", "slot"),
    "gigabitethernet": ("GigabitEthernet", "slot"),
    "fa": ("FastEthernet", "slot"),
    "fast": ("FastEthernet", "slot"),
    "fasteth": ("FastEthernet", "slot"),
    "fastethernet": ("FastEthernet", "slot"),
    "te": ("TenGigabitEthernet", "slot"),
    "ten": ("TenGigabitEthernet", "slot"),
    "tengig": ("TenGigabitEthernet", "slot"),
    "tengige": ("TenGigabitEthernet", "slot"),
    "tengigabitethernet": ("TenGigabitEthernet", "slot"),
    "tw": ("TwoGigabitEthernet", "slot"),
    "two": ("TwoGigabitEthernet", "slot"),
    "twogig": ("TwoGigabitEthernet", "slot"),
    "twogigabitethernet": ("TwoGigabitEthernet", "slot"),
    "fi": ("FiveGigabitEthernet", "slot"),
    "five": ("FiveGigabitEthernet", "slot"),
    "fivegig": ("FiveGigabitEthernet", "slot"),
    "fivegigabitethernet": ("FiveGigabitEthernet", "slot"),
    "twe": ("TwentyFiveGigE", "slot"),
    "twentyfivegig": ("TwentyFiveGigE", "slot"),
    "twentyfivegige": ("TwentyFiveGigE", "slot"),
    "twentyfivegigabitethernet": ("TwentyFiveGigE", "slot"),
    "fo": ("FortyGigabitEthernet", "slot"),
    "forty": ("FortyGigabitEthernet", "slot"),
    "fortygig": ("FortyGigabitEthernet", "slot"),
    "fortygige": ("FortyGigabitEthernet", "slot"),
    "fortygigabitethernet": ("FortyGigabitEthernet", "slot"),
    "fif": ("FiftyGigE", "slot"),
    "fifty": ("FiftyGigE", "slot"),
    "fiftygig": ("FiftyGigE", "slot"),
    "fiftygige": ("FiftyGigE", "slot"),
    "fiftygigabitethernet": ("FiftyGigE", "slot"),
    "hu": ("HundredGigE", "slot"),
    "hundred": ("HundredGigE", "slot"),
    "hundredgig": ("HundredGigE", "slot"),
    "hundredgige": ("HundredGigE", "slot"),
    "hundredgigabitethernet": ("HundredGigE", "slot"),
    "e": ("Ethernet", "slot"),
    "et": ("Ethernet", "slot"),
    "eth": ("Ethernet", "slot"),
    "ethernet": ("Ethernet", "slot"),
    "po": ("Port-channel", "channel"),
    "port-channel": ("Port-channel", "channel"),
    "portchannel": ("Port-channel", "channel"),
    "vl": ("Vlan", "vlan"),
    "vlan": ("Vlan", "vlan"),
    "lo": ("Loopback", "unit"),
    "loop": ("Loopback", "unit"),
    "loopback": ("Loopback", "unit"),
    "tu": ("Tunnel", "unit"),
    "tun": ("Tunnel", "unit"),
    "tunnel": ("Tunnel", "unit"),
    "ma": ("Management", "slot_or_unit"),
    "management": ("Management", "slot_or_unit"),
    "mgmt": ("mgmt", "slot_or_unit"),
    "nu": ("Null", "unit"),
    "null": ("Null", "unit"),
    "bvi": ("BVI", "unit"),
    # IOS-XE / ISR interface types (AUDIT-T8-18): app-hosting port, Bluetooth management,
    # bridge-domain interface, dialer and serial links.
    "ap": ("AppGigabitEthernet", "slot"),
    "appgigabitethernet": ("AppGigabitEthernet", "slot"),
    "bluetooth": ("Bluetooth", "slot"),
    "bdi": ("BDI", "unit"),
    "di": ("Dialer", "unit"),
    "dialer": ("Dialer", "unit"),
    "se": ("Serial", "slot"),
    "serial": ("Serial", "slot"),
    "ce": ("Cellular", "slot"),
    "cellular": ("Cellular", "slot"),
    "nve": ("nve", "unit"),
}

_RAW_SPLIT_RE = re.compile(r"^([A-Za-z]+(?:-[A-Za-z]+)?)[ ]*([0-9].*)$")
# Optional ":N" channel (channelized serial, Serial0/0/0:0) before a sub-interface number.
_SLOT_NUM_RE = re.compile(r"^[0-9]{1,3}(?:/[0-9]{1,3}){0,3}(?::[0-9]{1,2})?(?:\.[1-9][0-9]{0,3})?$")
_CHANNEL_NUM_RE = re.compile(r"^[1-9][0-9]{0,3}(?:\.[1-9][0-9]{0,3})?$")
_UNIT_NUM_RE = re.compile(r"^[0-9]{1,4}(?:\.[1-9][0-9]{0,3})?$")
_VLAN_NUM_RE = re.compile(r"^[1-9][0-9]{0,3}$")


def normalize_interface_name(raw: str) -> str:
    """Normalise a Cisco interface spelling to one canonical ASCII name.

    Rejects control characters, injection metacharacters, path traversal, extra tokens,
    and out-of-range interface/VLAN numbers.
    """
    if not isinstance(raw, str):
        raise InterfaceNameError(f"Interface name must be a string, got {type(raw).__name__}")
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in raw):
        raise InterfaceNameError("Interface name must contain printable ASCII characters only")

    cleaned = raw.strip(" ")
    if not cleaned:
        raise InterfaceNameError("Interface name cannot be empty")
    if len(cleaned) > 64:
        raise InterfaceNameError("Interface name exceeds 64-character limit")

    match = _RAW_SPLIT_RE.fullmatch(cleaned)
    if not match:
        raise InterfaceNameError(f"Invalid interface name syntax: {cleaned!r}")

    prefix_raw, suffix = match.group(1).lower(), match.group(2)
    spec = _PREFIX_MAP.get(prefix_raw)
    if spec is None:
        raise InterfaceNameError(f"Unrecognised interface type in {cleaned!r}")

    canonical_prefix, kind = spec
    if kind == "slot":
        if not _SLOT_NUM_RE.fullmatch(suffix):
            raise InterfaceNameError(f"Invalid slot/port number in interface {cleaned!r}")
    elif kind == "channel":
        if not _CHANNEL_NUM_RE.fullmatch(suffix):
            raise InterfaceNameError(f"Invalid port-channel number in interface {cleaned!r}")
    elif kind == "vlan":
        if not _VLAN_NUM_RE.fullmatch(suffix) or not (1 <= int(suffix) <= 4094):
            raise InterfaceNameError(f"Invalid VLAN interface ID in {cleaned!r} (must be 1..4094)")
    elif kind == "slot_or_unit":
        if not _SLOT_NUM_RE.fullmatch(suffix):
            raise InterfaceNameError(f"Invalid management interface number in {cleaned!r}")
    else:  # unit
        if not _UNIT_NUM_RE.fullmatch(suffix):
            raise InterfaceNameError(f"Invalid unit number in interface {cleaned!r}")

    # AUDIT-T4-2: gi1/0/01 and gi1/0/1 are the same port.
    suffix = re.sub(r"\d+", lambda m: str(int(m.group(0))), suffix)
    return f"{canonical_prefix}{suffix}"
