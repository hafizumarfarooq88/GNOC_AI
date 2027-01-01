"""Input safety guard tests (>= 200 hostile values refused with reasons, SR-10 / G-7)."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from gai.netchange.items import (
    DeviceRef,
    PortModeSet,
    StaticRouteAdd,
    TrunkVlanAdd,
    VlanCreate,
)
from gai.netchange.validate import (
    InputValidationError,
    validate_description,
    validate_device_name,
    validate_interface_name,
    validate_next_hop,
    validate_prefix,
    validate_reason,
    validate_vlan_id,
    validate_vlan_name,
    validate_vrf_name,
)
from gai.netstate.ifnames import normalize_interface_name
from gai.netstate.vlanset import VlanSet


def _build_hostile_cases() -> list[tuple[str, Callable[[Any], Any], Any]]:
    cases: list[tuple[str, Callable[[Any], Any], Any]] = []

    def add(kind: str, fn: Callable[[Any], Any], values: list[Any]) -> None:
        for v in values:
            cases.append((kind, fn, v))

    # 1. Device names (CLI injection, path traversal, whitespace, control chars, XSS, SQLi)
    add(
        "device_name",
        validate_device_name,
        [
            "",
            " ",
            "\t",
            "sw 01",
            "sw01\nreload",
            "sw01\r\nconfigure terminal",
            "sw01;reload",
            "sw01|tee",
            "sw01&id",
            "sw01`reboot`",
            "$(reboot)",
            "sw01!bang",
            "sw01#hash",
            "sw01>out",
            "sw01<in",
            "../etc/passwd",
            "..\\win.ini",
            "sw01/foo",
            "sw01..bar",
            ".hidden",
            "-leading-dash",
            "trailing-dash-",
            "sw01\x00",
            "sw01\x1b[2J",
            "sw01\u2028reload",
            "sw01\u2029",
            "sw01\u00a0",
            "a" * 129,
            "<script>alert(1)</script>",
            "'; DROP TABLE gai.fcrs;--",
        ],
    )

    # 2. Interface names (injection, traversal, invalid slot/port, unsupported forms)
    add(
        "interface_name",
        validate_interface_name,
        [
            "",
            "   ",
            "Gi",
            "Po",
            "Eth",
            "Vlan",
            "Loopback",
            "Gi1/0/1\nreload",
            "Gi1/0/1\r\nwrite memory",
            "Gi1/0/1;reload",
            "Gi1/0/1 | redirect tftp://192.0.2.1/x",
            "Gi1/0/1 | tee flash:x",
            "Gi1/0/1 description pwned",
            "Gi1/0/1 switchport mode access",
            "GigabitEthernet1/0/1\x00",
            "GigabitEthernet1/0/1\x07",
            "GigabitEthernet1/0/1\u2028",
            "../Gi1/0/1",
            "Gi1/0/1..2",
            "Eth1/0/1/2/3",
            "Vlan0",
            "Vlan4095",
            "Vlan9999",
            "Port-channel0",
            "Port-channel-1",
            "Gi1/0/1.0",
            "Gi1/0/1.",
            "Gi1/0/1.abc",
            "Fa0/1;sh",
            "Te1/0/1#conf",
            "Eth\u0661/\u0661",
            "Gi1_0/1",
            "Gi1/0/1!",
            "arbitrary-if",
            "Gi" + "1/" * 35 + "1",
        ],
    )

    # 3. VLAN IDs (bounds, booleans, underscores, non-ASCII digits, strings with payloads)
    add(
        "vlan_id",
        validate_vlan_id,
        [
            0,
            -1,
            -4094,
            4095,
            4096,
            99999,
            True,
            False,
            "",
            "0",
            "4095",
            "010",
            "1_0",
            "+10",
            "-10",
            "\u0661\u0660",
            "10\nreload",
            "10;reload",
            "10|tee",
            "all",
            "none",
            "10,20",
            "10-20",
            "10.0",
            None,
        ],
    )

    # 4. VLAN names (SR-10: [A-Za-z0-9_-]{1,32})
    add(
        "vlan_name",
        validate_vlan_name,
        [
            "",
            " ",
            "a" * 33,
            "APP VLAN",
            "APP\tVLAN",
            "APP\nreload",
            "APP\r\nexit",
            "APP;reload",
            "APP|tee",
            "APP!bang",
            "APP#hash",
            "APP.DOT",
            "APP/SLASH",
            "APP:COLON",
            "APP'QUOTE",
            'APP"DQUOTE',
            "=1+1",
            "@SUM(A1)",
            "APP\x00",
            "APP\u2014",
            "VLAN_SERVERS_WITH_EXCESSIVE_LENGTH",
        ],
    )

    # 5. Descriptions (SR-10: printable ASCII <= 80, no newline/; /| /! /# /control)
    add(
        "description",
        validate_description,
        [
            "",
            "   ",
            "d" * 81,
            "desc\nreload",
            "desc\r\nwrite mem",
            "desc\ttab",
            "desc;reload",
            "desc|tee",
            "desc!comment",
            "desc#comment",
            "desc\x00null",
            "desc\x1b[31mred",
            "desc\x7fdel",
            "desc\u2028sep",
            "desc\u2029sep",
            "desc\u00a0nbsp",
            "desc\u2014emdash",
            "café",
        ],
    )

    # 6. VRF names (T12 (5): no space, ;, |, newline, control chars)
    add(
        "vrf_name",
        validate_vrf_name,
        [
            "",
            " ",
            "CORP VRF",
            "CORP\tVRF",
            "CORP\nreload",
            "CORP\r\nexit",
            "CORP;reload",
            "CORP|tee",
            "CORP!bang",
            "CORP#hash",
            "CORP&id",
            "CORP`sh`",
            "CORP$x",
            "CORP/slash",
            "CORP..dot",
            "-leading",
            "v" * 65,
            "CORP\x00",
            "CORP\u2028",
            "CORP\u00e9",
        ],
    )

    # 7. Prefixes (SR-10: ipaddress strict CIDR)
    add(
        "prefix",
        validate_prefix,
        [
            "",
            " ",
            "198.51.100.1",
            "198.51.100.5/24",
            "192.0.2.1/24",
            "999.0.0.0/24",
            "198.51.100.0/33",
            "198.51.100.0/-1",
            "198.51.100.0/24\nreload",
            "198.51.100.0/24;reload",
            "198.51.100.0/24 | tee",
            " 198.51.100.0/24 ",
            "fe80::1%eth0/64",
            "2001:db8::1/64",
            "not-a-prefix",
            "198.51.100.0 255.255.255.0",
            "198.51.100.0/24\x00",
        ],
    )

    # 8. Next hops (SR-10: ipaddress, reject unspecified/multicast/loopback/zone)
    add(
        "next_hop",
        validate_next_hop,
        [
            "",
            " ",
            "0.0.0.0",  # noqa: S104 - hostile test value, not a bind address
            "::",
            "224.0.0.1",
            "239.1.1.1",
            "ff02::1",
            "127.0.0.1",
            "::1",
            "192.0.2.0/24",
            "192.0.2.256",
            "192.0.2.1\nreload",
            "192.0.2.1;reload",
            "192.0.2.1 | tee",
            "fe80::1%eth0",
            "gw.example.com",
            "192.0.2.1\x00",
        ],
    )

    # 9. VlanSet expressions
    add(
        "vlanset",
        VlanSet.parse,
        [
            "",
            "   ",
            "0",
            "4095",
            "1-4095",
            "20-10",
            "10,,20",
            ",10",
            "10,",
            "10-20-30",
            "add 10",
            "remove 10",
            "all\nreload",
            "except",
            "except 0",
            "except 20-10",
            "except 10;reload",
            "10\nreload",
            "10;reload",
            "10 | tee",
            "1_0",
            "\u0661\u0660",
            "10\x00",
            "10\x1b",
            "=10+20",
        ],
    )

    # 10. Reason strings & Model-level hostile objects
    add(
        "reason",
        validate_reason,
        [
            "",
            "   ",
            "ok\n<script>",
            "reason\x00",
            "reason\x1b[A",
            "reason\u2028",
            "r" * 501,
        ],
    )

    # Model-level hostile inputs (extra fields, formula injection in fields, cross-field)
    cases.extend(
        [
            ("model_extra", VlanCreate.model_validate, {
                "device": {"hostname": "sw1"},
                "vlan_id": 100,
                "name": "APP",
                "evil": "reload",
            }),
            ("model_formula_vlan_name", VlanCreate.model_validate, {
                "device": {"hostname": "sw1"},
                "vlan_id": 100,
                "name": "=CMD|'/C calc'!A0",
            }),
            ("model_formula_iface", TrunkVlanAdd.model_validate, {
                "device": {"hostname": "sw1"},
                "interface": "=HYPERLINK(\"http://192.0.2.1\",\"click\")",
                "vlans": "100",
            }),
            ("model_empty_vlans", TrunkVlanAdd.model_validate, {
                "device": {"hostname": "sw1"},
                "interface": "Gi1/0/1",
                "vlans": "none",
            }),
            ("model_access_without_vlan", PortModeSet.model_validate, {
                "device": {"hostname": "sw1"},
                "interface": "Gi1/0/1",
                "mode": "access",
            }),
            ("model_trunk_with_access_vlan", PortModeSet.model_validate, {
                "device": {"hostname": "sw1"},
                "interface": "Gi1/0/1",
                "mode": "trunk",
                "access_vlan": 10,
            }),
            ("model_route_host_bits", StaticRouteAdd.model_validate, {
                "device": {"hostname": "rtr1"},
                "prefix": "198.51.100.5/24",
                "next_hop": "192.0.2.1",
            }),
            ("model_device_ref_extra", DeviceRef.model_validate, {
                "hostname": "sw1",
                "command": "reload",
            }),
            ("ifnames_direct_newline", normalize_interface_name, "GigabitEthernet1/0/1\nno shutdown"),
            ("ifnames_direct_pipe", normalize_interface_name, "Port-channel10|redirect flash:x"),
        ]
    )

    # Deduplicate on (kind, repr(value)) to guarantee >= 200 distinct hostile cases.
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, Callable[[Any], Any], Any]] = []
    for kind, fn, val in cases:
        key = (kind, repr(val))
        if key not in seen:
            seen.add(key)
            unique.append((kind, fn, val))
    return unique


HOSTILE_CASES = _build_hostile_cases()


def test_hostile_corpus_has_at_least_200_cases() -> None:
    assert len(HOSTILE_CASES) >= 200, f"Expected >= 200 hostile values, got {len(HOSTILE_CASES)}"


@pytest.mark.parametrize(("kind", "validator", "hostile_value"), HOSTILE_CASES)
def test_hostile_value_refused_with_reason(
    kind: str, validator: Callable[[Any], Any], hostile_value: Any
) -> None:
    with pytest.raises((InputValidationError, ValueError, ValidationError)) as exc_info:
        validator(hostile_value)
    reason = str(exc_info.value).strip()
    assert reason, f"{kind} refused {hostile_value!r} without a reason"
