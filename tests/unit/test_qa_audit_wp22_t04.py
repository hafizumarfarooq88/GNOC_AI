"""Independent QA audit tests for WP-22 T4 (PR #89): VlanSet, interface names, input safety, guards.

Real defects are marked ``xfail(strict=True)`` with their audit ID so the suite stays green and
each marker turns into an XPASS failure the moment the defect is fixed (then remove the marker).
See docs/qa/audits/WP-22-T04.md.
"""
from __future__ import annotations

import pathlib
import sys
import time

import pytest
from pydantic import ValidationError

from gai.netchange.items import (
    PortModeSet,
    StaticRouteAdd,
    TrunkVlanAdd,
    VlanCreate,
    parse_change_item,
)
from gai.netchange.validate import (
    InputValidationError,
    validate_description,
    validate_next_hop,
    validate_prefix,
    validate_vlan_id,
)
from gai.netstate.ifnames import InterfaceNameError, normalize_interface_name
from gai.netstate.vlanset import VlanSet

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEV = {"hostname": "lab-sw-01"}


def _guard_module():
    guards = str(ROOT / "tests" / "guards")
    if guards not in sys.path:
        sys.path.insert(0, guards)
    import test_netchange_no_device_io as guard

    return guard


# --------------------------------------------------------------------------- VlanSet: behaviour pinned


@pytest.mark.parametrize(
    "bad",
    [
        "0",
        "4095",
        "-5",
        "-1-10",
        "20-10",
        "1-4095",
        "0-10",
        "99999",
        "\u0661\u0660",  # Arabic-Indic digits
        "\uff11\uff10",  # full-width digits
        "10\u200b",  # zero-width space
        "\u00a010",  # NBSP (killed the surviving mutant on _FORBIDDEN_CHAR_RE)
        "\x1c10",  # file separator: str.strip() treats it as whitespace
        "10\u2028",
        "10;20",
        "10|20",
        "10\n20",
        "1e3",
        "+10",
        "10,",
        ",10",
        "10,,20",
        "1--2",
        "1-2-3",
        "except",
        "add 10",
        "remove 10",
        "",
        "   ",
    ],
)
def test_vlanset_refuses_boundary_and_hostile(bad: str) -> None:
    with pytest.raises(ValueError, match=r"\S"):
        VlanSet.parse(bad)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1", "1"),
        ("4094", "4094"),
        ("1-4094", "1-4094"),
        ("all", "1-4094"),
        ("ALL", "1-4094"),
        ("none", "none"),
        ("1,1,1-3,2-5", "1-5"),  # overlaps merge
        (" 10 , 20 - 22 ", "10,20-22"),
        ("except 1", "2-4094"),
        ("all except 1-10", "11-4094"),
        ("1,\n2", "1-2"),  # continuation
        ("1002-1005", "1002-1005"),  # SR-2 reserved refusal belongs to T14, not the value type
    ],
)
def test_vlanset_accepts_valid(text: str, expected: str) -> None:
    assert VlanSet.parse(text).compress() == expected


def test_vlanset_sequence_input_is_strict() -> None:
    with pytest.raises(ValueError):
        VlanSet([True])
    with pytest.raises(ValueError):
        VlanSet(["10"])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        VlanSet([10.0])  # type: ignore[list-item]
    with pytest.raises(ValidationError):
        TrunkVlanAdd.model_validate({"device": DEV, "interface": "Gi1/0/1", "vlans": [10, "20"]})


def test_vlanset_parse_is_bounded_for_huge_input() -> None:
    text = "1" + " " * 40_000 + "2"
    start = time.perf_counter()
    with pytest.raises(ValueError):
        VlanSet.parse(text)
    assert time.perf_counter() - start < 0.5


@pytest.mark.parametrize("text", ["\u200310", "10\u2003", "\u202f10", "\u1680all"])
def test_vlanset_refuses_non_ascii_whitespace(text: str) -> None:
    with pytest.raises(ValueError):
        VlanSet.parse(text)


# --------------------------------------------------------------------------- interface names


@pytest.mark.parametrize(
    ("spelling", "expected"),
    [
        ("po10.100", "Port-channel10.100"),
        ("Port-Channel 10", "Port-channel10"),
        ("e1/1", "Ethernet1/1"),
        ("Gi 1/0/1", "GigabitEthernet1/0/1"),
        ("  Gi1/0/1  ", "GigabitEthernet1/0/1"),
        ("Tw1/0/1", "TwoGigabitEthernet1/0/1"),
        ("Twe1/0/1", "TwentyFiveGigE1/0/1"),
    ],
)
def test_ifname_normalises(spelling: str, expected: str) -> None:
    assert normalize_interface_name(spelling) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "Gi1/0/1\n",
        "Gi1/0/1\r\nreload",
        "Gi1/0/1;reload",
        "Gi1/0/1 | include x",
        "Gi1/0/1\u200b",
        "\uff47\uff491/0/1",  # full-width letters
        "Gi1/0/1 extra",
        "Gi1/0/1,Gi1/0/2",
        "Gi1/0/1-2",
        "Gi1//1",
        "Gi/1",
        "Gi1/0/1.0",
        "Po0",
        "Po010",  # port-channel already refuses leading zeros
        "Vlan0",
        "Vlan4095",
        "Gi1/0/1\t",
        "../Gi1/0/1",
        "Gi1/0/1\x00",
    ],
)
def test_ifname_refuses_hostile(bad: str) -> None:
    with pytest.raises(InterfaceNameError, match=r"\S"):
        normalize_interface_name(bad)


@pytest.mark.parametrize(("a", "b"), [("Gi1/0/01", "Gi1/0/1"), ("Lo00", "Lo0"), ("Eth01/1", "Eth1/1")])
def test_ifname_leading_zero_is_canonical_or_refused(a: str, b: str) -> None:
    try:
        got = normalize_interface_name(a)
    except InterfaceNameError:
        return
    assert got == normalize_interface_name(b)


# --------------------------------------------------------------------------- field injection into models

_INJECTIONS = [
    "x\nreload",
    "x\r\nend",
    "x;reload",
    "x|tee flash:x",
    "x!",
    "x#",
    "x\u200b",
    "x\u2028y",
    "x\x1b[2J",
    "x\x00",
]


@pytest.mark.parametrize("payload", _INJECTIONS)
@pytest.mark.parametrize(
    "build",
    [
        lambda p: VlanCreate(device=DEV, vlan_id=10, name=p),
        lambda p: VlanCreate(device=DEV, vlan_id=10, name="ok", description=p),
        lambda p: VlanCreate(device={"hostname": p}, vlan_id=10, name="ok"),
        lambda p: TrunkVlanAdd(device=DEV, interface="Gi1/0/1" + p, vlans="10"),
        lambda p: TrunkVlanAdd(device=DEV, interface="Gi1/0/1", vlans="10" + p),
        lambda p: PortModeSet(device=DEV, interface="Gi1/0/1", mode="access", access_vlan=10, description=p),
        lambda p: StaticRouteAdd(device=DEV, prefix="192.0.2.0/24", next_hop="198.51.100.1", vrf="A" + p),
        lambda p: StaticRouteAdd(device=DEV, prefix="192.0.2.0/24" + p, next_hop="198.51.100.1"),
        lambda p: StaticRouteAdd(device=DEV, prefix="192.0.2.0/24", next_hop="198.51.100.1" + p),
        lambda p: StaticRouteAdd(device=DEV, prefix="192.0.2.0/24", next_hop="198.51.100.1", description=p),
    ],
)
def test_every_rendered_field_refuses_cli_injection(build, payload: str) -> None:
    with pytest.raises(ValidationError):
        build(payload)


def test_vlan_id_refuses_non_int_forms() -> None:
    for bad in (True, 10.0, "010", " 10", "10 ", "\u0661\u0660", 0, 4095, -1):
        with pytest.raises(InputValidationError):
            validate_vlan_id(bad)  # type: ignore[arg-type]


def test_prefix_and_next_hop_normalised_through_ipaddress() -> None:
    assert validate_prefix("192.0.2.0/255.255.255.0") == "192.0.2.0/24"
    with pytest.raises(InputValidationError):
        validate_prefix("192.0.2.1/24")
    with pytest.raises(InputValidationError):
        validate_next_hop("fe80::1%eth0")
    with pytest.raises(InputValidationError):
        validate_next_hop("127.0.0.1")


@pytest.mark.parametrize(
    ("prefix", "next_hop"), [("192.0.2.0/24", "2001:db8::1"), ("2001:db8::/32", "198.51.100.1")]
)
def test_static_route_next_hop_family_matches_prefix(prefix: str, next_hop: str) -> None:
    with pytest.raises(ValidationError):
        parse_change_item({"kind": "static_route_add", "device": DEV, "prefix": prefix, "next_hop": next_hop})


@pytest.mark.parametrize("desc", ["uplink to core?", "host $(SWITCHNAME)"])
def test_description_refuses_cli_interpreted_characters(desc: str) -> None:
    with pytest.raises(InputValidationError):
        validate_description(desc)


# --------------------------------------------------------------------------- guard: G-2 device I/O


@pytest.mark.parametrize(
    ("rel_path", "snippet"),
    [
        ("gai/netstate/refresh.py", "from gai.drivers import readonly\n"),
        ("gai/netstate/refresh.py", "from gai.drivers.readonly import check, _PLATFORM_RULES\n"),
        ("gai/netchange/x.py", "import importlib\nimportlib.import_module('netmiko')\n"),
    ],
)
def test_guard_flags_known_bypass_forms(tmp_path: pathlib.Path, rel_path: str, snippet: str) -> None:
    guard = _guard_module()
    target = tmp_path / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snippet, encoding="utf-8")
    assert guard.find_device_io_violations([target], root=tmp_path)


@pytest.mark.parametrize(
    "snippet",
    [
        "from gai.backups.runner import run_backup\n",
        "import socket\n",
        "import telnetlib\n",
        "__import__('netmiko')\n",
        "from importlib import import_module\nimport_module('netmiko')\n",
    ],
)
def test_guard_flags_other_device_io_outside_refresh(tmp_path: pathlib.Path, snippet: str) -> None:
    guard = _guard_module()
    target = tmp_path / "gai" / "netchange" / "planted.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(snippet, encoding="utf-8")
    assert guard.find_device_io_violations([target], root=tmp_path)
