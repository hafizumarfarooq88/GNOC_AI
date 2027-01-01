"""Unit tests for interface normalisation, change item models, and kind registry (WP-22 T4)."""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from gai.netchange.items import (
    CHANGE_ITEM_KINDS,
    CHANGE_ITEM_REGISTRY,
    DeviceRef,
    PortModeSet,
    StaticRouteAdd,
    StaticRouteRemove,
    TrunkVlanAdd,
    TrunkVlanRemove,
    VlanCreate,
    VlanRemove,
    change_item_json_schema,
    get_kind_spec,
    list_kind_specs,
    parse_change_item,
)
from gai.netstate.ifnames import InterfaceNameError, normalize_interface_name
from gai.netstate.vlanset import VlanSet


@pytest.mark.parametrize(
    ("spellings", "expected"),
    [
        (["Gi1/0/1", "GigabitEthernet1/0/1", "gi 1/0/1", "Gig1/0/1", "GIGABITETHERNET1/0/1"], "GigabitEthernet1/0/1"),
        (["Eth1/1", "Ethernet1/1", "et1/1", "eth 1/1", "ETHERNET1/1"], "Ethernet1/1"),
        (["Po10", "port-channel10", "Port-Channel10", "PortChannel10", "port-channel 10", "po 10"], "Port-channel10"),
        (["Fa0/1", "FastEthernet0/1", "fasteth0/1"], "FastEthernet0/1"),
        (["Te1/0/1", "TenGigabitEthernet1/0/1", "TenGigE1/0/1", "TenGig1/0/1"], "TenGigabitEthernet1/0/1"),
        (["Twe1/0/1", "TwentyFiveGigE1/0/1", "TwentyFiveGig1/0/1"], "TwentyFiveGigE1/0/1"),
        (["Fo1/0/1", "FortyGigabitEthernet1/0/1", "FortyGigE1/0/1"], "FortyGigabitEthernet1/0/1"),
        (["Hu1/0/1", "HundredGigE1/0/1", "HundredGig1/0/1"], "HundredGigE1/0/1"),
        (["Vl120", "Vlan120", "vlan 120"], "Vlan120"),
        (["Lo0", "Loopback0", "loopback 0"], "Loopback0"),
        (["Gi0/2.225", "GigabitEthernet0/2.225", "gi 0/2.225"], "GigabitEthernet0/2.225"),
        (["Eth1/1.200", "Ethernet1/1.200"], "Ethernet1/1.200"),
        (["Po10.100", "port-channel10.100"], "Port-channel10.100"),
        (["Eth1/1/1", "Ethernet1/1/1"], "Ethernet1/1/1"),
        (["mgmt0", "Mgmt0"], "mgmt0"),
        (["Ma0", "Management0"], "Management0"),
    ],
)
def test_interface_name_normalisation_variants(spellings: list[str], expected: str) -> None:
    normalised = {normalize_interface_name(s) for s in spellings}
    assert normalised == {expected}


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "  ",
        "Gi",
        "Po",
        "Vlan0",
        "Vlan4095",
        "Port-channel0",
        "Gi1/0/1\nreload",
        "Eth1/1;reload",
        "Po10 | tee",
        "unknown0/1",
    ],
)
def test_interface_name_rejects_invalid(bad: str) -> None:
    with pytest.raises(InterfaceNameError):
        normalize_interface_name(bad)


def test_all_seven_item_models_validate_and_roundtrip() -> None:
    dev = DeviceRef(hostname="n9k-leaf-01.example.com", device_id=12)

    items = [
        VlanCreate(device=dev, vlan_id=120, name="APP_NET", description="Application VLAN"),
        VlanRemove(device=dev, vlan_id=120),
        TrunkVlanAdd(device=dev, interface="Gi1/0/1", vlans=VlanSet.parse("10,20-25")),
        TrunkVlanRemove(device=dev, interface="port-channel10", vlans="20-25"),  # type: ignore[arg-type]
        PortModeSet(
            device=dev,
            interface="Eth1/1",
            mode="access",
            access_vlan=120,
            voice_vlan=150,
            description="Server port",
        ),
        PortModeSet(
            device=dev,
            interface="Po10",
            mode="trunk",
            native_vlan=99,
            allowed_vlans=VlanSet.parse("10,20,99"),
        ),
        StaticRouteAdd(
            device=dev,
            prefix="198.51.100.0/24",
            next_hop="192.0.2.1",
            vrf="CORP",
            distance=10,
            tag=65001,
            description="To app segment",
        ),
        StaticRouteRemove(device=dev, prefix="198.51.100.0/24", next_hop="192.0.2.1", vrf="CORP"),
    ]

    assert items[2].interface == "GigabitEthernet1/0/1"
    assert items[3].interface == "Port-channel10"
    assert items[4].interface == "Ethernet1/1"

    for item in items:
        raw_json = item.model_dump_json()
        parsed = parse_change_item(item.model_dump(mode="json"))
        assert parsed == item
        assert type(item).model_validate_json(raw_json) == item


def test_kind_registry_and_json_schema() -> None:
    expected_kinds = {
        "vlan_create",
        "vlan_remove",
        "trunk_vlan_add",
        "trunk_vlan_remove",
        "port_mode_set",
        "static_route_add",
        "static_route_remove",
    }
    assert set(CHANGE_ITEM_KINDS) == expected_kinds
    assert set(CHANGE_ITEM_REGISTRY.keys()) == expected_kinds

    specs = list_kind_specs()
    assert len(specs) == 7
    for spec in specs:
        assert isinstance(spec.standard_change_candidate, bool)
        schema = spec.model.model_json_schema()
        assert schema["type"] == "object"
        assert "properties" in schema
        assert get_kind_spec(spec.kind) == spec

    assert get_kind_spec("vlan_create").standard_change_candidate is True
    assert get_kind_spec("trunk_vlan_add").standard_change_candidate is True
    assert get_kind_spec("vlan_remove").standard_change_candidate is False
    assert get_kind_spec("trunk_vlan_remove").standard_change_candidate is False
    assert get_kind_spec("port_mode_set").standard_change_candidate is False
    assert get_kind_spec("static_route_add").standard_change_candidate is False
    assert get_kind_spec("static_route_remove").standard_change_candidate is False

    union_schema = change_item_json_schema()
    assert "$defs" in union_schema or "oneOf" in union_schema or "anyOf" in union_schema
    single_schema = change_item_json_schema("trunk_vlan_add")
    assert single_schema == TrunkVlanAdd.model_json_schema()

    with pytest.raises(KeyError):
        get_kind_spec("unknown_kind")


def test_port_mode_set_cross_field_rules() -> None:
    dev = DeviceRef(hostname="sw-01")
    with pytest.raises(ValidationError):
        PortModeSet(device=dev, interface="Gi1/0/1", mode="access")
    with pytest.raises(ValidationError):
        PortModeSet(device=dev, interface="Gi1/0/1", mode="access", access_vlan=10, native_vlan=99)
    with pytest.raises(ValidationError):
        PortModeSet(
            device=dev,
            interface="Gi1/0/1",
            mode="access",
            access_vlan=10,
            allowed_vlans=VlanSet.parse("10"),
        )
    with pytest.raises(ValidationError):
        PortModeSet(device=dev, interface="Gi1/0/1", mode="trunk", access_vlan=10)
    with pytest.raises(ValidationError):
        PortModeSet(device=dev, interface="Gi1/0/1", mode="trunk", voice_vlan=150)
    with pytest.raises(ValidationError):
        PortModeSet(
            device=dev,
            interface="Gi1/0/1",
            mode="trunk",
            allowed_vlans=VlanSet.none(),
        )
