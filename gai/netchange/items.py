"""Typed Pydantic v2 models and kind registry for network change items (WP-22 T4)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator, model_validator

from gai.netchange.validate import (
    validate_description,
    validate_device_name,
    validate_interface_name,
    validate_next_hop,
    validate_prefix,
    validate_vlan_id,
    validate_vlan_name,
    validate_vrf_name,
)
from gai.netstate.vlanset import VlanSet

ChangeItemKind = Literal[
    "vlan_create",
    "vlan_remove",
    "trunk_vlan_add",
    "trunk_vlan_remove",
    "port_mode_set",
    "static_route_add",
    "static_route_remove",
]

CHANGE_ITEM_KINDS: tuple[ChangeItemKind, ...] = (
    "vlan_create",
    "vlan_remove",
    "trunk_vlan_add",
    "trunk_vlan_remove",
    "port_mode_set",
    "static_route_add",
    "static_route_remove",
)


class DeviceRef(BaseModel):
    """Typed reference to a network device in a change item."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hostname: str
    device_id: int | None = Field(default=None, ge=1)

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, value: str) -> str:
        return validate_device_name(value)


class _BaseChangeItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    device: DeviceRef


class VlanCreate(_BaseChangeItem):
    """Create a VLAN on a switch (or VTP primary/server)."""

    kind: Literal["vlan_create"] = "vlan_create"
    vlan_id: int
    name: str
    description: str | None = None

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return validate_vlan_id(value)

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return validate_vlan_name(value)

    @field_validator("description")
    @classmethod
    def _check_desc(cls, value: str | None) -> str | None:
        return validate_description(value) if value is not None else None


class VlanRemove(_BaseChangeItem):
    """Remove a VLAN from a switch (or VTP primary/server)."""

    kind: Literal["vlan_remove"] = "vlan_remove"
    vlan_id: int

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return validate_vlan_id(value)


class TrunkVlanAdd(_BaseChangeItem):
    """Add one or more VLANs to an existing trunk interface (`allowed vlan add`)."""

    kind: Literal["trunk_vlan_add"] = "trunk_vlan_add"
    interface: str
    vlans: VlanSet

    @field_validator("interface")
    @classmethod
    def _check_interface(cls, value: str) -> str:
        return validate_interface_name(value)

    @field_validator("vlans")
    @classmethod
    def _check_non_empty_vlans(cls, value: VlanSet) -> VlanSet:
        if value.is_empty:
            raise ValueError("vlans cannot be empty for trunk_vlan_add")
        return value


class TrunkVlanRemove(_BaseChangeItem):
    """Remove one or more VLANs from an existing trunk interface (`allowed vlan remove`)."""

    kind: Literal["trunk_vlan_remove"] = "trunk_vlan_remove"
    interface: str
    vlans: VlanSet

    @field_validator("interface")
    @classmethod
    def _check_interface(cls, value: str) -> str:
        return validate_interface_name(value)

    @field_validator("vlans")
    @classmethod
    def _check_non_empty_vlans(cls, value: VlanSet) -> VlanSet:
        if value.is_empty:
            raise ValueError("vlans cannot be empty for trunk_vlan_remove")
        return value


class PortModeSet(_BaseChangeItem):
    """Set a switchport to access or trunk mode with explicit parameters."""

    kind: Literal["port_mode_set"] = "port_mode_set"
    interface: str
    mode: Literal["access", "trunk"]
    access_vlan: int | None = None
    voice_vlan: int | None = None
    native_vlan: int | None = None
    allowed_vlans: VlanSet | None = None
    description: str | None = None
    no_shutdown: bool = False
    edge_protection: bool = False

    @field_validator("interface")
    @classmethod
    def _check_interface(cls, value: str) -> str:
        return validate_interface_name(value)

    @field_validator("access_vlan", "voice_vlan", "native_vlan", mode="before")
    @classmethod
    def _check_optional_vlan(cls, value: Any) -> int | None:
        if value is None:
            return None
        return validate_vlan_id(value)

    @field_validator("allowed_vlans")
    @classmethod
    def _check_allowed_vlans(cls, value: VlanSet | None) -> VlanSet | None:
        if value is not None and value.is_empty:
            raise ValueError("allowed_vlans cannot be empty when specified")
        return value

    @field_validator("description")
    @classmethod
    def _check_desc(cls, value: str | None) -> str | None:
        return validate_description(value) if value is not None else None

    @model_validator(mode="after")
    def _check_mode_fields(self) -> PortModeSet:
        if self.mode == "access":
            if self.access_vlan is None:
                raise ValueError("access_vlan is required when mode='access'")
            if self.native_vlan is not None or self.allowed_vlans is not None:
                raise ValueError("native_vlan and allowed_vlans are only valid when mode='trunk'")
        else:
            if self.access_vlan is not None or self.voice_vlan is not None:
                raise ValueError("access_vlan and voice_vlan are only valid when mode='access'")
        return self


class StaticRouteAdd(_BaseChangeItem):
    """Add a static route for a CIDR prefix in a VRF."""

    kind: Literal["static_route_add"] = "static_route_add"
    prefix: str
    next_hop: str
    vrf: str | None = None
    distance: int | None = Field(default=None, ge=1, le=255)
    tag: int | None = Field(default=None, ge=1, le=4294967295)
    description: str | None = None

    @field_validator("prefix")
    @classmethod
    def _check_prefix(cls, value: str) -> str:
        return validate_prefix(value)

    @field_validator("next_hop")
    @classmethod
    def _check_next_hop(cls, value: str) -> str:
        return validate_next_hop(value)

    @model_validator(mode="after")
    def _same_family(self) -> StaticRouteAdd:
        # AUDIT-T4-3: an IPv4 prefix with an IPv6 next hop (or the reverse) is a wrong route.
        if self.next_hop is not None:
            try:
                hop = ipaddress.ip_address(self.next_hop)
            except ValueError:
                return self  # an interface next hop
            if hop.version != ipaddress.ip_network(self.prefix, strict=False).version:
                raise ValueError("prefix and next_hop must both be IPv4 or both IPv6")
        return self

    @field_validator("vrf")
    @classmethod
    def _check_vrf(cls, value: str | None) -> str | None:
        return validate_vrf_name(value) if value is not None else None

    @field_validator("description")
    @classmethod
    def _check_desc(cls, value: str | None) -> str | None:
        return validate_description(value) if value is not None else None


class StaticRouteRemove(_BaseChangeItem):
    """Remove a static route for a CIDR prefix in a VRF."""

    kind: Literal["static_route_remove"] = "static_route_remove"
    prefix: str
    next_hop: str | None = None
    vrf: str | None = None

    @field_validator("prefix")
    @classmethod
    def _check_prefix(cls, value: str) -> str:
        return validate_prefix(value)

    @field_validator("next_hop")
    @classmethod
    def _check_next_hop(cls, value: str | None) -> str | None:
        return validate_next_hop(value) if value is not None else None

    @model_validator(mode="after")
    def _same_family(self) -> StaticRouteRemove:
        # AUDIT-T4-3: an IPv4 prefix with an IPv6 next hop (or the reverse) is a wrong route.
        if self.next_hop is not None:
            try:
                hop = ipaddress.ip_address(self.next_hop)
            except ValueError:
                return self  # an interface next hop
            if hop.version != ipaddress.ip_network(self.prefix, strict=False).version:
                raise ValueError("prefix and next_hop must both be IPv4 or both IPv6")
        return self

    @field_validator("vrf")
    @classmethod
    def _check_vrf(cls, value: str | None) -> str | None:
        return validate_vrf_name(value) if value is not None else None


ChangeItem = Annotated[
    VlanCreate
    | VlanRemove
    | TrunkVlanAdd
    | TrunkVlanRemove
    | PortModeSet
    | StaticRouteAdd
    | StaticRouteRemove,
    Field(discriminator="kind"),
]

_CHANGE_ITEM_ADAPTER: TypeAdapter[ChangeItem] = TypeAdapter(ChangeItem)


@dataclass(frozen=True, slots=True)
class ChangeItemKindSpec:
    """Metadata and schema registration for one network change item kind."""

    kind: ChangeItemKind
    model: type[_BaseChangeItem]
    label: str
    category: Literal["l2", "l3"]
    destructive: bool
    standard_change_candidate: bool


CHANGE_ITEM_REGISTRY: dict[ChangeItemKind, ChangeItemKindSpec] = {
    "vlan_create": ChangeItemKindSpec(
        kind="vlan_create",
        model=VlanCreate,
        label="Create VLAN",
        category="l2",
        destructive=False,
        standard_change_candidate=True,
    ),
    "vlan_remove": ChangeItemKindSpec(
        kind="vlan_remove",
        model=VlanRemove,
        label="Remove VLAN",
        category="l2",
        destructive=True,
        standard_change_candidate=False,
    ),
    "trunk_vlan_add": ChangeItemKindSpec(
        kind="trunk_vlan_add",
        model=TrunkVlanAdd,
        label="Add VLAN(s) to trunk",
        category="l2",
        destructive=False,
        standard_change_candidate=True,
    ),
    "trunk_vlan_remove": ChangeItemKindSpec(
        kind="trunk_vlan_remove",
        model=TrunkVlanRemove,
        label="Remove VLAN(s) from trunk",
        category="l2",
        destructive=True,
        standard_change_candidate=False,
    ),
    "port_mode_set": ChangeItemKindSpec(
        kind="port_mode_set",
        model=PortModeSet,
        label="Set port mode",
        category="l2",
        destructive=False,
        standard_change_candidate=False,
    ),
    "static_route_add": ChangeItemKindSpec(
        kind="static_route_add",
        model=StaticRouteAdd,
        label="Add static route",
        category="l3",
        destructive=False,
        standard_change_candidate=False,
    ),
    "static_route_remove": ChangeItemKindSpec(
        kind="static_route_remove",
        model=StaticRouteRemove,
        label="Remove static route",
        category="l3",
        destructive=True,
        standard_change_candidate=False,
    ),
}


def get_kind_spec(kind: str) -> ChangeItemKindSpec:
    """Return the `ChangeItemKindSpec` for `kind`, or raise `KeyError` if unknown."""
    for registered_kind in CHANGE_ITEM_KINDS:
        if registered_kind == kind:
            return CHANGE_ITEM_REGISTRY[registered_kind]
    raise KeyError(f"Unknown change item kind: {kind!r}")


def list_kind_specs() -> list[ChangeItemKindSpec]:
    """Return all registered change item kind specs in canonical order."""
    return [CHANGE_ITEM_REGISTRY[k] for k in CHANGE_ITEM_KINDS]


def parse_change_item(payload: dict[str, Any]) -> ChangeItem:
    """Validate a raw dictionary into the typed `ChangeItem` discriminated union."""
    return _CHANGE_ITEM_ADAPTER.validate_python(payload)


def change_item_json_schema(kind: str | None = None) -> dict[str, Any]:
    """Return the JSON Schema for one change item kind or the discriminated union."""
    if kind is not None:
        return get_kind_spec(kind).model.model_json_schema()
    return _CHANGE_ITEM_ADAPTER.json_schema()
