"""Vendor-neutral NetState model for switches, routers, and firewalls (WP-22 T7)."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.vlanset import MAX_VLAN_ID, MIN_VLAN_ID, VlanSet

_PORT_FORBIDDEN_RE = re.compile(r"[\s;|!#?$\x00-\x1f\x7f-\x9f]")


def _validate_port_name(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"port must be a string, got {type(value).__name__}")
    stripped = value.strip()
    if not stripped or len(stripped) > 64:
        raise ValueError("port must be 1..64 non-empty characters")
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in stripped) or _PORT_FORBIDDEN_RE.search(stripped):
        raise ValueError(f"port {value!r} contains forbidden whitespace or CLI metacharacters")
    return stripped


def _validate_vlan_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"vlan must be an integer, got {type(value).__name__}")
    if value < MIN_VLAN_ID or value > MAX_VLAN_ID:
        raise ValueError(f"vlan {value} must be in {MIN_VLAN_ID}..{MAX_VLAN_ID}")
    return value



# AUDIT-T7-6 / T7-7: every text field in the network state comes from a device or a user. One rule
# for all of them: no control characters (a newline in a port name could become a second CLI
# command) and a bounded length; lists are bounded too.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\u2028\u2029]")
MAX_FIELD_TEXT = 1024
MAX_LIST_ITEMS = 100_000
# Parsers keep unknown facts and parse errors below this so one overflow marker always fits.
MAX_RECORDS = MAX_LIST_ITEMS - 1
_ONE_LINE_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")


def text_ok(value: str | None) -> bool:
    """True when ``value`` would pass every NetState text check (one line, bounded)."""
    return value is None or (not _CONTROL_RE.search(value) and len(value) <= MAX_FIELD_TEXT)


def one_line(text: str, limit: int = 512) -> str:
    """Make a parser message safe for ``UnknownFact`` / ``ParseErrorRecord``: one line, bounded.

    Validation errors (pydantic, lxml, ...) span several lines; a raw message would make the
    record itself fail validation and lose the whole device state (AUDIT-T8-3).
    """
    return _ONE_LINE_RE.sub(" ", text).strip()[:limit]


def _check_text(value: str) -> str:
    if _CONTROL_RE.search(value):
        raise ValueError("control characters (newline, NUL, ...) are not allowed in network state text")
    if len(value) > MAX_FIELD_TEXT:
        raise ValueError(f"text longer than {MAX_FIELD_TEXT} characters")
    return value


class _NetModel(BaseModel):
    """Base of every NetState model: checks every string and list of strings."""

    @field_validator("*", mode="after")
    @classmethod
    def _check_all_text(cls, value: Any) -> Any:
        if isinstance(value, str):
            return _check_text(value)
        if isinstance(value, (list, tuple, set, frozenset)):
            if len(value) > MAX_LIST_ITEMS:
                raise ValueError(f"more than {MAX_LIST_ITEMS} items")
            for item in value:
                if isinstance(item, str):
                    _check_text(item)
        return value


class L2Membership(_NetModel):
    """Canonical L2 port-to-VLAN membership across Cisco, FortiOS, and RouterOS."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    port: str
    vlan: int
    tagging: Literal["tagged", "untagged"]

    @field_validator("port")
    @classmethod
    def _check_port(cls, value: str) -> str:
        return _validate_port_name(value)

    @field_validator("vlan", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return _validate_vlan_int(value)


class InterfaceAddress(_NetModel):
    """IP interface address in canonical CIDR notation (e.g. ``192.0.2.1/24``)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    address: str
    secondary: bool = False

    @field_validator("address")
    @classmethod
    def _check_address(cls, value: str) -> str:
        iface = ipaddress.ip_interface(value)
        return str(iface)


class VlanState(_NetModel):
    """Parsed VLAN table / config entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vlan_id: int
    name: str | None = None
    status: Literal["active", "suspended", "act/unsup", "shutdown", "unknown"] = "unknown"
    ports: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return _validate_vlan_int(value)


class VtpState(_NetModel):
    """Parsed VTP mode, version, domain, and revision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["server", "client", "transparent", "off", "unknown"] = "unknown"
    version: int | None = Field(default=None, ge=1, le=3)
    domain: str | None = None
    revision: int | None = Field(default=None, ge=0)
    primary_server: bool | None = None
    pruning_mode: bool | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class InterfaceState(_NetModel):
    """Parsed physical, LAG, SVI, or L3 sub-interface state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    admin_up: bool | None = None
    oper_up: bool | None = None
    status: Literal["up", "down", "admin_down", "err_disabled", "unknown"] = "unknown"
    description: str | None = None
    switchport_mode: Literal[
        "access",
        "trunk",
        "dynamic_auto",
        "dynamic_desirable",
        "routed",
        "unknown",
    ] = "unknown"
    access_vlan: int | None = None
    voice_vlan: int | None = None
    native_vlan: int | None = None
    allowed_vlans: VlanSet | None = None
    active_vlans: VlanSet | None = None
    pruned_vlans: VlanSet | None = None
    trunk_encapsulation: Literal["dot1q", "isl", "negotiate", "none", "unknown"] | None = None
    dtp_mode: str | None = None
    portfast: bool | None = None
    bpduguard: bool | None = None
    port_security: bool = False
    port_security_lines: list[str] = Field(default_factory=list)
    channel_group: str | None = None
    channel_members: list[str] = Field(default_factory=list)
    vpc_id: int | None = Field(default=None, ge=1)
    is_vpc_peer_link: bool = False
    vrf: str | None = None
    ip_addresses: list[InterfaceAddress] = Field(default_factory=list)
    encapsulation_vlan: int | None = None
    nameif: str | None = None
    security_level: int | None = Field(default=None, ge=0, le=100)
    pbr_route_map: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        return _validate_port_name(value)

    @field_validator("access_vlan", "voice_vlan", "native_vlan", "encapsulation_vlan", mode="before")
    @classmethod
    def _check_optional_vlan(cls, value: Any) -> int | None:
        if value is None:
            return None
        return _validate_vlan_int(value)


class PortChannelState(_NetModel):
    """Aggregated LAG / EtherChannel / vPC port-channel membership."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    members: list[str] = Field(default_factory=list)
    protocol: Literal["lacp", "pagp", "on", "unknown"] = "unknown"
    vpc_id: int | None = Field(default=None, ge=1)
    is_peer_link: bool = False
    evidence: list[Evidence] = Field(default_factory=list)


class StpPortState(_NetModel):
    """Per-VLAN spanning-tree port role and forwarding state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vlan: int
    port: str
    role: str = "unknown"
    state: Literal["forwarding", "blocking", "listening", "learning", "disabled", "unknown"] = "unknown"
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("vlan", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return _validate_vlan_int(value)


class StpState(_NetModel):
    """Device-level spanning-tree state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: str = "unknown"
    root_bridges: dict[int, str] = Field(default_factory=dict)
    priorities: dict[int, int] = Field(default_factory=dict)
    port_states: list[StpPortState] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)


class VpcEntry(_NetModel):
    """Single vPC member port-channel entry from ``show vpc brief``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vpc_id: int = Field(ge=1)
    port: str
    status: str = "unknown"
    consistency: str = "unknown"
    consistency_status: str | None = None
    active_vlans: VlanSet | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class VpcConsistencyItem(_NetModel):
    """Global vPC consistency-parameter check entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    param_type: Literal["1", "2", "unknown"] = "unknown"
    local_value: str | None = None
    peer_value: str | None = None
    consistent: bool | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class VpcVlanConsistency(_NetModel):
    """Per-VLAN vPC consistency check entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vlan_id: int
    consistent: bool | None = None
    reason: str | None = None
    suspended: bool = False
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("vlan_id", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return _validate_vlan_int(value)


class VpcState(_NetModel):
    """NX-OS vPC domain, peer-link, and consistency state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    domain_id: int | None = Field(default=None, ge=1)
    role: Literal["primary", "secondary", "unknown"] = "unknown"
    peer_status: str | None = None
    peer_link_port: str | None = None
    peer_link_status: str | None = None
    peer_link_active_vlans: VlanSet | None = None
    peer_keepalive_status: str | None = None
    config_consistency: str | None = None
    per_vlan_consistency: str | None = None
    type2_consistency: str | None = None
    entries: list[VpcEntry] = Field(default_factory=list)
    global_consistency: list[VpcConsistencyItem] = Field(default_factory=list)
    vlan_consistency: list[VpcVlanConsistency] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)


class FhrpGroup(_NetModel):
    """HSRP / VRRP / GLBP first-hop redundancy group state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol: Literal["hsrp", "vrrp", "glbp"]
    group_id: int = Field(ge=0)
    interface: str
    vrf: str | None = None
    virtual_ip: str
    state: Literal["active", "standby", "master", "backup", "init", "listen", "unknown"] = "unknown"
    priority: int | None = Field(default=None, ge=0)
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("virtual_ip")
    @classmethod
    def _check_vip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class NeighborLink(_NetModel):
    """Parsed CDP or LLDP adjacency."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol: Literal["cdp", "lldp"]
    local_interface: str
    remote_device: str
    remote_interface: str
    remote_platform: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)


class MacEntry(_NetModel):
    """Parsed MAC address table entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vlan: int
    mac: str
    port: str
    entry_type: Literal["dynamic", "static", "unknown"] = "dynamic"
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("vlan", mode="before")
    @classmethod
    def _check_vlan(cls, value: Any) -> int:
        return _validate_vlan_int(value)


class ArpEntry(_NetModel):
    """Parsed ARP table entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ip: str
    mac: str | None = None
    interface: str | None = None
    vrf: str | None = None
    state: str = "resolved"
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("ip")
    @classmethod
    def _check_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class RouteEntry(_NetModel):
    """Parsed RIB entry (per VRF)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vrf: str | None = None
    prefix: str
    protocol: str
    next_hop: str | None = None
    interface: str | None = None
    distance: int | None = Field(default=None, ge=0, le=255)
    metric: int | None = Field(default=None, ge=0)
    tag: int | None = Field(default=None, ge=0)
    is_default: bool = False
    is_connected: bool = False
    evidence: list[Evidence] = Field(default_factory=list)

    @field_validator("prefix")
    @classmethod
    def _check_prefix(cls, value: str) -> str:
        return str(ipaddress.ip_network(value, strict=False))

    @field_validator("next_hop")
    @classmethod
    def _check_next_hop(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value))


class RedistributionEntry(_NetModel):
    """Routing redistribution stanza (used for route-map & static redistribution warnings)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vrf: str | None = None
    target_protocol: str
    source_protocol: str
    route_map: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class FailoverState(_NetModel):
    """Firewall HA failover state (e.g. ASA active/standby)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    role: Literal["primary", "secondary", "unknown"] = "unknown"
    state: str | None = None
    peer_state: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class UnknownFact(_NetModel):
    """Marks a specific aspect as unknown when a command output is missing or fails to parse."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    aspect: str
    reason: str
    command: str | None = None
    evidence: list[Evidence] = Field(default_factory=list)


class ParseErrorRecord(_NetModel):
    """Non-fatal parse error recorded for observability and unknown marking."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command: str
    message: str
    show_output_id: int | None = Field(default=None, ge=1)
    artifact_id: int | None = Field(default=None, ge=1)


class NetState(_NetModel):
    """Vendor-neutral parsed state of one network device with fact-level evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    device: str
    device_id: int | None = Field(default=None, ge=1)
    vendor_id: str
    platform: str
    os_version: str | None = None
    parser_version: str = "1.0.0"
    built_at: datetime.datetime | None = None
    oldest_input_at: datetime.datetime | None = None
    config_version_id: int | None = Field(default=None, ge=1)
    show_output_ids: list[int] = Field(default_factory=list)
    artifact_ids: list[int] = Field(default_factory=list)
    has_archive: bool = False
    archive_evidence: list[Evidence] = Field(default_factory=list)
    vlans: dict[int, VlanState] = Field(default_factory=dict)
    reserved_vlans: VlanSet = Field(default_factory=VlanSet.none)
    vtp: VtpState | None = None
    interfaces: dict[str, InterfaceState] = Field(default_factory=dict)
    port_channels: dict[str, PortChannelState] = Field(default_factory=dict)
    stp: StpState | None = None
    vpc: VpcState | None = None
    fhrp: list[FhrpGroup] = Field(default_factory=list)
    neighbors: list[NeighborLink] = Field(default_factory=list)
    mac_table: list[MacEntry] = Field(default_factory=list)
    arp_table: list[ArpEntry] = Field(default_factory=list)
    routes: list[RouteEntry] = Field(default_factory=list)
    redistributions: list[RedistributionEntry] = Field(default_factory=list)
    failover: FailoverState | None = None
    unknown_facts: list[UnknownFact] = Field(default_factory=list)
    parse_errors: list[ParseErrorRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_keys_match_items(self) -> NetState:
        # AUDIT-T7-6: {0: VlanState(vlan_id=10)} must not be accepted.
        for key, vlan in self.vlans.items():
            if key != vlan.vlan_id:
                raise ValueError(f"vlans key {key} does not match vlan_id {vlan.vlan_id}")
        for if_key, iface in self.interfaces.items():
            if if_key != iface.name:
                raise ValueError(f"interfaces key {if_key!r} does not match name {iface.name!r}")
        for pc_key, pc in self.port_channels.items():
            if pc_key != pc.name:
                raise ValueError(f"port_channels key {pc_key!r} does not match name {pc.name!r}")
        return self

    @field_validator("built_at", "oldest_input_at")
    @classmethod
    def _check_tz_aware(cls, value: datetime.datetime | None) -> datetime.datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("datetime fields on NetState must be timezone-aware (UTC)")
        return value

    def l2_membership_set(self) -> frozenset[L2Membership]:
        """Project switchport/VLAN/bridge membership into canonical ``L2Membership`` tuples."""
        memberships: set[L2Membership] = set()
        for iface in self.interfaces.values():
            if iface.switchport_mode == "access" and iface.access_vlan is not None:
                memberships.add(
                    L2Membership(
                        port=iface.name,
                        vlan=iface.access_vlan,
                        tagging="untagged",
                    )
                )
            elif iface.switchport_mode == "trunk":
                allowed = iface.allowed_vlans or VlanSet.none()
                native = iface.native_vlan
                if native is not None and native in allowed:
                    memberships.add(
                        L2Membership(
                            port=iface.name,
                            vlan=native,
                            tagging="untagged",
                        )
                    )
                for vid in allowed:
                    if vid != native:
                        memberships.add(
                            L2Membership(
                                port=iface.name,
                                vlan=vid,
                                tagging="tagged",
                            )
                        )
        return frozenset(memberships)

    def state_sha256(self) -> str:
        """Return deterministic SHA-256 of canonical JSON representation."""
        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        return compute_sha256(canonical)
