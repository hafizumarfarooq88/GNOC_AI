"""Cisco IOS / IOS-XE VendorModule implementation (WP-22 T8)."""
from __future__ import annotations

import re
from collections.abc import Iterable

from gai.netstate.model import NetState
from gai.netstate.vlanset import VlanSet
from gai.vendors.contract import (
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    StateInputs,
    VendorCapability,
)
from gai.vendors.ios.meta import META
from gai.vendors.ios.parse import parse_ios_state

_VRF_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

_COMMAND_SETS: dict[str, list[str]] = {
    "l2-l3-state": [
        "show vlan brief",
        "show vtp status",
        "show interfaces trunk",
        "show interfaces switchport",
        "show etherchannel summary",
        "show spanning-tree",
        "show spanning-tree summary",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show ip interface brief",
        "show interfaces status",
        "show ip route",
        "show ip route vrf *",
        "show standby brief",
        "show vrrp brief",
    ],
    "baseline": [
        "show version",
        "show inventory",
        "show interfaces status",
        "show ip interface brief",
        "show cdp neighbors",
        "show lldp neighbors",
        "show vlan brief",
        "show spanning-tree summary",
    ],
}

_SAFETY_RULES: tuple[SafetyRule, ...] = (
    SafetyRule(
        rule_id="SR-1",
        title="Trunk VLAN changes use add/remove only",
        severity="block",
        overridable=False,
        description="Never emit bare 'switchport trunk allowed vlan <list>'; use add/remove.",
    ),
    SafetyRule(
        rule_id="SR-2",
        title="Reserved VLANs refused",
        severity="block",
        overridable=False,
        description="VLAN 1 and IOS reserved VLANs 1002-1005 are refused.",
    ),
    SafetyRule(
        rule_id="SR-3",
        title="VTP create safety",
        severity="block",
        overridable=False,
        description="VLAN creation is allowed only on VTP server, transparent, or off.",
    ),
    SafetyRule(
        rule_id="SR-7",
        title="Port-channel member protection",
        severity="block",
        overridable=False,
        description="Port-channel members are never changed individually; target the port-channel.",
    ),
)


class IosVendor:
    """Cisco IOS / IOS-XE ``VendorModule`` plugin (parsers in T8; render in T14/T16)."""

    vendor_id: str = META.vendor_id
    platforms: frozenset[str] = META.platforms
    capabilities: frozenset[VendorCapability] = META.capabilities
    item_kinds: frozenset[str] = META.item_kinds

    def command_set(self, name: str) -> list[str]:
        """Return the named show command set for IOS / IOS-XE."""
        if name not in _COMMAND_SETS:
            raise KeyError(f"Unknown command set {name!r} for vendor {self.vendor_id!r}")
        return list(_COMMAND_SETS[name])

    def arp_commands_for_vrfs(self, vrfs: Iterable[str]) -> list[str]:
        """Return IOS ARP show commands for global and each configured VRF (WP-22 T8(6)).

        T1 proved IOS has no ``show ip arp vrf *`` or ``vrf all`` syntax; each VRF must be
        queried individually with ``show ip arp vrf <name>``.
        """
        cmds = ["show ip arp"]
        seen: set[str] = set()
        for raw_vrf in sorted(vrfs):
            vrf = raw_vrf.strip()
            if not vrf or vrf.lower() == "default" or vrf in seen:
                continue
            if not _VRF_NAME_RE.fullmatch(vrf):
                raise ValueError(f"Invalid VRF name {raw_vrf!r} for IOS ARP command")
            seen.add(vrf)
            cmds.append(f"show ip arp vrf {vrf}")
        return cmds

    def parse(self, inputs: StateInputs) -> NetState:
        """Parse masked IOS / IOS-XE running-config and show outputs into ``NetState``."""
        return parse_ios_state(inputs)

    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands:
        """Switch/route CLI rendering for IOS / IOS-XE is implemented in WP-22 T14/T16."""
        raise NotImplementedError(
            f"CLI rendering for {step.item.kind!r} on {self.vendor_id} arrives in WP-22 T14/T16"
        )

    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState:
        """Model simulation for IOS / IOS-XE is implemented in WP-22 T14/T16."""
        raise NotImplementedError(
            f"Model simulation for {step.item.kind!r} on {self.vendor_id} arrives in WP-22 T14/T16"
        )

    def rules(self) -> list[SafetyRule]:
        """Return declarative IOS / IOS-XE safety rules."""
        return list(_SAFETY_RULES)

    def reserved_vlans(self, state: NetState) -> VlanSet:
        """Return VLAN 1 plus IOS reserved VLANs (1002-1005) from ``state``."""
        return state.reserved_vlans | VlanSet.parse("1")
