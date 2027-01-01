"""Cisco NX-OS VendorModule implementation (WP-22 T9)."""
from __future__ import annotations

from gai.netstate.model import NetState
from gai.netstate.vlanset import VlanSet
from gai.vendors.contract import (
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    StateInputs,
    VendorCapability,
)
from gai.vendors.nxos.meta import META
from gai.vendors.nxos.parse import parse_nxos_state

_COMMAND_SETS: dict[str, list[str]] = {
    "l2-l3-state": [
        "show vlan brief",
        "show vtp status",
        "show interface trunk",
        "show interface switchport",
        "show port-channel summary",
        "show vpc",
        "show vpc brief",
        "show vpc consistency-parameters global",
        "show vpc consistency-parameters vlans",
        "show spanning-tree",
        "show spanning-tree summary",
        "show cdp neighbors detail",
        "show lldp neighbors detail",
        "show mac address-table",
        "show ip arp",
        "show ip arp detail vrf all",
        "show ip interface brief vrf all",
        "show interface status",
        "show ip route vrf all",
        "show hsrp all",
        "show vrrp",
    ],
    "baseline": [
        "show version",
        "show inventory",
        "show interface status",
        "show ip interface brief",
        "show cdp neighbors",
        "show lldp neighbors",
        "show vlan brief",
        "show spanning-tree summary",
    ],
}

_SAFETY_RULES: tuple[SafetyRule, ...] = (
    SafetyRule(
        rule_id="SR-2",
        title="Reserved VLANs refused",
        severity="block",
        overridable=False,
        description="VLAN 1 and the configured NX-OS reserved VLAN range (default 3968-4094) are refused.",
    ),
    SafetyRule(
        rule_id="SR-8",
        title="vPC pair symmetry",
        severity="block",
        overridable=False,
        description="vPC port-channels and peer-links must be planned across both peers in one plan.",
    ),
    SafetyRule(
        rule_id="SR-18",
        title="vPC pre-existing asymmetry",
        severity="block",
        overridable=False,
        description=(
            "Pre-existing vPC inconsistency blocks changes unless a confirmed repair item precedes them."
        ),
    ),
)


class NxosVendor:
    """Cisco NX-OS ``VendorModule`` plugin (parsers and vPC state in T9; render in T14/T16)."""

    vendor_id: str = META.vendor_id
    platforms: frozenset[str] = META.platforms
    capabilities: frozenset[VendorCapability] = META.capabilities
    item_kinds: frozenset[str] = META.item_kinds

    def command_set(self, name: str) -> list[str]:
        """Return the named show command set for NX-OS."""
        if name not in _COMMAND_SETS:
            raise KeyError(f"Unknown command set {name!r} for vendor {self.vendor_id!r}")
        return list(_COMMAND_SETS[name])

    def parse(self, inputs: StateInputs) -> NetState:
        """Parse masked NX-OS running-config and show outputs into ``NetState``."""
        return parse_nxos_state(inputs)

    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands:
        """Switch/route CLI rendering for NX-OS is implemented in WP-22 T14/T16."""
        raise NotImplementedError(
            f"CLI rendering for {step.item.kind!r} on {self.vendor_id} arrives in WP-22 T14/T16"
        )

    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState:
        """Model simulation for NX-OS is implemented in WP-22 T14/T16."""
        raise NotImplementedError(
            f"Model simulation for {step.item.kind!r} on {self.vendor_id} arrives in WP-22 T14/T16"
        )

    def rules(self) -> list[SafetyRule]:
        """Return declarative NX-OS safety rules."""
        return list(_SAFETY_RULES)

    def reserved_vlans(self, state: NetState) -> VlanSet:
        """Return VLAN 1 plus the NX-OS reserved VLAN range from ``state``."""
        return state.reserved_vlans | VlanSet.parse("1")
