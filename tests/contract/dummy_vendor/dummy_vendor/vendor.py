"""Reference VendorModule implementation for WP-22 T7 contract tests."""
from __future__ import annotations

from gai.netchange.items import TrunkVlanAdd, VlanCreate
from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.model import InterfaceState, NetState, VlanState
from gai.netstate.vlanset import VlanSet
from gai.vendors.contract import (
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    StateInputs,
    VendorCapability,
)

_COMMAND_SETS: dict[str, list[str]] = {
    "l2-l3-state": [
        "show version",
        "show vlan brief",
        "show interfaces switchport",
    ],
}


class DummyVendor:
    """Minimal vendor module conforming to ``gai.vendors.contract.VendorModule``."""

    vendor_id: str = "dummy"
    platforms: frozenset[str] = frozenset({"dummy_os"})
    capabilities: frozenset[VendorCapability] = frozenset({"parse", "l2_check", "switch_plan"})
    item_kinds: frozenset[str] = frozenset({"vlan_create", "trunk_vlan_add"})

    def command_set(self, name: str) -> list[str]:
        if name not in _COMMAND_SETS:
            raise KeyError(f"Unknown command set {name!r} for vendor {self.vendor_id!r}")
        return list(_COMMAND_SETS[name])

    def parse(self, inputs: StateInputs) -> NetState:
        cfg_text = inputs.running_config or ""
        cfg_sha = inputs.config_sha256 or compute_sha256(cfg_text)
        vlans: dict[int, VlanState] = {}
        interfaces: dict[str, InterfaceState] = {}

        current_vlan: int | None = None
        current_if: str | None = None
        if_data: dict[str, dict[str, object]] = {}

        for lineno, raw in enumerate(cfg_text.splitlines(), 1):
            line = raw.strip()
            if not line or line == "!":
                current_vlan = None
                current_if = None
                continue
            ev = Evidence(
                source_kind="config_version",
                config_version_id=inputs.config_version_id,
                line_no=lineno,
                text=line,
                sha256=cfg_sha,
                collected_at=inputs.config_collected_at,
            )
            if line.startswith("vlan "):
                vid = int(line.split()[1])
                current_vlan = vid
                vlans[vid] = VlanState(vlan_id=vid, status="active", evidence=[ev])
            elif current_vlan is not None and line.startswith("name "):
                v = vlans[current_vlan]
                vlans[current_vlan] = v.model_copy(
                    update={"name": line.split(None, 1)[1], "evidence": [*v.evidence, ev]}
                )
            elif line.startswith("interface "):
                current_if = line.split(None, 1)[1]
                if_data.setdefault(current_if, {"evidence": []})
                if_data[current_if]["evidence"].append(ev)  # type: ignore[attr-defined]
            elif current_if is not None:
                slot = if_data[current_if]
                slot["evidence"].append(ev)  # type: ignore[attr-defined]
                if line == "switchport mode access":
                    slot["mode"] = "access"
                elif line == "switchport mode trunk":
                    slot["mode"] = "trunk"
                elif line.startswith("switchport access vlan "):
                    slot["access_vlan"] = int(line.rsplit(None, 1)[-1])
                elif line.startswith("switchport trunk native vlan "):
                    slot["native_vlan"] = int(line.rsplit(None, 1)[-1])
                elif line.startswith("switchport trunk allowed vlan "):
                    slot["allowed_vlans"] = VlanSet.parse(line.split("allowed vlan ", 1)[1])

        for name, data in if_data.items():
            interfaces[name] = InterfaceState(
                name=name,
                status="up",
                switchport_mode=data.get("mode", "unknown"),  # type: ignore[arg-type]
                access_vlan=data.get("access_vlan"),  # type: ignore[arg-type]
                native_vlan=data.get("native_vlan"),  # type: ignore[arg-type]
                allowed_vlans=data.get("allowed_vlans"),  # type: ignore[arg-type]
                evidence=data["evidence"],  # type: ignore[arg-type]
            )

        return NetState(
            device=inputs.hostname,
            device_id=inputs.device_id,
            vendor_id=self.vendor_id,
            platform=inputs.platform,
            config_version_id=inputs.config_version_id,
            oldest_input_at=inputs.config_collected_at,
            vlans=vlans,
            reserved_vlans=VlanSet.parse("1"),
            interfaces=interfaces,
        )

    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands:
        item = step.item
        if isinstance(item, VlanCreate):
            return DeviceCommands(
                device=state.device,
                vendor_id=self.vendor_id,
                step_no=step.step_no,
                commands=[f"vlan {item.vlan_id}", f"name {item.name}"],
                backout_commands=[f"no vlan {item.vlan_id}"],
                pre_checks=[f"show vlan id {item.vlan_id}"],
                post_checks=[f"show vlan id {item.vlan_id}"],
            )
        if isinstance(item, TrunkVlanAdd):
            vlans_str = item.vlans.compress()
            return DeviceCommands(
                device=state.device,
                vendor_id=self.vendor_id,
                step_no=step.step_no,
                commands=[
                    f"interface {item.interface}",
                    f"switchport trunk allowed vlan add {vlans_str}",
                ],
                backout_commands=[
                    f"interface {item.interface}",
                    f"switchport trunk allowed vlan remove {vlans_str}",
                ],
                pre_checks=[f"show interfaces {item.interface} switchport"],
                post_checks=[f"show interfaces {item.interface} switchport"],
            )
        raise ValueError(f"Unsupported item kind {item.kind!r} for {self.vendor_id}")

    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState:
        item = step.item
        if isinstance(item, VlanCreate):
            new_vlans = dict(state.vlans)
            new_vlans[item.vlan_id] = VlanState(
                vlan_id=item.vlan_id,
                name=item.name,
                status="active",
            )
            return state.model_copy(update={"vlans": new_vlans})
        if isinstance(item, TrunkVlanAdd):
            new_ifaces = dict(state.interfaces)
            existing = new_ifaces.get(
                item.interface,
                InterfaceState(name=item.interface, switchport_mode="trunk", allowed_vlans=VlanSet.none()),
            )
            current_allowed = existing.allowed_vlans or VlanSet.none()
            new_ifaces[item.interface] = existing.model_copy(
                update={
                    "switchport_mode": "trunk",
                    "allowed_vlans": current_allowed | item.vlans,
                }
            )
            return state.model_copy(update={"interfaces": new_ifaces})
        raise ValueError(f"Unsupported item kind {item.kind!r} for {self.vendor_id}")

    def rules(self) -> list[SafetyRule]:
        return [
            SafetyRule(
                rule_id="SR-2",
                title="Reserved VLANs refused",
                severity="block",
                overridable=False,
                description="Do not create or remove reserved VLANs.",
            )
        ]

    def reserved_vlans(self, state: NetState) -> VlanSet:
        return state.reserved_vlans | VlanSet.parse("1")
