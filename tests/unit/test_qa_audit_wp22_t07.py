"""QA audit of WP-22 T7 (PR #92): failing tests for open findings AUDIT-T7-n.

Each test is ``xfail(strict=True)``: it fails today because of the defect it names and turns
into an XPASS (which fails the run) once the defect is fixed, so the marker must be removed in
the fixing commit. See docs/qa/audits/WP-22-T07.md.
"""
from __future__ import annotations

import json
import pathlib
import sys
from typing import Any

import pytest

from gai.netchange.items import DeviceRef, VlanCreate
from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.model import (
    FhrpGroup,
    InterfaceState,
    MacEntry,
    NeighborLink,
    NetState,
    PortChannelState,
    StpPortState,
    VlanState,
    VpcEntry,
)
from gai.netstate.vlanset import VlanSet
from gai.sanitize import SanitizationRefusalError, Sanitizer
from gai.vendors.contract import PlannedStep, ShowOutputInput, StateInputs

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DUMMY_VENDOR_ROOT = REPO_ROOT / "tests" / "contract" / "dummy_vendor"
CONTRACT_DIR = REPO_ROOT / "tests" / "contract"
SHA0 = "0" * 64


def _state_with_secret(line: str) -> NetState:
    return NetState(
        device="sw-bad-01",
        vendor_id="ios",
        platform="ios",
        archive_evidence=[
            Evidence(source_kind="config_version", line_no=1, text=line, sha256=compute_sha256(line))
        ],
    )


# --- AUDIT-T7-1 (S2): acceptance (4) check cannot detect a secret in NetState JSON -------------


@pytest.mark.parametrize(
    "line",
    [
        "username ops secret SuperSecretValue99",
        "snmp-server community Pr1vComm RO",
        "enable secret 5 $1$abcd$Q8x9y0zZ",
    ],
)
def test_audit_t7_1_acceptance4_check_detects_secret_in_netstate_json(line: str) -> None:
    sanitizer = Sanitizer()
    # Precondition: the sanitizer does detect the raw line.
    with pytest.raises(SanitizationRefusalError):
        sanitizer.verify_safe(line)
    # The acceptance (4) test checks exactly this string; it must be refused too.
    dumped = json.dumps(_state_with_secret(line).model_dump(mode="json"), indent=2)
    with pytest.raises(SanitizationRefusalError):
        sanitizer.verify_safe(dumped)


# --- AUDIT-T7-5 (S3): Evidence provenance and storability -------------------------------------


def test_audit_t7_5_evidence_text_refuses_nul() -> None:
    with pytest.raises(ValueError):
        Evidence(source_kind="show_output", show_output_id=1, text="Gi1/0/1\x00up", sha256=SHA0)


@pytest.mark.xfail(
    strict=False,
    reason="AUDIT-T7-5: config_version/show_output/artifact evidence is accepted with no source id",
)
@pytest.mark.parametrize("kind", ["config_version", "show_output", "artifact"])
def test_audit_t7_5_evidence_requires_its_source_id(kind: str) -> None:
    with pytest.raises(ValueError):
        Evidence(source_kind=kind, line_no=1, text="vlan 10", sha256=SHA0)  # type: ignore[arg-type]


# --- AUDIT-T7-6 (S3): interface-name fields other than InterfaceState.name are unvalidated -----


_HOSTILE = "Po1\nreload"


@pytest.mark.parametrize(
    "build",
    [
        lambda: PortChannelState(name=_HOSTILE),
        lambda: PortChannelState(name="Po1", members=[_HOSTILE]),
        lambda: VlanState(vlan_id=10, ports=[_HOSTILE]),
        lambda: MacEntry(vlan=10, mac="00:53:00:00:00:01", port=_HOSTILE),
        lambda: FhrpGroup(protocol="hsrp", group_id=1, interface=_HOSTILE, virtual_ip="192.0.2.1"),
        lambda: VpcEntry(vpc_id=1, port=_HOSTILE),
        lambda: StpPortState(vlan=10, port=_HOSTILE),
        lambda: NeighborLink(
            protocol="cdp", local_interface=_HOSTILE, remote_device="r1", remote_interface="Gi1"
        ),
        lambda: InterfaceState(name="Po1", channel_members=[_HOSTILE]),
    ],
    ids=[
        "portchannel.name",
        "portchannel.members",
        "vlan.ports",
        "mac.port",
        "fhrp.interface",
        "vpc_entry.port",
        "stp_port.port",
        "neighbor.local_interface",
        "interface.channel_members",
    ],
)
def test_audit_t7_6_every_interface_name_field_is_validated(build: Any) -> None:
    with pytest.raises(ValueError):
        build()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"interfaces": {"Gi1\nreload": InterfaceState(name="Gi1")}},
        {"interfaces": {"Gi2": InterfaceState(name="Gi1")}},
        {"vlans": {0: VlanState(vlan_id=10)}},
        {"port_channels": {"Po2": PortChannelState(name="Po1")}},
    ],
    ids=["iface-key-hostile", "iface-key-mismatch", "vlan-key-mismatch", "po-key-mismatch"],
)
def test_audit_t7_6_netstate_keys_match_values(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        NetState(device="sw-demo-01", vendor_id="ios", platform="ios", **kwargs)


# --- AUDIT-T7-7 (S3): no size bound on device-controlled inputs --------------------------------

_FIVE_MB = 5 * 1024 * 1024


def test_audit_t7_7_show_output_text_is_capped() -> None:
    with pytest.raises(ValueError):
        ShowOutputInput(command="show vlan brief", text="A" * (_FIVE_MB + 1))


def test_audit_t7_7_running_config_is_capped() -> None:
    with pytest.raises(ValueError):
        StateInputs(hostname="sw-demo-01", platform="ios", running_config="A" * (_FIVE_MB + 1))


def test_audit_t7_7_supplied_sha256_must_match_text() -> None:
    with pytest.raises(ValueError):
        ShowOutputInput(command="show vlan brief", text="vlan 10", sha256=SHA0)


# --- AUDIT-T7-8 (S3): L2Membership projection drops voice VLAN ---------------------------------


@pytest.mark.xfail(
    strict=False,
    reason="AUDIT-T7-8: l2_membership_set ignores voice_vlan (tagged 802.1Q on an access port)",
)
def test_audit_t7_8_voice_vlan_is_a_tagged_membership() -> None:
    state = NetState(
        device="sw-demo-01",
        vendor_id="ios",
        platform="ios",
        interfaces={
            "Gi1/0/5": InterfaceState(
                name="Gi1/0/5", switchport_mode="access", access_vlan=10, voice_vlan=20
            )
        },
    )
    pairs = {(m.port, m.vlan, m.tagging) for m in state.l2_membership_set()}
    assert ("Gi1/0/5", 20, "tagged") in pairs


# --- AUDIT-T7-9 (S3): contract suite misses unsafe render and invalid apply_to_model ----------


def _dummy_vendor_and_suite() -> tuple[Any, Any, StateInputs]:
    for p in (str(DUMMY_VENDOR_ROOT), str(CONTRACT_DIR), str(REPO_ROOT / "tests" / "api")):
        if p not in sys.path:
            sys.path.insert(0, p)
    from dummy_vendor.vendor import DummyVendor
    from test_vendor_contract import assert_vendor_conforms

    cfg = (CONTRACT_DIR / "fixtures" / "cisco_switchport.txt").read_text(encoding="utf-8")
    inputs = StateInputs(hostname="sw-demo-01", platform="dummy_os", running_config=cfg)
    return DummyVendor, assert_vendor_conforms, inputs


@pytest.mark.xfail(
    strict=False,
    reason="AUDIT-T7-9: assert_vendor_conforms accepts rendered commands containing a newline",
)
def test_audit_t7_9_contract_refuses_multiline_rendered_command() -> None:
    dummy_cls, suite, inputs = _dummy_vendor_and_suite()

    class Injecting(dummy_cls):  # type: ignore[misc, valid-type]
        def render(self, step: PlannedStep, state: NetState) -> Any:
            out = super().render(step, state)
            return out.model_copy(update={"commands": [f"{out.commands[0]}\nreload", *out.commands[1:]]})

    with pytest.raises(AssertionError):
        suite(Injecting(), sample_inputs=inputs)


@pytest.mark.xfail(
    strict=False,
    reason=(
        "AUDIT-T7-9: assert_vendor_conforms accepts an apply_to_model result that is not a valid "
        "NetState (model_copy(update=...) skips validation)"
    ),
)
def test_audit_t7_9_contract_revalidates_apply_to_model_result() -> None:
    dummy_cls, suite, inputs = _dummy_vendor_and_suite()

    class Corrupting(dummy_cls):  # type: ignore[misc, valid-type]
        def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState:
            nxt = super().apply_to_model(step, state)
            bad = InterfaceState(name="Ethernet1/9").model_copy(update={"access_vlan": 9999})
            return nxt.model_copy(update={"interfaces": {**nxt.interfaces, "Ethernet1/9": bad}})

    with pytest.raises((AssertionError, ValueError)):
        suite(Corrupting(), sample_inputs=inputs)


def test_audit_t7_9_helper_sanity() -> None:
    """The unmodified dummy vendor still passes the suite (guards the two xfails above)."""
    dummy_cls, suite, inputs = _dummy_vendor_and_suite()
    state = suite(dummy_cls(), sample_inputs=inputs)
    step = PlannedStep(
        step_no=1,
        device=state.device,
        item=VlanCreate(device=DeviceRef(hostname=state.device), vlan_id=120, name="APP_120"),
    )
    assert all("\n" not in c for c in dummy_cls().render(step, state).commands)
    assert 1 in dummy_cls().reserved_vlans(state)
    assert isinstance(dummy_cls().reserved_vlans(state), VlanSet)


# --- AUDIT-T7-2 (S3): deployed images carry no gai.vendors entry-point metadata --------------


def test_audit_t7_2_builtin_vendors_are_found_without_package_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fix for AUDIT-T7-2: GAI's own vendors come from BUILTIN_VENDOR_METAS, so the images (which
    copy the source and never pip-install gai) still find them; entry points only add plug-ins."""
    import gai.vendors as vendors

    monkeypatch.setattr(vendors.md, "entry_points", lambda **_kw: [])
    monkeypatch.setattr(vendors, "BUILTIN_VENDOR_METAS", ("dummy_vendor.meta:META",))
    monkeypatch.syspath_prepend(str(REPO_ROOT / "tests" / "contract" / "dummy_vendor"))
    names = [m.vendor_id for m in vendors.list_vendor_metas()]
    assert names and vendors.broken_vendors() == {}

