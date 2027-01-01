"""Vendor contract suite and WP-22 T7 acceptance tests."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import textwrap

import httpx
import pytest
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.netchange.items import CHANGE_ITEM_KINDS, DeviceRef, TrunkVlanAdd, VlanCreate
from gai.netstate.evidence import Evidence, compute_sha256
from gai.netstate.model import InterfaceState, L2Membership, NetState, VlanState
from gai.netstate.vlanset import VlanSet
from gai.sanitize import SanitizationRefusalError, Sanitizer
from gai.vendors import (
    get_vendor,
    get_vendor_for_platform,
    list_vendor_metas,
)
from gai.vendors.contract import (
    VENDOR_CAPABILITIES,
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    StateInputs,
    VendorMeta,
    VendorModule,
)

TESTS_API_DIR = pathlib.Path(__file__).resolve().parents[1] / "api"
if str(TESTS_API_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_API_DIR))

from helpers import (  # noqa: E402
    TEST_AUDIENCE,
    TEST_ISSUER,
    TEST_JWKS_URL,
    ConfigurableReadinessChecker,
    FakeClock,
    KeyPair,
    MockJwksServer,
    RecordingAuditWriter,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES_DIR = pathlib.Path(__file__).resolve().parent / "fixtures"
DUMMY_VENDOR_ROOT = pathlib.Path(__file__).resolve().parent / "dummy_vendor"
NETSTATE_T1_ROOT = REPO_ROOT / "tests" / "fixtures" / "netstate"


def _hash_tree(dirs: tuple[str, ...]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel_dir in dirs:
        base = REPO_ROOT / rel_dir
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                hashes[path.relative_to(REPO_ROOT).as_posix()] = hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
    return hashes


def _install_dummy_entrypoint(tmp_path: pathlib.Path) -> pathlib.Path:
    dist_info = tmp_path / "dummy_vendor-0.1.0.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: dummy-vendor\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (dist_info / "entry_points.txt").write_text(
        "[gai.vendors]\ndummy = dummy_vendor.meta:META\n",
        encoding="utf-8",
    )
    return dist_info


def assert_vendor_conforms(vendor: VendorModule, *, sample_inputs: StateInputs) -> NetState:
    """Reusable vendor contract suite verifying every VendorModule invariant."""
    assert isinstance(vendor, VendorModule)
    assert isinstance(vendor.vendor_id, str) and vendor.vendor_id
    assert isinstance(vendor.platforms, frozenset) and vendor.platforms
    assert isinstance(vendor.capabilities, frozenset)
    assert vendor.capabilities <= set(VENDOR_CAPABILITIES)
    assert isinstance(vendor.item_kinds, frozenset)
    assert vendor.item_kinds <= set(CHANGE_ITEM_KINDS)

    cmds = vendor.command_set("l2-l3-state")
    assert isinstance(cmds, list) and all(isinstance(c, str) and c for c in cmds)

    state = vendor.parse(sample_inputs)
    assert isinstance(state, NetState)
    assert state.vendor_id == vendor.vendor_id
    assert state.device == sample_inputs.hostname
    assert state.platform == sample_inputs.platform
    assert state.state_sha256() == state.state_sha256()

    reserved = vendor.reserved_vlans(state)
    assert isinstance(reserved, VlanSet)
    assert 1 in reserved

    rules = vendor.rules()
    assert isinstance(rules, list)
    assert all(isinstance(r, SafetyRule) for r in rules)

    if "switch_plan" in vendor.capabilities and "vlan_create" in vendor.item_kinds:
        step = PlannedStep(
            step_no=1,
            device=state.device,
            item=VlanCreate(device=DeviceRef(hostname=state.device), vlan_id=120, name="APP_120"),
        )
        rendered = vendor.render(step, state)
        assert isinstance(rendered, DeviceCommands)
        assert rendered.device == state.device
        assert rendered.vendor_id == vendor.vendor_id
        assert rendered.commands
        assert rendered.backout_commands

        before_hash = state.state_sha256()
        next_state = vendor.apply_to_model(step, state)
        assert isinstance(next_state, NetState)
        assert state.state_sha256() == before_hash, "apply_to_model must not mutate input NetState"
        assert 120 in next_state.vlans
        assert 120 not in state.vlans

    if "switch_plan" in vendor.capabilities and "trunk_vlan_add" in vendor.item_kinds:
        step2 = PlannedStep(
            step_no=2,
            device=state.device,
            item=TrunkVlanAdd(
                device=DeviceRef(hostname=state.device),
                interface="Ethernet1/2",
                vlans=VlanSet.parse("40"),
            ),
        )
        rendered2 = vendor.render(step2, state)
        assert rendered2.commands and rendered2.backout_commands
        next_state2 = vendor.apply_to_model(step2, state)
        assert 40 in (next_state2.interfaces["Ethernet1/2"].allowed_vlans or VlanSet.none())

    return state


def _parse_cisco_switchport_fixture(path: pathlib.Path) -> NetState:
    text = path.read_text(encoding="utf-8")
    sha = compute_sha256(text)
    interfaces: dict[str, InterfaceState] = {}
    vlans: dict[int, VlanState] = {}
    cur_vlan: int | None = None
    cur_if: str | None = None
    slots: dict[str, dict[str, object]] = {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line == "!":
            cur_vlan = None
            cur_if = None
            continue
        ev = Evidence(source_kind="config_version", line_no=lineno, text=line, sha256=sha)
        if line.startswith("vlan "):
            vid = int(line.split()[1])
            cur_vlan = vid
            vlans[vid] = VlanState(vlan_id=vid, status="active", evidence=[ev])
        elif cur_vlan is not None and line.startswith("name "):
            v = vlans[cur_vlan]
            vlans[cur_vlan] = v.model_copy(
                update={"name": line.split(None, 1)[1], "evidence": [*v.evidence, ev]}
            )
        elif line.startswith("interface "):
            cur_if = line.split(None, 1)[1]
            slots.setdefault(cur_if, {"evidence": []})["evidence"].append(ev)  # type: ignore[attr-defined]
        elif cur_if is not None:
            slot = slots[cur_if]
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

    for name, d in slots.items():
        interfaces[name] = InterfaceState(
            name=name,
            status="up",
            switchport_mode=d.get("mode", "unknown"),  # type: ignore[arg-type]
            access_vlan=d.get("access_vlan"),  # type: ignore[arg-type]
            native_vlan=d.get("native_vlan"),  # type: ignore[arg-type]
            allowed_vlans=d.get("allowed_vlans"),  # type: ignore[arg-type]
            evidence=d["evidence"],  # type: ignore[arg-type]
        )
    return NetState(
        device="sw-demo-01",
        vendor_id="ios",
        platform="ios",
        vlans=vlans,
        interfaces=interfaces,
    )


def _parse_fortios_vlan_if_fixture(path: pathlib.Path) -> NetState:
    text = path.read_text(encoding="utf-8")
    sha = compute_sha256(text)
    in_if_block = False
    cur_edit: str | None = None
    entries: dict[str, dict[str, object]] = {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line == "config system interface":
            in_if_block = True
            continue
        if in_if_block and line == "end":
            in_if_block = False
            cur_edit = None
            continue
        if not in_if_block:
            continue
        ev = Evidence(source_kind="config_version", line_no=lineno, text=line, sha256=sha)
        if line.startswith("edit "):
            cur_edit = line.split(None, 1)[1].strip('"')
            entries[cur_edit] = {"evidence": [ev]}
        elif line == "next":
            cur_edit = None
        elif cur_edit is not None:
            entries[cur_edit]["evidence"].append(ev)  # type: ignore[attr-defined]
            if line.startswith("set vlanid "):
                entries[cur_edit]["vlanid"] = int(line.rsplit(None, 1)[-1])
            elif line.startswith("set interface "):
                entries[cur_edit]["parent"] = line.split(None, 2)[2].strip('"')

    port_native: dict[str, int] = {}
    port_tagged: dict[str, set[int]] = {}
    port_evidence: dict[str, list[Evidence]] = {}
    for name, info in entries.items():
        vid = int(info["vlanid"])  # type: ignore[arg-type]
        evs: list[Evidence] = info["evidence"]  # type: ignore[assignment]
        if "parent" in info:
            parent = str(info["parent"])
            port_tagged.setdefault(parent, set()).add(vid)
            port_evidence.setdefault(parent, []).extend(evs)
        else:
            port_native[name] = vid
            port_evidence.setdefault(name, []).extend(evs)

    interfaces: dict[str, InterfaceState] = {}
    for port in sorted(set(port_native) | set(port_tagged)):
        tagged = port_tagged.get(port, set())
        native = port_native.get(port)
        if tagged:
            all_ids = set(tagged) | ({native} if native is not None else set())
            interfaces[port] = InterfaceState(
                name=port,
                status="up",
                switchport_mode="trunk",
                native_vlan=native,
                allowed_vlans=VlanSet.from_ids(all_ids),
                evidence=port_evidence[port],
            )
        else:
            interfaces[port] = InterfaceState(
                name=port,
                status="up",
                switchport_mode="access",
                access_vlan=native,
                evidence=port_evidence[port],
            )
    return NetState(
        device="fw-demo-01",
        vendor_id="fortios",
        platform="fortios",
        interfaces=interfaces,
    )


def _parse_routeros_bridge_vlan_fixture(path: pathlib.Path) -> NetState:
    text = path.read_text(encoding="utf-8")
    sha = compute_sha256(text)
    section = ""
    pvid_map: dict[str, int] = {}
    tagged_map: dict[str, set[int]] = {}
    untagged_map: dict[str, set[int]] = {}
    ev_map: dict[str, list[Evidence]] = {}

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("/"):
            section = line
            continue
        ev = Evidence(source_kind="config_version", line_no=lineno, text=line, sha256=sha)
        tokens = dict(tok.split("=", 1) for tok in line.split() if "=" in tok)
        if section == "/interface bridge port" and "interface" in tokens and "pvid" in tokens:
            port = tokens["interface"]
            pvid_map[port] = int(tokens["pvid"])
            ev_map.setdefault(port, []).append(ev)
        elif section == "/interface bridge vlan" and "vlan-ids" in tokens:
            vids = VlanSet.parse(tokens["vlan-ids"]).to_list()
            for port in tokens.get("untagged", "").split(","):
                if port:
                    untagged_map.setdefault(port, set()).update(vids)
                    ev_map.setdefault(port, []).append(ev)
            for port in tokens.get("tagged", "").split(","):
                if port:
                    tagged_map.setdefault(port, set()).update(vids)
                    ev_map.setdefault(port, []).append(ev)

    interfaces: dict[str, InterfaceState] = {}
    all_ports = sorted(set(pvid_map) | set(tagged_map) | set(untagged_map))
    for port in all_ports:
        tagged = tagged_map.get(port, set())
        untagged = untagged_map.get(port, set())
        native = pvid_map.get(port) or (min(untagged) if untagged else None)
        if tagged:
            interfaces[port] = InterfaceState(
                name=port,
                status="up",
                switchport_mode="trunk",
                native_vlan=native,
                allowed_vlans=VlanSet.from_ids(tagged | untagged),
                evidence=ev_map[port],
            )
        else:
            interfaces[port] = InterfaceState(
                name=port,
                status="up",
                switchport_mode="access",
                access_vlan=native,
                evidence=ev_map[port],
            )
    return NetState(
        device="rt-demo-01",
        vendor_id="routeros",
        platform="routeros",
        interfaces=interfaces,
    )


def test_t7_acceptance_1_dummy_vendor_entrypoint_without_core_edits(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Acceptance (1): dummy vendor registered solely via entry point passes suite & API."""
    protected_dirs = ("gai/netstate", "gai/netchange", "gai/api", "gai/vendors", "web")
    hashes_before = _hash_tree(protected_dirs)

    _install_dummy_entrypoint(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.syspath_prepend(str(DUMMY_VENDOR_ROOT))

    metas = list_vendor_metas()
    dummy_metas = [m for m in metas if m.vendor_id == "dummy"]
    assert len(dummy_metas) == 1
    assert isinstance(dummy_metas[0], VendorMeta)

    vendor = get_vendor("dummy")
    assert get_vendor_for_platform("dummy_os").vendor_id == "dummy"

    sample_cfg = (FIXTURES_DIR / "cisco_switchport.txt").read_text(encoding="utf-8")
    inputs = StateInputs(
        hostname="sw-demo-01",
        platform="dummy_os",
        running_config=sample_cfg,
        config_version_id=10,
        config_collected_at=datetime.datetime(2027, 1, 1, 0, 0, tzinfo=datetime.UTC),
    )
    assert_vendor_conforms(vendor, sample_inputs=inputs)

    # Also verify dummy vendor appears in GET /api/v1/network/capabilities
    kp = KeyPair.generate("kid-contract")
    jwks_srv = MockJwksServer(active_keys=[kp])
    settings = ApiSettings(
        oidc_issuer=TEST_ISSUER,
        oidc_jwks_url=TEST_JWKS_URL,
        oidc_audience=TEST_AUDIENCE,
        jwks_cache_ttl_seconds=300,
        jwks_refresh_cooldown_seconds=10,
        step_up_acr="gai-step-up",
        step_up_max_age_seconds=300,
        temporal_address="198.51.100.10:7233",
        cors_origins=("https://portal.example.com",),
        readiness_timeout_seconds=1.0,
    )
    http_client = httpx.Client(transport=httpx.MockTransport(jwks_srv.handle))
    jwks_client = JwksClient(
        jwks_url=settings.oidc_jwks_url,
        cache_ttl_seconds=300,
        cooldown_seconds=10,
        http_client=http_client,
        clock=FakeClock(1000.0),
    )
    try:
        app = create_app(
            settings=settings,
            jwks_client=jwks_client,
            audit_writer=RecordingAuditWriter(),
            readiness_checker=ConfigurableReadinessChecker(),
        )
        tok = kp.mint_token(roles=["gai-engineer"])
        with TestClient(app) as tc:
            resp = tc.get("/api/v1/network/capabilities", headers={"Authorization": f"Bearer {tok}"})
            assert resp.status_code == 200
            vendors = resp.json()["vendors"]
            dummy_entries = [v for v in vendors if v["vendor_id"] == "dummy"]
            assert len(dummy_entries) == 1
            assert dummy_entries[0]["platforms"] == ["dummy_os"]
            assert set(dummy_entries[0]["capabilities"]) == {"parse", "l2_check", "switch_plan"}
            assert set(dummy_entries[0]["item_kinds"]) == {"vlan_create", "trunk_vlan_add"}
    finally:
        jwks_client.close()

    hashes_after = _hash_tree(protected_dirs)
    assert hashes_after == hashes_before


def test_t7_acceptance_2_ast_guard_refuses_vendor_import_in_netchange(
    tmp_path: pathlib.Path,
) -> None:
    """Acceptance (2): AST guard passes on repo and refuses vendor imports in gai/netchange."""
    guards_dir = str(REPO_ROOT / "tests" / "guards")
    if guards_dir not in sys.path:
        sys.path.insert(0, guards_dir)
    import test_netchange_no_vendor_import as guard

    guard.test_netchange_and_netstate_never_import_vendors()
    bad = tmp_path / "gai" / "netchange" / "planted.py"
    bad.parent.mkdir(parents=True)
    bad.write_text("from gai.vendors.ios import parse\n", encoding="utf-8")
    hits = guard.find_vendor_import_violations([bad], root=tmp_path)
    assert hits and "gai.vendors.ios" in hits[0]


def test_t7_acceptance_3_l2_membership_equivalence_across_three_vendors() -> None:
    """Acceptance (3): Cisco, FortiOS, and RouterOS fixture states produce the same L2Membership set."""
    cisco_state = _parse_cisco_switchport_fixture(FIXTURES_DIR / "cisco_switchport.txt")
    fortios_state = _parse_fortios_vlan_if_fixture(FIXTURES_DIR / "fortios_vlan_if.txt")
    routeros_state = _parse_routeros_bridge_vlan_fixture(FIXTURES_DIR / "routeros_bridge_vlan.rsc")

    expected = frozenset(
        {
            L2Membership(port="Ethernet1/1", vlan=10, tagging="untagged"),
            L2Membership(port="Ethernet1/2", vlan=10, tagging="untagged"),
            L2Membership(port="Ethernet1/2", vlan=20, tagging="tagged"),
            L2Membership(port="Ethernet1/2", vlan=30, tagging="tagged"),
        }
    )

    assert cisco_state.l2_membership_set() == expected
    assert fortios_state.l2_membership_set() == expected
    assert routeros_state.l2_membership_set() == expected


def test_t7_acceptance_4_no_secret_pattern_in_fixture_netstate_json() -> None:
    """Acceptance (4): no secret pattern in any fixture NetState JSON."""
    sanitizer = Sanitizer()
    states = [
        _parse_cisco_switchport_fixture(FIXTURES_DIR / "cisco_switchport.txt"),
        _parse_fortios_vlan_if_fixture(FIXTURES_DIR / "fortios_vlan_if.txt"),
        _parse_routeros_bridge_vlan_fixture(FIXTURES_DIR / "routeros_bridge_vlan.rsc"),
    ]
    for state in states:
        dumped = json.dumps(state.model_dump(mode="json"), indent=2)
        sanitizer.verify_safe(dumped)

    # Also verify Evidence built from sanitized T1 fixtures stays secret-free in NetState JSON.
    t1_sample = NETSTATE_T1_ROOT / "ios" / "normal" / "ios-sw-01" / "show_running-config.txt"
    if t1_sample.is_file():
        raw = t1_sample.read_text(encoding="utf-8")
        sha = compute_sha256(raw)
        evs = [
            Evidence(source_kind="config_version", line_no=idx, text=line[:2000], sha256=sha)
            for idx, line in enumerate(raw.splitlines(), 1)
            if line.strip()
        ]
        t1_state = NetState(
            device="ios-sw-01",
            vendor_id="ios",
            platform="ios",
            archive_evidence=evs[:50],
        )
        sanitizer.verify_safe(json.dumps(t1_state.model_dump(mode="json"), indent=2))

    # Negative self-test: a planted unmasked secret line must fail verify_safe.
    dirty_state = NetState(
        device="sw-bad-01",
        vendor_id="ios",
        platform="ios",
        archive_evidence=[
            Evidence(
                source_kind="config_version",
                line_no=1,
                text="username ops secret SuperSecretValue99",
                sha256=compute_sha256("username ops secret SuperSecretValue99"),
            )
        ],
    )
    dirty_json = "\n".join(
        str(ev["text"]) for ev in dirty_state.model_dump(mode="json")["archive_evidence"]
    )
    with pytest.raises(SanitizationRefusalError):
        sanitizer.verify_safe(dirty_json)


def test_t7_acceptance_5_capabilities_route_leaves_parsers_unloaded_in_subprocess(
    tmp_path: pathlib.Path,
) -> None:
    """Acceptance (5): GET /network/capabilities leaves textfsm, ntc_templates, openpyxl out of sys.modules."""
    _install_dummy_entrypoint(tmp_path)
    env = dict(os.environ)
    pp_parts = [str(tmp_path), str(DUMMY_VENDOR_ROOT), str(REPO_ROOT)]
    if env.get("PYTHONPATH"):
        pp_parts.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(pp_parts)

    code = textwrap.dedent(
        """
        import sys
        import pathlib
        import httpx
        from fastapi.testclient import TestClient
        from gai.api.app import create_app
        from gai.api.auth import JwksClient
        from gai.api.config import ApiSettings

        sys.path.insert(0, str(pathlib.Path("tests/api").resolve()))
        from helpers import (
            TEST_AUDIENCE, TEST_ISSUER, TEST_JWKS_URL,
            ConfigurableReadinessChecker, FakeClock, KeyPair, MockJwksServer, RecordingAuditWriter,
        )

        kp = KeyPair.generate("kid-sub")
        srv = MockJwksServer(active_keys=[kp])
        settings = ApiSettings(
            oidc_issuer=TEST_ISSUER,
            oidc_jwks_url=TEST_JWKS_URL,
            oidc_audience=TEST_AUDIENCE,
            jwks_cache_ttl_seconds=300,
            jwks_refresh_cooldown_seconds=10,
            step_up_acr="gai-step-up",
            step_up_max_age_seconds=300,
            temporal_address="198.51.100.10:7233",
            cors_origins=("https://portal.example.com",),
            readiness_timeout_seconds=1.0,
        )
        http_client = httpx.Client(transport=httpx.MockTransport(srv.handle))
        jwks_client = JwksClient(
            jwks_url=settings.oidc_jwks_url,
            cache_ttl_seconds=300,
            cooldown_seconds=10,
            http_client=http_client,
            clock=FakeClock(1000.0),
        )
        try:
            app = create_app(
                settings=settings,
                jwks_client=jwks_client,
                audit_writer=RecordingAuditWriter(),
                readiness_checker=ConfigurableReadinessChecker(),
            )
            tok = kp.mint_token(roles=["gai-engineer"])
            with TestClient(app) as tc:
                resp = tc.get("/api/v1/network/capabilities", headers={"Authorization": f"Bearer {tok}"})
                assert resp.status_code == 200, resp.text
                ids = [v["vendor_id"] for v in resp.json()["vendors"]]
                assert "dummy" in ids, ids
        finally:
            jwks_client.close()

        for forbidden in ("textfsm", "ntc_templates", "openpyxl", "defusedxml", "dummy_vendor.vendor"):
            assert forbidden not in sys.modules, f"{forbidden} unexpectedly imported in API process"
        print("OK")
        """
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip().endswith("OK")
