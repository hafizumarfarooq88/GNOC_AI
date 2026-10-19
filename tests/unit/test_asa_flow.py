"""ASA read-only path on the synthetic lab in tests/fixtures/asa/demo."""
from pathlib import Path

import pytest

from gai.asa.discovery import collect
from gai.asa.flow import Flow, check_flow
from gai.asa.parse import parse_packet_tracer, parse_show_access_list, parse_show_route
from gai.asa.prepare import own_addresses, prepare, trace_command
from gai.asa.session import ReadOnlyViolation, ReplaySession, check_read_only

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"


@pytest.fixture(scope="module")
def disc():
    return collect(ReplaySession(LAB, host="fw-dc1-edge01"))


def check(disc, src, dst, proto="tcp", port="any"):
    return check_flow(Flow(source=src, destination=dst, protocol=proto, port=port),
                      disc.config, disc.routes, disc.acls)


def test_discovery(disc):
    assert disc.name == "FW-DC1-EDGE01"
    assert disc.version.version == "9.16(4)" and disc.version.model == "ASAv"
    named = {i.nameif: i for i in disc.config.interfaces if i.nameif}
    assert named["dmz-web"].network == "10.20.10.0/24" and named["dmz-web"].security_level == 50
    assert named["dmz-app"].vlan == 220
    assert disc.config.access_groups_in == {"outside": "outside_access_in", "inside": "inside_access_in",
                                            "dmz-web": "dmz-web_access_in"}
    assert disc.config.network_objects["DMZ_APP_DB"] == "host 10.20.20.50"


def test_routes_include_dynamic_and_ecmp(disc):
    ospf = [r for r in disc.routes if r.prefix == "10.40.0.0/16"]
    assert {r.next_hop for r in ospf} == {"10.10.0.253", "10.10.0.252"}
    assert all(r.interface == "inside" for r in ospf)


def test_object_groups_are_evaluated_through_expansion(disc):
    lines = [a for a in disc.acls["inside_access_in"] if a.line == 2]
    assert len(lines) == 8  # 2 sources x 2 servers x 2 ports
    assert all("object-group WEB_CLIENTS" in a.text for a in lines)


@pytest.mark.parametrize(("src", "dst", "port", "verdict", "line"), [
    ("10.10.0.25", "10.20.10.10", "443", "permitted", 2),
    ("10.10.0.0/24", "10.20.10.11", "80", "permitted", 2),
    ("10.10.0.25", "10.20.10.10", "22", "denied_implicit", 4),
    ("10.10.0.25", "10.20.20.30", "8443", "denied_implicit", 4),
    ("10.10.0.25", "10.20.20.50", "1521", "denied_explicit", 3),
    ("10.0.0.0/8", "10.20.10.10", "443", "partial", 4),
])
def test_verdicts(disc, src, dst, port, verdict, line):
    c = check(disc, src, dst, port=port)
    assert c.verdict == verdict, c.reason
    assert c.matched_rule is not None and c.matched_rule.line == line


def test_not_in_path_and_security_levels(disc):
    assert check(disc, "10.40.5.5", "10.10.0.30", port="22").verdict == "not_in_path"
    # dmz-app has no ACL: security levels decide (60 -> 50 allowed, 60 -> 100 not).
    assert check(disc, "10.20.20.5", "10.20.10.10", port="443").verdict == "permitted"
    c = check(disc, "10.20.20.5", "10.10.0.30", port="22")
    assert c.verdict == "needs_engineer" and "binding a new ACL" in c.reason


def test_inactive_and_time_range_lines_never_match():
    text = (
        "access-list A line 1 extended permit tcp any host 10.0.0.1 eq https (inactive) (hitcnt=0) 0x1\n"
        "access-list A line 2 extended permit tcp any host 10.0.0.1 eq https time-range WORK (hitcnt=0) 0x2\n"
        "access-list A line 3 extended deny ip any any (hitcnt=0) 0x3\n"
    )
    from gai.asa.flow import evaluate_acl
    d = evaluate_acl(parse_show_access_list(text)["A"], Flow(source="10.9.9.9", destination="10.0.0.1", port="443"))
    assert d.action == "deny" and d.rule and d.rule.line == 3
    assert [r.line for r in d.unknown] == [2]


def test_prepared_change_inserts_above_the_deny(disc):
    c = check(disc, "10.10.0.25", "10.20.20.30", port="8443")
    ch = prepare(disc, c, "FCR-1", "app")
    assert ch.status == "ready"
    assert "access-list inside_access_in line 4 remark FCR-1 app" in ch.commands
    assert ("access-list inside_access_in line 5 extended permit tcp object GAI_H_10.10.0.25 "
            "object GAI_H_10.20.20.30 eq 8443") in ch.commands
    assert ch.rollback[0] == ("no access-list inside_access_in extended permit tcp object GAI_H_10.10.0.25 "
                              "object GAI_H_10.20.20.30 eq 8443")
    assert ch.rollback.index("no object network GAI_H_10.10.0.25") > 0


def test_prepared_change_reuses_objects_and_flags_overrides(disc):
    ch = prepare(disc, check(disc, "10.10.0.25", "10.20.20.50", port="1521"), "FCR-2")
    assert any("object DMZ_APP_DB eq 1521" in c for c in ch.commands)
    assert not any(c.startswith("object network GAI_H_10.20.20.50") for c in ch.commands)
    assert any("overrides the explicit deny" in w for w in ch.warnings)


def test_no_change_when_already_permitted(disc):
    ch = prepare(disc, check(disc, "10.10.0.25", "10.20.10.10", port="443"), "FCR-3")
    assert ch.status == "no_change" and ch.commands == []


def test_trace_never_uses_the_firewalls_own_address(disc):
    c = check(disc, "10.10.0.0/24", "10.20.10.11", port="80")
    cmd = trace_command(c, own_addresses(disc))
    assert cmd == "packet-tracer input inside tcp 10.10.0.2 40000 10.20.10.11 80"


def test_packet_tracer_parsing():
    allow = parse_packet_tracer((LAB / "packet-tracer_input_inside_tcp_10.10.0.25_40000_10.20.10.10_443.txt")
                                .read_text())
    assert allow.action == "allow" and allow.output_interface == "dmz-web"
    assert allow.acl_phase and allow.acl_phase.config[0] == "access-group inside_access_in in interface inside"
    drop = parse_packet_tracer((LAB / "packet-tracer_input_inside_tcp_10.10.0.25_40000_10.20.20.50_1521.txt")
                               .read_text())
    assert drop.action == "drop" and drop.drop_reason == "(acl-drop) Flow is denied by configured rule"
    assert drop.acl_phase and drop.acl_phase.result == "DROP"


@pytest.mark.parametrize("cmd", ["configure terminal", "write memory", "clear access-list A counters",
                                 "show running-config | redirect disk0:/x.txt", "show run\nconf t",
                                 "copy running-config tftp://192.0.2.1/x", "reload"])
def test_read_only_guard_refuses_changes(cmd):
    with pytest.raises(ReadOnlyViolation):
        check_read_only(cmd)


def test_read_only_guard_allows_show_and_trace():
    assert check_read_only("show   route") == "show route"
    assert check_read_only("packet-tracer input inside tcp 10.0.0.1 1 10.0.0.2 2").startswith("packet-tracer")


def test_route_parser_handles_wrapped_paths():
    text = ("S        10.50.0.0 255.255.0.0 \n"
            "           [1/0] via 10.10.0.254, inside\n")
    routes = parse_show_route(text)
    assert routes and routes[0].prefix == "10.50.0.0/16" and routes[0].interface == "inside"
