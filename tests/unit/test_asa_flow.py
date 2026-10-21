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


def test_prepared_change_reuses_objects_and_quotes_the_deny(disc):
    ch = prepare(disc, check(disc, "10.10.0.25", "10.20.20.50", port="1521"), "FCR-2")
    assert any("object DMZ_APP_DB eq 1521" in c for c in ch.commands)
    assert not any(c.startswith("object network GAI_H_10.20.20.50") for c in ch.commands)
    assert any(w.startswith("PREVIOUSLY DENIED by ") for w in ch.warnings)
    assert ch.denied_by and ch.denied_by[0].action == "deny"
    assert any(c.startswith("! PREVIOUSLY DENIED by ") for c in ch.commands)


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


# --------------------------------------------------------------------------------------------
# Outbound ACLs, policy-based routing and the packet-tracer comparison
# --------------------------------------------------------------------------------------------


def test_discovery_reads_outbound_acls_and_route_maps(disc):
    cfg = disc.config
    assert cfg.access_groups_out == {"dmz-app": "dmz-app_access_out"}
    named = {i.nameif: i for i in cfg.interfaces if i.nameif}
    assert named["dmz-web"].policy_route == "PBR_DMZ_WEB_BACKUP"
    pbr = cfg.route_maps["PBR_DMZ_WEB_BACKUP"][0]
    assert (pbr.action, pbr.seq, pbr.match_acls, pbr.next_hops) == ("permit", 10, ["PBR_BACKUP"], ["198.51.100.50"])
    assert cfg.route_map_uses["RM_STATIC_TO_OSPF"] == [
        "router ospf 1: redistribute static subnets route-map RM_STATIC_TO_OSPF"]
    assert any("dmz-app (10.20.20.0/24, security 60): in -, out dmz-app_access_out" in s for s in disc.summary())


def test_outbound_acl_is_checked_even_when_inbound_denies(disc):
    c = check(disc, "10.10.0.25", "10.20.20.30", port="8443")
    assert c.inbound_verdict == "denied_implicit" and c.insert_before_line == 4
    assert c.outbound is not None and c.outbound.acl == "dmz-app_access_out"
    assert c.outbound.verdict == "denied_implicit" and c.outbound.insert_before_line == 3
    ch = prepare(disc, c, "FCR-1", "app")
    assert "access-list inside_access_in line 5 extended permit tcp object GAI_H_10.10.0.25 " \
           "object GAI_H_10.20.20.30 eq 8443" in ch.commands
    assert "access-list dmz-app_access_out line 4 extended permit tcp object GAI_H_10.10.0.25 " \
           "object GAI_H_10.20.20.30 eq 8443" in ch.commands
    assert ch.commands.count("object network GAI_H_10.20.20.30") == 1  # objects are shared
    assert ch.rollback.index("no object network GAI_H_10.10.0.25") > \
        max(i for i, r in enumerate(ch.rollback) if r.startswith("no access-list"))


def test_inbound_permit_with_outbound_deny_needs_only_the_outbound_rule(disc):
    c = check(disc, "203.0.113.10", "10.20.20.30", port="8443")
    assert c.inbound_verdict == "permitted" and c.verdict == "denied_implicit"
    ch = prepare(disc, c, "FCR-4")
    assert [x for x in ch.commands if "permit" in x] == [
        "access-list dmz-app_access_out line 4 extended permit tcp object GAI_H_203.0.113.10 "
        "object GAI_H_10.20.20.30 eq 8443"]


def test_permitted_needs_both_directions(disc):
    c = check(disc, "10.20.10.10", "10.20.20.30", port="8443")
    assert c.verdict == "permitted" and c.outbound and c.outbound.matched_rule
    assert c.outbound.matched_rule.line == 2 and "dmz-app_access_out line 2" in c.reason


def test_explicit_deny_inbound_and_implicit_outbound(disc):
    c = check(disc, "10.10.0.25", "10.20.20.50", port="1521")
    assert c.verdict == "denied_explicit"
    assert c.outbound is not None and c.outbound.verdict == "denied_implicit"


def test_policy_route_overrides_the_routing_table(disc):
    c = check(disc, "10.20.10.10", "10.50.1.10", port="873")
    assert (c.ingress_interface, c.egress_interface) == ("dmz-web", "outside")
    assert c.policy_route and c.policy_route.applied and c.policy_route.next_hop == "198.51.100.50"
    # Traffic the route-map's ACL doesn't select follows the routing table (10.0.0.0/8 via inside).
    c = check(disc, "10.20.10.10", "10.50.1.10", port="22")
    assert c.egress_interface == "inside" and c.policy_route is None


def _with_route_map(disc, *entry_lines):
    """The demo discovery with the dmz-web PBR route-map replaced by ``entry_lines``."""
    from gai.asa.parse import parse_running_config
    cfg = parse_running_config("\n".join(entry_lines) + "\n")
    new = disc.model_copy(deep=True)
    new.config.route_maps["PBR_DMZ_WEB_BACKUP"] = cfg.route_maps["PBR_DMZ_WEB_BACKUP"]
    return new


@pytest.mark.parametrize(("lines", "egress", "verdict"), [
    # A deny entry keeps normal routing for the traffic it matches.
    (["route-map PBR_DMZ_WEB_BACKUP deny 5", " match ip address PBR_BACKUP",
      "route-map PBR_DMZ_WEB_BACKUP permit 10", " set ip next-hop 198.51.100.50"], "inside", "denied_implicit"),
    # `default next-hop` loses to a specific route (10.0.0.0/8 via inside).
    (["route-map PBR_DMZ_WEB_BACKUP permit 10", " match ip address PBR_BACKUP",
      " set ip default next-hop 198.51.100.50"], "inside", "denied_implicit"),
    (["route-map PBR_DMZ_WEB_BACKUP permit 10", " match ip address PBR_BACKUP", " set interface outside"],
     "outside", "denied_implicit"),
    (["route-map PBR_DMZ_WEB_BACKUP permit 10", " match ip address PBR_BACKUP", " set interface Null0"],
     "Null0", "needs_engineer"),
    (["route-map PBR_DMZ_WEB_BACKUP permit 10", " match ip address prefix-list PL_X",
      " set ip next-hop 198.51.100.50"], "inside", "needs_engineer"),
    (["route-map PBR_DMZ_WEB_BACKUP permit 10", " match ip address PBR_BACKUP", " set ip df 0"],
     "inside", "needs_engineer"),
])
def test_policy_route_entries(disc, lines, egress, verdict):
    d = _with_route_map(disc, *lines)
    c = check(d, "10.20.10.10", "10.50.1.10", port="873")
    assert (c.egress_interface, c.verdict) == (egress, verdict), c.reason


def test_policy_route_matching_part_of_the_flow_needs_an_engineer(disc):
    c = check(disc, "10.20.10.10", "10.50.1.10", port="any")
    assert c.verdict == "needs_engineer" and "Only part of this flow" in c.reason


# The flows that have recorded packet-tracer outputs in the demo lab.
TRACED = [("10.10.0.25", "10.20.10.10", "443"), ("10.10.0.25", "10.20.20.30", "8443"),
          ("10.10.0.25", "10.20.20.50", "1521"), ("10.20.10.10", "10.50.1.10", "873"),
          ("10.20.10.10", "10.20.20.30", "8443"), ("203.0.113.10", "10.20.20.30", "8443")]


def _trace(disc, c):
    from gai.asa.session import command_filename
    cmd = trace_command(c, own_addresses(disc))
    return parse_packet_tracer((LAB / command_filename(cmd)).read_text())


@pytest.mark.parametrize(("src", "dst", "port"), TRACED)
def test_packet_tracer_agrees_on_action_path_and_rules(disc, src, dst, port):
    from gai.asa.validate import compare
    c = check(disc, src, dst, port=port)
    cmp = compare(c, _trace(disc, c))
    assert cmp.agrees, cmp.disagreements
    assert f"egress interface {c.egress_interface}" in cmp.matches
    assert any(m.startswith("inbound ACL") for m in cmp.matches)


def test_packet_tracer_catches_policy_routing_gai_missed(disc):
    from gai.asa.validate import compare
    blind = disc.model_copy(deep=True)
    for i in blind.config.interfaces:
        i.policy_route = None
    c = check(blind, "10.20.10.10", "10.50.1.10", port="873")
    assert c.egress_interface == "inside"
    cmp = compare(c, _trace(disc, c))
    assert not cmp.agrees
    assert any("out outside, GAI expected inside (the ASA applied policy routing)" in d for d in cmp.disagreements)


def test_packet_tracer_catches_a_different_rule(disc):
    from gai.asa.validate import compare
    c = check(disc, "10.10.0.25", "10.20.20.50", port="1521")
    assert c.matched_rule is not None
    c.matched_rule.text = "deny tcp any any eq sqlnet"
    cmp = compare(c, _trace(disc, c))
    assert not cmp.agrees and "expected line 3" in cmp.disagreements[0]


def test_packet_tracer_catches_a_missed_outbound_acl(disc):
    from gai.asa.validate import compare
    c = check(disc, "10.20.10.10", "10.20.20.30", port="8443")
    c.outbound = None
    cmp = compare(c, _trace(disc, c))
    assert not cmp.agrees and "no outbound ACL" in cmp.disagreements[0]


def test_ace_lines_compare_across_commands():
    from gai.asa.validate import normalise_ace
    assert normalise_ace("access-list A extended permit tcp any4 host 10.0.0.1 eq https log interval 300") == \
        normalise_ace("permit tcp any host 10.0.0.1 eq https")


@pytest.mark.parametrize(("body", "src_ports", "dst_range", "dst_ports"), [
    # `show access-list` expands a range object as `range <ip> <ip>`; it is an address, not ports.
    ("extended permit tcp 10.1.156.0 255.255.254.0 range 10.1.216.210 10.1.216.219 eq 8080",
     "", ("10.1.216.210", "10.1.216.219"), (8080, 8080)),
    ("extended permit udp host 10.1.21.19 range 10.1.252.102 10.1.252.126 eq 8082",
     "", ("10.1.252.102", "10.1.252.126"), (8082, 8082)),
    ("extended permit tcp host 10.1.18.252 range 10.1.200.21 10.1.207.228 range 1024 1026",
     "", ("10.1.200.21", "10.1.207.228"), (1024, 1026)),
    ("extended permit tcp host 10.1.18.252 range 1024 1026 range 10.1.2.1 10.1.2.9 eq 22",
     "range 1024 1026", ("10.1.2.1", "10.1.2.9"), (22, 22)),
])
def test_address_range_after_source(body, src_ports, dst_range, dst_ports):
    import ipaddress

    from gai.asa.parse import parse_ace_body
    ace = parse_ace_body("A", 1, body)
    lo, hi = (int(ipaddress.ip_address(a)) for a in dst_range)
    assert ace.parsed and ace.destination.kind == "range" and ace.destination.ranges == [(lo, hi)]
    assert ace.source_ports.text == src_ports and ace.destination_ports.ranges == [dst_ports]


def test_drop_for_lack_of_arp_is_a_policy_allow(disc):
    """Real ASA: every policy phase allows, then `(no-adjacency)` because the host is down."""
    from gai.asa.validate import compare
    c = check(disc, "10.10.0.25", "10.20.10.10", port="443")
    text = (LAB / "packet-tracer_input_inside_tcp_10.10.0.25_40000_10.20.10.10_443.txt").read_text()
    text = text.replace("Action: allow", "Action: drop\nDrop-reason: (no-adjacency) No valid adjacency")
    trace = parse_packet_tracer(text)
    assert trace.action == "drop" and trace.delivery_only_drop
    cmp = compare(c, trace)
    assert cmp.agrees and "action allow (by policy)" in cmp.matches
    assert "does not answer ARP" in cmp.notes[0]
    # A real ACL drop is never mistaken for a delivery problem.
    acl_drop = parse_packet_tracer((LAB / "packet-tracer_input_inside_tcp_10.10.0.25_40000_10.20.20.30_8443.txt")
                                   .read_text())
    assert acl_drop.action == "drop" and not acl_drop.delivery_only_drop


def test_host_on_a_shut_down_interface_needs_an_engineer(disc):
    cfg = disc.config.model_copy(deep=True)
    web = next(i for i in cfg.interfaces if i.nameif == "dmz-web")
    web.shutdown = True
    routes = [r for r in disc.routes if r.interface != "dmz-web"]  # the ASA drops its connected route
    c = check_flow(Flow(source="10.10.0.25", destination="10.20.10.10", protocol="tcp", port="443"),
                   cfg, routes, disc.acls)
    assert c.verdict == "needs_engineer" and "dmz-web" in c.reason and "shut down" in c.reason
    assert c.reason[0].isupper()


def test_permit_below_a_partial_deny_is_not_prepared(disc):
    from gai.asa.flow import RuleRef
    c = check(disc, "10.10.0.25", "10.20.20.30", port="8443")
    c = c.model_copy(update={"verdict": "partial", "inbound_verdict": "partial", "insert_before_line": None,
                             "partial_rules": [RuleRef(acl=c.acl, line=2, action="deny",
                                                       text="deny tcp any host 10.20.20.30 range 8000 9000")]})
    change = prepare(disc, c, "FCR-1")
    assert change.status == "needs_engineer" and "line 2" in change.reason
