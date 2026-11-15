"""Reusing ASA objects and object-groups, merging an FCR's flows, and the proof per flow.

Runs on the synthetic lab in tests/fixtures/asa/demo, plus small configurations written here.
"""
import ipaddress
import itertools
import random
from pathlib import Path

import pytest

from gai.asa.discovery import collect
from gai.asa.flow import Flow, check_flow
from gai.asa.objects import Catalog, norm_networks, norm_services
from gai.asa.parse import parse_running_config
from gai.asa.prepare import consolidate, plan_fcr, prepare
from gai.asa.proof import flow_proof
from gai.asa.session import ReplaySession

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"
N = ipaddress.IPv4Network


@pytest.fixture(scope="module")
def disc():
    return collect(ReplaySession(LAB, host="fw-dc1-edge01"))


def check(disc, src, dst, proto="tcp", port="any"):
    return check_flow(Flow(source=src, destination=dst, protocol=proto, port=port),
                      disc.config, disc.routes, disc.acls)


def with_objects(disc, extra: str):
    """The demo firewall with more objects and groups configured."""
    text = (LAB / "show_running-config.txt").read_text(encoding="utf-8").replace(": end", extra + "\n: end")
    return disc.model_copy(update={"config": parse_running_config(text)})


def test_catalog_expands_nested_groups(disc):
    cat = Catalog(disc)
    assert cat.networks("WEB_CLIENTS") == ("10.10.0.0/24", "10.40.1.20/32")  # through object DC1_USERS
    assert cat.networks("DMZ_WEB_SERVERS") == ("10.20.10.10/31",)  # two hosts collapse
    assert cat.services("WEB_PORTS") == (("tcp", 80, 80), ("tcp", 443, 443))
    assert cat.typed_protocol("WEB_PORTS") == "tcp"
    assert "inside_access_in" in cat.used_in["WEB_CLIENTS"]


def test_service_forms_and_what_is_never_comparable(disc):
    d = with_objects(disc, "\n".join([
        "object-group service MIXED",
        " service-object tcp destination eq https",
        " service-object tcp-udp destination range 8000 8001",
        " service-object udp destination eq domain",
        "object-group service SRC_PORT",
        " service-object tcp source eq 1000",
        "object-group service PING",
        " service-object icmp echo",
        "object service SVC_SSH",
        " service tcp destination eq ssh",
        "object-group network V6",
        " network-object host 10.1.1.1",
        " network-object 2001:db8::/64",
    ]))
    cat = Catalog(d)
    assert cat.services("MIXED") == (("tcp", 443, 443), ("tcp", 8000, 8001), ("udp", 53, 53),
                                     ("udp", 8000, 8001))
    assert cat.services("SRC_PORT") is None and cat.services("PING") is None
    assert cat.services("SVC_SSH") == (("tcp", 22, 22),)
    assert cat.networks("V6") is None  # an IPv6 member would open more than an IPv4 request


def test_reuses_an_object_group_with_exactly_the_requested_addresses_and_services(disc):
    # WEB_CLIENTS (10.10.0.0/24 + 10.40.1.20) to the app server on WEB_PORTS (80, 443): 4 flows.
    checks = [check(disc, s, "10.20.20.30", port=p) for s in ("10.10.0.0/24", "10.40.1.20") for p in ("80", "443")]
    plan = plan_fcr(disc, checks, "FCR-7")
    assert plan.status == "ready"
    assert [r.ace for r in plan.rules] == [
        "extended permit tcp object-group WEB_CLIENTS host 10.20.20.30 object-group WEB_PORTS"] * 2
    assert {r.acl for r in plan.rules} == {"inside_access_in", "dmz-app_access_out"}
    assert all(r.flows == [1, 2, 3, 4] for r in plan.rules)
    assert any(o.startswith("reuse object-group WEB_CLIENTS") and "already used in inside_access_in" in o
               for o in plan.objects)
    assert not any(c.startswith("object-group") for c in plan.commands)  # nothing new but the server


def test_a_group_holding_more_than_requested_is_never_reused(disc):
    # 10.10.0.0/24 alone is in WEB_CLIENTS, which also holds 10.40.1.20: use the exact object instead.
    plan = plan_fcr(disc, [check(disc, "10.10.0.0/24", "10.20.20.30", port="8443")], "FCR-8")
    assert all(" object DC1_USERS " in r.ace for r in plan.rules)
    assert not any("WEB_CLIENTS" in c for c in plan.commands)


def test_new_groups_reference_existing_objects(disc):
    flows = [check(disc, s, "10.20.20.30", proto, port)
             for s in ("10.10.0.0/24", "10.10.5.5") for proto, port in (("tcp", "8443"), ("udp", "53"))]
    plan = plan_fcr(disc, flows, "FCR 9")  # a space is not allowed in an ASA name
    assert plan.commands[:7] == [
        "object-group network GAI_FCR_9_SRC",
        " network-object object DC1_USERS",
        " network-object host 10.10.5.5",
        "object-group service GAI_FCR_9_SVC",
        " service-object tcp destination eq 8443",
        " service-object udp destination eq 53",
        "access-list inside_access_in line 4 remark FCR 9",
    ]
    assert plan.rules[0].ace == ("extended permit object-group GAI_FCR_9_SVC object-group GAI_FCR_9_SRC "
                                 "host 10.20.20.30")
    # Rollback: rules, remarks, then the new groups, then save.
    assert plan.rollback[-3:] == ["no object-group service GAI_FCR_9_SVC", "no object-group network GAI_FCR_9_SRC",
                                  "write memory"]


def test_an_existing_name_with_other_contents_is_never_touched(disc):
    d = with_objects(disc, "object-group network GAI_FCR-1_SRC\n network-object host 10.99.99.99")
    plan = plan_fcr(d, [check(d, s, "10.20.20.30", port="8443") for s in ("10.10.0.25", "10.10.0.26")], "FCR-1")
    assert "object-group network GAI_FCR-1_SRC_2" in plan.commands
    assert not any(c == "object-group network GAI_FCR-1_SRC" for c in plan.commands)


def test_one_new_address_is_written_in_the_rule_and_an_existing_object_is_still_reused(disc):
    d = with_objects(disc, "object network APP_SERVER\n host 10.20.20.30")
    plan = plan_fcr(d, [check(d, "10.10.0.0/24", "10.20.20.30", port="8443"),
                        check(d, "10.10.0.77", "10.20.20.31", port="8443")], "FCR-1")
    aces = {r.ace for r in plan.rules}
    assert "extended permit tcp object DC1_USERS object APP_SERVER eq 8443" in aces  # existing objects
    assert "extended permit tcp host 10.10.0.77 host 10.20.20.31 eq 8443" in aces  # new: inline
    assert not any(c.startswith("object network") for c in plan.commands)
    assert any(o.startswith("host 10.10.0.77 written in the rule") for o in plan.objects)


def test_existing_service_object_and_group_are_reused(disc):
    d = with_objects(disc, "\n".join([
        "object-group service TCP_8443", " service-object tcp destination eq 8443",
        "object-group service APP_PORTS tcp", " port-object eq 8443", " port-object eq 9443",
    ]))
    one = prepare(d, check(d, "10.10.0.25", "10.20.20.30", port="8443"), "FCR-1")
    assert any(c.endswith("extended permit object-group TCP_8443 host 10.10.0.25 host 10.20.20.30")
               for c in one.commands)
    both = plan_fcr(d, [check(d, "10.10.0.25", "10.20.20.30", port=p) for p in ("8443", "9443")], "FCR-2")
    assert both.rules[0].ace == ("extended permit tcp host 10.10.0.25 host 10.20.20.30 "
                                 "object-group APP_PORTS")


def test_a_denied_flow_is_prepared_above_the_deny_and_the_deny_is_quoted(disc):
    checks = [check(disc, "10.10.0.25", "10.20.20.30", port="8443"),
              check(disc, "10.10.0.25", "10.20.20.50", port="1521"),
              check(disc, "10.10.0.25", "10.20.10.10", port="443")]
    plan = plan_fcr(disc, checks, "FCR-3")
    assert [fp.status for fp in plan.flows] == ["ready", "ready", "no_change"]
    deny = checks[1].matched_rule
    assert [(d.rule.acl, d.rule.line, d.flows) for d in plan.previously_denied] == [(deny.acl, deny.line, [2])]
    rule = next(r for r in plan.rules if 2 in r.flows and r.acl == deny.acl)
    assert rule.insert_before_line == deny.line and "1521" in rule.ace
    # The comment quoting the deny sits right above the remark and the permit that go above it.
    at = plan.commands.index(f"access-list {deny.acl} line {deny.line} remark FCR-3")
    assert plan.commands[at - 1] == f"! {plan.previously_denied[0].note}"
    assert deny.text in plan.commands[at - 1] and f"line {deny.line}:" in plan.commands[at - 1]
    assert not any(c.startswith("!") for c in plan.rollback)
    assert "previously denied by" in plan.reason


def test_numbered_insertions_run_from_the_bottom_up(disc):
    # Two places in inside_access_in: above its deny at line 3, and (pretend) above line 5. The
    # line 3 deny touches the second flow, so it can't move up; line 5 goes first, so inserting at
    # line 3 afterwards doesn't shift it.
    low = check(disc, "10.10.0.25", "10.20.20.50", port="1521")
    high = check(disc, "10.10.0.26", "10.20.20.50", port="1521").model_copy(update={"insert_before_line": 5})
    plan = plan_fcr(disc, [low, high], "FCR-4")
    lines = [c for c in plan.commands if c.startswith("access-list inside_access_in line")]
    assert [int(c.split()[3]) for c in lines] == [5, 6, 3, 4]
    assert "10.10.0.26" in lines[1] and "10.10.0.25" in lines[3]


def test_a_permit_moves_up_to_share_the_highest_place_when_no_deny_in_between_touches_it(disc):
    # Flow 1 would go above line 4 (the catch-all), flow 2 above the deny at line 3. Line 3 denies
    # only sqlnet to DMZ_APP_DB, so flow 1 joins flow 2 above line 3, under one remark (two rules:
    # one would also allow 8443 to DMZ_APP_DB and 1521 to 10.20.20.30).
    plan = plan_fcr(disc, [check(disc, "10.10.0.25", "10.20.20.30", port="8443"),
                           check(disc, "10.10.0.25", "10.20.20.50", port="1521")], "FCR-5")
    inside = [r for r in plan.rules if r.acl == "inside_access_in"]
    assert [(r.insert_before_line, r.flows) for r in inside] == [(3, [1]), (3, [2])]
    assert sum(c.startswith("access-list inside_access_in line 3 remark") for c in plan.commands) == 1
    assert sum(c.startswith("! PREVIOUSLY DENIED by inside_access_in line 3") for c in plan.commands) == 1


@pytest.mark.parametrize("seed", range(25))
def test_merged_rules_allow_exactly_the_requested_flows(seed):
    rnd = random.Random(seed)  # noqa: S311 - reproducible test data
    nets = [N(f"10.0.{i}.0/24") for i in range(4)]
    svcs = [("tcp", 443, 443), ("tcp", 8000, 8100), ("udp", 53, 53)]
    atoms = {(rnd.choice(nets), rnd.choice(nets), rnd.choice(svcs)): {n} for n in range(rnd.randint(1, 12))}
    rules = consolidate(atoms)
    allowed = {(s, d, v) for srcs, dsts, vs, _ in rules for s, d, v in itertools.product(srcs, dsts, vs)}
    assert allowed == set(atoms)  # nothing more, nothing less
    assert {n for *_, fl in rules for n in fl} == {n for fl in atoms.values() for n in fl}


def test_canonical_forms():
    assert norm_networks([N("10.0.0.0/25"), N("10.0.0.128/25"), N("10.0.0.5/32")]) == ("10.0.0.0/24",)
    assert norm_services([("tcp", 80, 80), ("tcp", 81, 90), ("ip", 0, 65535)]) == (("ip", 0, 65535),)
    assert norm_services([("tcp", 80, 80), ("tcp", 81, 90)]) == (("tcp", 80, 90),)


def test_proof_shows_the_rule_as_configured_and_every_object_it_uses(disc):
    lines = flow_proof(disc, check(disc, "10.10.0.25", "10.20.10.10", port="443"))
    assert "access-group inside_access_in in interface inside" in lines
    assert ("access-list inside_access_in line 2 extended permit tcp object-group WEB_CLIENTS "
            "object-group DMZ_WEB_SERVERS object-group WEB_PORTS (hitcnt=88)") in lines
    assert any("permit tcp 10.10.0.0 255.255.255.0 host 10.20.10.10 eq https" in x for x in lines)
    # Nested objects come before the group that uses them; each is shown once.
    assert lines.index("object network DC1_USERS") < lines.index("object-group network WEB_CLIENTS")
    assert lines.count("object network DMZ_WEB_01") == 1 and "object-group service WEB_PORTS tcp" in lines
    assert "C 10.20.10.0/24 is directly connected, dmz-web" in lines and " nameif dmz-web" in lines


def test_proof_for_a_drop_names_the_implicit_deny(disc):
    lines = flow_proof(disc, check(disc, "10.10.0.25", "10.20.20.30", port="8443"))
    assert "access-list inside_access_in line 4 extended deny ip any any (hitcnt=1290)" in lines
    assert "access-group dmz-app_access_out out interface dmz-app" in lines


def test_proof_explains_a_policy_route_that_does_not_apply(disc):
    lines = flow_proof(disc, check(disc, "10.20.10.10", "10.20.20.30", port="8443"))
    assert any("route-map PBR_DMZ_WEB_BACKUP on the ingress interface does not select this flow" in x
               for x in lines)

