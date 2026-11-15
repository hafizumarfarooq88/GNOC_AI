"""DNS names and URLs in FCRs, their resolution, and the ASA internet pattern."""
import ipaddress
import shutil
from pathlib import Path

import pytest

from gai.asa.discovery import collect
from gai.asa.flow import Flow, check_flow
from gai.asa.prepare import is_internet, plan_fcr, prepare
from gai.asa.session import ReplaySession
from gai.fcr.intent import FcrFlow, FcrIntent, flows_from_row, parse_name, validate
from gai.fcr.resolve import Answer, offline_classifier, resolve_intent, system_servers

LAB = Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "demo"
GROUP = """object-group network PRIVATE_NETS
 network-object 10.0.0.0 255.0.0.0
 network-object 172.16.0.0 255.240.0.0
 network-object 192.168.0.0 255.255.0.0
"""
# An existing internet pair for 10.10.0.30 on https, above the final deny (line 4 becomes 6).
PAIR = """access-list inside_access_in line 4 extended deny tcp host 10.10.0.30 object-group PRIVATE_NETS eq https (hitcnt=0) 0x11111111
  access-list inside_access_in line 4 extended deny tcp host 10.10.0.30 10.0.0.0 255.0.0.0 eq https (hitcnt=0) 0x11111112
  access-list inside_access_in line 4 extended deny tcp host 10.10.0.30 172.16.0.0 255.240.0.0 eq https (hitcnt=0) 0x11111113
  access-list inside_access_in line 4 extended deny tcp host 10.10.0.30 192.168.0.0 255.255.0.0 eq https (hitcnt=0) 0x11111114
access-list inside_access_in line 5 extended permit tcp host 10.10.0.30 any eq https (hitcnt=0) 0x22222222
access-list inside_access_in line 6 extended deny ip any any (hitcnt=1290) 0xd2c1b0a9
"""


# --------------------------------------------------------------------------------------------
# Reading names and URLs
# --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("text,host,port", [
    ("api.example.com", "api.example.com", None),
    ("API.Example.com.", "api.example.com", None),
    ("https://api.example.com/v1/x", "api.example.com", 443),
    ("https://api.example.com:8443", "api.example.com", 8443),
    ("http://files.example.org", "files.example.org", 80),
    ("vendor.example.net (Vendor API)", "vendor.example.net", None),
])
def test_names_and_urls_are_read(text, host, port):
    name, problem = parse_name(text)
    assert problem is None and name is not None
    assert (name.host, name.port) == (host, port)


@pytest.mark.parametrize("text", ["web01", "N/A", "10.1.1.300", "see attached"])
def test_words_are_not_names(text):
    assert parse_name(text) == (None, None)


def test_a_wildcard_goes_to_an_engineer():
    name, problem = parse_name("*.example.com")
    assert name is None and "wildcard" in (problem or "")


def test_a_url_row_takes_its_port_and_drops_the_path():
    flows, issues = flows_from_row(1, "10.10.0.30", "https://api.example.com/v1", "")
    assert [(f.destination, f.protocol, f.port, f.name, f.resolved) for f in flows] == \
        [("api.example.com", "tcp", "443", "api.example.com", False)]
    assert flows[0].as_written == "10.10.0.30 | https://api.example.com/v1 | "
    problems = " ".join(i.problem for i in issues)
    assert "path '/v1' is dropped" in problems and "from the URL's scheme" in problems
    assert all(i.severity == "warning" for i in issues)


def test_the_service_column_wins_over_the_url_port():
    flows, issues = flows_from_row(1, "10.10.0.30", "https://api.example.com:8443", "TCP 443")
    assert [f.port for f in flows] == ["443"]
    assert any("uses port 8443" in i.problem for i in issues)


def test_an_unresolved_name_fails_validation():
    intent = FcrIntent(fcr_id="FCR-1", flows=[FcrFlow(source="10.10.0.30", destination="api.example.com",
                                                      name="api.example.com", resolved=False)])
    assert any("not resolved" in i.problem for i in validate(intent))


# --------------------------------------------------------------------------------------------
# Resolving and classifying
# --------------------------------------------------------------------------------------------


def fake_dns(answers: dict[str, list[Answer]]):
    calls: dict[str, int] = {}

    def lookup(host: str) -> Answer:
        n = calls.get(host, 0)
        calls[host] = n + 1
        got = answers.get(host) or [Answer(error="the name does not exist (NXDOMAIN)", final=True)]
        return got[min(n, len(got) - 1)]
    return lookup


def resolve(intent: FcrIntent, answers: dict[str, list[Answer]], classify=offline_classifier):
    return resolve_intent(intent, fake_dns(answers), classify, ["192.0.2.53"], queries=3, pause=0,
                          sleep=lambda _: None)


def named(dest: str, source: str = "10.10.0.30", row: int = 1) -> FcrFlow:
    return FcrFlow(row=row, source=source, destination=dest, port="443", name=dest, resolved=False)


def test_a_cdn_name_becomes_one_flow_per_address_seen():
    intent = FcrIntent(fcr_id="FCR-1", flows=[named("api.example.com")])
    done = resolve(intent, {"api.example.com": [
        Answer(ips=["203.0.113.10"], cnames=["api.example.com.cdn.cloudfront.net"], ttl=60),
        Answer(ips=["203.0.113.11"], cnames=["api.example.com.cdn.cloudfront.net"], ttl=60)]})
    assert [(f.destination, f.scope, f.name) for f in intent.flows] == [
        ("203.0.113.10", "external", "api.example.com"), ("203.0.113.11", "external", "api.example.com")]
    res = done[0]
    assert res.ips == ["203.0.113.10", "203.0.113.11"] and res.queries == 3 and res.ttl == 60
    text = " ".join(res.highlights)
    assert "2 addresses" in text and "changed between queries" in text and "CDN" in text and "TTL" in text
    assert validate(intent) == []
    assert any(i.severity == "warning" and "check the DNS answer" in i.problem for i in intent.issues)


def test_an_internal_name_is_internal():
    intent = FcrIntent(fcr_id="FCR-1", flows=[named("db.corp.example")])
    resolve(intent, {"db.corp.example": [Answer(ips=["10.20.20.50"], ttl=3600)]})
    assert [(f.destination, f.scope) for f in intent.flows] == [("10.20.20.50", "internal")]
    assert intent.resolutions[0].highlights == []


def test_a_missing_name_goes_to_an_engineer_and_stops_asking():
    intent = FcrIntent(fcr_id="FCR-1", flows=[named("nope.example.com"),
                                              FcrFlow(row=2, source="10.10.0.30", destination="10.20.20.50")])
    done = resolve(intent, {})
    assert done[0].queries == 1 and "NXDOMAIN" in done[0].problem
    assert [f.row for f in intent.flows] == [2]
    assert any(i.severity == "error" and i.row == 1 for i in intent.issues)


def test_a_name_with_internal_and_public_addresses_goes_to_an_engineer():
    intent = FcrIntent(fcr_id="FCR-1", flows=[named("mixed.example.com")])
    done = resolve(intent, {"mixed.example.com": [Answer(ips=["10.1.1.1", "203.0.113.5"])]})
    assert "external and internal addresses" in done[0].problem and intent.flows == []


def test_a_public_source_name_goes_to_an_engineer():
    flow = FcrFlow(row=1, source="client.example.com", destination="10.20.20.50", port="443",
                   name="client.example.com", resolved=False)
    intent = FcrIntent(fcr_id="FCR-1", flows=[flow])
    resolve(intent, {"client.example.com": [Answer(ips=["198.51.100.20"])]})
    assert intent.flows == [] and any("source name resolves to a public" in i.problem for i in intent.issues)


def test_plain_addresses_are_classified_too():
    ours = ipaddress.IPv4Network("198.51.100.0/24")
    intent = FcrIntent(fcr_id="FCR-1", flows=[
        FcrFlow(row=1, source="10.10.0.30", destination="203.0.113.7", port="443"),
        FcrFlow(row=2, source="10.10.0.30", destination="198.51.100.9", port="443"),
        FcrFlow(row=3, source="10.10.0.30", destination="172.16.5.0/24", port="443")])
    resolve(intent, {}, lambda n: offline_classifier(n) if not n.subnet_of(ours) else "ours_public")
    assert [f.scope for f in intent.flows] == ["external", "ours_public", "internal"]


@pytest.mark.parametrize("dest,why", [
    ("224.0.0.10", "class D (multicast)"),
    ("240.1.2.3", "class E (reserved)"),
    ("127.0.0.1", "loopback"),
    ("169.254.10.10", "link-local"),
    ("100.64.1.1", "carrier-grade NAT"),
    ("172.0.0.0/8", "partly private (172.16.0.0/12)"),
])
def test_a_destination_that_is_no_host_goes_to_an_engineer(dest, why):
    intent = FcrIntent(fcr_id="FCR-1", flows=[
        FcrFlow(row=1, source="10.10.0.30", destination=dest, port="443"),
        FcrFlow(row=2, source="10.10.0.30", destination="203.0.113.7", port="443")])
    resolve(intent, {})
    assert [f.destination for f in intent.flows] == ["203.0.113.7"]
    assert any(i.row == 1 and why in i.problem and i.severity == "error" for i in intent.issues)


def test_resolving_twice_keeps_one_record_per_name():
    intent = FcrIntent(fcr_id="FCR-1", flows=[named("api.example.com")])
    resolve(intent, {"api.example.com": [Answer(ips=["203.0.113.10"])]})
    resolve(intent, {})
    assert [r.name for r in intent.resolutions] == ["api.example.com"] and len(intent.flows) == 1


def test_the_vm_servers_come_from_systemd_resolved_upstream(tmp_path):
    stub, upstream = tmp_path / "stub.conf", tmp_path / "upstream.conf"
    stub.write_text("nameserver 127.0.0.53\n")
    upstream.write_text("# from systemd\nnameserver 192.0.2.53\nnameserver 192.0.2.54\nsearch corp\n")
    assert system_servers((str(upstream), str(stub))) == ["192.0.2.53", "192.0.2.54"]
    assert system_servers((str(tmp_path / "missing"), str(stub))) == ["127.0.0.53"]


# --------------------------------------------------------------------------------------------
# The ASA internet pattern
# --------------------------------------------------------------------------------------------


def lab(tmp_path: Path, group: bool = True, pair: bool = False) -> Path:
    """The demo ASA, with the private-ranges group and, optionally, an existing internet pair."""
    d = tmp_path / "asa"
    shutil.copytree(LAB, d)
    cfg = d / "show_running-config.txt"
    text = cfg.read_text()
    if group:
        text = text.replace("object-group service WEB_PORTS tcp\n", GROUP + "object-group service WEB_PORTS tcp\n")
    cfg.write_text(text)
    if pair:
        acl = d / "show_access-list.txt"
        old = "access-list inside_access_in line 4 extended deny ip any any (hitcnt=1290) 0xd2c1b0a9\n"
        acl.write_text(acl.read_text().replace(old, PAIR))
    return d


def checked(path: Path, dst: str, scope: str = "external", src: str = "10.10.0.30", port: str = "443",
            name: str = "api.example.com"):
    disc = collect(ReplaySession(path, host="fw-dc1-edge01"))
    flow = Flow(source=src, destination=dst, protocol="tcp", port=port, scope=scope, name=name)
    return disc, check_flow(flow, disc.config, disc.routes, disc.acls)


def test_an_internet_host_gets_the_deny_then_permit_any(tmp_path):
    disc, c = checked(lab(tmp_path), "203.0.113.10")
    assert is_internet(c) and c.verdict == "denied_implicit"  # the final `deny ip any any`
    ch = prepare(disc, c, "FCR-7", "vendor API")
    assert ch.status == "ready"
    rules = [x for x in ch.commands if " extended " in x]
    assert rules == [
        "access-list inside_access_in line 5 extended deny tcp host 10.10.0.30 object-group PRIVATE_NETS eq 443",
        "access-list inside_access_in line 6 extended permit tcp host 10.10.0.30 any4 eq 443"]
    assert ch.rollback[:2] == [
        "no access-list inside_access_in extended deny tcp host 10.10.0.30 object-group PRIVATE_NETS eq 443",
        "no access-list inside_access_in extended permit tcp host 10.10.0.30 any4 eq 443"]
    assert not any(x.startswith("object-group") for x in ch.commands)  # the group is reused, never made
    assert any(w.startswith("INTERNET:") and "api.example.com" in w for w in ch.warnings)


def test_without_the_private_group_an_engineer_prepares_it(tmp_path):
    disc, c = checked(lab(tmp_path, group=False), "203.0.113.10")
    ch = prepare(disc, c, "FCR-7")
    assert ch.status == "needs_engineer" and "private ranges" in ch.reason


def test_an_existing_pair_already_allows_the_host(tmp_path):
    disc, c = checked(lab(tmp_path, pair=True), "203.0.113.10")
    assert c.verdict == "permitted"
    assert prepare(disc, c, "FCR-7").status == "no_change"


def routed(path: Path, line: str) -> Path:
    """Add a route to the lab ASA's routing table, after its default route."""
    rt = path / "show_route.txt"
    text = rt.read_text()
    anchor = "S*       0.0.0.0 0.0.0.0 [1/0] via 198.51.100.1, outside\n"
    assert anchor in text
    rt.write_text(text.replace(anchor, anchor + line + "\n"))
    return path


def test_a_public_address_with_a_specific_route_follows_it_and_gets_an_exact_rule(tmp_path):
    # A client's public network over MPLS: the ASA routes 192.0.2.0/24 to the inside, not the internet.
    disc, c = checked(routed(lab(tmp_path), "S        192.0.2.0 255.255.255.0 [1/0] via 10.10.0.254, inside"),
                      "192.0.2.50", src="10.20.10.10")
    assert c.egress_route is not None and c.egress_route.prefix == "192.0.2.0/24"
    assert not is_internet(c)
    ch = prepare(disc, c, "FCR-7")
    assert any("host 192.0.2.50" in x for x in ch.commands)
    assert not any("any4" in x or "PRIVATE_NETS" in x for x in ch.commands)
    assert any("class C, public (outside 192.168.0.0/16)" in w and "specific route 192.0.2.0/24" in w
               for w in ch.warnings)


def test_a_public_address_only_the_default_route_reaches_gets_the_internet_pattern(tmp_path):
    disc, c = checked(lab(tmp_path), "192.0.2.77", src="10.20.10.10")
    assert c.egress_route is not None and c.egress_route.prefix == "0.0.0.0/0"
    assert is_internet(c)
    ch = prepare(disc, c, "FCR-7")
    assert any("object-group PRIVATE_NETS" in x for x in ch.commands)
    assert any("any4" in x for x in ch.commands)
    assert any(w.startswith("INTERNET:") and "default route" in w for w in ch.warnings)


def test_a_private_address_gets_an_exact_rule(tmp_path):
    disc, c = checked(lab(tmp_path), "10.40.1.50", src="10.20.10.10", scope="internal")
    assert not is_internet(c)
    ch = prepare(disc, c, "FCR-7")
    assert any("host 10.40.1.50" in x for x in ch.commands)
    assert not any("any4" in x for x in ch.commands)


def test_internal_and_internet_flows_share_one_plan(tmp_path):
    path = lab(tmp_path)
    disc = collect(ReplaySession(path, host="fw-dc1-edge01"))
    flows = [Flow(source="10.10.0.30", destination="203.0.113.10", port="443", scope="external"),
             Flow(source="10.10.0.30", destination="203.0.113.11", port="443", scope="external"),
             Flow(source="10.10.0.30", destination="203.0.113.11", port="80", scope="external"),
             Flow(source="10.10.0.30", destination="10.20.20.30", port="8443", scope="internal")]
    checks = [check_flow(f, disc.config, disc.routes, disc.acls) for f in flows]
    plan = plan_fcr(disc, checks, "FCR-8", "vendor")
    aces = [r.ace for r in plan.rules]
    assert "extended permit tcp host 10.10.0.30 host 10.20.20.30 eq 8443" in aces
    deny = next(i for i, a in enumerate(aces) if "deny" in a)
    assert "object-group PRIVATE_NETS" in aces[deny] and "any4" in aces[deny + 1]
    assert aces[deny].split("PRIVATE_NETS")[1] == aces[deny + 1].split("any4")[1]  # same services
    assert sum("any4" in a for a in aces) == 1  # the two hosts and two ports share one pair
    assert len(plan.internet) == 2 and "3 flow(s) go to internet hosts" in plan.reason  # one note per port
    assert plan.internet[0].startswith("Flow 1, 2: INTERNET: 203.0.113.10, 203.0.113.11 are internet hosts")


def test_an_earlier_permit_to_internal_addresses_is_pointed_out(tmp_path):
    # 10.10.0.0/24 already reaches the web servers on https (line 2): the deny can't take that back.
    disc, c = checked(lab(tmp_path), "203.0.113.10", src="10.10.0.25")
    ch = prepare(disc, c, "FCR-9")
    assert any("line 2 already allows 10.10.0.25 to internal addresses" in w for w in ch.warnings)
