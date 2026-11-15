"""Address classes A to E, their RFC 1918 private ranges, and destinations that are no host."""
import ipaddress

import pytest

from gai.ipclass import address_class, describe, kind, not_a_host


def net(text: str) -> ipaddress.IPv4Network:
    return ipaddress.IPv4Network(text, strict=False)


@pytest.mark.parametrize("addr,cls,expected", [
    # Class A: only 10.0.0.0/8 is private.
    ("9.255.255.255", "A", "public"),
    ("10.0.0.0", "A", "private"),
    ("10.255.255.255", "A", "private"),
    ("11.0.0.0", "A", "public"),
    # Class B: only 172.16.0.0/12 is private.
    ("128.0.0.0", "B", "public"),
    ("172.15.255.255", "B", "public"),
    ("172.16.0.0", "B", "private"),
    ("172.31.255.255", "B", "private"),
    ("172.32.0.0", "B", "public"),
    ("191.255.255.255", "B", "public"),
    # Class C: only 192.168.0.0/16 is private.
    ("192.0.2.10", "C", "public"),
    ("192.167.255.255", "C", "public"),
    ("192.168.0.1", "C", "private"),
    ("192.168.255.255", "C", "private"),
    ("192.169.0.0", "C", "public"),
    ("223.255.255.255", "C", "public"),
    # Classes D and E, and the special blocks inside A and B.
    ("224.0.0.1", "D", "not_a_host"),
    ("239.255.255.255", "D", "not_a_host"),
    ("240.0.0.1", "E", "not_a_host"),
    ("127.0.0.1", "A", "not_a_host"),
    (str(ipaddress.IPv4Address(0)), "A", "not_a_host"),  # 0.0.0.0, in 0.0.0.0/8
    ("100.64.0.1", "A", "not_a_host"),
    ("100.63.255.255", "A", "public"),
    ("100.128.0.0", "A", "public"),
    ("169.254.1.1", "B", "not_a_host"),
])
def test_every_class_boundary(addr, cls, expected):
    assert address_class(net(addr)) == cls
    assert kind(net(addr)) == expected


@pytest.mark.parametrize("text,expected", [
    ("10.32.0.0/16", "private"),
    ("172.16.0.0/12", "private"),
    ("203.0.113.0/24", "public"),
    ("172.0.0.0/8", "not_a_host"),   # holds 172.16.0.0/12 and public space
    ("192.160.0.0/12", "not_a_host"),  # holds 192.168.0.0/16 and public space
    ("0.0.0.0/0", "not_a_host"),     # spans every class
])
def test_networks(text, expected):
    assert kind(net(text)) == expected


def test_the_reason_names_the_class_or_the_block():
    assert "class D (multicast)" in (not_a_host(net("224.0.0.5")) or "")
    assert "partly private (172.16.0.0/12)" in (not_a_host(net("172.0.0.0/8")) or "")
    assert not_a_host(net("11.0.0.0")) is None


def test_describe_for_the_review():
    assert describe(net("11.0.0.0")) == "class A, public (outside 10.0.0.0/8)"
    assert describe(net("172.20.1.1")) == "class B, private (inside 172.16.0.0/12)"
    assert describe(net("192.0.2.50")) == "class C, public (outside 192.168.0.0/16)"
    assert describe(net("224.0.0.1")) == "class D, not a host address"
