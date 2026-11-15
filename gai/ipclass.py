"""Private or public: the IPv4 address class of a destination, and whether GAI may write a rule to it.

GNOC reads an address by its class first, then by the private range of that class (RFC 1918):

| Class | Addresses | Private range of the class | Anything else in the class |
| --- | --- | --- | --- |
| A | 0.0.0.0 to 127.255.255.255 | 10.0.0.0/8 | public |
| B | 128.0.0.0 to 191.255.255.255 | 172.16.0.0/12 | public |
| C | 192.0.0.0 to 223.255.255.255 | 192.168.0.0/16 | public |
| D | 224.0.0.0 to 239.255.255.255 | — | multicast, not a host |
| E | 240.0.0.0 to 255.255.255.255 | — | reserved, not a host |

A few class A and B blocks are neither private nor internet hosts (loopback, link-local, "this
network", the carrier-grade NAT space). GAI never writes a rule to them by itself:
:func:`not_a_host` names the reason, and an engineer handles the row.

The route decides the rule after this (``gai.asa.prepare.is_internet``): a public address the ASA
reaches only by its default route is an internet host; one a specific route or a policy route-map
sends somewhere gets a rule to that exact address, through that route.
"""
from __future__ import annotations

import ipaddress
from typing import Literal

Net = ipaddress.IPv4Network
Kind = Literal["private", "public", "not_a_host"]

# (class, its address block, its RFC 1918 private range)
CLASSES: tuple[tuple[str, Net, Net | None], ...] = (
    ("A", Net("0.0.0.0/1"), Net("10.0.0.0/8")),
    ("B", Net("128.0.0.0/2"), Net("172.16.0.0/12")),
    ("C", Net("192.0.0.0/3"), Net("192.168.0.0/16")),
    ("D", Net("224.0.0.0/4"), None),
    ("E", Net("240.0.0.0/4"), None),
)
PRIVATE: list[Net] = [p for _, _, p in CLASSES if p is not None]

# Blocks inside classes A and B that are neither private nor an internet host.
NOT_HOSTS: tuple[tuple[Net, str], ...] = (
    (Net("0.0.0.0/8"), "'this network' (0.0.0.0/8)"),
    (Net("127.0.0.0/8"), "loopback (127.0.0.0/8)"),
    (Net("169.254.0.0/16"), "link-local (169.254.0.0/16)"),
    (Net("100.64.0.0/10"), "the carrier-grade NAT shared space (100.64.0.0/10, RFC 6598)"),
)


def address_class(net: Net) -> str | None:
    """The class (A to E) that holds the whole network, or None when it spans several classes."""
    for name, block, _ in CLASSES:
        if net.subnet_of(block):
            return name
    return None


def kind(net: Net) -> Kind:
    """``private`` inside its class's RFC 1918 range, ``public`` elsewhere in A/B/C, else ``not_a_host``."""
    if not_a_host(net):
        return "not_a_host"
    return "private" if any(net.subnet_of(p) for p in PRIVATE) else "public"


def not_a_host(net: Net) -> str | None:
    """Why GAI can't write a rule to this destination by itself; None when it is a normal host or network."""
    cls = address_class(net)
    if cls is None:
        return f"{net} spans several address classes; an engineer decides the rule"
    if cls == "D":
        return f"{net} is a class D (multicast) address, not a host"
    if cls == "E":
        return f"{net} is a class E (reserved) address, not a host"
    for block, what in NOT_HOSTS:
        if net.overlaps(block):
            return f"{net} is in {what}, not an internet or internal host"
    for p in PRIVATE:
        if net.overlaps(p) and not net.subnet_of(p):
            return f"{net} is partly private ({p}) and partly public; an engineer splits it"
    return None


def describe(net: Net) -> str:
    """Plain words for the review, e.g. ``class A, public (outside 10.0.0.0/8)``."""
    cls = address_class(net)
    if cls is None or cls in ("D", "E") or kind(net) == "not_a_host":
        return f"class {cls or '?'}, not a host address"
    private = next(p for c, _, p in CLASSES if c == cls)
    inside = net.subnet_of(private)  # type: ignore[arg-type]
    return f"class {cls}, {'private (inside' if inside else 'public (outside'} {private})"
