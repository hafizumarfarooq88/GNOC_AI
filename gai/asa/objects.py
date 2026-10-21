"""The ASA's existing objects and object-groups, and which of them a new rule can reuse.

A prepared rule may allow exactly what the FCR asks for: never more, never less. So an existing
object or object-group is reused only when it holds exactly the requested addresses or services
(after expanding nested objects and groups and merging overlaps). A group that holds the requested
addresses plus others would open more than was asked; one with fewer would not do the job.

When several qualify, GAI prefers the one already used in the ACL being changed, then one used in
any ACL, so new rules look like the rules the engineers already wrote.

Services are ``(protocol, first port, last port)`` tuples for the destination port; ``ip`` and
``icmp`` use 0-65535. Members GAI can't compare exactly (source ports, ICMP types, IPv6, FQDN)
make the whole object "not comparable", and it is never reused.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from collections.abc import Iterable

from gai.asa.discovery import Discovery
from gai.asa.parse import port_number

Service = tuple[str, int, int]
ANY_PORTS = (0, 65535)
_REF = re.compile(r"\bobject(?:-group)?\s+(\S+)")


class NotComparable(ValueError):
    """The object holds something GAI can't compare exactly with a request."""


def norm_networks(nets: Iterable[ipaddress.IPv4Network]) -> tuple[str, ...]:
    """A canonical form of a set of networks: two sets cover the same addresses iff equal."""
    return tuple(str(n) for n in ipaddress.collapse_addresses(sorted(set(nets))))


def norm_services(services: Iterable[Service]) -> tuple[Service, ...]:
    """A canonical form of a set of services, with overlapping and adjacent port ranges merged."""
    by_proto: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for proto, lo, hi in services:
        by_proto[proto].append((lo, hi))
    if "ip" in by_proto:
        return (("ip", *ANY_PORTS),)
    out: list[Service] = []
    for proto in sorted(by_proto):
        merged: list[list[int]] = []
        for lo, hi in sorted(by_proto[proto]):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
            else:
                merged.append([lo, hi])
        out += [(proto, lo, hi) for lo, hi in merged]
    return tuple(out)


def _ports(tokens: list[str]) -> list[tuple[int, int]]:
    """Port ranges for `eq X`, `range A B`, `gt X`, `lt X`, `neq X`, or none (all ports)."""
    if not tokens:
        return [ANY_PORTS]
    op, args = tokens[0], tokens[1:]
    if op == "eq" and len(args) == 1:
        p = port_number(args[0])
        return [(p, p)]
    if op == "range" and len(args) == 2:
        return [(port_number(args[0]), port_number(args[1]))]
    if op == "gt" and len(args) == 1:
        return [(port_number(args[0]) + 1, 65535)]
    if op == "lt" and len(args) == 1:
        return [(0, port_number(args[0]) - 1)]
    if op == "neq" and len(args) == 1:
        p = port_number(args[0])
        return [(0, p - 1), (p + 1, 65535)]
    raise NotComparable(" ".join(tokens))


def _protocols(proto: str) -> list[str]:
    return ["tcp", "udp"] if proto == "tcp-udp" else [proto]


def _service_spec(tokens: list[str]) -> list[Service]:
    """`<proto> [destination <ports>]` as in `service ...` and `service-object ...`."""
    proto, rest = tokens[0], tokens[1:]
    if "source" in rest:
        raise NotComparable("source port")
    if rest and rest[0] == "destination":
        rest = rest[1:]
    if proto in ("ip", "icmp") and not rest:
        return [(proto, *ANY_PORTS)]
    if proto not in ("tcp", "udp", "tcp-udp"):
        raise NotComparable(" ".join(tokens))  # ICMP types, other protocols
    return [(p, lo, hi) for p in _protocols(proto) for lo, hi in _ports(rest)]


def _address(tokens: list[str]) -> ipaddress.IPv4Network | list[ipaddress.IPv4Network]:
    if tokens[0] == "host" and len(tokens) == 2:
        return ipaddress.IPv4Network(tokens[1])
    if tokens[0] == "subnet" and len(tokens) == 3:
        return ipaddress.IPv4Network(f"{tokens[1]}/{tokens[2]}")
    if tokens[0] == "range" and len(tokens) == 3:
        return list(ipaddress.summarize_address_range(ipaddress.IPv4Address(tokens[1]),
                                                      ipaddress.IPv4Address(tokens[2])))
    if len(tokens) == 2 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[0]):
        return ipaddress.IPv4Network(f"{tokens[0]}/{tokens[1]}")
    if len(tokens) == 1 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[0]):  # `network-object 10.1.1.1`
        return ipaddress.IPv4Network(tokens[0])
    raise NotComparable(" ".join(tokens))  # IPv6, fqdn


class Catalog:
    """Every object and object-group on one ASA, expanded, and where the ACLs use them."""

    def __init__(self, disc: Discovery) -> None:
        self.blocks = disc.config.objects
        self._nets: dict[str, tuple[str, ...] | None] = {}
        self._svcs: dict[str, tuple[Service, ...] | None] = {}
        self.used_in: dict[str, set[str]] = defaultdict(set)  # object name -> ACLs whose rules use it
        seen: set[tuple[str, int]] = set()
        for acl, aces in disc.acls.items():
            for a in aces:
                if (acl, a.line) in seen or a.action not in ("permit", "deny"):
                    continue
                seen.add((acl, a.line))
                for name in _REF.findall(a.text):
                    self.used_in[name].add(acl)

    def header(self, name: str) -> list[str]:
        """The header words: ["object", "network", NAME] or ["object-group", "service", NAME, "tcp"]."""
        return self.blocks[name][0].split()

    def is_network(self, name: str) -> bool:
        return name in self.blocks and self.header(name)[1] == "network"

    def is_service(self, name: str) -> bool:
        return name in self.blocks and self.header(name)[1] == "service"

    def is_group(self, name: str) -> bool:
        return self.header(name)[0] == "object-group"

    def taken(self, name: str) -> bool:
        return name in self.blocks

    def definition(self, name: str, _seen: set[str] | None = None) -> list[str]:
        """The configuration of an object, preceded by the objects and groups it refers to."""
        seen = _seen if _seen is not None else set()
        if name in seen or name not in self.blocks:
            return []
        seen.add(name)
        out: list[str] = []
        for line in self.blocks[name][1:]:
            m = re.match(r"^\s*(?:group-object|(?:network|service)-object object)\s+(\S+)", line)
            if m:
                out += self.definition(m.group(1), seen)
        return out + [x for x in self.blocks[name] if not x.strip().startswith("nat ")]

    # ---- networks --------------------------------------------------------------------------

    def networks(self, name: str) -> tuple[str, ...] | None:
        """The addresses a network object or group stands for, canonical; None if not comparable."""
        if name not in self._nets:
            self._nets[name] = None  # also breaks reference loops
            try:
                self._nets[name] = norm_networks(self._expand_networks(name))
            except (NotComparable, ValueError, KeyError, IndexError):
                pass
        return self._nets[name]

    def _expand_networks(self, name: str) -> list[ipaddress.IPv4Network]:
        if not self.is_network(name):
            raise NotComparable(name)
        out: list[ipaddress.IPv4Network] = []
        for line in self.blocks[name][1:]:
            tokens = line.split()
            if tokens[0] in ("description", "nat"):
                continue
            if tokens[0] == "network-object":
                tokens = tokens[1:]
            if tokens[0] in ("object", "group-object"):
                ref = tokens[-1]
                if self.networks(ref) is None:
                    raise NotComparable(ref)
                out += [ipaddress.IPv4Network(n) for n in self.networks(ref) or ()]
                continue
            got = _address(tokens)
            out += got if isinstance(got, list) else [got]
        if not out:
            raise NotComparable(f"{name} is empty")
        return out

    # ---- services --------------------------------------------------------------------------

    def services(self, name: str) -> tuple[Service, ...] | None:
        """The services a service object or group stands for, canonical; None if not comparable."""
        if name not in self._svcs:
            self._svcs[name] = None
            try:
                self._svcs[name] = norm_services(self._expand_services(name))
            except (NotComparable, ValueError, KeyError, IndexError):
                pass
        return self._svcs[name]

    def typed_protocol(self, name: str) -> str | None:
        """For `object-group service NAME tcp|udp|tcp-udp` (ports only), that protocol."""
        h = self.header(name)
        return h[3] if h[0] == "object-group" and h[1] == "service" and len(h) > 3 else None

    def _expand_services(self, name: str) -> list[Service]:
        if not self.is_service(name):
            raise NotComparable(name)
        typed = self.typed_protocol(name)
        out: list[Service] = []
        for line in self.blocks[name][1:]:
            tokens = line.split()
            if tokens[0] == "description":
                continue
            if tokens[0] == "group-object" or tokens[:2] == ["service-object", "object"]:
                ref = tokens[-1]
                if self.services(ref) is None or (typed and self.typed_protocol(ref) != typed):
                    raise NotComparable(ref)
                out += list(self.services(ref) or ())
            elif tokens[0] == "port-object" and typed:
                out += [(p, lo, hi) for p in _protocols(typed) for lo, hi in _ports(tokens[1:])]
            elif tokens[0] in ("service-object", "service") and len(tokens) > 1:
                out += _service_spec(tokens[1:])
            else:
                raise NotComparable(line)
        if not out:
            raise NotComparable(f"{name} is empty")
        return out

    # ---- reuse -----------------------------------------------------------------------------

    def _rank(self, name: str, acl: str) -> tuple[bool, int, bool, str]:
        """Used in this ACL first, then the most widely used, objects before groups, then by name."""
        return (acl not in self.used_in.get(name, ()), -len(self.used_in.get(name, ())), self.is_group(name),
                name)

    def find_networks(self, nets: Iterable[ipaddress.IPv4Network], acl: str) -> list[str]:
        """Existing network objects and groups for exactly these addresses, best first."""
        want = norm_networks(nets)
        found = [n for n in self.blocks if self.is_network(n) and self.networks(n) == want]
        return sorted(found, key=lambda n: self._rank(n, acl))

    def find_network(self, nets: Iterable[ipaddress.IPv4Network], acl: str) -> str | None:
        found = self.find_networks(nets, acl)
        return found[0] if found else None

    def find_services(self, services: Iterable[Service], acl: str) -> list[str]:
        """Existing service objects and groups for exactly these services, best first.

        A group typed `tcp-udp` is skipped: an ACL line names one protocol in front of it.
        """
        want = norm_services(services)
        found = [n for n in self.blocks if self.is_service(n) and self.typed_protocol(n) != "tcp-udp"
                 and self.services(n) == want]
        return sorted(found, key=lambda n: self._rank(n, acl))

    def find_service(self, services: Iterable[Service], acl: str) -> str | None:
        found = self.find_services(services, acl)
        return found[0] if found else None
