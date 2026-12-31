"""Collect what GAI needs to know about one ASA, as one JSON document.

The raw command outputs are kept next to the JSON (``<name>.raw/``) so every verdict can be
traced back to what the ASA said. Both stay on the GAI server; they are never committed.
"""
from __future__ import annotations

import datetime
import json
from pathlib import Path

from pydantic import BaseModel, Field

from gai.asa.parse import (
    Ace,
    ArpEntry,
    AsaVersion,
    Route,
    RoutingNeighbor,
    RunningConfig,
    parse_routing_neighbors,
    parse_running_config,
    parse_show_access_list,
    parse_show_arp,
    parse_show_route,
    parse_show_version,
)
from gai.asa.session import AsaCommandRunner, AsaError, command_filename
from gai.drivers.asa import mask_asa_secrets
from gai.logging import get_logger

logger = get_logger("gai.asa.discovery")

DISCOVERY_COMMANDS = ("show version", "show running-config", "show route", "show access-list")
# Context for classifying each segment in NetBox (management, P2P link, DMZ). A firewall or a
# recording without them is still discovered; the classification just has less evidence.
OPTIONAL_COMMANDS = ("show arp", "show ospf neighbor", "show bgp summary", "show eigrp neighbors")


class Discovery(BaseModel):
    host: str
    collected_at: datetime.datetime
    version: AsaVersion
    config: RunningConfig
    routes: list[Route] = Field(default_factory=list)
    acls: dict[str, list[Ace]] = Field(default_factory=dict)
    arp: list[ArpEntry] | None = None  # None: `show arp` was not available
    neighbors: list[RoutingNeighbor] = Field(default_factory=list)

    @property
    def name(self) -> str:
        return self.config.hostname or self.version.hostname or self.host

    def summary(self) -> list[str]:
        named = [i for i in self.config.interfaces if i.nameif]
        rules = sum(1 for aces in self.acls.values() for a in aces if a.action in ("permit", "deny"))
        cfg = self.config
        out = [
            f"hostname {self.name}",
            f"ASA {self.version.version or '?'} on {self.version.model or '?'}",
            f"{len(named)} named interfaces: "
            + ", ".join(f"{i.nameif}({i.security_level})" for i in named),
            f"{len(self.routes)} routes",
            f"{len(cfg.access_groups_in)} inbound and {len(cfg.access_groups_out)} outbound interface ACLs "
            "bound" + (f", global ACL {cfg.access_group_global}" if cfg.access_group_global else ""),
            f"{rules} expanded ACL lines in {len(self.acls)} ACLs",
            f"{len(cfg.network_objects)} network objects",
        ]
        # Per interface (each DMZ): what filters and steers its traffic.
        for i in named:
            nameif = i.nameif or ""
            acl_in, acl_out = cfg.access_groups_in.get(nameif, "-"), cfg.access_groups_out.get(nameif, "-")
            out.append(f"  {nameif} ({i.network or 'no address'}, security {i.security_level}): "
                       f"in {acl_in}, out {acl_out}, policy-route {i.policy_route or '-'}")
        for name in cfg.route_maps:
            uses = cfg.route_map_uses.get(name, [])
            if any(u.endswith("policy-route") for u in uses):
                continue  # shown on its interface above
            where = "; ".join(uses) or "not used"
            out.append(f"  route-map {name} ({where}): not policy routing; its effect on routes is "
                       "already in `show route`")
        return out


def collect(session: AsaCommandRunner, raw_dir: Path | None = None) -> Discovery:
    """Run the discovery commands and parse them."""
    outputs: dict[str, str] = {}
    for cmd in DISCOVERY_COMMANDS:
        outputs[cmd] = session.run(cmd)
        if raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            # QA-C-5: secrets are masked before the raw evidence is written (parsing uses the original).
            (raw_dir / command_filename(cmd)).write_text(mask_asa_secrets(outputs[cmd]), encoding="utf-8")
    for cmd in OPTIONAL_COMMANDS:
        try:
            outputs[cmd] = session.run(cmd)
        except AsaError as exc:
            logger.info("%s not available: %s", cmd, exc)
            continue
        if raw_dir is not None:
            # QA-C-5: secrets are masked before the raw evidence is written (parsing uses the original).
            (raw_dir / command_filename(cmd)).write_text(mask_asa_secrets(outputs[cmd]), encoding="utf-8")
    config = parse_running_config(outputs["show running-config"])
    return Discovery(
        host=session.host,
        collected_at=datetime.datetime.now(datetime.UTC),
        version=parse_show_version(outputs["show version"]),
        config=config,
        routes=parse_show_route(outputs["show route"]),
        acls=parse_show_access_list(outputs["show access-list"]),
        arp=parse_show_arp(outputs["show arp"]) if "show arp" in outputs else None,
        neighbors=parse_routing_neighbors(outputs.get("show ospf neighbor", ""),
                                          outputs.get("show bgp summary", ""),
                                          outputs.get("show eigrp neighbors", "")),
    )


def save(discovery: Discovery, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(discovery.model_dump_json(indent=2), encoding="utf-8")


def load(path: Path | str) -> Discovery:
    return Discovery.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
