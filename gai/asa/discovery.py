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
    AsaVersion,
    Route,
    RunningConfig,
    parse_running_config,
    parse_show_access_list,
    parse_show_route,
    parse_show_version,
)
from gai.asa.session import AsaCommandRunner, command_filename

DISCOVERY_COMMANDS = ("show version", "show running-config", "show route", "show access-list")


class Discovery(BaseModel):
    host: str
    collected_at: datetime.datetime
    version: AsaVersion
    config: RunningConfig
    routes: list[Route] = Field(default_factory=list)
    acls: dict[str, list[Ace]] = Field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.config.hostname or self.version.hostname or self.host

    def summary(self) -> list[str]:
        named = [i for i in self.config.interfaces if i.nameif]
        rules = sum(1 for aces in self.acls.values() for a in aces if a.action in ("permit", "deny"))
        return [
            f"hostname {self.name}",
            f"ASA {self.version.version or '?'} on {self.version.model or '?'}",
            f"{len(named)} named interfaces: "
            + ", ".join(f"{i.nameif}({i.security_level})" for i in named),
            f"{len(self.routes)} routes",
            f"{len(self.config.access_groups_in)} interface ACLs bound"
            + (f", global ACL {self.config.access_group_global}" if self.config.access_group_global else ""),
            f"{rules} expanded ACL lines in {len(self.acls)} ACLs",
            f"{len(self.config.network_objects)} network objects",
        ]


def collect(session: AsaCommandRunner, raw_dir: Path | None = None) -> Discovery:
    """Run the discovery commands and parse them."""
    outputs: dict[str, str] = {}
    for cmd in DISCOVERY_COMMANDS:
        outputs[cmd] = session.run(cmd)
        if raw_dir is not None:
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / command_filename(cmd)).write_text(outputs[cmd], encoding="utf-8")
    config = parse_running_config(outputs["show running-config"])
    return Discovery(
        host=session.host,
        collected_at=datetime.datetime.now(datetime.UTC),
        version=parse_show_version(outputs["show version"]),
        config=config,
        routes=parse_show_route(outputs["show route"]),
        acls=parse_show_access_list(outputs["show access-list"]),
    )


def save(discovery: Discovery, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(discovery.model_dump_json(indent=2), encoding="utf-8")


def load(path: Path | str) -> Discovery:
    return Discovery.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))
