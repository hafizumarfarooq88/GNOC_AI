"""Command-line options shared by the ASA scripts."""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path
from typing import Any

from gai.results import DeviceResult, RunResult


def add_device_options(parser: argparse.ArgumentParser) -> None:
    g = parser.add_argument_group("ASA connection")
    g.add_argument("--host", required=True, help="ASA management address or DNS name")
    g.add_argument("--cred-ref", help="Credential reference for the SSH user (e.g. asa-lab)")
    g.add_argument("--enable-ref", help="Credential reference whose password is the enable secret "
                                        "(only if the user does not land in privileged mode)")
    g.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    g.add_argument("--replay", metavar="DIR",
                   help="Answer commands from recorded outputs in DIR instead of SSH (offline demo, tests)")


def result(name: str, device: str, started: datetime.datetime, changes: list[str],
           status: str = "ok", error: str | None = None) -> RunResult:
    return RunResult(collector=name, started_at=started, finished_at=datetime.datetime.now(datetime.UTC),
                     results=[DeviceResult(device=device, status=status,  # type: ignore[arg-type]
                                           changes=changes, error=error)])


def now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def write_json(path: str | Path, data: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


def read_json(path: str | Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))
