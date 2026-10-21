"""Run GAI scripts one after another, printing each step and the exact command, for the job scripts.

Used by the scripts that chain others (``run-all-asa-fcr-steps.py``, ``netbox-devices-sync.py``,
``fcr-inbox-poll.py``), so an engineer can repeat any step by hand.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def say(text: str = "") -> None:
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


class Steps:
    def __init__(self, dry_run: bool) -> None:
        self.n = 0
        self.dry_run = dry_run

    def run(self, title: str, script: str, args: list[str],
            log: Path | None = None) -> tuple[bool, dict[str, Any]]:
        """Run one script; ``log`` keeps what it printed (a chained job's own steps) in a file."""
        self.n += 1
        cmd = [sys.executable, str(SCRIPTS / script), *args, "--json"]
        shown = " ".join(shlex.quote(a) for a in [f"scripts/{script}", *args])
        say(f"\n=== Step {self.n}: {title}")
        say(f"    $ {shown}")
        if self.dry_run:
            return True, {}
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
        if log is not None:
            log.parent.mkdir(parents=True, exist_ok=True)
            log.write_text(f"$ {shown}\n{proc.stderr}", encoding="utf-8")
            say(f"    (its steps: {log})")
        try:
            doc: dict[str, Any] = json.loads(proc.stdout)
        except json.JSONDecodeError:
            doc = {"status": "error", "error": (proc.stderr or proc.stdout).strip()[-500:]}
        for r in doc.get("results", []):
            for c in r.get("changes", []):
                say(f"    {c}")
            if r.get("error"):
                say(f"    ERROR: {r['error']}")
        if doc.get("status") == "error":
            say(f"    ERROR: {doc.get('error')}")
        ok = proc.returncode == 0
        say(f"    -> {'OK' if ok else 'FAILED'}")
        return ok, doc
