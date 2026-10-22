"""Run GAI scripts one after another, printing each step and the exact command, for the job scripts.

Used by the scripts that chain others (``run-all-asa-fcr-steps.py``, ``netbox-devices-sync.py``,
``fcr-inbox-poll.py``), so an engineer can repeat any step by hand.
"""
from __future__ import annotations

import json
import shlex
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def say(text: str = "") -> None:
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


def _stream(cmd: list[str], shown: str, log: Path) -> tuple[int, str, str]:
    """Run a chained job, showing its steps as they happen (indented) and writing them to ``log``.

    A device run takes minutes; without this the timer's journal is silent until it ends.
    """
    log.parent.mkdir(parents=True, exist_ok=True)
    out: list[str] = []
    err: list[str] = []
    with open(log, "w", encoding="utf-8") as fh:
        fh.write(f"$ {shown}\n")
        fh.flush()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,  # noqa: S603
                                text=True, bufsize=1)
        # stdout (the JSON result) is read on its own thread, so a large result can't block the child.
        reader = threading.Thread(target=lambda: out.append(proc.stdout.read()))  # type: ignore[union-attr]
        reader.start()
        for line in proc.stderr:  # type: ignore[union-attr]
            err.append(line)
            fh.write(line)
            fh.flush()
            say(f"    | {line.rstrip()}")
        proc.wait()
        reader.join()
    return proc.returncode, "".join(out), "".join(err)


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
        if log is None:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
            returncode, out, err = proc.returncode, proc.stdout, proc.stderr
        else:
            say(f"    (its steps, also in {log}:)")
            returncode, out, err = _stream(cmd, shown, log)
        try:
            doc: dict[str, Any] = json.loads(out)
        except json.JSONDecodeError:
            doc = {"status": "error", "error": (err or out).strip()[-500:]}
        for r in doc.get("results", []):
            for c in r.get("changes", []):
                say(f"    {c}")
            if r.get("error"):
                say(f"    ERROR: {r['error']}")
        if doc.get("status") == "error":
            say(f"    ERROR: {doc.get('error')}")
        ok = returncode == 0
        say(f"    -> {'OK' if ok else 'FAILED'}")
        return ok, doc
