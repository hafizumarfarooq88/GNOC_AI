"""Run GAI scripts one after another, printing each step and the exact command, for the job scripts.

Used by the scripts that chain others (``run-all-asa-fcr-steps.py``, ``netbox-devices-sync.py``,
``fcr-inbox-poll.py``) and by the Temporal worker (``gai/worker/``), so an engineer can repeat
any step by hand.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import shlex
import signal
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"

# A stderr line starting with this prefix carries transient display data (for example the
# sample-ticket preview of jira-connection-check.py). It is forwarded live to ``on_line`` only:
# never echoed to this process's stderr (container logs), never written to ``log``, and never kept
# in the stderr buffer that becomes an error result (Temporal history, ledger).
TRANSIENT_LINE_PREFIX = "PREVIEW "


def say(text: str = "", on_line: Callable[[str], None] | None = None) -> None:
    """Write one human line to stderr and optionally forward it to ``on_line`` in order."""
    sys.stderr.write(text + "\n")
    sys.stderr.flush()
    if on_line is not None:
        on_line(text)


def _linux_pdeathsig_preexec() -> Callable[[], None] | None:
    """Return a Linux preexec_fn setting PR_SET_PDEATHSIG(SIGKILL) on child subprocesses."""
    if not sys.platform.startswith("linux"):
        return None
    libc_name = ctypes.util.find_library("c") or "libc.so.6"
    libc = ctypes.CDLL(libc_name, use_errno=True)
    parent_pid = os.getpid()

    def _preexec() -> None:
        pr_set_pdeathsig = 1
        libc.prctl(pr_set_pdeathsig, signal.SIGKILL, 0, 0, 0)
        # Guard against the narrow window where parent exited before fork->prctl completed.
        if os.getppid() != parent_pid:
            os._exit(1)

    return _preexec


def _stream_with_cancel(
    cmd: list[str],
    shown: str,
    log: Path | None,
    *,
    on_line: Callable[[str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[int, str, str, bool]:
    """Run a child script, streaming stderr lines live to ``on_line`` and optionally writing ``log``."""
    out: list[str] = []
    err: list[str] = []
    cancelled = False
    log_fh = None
    if log is not None:
        log.parent.mkdir(parents=True, exist_ok=True)
        log_fh = open(log, "w", encoding="utf-8")
        log_fh.write(f"$ {shown}\n")
        log_fh.flush()

    try:
        proc = subprocess.Popen(  # noqa: S603 - argv list validated by caller, shell=False
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            preexec_fn=_linux_pdeathsig_preexec(),
        )
        # stdout (the JSON result) is read on its own thread so a large payload cannot deadlock stderr.
        reader = threading.Thread(target=lambda: out.append(proc.stdout.read()), daemon=True)  # type: ignore[union-attr]
        reader.start()

        stop_watch = threading.Event()

        def _watch_cancel() -> None:
            nonlocal cancelled
            if cancel_event is None:
                return
            while not stop_watch.is_set():
                if cancel_event.wait(timeout=0.05):
                    cancelled = True
                    try:
                        proc.terminate()
                    except OSError:
                        return
                    try:
                        proc.wait(timeout=1.5)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                        except OSError:
                            pass
                    return

        watcher: threading.Thread | None = None
        if cancel_event is not None:
            watcher = threading.Thread(target=_watch_cancel, daemon=True)
            watcher.start()

        for line in proc.stderr:  # type: ignore[union-attr]
            if line.startswith(TRANSIENT_LINE_PREFIX):
                if on_line is not None:
                    on_line(line.rstrip("\n"))
                continue
            err.append(line)
            if log_fh is not None:
                log_fh.write(line)
                log_fh.flush()
            say(f"    | {line.rstrip()}", on_line=on_line)

        proc.wait()
        stop_watch.set()
        if watcher is not None:
            watcher.join(timeout=2.0)
        reader.join(timeout=2.0)
    finally:
        if log_fh is not None:
            log_fh.close()

    return proc.returncode, "".join(out), "".join(err), cancelled


def _stream(
    cmd: list[str],
    shown: str,
    log: Path | None,
) -> tuple[int, str, str]:
    """Preserve 3-tuple return signature for existing callers of ``gai.steps._stream``."""
    returncode, out, err, _ = _stream_with_cancel(cmd, shown, log)
    return returncode, out, err


class Steps:
    """Sequential script runner with optional live line streaming and cancellation support."""

    def __init__(
        self,
        dry_run: bool = False,
        *,
        on_line: Callable[[str], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        self.n = 0
        self.dry_run = dry_run
        self._on_line = on_line
        self._cancel_event = cancel_event

    def run(
        self,
        title: str,
        script: str,
        args: list[str],
        log: Path | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Run one script; ``log`` saves streamed lines to a file when provided."""
        self.n += 1
        cmd = [sys.executable, str(SCRIPTS / script), *args, "--json"]
        shown = " ".join(shlex.quote(a) for a in [f"scripts/{script}", *args])
        say(f"\n=== Step {self.n}: {title}" if self._on_line is None else f"=== Step {self.n}: {title}",
            on_line=self._on_line)
        say(f"    $ {shown}", on_line=self._on_line)
        if self.dry_run:
            return True, {}
        cancelled = False
        if log is None and self._on_line is None and self._cancel_event is None:
            proc = subprocess.run(  # noqa: S603 - argv list validated by caller, shell=False
                cmd,
                capture_output=True,
                text=True,
                check=False,
                preexec_fn=_linux_pdeathsig_preexec(),
            )
            returncode, out, err = proc.returncode, proc.stdout, proc.stderr
        else:
            if log is not None:
                say(f"    (its steps, also in {log}:)", on_line=self._on_line)
            returncode, out, err, cancelled = _stream_with_cancel(
                cmd,
                shown,
                log,
                on_line=self._on_line,
                cancel_event=self._cancel_event,
            )
        if cancelled:
            doc: dict[str, Any] = {
                "status": "error",
                "error": "Execution cancelled",
                "exit_code": returncode,
            }
        else:
            try:
                doc = json.loads(out)
            except json.JSONDecodeError:
                doc = {
                    "status": "error",
                    "error": (err or out).strip()[-500:],
                    "exit_code": returncode,
                }
        for r in doc.get("results", []):
            for c in r.get("changes", []):
                say(f"    {c}", on_line=self._on_line)
            if r.get("error"):
                say(f"    ERROR: {r['error']}", on_line=self._on_line)
        if doc.get("status") == "error":
            say(f"    ERROR: {doc.get('error')}", on_line=self._on_line)
        ok = returncode == 0 and not cancelled
        say(f"    -> {'OK' if ok else 'FAILED'}", on_line=self._on_line)
        return ok, doc
