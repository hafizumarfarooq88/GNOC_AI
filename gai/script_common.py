"""Shared scaffolding for all standalone scripts in scripts/."""

import argparse
import datetime
import json
import logging
import signal
import sys
import threading
from collections.abc import Callable
from typing import Any, NoReturn

from gai.logging import configure_logging, get_logger, redact_text
from gai.results import RunResult
from gai.secrets import SecretError

# Errors caused by the input (options, credentials, inventory, files), shown as one line (QA-D-5).
_USER_ERRORS: tuple[type[BaseException], ...] = (
    SecretError, ValueError, FileNotFoundError, PermissionError, IsADirectoryError, NotADirectoryError,
)

_active_result: RunResult | None = None


class JobCancelled(BaseException):
    """Raised when execution is cancelled via SIGTERM or SIGINT."""

    def __init__(self, message: str = "Job cancelled", result: RunResult | None = None) -> None:
        super().__init__(message)
        self.result = result


def set_active_result(result: RunResult | None) -> None:
    """Register the currently active RunResult for cancellation handling."""
    global _active_result
    _active_result = result


def get_active_result() -> RunResult | None:
    """Return the currently registered RunResult, if any."""
    return _active_result


def _collector_name(prog: str) -> str:
    """Script name without ``.py`` (QA-C-21: the error document said 'x.py', results said 'x')."""
    return prog[:-3] if prog.endswith(".py") else prog


def _error_document(prog: str, started_at: datetime.datetime, message: str) -> dict[str, Any]:
    """A RunResult-shaped failure document (QA-C-21), plus the older ``status``/``error`` keys."""
    now = datetime.datetime.now(datetime.UTC).isoformat()
    return {
        "collector": _collector_name(prog),
        "started_at": started_at.isoformat(),
        "finished_at": now,
        "results": [{"device": "(script)", "status": "failed", "changes": [], "error": message}],
        "cancelled": False,
        "status": "error",
        "error": message,
    }


class _GaiArgumentParser(argparse.ArgumentParser):
    """Usage errors exit 1 (2 means 'some devices failed') and keep the --json promise (QA-C-11)."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        if "--json" in sys.argv[1:]:
            doc = _error_document(self.prog, datetime.datetime.now(datetime.UTC), f"usage: {message}")
            sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        raise SystemExit(1)


def build_parser(description: str, epilog: str | None = None) -> argparse.ArgumentParser:
    """Build an ArgumentParser pre-populated with standard GAI script flags."""
    parser = _GaiArgumentParser(
        description=description,
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Report planned actions without writing changes to firewalls or database",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Output machine-readable JSON on stdout (human messages go to stderr)",
    )
    parser.add_argument(
        "--device",
        action="append",
        dest="devices",
        metavar="NAME",
        default=None,
        help="Limit execution to named device (repeatable)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase logging verbosity (-v for INFO, -vv for DEBUG)",
    )
    return parser


def format_table(result: RunResult) -> str:
    """Format a RunResult into a readable text summary table."""
    duration = (result.finished_at - result.started_at).total_seconds()
    status_tag = " (CANCELLED)" if result.cancelled else ""
    lines = [
        f"Collector : {result.collector}{status_tag}",
        (
            f"Started   : {result.started_at.isoformat()}   "
            f"Finished: {result.finished_at.isoformat()} ({duration:.2f}s)"
        ),
        "",
        f"{'DEVICE':<25} {'STATUS':<10} {'CHANGES':<35} {'ERROR'}",
        "-" * 85,
    ]
    for d in result.results:
        changes_str = ", ".join(d.changes) if d.changes else "-"
        error_str = d.error or "-"
        lines.append(f"{d.device:<25} {d.status:<10} {changes_str:<35} {error_str}")

    return "\n".join(lines)


def run(
    main_fn: Callable[[argparse.Namespace], RunResult],
    parser: argparse.ArgumentParser | None = None,
    argv: list[str] | None = None,
) -> int:
    """Execute a script's main function, format its output, and return exit code 0 / 1 / 2."""
    if parser is None:
        parser = build_parser(description=main_fn.__doc__ or "GAI Script")

    args = parser.parse_args(argv)

    # Configure logging level
    log_level = logging.WARNING
    if args.verbose == 1:
        log_level = logging.INFO
    elif args.verbose >= 2:
        log_level = logging.DEBUG

    configure_logging(log_level)
    logger = get_logger("gai")
    started_at = datetime.datetime.now(datetime.UTC)

    old_sigint: Any = None
    old_sigterm: Any = None

    def _sig_handler(signum: int, frame: Any) -> None:
        signame = signal.Signals(signum).name
        raise JobCancelled(f"Process received {signame}")

    try:
        if threading.current_thread() is threading.main_thread():
            old_sigint = signal.signal(signal.SIGINT, _sig_handler)
            old_sigterm = signal.signal(signal.SIGTERM, _sig_handler)
    except (ValueError, AttributeError):
        pass

    try:
        result = main_fn(args)
    except JobCancelled as exc:
        logger.warning("Execution cancelled: %s", exc)
        now = datetime.datetime.now(datetime.UTC)
        res = exc.result or _active_result
        if res is None:
            res = RunResult(
                collector=parser.prog,
                started_at=started_at,
                finished_at=now,
                cancelled=True,
                results=[],
            )
        else:
            res.cancelled = True
            res.finished_at = now

        if args.json:
            sys.stdout.write(res.model_dump_json(indent=2) + "\n")
        else:
            sys.stdout.write(format_table(res) + "\n")
        return 1
    except Exception as exc:
        message = redact_text(f"{type(exc).__name__}: {exc}")
        if isinstance(exc, _USER_ERRORS) and not args.verbose:
            # QA-D-5: a wrong option or missing credential is one clear line, not a traceback.
            logger.error("%s", message)
            sys.stderr.write("(run again with -v to see the full details)\n")
        else:
            logger.exception("Execution failed: %s", exc)
        if args.json:
            # --json promises exactly one JSON document on stdout, even on failure.
            sys.stdout.write(json.dumps(_error_document(parser.prog, started_at, message), indent=2) + "\n")
        return 1
    finally:
        if old_sigint is not None:
            try:
                signal.signal(signal.SIGINT, old_sigint)
            except (ValueError, AttributeError):
                pass
        if old_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, old_sigterm)
            except (ValueError, AttributeError):
                pass
        set_active_result(None)

    if args.json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    else:
        sys.stdout.write(format_table(result) + "\n")

    return result.exit_code()
