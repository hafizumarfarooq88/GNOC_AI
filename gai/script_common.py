"""Shared scaffolding for all standalone scripts in scripts/."""
import argparse
import datetime
import json
import logging
import sys
from collections.abc import Callable

from gai.logging import configure_logging, get_logger, redact_text
from gai.results import RunResult


def build_parser(description: str, epilog: str | None = None) -> argparse.ArgumentParser:
    """Build an ArgumentParser pre-populated with standard GAI script flags."""
    parser = argparse.ArgumentParser(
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
    lines = [
        f"Collector : {result.collector}",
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

    try:
        result = main_fn(args)
    except Exception as exc:
        logger.exception("Execution failed: %s", exc)
        if args.json:
            # --json promises exactly one JSON document on stdout, even on failure.
            sys.stdout.write(json.dumps({
                "collector": parser.prog,
                "status": "error",
                "error": redact_text(f"{type(exc).__name__}: {exc}"),
                "finished_at": datetime.datetime.now(datetime.UTC).isoformat(),
            }, indent=2) + "\n")
        return 1

    if args.json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    else:
        sys.stdout.write(format_table(result) + "\n")

    return result.exit_code()
