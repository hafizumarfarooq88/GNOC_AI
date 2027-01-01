"""Shared CLI argument parsing and execution wiring for device-backups-run and device-show-commands-run."""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Literal

from gai.backups.models import BackupDeviceOutcome, BackupJobResult, CommandSetSpec
from gai.backups.runner import (
    BackupJobStoreProtocol,
    MemoryBackupJobStore,
    PostgresBackupJobStore,
    default_backup_parallel,
    default_backup_per_site,
    parse_select_expr,
    resolve_targets,
    run_fanout_job,
)
from gai.configstore import default_configs_root
from gai.drivers.common import load_show_commands, normalise_platform_name
from gai.drivers.readonly import SUPPORTED_PLATFORMS, ReadOnlyViolation
from gai.inventory import InventoryError
from gai.results import DeviceResult, RunResult
from gai.runs import DbRecorder, RunTrigger, default_spool_recorder_from_env
from gai.script_common import build_parser


def add_fanout_common_options(parser: argparse.ArgumentParser) -> None:
    """Attach target selection, parallelism, replay, and storage options to ``parser``."""
    group = parser.add_argument_group("Target selection & fan-out")
    group.add_argument(
        "--select",
        action="append",
        dest="selectors",
        metavar="KEY=VAL",
        default=None,
        help="Filter targets by site=..,platform=..,role=.. (comma-separated or repeatable)",
    )
    group.add_argument(
        "--devices",
        action="append",
        dest="device_lists",
        metavar="A,B",
        default=None,
        help="Comma-separated list of target device/manager names (repeatable)",
    )
    group.add_argument(
        "--all",
        action="store_true",
        dest="all_targets",
        default=False,
        help="Select all enabled managed devices and FMC managers",
    )
    group.add_argument(
        "--parallel",
        type=int,
        default=None,
        help="Max concurrent devices globally (default GAI_BACKUP_PARALLEL=20)",
    )
    group.add_argument(
        "--replay",
        metavar="DIR",
        default=None,
        help="Replay recorded command/API outputs from DIR instead of live network logins",
    )
    group.add_argument(
        "--inventory",
        metavar="FILE",
        default=None,
        help="Optional devices.toml path (default GAI_DEVICES or ~/.config/gai/devices.toml)",
    )
    group.add_argument(
        "--configs-dir",
        metavar="DIR",
        default=None,
        help="Config store root directory (default $GAI_JOBS/configs)",
    )
    group.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Optional file path to write the full BackupJobResult JSON report",
    )


def _flatten_device_names(args: argparse.Namespace) -> list[str]:
    names: list[str] = []
    for item in getattr(args, "devices", None) or ():
        for part in str(item).split(","):
            clean = part.strip()
            if clean:
                names.append(clean)
    for item in getattr(args, "device_lists", None) or ():
        for part in str(item).split(","):
            clean = part.strip()
            if clean:
                names.append(clean)
    return list(dict.fromkeys(names))


def _outcome_to_device_result(out: BackupDeviceOutcome) -> DeviceResult:
    if out.status in ("stored", "unchanged"):
        return DeviceResult(device=out.device_name, status="ok", changes=[out.summary])
    if out.status == "skipped_busy":
        return DeviceResult(device=out.device_name, status="skipped_busy", changes=[out.summary])
    if out.status == "unsupported":
        return DeviceResult(
            device=out.device_name,
            status="skipped",
            changes=[out.error_message or out.summary or "unsupported"],
        )
    err = f"{out.error_class}: {out.error_message}" if out.error_class else (out.error_message or out.summary)
    return DeviceResult(device=out.device_name, status="failed", error=err)


def _load_file_command_sets(command_set_path: Path) -> dict[tuple[str, str], CommandSetSpec]:
    specs: dict[tuple[str, str], CommandSetSpec] = {}
    name = command_set_path.stem
    for idx, plat in enumerate(sorted(SUPPORTED_PLATFORMS), 1):
        try:
            cmds = load_show_commands(command_set_path, platform=plat)
        except ReadOnlyViolation:
            continue
        specs[(name, plat)] = CommandSetSpec(
            id=idx,
            name=name,
            platform=plat,
            version=1,
            commands=cmds,
        )
    if not specs:
        raise ValueError(f"Command set file {command_set_path} contains no valid commands for any platform")
    return specs


def _resolve_trigger() -> RunTrigger:
    raw = os.environ.get("GAI_RUN_TRIGGER", "").strip()
    if raw in ("timer", "portal", "cli"):
        return raw  # type: ignore[return-value]
    return "cli"


def execute_fanout_cli(
    args: argparse.Namespace,
    *,
    collector: str,
    kind: Literal["config", "show"],
    backup_kind: Literal["running", "startup", "all"] = "all",
    command_set_arg: str | None = None,
) -> RunResult:
    """Resolve targets, run fan-out job, record run lines, print one line per device, return RunResult."""
    started = datetime.datetime.now(datetime.UTC)
    configs_root = Path(args.configs_dir) if args.configs_dir else default_configs_root()
    replay_root = Path(args.replay) if args.replay else None

    try:
        # QA-C-25: replay data (test fixtures) must never land in the installed stack's store.
        if replay_root is not None and not args.configs_dir and not os.environ.get("GAI_JOBS"):
            raise ValueError(
                "--replay needs --configs-dir DIR (or GAI_JOBS) so recorded test data is not stored "
                f"in the live configuration store {configs_root}"
            )
        selector = parse_select_expr(args.selectors)
        device_names = _flatten_device_names(args)
        if not args.all_targets and not selector and not device_names:
            raise ValueError("Specify --select, --devices, or --all")
        if args.parallel is not None and args.parallel < 1:
            raise ValueError("--parallel must be >= 1")
        ca_bundle = getattr(args, "ca_bundle", None)
        insecure = bool(getattr(args, "insecure", False))
        if ca_bundle and insecure:
            raise ValueError("Cannot pass both --ca-bundle and --insecure")
        fmc_verify: bool | str | None = ca_bundle or (False if insecure else None)
        parallel = args.parallel if args.parallel is not None else default_backup_parallel()
        per_site = default_backup_per_site()

        db_url = os.environ.get("GAI_DATABASE_URL", "").strip()
        # QA-C-9: versions stored by hand must use the installation's masking key, or every masked
        # line would differ from the scheduled backups and be reported as drift.
        by_hand = not os.environ.get("GAI_TEMPORAL_ADDRESS")  # the worker container sets it
        if db_url and by_hand and not os.environ.get("GAI_MASK_KEY") and \
                os.environ.get("GAI_MASK_KEY_REQUIRED", "1") != "0":
            raise ValueError(
                "GAI_MASK_KEY is not set: export it before storing backups by hand, "
                "export GAI_MASK_KEY=\"$(sudo gaictl secret GAI_MASK_KEY)\" "
                "GAI_MASK_KEY_SINCE=\"$(sudo gaictl secret GAI_MASK_KEY_SINCE)\" (guide 11)"
            )
        cmd_set_lookup: str | int | None = command_set_arg
        file_cmd_sets: dict[tuple[str, str], CommandSetSpec] | None = None
        if kind == "show":
            if not command_set_arg or not command_set_arg.strip():
                raise ValueError("--command-set NAME is required")
            cs_path = Path(command_set_arg)
            if cs_path.is_file():
                file_cmd_sets = _load_file_command_sets(cs_path)
                cmd_set_lookup = cs_path.stem

        store: BackupJobStoreProtocol
        if db_url and file_cmd_sets is None:
            pg_store = PostgresBackupJobStore(db_url)
            targets = resolve_targets(
                store=pg_store,
                selector=selector,
                device_names=device_names,
                all_targets=args.all_targets,
                replay_root=replay_root,
                inventory_path=args.inventory,
            )
            if args.dry_run:
                dry_cmd_sets: dict[tuple[str, str], CommandSetSpec] = {}
                if kind == "show" and cmd_set_lookup is not None:
                    for t in targets:
                        np = normalise_platform_name(t.platform)
                        if (str(cmd_set_lookup), np) not in dry_cmd_sets:
                            cs = pg_store.resolve_command_set(cmd_set_lookup, np)
                            if cs is not None:
                                dry_cmd_sets[(cs.name, np)] = cs
                store = MemoryBackupJobStore(
                    targets=targets,
                    command_sets=dry_cmd_sets,
                    configs_root=configs_root,
                )
            else:
                store = pg_store
        else:
            toml_targets = resolve_targets(
                store=None,
                selector=selector,
                device_names=device_names,
                all_targets=args.all_targets,
                replay_root=replay_root,
                inventory_path=args.inventory,
            )
            store = MemoryBackupJobStore(
                targets=toml_targets,
                command_sets=file_cmd_sets,
                configs_root=configs_root,
            )
            targets = toml_targets

        if not targets:
            raise ValueError("No managed devices matched the target selection")

        # Validate command set exists for at least one target platform before launching.
        if kind == "show" and cmd_set_lookup is not None:
            if not any(
                store.resolve_command_set(cmd_set_lookup, normalise_platform_name(t.platform)) is not None
                for t in targets
            ):
                raise ValueError(
                    f"Active show command set {command_set_arg!r} not found for selected platforms"
                )
    except (InventoryError, ReadOnlyViolation, ValueError, OSError) as exc:
        return RunResult(
            collector=collector,
            started_at=started,
            finished_at=datetime.datetime.now(datetime.UTC),
            results=[DeviceResult(device="target", status="failed", error=str(exc))],
        )

    spool = default_spool_recorder_from_env()
    db_rec = DbRecorder(db_url) if (db_url and spool is None and not args.dry_run) else None
    recorder: Any = spool or db_rec
    run_id: str | None = None
    seq_box = [0]
    line_lock = threading.Lock()
    if recorder is not None and not args.dry_run:
        run_id = (
            recorder.open_run(
                kind="script",
                trigger=_resolve_trigger(),
                actor=os.environ.get("USER") or "cli",
            )
            if hasattr(recorder, "open_run")
            else None
        )
        if run_id is not None:
            recorder.start_step(
                run_id,
                step_no=1,
                title=f"Fan-out {kind} backup ({len(targets)} target(s))",
                script=f"{collector}.py",
                command_line=" ".join(sys.argv),
            )

    def _emit_line(line: str) -> None:
        sys.stderr.write(line + "\n")
        if recorder is not None and run_id is not None:
            with line_lock:
                seq_box[0] += 1
                if hasattr(recorder, "append_line"):
                    recorder.append_line(run_id, step_no=1, text=line, script=f"{collector}.py")
                else:
                    recorder.record_line(
                        run_id, step_no=1, seq=seq_box[0], text=line, script=f"{collector}.py"
                    )

    job_res: BackupJobResult = run_fanout_job(
        store=store,
        targets=targets,
        kind=kind,
        backup_kind=backup_kind,
        command_set_name=cmd_set_lookup,
        trigger=_resolve_trigger(),
        actor=os.environ.get("USER") or "cli",
        parallel=parallel,
        per_site_limit=per_site,
        configs_root=configs_root,
        run_id=run_id,
        dry_run=args.dry_run,
        on_line=_emit_line,
        fmc_verify=fmc_verify,
    )

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(job_res.model_dump(mode="json"), indent=2) + "\n",
            encoding="utf-8",
        )

    dev_results = [_outcome_to_device_result(d) for d in job_res.devices]
    run_result = RunResult(
        collector=collector,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        results=dev_results,
        cancelled=(job_res.status == "cancelled"),
    )
    if recorder is not None and run_id is not None:
        step_status = (
            "cancelled"
            if job_res.status == "cancelled"
            else ("ok" if job_res.exit_code == 0 else ("partial" if job_res.exit_code == 2 else "failed"))
        )
        recorder.finish_step(
            run_id,
            step_no=1,
            status=step_status,
            result={"job_id": job_res.job_id, "exit_code": job_res.exit_code},
        )
        recorder.finish_run(
            run_id,
            status=step_status,
            summary={"job_id": job_res.job_id, "status": job_res.status, "total": len(job_res.devices)},
        )
    if db_rec is not None:
        db_rec.close()
    return run_result


def make_backups_parser(description: str) -> argparse.ArgumentParser:
    """Build argument parser for ``scripts/device-backups-run.py``."""
    parser = build_parser(description=description)
    add_fanout_common_options(parser)
    parser.add_argument(
        "--kind",
        choices=("running", "startup", "all"),
        default="all",
        help="Configuration artifact kind to store (default: all)",
    )
    parser.add_argument(
        "--ca-bundle",
        metavar="FILE",
        default=None,
        help="PEM CA bundle for verifying FMC TLS certificates (overrides GAI_VERIFY_TLS)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        default=False,
        help="Disable FMC TLS certificate verification (lab use only)",
    )
    return parser


def make_show_parser(description: str) -> argparse.ArgumentParser:
    """Build argument parser for ``scripts/device-show-commands-run.py``."""
    parser = build_parser(description=description)
    add_fanout_common_options(parser)
    parser.add_argument(
        "--command-set",
        required=True,
        metavar="NAME",
        help="Active database command-set name (or path to a command-set file)",
    )
    return parser
