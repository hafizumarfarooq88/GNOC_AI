"""Shared normalisation, masking, backup collection, and batch-script helpers for CLI drivers."""
from __future__ import annotations

import datetime
import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Protocol

from gai.asa.session import command_filename
from gai.db import connect as db_connect
from gai.device_names import normalise_platform_name as normalise_platform_name
from gai.device_names import sanitise_dir_segment as sanitise_dir_segment
from gai.device_names import sha256_hex as sha256_hex
from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverBusyError,
    DriverError,
    OsInfo,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import check as readonly_check
from gai.inventory import InventoryError, load_optional
from gai.locks import DeviceBusyError
from gai.logging import redact_text
from gai.masking_key import masked_digest
from gai.results import DeviceResult, RunResult
from gai.secrets import SecretError

STANDARD_BACKUP_COMMANDS: tuple[tuple[str, str], ...] = (
    ("running", "show running-config"),
    ("startup", "show startup-config"),
    ("version", "show version"),
    ("inventory", "show inventory"),
)

_LEADING_PROMPT_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*(?:\([^)]+\))?(?:\s*\[[^\]]+\])?\s*[>#]\s*(?:(?:show|dir|more)\b.*)?$",
    re.IGNORECASE,
)
_TRAILING_PROMPT_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*(?:\([^)]+\))?(?:\s*\[[^\]]+\])?\s*[>#]\s*$"
)

MASKED_PREFIX = "<masked sha256:"
ALREADY_MASKED_RE = re.compile(r"^<masked sha256:[0-9a-f]{8}>")

# Shared safety-net patterns applied last by platform secret maskers.
RE_ANY_PASSWORD = re.compile(
    r"^(.*?\b(?:password|secret)(?:\s+[0-9])?\s+)(?!encryption\b)(\"[^\"]+\"|\S+)(.*)$",
    re.IGNORECASE,
)
RE_ANY_TYPED_KEY = re.compile(
    r"^(.*?\bkey\s+[036789]\s+)(\"[^\"]+\"|\S+)(.*)$",
    re.IGNORECASE,
)

# QA-C-2/3/4: secret forms the platform rules missed. Applied FIRST by the IOS, NX-OS and ASA/FTD
# maskers, because some older rules would otherwise mask the type digit or keyword ("md5", "8",
# "hex") and leave the real secret in clear.
_T = r"(?:\s+[0-9])?"  # optional encryption type
TYPED_SECRET_RULES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        rf"^(.*?\bkey-string{_T}\s+)(\S+)(.*)$",  # VRRP/HSRP md5, key chains
        rf"^(.*?\bkey-octet-string{_T}\s+)(\S+)(.*)$",  # NX-OS MACsec CAK
        rf"^(\s*ip\s+nhrp\s+authentication{_T}\s+)(\S+)(.*)$",
        rf"^(.*?\bpre-share\s+key{_T}\s+)(\S+)(.*)$",  # IKEv2 profile local/remote
        rf"^(.*?\bpre-shared-key\s+(?:hex|ascii){_T}\s+)(\S+)(.*)$",
        rf"^(.*?\bserver-key{_T}\s+)(\S+)(.*)$",  # RADIUS dynamic-author clients
        rf"^(.*?\bipsec\s+spi\s+\d+\s+(?:md5|sha1){_T}\s+)(\S+)(.*)$",  # OSPFv3 IPsec
        r"^(\s*VTP\s+Password\s*:\s*)(\S+)(.*)$",  # `show vtp password` output
        r"^(.*?\bcommunity\s+8\s+)(\S+)(.*)$",  # ASA type-8 SNMP community
        rf"^(.*?\bmessage-digest-key\s+\d+\s+md5{_T}\s+)(\S+)(.*)$",
        rf"^(\s*ntp\s+authentication-key\s+\d+\s+\S+{_T}\s+)(\S+)(.*)$",  # id, algorithm, value
        rf"^(.*?\bauthentication-key{_T}\s+)(\S+)(.*)$",
        rf"^(\s*authentication\s+key\s+eigrp\s+\d+{_T}\s+)(\S+)(.*)$",
        r"^(.*?\b(?:password|secret)\s+8\s+)(\S+)(.*)$",  # ASA type-8 (AES) values
    )
)

_RE_PEM_PRIVATE_BEGIN = re.compile(r"^\s*-----BEGIN\s+(?:[A-Z0-9 ]*\s+)?PRIVATE\s+KEY-----\s*$")
_RE_PEM_PRIVATE_END = re.compile(r"^\s*-----END\s+(?:[A-Z0-9 ]*\s+)?PRIVATE\s+KEY-----\s*$")


def mask_pem_private_keys(text: str) -> str:
    """Mask every body line of a PEM private-key block (QA-C-24); BEGIN/END lines are kept."""
    if "PRIVATE KEY-----" not in text:
        return text
    out: list[str] = []
    inside = False
    for line in text.split("\n"):
        if _RE_PEM_PRIVATE_BEGIN.match(line):
            inside = True
        elif inside and _RE_PEM_PRIVATE_END.match(line):
            inside = False
        elif inside and line.strip():
            indent = line[: len(line) - len(line.lstrip(" \t"))]
            out.append(f"{indent}{format_masked_token(line.strip())}")
            continue
        out.append(line)
    return "\n".join(out)


class NormaliserFn(Protocol):
    """Signature for platform text normalisation functions."""

    def __call__(self, text: str, *, prompt: str | None = None) -> str: ...


# ---------------------------------------------------------------------------
# Normalisation primitives
# ---------------------------------------------------------------------------


def normalize_line_endings(text: str) -> str:
    """Normalise CRLF and CR line endings to LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def matches_explicit_prompt(line: str, prompt: str | None, *, allow_command: bool) -> bool:
    """Return True if ``line`` matches ``prompt`` (optionally followed by a show/dir command)."""
    if not prompt:
        return False
    base = prompt.strip()
    if not base:
        return False
    escaped = re.escape(base)
    if base.endswith(("#", ">")):
        pattern = (
            rf"^\s*{escaped}\s*(?:(?:show|dir|more)\b.*)?$"
            if allow_command
            else rf"^\s*{escaped}\s*$"
        )
    else:
        pattern = (
            rf"^\s*{escaped}(?:/[A-Za-z0-9._-]+)*(?:\([^)]+\))?(?:\s*\[[^\]]+\])?\s*[>#]\s*(?:(?:show|dir|more)\b.*)?$"
            if allow_command
            else rf"^\s*{escaped}(?:/[A-Za-z0-9._-]+)*(?:\([^)]+\))?(?:\s*\[[^\]]+\])?\s*[>#]\s*$"
        )
    return bool(re.match(pattern, line, re.IGNORECASE))


def strip_prompt_echoes(lines: list[str], prompt: str | None) -> list[str]:
    """Strip leading command-echo prompt lines and trailing prompt lines."""
    result = list(lines)
    while result and result[0] == "":
        result.pop(0)
    while result and result[-1] == "":
        result.pop()

    if result and (
        matches_explicit_prompt(result[0], prompt, allow_command=True)
        or _LEADING_PROMPT_RE.match(result[0])
    ):
        result.pop(0)

    while result and (
        result[-1] == ""
        or matches_explicit_prompt(result[-1], prompt, allow_command=False)
        or _TRAILING_PROMPT_RE.match(result[-1])
    ):
        result.pop()

    while result and result[0] == "":
        result.pop(0)
    return result


def normalise_lines(
    text: str,
    *,
    prompt: str | None,
    strip_patterns: tuple[re.Pattern[str], ...],
) -> str:
    """Normalise CLI output by stripping prompt echoes, trailing spaces, and transient lines."""
    raw_lines = [ln.rstrip(" \t") for ln in normalize_line_endings(text).split("\n")]
    lines = strip_prompt_echoes(raw_lines, prompt)
    kept = [ln for ln in lines if not any(pat.match(ln) for pat in strip_patterns)]
    while kept and kept[0] == "":
        kept.pop(0)
    while kept and kept[-1] == "":
        kept.pop()
    if not kept:
        return ""
    return "\n".join(kept) + "\n"


# ---------------------------------------------------------------------------
# Secret-masking primitives
# ---------------------------------------------------------------------------


def format_masked_token(secret: str) -> str:
    """Format a masked secret replacement tag containing the first 8 hex chars of SHA-256."""
    return f"{MASKED_PREFIX}{masked_digest(secret)}>"


def mask_token_at_end_or_middle(
    line: str,
    prefix: str,
    candidate: str,
    suffix: str = "",
) -> str:
    """Replace ``candidate`` with ``<masked sha256:8>`` unless already masked."""
    combined = candidate + suffix
    if ALREADY_MASKED_RE.match(combined):
        return line
    return f"{prefix}{format_masked_token(candidate)}{suffix}"


def mask_inline_regex(line: str, pattern: re.Pattern[str]) -> str:
    """Mask group(2) of every ``pattern`` match inside ``line`` while preserving group(1)."""

    def _sub_match(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if val.lower() == "<masked" or ALREADY_MASKED_RE.match(line[match.start(2) :]):
            return match.group(0)
        return f"{prefix}{format_masked_token(val)}"

    return pattern.sub(_sub_match, line)


def apply_single_line_rules(
    line: str,
    rules: tuple[re.Pattern[str], ...],
) -> str:
    """Apply ordered single-line secret regexes and mask the first matching group(2)."""
    for pattern in rules:
        if match := pattern.match(line):
            suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
            return mask_token_at_end_or_middle(line, match.group(1), match.group(2), suffix)
    return line


def mask_lines(text: str, mask_line_fn: Callable[[str], str]) -> str:
    """Apply ``mask_line_fn`` line-by-line while preserving trailing newline semantics."""
    if not text:
        return text
    trailing_newline = text.endswith("\n")
    masked_lines = [mask_line_fn(line) for line in normalize_line_endings(text).split("\n")]
    result = "\n".join(masked_lines)
    if trailing_newline and not result.endswith("\n"):
        result += "\n"
    return result


# ---------------------------------------------------------------------------
# Shared backup collection
# ---------------------------------------------------------------------------


def collect_standard_backup(
    driver: Driver,
    *,
    prompt: str | None = None,
    commands: tuple[tuple[str, str], ...] = STANDARD_BACKUP_COMMANDS,
    mask_fn: Callable[[str], str],
    normalise_config_fn: NormaliserFn,
    normalise_version_fn: NormaliserFn,
    normalise_output_fn: NormaliserFn,
) -> list[ConfigArtifact]:
    """Run standard 4-command backup through ``driver.run()``, masking before returning."""
    captured: list[tuple[str, str, str]] = []
    for kind, cmd in commands:
        # All device reads go through Driver.run() -> readonly.check(), never direct transport calls.
        raw_out = driver.run(cmd)
        masked_out = mask_fn(raw_out)
        captured.append((kind, cmd, masked_out))

    version_text = next(content for kind, _cmd, content in captured if kind == "version")
    os_info = detect_os(
        prompt=prompt or "",
        show_version=version_text,
        expected_platform=driver.platform,
    )
    collected_at = datetime.datetime.now(datetime.UTC)

    artifacts: list[ConfigArtifact] = []
    for kind, cmd, masked_content in captured:
        if kind in ("running", "startup"):
            normalised = normalise_config_fn(masked_content, prompt=prompt)
        elif kind == "version":
            normalised = normalise_version_fn(masked_content, prompt=prompt)
        else:
            normalised = normalise_output_fn(masked_content, prompt=prompt)

        artifacts.append(
            ConfigArtifact(
                kind=kind,  # type: ignore[arg-type]
                content=masked_content,
                os_version=os_info.version,
                collected_at=collected_at,
                command=cmd,
                metadata={
                    "platform": driver.platform,
                    "raw_sha256": sha256_hex(masked_content),
                    "normalised_sha256": sha256_hex(normalised),
                },
            )
        )
    return artifacts


# ---------------------------------------------------------------------------
# Standalone script & batch helpers
# ---------------------------------------------------------------------------


def add_platform_target_options(
    parser: Any,
    *,
    group_title: str,
    platform_choices: Sequence[str],
    platform_help: str,
    default_platform: str | None = None,
) -> None:
    """Attach standard device target, replay, inventory, and output CLI flags to ``parser``."""
    group = parser.add_argument_group(group_title)
    group.add_argument("--host", help="Device management IP or DNS name")
    group.add_argument(
        "--platform",
        choices=list(platform_choices),
        default=default_platform,
        help=platform_help,
    )
    group.add_argument("--port", type=int, default=22, help="SSH port (default 22)")
    group.add_argument("--cred-ref", help="Credential reference for SSH login (from gai.secrets)")
    group.add_argument("--enable-ref", help="Optional credential reference for enable secret")
    group.add_argument(
        "--inventory",
        help="Optional devices.toml path (default GAI_DEVICES or ~/.config/gai/devices.toml)",
    )
    group.add_argument(
        "--replay",
        metavar="DIR",
        help="Read recorded command outputs from DIR instead of SSH",
    )
    group.add_argument(
        "--output",
        metavar="DIR",
        help="Directory to write masked artifacts and manifest.json under",
    )


def device_output_dir(root: Path, device_name: str) -> Path:
    """Resolve and create a per-device output directory safely under ``root``."""
    base = root.resolve()
    candidate = (base / sanitise_dir_segment(device_name)).resolve()
    if candidate.parent != base:
        raise ValueError(f"Refused unsafe device output directory for {device_name!r}")
    candidate.mkdir(parents=True, exist_ok=True)
    return candidate


def resolve_platform_targets(
    *,
    allowed_platforms: frozenset[str],
    unsupported_label: str,
    default_platform: str | None = None,
    host: str | None = None,
    platform: str | None = None,
    devices: Sequence[str] | None = None,
    port: int = 22,
    cred_ref: str | None = None,
    enable_ref: str | None = None,
    replay: str | Path | None = None,
    inventory_path: str | None = None,
    transport: str | None = None,
) -> tuple[list[DeviceTarget], list[DeviceResult]]:
    """Resolve CLI target options into ``DeviceTarget`` objects plus any pre-check device errors.

    ``transport`` (``ssh`` or ``telnet``) overrides the inventory's per-device ``transport``.
    """
    targets: list[DeviceTarget] = []
    errors: list[DeviceResult] = []
    replay_path = Path(replay) if replay else None
    allowed_list = " or ".join(sorted(allowed_platforms))

    if host:
        chosen_plat = platform or default_platform
        if not chosen_plat:
            raise ValueError(f"--platform ({allowed_list}) is required when using --host")
        norm_plat = normalise_platform_name(chosen_plat)
        if norm_plat not in allowed_platforms:
            raise ValueError(f"Unsupported platform {chosen_plat!r}; expected {allowed_list}")
        if devices and len(devices) > 1:
            raise ValueError("Cannot pass multiple --device names together with --host")
        display_name = devices[0] if devices else host
        targets.append(
            DeviceTarget(
                host=host,
                platform=norm_plat,
                port=port,
                cred_ref=cred_ref,
                enable_ref=enable_ref,
                name=display_name,
                replay_dir=replay_path,
                transport=transport or "ssh",  # type: ignore[arg-type]
            )
        )
        return targets, errors

    if not devices:
        if default_platform:
            raise ValueError("Specify --host or at least one --device NAME")
        raise ValueError("Specify --host with --platform, or at least one --device NAME")

    inv = load_optional(inventory_path)
    if inv is None:
        chosen_plat = platform or default_platform
        if len(devices) == 1 and chosen_plat and replay_path is not None:
            norm_plat = normalise_platform_name(chosen_plat)
            if norm_plat not in allowed_platforms:
                raise ValueError(f"Unsupported platform {chosen_plat!r}; expected {allowed_list}")
            targets.append(
                DeviceTarget(
                    host=devices[0],
                    platform=norm_plat,
                    port=port,
                    cred_ref=cred_ref,
                    enable_ref=enable_ref,
                    name=devices[0],
                    replay_dir=replay_path,
                    transport=transport or "ssh",  # type: ignore[arg-type]
                )
            )
            return targets, errors
        raise InventoryError("No inventory found; specify --host/--platform or configure devices.toml")

    for name in devices:
        dev = inv.by_name(name)
        if dev is None:
            errors.append(
                DeviceResult(
                    device=name,
                    status="failed",
                    error=f"Device {name!r} not found in inventory",
                )
            )
            continue

        norm_plat = normalise_platform_name(platform or dev.platform)
        if norm_plat not in allowed_platforms:
            msg = (
                "unsupported: Cumulus Linux: no driver yet"
                if norm_plat == "cumulus"
                else f"not {unsupported_label} (platform={dev.platform})"
            )
            errors.append(
                DeviceResult(
                    device=dev.name or dev.host,
                    status="skipped",
                    changes=[msg],
                )
            )
            continue

        dev_replay: Path | None = None
        if replay_path is not None:
            sub = replay_path / sanitise_dir_segment(dev.name or dev.host)
            dev_replay = sub if sub.is_dir() else replay_path
        elif dev.replay:
            dev_replay = Path(dev.replay)

        targets.append(
            DeviceTarget(
                host=dev.host,
                platform=norm_plat,
                port=port if port != 22 else dev.port,
                cred_ref=cred_ref or (None if dev_replay is not None else dev.cred_ref),
                enable_ref=enable_ref or dev.enable_ref,
                name=dev.name or dev.host,
                replay_dir=dev_replay,
                transport=transport or dev.transport,  # type: ignore[arg-type]
            )
        )

    return targets, errors


def _extract_commands_from_structured(data: Any, path: Path) -> list[str]:
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("commands"), list):
        items = data["commands"]
    else:
        raise ValueError(f"Command set {path} must be a list of strings or {{'commands': [...]}}")
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise ValueError(f"Command set {path} entries must be strings")
        out.append(item)
    return out


def load_show_commands(
    command_set_path: str | Path | None = None,
    inline_commands: Sequence[str] | None = None,
    *,
    platform: str,
) -> list[str]:
    """Load commands from a named command-set file and/or ``--command``, validating via ``check()``."""
    raw_commands: list[str] = []

    if command_set_path is not None:
        path = Path(command_set_path)
        if not path.is_file():
            raise ValueError(f"Command set file {path} does not exist")
        text = path.read_text(encoding="utf-8")
        suffix = path.suffix.lower()
        if suffix == ".json":
            raw_commands.extend(_extract_commands_from_structured(json.loads(text), path))
        elif suffix in (".yml", ".yaml"):
            import yaml  # lazy: the API image imports this module but ships without PyYAML

            raw_commands.extend(_extract_commands_from_structured(yaml.safe_load(text), path))
        else:
            for line in text.splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    raw_commands.append(stripped)

    if inline_commands:
        raw_commands.extend(inline_commands)

    if not raw_commands:
        raise ValueError("Provide at least one command via --command-set FILE or --command CMD")

    return [readonly_check(platform, cmd) for cmd in raw_commands]


def open_lock_context(
    target: DeviceTarget,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None,
) -> Any:
    """Open a database connection for advisory locking when applicable."""
    if lock_conn_provider is not None:
        conn = lock_conn_provider(target)
        return nullcontext(conn)
    if target.replay_dir is None and os.environ.get("GAI_DATABASE_URL"):
        return db_connect()
    return nullcontext(None)


def check_os_match(
    driver: Driver, target: DeviceTarget, *, allow_missing_replay_ver: bool
) -> OsInfo | None:
    """Run ``driver.detect()`` unless replay show-command mode omits ``show version``."""
    if allow_missing_replay_ver and target.replay_dir is not None:
        ver_file = target.replay_dir / command_filename("show version")
        if not ver_file.is_file():
            return None
    return driver.detect()


def write_backup_artifacts(
    output_dir: Path,
    target: DeviceTarget,
    artifacts: Sequence[ConfigArtifact],
    os_info: OsInfo | None,
    *,
    normalise_config_fn: NormaliserFn,
    normalise_version_fn: NormaliserFn,
    normalise_output_fn: NormaliserFn,
    normalise_failover_fn: NormaliserFn | None = None,
) -> list[str]:
    """Write masked raw artifacts, normalised copies, and ``manifest.json`` under ``output_dir``.

    QA-C-12: files are written to a temporary folder next to the device folder and moved in only
    when every file is written, manifest last; a failed write leaves the previous backup as it was
    and no half-written set.
    """
    final_dir = device_output_dir(output_dir, target.display_name)
    dev_dir = Path(tempfile.mkdtemp(prefix=f".{final_dir.name}.partial-", dir=final_dir.parent))
    try:
        changes = _write_backup_files(dev_dir, target, artifacts, os_info,
                                      normalise_config_fn=normalise_config_fn,
                                      normalise_version_fn=normalise_version_fn,
                                      normalise_output_fn=normalise_output_fn,
                                      normalise_failover_fn=normalise_failover_fn)
        names = sorted(p.name for p in dev_dir.iterdir())
        for name in names:  # check every destination before moving anything
            dest = final_dir / name
            if dest.is_dir() or (dest.exists() and not os.access(dest, os.W_OK)):
                raise OSError(f"cannot replace {dest}: it is a folder or not writable")
        for name in [n for n in names if n != "manifest.json"] + ["manifest.json"]:
            os.replace(dev_dir / name, final_dir / name)
    finally:
        shutil.rmtree(dev_dir, ignore_errors=True)
    return [c.replace(str(dev_dir), str(final_dir)) for c in changes]


def _write_backup_files(
    dev_dir: Path,
    target: DeviceTarget,
    artifacts: Sequence[ConfigArtifact],
    os_info: OsInfo | None,
    *,
    normalise_config_fn: NormaliserFn,
    normalise_version_fn: NormaliserFn,
    normalise_output_fn: NormaliserFn,
    normalise_failover_fn: NormaliserFn | None = None,
) -> list[str]:
    manifest_artifacts: list[dict[str, Any]] = []
    changes: list[str] = []

    for art in artifacts:
        raw_path = dev_dir / f"{art.kind}.txt"
        raw_path.write_text(art.content, encoding="utf-8")

        if art.kind in ("running", "startup"):
            norm_text = normalise_config_fn(art.content)
        elif art.kind == "version":
            norm_text = normalise_version_fn(art.content)
        elif art.kind == "failover" and normalise_failover_fn is not None:
            norm_text = normalise_failover_fn(art.content)
        else:
            norm_text = normalise_output_fn(art.content)

        norm_path = dev_dir / f"{art.kind}.normalised.txt"
        norm_path.write_text(norm_text, encoding="utf-8")

        entry: dict[str, Any] = {
            "kind": art.kind,
            "command": art.command,
            "raw_file": raw_path.name,
            "normalised_file": norm_path.name,
            "os_version": art.os_version,
            "collected_at": art.collected_at.isoformat(),
            "raw_sha256": art.metadata.get("raw_sha256") or sha256_hex(art.content),
            "normalised_sha256": art.metadata.get("normalised_sha256") or sha256_hex(norm_text),
        }
        if art.metadata:
            entry["metadata"] = dict(art.metadata)
        manifest_artifacts.append(entry)
        changes.append(f"{art.kind}:{art.metadata.get('normalised_sha256', '')[:8]}")

    manifest = {
        "device": target.display_name,
        "host": target.host,
        "platform": target.platform,
        # QA-D-1: evidence of how the device was reached; telnet is unencrypted.
        "transport": target.transport,
        "os_info": os_info.model_dump(mode="json") if os_info is not None else None,
        "artifacts": manifest_artifacts,
    }
    (dev_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if target.transport == "telnet":
        changes.append("transport=telnet (insecure)")
    changes.append(f"saved {dev_dir}")
    return changes


def run_device_batch(
    targets: Sequence[DeviceTarget],
    *,
    collector: str,
    pre_results: Sequence[DeviceResult] = (),
    dry_run: bool = False,
    dry_run_changes: Callable[[DeviceTarget], list[str]],
    on_connected: Callable[[Driver, DeviceTarget, OsInfo | None], list[str]],
    allow_missing_replay_ver: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Execute a per-device read-only batch with advisory locks, OS mismatch skip, and isolation."""
    from gai.drivers.registry import create_driver

    started = datetime.datetime.now(datetime.UTC)
    results: list[DeviceResult] = list(pre_results)

    for target in targets:
        dev_name = target.display_name
        if dry_run:
            results.append(DeviceResult(device=dev_name, status="ok", changes=dry_run_changes(target)))
            continue

        try:
            with open_lock_context(target, lock_conn_provider) as lock_conn:
                transport = transport_factory(target) if transport_factory is not None else None
                driver = create_driver(target, transport=transport, lock_conn=lock_conn)
                with driver:
                    os_info = check_os_match(
                        driver,
                        target,
                        allow_missing_replay_ver=allow_missing_replay_ver,
                    )
                    if os_info is not None and os_info.status in ("platform_mismatch", "unsupported"):
                        reason = os_info.mismatch_reason or os_info.status
                        results.append(
                            DeviceResult(
                                device=dev_name,
                                status="skipped",
                                changes=[f"{os_info.status}: {reason}"],
                            )
                        )
                        continue

                    changes = on_connected(driver, target, os_info)
                    results.append(DeviceResult(device=dev_name, status="ok", changes=changes))
        except DriverBusyError as exc:
            results.append(
                DeviceResult(
                    device=dev_name,
                    status="skipped_busy",
                    changes=[f"held by {exc.holder}"],
                )
            )
        except DeviceBusyError as exc:
            holder = exc.holder or "another active job"
            results.append(
                DeviceResult(
                    device=dev_name,
                    status="skipped_busy",
                    changes=[f"held by {holder}"],
                )
            )
        except (DriverError, SecretError, OSError, ValueError) as exc:
            results.append(
                DeviceResult(
                    device=dev_name,
                    status="failed",
                    error=redact_text(f"{type(exc).__name__}: {exc}"),
                )
            )

    return RunResult(
        collector=collector,
        started_at=started,
        finished_at=datetime.datetime.now(datetime.UTC),
        results=results,
    )


def run_platform_backup_batch(
    targets: Sequence[DeviceTarget],
    *,
    collector: str,
    commands: tuple[tuple[str, str], ...] = STANDARD_BACKUP_COMMANDS,
    normalise_config_fn: NormaliserFn,
    normalise_version_fn: NormaliserFn,
    normalise_output_fn: NormaliserFn,
    normalise_failover_fn: NormaliserFn | None = None,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Back up one or more devices via ``driver.backup()``, optionally writing under ``output_dir``."""
    out_path = Path(output_dir) if output_dir is not None else None

    def _dry_changes(target: DeviceTarget) -> list[str]:
        cmds = [f"would run `{cmd}`" for _kind, cmd in commands]
        if out_path is not None:
            cmds.append(f"would write under {out_path / sanitise_dir_segment(target.display_name)}")
        return cmds

    def _run_one(driver: Driver, target: DeviceTarget, os_info: OsInfo | None) -> list[str]:
        artifacts = driver.backup()
        if out_path is not None:
            return write_backup_artifacts(
                out_path,
                target,
                artifacts,
                os_info,
                normalise_config_fn=normalise_config_fn,
                normalise_version_fn=normalise_version_fn,
                normalise_output_fn=normalise_output_fn,
                normalise_failover_fn=normalise_failover_fn,
            )
        return [
            f"{art.kind}:{art.metadata.get('normalised_sha256', '')[:8]}" for art in artifacts
        ]

    return run_device_batch(
        targets,
        collector=collector,
        pre_results=pre_results,
        dry_run=dry_run,
        dry_run_changes=_dry_changes,
        on_connected=_run_one,
        allow_missing_replay_ver=False,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


def run_platform_show_batch(
    targets: Sequence[DeviceTarget],
    *,
    collector: str,
    platform: str,
    mask_fn: Callable[[str], str],
    normalise_output_fn: NormaliserFn,
    command_set_path: str | Path | None = None,
    inline_commands: Sequence[str] | None = None,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Run allowlisted show commands across devices, masking secrets before any disk write."""
    checked_commands = load_show_commands(command_set_path, inline_commands, platform=platform)
    for target in targets:
        for cmd in checked_commands:
            readonly_check(target.platform, cmd)

    out_path = Path(output_dir) if output_dir is not None else None

    def _dry_changes(target: DeviceTarget) -> list[str]:
        cmds = [f"would run `{cmd}`" for cmd in checked_commands]
        if out_path is not None:
            cmds.append(f"would write under {out_path / sanitise_dir_segment(target.display_name)}")
        return cmds

    def _run_one(driver: Driver, target: DeviceTarget, os_info: OsInfo | None) -> list[str]:
        changes: list[str] = []
        outputs: list[dict[str, str]] = []
        dev_dir = device_output_dir(out_path, target.display_name) if out_path is not None else None

        for cmd in checked_commands:
            raw_out = driver.run(cmd)
            masked_out = mask_fn(raw_out)
            norm_out = normalise_output_fn(masked_out)
            digest = sha256_hex(norm_out)
            fname = command_filename(cmd)
            if dev_dir is not None:
                (dev_dir / fname).write_text(masked_out, encoding="utf-8")
            outputs.append(
                {
                    "command": cmd,
                    "file": fname,
                    "sha256": digest,
                }
            )
            changes.append(f"{cmd} ({digest[:8]})")

        if dev_dir is not None:
            manifest = {
                "device": target.display_name,
                "host": target.host,
                "platform": target.platform,
                "os_info": os_info.model_dump(mode="json") if os_info is not None else None,
                "commands": outputs,
            }
            (dev_dir / "manifest.json").write_text(
                json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
            )
            changes.append(f"saved {dev_dir}")
        return changes

    return run_device_batch(
        targets,
        collector=collector,
        pre_results=pre_results,
        dry_run=dry_run,
        dry_run_changes=_dry_changes,
        on_connected=_run_one,
        allow_missing_replay_ver=True,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )
