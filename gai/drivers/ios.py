"""Cisco IOS and IOS-XE driver, config/version normalisation, secret masking, and batch runners."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import yaml

from gai.asa.session import command_filename
from gai.db import connect as db_connect
from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverBusyError,
    DriverCapability,
    DriverError,
    OsInfo,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import check as readonly_check
from gai.drivers.ssh import BaseSshDriver
from gai.inventory import InventoryError, load_optional
from gai.locks import DeviceBusyError
from gai.logging import get_logger, redact_text
from gai.results import DeviceResult, RunResult
from gai.secrets import SecretError

logger = get_logger("gai.drivers.ios")

IOS_PLATFORMS: frozenset[str] = frozenset({"ios", "iosxe"})

BACKUP_COMMANDS: tuple[tuple[str, str], ...] = (
    ("running", "show running-config"),
    ("startup", "show startup-config"),
    ("version", "show version"),
    ("inventory", "show inventory"),
)

# ---------------------------------------------------------------------------
# Normalisation (pure functions)
# ---------------------------------------------------------------------------

_LEADING_PROMPT_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:\([^)]+\))?[>#]\s*(?:(?:show|dir)\b.*)?$",
    re.IGNORECASE,
)
_TRAILING_PROMPT_RE = re.compile(r"^[A-Za-z0-9._-]+(?:\([^)]+\))?[>#]\s*$")

_CONFIG_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*!\s*Last configuration change at\b.*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*NVRAM config last updated(?:\s+at)?\b.*$", re.IGNORECASE),
    re.compile(r"^\s*ntp\s+clock-period\b.*$", re.IGNORECASE),
    re.compile(r"^\s*Current configuration\s*:\s*\d+\s+bytes?\s*$", re.IGNORECASE),
    re.compile(r"^\s*Building configuration\.\.\.\s*$", re.IGNORECASE),
)

_VERSION_UPTIME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*\S+\s+uptime is\s+.+$", re.IGNORECASE),
    re.compile(r"^\s*Uptime for this control processor is\s+.+$", re.IGNORECASE),
)


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_line_endings(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _matches_explicit_prompt(line: str, prompt: str | None, *, allow_command: bool) -> bool:
    if not prompt:
        return False
    base = prompt.strip()
    if not base:
        return False
    escaped = re.escape(base)
    if base.endswith(("#", ">")):
        pattern = rf"^\s*{escaped}\s*(?:(?:show|dir)\b.*)?$" if allow_command else rf"^\s*{escaped}\s*$"
    else:
        pattern = (
            rf"^\s*{escaped}(?:\([^)]+\))?[>#]\s*(?:(?:show|dir)\b.*)?$"
            if allow_command
            else rf"^\s*{escaped}(?:\([^)]+\))?[>#]\s*$"
        )
    return bool(re.match(pattern, line, re.IGNORECASE))


def _strip_prompt_echoes(lines: list[str], prompt: str | None) -> list[str]:
    result = list(lines)
    while result and result[0] == "":
        result.pop(0)
    while result and result[-1] == "":
        result.pop()

    if result and (
        _matches_explicit_prompt(result[0], prompt, allow_command=True)
        or _LEADING_PROMPT_RE.match(result[0])
    ):
        result.pop(0)

    while result and (
        result[-1] == ""
        or _matches_explicit_prompt(result[-1], prompt, allow_command=False)
        or _TRAILING_PROMPT_RE.match(result[-1])
    ):
        result.pop()

    while result and result[0] == "":
        result.pop(0)
    return result


def _normalise_lines(
    text: str,
    *,
    prompt: str | None,
    strip_patterns: tuple[re.Pattern[str], ...],
) -> str:
    raw_lines = [ln.rstrip(" \t") for ln in _normalize_line_endings(text).split("\n")]
    lines = _strip_prompt_echoes(raw_lines, prompt)
    kept = [ln for ln in lines if not any(pat.match(ln) for pat in strip_patterns)]
    while kept and kept[0] == "":
        kept.pop(0)
    while kept and kept[-1] == "":
        kept.pop()
    if not kept:
        return ""
    return "\n".join(kept) + "\n"


def normalise_ios_config(text: str, *, prompt: str | None = None) -> str:
    """Normalise IOS / IOS-XE running or startup config for stable hashing and diffing."""
    return _normalise_lines(text, prompt=prompt, strip_patterns=_CONFIG_STRIP_PATTERNS)


def normalise_ios_version(text: str, *, prompt: str | None = None) -> str:
    """Normalise IOS / IOS-XE ``show version`` output by stripping uptime, trailing spaces, and prompt."""
    return _normalise_lines(text, prompt=prompt, strip_patterns=_VERSION_UPTIME_PATTERNS)


def normalise_ios_output(text: str, *, prompt: str | None = None) -> str:
    """Normalise generic IOS / IOS-XE CLI output (trailing whitespace and prompt echo)."""
    return _normalise_lines(text, prompt=prompt, strip_patterns=())


# ---------------------------------------------------------------------------
# Secret masking (pure function)
# ---------------------------------------------------------------------------

_MASKED_PREFIX = "<masked sha256:"
_ALREADY_MASKED_RE = re.compile(r"^<masked sha256:[0-9a-f]{8}>")

_RE_ENABLE = re.compile(
    r"^(\s*enable\s+(?:secret|password)(?:\s+level\s+\d+)?(?:\s+[0456789])?\s+)(.+?)\s*$",
    re.IGNORECASE,
)
_RE_USERNAME = re.compile(
    r"^(\s*username\s+\S+(?:\s+.*?)*?\s+(?:secret|password)(?:\s+[0456789])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_SNMP_COMMUNITY = re.compile(
    r"^(\s*snmp-server\s+community\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_SNMP_USER_LINE = re.compile(r"^\s*snmp-server\s+user\s+", re.IGNORECASE)
_RE_SNMP_AUTH = re.compile(
    r"(\bauth\s+(?:sha-2\s+\d+|md5|sha\S*)\s+)(\S+)",
    re.IGNORECASE,
)
_RE_SNMP_PRIV = re.compile(
    r"(\bpriv\s+(?:aes\s+\d+|aes-\d+|3des|des)\s+)(\S+)",
    re.IGNORECASE,
)
_RE_TACACS_LEGACY = re.compile(
    r"^(\s*tacacs-server\s+(?:.*\s+)?key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_RADIUS_LEGACY = re.compile(
    r"^(\s*radius-server\s+(?:.*\s+)?key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_AAA_SERVER_BLOCK_START = re.compile(
    r"^(?:tacacs|radius)\s+server\s+\S+(?:\s+(?!key\b).*)?$",
    re.IGNORECASE,
)
_RE_AAA_SERVER_INLINE = re.compile(
    r"^(\s*(?:tacacs|radius)\s+server\s+\S+(?:\s+.*?)?\s+key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_BLOCK_KEY = re.compile(
    r"^(\s+key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_KEY_STRING = re.compile(
    r"^(\s*key-string(?:\s+[067])?\s+)(.+?)\s*$",
    re.IGNORECASE,
)
_RE_KEY_CHAIN_SECRET = re.compile(
    r"^(\s*key\s+[07]\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_CRYPTO_ISAKMP_KEY = re.compile(
    r"^(\s*crypto\s+isakmp\s+key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_PRE_SHARED_KEY = re.compile(
    r"^(\s*(?:.*\s+)?pre-shared-key(?:\s+(?:local|remote|key))?(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_PPP_CHAP = re.compile(
    r"^(\s*ppp\s+chap\s+password(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_WPA_PSK = re.compile(
    r"^(\s*(?:.*\s+)?wpa-psk(?:\s+(?:ascii|hex))?(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_OSPF_AUTH_KEY = re.compile(
    r"^(\s*ip\s+ospf\s+authentication-key(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_OSPF_MD5_KEY = re.compile(
    r"^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+\S+(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_BGP_NEIGHBOR_PW = re.compile(
    r"^(\s*neighbor\s+\S+\s+password(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_HSRP_KEYCHAIN = re.compile(
    r"^\s*standby(?:\s+\d+)?\s+authentication\s+md5\s+key-chain\b",
    re.IGNORECASE,
)
_RE_HSRP_MD5_KEYSTRING = re.compile(
    r"^(\s*standby(?:\s+\d+)?\s+authentication\s+md5\s+key-string(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_HSRP_AUTH = re.compile(
    r"^(\s*standby(?:\s+\d+)?\s+authentication(?:\s+text)?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)

# QA WP-20 T4 F1: forms the first rule set missed (each one leaked in the audit probe).
_RE_KEYRING_PSK = re.compile(
    r"^(\s*pre-shared-key\s+(?:address|hostname)\s+\S+(?:\s+\S+)??\s+key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_SNMP_HOST = re.compile(
    r"^(\s*snmp-server\s+host\s+\S+"
    r"(?:\s+(?:informs|traps|vrf\s+\S+|version\s+(?:1|2c|3(?:\s+(?:auth|noauth|priv))?)))*\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_PPP_PAP = re.compile(
    r"^(\s*ppp\s+pap\s+sent-username\s+\S+\s+password(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_NTP_AUTH_KEY = re.compile(
    r"^(\s*ntp\s+authentication-key\s+\d+\s+\S+\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_CONFIG_KEY = re.compile(
    r"^(\s*key\s+config-key\s+password-encrypt\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_SERVER_PRIVATE = re.compile(
    r"^(\s*server-private\s+\S+(?:\s+.*?)?\s+key(?:\s+[067])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_VRRP_AUTH = re.compile(
    r"^(\s*vrrp\s+\d+\s+authentication(?:\s+text)?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_AUTH_KEY_ANY = re.compile(
    r"^(\s*(?:.*\s+)?authentication-key(?:\s+[07])?\s+)(\S+)(.*)$",
    re.IGNORECASE,
)
# Safety nets, last: any `password|secret [type] VALUE` and any `key <0|6|7> VALUE` left on a line.
_RE_ANY_PASSWORD = re.compile(
    r"^(.*?\b(?:password|secret)(?:\s+[0-9])?\s+)(?!encryption\b)(\S+)(.*)$",
    re.IGNORECASE,
)
_RE_ANY_TYPED_KEY = re.compile(
    r"^(.*?\bkey\s+[067]\s+)(\S+)(.*)$",
    re.IGNORECASE,
)

_SINGLE_SECRET_LINE_RULES: tuple[re.Pattern[str], ...] = (
    _RE_ENABLE,
    _RE_USERNAME,
    _RE_SNMP_COMMUNITY,
    _RE_TACACS_LEGACY,
    _RE_RADIUS_LEGACY,
    _RE_AAA_SERVER_INLINE,
    _RE_KEY_STRING,
    _RE_KEY_CHAIN_SECRET,
    _RE_CRYPTO_ISAKMP_KEY,
    _RE_KEYRING_PSK,
    _RE_PRE_SHARED_KEY,
    _RE_SNMP_HOST,
    _RE_PPP_PAP,
    _RE_NTP_AUTH_KEY,
    _RE_CONFIG_KEY,
    _RE_SERVER_PRIVATE,
    _RE_VRRP_AUTH,
    _RE_PPP_CHAP,
    _RE_WPA_PSK,
    _RE_OSPF_AUTH_KEY,
    _RE_OSPF_MD5_KEY,
    _RE_BGP_NEIGHBOR_PW,
    _RE_HSRP_MD5_KEYSTRING,
    _RE_HSRP_AUTH,
    _RE_AUTH_KEY_ANY,
    _RE_ANY_PASSWORD,
    _RE_ANY_TYPED_KEY,
)


def _format_masked_token(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]
    return f"{_MASKED_PREFIX}{digest}>"


def _mask_token_at_end_or_middle(
    line: str,
    prefix: str,
    candidate: str,
    suffix: str = "",
) -> str:
    combined = candidate + suffix
    if _ALREADY_MASKED_RE.match(combined):
        return line
    return f"{prefix}{_format_masked_token(candidate)}{suffix}"


def _mask_snmp_user_line(line: str) -> str:
    def _sub_match(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if val.lower() == "<masked" or _ALREADY_MASKED_RE.match(line[match.start(2) :]):
            return match.group(0)
        return f"{prefix}{_format_masked_token(val)}"

    out = _RE_SNMP_AUTH.sub(_sub_match, line)
    out = _RE_SNMP_PRIV.sub(_sub_match, out)
    return out


def _mask_single_line(line: str, *, in_aaa_server_block: bool) -> str:
    if _RE_SNMP_USER_LINE.match(line):
        return _mask_snmp_user_line(line)

    if in_aaa_server_block and (match := _RE_BLOCK_KEY.match(line)):
        return _mask_token_at_end_or_middle(
            line,
            match.group(1),
            match.group(2),
            match.group(3),
        )

    if _RE_HSRP_KEYCHAIN.match(line):
        return line

    for pattern in _SINGLE_SECRET_LINE_RULES:
        if match := pattern.match(line):
            suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
            return _mask_token_at_end_or_middle(line, match.group(1), match.group(2), suffix)

    return line


def mask_ios_secrets(text: str) -> str:
    """Replace secret values in IOS / IOS-XE config lines with ``<masked sha256:8>``."""
    if not text:
        return text

    trailing_newline = text.endswith("\n")
    in_aaa_server_block = False
    masked_lines: list[str] = []

    for line in _normalize_line_endings(text).split("\n"):
        if line and not line[0].isspace():
            in_aaa_server_block = bool(_RE_AAA_SERVER_BLOCK_START.match(line))
        masked_lines.append(_mask_single_line(line, in_aaa_server_block=in_aaa_server_block))

    # Split on trailing \n produces an extra empty element at the end.
    result = "\n".join(masked_lines)
    if trailing_newline and not result.endswith("\n"):
        result += "\n"
    return result


# ---------------------------------------------------------------------------
# Backup collector shared by IosDriver / IosXeDriver / ReplayDriver
# ---------------------------------------------------------------------------


def collect_ios_backup(driver: Driver, *, prompt: str | None = None) -> list[ConfigArtifact]:
    """Run the 4 IOS/IOS-XE backup commands via ``driver.run()``, masking secrets before returning."""
    captured: list[tuple[str, str, str]] = []
    for kind, cmd in BACKUP_COMMANDS:
        # All device reads go through Driver.run() -> readonly.check(), never direct transport calls.
        raw_out = driver.run(cmd)
        masked_out = mask_ios_secrets(raw_out)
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
            normalised = normalise_ios_config(masked_content, prompt=prompt)
        elif kind == "version":
            normalised = normalise_ios_version(masked_content, prompt=prompt)
        else:
            normalised = normalise_ios_output(masked_content, prompt=prompt)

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


class IosDriver(BaseSshDriver):
    """Read-only SSH driver for Cisco IOS (Catalyst switches, ISR/ASR routers)."""

    capabilities: frozenset[DriverCapability] = frozenset({"show", "backup"})
    pending_capabilities: frozenset[DriverCapability] = frozenset()

    def backup(self) -> list[ConfigArtifact]:
        return collect_ios_backup(self, prompt=self._transport.prompt)


class IosXeDriver(IosDriver):
    """Read-only SSH driver for Cisco IOS-XE (Catalyst 9k switches, ISR/ASR routers)."""


# ---------------------------------------------------------------------------
# Standalone script library helpers (used by scripts/ios-*.py)
# ---------------------------------------------------------------------------


def add_ios_target_options(parser: Any) -> None:
    """Attach shared IOS / IOS-XE target and output CLI flags to ``parser``."""
    group = parser.add_argument_group("IOS / IOS-XE target")
    group.add_argument("--host", help="Device management IP or DNS name (use with --platform)")
    group.add_argument(
        "--platform",
        choices=["ios", "iosxe"],
        help="Device platform (ios or iosxe; required with --host, optional override for --device)",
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


def _sanitise_dir_segment(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return cleaned or "device"


def _device_output_dir(root: Path, device_name: str) -> Path:
    base = root.resolve()
    candidate = (base / _sanitise_dir_segment(device_name)).resolve()
    if candidate.parent != base:
        raise ValueError(f"Refused unsafe device output directory for {device_name!r}")
    candidate.mkdir(parents=True, exist_ok=True)
    return candidate


def _normalise_platform_name(raw: str) -> str:
    low = raw.strip().lower()
    if low.startswith("cisco-"):
        return low.removeprefix("cisco-")
    return low


def resolve_ios_targets(
    *,
    host: str | None = None,
    platform: str | None = None,
    devices: Sequence[str] | None = None,
    port: int = 22,
    cred_ref: str | None = None,
    enable_ref: str | None = None,
    replay: str | Path | None = None,
    inventory_path: str | None = None,
) -> tuple[list[DeviceTarget], list[DeviceResult]]:
    """Resolve CLI target options into ``DeviceTarget`` objects plus any per-device pre-check errors."""
    targets: list[DeviceTarget] = []
    errors: list[DeviceResult] = []
    replay_path = Path(replay) if replay else None

    if host:
        if not platform:
            raise ValueError("--platform (ios or iosxe) is required when using --host")
        norm_plat = _normalise_platform_name(platform)
        if norm_plat not in IOS_PLATFORMS:
            raise ValueError(f"Unsupported platform {platform!r}; expected 'ios' or 'iosxe'")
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
            )
        )
        return targets, errors

    if not devices:
        raise ValueError("Specify --host with --platform, or at least one --device NAME")

    inv = load_optional(inventory_path)
    if inv is None:
        if len(devices) == 1 and platform and replay_path is not None:
            norm_plat = _normalise_platform_name(platform)
            if norm_plat not in IOS_PLATFORMS:
                raise ValueError(f"Unsupported platform {platform!r}; expected 'ios' or 'iosxe'")
            targets.append(
                DeviceTarget(
                    host=devices[0],
                    platform=norm_plat,
                    port=port,
                    cred_ref=cred_ref,
                    enable_ref=enable_ref,
                    name=devices[0],
                    replay_dir=replay_path,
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

        norm_plat = _normalise_platform_name(platform or dev.platform)
        if norm_plat not in IOS_PLATFORMS:
            errors.append(
                DeviceResult(
                    device=dev.name or dev.host,
                    status="skipped",
                    changes=[f"not an IOS/IOS-XE device (platform={dev.platform})"],
                )
            )
            continue

        dev_replay: Path | None = None
        if replay_path is not None:
            sub = replay_path / _sanitise_dir_segment(dev.name or dev.host)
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
            )
        )

    return targets, errors


def load_show_commands(
    command_set_path: str | Path | None = None,
    inline_commands: Sequence[str] | None = None,
    *,
    platform: str = "ios",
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

    checked: list[str] = []
    for cmd in raw_commands:
        checked.append(readonly_check(platform, cmd))
    return checked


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


def _open_lock_context(
    target: DeviceTarget,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None,
) -> Any:
    if lock_conn_provider is not None:
        conn = lock_conn_provider(target)
        return nullcontext(conn)
    if target.replay_dir is None and os.environ.get("GAI_DATABASE_URL"):
        return db_connect()
    return nullcontext(None)


def _check_os_match(driver: Driver, target: DeviceTarget, *, allow_missing_replay_ver: bool) -> OsInfo | None:
    if allow_missing_replay_ver and target.replay_dir is not None:
        ver_file = target.replay_dir / command_filename("show version")
        if not ver_file.is_file():
            return None
    return driver.detect()


def _write_backup_artifacts(
    output_dir: Path,
    target: DeviceTarget,
    artifacts: Sequence[ConfigArtifact],
    os_info: OsInfo | None,
) -> list[str]:
    dev_dir = _device_output_dir(output_dir, target.display_name)
    manifest_artifacts: list[dict[str, Any]] = []
    changes: list[str] = []

    for art in artifacts:
        raw_path = dev_dir / f"{art.kind}.txt"
        raw_path.write_text(art.content, encoding="utf-8")

        if art.kind in ("running", "startup"):
            norm_text = normalise_ios_config(art.content)
        elif art.kind == "version":
            norm_text = normalise_ios_version(art.content)
        else:
            norm_text = normalise_ios_output(art.content)

        norm_path = dev_dir / f"{art.kind}.normalised.txt"
        norm_path.write_text(norm_text, encoding="utf-8")

        manifest_artifacts.append(
            {
                "kind": art.kind,
                "command": art.command,
                "raw_file": raw_path.name,
                "normalised_file": norm_path.name,
                "os_version": art.os_version,
                "collected_at": art.collected_at.isoformat(),
                "raw_sha256": art.metadata.get("raw_sha256") or sha256_hex(art.content),
                "normalised_sha256": art.metadata.get("normalised_sha256") or sha256_hex(norm_text),
            }
        )
        changes.append(f"{art.kind}:{art.metadata.get('normalised_sha256', '')[:8]}")

    manifest = {
        "device": target.display_name,
        "host": target.host,
        "platform": target.platform,
        "os_info": os_info.model_dump(mode="json") if os_info is not None else None,
        "artifacts": manifest_artifacts,
    }
    (dev_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    changes.append(f"saved {dev_dir}")
    return changes


def _run_device_batch(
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
    from gai.drivers.registry import create_driver

    started = datetime.datetime.now(datetime.UTC)
    results: list[DeviceResult] = list(pre_results)

    for target in targets:
        dev_name = target.display_name
        if dry_run:
            results.append(DeviceResult(device=dev_name, status="ok", changes=dry_run_changes(target)))
            continue

        try:
            with _open_lock_context(target, lock_conn_provider) as lock_conn:
                transport = transport_factory(target) if transport_factory is not None else None
                driver = create_driver(target, transport=transport, lock_conn=lock_conn)
                with driver:
                    os_info = _check_os_match(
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


def run_ios_backup_batch(
    targets: Sequence[DeviceTarget],
    *,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Back up one or more IOS/IOS-XE devices via ``driver.backup()``, writing under ``output_dir``."""
    out_path = Path(output_dir) if output_dir is not None else None

    def _dry_changes(target: DeviceTarget) -> list[str]:
        cmds = [f"would run `{cmd}`" for _kind, cmd in BACKUP_COMMANDS]
        if out_path is not None:
            cmds.append(f"would write under {out_path / _sanitise_dir_segment(target.display_name)}")
        return cmds

    def _run_one(driver: Driver, target: DeviceTarget, os_info: OsInfo | None) -> list[str]:
        artifacts = driver.backup()
        if out_path is not None:
            return _write_backup_artifacts(out_path, target, artifacts, os_info)
        return [
            f"{art.kind}:{art.metadata.get('normalised_sha256', '')[:8]}" for art in artifacts
        ]

    return _run_device_batch(
        targets,
        collector="ios-config-backup",
        pre_results=pre_results,
        dry_run=dry_run,
        dry_run_changes=_dry_changes,
        on_connected=_run_one,
        allow_missing_replay_ver=False,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


def run_ios_show_batch(
    targets: Sequence[DeviceTarget],
    *,
    command_set_path: str | Path | None = None,
    inline_commands: Sequence[str] | None = None,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Run allowlisted IOS/IOS-XE show commands across devices, masking secrets before writing."""
    checked_commands = load_show_commands(command_set_path, inline_commands, platform="ios")
    for target in targets:
        for cmd in checked_commands:
            readonly_check(target.platform, cmd)

    out_path = Path(output_dir) if output_dir is not None else None

    def _dry_changes(target: DeviceTarget) -> list[str]:
        cmds = [f"would run `{cmd}`" for cmd in checked_commands]
        if out_path is not None:
            cmds.append(f"would write under {out_path / _sanitise_dir_segment(target.display_name)}")
        return cmds

    def _run_one(driver: Driver, target: DeviceTarget, os_info: OsInfo | None) -> list[str]:
        changes: list[str] = []
        outputs: list[dict[str, str]] = []
        dev_dir = _device_output_dir(out_path, target.display_name) if out_path is not None else None

        for cmd in checked_commands:
            raw_out = driver.run(cmd)
            masked_out = mask_ios_secrets(raw_out)
            norm_out = normalise_ios_output(masked_out)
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

    return _run_device_batch(
        targets,
        collector="ios-show-commands-run",
        pre_results=pre_results,
        dry_run=dry_run,
        dry_run_changes=_dry_changes,
        on_connected=_run_one,
        allow_missing_replay_ver=True,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )
