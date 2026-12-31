"""Cisco ASA driver, dual read-only guard, normalisation, secret masking, and batch runners."""
from __future__ import annotations

import datetime
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from gai.asa import session as asa_session
from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverCapability,
)
from gai.drivers.common import (
    ALREADY_MASKED_RE,
    RE_ANY_PASSWORD,
    RE_ANY_TYPED_KEY,
    TYPED_SECRET_RULES,
    add_platform_target_options,
    format_masked_token,
    load_show_commands,
    mask_pem_private_keys,
    normalise_lines,
    normalize_line_endings,
    resolve_platform_targets,
    run_platform_backup_batch,
    run_platform_show_batch,
    sha256_hex,
)
from gai.drivers.detect import detect_os
from gai.drivers.readonly import ReadOnlyViolation
from gai.drivers.readonly import check as readonly_check
from gai.drivers.ssh import BaseSshDriver
from gai.logging import get_logger
from gai.results import DeviceResult, RunResult

logger = get_logger("gai.drivers.asa")

ASA_PLATFORMS: frozenset[str] = frozenset({"asa"})
BACKUP_COMMANDS: tuple[tuple[str, str], ...] = (
    ("running", "show running-config"),
    ("version", "show version"),
    ("failover", "show failover"),
)

_ASA_ASTERISK_RE = re.compile(r"^\*{4,}$")
_ASA_CLI_ERROR_RE = re.compile(r"^\s*(?:ERROR:|%\s*Invalid\b)", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Normalisation (pure functions)
# ---------------------------------------------------------------------------

_CONFIG_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*:\s*Saved\s*$", re.IGNORECASE),
    re.compile(r"^\s*:\s*Written by\b.*$", re.IGNORECASE),
    re.compile(r"^\s*Cryptochecksum\s*:.*$", re.IGNORECASE),
)

_VERSION_UPTIME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*failover\s+cluster\s+up\b.*$", re.IGNORECASE),
    re.compile(r"^\s*\S+\s+up\s+\d+\b.*$", re.IGNORECASE),
)

_FAILOVER_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*failover\s+cluster\s+up\b.*$", re.IGNORECASE),
    re.compile(r"^\s*\S+\s+up\s+\d+\b.*$", re.IGNORECASE),
    re.compile(r"^\s*Active\s+time\s*:\s*\d+.*$", re.IGNORECASE),
    re.compile(r"^\s*Uptime\s*:\s*.*$", re.IGNORECASE),
)


def normalise_asa_config(text: str, *, prompt: str | None = None) -> str:
    """Normalise ASA running config (keeping ``ASA Version`` intact) for stable hashing and diffing."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_CONFIG_STRIP_PATTERNS)


def normalise_asa_version(text: str, *, prompt: str | None = None) -> str:
    """Normalise ASA ``show version`` output by stripping uptime, cluster uptime, whitespace, and prompt."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_VERSION_UPTIME_PATTERNS)


def normalise_asa_failover(text: str, *, prompt: str | None = None) -> str:
    """Normalise ASA ``show failover`` output by stripping uptimes, active time, whitespace, and prompt."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_FAILOVER_STRIP_PATTERNS)


def normalise_asa_output(text: str, *, prompt: str | None = None) -> str:
    """Normalise generic ASA CLI output (trailing whitespace and prompt echo)."""
    return normalise_lines(text, prompt=prompt, strip_patterns=())


# ---------------------------------------------------------------------------
# Failover state parser (pure function)
# ---------------------------------------------------------------------------


class AsaFailoverStatus(BaseModel):
    """Parsed active/standby failover state from ``show failover``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mode: Literal["on", "off", "unknown"] = "unknown"
    unit_role: str | None = None
    this_role: str | None = None
    this_state: str | None = None
    peer_role: str | None = None
    peer_state: str | None = None

    def to_metadata(self) -> dict[str, str]:
        meta: dict[str, str] = {"failover_mode": self.mode}
        if self.this_state:
            meta["failover_state"] = self.this_state
        if self.this_role:
            meta["failover_role"] = self.this_role
        if self.peer_state:
            meta["failover_peer_state"] = self.peer_state
        if self.peer_role:
            meta["failover_peer_role"] = self.peer_role
        return meta


_RE_FAILOVER_ON_OFF = re.compile(r"^\s*Failover\s+(On|Off)\b", re.IGNORECASE)
_RE_FAILOVER_UNIT = re.compile(r"^\s*Failover\s+unit\s+(\S+)", re.IGNORECASE)
_RE_THIS_HOST = re.compile(r"^\s*This\s+host:\s*([A-Za-z]+)(?:\s*-\s*(.+?))?\s*$", re.IGNORECASE)
_RE_OTHER_HOST = re.compile(r"^\s*Other\s+host:\s*([A-Za-z]+)(?:\s*-\s*(.+?))?\s*$", re.IGNORECASE)
_RE_GROUP_STATE = re.compile(r"^\s*Group\s+\d+\s+State:\s*(.+?)\s*$", re.IGNORECASE)


def parse_asa_failover(text: str) -> AsaFailoverStatus:
    """Extract failover mode and active/standby host state from ``show failover`` output."""
    mode: Literal["on", "off", "unknown"] = "unknown"
    unit_role: str | None = None
    this_role: str | None = None
    this_state: str | None = None
    peer_role: str | None = None
    peer_state: str | None = None
    section: Literal["this", "other", None] = None

    for raw_line in normalize_line_endings(text).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if m := _RE_FAILOVER_ON_OFF.match(line):
            mode = "off" if m.group(1).lower() == "off" else "on"
            if mode == "off" and this_state is None:
                this_state = "Off"
            continue
        if m := _RE_FAILOVER_UNIT.match(line):
            unit_role = m.group(1)
            continue
        if m := _RE_THIS_HOST.match(line):
            section = "this"
            this_role = m.group(1)
            if m.group(2):
                this_state = m.group(2).strip()
            continue
        if m := _RE_OTHER_HOST.match(line):
            section = "other"
            peer_role = m.group(1)
            if m.group(2):
                peer_state = m.group(2).strip()
            continue
        if m := _RE_GROUP_STATE.match(line):
            if section == "this" and this_state is None:
                this_state = m.group(1).strip()
            elif section == "other" and peer_state is None:
                peer_state = m.group(1).strip()

    return AsaFailoverStatus(
        mode=mode,
        unit_role=unit_role,
        this_role=this_role,
        this_state=this_state,
        peer_role=peer_role,
        peer_state=peer_state,
    )


# ---------------------------------------------------------------------------
# Secret masking (pure function)
# ---------------------------------------------------------------------------


def _is_preserved_placeholder(candidate: str, suffix: str = "") -> bool:
    if _ASA_ASTERISK_RE.match(candidate):
        return True
    return bool(ALREADY_MASKED_RE.match(candidate + suffix))


def _mask_asa_token(line: str, prefix: str, candidate: str, suffix: str = "") -> str:
    if _is_preserved_placeholder(candidate, suffix):
        return line
    return f"{prefix}{format_masked_token(candidate)}{suffix}"


def _mask_asa_inline(line: str, pattern: re.Pattern[str]) -> str:
    def _sub_match(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if _is_preserved_placeholder(val) or ALREADY_MASKED_RE.match(line[match.start(2) :]):
            return match.group(0)
        return f"{prefix}{format_masked_token(val)}"

    return pattern.sub(_sub_match, line)


_RE_ENABLE_PW = re.compile(
    r'^(\s*enable\s+password(?:\s+level\s+\d+)?(?:\s+[0456789])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_USERNAME_PW = re.compile(
    r'^(\s*username\s+\S+(?:\s+.*?)*?\s+(?:password|secret)(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_PASSWD = re.compile(
    r'^(\s*passwd(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_AAA_SERVER_BLOCK_START = re.compile(
    r"^(?:aaa-server\s+\S+(?:\s+\([^)]+\))?\s+host\s+\S+|(?:tacacs|radius)\s+server\s+\S+).*$",
    re.IGNORECASE,
)
_RE_BLOCK_KEY = re.compile(
    r'^(\s+key(?:\s+[067])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_LDAP_LOGIN_PW = re.compile(
    r'^(\s*ldap-login-password\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_IKEV1_PSK = re.compile(
    r'^(\s*ikev1\s+pre-shared-key(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_IKEV2_AUTH_PSK = re.compile(
    r'^(\s*ikev2\s+(?:local|remote)-authentication\s+pre-shared-key(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_FAILOVER_IPSEC_PSK = re.compile(
    r'^(\s*failover\s+ipsec\s+pre-shared-key(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_FAILOVER_KEY = re.compile(
    r'^(\s*failover\s+key(?:\s+hex)?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_PRE_SHARED_KEY = re.compile(
    r'^(\s*(?:.*[\s-])?pre-shared-key(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_SNMP_COMMUNITY = re.compile(
    r'^(\s*snmp-server\s+community\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_SNMP_HOST_COMMUNITY = re.compile(
    r'^(\s*snmp-server\s+host\s+.*?\bcommunity\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_SNMP_USER_LINE = re.compile(r"^\s*snmp-server\s+user\s+", re.IGNORECASE)
_RE_SNMP_AUTH = re.compile(
    r'(\bauth\s+(?:sha-2\s+\d+|sha-\d+|md5|sha\S*)\s+)("[^"]+"|\S+)',
    re.IGNORECASE,
)
_RE_SNMP_PRIV = re.compile(
    r'(\bpriv\s+(?:(?:aes\s+\d+|aes-\d+|3des|des)\s+)?)("[^"]+"|\S+)',
    re.IGNORECASE,
)
_RE_NTP_AUTH_KEY = re.compile(
    r'^(\s*ntp\s+authentication-key\s+\d+\s+\S+(?:\s+[067])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_OSPF_MD5_KEY = re.compile(
    r'^(\s*(?:ip\s+)?ospf\s+message-digest-key\s+\d+\s+\S+(?:\s+[07])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_OSPF_AUTH_KEY = re.compile(
    r'^(\s*(?:ip\s+)?ospf\s+authentication-key(?:\s+[07])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_BGP_NEIGHBOR_PW = re.compile(
    r'^(\s*neighbor\s+\S+\s+password(?:\s+[03567])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_CRYPTO_CA_PW = re.compile(
    r'^(\s*crypto\s+ca\s+.*?\bpassword\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_CRYPTO_CA_EXPORT_PKCS12 = re.compile(
    r'^(\s*crypto\s+ca\s+export\s+\S+\s+pkcs12\s+)(?!password\b)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_CONFIG_KEY = re.compile(
    r'^(\s*key\s+config-key(?:\s+password-encryption)?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_KEY_STRING = re.compile(
    r"^(\s*key-string(?:\s+[0367])?\s+)(.+?)\s*$",
    re.IGNORECASE,
)
_RE_CRYPTO_ISAKMP_KEY = re.compile(
    r'^(\s*crypto\s+isakmp\s+key(?:\s+[067])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_TACACS_RADIUS_KEY = re.compile(
    r'^(\s*(?:tacacs-server|radius-server)\s+(?:.*\s+)?key(?:\s+[067])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)

# QA WP-20 T6 F2: inline aaa-server host key and radius-common-pw leaked in the audit probe.
_RE_AAA_HOST_INLINE_KEY = re.compile(
    r'^(\s*aaa-server\s+\S+\s+(?:\(\S+\)\s+)?host\s+\S+(?:\s+.*?)?\s+key\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_RADIUS_COMMON_PW = re.compile(
    r'^(\s*radius-common-pw\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)

# Non-secret ASA lines that must never be touched by the fallback safety nets.
_RE_NON_SECRET_ASA_LINE = re.compile(
    r"^\s*(?:password\s+encryption\b|no\s+failover\b|crypto\s+ikev2\s+enable\b|"
    r"object(?:-group)?\s+|access-list\s+|ntp\s+server\b.*\bkey\s+\d+\b)",
    re.IGNORECASE,
)

_SINGLE_SECRET_LINE_RULES: tuple[re.Pattern[str], ...] = (
    *TYPED_SECRET_RULES,
    _RE_ENABLE_PW,
    _RE_USERNAME_PW,
    _RE_PASSWD,
    _RE_LDAP_LOGIN_PW,
    _RE_IKEV1_PSK,
    _RE_IKEV2_AUTH_PSK,
    _RE_FAILOVER_IPSEC_PSK,
    _RE_FAILOVER_KEY,
    _RE_PRE_SHARED_KEY,
    _RE_SNMP_COMMUNITY,
    _RE_SNMP_HOST_COMMUNITY,
    _RE_NTP_AUTH_KEY,
    _RE_OSPF_MD5_KEY,
    _RE_OSPF_AUTH_KEY,
    _RE_BGP_NEIGHBOR_PW,
    _RE_CRYPTO_CA_PW,
    _RE_CRYPTO_CA_EXPORT_PKCS12,
    _RE_CONFIG_KEY,
    _RE_KEY_STRING,
    _RE_CRYPTO_ISAKMP_KEY,
    _RE_TACACS_RADIUS_KEY,
    _RE_AAA_HOST_INLINE_KEY,
    _RE_RADIUS_COMMON_PW,
)

_SAFETY_NET_RULES: tuple[re.Pattern[str], ...] = (
    RE_ANY_PASSWORD,
    RE_ANY_TYPED_KEY,
)


def _mask_snmp_user_line(line: str) -> str:
    out = _mask_asa_inline(line, _RE_SNMP_AUTH)
    return _mask_asa_inline(out, _RE_SNMP_PRIV)


def _mask_single_line(line: str, *, in_aaa_server_block: bool) -> str:
    if _RE_SNMP_USER_LINE.match(line):
        return _mask_snmp_user_line(line)

    if in_aaa_server_block and (match := _RE_BLOCK_KEY.match(line)):
        return _mask_asa_token(line, match.group(1), match.group(2), match.group(3))

    for pattern in _SINGLE_SECRET_LINE_RULES:
        if match := pattern.match(line):
            suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
            return _mask_asa_token(line, match.group(1), match.group(2), suffix)

    if _RE_NON_SECRET_ASA_LINE.match(line):
        return line

    for pattern in _SAFETY_NET_RULES:
        if match := pattern.match(line):
            suffix = match.group(3) if match.lastindex and match.lastindex >= 3 else ""
            return _mask_asa_token(line, match.group(1), match.group(2), suffix)

    return line


def mask_asa_secrets(text: str) -> str:
    """Replace real ASA secrets with ``<masked sha256:8>`` while preserving ``*****`` placeholders."""
    if not text:
        return text

    trailing_newline = text.endswith("\n")
    in_aaa_server_block = False
    masked_lines: list[str] = []

    for line in mask_pem_private_keys(normalize_line_endings(text)).split("\n"):
        if line and not line[0].isspace():
            in_aaa_server_block = bool(_RE_AAA_SERVER_BLOCK_START.match(line))
        masked_lines.append(_mask_single_line(line, in_aaa_server_block=in_aaa_server_block))

    result = "\n".join(masked_lines)
    if trailing_newline and not result.endswith("\n"):
        result += "\n"
    return result


# ---------------------------------------------------------------------------
# ASA guard & backup collector shared by AsaDriver / ReplayDriver
# ---------------------------------------------------------------------------


def check_asa_command(command: str) -> str:
    """Enforce both ``gai.drivers.readonly.check('asa', cmd)`` and ``gai.asa.session.check_read_only``."""
    norm_cmd = readonly_check("asa", command)
    # QA WP-20 T6 F1: the FCR-path guard (gai.asa.session) stays show/packet-tracer only. The backup-only
    # forms it doesn't know (the exact "more system:running-config" and read-only "dir ...") were already
    # checked by readonly.check above, so only those skip the second guard here.
    low = norm_cmd.lower()
    if low == "more system:running-config" or low.startswith("dir "):
        return norm_cmd
    try:
        asa_session.check_read_only(command)
    except asa_session.ReadOnlyViolation as exc:
        raise ReadOnlyViolation(str(exc)) from exc
    return norm_cmd


def is_asa_unmasked_backup_enabled() -> bool:
    """Return True when ``GAI_ASA_BACKUP_UNMASKED`` requests ``more system:running-config``."""
    raw = os.environ.get("GAI_ASA_BACKUP_UNMASKED", "0").strip().lower()
    return raw in ("1", "true", "yes", "on")


def _is_asa_cli_error(output: str) -> bool:
    stripped = output.strip()
    if not stripped:
        return True
    return any(_ASA_CLI_ERROR_RE.match(line) for line in normalize_line_endings(stripped).splitlines())


def collect_asa_backup(driver: Driver, *, prompt: str | None = None) -> list[ConfigArtifact]:
    """Run ASA backup commands via ``driver.run()``, masking secrets before returning artifacts."""
    running_cmd = "show running-config"
    unmasked_fallback = False

    if is_asa_unmasked_backup_enabled():
        raw_more = driver.run("more system:running-config")
        if _is_asa_cli_error(raw_more):
            logger.info(
                "more system:running-config refused or invalid on %s; falling back to show running-config",
                driver.host,
            )
            unmasked_fallback = True
            raw_running = driver.run("show running-config")
        else:
            running_cmd = "more system:running-config"
            raw_running = raw_more
    else:
        raw_running = driver.run("show running-config")

    raw_version = driver.run("show version")
    raw_failover = driver.run("show failover")

    masked_running = mask_asa_secrets(raw_running)
    masked_version = mask_asa_secrets(raw_version)
    masked_failover = mask_asa_secrets(raw_failover)

    os_info = detect_os(
        prompt=prompt or "",
        show_version=masked_version,
        expected_platform=driver.platform,
    )
    failover_status = parse_asa_failover(masked_failover)
    failover_meta = failover_status.to_metadata()
    collected_at = datetime.datetime.now(datetime.UTC)

    specs: list[tuple[Literal["running", "version", "failover"], str, str, str]] = [
        (
            "running",
            running_cmd,
            masked_running,
            normalise_asa_config(masked_running, prompt=prompt),
        ),
        (
            "version",
            "show version",
            masked_version,
            normalise_asa_version(masked_version, prompt=prompt),
        ),
        (
            "failover",
            "show failover",
            masked_failover,
            normalise_asa_failover(masked_failover, prompt=prompt),
        ),
    ]

    artifacts: list[ConfigArtifact] = []
    for kind, cmd, masked_content, normalised in specs:
        meta: dict[str, str] = {
            "platform": driver.platform,
            "raw_sha256": sha256_hex(masked_content),
            "normalised_sha256": sha256_hex(normalised),
            **failover_meta,
        }
        if kind == "running":
            meta["running_config_command"] = running_cmd
            if unmasked_fallback:
                meta["unmasked_fallback"] = "true"
        artifacts.append(
            ConfigArtifact(
                kind=kind,
                content=masked_content,
                os_version=os_info.version,
                collected_at=collected_at,
                command=cmd,
                metadata=meta,
            )
        )
    return artifacts


class AsaDriver(BaseSshDriver):
    """Read-only SSH driver for Cisco ASA enforcing both driver and ASA-session guards."""

    capabilities: frozenset[DriverCapability] = frozenset({"show", "backup"})
    pending_capabilities: frozenset[DriverCapability] = frozenset()

    def run(self, command: str) -> str:
        norm_cmd = check_asa_command(command)
        return super().run(norm_cmd)

    def backup(self) -> list[ConfigArtifact]:
        return collect_asa_backup(self, prompt=self._transport.prompt)


# ---------------------------------------------------------------------------
# Standalone script library helpers (used by scripts/asa-config-backup.py & asa-show-commands-run.py)
# ---------------------------------------------------------------------------


def add_asa_target_options(parser: Any) -> None:
    """Attach shared ASA target and output CLI flags to ``parser``."""
    add_platform_target_options(
        parser,
        group_title="ASA target",
        platform_choices=("asa",),
        platform_help="Device platform (asa; optional with --host or --device)",
        default_platform="asa",
    )


def resolve_asa_targets(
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
    return resolve_platform_targets(
        allowed_platforms=ASA_PLATFORMS,
        unsupported_label="an ASA device",
        default_platform="asa",
        host=host,
        platform=platform,
        devices=devices,
        port=port,
        cred_ref=cred_ref,
        enable_ref=enable_ref,
        replay=replay,
        inventory_path=inventory_path,
    )


def run_asa_backup_batch(
    targets: Sequence[DeviceTarget],
    *,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Back up one or more ASA devices/contexts via ``driver.backup()``, writing under ``output_dir``."""
    return run_platform_backup_batch(
        targets,
        collector="asa-config-backup",
        commands=BACKUP_COMMANDS,
        normalise_config_fn=normalise_asa_config,
        normalise_version_fn=normalise_asa_version,
        normalise_output_fn=normalise_asa_output,
        normalise_failover_fn=normalise_asa_failover,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


def run_asa_show_batch(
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
    """Run allowlisted ASA show commands across devices, checking both guards and masking secrets."""
    checked = load_show_commands(command_set_path, inline_commands, platform="asa")
    for cmd in checked:
        check_asa_command(cmd)

    return run_platform_show_batch(
        targets,
        collector="asa-show-commands-run",
        platform="asa",
        mask_fn=mask_asa_secrets,
        normalise_output_fn=normalise_asa_output,
        command_set_path=command_set_path,
        inline_commands=inline_commands,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


__all__ = [
    "ASA_PLATFORMS",
    "BACKUP_COMMANDS",
    "AsaDriver",
    "AsaFailoverStatus",
    "add_asa_target_options",
    "check_asa_command",
    "collect_asa_backup",
    "is_asa_unmasked_backup_enabled",
    "load_show_commands",
    "mask_asa_secrets",
    "normalise_asa_config",
    "normalise_asa_failover",
    "normalise_asa_output",
    "normalise_asa_version",
    "parse_asa_failover",
    "resolve_asa_targets",
    "run_asa_backup_batch",
    "run_asa_show_batch",
    "sha256_hex",
]
