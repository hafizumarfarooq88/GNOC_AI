"""Cisco Nexus (NX-OS) driver, config/version normalisation, secret masking, and batch runners."""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from gai.drivers.base import (
    ChannelTransport,
    ConfigArtifact,
    DeviceTarget,
    Driver,
    DriverCapability,
)
from gai.drivers.common import (
    RE_ANY_PASSWORD,
    RE_ANY_TYPED_KEY,
    STANDARD_BACKUP_COMMANDS,
    TYPED_SECRET_RULES,
    add_platform_target_options,
    apply_single_line_rules,
    collect_standard_backup,
    load_show_commands,
    mask_inline_regex,
    mask_pem_private_keys,
    mask_token_at_end_or_middle,
    normalise_lines,
    normalize_line_endings,
    resolve_platform_targets,
    run_platform_backup_batch,
    run_platform_show_batch,
    sha256_hex,
)
from gai.drivers.ssh import BaseSshDriver
from gai.logging import get_logger
from gai.results import DeviceResult, RunResult

logger = get_logger("gai.drivers.nxos")

NXOS_PLATFORMS: frozenset[str] = frozenset({"nxos"})
BACKUP_COMMANDS = STANDARD_BACKUP_COMMANDS

# ---------------------------------------------------------------------------
# Normalisation (pure functions)
# ---------------------------------------------------------------------------

_CONFIG_STRIP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*!\s*Command:.*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*Running configuration last done at:.*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*Time:.*$", re.IGNORECASE),
    re.compile(r"^\s*!\s*Startup config saved at:.*$", re.IGNORECASE),
)

_VERSION_UPTIME_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*Kernel uptime is\s+.+$", re.IGNORECASE),
    re.compile(r"^\s*(?:\S+\s+)?uptime is\s+.+$", re.IGNORECASE),
)


def normalise_nxos_config(text: str, *, prompt: str | None = None) -> str:
    """Normalise NX-OS running or startup config for stable hashing and diffing."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_CONFIG_STRIP_PATTERNS)


def normalise_nxos_version(text: str, *, prompt: str | None = None) -> str:
    """Normalise NX-OS ``show version`` output by stripping uptime, trailing spaces, and prompt."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_VERSION_UPTIME_PATTERNS)


def normalise_nxos_output(text: str, *, prompt: str | None = None) -> str:
    """Normalise generic NX-OS CLI output (trailing whitespace and prompt echo)."""
    return normalise_lines(text, prompt=prompt, strip_patterns=())


# ---------------------------------------------------------------------------
# Secret masking (pure function)
# ---------------------------------------------------------------------------

_RE_USERNAME = re.compile(
    r'^(\s*username\s+\S+(?:\s+.*?)*?\s+(?:secret|password)(?:\s+[0-9])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_SNMP_USER_LINE = re.compile(r"^\s*snmp-server\s+user\s+", re.IGNORECASE)
_RE_SNMP_AUTH = re.compile(
    r'(\bauth\s+(?:sha-2\s+\d+|sha-\d+|md5|sha\S*)\s+)("[^"]+"|\S+)',
    re.IGNORECASE,
)
_RE_SNMP_PRIV = re.compile(
    r'(\bpriv\s+(?:(?:aes\s+\d+|aes-\d+|3des|des)\s+)?)(?!localizedkey\b)("[^"]+"|\S+)',
    re.IGNORECASE,
)
_RE_SNMP_COMMUNITY = re.compile(
    r'^(\s*snmp-server\s+community\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_SNMP_HOST = re.compile(
    r"^(\s*snmp-server\s+host\s+\S+"
    r"(?:\s+(?:informs|traps|vrf\s+\S+|version\s+(?:1|2c|3(?:\s+(?:auth|noauth|priv))?)))*\s+)"
    r'(?!use-vrf\b|source-interface\b|filter-vrf\b)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_TACACS_KEY = re.compile(
    r'^(\s*tacacs-server\s+(?:.*\s+)?key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_RADIUS_KEY = re.compile(
    r'^(\s*radius-server\s+(?:.*\s+)?key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_AAA_SERVER_BLOCK_START = re.compile(
    r"^(?:tacacs|radius)\s+server\s+\S+(?:\s+(?!key\b).*)?$",
    re.IGNORECASE,
)
_RE_AAA_SERVER_INLINE = re.compile(
    r'^(\s*(?:tacacs|radius)\s+server\s+\S+(?:\s+.*?)?\s+key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_BLOCK_KEY = re.compile(
    r'^(\s+key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_KEY_STRING = re.compile(
    r"^(\s*key-string(?:\s+[0367])?\s+)(.+?)\s*$",
    re.IGNORECASE,
)
_RE_KEY_CHAIN_SECRET = re.compile(
    r'^(\s*key\s+[0367]\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_OSPF_AUTH_KEY = re.compile(
    r'^(\s*ip\s+ospf\s+authentication-key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_OSPF_MD5_KEY = re.compile(
    r'^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+\S+(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_BGP_PW = re.compile(
    r'^(\s*(?:neighbor\s+\S+\s+)?password(?:\s+[03567])?\s+)(?!encryption\b)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_KEYCHAIN_REF = re.compile(
    r"^\s*(?:(?:standby|vrrp)(?:\s+\d+)?\s+)?authentication\s+(?:md5\s+)?key-chain\b",
    re.IGNORECASE,
)
_RE_HSRP_MD5_KEYSTRING = re.compile(
    r'^(\s*(?:(?:standby|vrrp)(?:\s+\d+)?\s+)?authentication\s+md5\s+key-string(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_HSRP_VRRP_AUTH = re.compile(
    r"^(\s*(?:(?:standby|vrrp)(?:\s+\d+)?\s+)?authentication(?:\s+text)?\s+)"
    r'(?!md5\b|key-chain\b|mode\b|type\b|message-digest\b)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_CONFIG_KEY = re.compile(
    r'^(\s*key\s+config-key(?:\s+(?:password-encrypt|ascii))?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_NTP_AUTH_KEY = re.compile(
    r'^(\s*ntp\s+authentication-key\s+\d+\s+\S+(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_AUTH_KEY_ANY = re.compile(
    r'^(\s*(?:.*\s+)?authentication-key(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)

# QA WP-20 T5 F1: PIM hello authentication and BFD keys leaked in the audit probe.
_RE_PIM_HELLO_AUTH = re.compile(
    r'^(\s*ip\s+pim\s+hello-authentication\s+ah-md5(?:\s+[0367])?\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)
_RE_BFD_KEY = re.compile(
    r'^(\s*(?:.*\s+)?bfd\s+authentication\s+\S+\s+key-id\s+\d+\s+(?:hex-)?key\s+)("[^"]+"|\S+)(.*)$',
    re.IGNORECASE,
)

_SINGLE_SECRET_LINE_RULES: tuple[re.Pattern[str], ...] = (
    *TYPED_SECRET_RULES,
    _RE_USERNAME,
    _RE_SNMP_COMMUNITY,
    _RE_SNMP_HOST,
    _RE_TACACS_KEY,
    _RE_RADIUS_KEY,
    _RE_AAA_SERVER_INLINE,
    _RE_KEY_STRING,
    _RE_KEY_CHAIN_SECRET,
    _RE_OSPF_AUTH_KEY,
    _RE_OSPF_MD5_KEY,
    _RE_BGP_PW,
    _RE_HSRP_MD5_KEYSTRING,
    _RE_HSRP_VRRP_AUTH,
    _RE_CONFIG_KEY,
    _RE_NTP_AUTH_KEY,
    _RE_AUTH_KEY_ANY,
    _RE_PIM_HELLO_AUTH,
    _RE_BFD_KEY,
    RE_ANY_PASSWORD,
    RE_ANY_TYPED_KEY,
)


def _mask_snmp_user_line(line: str) -> str:
    out = mask_inline_regex(line, _RE_SNMP_AUTH)
    return mask_inline_regex(out, _RE_SNMP_PRIV)


def _mask_single_line(line: str, *, in_aaa_server_block: bool) -> str:
    if _RE_SNMP_USER_LINE.match(line):
        return _mask_snmp_user_line(line)

    if in_aaa_server_block and (match := _RE_BLOCK_KEY.match(line)):
        return mask_token_at_end_or_middle(
            line,
            match.group(1),
            match.group(2),
            match.group(3),
        )

    if _RE_KEYCHAIN_REF.match(line):
        return line

    return apply_single_line_rules(line, _SINGLE_SECRET_LINE_RULES)


def mask_nxos_secrets(text: str) -> str:
    """Replace secret values in NX-OS config or show lines with ``<masked sha256:8>``."""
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
# Backup collector shared by NxosDriver / ReplayDriver
# ---------------------------------------------------------------------------


def collect_nxos_backup(driver: Driver, *, prompt: str | None = None) -> list[ConfigArtifact]:
    """Run the 4 NX-OS backup commands via ``driver.run()``, masking secrets before returning."""
    return collect_standard_backup(
        driver,
        prompt=prompt,
        commands=BACKUP_COMMANDS,
        mask_fn=mask_nxos_secrets,
        normalise_config_fn=normalise_nxos_config,
        normalise_version_fn=normalise_nxos_version,
        normalise_output_fn=normalise_nxos_output,
    )


class NxosDriver(BaseSshDriver):
    """Read-only SSH driver for Cisco Nexus (NX-OS), one target per VDC as listed in inventory."""

    capabilities: frozenset[DriverCapability] = frozenset({"show", "backup"})
    pending_capabilities: frozenset[DriverCapability] = frozenset()

    def backup(self) -> list[ConfigArtifact]:
        return collect_nxos_backup(self, prompt=self._transport.prompt)


# ---------------------------------------------------------------------------
# Standalone script library helpers (used by scripts/nxos-*.py)
# ---------------------------------------------------------------------------


def add_nxos_target_options(parser: Any) -> None:
    """Attach shared NX-OS target and output CLI flags to ``parser``."""
    add_platform_target_options(
        parser,
        group_title="NX-OS target",
        platform_choices=("nxos",),
        platform_help="Device platform (nxos; optional with --host or --device)",
        default_platform="nxos",
    )


def resolve_nxos_targets(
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
        allowed_platforms=NXOS_PLATFORMS,
        unsupported_label="an NX-OS device",
        default_platform="nxos",
        host=host,
        platform=platform,
        devices=devices,
        port=port,
        cred_ref=cred_ref,
        enable_ref=enable_ref,
        replay=replay,
        inventory_path=inventory_path,
    )


def run_nxos_backup_batch(
    targets: Sequence[DeviceTarget],
    *,
    pre_results: Sequence[DeviceResult] = (),
    output_dir: str | Path | None = None,
    dry_run: bool = False,
    lock_conn_provider: Callable[[DeviceTarget], Any] | None = None,
    transport_factory: Callable[[DeviceTarget], ChannelTransport] | None = None,
) -> RunResult:
    """Back up one or more NX-OS devices/VDCs via ``driver.backup()``, writing under ``output_dir``."""
    return run_platform_backup_batch(
        targets,
        collector="nxos-config-backup",
        commands=BACKUP_COMMANDS,
        normalise_config_fn=normalise_nxos_config,
        normalise_version_fn=normalise_nxos_version,
        normalise_output_fn=normalise_nxos_output,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


def run_nxos_show_batch(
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
    """Run allowlisted NX-OS show commands across devices, masking secrets before writing."""
    return run_platform_show_batch(
        targets,
        collector="nxos-show-commands-run",
        platform="nxos",
        mask_fn=mask_nxos_secrets,
        normalise_output_fn=normalise_nxos_output,
        command_set_path=command_set_path,
        inline_commands=inline_commands,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
        lock_conn_provider=lock_conn_provider,
        transport_factory=transport_factory,
    )


__all__ = [
    "BACKUP_COMMANDS",
    "NXOS_PLATFORMS",
    "NxosDriver",
    "add_nxos_target_options",
    "collect_nxos_backup",
    "load_show_commands",
    "mask_nxos_secrets",
    "normalise_nxos_config",
    "normalise_nxos_output",
    "normalise_nxos_version",
    "resolve_nxos_targets",
    "run_nxos_backup_batch",
    "run_nxos_show_batch",
    "sha256_hex",
]
