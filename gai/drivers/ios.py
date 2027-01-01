"""Cisco IOS and IOS-XE driver, config/version normalisation, secret masking, and batch runners."""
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

logger = get_logger("gai.drivers.ios")

IOS_PLATFORMS: frozenset[str] = frozenset({"ios", "iosxe"})
BACKUP_COMMANDS = STANDARD_BACKUP_COMMANDS

# ---------------------------------------------------------------------------
# Normalisation (pure functions)
# ---------------------------------------------------------------------------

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


# T12 D-12: the startup header "Using N out of M bytes[, uncompressed size = K bytes]" changes with
# every size change. It is removed only among the leading header lines (AUDIT-T12B-5: the same text
# inside a banner is configuration and must still diff).
_STARTUP_SIZE_HEADER = re.compile(
    r"^\s*Using\s+\d+\s+out\s+of\s+\d+\s+bytes?(?:\s*,.*)?\s*$", re.IGNORECASE
)
_LEADING_HEADER = re.compile(
    r"^\s*(?:!.*|Building configuration\.\.\.|Current configuration\s*:.*)?\s*$", re.IGNORECASE
)


def _drop_leading_size_header(text: str) -> str:
    lines = text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if _STARTUP_SIZE_HEADER.match(line):
            del lines[i]
            break
        if not _LEADING_HEADER.match(line):
            break
    return "".join(lines)


def normalise_ios_config(text: str, *, prompt: str | None = None) -> str:
    """Normalise IOS / IOS-XE running or startup config for stable hashing and diffing."""
    return normalise_lines(
        _drop_leading_size_header(text), prompt=prompt, strip_patterns=_CONFIG_STRIP_PATTERNS
    )


def normalise_ios_version(text: str, *, prompt: str | None = None) -> str:
    """Normalise IOS / IOS-XE ``show version`` output by stripping uptime, trailing spaces, and prompt."""
    return normalise_lines(text, prompt=prompt, strip_patterns=_VERSION_UPTIME_PATTERNS)


def normalise_ios_output(text: str, *, prompt: str | None = None) -> str:
    """Normalise generic IOS / IOS-XE CLI output (trailing whitespace and prompt echo)."""
    return normalise_lines(text, prompt=prompt, strip_patterns=())


# ---------------------------------------------------------------------------
# Secret masking (pure function)
# ---------------------------------------------------------------------------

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

_SINGLE_SECRET_LINE_RULES: tuple[re.Pattern[str], ...] = (
    *TYPED_SECRET_RULES,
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

    if _RE_HSRP_KEYCHAIN.match(line):
        return line

    return apply_single_line_rules(line, _SINGLE_SECRET_LINE_RULES)


def mask_ios_secrets(text: str) -> str:
    """Replace secret values in IOS / IOS-XE config lines with ``<masked sha256:8>``."""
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
# Backup collector shared by IosDriver / IosXeDriver / ReplayDriver
# ---------------------------------------------------------------------------


def collect_ios_backup(driver: Driver, *, prompt: str | None = None) -> list[ConfigArtifact]:
    """Run the 4 IOS/IOS-XE backup commands via ``driver.run()``, masking secrets before returning."""
    return collect_standard_backup(
        driver,
        prompt=prompt,
        commands=BACKUP_COMMANDS,
        mask_fn=mask_ios_secrets,
        normalise_config_fn=normalise_ios_config,
        normalise_version_fn=normalise_ios_version,
        normalise_output_fn=normalise_ios_output,
    )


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
    add_platform_target_options(
        parser,
        group_title="IOS / IOS-XE target",
        platform_choices=("ios", "iosxe"),
        platform_help="Device platform (ios or iosxe; required with --host, optional override for --device)",
    )
    parser.add_argument(
        "--transport",
        choices=("ssh", "telnet"),
        default=None,
        help="Connection type (default: the inventory's transport, else ssh). telnet is for lab switches "
        "without SSH, needs GAI_ALLOW_TELNET=1 and uses port 23 unless --port is given",
    )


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
    transport: str | None = None,
) -> tuple[list[DeviceTarget], list[DeviceResult]]:
    """Resolve CLI target options into ``DeviceTarget`` objects plus any per-device pre-check errors."""
    return resolve_platform_targets(
        transport=transport,
        allowed_platforms=IOS_PLATFORMS,
        unsupported_label="an IOS/IOS-XE device",
        host=host,
        platform=platform,
        devices=devices,
        port=port,
        cred_ref=cred_ref,
        enable_ref=enable_ref,
        replay=replay,
        inventory_path=inventory_path,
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
    return run_platform_backup_batch(
        targets,
        collector="ios-config-backup",
        commands=BACKUP_COMMANDS,
        normalise_config_fn=normalise_ios_config,
        normalise_version_fn=normalise_ios_version,
        normalise_output_fn=normalise_ios_output,
        pre_results=pre_results,
        output_dir=output_dir,
        dry_run=dry_run,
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
    return run_platform_show_batch(
        targets,
        collector="ios-show-commands-run",
        platform="ios",
        mask_fn=mask_ios_secrets,
        normalise_output_fn=normalise_ios_output,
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
    "IOS_PLATFORMS",
    "IosDriver",
    "IosXeDriver",
    "add_ios_target_options",
    "collect_ios_backup",
    "load_show_commands",
    "mask_ios_secrets",
    "normalise_ios_config",
    "normalise_ios_output",
    "normalise_ios_version",
    "resolve_ios_targets",
    "run_ios_backup_batch",
    "run_ios_show_batch",
    "sha256_hex",
]
