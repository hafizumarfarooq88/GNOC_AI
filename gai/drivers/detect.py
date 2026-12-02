"""OS detection from login banner, CLI prompt, and ``show version`` text."""
from __future__ import annotations

import re

from gai.drivers.base import DetectedOsId, OsInfo

_PROMPT_HOST_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)(?:\([^)]+\))?\s*(?:\[[^\]]+\]\s*)?[>#]\s*$")
_UPTIME_HOST_RE = re.compile(r"(?m)^([A-Za-z0-9._-]+)\s+(?:uptime is|up\s+\d+)\b")
_DEVICE_NAME_RE = re.compile(r"(?im)^\s*(?:Device name|Host ID|Hostname):\s*(\S+)")
_FTD_BANNER_HOST_RE = re.compile(r"-+\s*\[\s*([A-Za-z0-9._-]+)\s*\]\s*-+")

_CUMULUS_VER_RE = re.compile(
    r"(?im)(?:Cumulus Linux|DISTRIB_RELEASE=|VERSION_ID=)\s*\"?([0-9][0-9A-Za-z._-]*)"
)
_ONYX_VER_RE = re.compile(r"(?im)^\s*Product release:\s*(\S+)")
_ONYX_MODEL_RE = re.compile(r"(?im)^\s*Product model:\s*(\S+)")
_FTD_VER_RE = re.compile(r"(?im)Threat Defense.*?\bVersion\s+([0-9][^\s,()]+)")
_FTD_MODEL_RE = re.compile(r"(?im)^\s*Model\s*:\s*(.+?)\s+Version\b")
_ASA_VER_RE = re.compile(r"(?im)Adaptive Security Appliance Software Version\s+([^\s,]+)")
_ASA_MODEL_RE = re.compile(r"(?im)^\s*(?:Model Id|Hardware):\s*([^,\n]+)")
_NXOS_VER_RE = re.compile(r"(?im)(?:NXOS:\s*version|system:\s*version)\s+([^\s,\[]+)")
_NXOS_MODEL_RE = re.compile(
    r"(?im)^\s*cisco\s+(?!Nexus\s+Operating\s+System\b)(Nexus[^\n]+?)(?:\s+Chassis)?\s*$"
)
_IOSXE_VER_RE = re.compile(r"(?im)IOS[- ]XE Software,.*?\bVersion\s+([0-9][^\s,]+)")
_IOS_VER_RE = re.compile(r"(?im)\bVersion\s+([0-9][^\s,]+)")
_IOS_MODEL_RE = re.compile(
    r"(?im)^\s*(?:Model [Nn]umber\s*:\s*|cisco\s+(?!IOS\b|Internetwork\b))(\S+)"
)


def _classify_os(combined: str, prompt: str) -> DetectedOsId:
    low = combined.lower()
    prompt_low = prompt.lower()

    # Check Cumulus before Onyx (both run on Mellanox/NVIDIA Spectrum hardware).
    if any(tok in low for tok in ("cumulus linux", "cumulus networks", "cumulus-linux", "nvue")) or (
        "cumulus@" in prompt_low
    ):
        return "cumulus"

    if any(tok in low for tok in ("mlnx-os", "mellanox onyx", "nvidia onyx")) or re.search(
        r"(?im)^\s*product name:\s*onyx\b", combined
    ):
        return "onyx"

    # Check FTD before ASA because FTD show version also mentions LINA / ASA internals.
    if any(
        tok in low
        for tok in (
            "firepower threat defense",
            "cisco threat defense",
            "cisco ftd",
        )
    ) or re.search(r"\bfirepower\b[^\n]*\bthreat defense\b", low):
        return "ftd"

    if any(
        tok in low
        for tok in (
            "cisco adaptive security appliance",
            "adaptive security appliance",
            "asa version",
        )
    ):
        return "asa"

    if any(
        tok in low
        for tok in (
            "cisco nexus operating system",
            "nx-os",
            "nxos:",
        )
    ):
        return "nxos"

    # Check IOS-XE before IOS because IOS-XE output also includes "Cisco IOS Software".
    if any(
        tok in low
        for tok in (
            "cisco ios xe software",
            "ios-xe software",
            "ios xe software",
            "cat9k_iosxe",
            "iosxe",
        )
    ):
        return "iosxe"

    if any(
        tok in low
        for tok in (
            "cisco ios software",
            "cisco internetwork operating system software",
            "ios (tm)",
        )
    ):
        return "ios"

    return "unknown"


def _extract_hostname(show_version: str, prompt: str) -> str | None:
    for pattern in (_DEVICE_NAME_RE, _FTD_BANNER_HOST_RE, _UPTIME_HOST_RE):
        if match := pattern.search(show_version):
            return match.group(1).strip()
    if match := _PROMPT_HOST_RE.match(prompt):
        host = match.group(1).strip()
        if "@" in host:
            host = host.split("@", 1)[1]
        return host
    return None


def _extract_version_and_model(
    detected: DetectedOsId, show_version: str
) -> tuple[str | None, str | None]:
    if detected == "cumulus":
        ver = m.group(1) if (m := _CUMULUS_VER_RE.search(show_version)) else None
        mod = m.group(1).strip() if (m := re.search(r"(?im)^Model:\s*(.+)$", show_version)) else None
        return ver, mod
    if detected == "onyx":
        ver = m.group(1) if (m := _ONYX_VER_RE.search(show_version)) else None
        mod = m.group(1) if (m := _ONYX_MODEL_RE.search(show_version)) else None
        return ver, mod
    if detected == "ftd":
        ver = m.group(1) if (m := _FTD_VER_RE.search(show_version)) else None
        mod = m.group(1).strip() if (m := _FTD_MODEL_RE.search(show_version)) else None
        return ver, mod
    if detected == "asa":
        ver = m.group(1) if (m := _ASA_VER_RE.search(show_version)) else None
        mod = m.group(1).strip() if (m := _ASA_MODEL_RE.search(show_version)) else None
        return ver, mod
    if detected == "nxos":
        ver = m.group(1) if (m := _NXOS_VER_RE.search(show_version)) else None
        mod = m.group(1).strip() if (m := _NXOS_MODEL_RE.search(show_version)) else None
        return ver, mod
    if detected == "iosxe":
        ver = (
            m.group(1)
            if (m := _IOSXE_VER_RE.search(show_version) or _IOS_VER_RE.search(show_version))
            else None
        )
        mod = m.group(1).strip() if (m := _IOS_MODEL_RE.search(show_version)) else None
        return ver, mod
    if detected == "ios":
        ver = m.group(1) if (m := _IOS_VER_RE.search(show_version)) else None
        mod = m.group(1).strip() if (m := _IOS_MODEL_RE.search(show_version)) else None
        return ver, mod
    return None, None


def detect_os(
    banner: str = "",
    prompt: str = "",
    show_version: str = "",
    expected_platform: str | None = None,
) -> OsInfo:
    """Detect the device OS from banner, prompt, and ``show version`` output."""
    combined = "\n".join(part for part in (banner, prompt, show_version) if part)
    detected = _classify_os(combined, prompt)
    version, model = _extract_version_and_model(detected, show_version)
    hostname = _extract_hostname(show_version, prompt)

    evidence_lines = [line.strip() for line in combined.splitlines() if line.strip()][:3]
    raw_evidence = " | ".join(evidence_lines)[:240]

    expected_norm = expected_platform.strip().lower() if expected_platform else None
    if detected == "cumulus":
        reason = "Cumulus Linux: no driver yet"
        if expected_norm and expected_norm != "cumulus":
            reason = f"{reason} (expected {expected_norm})"
        return OsInfo(
            platform="cumulus",
            version=version,
            model=model,
            hostname=hostname,
            raw_evidence=raw_evidence,
            matches_expected=(expected_norm == "cumulus"),
            mismatch_reason=reason,
            status="unsupported",
        )

    if detected == "unknown":
        return OsInfo(
            platform="unknown",
            version=version,
            model=model,
            hostname=hostname,
            raw_evidence=raw_evidence,
            matches_expected=False,
            mismatch_reason="Could not identify device OS from banner, prompt, or show version",
            status="unknown",
        )

    if expected_norm is not None and detected != expected_norm:
        return OsInfo(
            platform=detected,
            version=version,
            model=model,
            hostname=hostname,
            raw_evidence=raw_evidence,
            matches_expected=False,
            mismatch_reason=f"Expected platform {expected_norm!r}, detected {detected!r}",
            status="platform_mismatch",
        )

    return OsInfo(
        platform=detected,
        version=version,
        model=model,
        hostname=hostname,
        raw_evidence=raw_evidence,
        matches_expected=True,
        mismatch_reason=None,
        status="ok",
    )
