"""Dependency-free device naming helpers shared by the drivers, the config store and the API.

They live outside ``gai.drivers`` so that the API image and the Temporal workflow sandbox can
use them without importing the SSH driver stack (Netmiko, PyYAML, requests).
"""
from __future__ import annotations

import hashlib
import re


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitise_dir_segment(name: str) -> str:
    """Sanitise a device display name into a safe single directory segment.

    A name that is already safe is returned unchanged (existing folders keep their path). A name
    that had to change gets a short hash of the original, so ``sw/01`` and ``sw_01`` (or ``..`` and
    ``.``) no longer share a folder and overwrite each other (QA-C-13).
    """
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if cleaned and cleaned == name:
        return cleaned
    return f"{cleaned or 'device'}-{hashlib.sha256(name.encode('utf-8')).hexdigest()[:6]}"


def normalise_platform_name(raw: str) -> str:
    """Normalise NetBox slugs (e.g. ``cisco-nxos``, ``mellanox-onyx``) to driver platform IDs."""
    low = raw.strip().lower()
    if low.startswith("cisco-"):
        return low.removeprefix("cisco-")
    if low in ("mellanox-onyx", "mellanox-mlnxos", "mlnx-os", "nvidia-onyx"):
        return "onyx"
    if low in ("nvidia-cumulus", "cumulus-linux"):
        return "cumulus"
    return low
