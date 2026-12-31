"""Live lab smoke tests for WP-22 T1 (runs only when GAI_LAB=1)."""
from __future__ import annotations

from pathlib import Path

import pytest

from .conftest import LabDevice, connect_lab_device


@pytest.mark.lab
def test_lab_inventory_and_read_only_reachability(
    lab_lock: Path,
    lab_inventory: dict[str, LabDevice],
) -> None:
    assert lab_lock.exists()
    assert {"lab-rtr1", "lab-sw1", "lab-asa1", "lab-asa2", "lab-ftd", "lab-fmc"}.issubset(
        lab_inventory.keys()
    )
    # Verify read-only connectivity to IOS router, IOS L2 switch, and ASAv gateway.
    for name in ("lab-rtr1", "lab-sw1", "lab-asa2"):
        with connect_lab_device(lab_inventory[name]) as conn:
            ver = conn.send_command("show version", read_timeout=20)
            assert ver.strip(), f"Empty show version from {name}"
