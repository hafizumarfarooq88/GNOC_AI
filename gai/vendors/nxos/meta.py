"""Lightweight Cisco NX-OS vendor metadata (imports zero parsers, rule G-10)."""
from __future__ import annotations

from gai.vendors.contract import VendorMeta

META = VendorMeta(
    vendor_id="nxos",
    display_name="Cisco NX-OS",
    platforms=frozenset({"nxos"}),
    capabilities=frozenset({"parse", "l2_check", "route_check"}),
    item_kinds=frozenset(),
    module_target="gai.vendors.nxos.vendor:NxosVendor",
)
