"""Lightweight Cisco IOS / IOS-XE vendor metadata (imports zero parsers, rule G-10)."""
from __future__ import annotations

from gai.vendors.contract import VendorMeta

META = VendorMeta(
    vendor_id="ios",
    display_name="Cisco IOS / IOS-XE",
    platforms=frozenset({"ios", "iosxe"}),
    capabilities=frozenset({"parse", "l2_check", "route_check"}),
    item_kinds=frozenset(),
    module_target="gai.vendors.ios.vendor:IosVendor",
)
