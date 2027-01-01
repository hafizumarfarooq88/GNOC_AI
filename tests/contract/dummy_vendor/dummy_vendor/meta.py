"""Lightweight vendor metadata for dummy_vendor (imports zero parsers)."""
from __future__ import annotations

from gai.vendors.contract import VendorMeta

META = VendorMeta(
    vendor_id="dummy",
    display_name="Dummy Reference Vendor",
    platforms=frozenset({"dummy_os"}),
    capabilities=frozenset({"parse", "l2_check", "switch_plan"}),
    item_kinds=frozenset({"vlan_create", "trunk_vlan_add"}),
    module_target="dummy_vendor.vendor:DummyVendor",
)
