"""Vendor plugin discovery and contract validation via ``gai.vendors`` entry points (WP-22 T7)."""
from __future__ import annotations

import importlib
import importlib.metadata as md
from typing import Any

from gai.vendors.contract import (
    DeviceCommands,
    PlannedStep,
    SafetyRule,
    ShowOutputInput,
    StateInputs,
    VendorCapability,
    VendorMeta,
    VendorModule,
)

VENDOR_ENTRY_POINT_GROUP = "gai.vendors"


class VendorError(Exception):
    """Base exception for vendor plugin discovery and contract violations."""


class VendorNotFoundError(VendorError, LookupError):
    """Raised when a requested vendor_id or platform has no registered plugin."""


class VendorContractError(VendorError, ValueError):
    """Raised when a vendor plugin violates the ``VendorModule`` / ``VendorMeta`` contract."""


def discover_vendor_entry_points() -> tuple[md.EntryPoint, ...]:
    """Return registered ``gai.vendors`` entry points in deterministic sorted order."""
    eps = md.entry_points(group=VENDOR_ENTRY_POINT_GROUP)
    # Deduplicate identical distribution+entry-point entries when sys.path overlaps.
    seen: set[tuple[str | None, str, str]] = set()
    unique: list[md.EntryPoint] = []
    for ep in sorted(eps, key=lambda item: (item.name, item.value)):
        dist_name = ep.dist.name if ep.dist is not None else None
        key = (dist_name, ep.name, ep.value)
        if key not in seen:
            seen.add(key)
            unique.append(ep)
    return tuple(unique)


def _meta_from_entry_point(ep: md.EntryPoint) -> tuple[VendorMeta, Any | None]:
    loaded = ep.load()
    if isinstance(loaded, VendorMeta):
        return loaded, None
    if isinstance(loaded, VendorModule):
        meta = VendorMeta(
            vendor_id=loaded.vendor_id,
            platforms=loaded.platforms,
            capabilities=loaded.capabilities,
            item_kinds=loaded.item_kinds,
        )
        return meta, loaded
    raise VendorContractError(
        f"Entry point {ep.name!r} ({ep.value!r}) must resolve to VendorMeta or VendorModule"
    )


def list_vendor_metas() -> list[VendorMeta]:
    """Load and validate lightweight ``VendorMeta`` descriptors without importing parsers."""
    metas: dict[str, VendorMeta] = {}
    platform_owners: dict[str, str] = {}
    for ep in discover_vendor_entry_points():
        meta, _ = _meta_from_entry_point(ep)
        if meta.vendor_id in metas:
            raise VendorContractError(
                f"Duplicate vendor_id {meta.vendor_id!r} registered in {VENDOR_ENTRY_POINT_GROUP}"
            )
        for plat in meta.platforms:
            if plat in platform_owners:
                raise VendorContractError(
                    f"Platform {plat!r} claimed by both {platform_owners[plat]!r} and {meta.vendor_id!r}"
                )
            platform_owners[plat] = meta.vendor_id
        metas[meta.vendor_id] = meta
    return [metas[vid] for vid in sorted(metas)]


def get_vendor_meta(vendor_id: str) -> VendorMeta:
    """Return the ``VendorMeta`` for ``vendor_id``, or raise ``VendorNotFoundError``."""
    norm = vendor_id.strip().lower()
    for meta in list_vendor_metas():
        if meta.vendor_id == norm:
            return meta
    raise VendorNotFoundError(f"Unknown vendor_id: {vendor_id!r}")


def _validate_vendor_consistency(meta: VendorMeta, module: Any) -> VendorModule:
    if not isinstance(module, VendorModule):
        raise VendorContractError(
            f"Vendor {meta.vendor_id!r} does not satisfy the VendorModule protocol"
        )
    if module.vendor_id != meta.vendor_id:
        raise VendorContractError(
            f"Vendor {meta.vendor_id!r} module reports mismatched vendor_id {module.vendor_id!r}"
        )
    if frozenset(p.strip().lower() for p in module.platforms) != meta.platforms:
        raise VendorContractError(
            f"Vendor {meta.vendor_id!r} module platforms differ from its VendorMeta"
        )
    if frozenset(module.capabilities) != meta.capabilities:
        raise VendorContractError(
            f"Vendor {meta.vendor_id!r} module capabilities differ from its VendorMeta"
        )
    if frozenset(module.item_kinds) != meta.item_kinds:
        raise VendorContractError(
            f"Vendor {meta.vendor_id!r} module item_kinds differ from its VendorMeta"
        )
    return module


def _load_module_for_entry(ep: md.EntryPoint) -> VendorModule:
    meta, already_loaded = _meta_from_entry_point(ep)
    if already_loaded is not None:
        return _validate_vendor_consistency(meta, already_loaded)
    if not meta.module_target:
        raise VendorContractError(
            f"VendorMeta for {meta.vendor_id!r} must specify module_target to load VendorModule"
        )
    mod_name, attr_name = meta.module_target.split(":", 1)
    mod = importlib.import_module(mod_name)
    target = getattr(mod, attr_name)
    instance = target() if callable(target) else target
    return _validate_vendor_consistency(meta, instance)


def get_vendor(vendor_id: str) -> VendorModule:
    """Resolve and validate the full ``VendorModule`` for ``vendor_id``."""
    norm = vendor_id.strip().lower()
    # Ensure global uniqueness & consistency checks run first.
    list_vendor_metas()
    for ep in discover_vendor_entry_points():
        meta, _ = _meta_from_entry_point(ep)
        if meta.vendor_id == norm:
            return _load_module_for_entry(ep)
    raise VendorNotFoundError(f"Unknown vendor_id: {vendor_id!r}")


def get_vendor_for_platform(platform: str) -> VendorModule:
    """Resolve the ``VendorModule`` handling ``platform`` (e.g. ``'ios'``, ``'iosxe'``)."""
    norm = platform.strip().lower()
    list_vendor_metas()
    for ep in discover_vendor_entry_points():
        meta, _ = _meta_from_entry_point(ep)
        if norm in meta.platforms:
            return _load_module_for_entry(ep)
    raise VendorNotFoundError(f"No vendor registered for platform: {platform!r}")


def list_vendors() -> list[VendorModule]:
    """Load and validate all registered ``VendorModule`` plugins sorted by ``vendor_id``."""
    metas = list_vendor_metas()
    return [get_vendor(meta.vendor_id) for meta in metas]


__all__ = [
    "VENDOR_ENTRY_POINT_GROUP",
    "DeviceCommands",
    "PlannedStep",
    "SafetyRule",
    "ShowOutputInput",
    "StateInputs",
    "VendorCapability",
    "VendorContractError",
    "VendorError",
    "VendorMeta",
    "VendorModule",
    "VendorNotFoundError",
    "discover_vendor_entry_points",
    "get_vendor",
    "get_vendor_for_platform",
    "get_vendor_meta",
    "list_vendor_metas",
    "list_vendors",
]
