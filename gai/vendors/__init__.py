"""Vendor plugin discovery and contract validation via ``gai.vendors`` entry points (WP-22 T7)."""
from __future__ import annotations

import importlib
import importlib.metadata as md
import logging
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



logger = logging.getLogger("gai.vendors")

class VendorError(Exception):
    """Base exception for vendor plugin discovery and contract violations."""


class VendorNotFoundError(VendorError, LookupError):
    """Raised when a requested vendor_id or platform has no registered plugin."""


class VendorContractError(VendorError, ValueError):
    """Raised when a vendor plugin violates the ``VendorModule`` / ``VendorMeta`` contract."""


# AUDIT-T7-2: the API and worker images copy the source and never pip-install gai, so package
# entry points do not exist there. GAI's own vendors are listed here as "module:attribute" of their
# VendorMeta (T8-T10 add one line each); installed plug-ins are still found through entry points.
BUILTIN_VENDOR_METAS: tuple[str, ...] = (
    "gai.vendors.ios.meta:META",
    "gai.vendors.nxos.meta:META",
)


class _BuiltinEntry:
    """Entry-point look-alike for a built-in vendor (same ``name``, ``value``, ``load``)."""

    def __init__(self, value: str) -> None:
        self.value = value
        # AUDIT-T9-9: the name is the vendor package ("gai.vendors.nxos.meta:META" -> "nxos"), not
        # "meta", so one broken built-in never hides the others.
        module = value.split(":", 1)[0]
        parts = module.split(".")
        self.name = parts[-2] if parts[-1] == "meta" and len(parts) >= 2 else module
        self.dist = None

    def load(self) -> Any:
        mod_name, attr = self.value.split(":", 1)
        return getattr(importlib.import_module(mod_name), attr)


_BROKEN: dict[str, str] = {}


def broken_vendors() -> dict[str, str]:
    """Plug-ins skipped at the last discovery because they failed to load (name -> reason)."""
    return dict(_BROKEN)


def discover_vendor_entry_points() -> tuple[Any, ...]:
    """Return built-in vendors and registered ``gai.vendors`` entry points in sorted order."""
    eps: list[Any] = [_BuiltinEntry(v) for v in BUILTIN_VENDOR_METAS]
    builtin_values = {e.value for e in eps}
    eps += [ep for ep in md.entry_points(group=VENDOR_ENTRY_POINT_GROUP) if ep.value not in builtin_values]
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
    # AUDIT-T7-4: refuse before importing anything: an entry point names a light metadata module
    # (``<package>.meta:META``). Importing the vendor module itself would load parser libraries
    # inside gai-api (rule G-10).
    module_path, _, attr = str(ep.value).partition(":")
    if attr != "META" and not module_path.endswith(".meta"):
        raise VendorContractError(
            f"Entry point {ep.name!r} ({ep.value!r}) must name a VendorMeta as '<package>.meta:META'"
        )
    loaded = ep.load()
    if isinstance(loaded, VendorMeta):
        return loaded, None
    # AUDIT-T7-4: an entry point must name the light VendorMeta. Naming the full VendorModule would
    # import parser libraries inside gai-api (rule G-10).
    raise VendorContractError(
        f"Entry point {ep.name!r} ({ep.value!r}) must resolve to a VendorMeta (with module_target), "
        "not the vendor module itself"
    )


def list_vendor_metas() -> list[VendorMeta]:
    """Load and validate lightweight ``VendorMeta`` descriptors without importing parsers."""
    metas: dict[str, VendorMeta] = {}
    platform_owners: dict[str, str] = {}
    _BROKEN.clear()
    for ep in discover_vendor_entry_points():
        # AUDIT-T7-3: one plug-in that fails to load is skipped and reported, not fatal for all.
        try:
            meta, _ = _meta_from_entry_point(ep)
        except Exception as exc:  # noqa: BLE001 - any plug-in failure is isolated
            _BROKEN[str(ep.name)] = f"{type(exc).__name__}: {exc}"
            logger.warning("Skipping vendor plug-in %s (%s): %s", ep.name, ep.value, exc)
            continue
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
        if str(ep.name) in _BROKEN:
            continue
        meta, _ = _meta_from_entry_point(ep)
        if meta.vendor_id == norm:
            return _load_module_for_entry(ep)
    raise VendorNotFoundError(f"Unknown vendor_id: {vendor_id!r}")


def get_vendor_for_platform(platform: str) -> VendorModule:
    """Resolve the ``VendorModule`` handling ``platform`` (e.g. ``'ios'``, ``'iosxe'``)."""
    norm = platform.strip().lower()
    list_vendor_metas()
    for ep in discover_vendor_entry_points():
        if str(ep.name) in _BROKEN:
            continue
        meta, _ = _meta_from_entry_point(ep)
        if norm in meta.platforms:
            return _load_module_for_entry(ep)
    raise VendorNotFoundError(f"No vendor registered for platform: {platform!r}")


def list_vendors() -> list[VendorModule]:
    """Load and validate all registered ``VendorModule`` plugins sorted by ``vendor_id``."""
    metas = list_vendor_metas()
    return [get_vendor(meta.vendor_id) for meta in metas]


__all__ = [
    "BUILTIN_VENDOR_METAS",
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
    "broken_vendors",
    "discover_vendor_entry_points",
    "get_vendor",
    "get_vendor_for_platform",
    "get_vendor_meta",
    "list_vendor_metas",
    "list_vendors",
]
