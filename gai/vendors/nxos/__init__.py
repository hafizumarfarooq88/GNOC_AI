"""Cisco NX-OS vendor package (WP-22 T9).

Keep this ``__init__.py`` free of parser imports (``textfsm``, ``ntc_templates``) so that
importing ``gai.vendors.nxos.meta`` inside ``gai-api`` obeys rule G-10.
"""
from __future__ import annotations

from typing import Any

__all__ = ["META", "NxosVendor"]


def __getattr__(name: str) -> Any:
    if name == "META":
        from gai.vendors.nxos.meta import META

        return META
    if name == "NxosVendor":
        from gai.vendors.nxos.vendor import NxosVendor

        return NxosVendor
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
