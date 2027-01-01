"""Cisco IOS / IOS-XE vendor package (WP-22 T8).

Keep this ``__init__.py`` free of parser imports (``textfsm``, ``ntc_templates``) so that
importing ``gai.vendors.ios.meta`` inside ``gai-api`` obeys rule G-10.
"""
from __future__ import annotations

from typing import Any

__all__ = ["META", "IosVendor"]


def __getattr__(name: str) -> Any:
    if name == "META":
        from gai.vendors.ios.meta import META

        return META
    if name == "IosVendor":
        from gai.vendors.ios.vendor import IosVendor

        return IosVendor
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
