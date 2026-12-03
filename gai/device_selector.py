"""One device selector for the portal, the API, the backup runner and the schedules.

A selector picks devices by site, platform, role, tag text and name pattern. The portal's
``matchesDeviceSelector`` (web/src/features/backups/utils.ts) applies the same rules, so the live
device count a user sees is the set the worker backs up.

Keys (all optional; an empty selector matches every device):

- ``sites`` / ``platforms`` / ``roles`` / ``tags``: lists of strings, case-insensitive.
  The singular ``site`` / ``platform`` / ``role`` (one string, from ``--select site=..``) are
  accepted and merged into the lists.
- ``name_glob``: ``*`` and ``?`` wildcards, case-insensitive, whole name.
- ``include_unconfigured``: when false (default), devices with backups turned off are left out.

Unknown keys and wrong types raise :class:`SelectorError`, so a typo can never widen a job to
every device. Dependency-free: the API image and the workflow sandbox import it.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from gai.device_names import normalise_platform_name

_LIST_KEYS = {"sites": "site", "platforms": "platform", "roles": "role", "tags": None}
_KNOWN_KEYS = frozenset({*_LIST_KEYS, "site", "platform", "role", "name_glob", "include_unconfigured"})
MAX_SELECTOR_VALUES = 500
MAX_SELECTOR_TEXT = 128


class SelectorError(ValueError):
    """The selector has an unknown key, a wrong type or too many values."""


@dataclass(frozen=True)
class DeviceSelector:
    sites: frozenset[str] = frozenset()
    platforms: frozenset[str] = frozenset()
    roles: frozenset[str] = frozenset()
    tags: tuple[str, ...] = ()
    name_glob: str | None = None
    include_unconfigured: bool = False

    @property
    def is_empty(self) -> bool:
        return not (self.sites or self.platforms or self.roles or self.tags or self.name_glob)

    def matches(
        self,
        *,
        name: str,
        platform: str,
        role: str | None,
        site: str | None,
        backup_enabled: bool | None = True,
    ) -> bool:
        if not self.include_unconfigured and backup_enabled is False:
            return False
        if self.sites and (site or "").strip().lower() not in self.sites:
            return False
        if self.platforms and normalise_platform_name(platform) not in self.platforms:
            return False
        if self.roles and (role or "").strip().lower() not in self.roles:
            return False
        if self.tags:
            hay = f"{name} {role or ''} {site or ''}".lower()
            if not any(t in hay for t in self.tags):
                return False
        return not (self.name_glob and not _glob_match(self.name_glob, name))


def _text(key: str, value: Any) -> str:
    if not isinstance(value, str):
        raise SelectorError(f"selector {key!r} values must be text")
    cleaned = value.strip()
    if len(cleaned) > MAX_SELECTOR_TEXT:
        raise SelectorError(f"selector {key!r} value is longer than {MAX_SELECTOR_TEXT} characters")
    return cleaned


def _values(key: str, value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items: Iterable[Any] = [value]
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        raise SelectorError(f"selector {key!r} must be a list of text values")
    out = [_text(key, v) for v in items]
    if len(out) > MAX_SELECTOR_VALUES:
        raise SelectorError(f"selector {key!r} has more than {MAX_SELECTOR_VALUES} values")
    return [v for v in out if v]


def parse_selector(raw: Mapping[str, Any] | None) -> DeviceSelector:
    """Validate and normalise a selector mapping (see the module docstring)."""
    if raw is None:
        return DeviceSelector()
    if not isinstance(raw, Mapping):
        raise SelectorError("selector must be a JSON object")
    unknown = sorted(str(k) for k in raw if k not in _KNOWN_KEYS)
    if unknown:
        raise SelectorError(
            f"unknown selector key(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(sorted(_KNOWN_KEYS))})"
        )
    lists: dict[str, list[str]] = {}
    for plural, singular in _LIST_KEYS.items():
        vals = _values(plural, raw.get(plural))
        if singular is not None:
            vals += _values(singular, raw.get(singular))
        lists[plural] = vals
    glob_raw = raw.get("name_glob")
    name_glob = _text("name_glob", glob_raw) if glob_raw is not None else None
    inc = raw.get("include_unconfigured", False)
    if not isinstance(inc, bool):
        raise SelectorError("selector 'include_unconfigured' must be true or false")
    return DeviceSelector(
        sites=frozenset(v.lower() for v in lists["sites"]),
        platforms=frozenset(normalise_platform_name(v) for v in lists["platforms"]),
        roles=frozenset(v.lower() for v in lists["roles"]),
        tags=tuple(sorted({v.lower() for v in lists["tags"]})),
        name_glob=name_glob or None,
        include_unconfigured=inc,
    )


def selector_sites(raw: Mapping[str, Any] | None) -> list[str]:
    """The sites a selector names (original spelling, ``site`` and ``sites`` merged)."""
    if not raw:
        return []
    return _values("sites", raw.get("sites")) + _values("site", raw.get("site"))


def _glob_match(pattern: str, value: str) -> bool:
    regex = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern.lower())
    return re.fullmatch(regex, value.lower(), flags=re.DOTALL) is not None
