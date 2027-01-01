"""Immutable VLAN set algebra and Cisco IOS/NX-OS VLAN list parser."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from pydantic import GetCoreSchemaHandler, GetJsonSchemaHandler
from pydantic.json_schema import JsonSchemaValue
from pydantic_core import core_schema

MIN_VLAN_ID = 1
MAX_VLAN_ID = 4094
_ALL_VLANS: frozenset[int] = frozenset(range(MIN_VLAN_ID, MAX_VLAN_ID + 1))

# Reject all control characters except CR, LF, TAB (used only in continuation lines),
# plus Unicode line separators and non-ASCII spaces.
_FORBIDDEN_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\u00a0\u3000]")
MAX_VLANSET_TEXT = 16384
_ASCII_INT_RE = re.compile(r"^[1-9][0-9]{0,3}$")


def _validate_vlan_int(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"VLAN ID must be an integer, got {type(value).__name__}")
    if value < MIN_VLAN_ID or value > MAX_VLAN_ID:
        raise ValueError(f"VLAN ID {value} is outside valid 802.1Q range {MIN_VLAN_ID}..{MAX_VLAN_ID}")
    return value


def _parse_vlan_token(raw: str) -> int:
    if not _ASCII_INT_RE.fullmatch(raw):
        raise ValueError(f"Invalid VLAN ID {raw!r}: expected ASCII integer in {MIN_VLAN_ID}..{MAX_VLAN_ID}")
    val = int(raw)
    if val < MIN_VLAN_ID or val > MAX_VLAN_ID:
        raise ValueError(f"VLAN ID {val} is outside valid 802.1Q range {MIN_VLAN_ID}..{MAX_VLAN_ID}")
    return val


def _parse_range_list(expr: str) -> frozenset[int]:
    if not expr:
        raise ValueError("VLAN range list cannot be empty")
    if expr.startswith(",") or expr.endswith(",") or ",," in expr:
        raise ValueError(f"Malformed comma in VLAN list {expr!r}")

    vlans: set[int] = set()
    for part in expr.split(","):
        item = part.strip(" \t")
        if not item:
            raise ValueError(f"Empty VLAN token in {expr!r}")
        if "-" in item:
            bounds = item.split("-")
            if len(bounds) != 2:
                raise ValueError(f"Malformed VLAN range {item!r}")
            start = _parse_vlan_token(bounds[0].strip(" \t"))
            end = _parse_vlan_token(bounds[1].strip(" \t"))
            if start > end:
                raise ValueError(f"Reversed VLAN range {item!r}: start {start} > end {end}")
            vlans.update(range(start, end + 1))
        else:
            vlans.add(_parse_vlan_token(item))
    return frozenset(vlans)


class VlanSet:
    """Immutable set of IEEE 802.1Q VLAN IDs (1..4094) with Cisco range parsing & compression."""

    __slots__ = ("_vlans",)

    def __init__(self, vlans: Iterable[int] = ()) -> None:
        validated = frozenset(_validate_vlan_int(v) for v in vlans)
        self._vlans: frozenset[int] = validated

    @classmethod
    def all(cls) -> VlanSet:
        """Return a VlanSet containing all valid VLANs (1..4094)."""
        obj = cls.__new__(cls)
        obj._vlans = _ALL_VLANS
        return obj

    @classmethod
    def none(cls) -> VlanSet:
        """Return an empty VlanSet."""
        return cls(())

    @classmethod
    def from_ids(cls, ids: Iterable[int]) -> VlanSet:
        """Construct a VlanSet from an iterable of integer VLAN IDs."""
        return cls(ids)

    @classmethod
    def parse(cls, text: str) -> VlanSet:
        """Parse a Cisco VLAN expression (`10,20-25`, `all`, `none`, `except ...`, continuations)."""
        if not isinstance(text, str):
            raise ValueError(f"VLAN set expression must be a string, got {type(text).__name__}")
        if _FORBIDDEN_CHAR_RE.search(text):
            raise ValueError("VLAN set contains forbidden control or Unicode separator characters")

        # AUDIT-T4-1: bound the work. Every odd VLAN written out is under 10 000 characters.
        if len(text) > MAX_VLANSET_TEXT:
            raise ValueError(f"VLAN set expression longer than {MAX_VLANSET_TEXT} characters")
        # AUDIT-T4-6: only ASCII space and tab count as spaces; any other space is refused.
        if any(ch.isspace() and ch not in " \t\r\n" for ch in text):
            raise ValueError("VLAN set contains a non-ASCII space character")

        # Join continuation lines in one linear pass: a line break is allowed after a comma,
        # before a comma, or after 'except' / 'all except'.
        lines = [ln.strip(" \t") for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
        lines = [ln for ln in lines if ln]
        if not lines:
            raise ValueError("VLAN set expression cannot be empty")
        norm = lines[0]
        for ln in lines[1:]:
            if norm.endswith(",") or ln.startswith(","):
                norm += ln
            elif norm.lower() in ("except", "all except") or re.fullmatch(r"(?i)all[ \t]+except", norm):
                norm += " " + ln
            else:
                raise ValueError(f"Unexpected line break in VLAN set expression {text!r}")

        low = norm.lower()
        if low == "none":
            return cls.none()
        if low == "all":
            return cls.all()

        if m := re.fullmatch(r"(?:all[ \t]+)?except[ \t]+(.+)", norm, flags=re.IGNORECASE):
            excluded = _parse_range_list(m.group(1).strip(" \t"))
            obj = cls.__new__(cls)
            obj._vlans = _ALL_VLANS - excluded
            return obj

        if re.match(r"^(?:except|add|remove)\b", low):
            raise ValueError(f"Unsupported or incomplete VLAN set expression {text!r}")

        obj = cls.__new__(cls)
        obj._vlans = _parse_range_list(norm)
        return obj

    @property
    def is_empty(self) -> bool:
        return not self._vlans

    @property
    def is_all(self) -> bool:
        return self._vlans == _ALL_VLANS

    def to_list(self) -> list[int]:
        """Return sorted VLAN IDs."""
        return sorted(self._vlans)

    def to_ranges(self) -> list[tuple[int, int]]:
        """Return sorted contiguous `(start, end)` inclusive VLAN ranges."""
        if not self._vlans:
            return []
        ordered = sorted(self._vlans)
        ranges: list[tuple[int, int]] = []
        start = prev = ordered[0]
        for vid in ordered[1:]:
            if vid == prev + 1:
                prev = vid
            else:
                ranges.append((start, prev))
                start = prev = vid
        ranges.append((start, prev))
        return ranges

    def compress(self) -> str:
        """Render as minimal canonical Cisco range string (`'none'` when empty)."""
        if not self._vlans:
            return "none"
        parts = [f"{a}" if a == b else f"{a}-{b}" for a, b in self.to_ranges()]
        return ",".join(parts)

    def __or__(self, other: object) -> VlanSet:
        if not isinstance(other, VlanSet):
            return NotImplemented
        obj = VlanSet.__new__(VlanSet)
        obj._vlans = self._vlans | other._vlans
        return obj

    def __and__(self, other: object) -> VlanSet:
        if not isinstance(other, VlanSet):
            return NotImplemented
        obj = VlanSet.__new__(VlanSet)
        obj._vlans = self._vlans & other._vlans
        return obj

    def __sub__(self, other: object) -> VlanSet:
        if not isinstance(other, VlanSet):
            return NotImplemented
        obj = VlanSet.__new__(VlanSet)
        obj._vlans = self._vlans - other._vlans
        return obj

    def __contains__(self, item: object) -> bool:
        return item in self._vlans

    def __len__(self) -> int:
        return len(self._vlans)

    def __iter__(self) -> Iterator[int]:
        return iter(sorted(self._vlans))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VlanSet):
            return NotImplemented
        return self._vlans == other._vlans

    def __hash__(self) -> int:
        return hash(self._vlans)

    def __repr__(self) -> str:
        return f"VlanSet({self.compress()!r})"

    def __str__(self) -> str:
        return self.compress()

    @classmethod
    def __get_pydantic_core_schema__(
        cls,
        source_type: Any,
        handler: GetCoreSchemaHandler,
    ) -> core_schema.CoreSchema:
        def _validate(value: Any) -> VlanSet:
            if isinstance(value, cls):
                return value
            if isinstance(value, str):
                return cls.parse(value)
            if isinstance(value, (list, tuple, set, frozenset)):
                return cls.from_ids(value)
            raise ValueError(
                f"Expected VlanSet, string, or sequence of VLAN IDs, got {type(value).__name__}"
            )

        return core_schema.no_info_plain_validator_function(
            _validate,
            serialization=core_schema.plain_serializer_function_ser_schema(
                lambda v: v.compress(),
                info_arg=False,
                when_used="json",
                return_schema=core_schema.str_schema(),
            ),
        )

    @classmethod
    def __get_pydantic_json_schema__(
        cls,
        _core_schema: core_schema.CoreSchema,
        _handler: GetJsonSchemaHandler,
    ) -> JsonSchemaValue:
        return {
            "type": "string",
            "title": "VlanSet",
            "description": (
                "Cisco VLAN list or range expression (e.g. '10,20-25', 'all', 'none', 'except 1')"
            ),
            "examples": ["10,20-25", "all", "none"],
        }
