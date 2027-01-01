"""Vendor module protocol and boundary data contracts (WP-22 T7).

This module must never import parsers (textfsm, ntc_templates, openpyxl) or device drivers so
lightweight metadata consumers such as ``gai-api`` can inspect ``VendorMeta`` safely.
"""
from __future__ import annotations

import datetime
import re
from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from gai.netchange.items import ChangeItem, ChangeItemKind
from gai.netstate.evidence import compute_sha256, validate_sha256_hex
from gai.netstate.model import NetState
from gai.netstate.vlanset import VlanSet

VendorCapability = Literal[
    "parse",
    "l2_check",
    "switch_plan",
    "route_check",
    "route_plan",
]

VENDOR_CAPABILITIES: tuple[VendorCapability, ...] = (
    "parse",
    "l2_check",
    "switch_plan",
    "route_check",
    "route_plan",
)

_VENDOR_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_MODULE_TARGET_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
)



# AUDIT-T7-7: one device output (show command or running config) is at most 5 MB.
MAX_DEVICE_OUTPUT = 5 * 1024 * 1024

class ShowOutputInput(BaseModel):
    """Single stored show-command output passed into ``VendorModule.parse``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command: str = Field(min_length=1, max_length=256)
    text: str = Field(max_length=MAX_DEVICE_OUTPUT)  # AUDIT-T7-7: the WP's 5 MB per output
    show_output_id: int | None = Field(default=None, ge=1)
    artifact_id: int | None = Field(default=None, ge=1)
    sha256: str | None = None
    collected_at: datetime.datetime | None = None

    @field_validator("collected_at")
    @classmethod
    def _check_tz_aware(cls, value: datetime.datetime | None) -> datetime.datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("collected_at must be timezone-aware (UTC)")
        return value

    @model_validator(mode="after")
    def _populate_or_check_sha(self) -> ShowOutputInput:
        if self.sha256 is None:
            object.__setattr__(self, "sha256", compute_sha256(self.text))
        else:
            validate_sha256_hex(self.sha256)
            if self.sha256 != compute_sha256(self.text):  # AUDIT-T7-7
                raise ValueError("sha256 does not match the show output text")
        return self


class StateInputs(BaseModel):
    """Normalized masked inputs passed to ``VendorModule.parse``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    hostname: str = Field(min_length=1, max_length=128)
    platform: str = Field(min_length=1, max_length=32)
    device_id: int | None = Field(default=None, ge=1)
    running_config: str | None = Field(default=None, max_length=MAX_DEVICE_OUTPUT)  # AUDIT-T7-7
    config_version_id: int | None = Field(default=None, ge=1)
    config_sha256: str | None = None
    config_collected_at: datetime.datetime | None = None
    show_outputs: dict[str, ShowOutputInput] = Field(default_factory=dict)

    @field_validator("config_collected_at")
    @classmethod
    def _check_tz_aware(cls, value: datetime.datetime | None) -> datetime.datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("config_collected_at must be timezone-aware (UTC)")
        return value

    @model_validator(mode="after")
    def _populate_or_check_sha(self) -> StateInputs:
        if self.running_config is not None:
            if self.config_sha256 is None:
                object.__setattr__(self, "config_sha256", compute_sha256(self.running_config))
            else:
                validate_sha256_hex(self.config_sha256)
                if self.config_sha256 != compute_sha256(self.running_config):  # AUDIT-T7-7
                    raise ValueError("config_sha256 does not match the running config")
        elif self.config_sha256 is not None:
            validate_sha256_hex(self.config_sha256)
        return self


class PlannedStep(BaseModel):
    """One ordered change step handed to ``VendorModule.render`` / ``apply_to_model``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    step_no: int = Field(ge=1)
    device: str = Field(min_length=1, max_length=128)
    item: ChangeItem
    action_note: str | None = Field(default=None, max_length=500)
    options: dict[str, bool | int | str] = Field(default_factory=dict)


class DeviceCommands(BaseModel):
    """Commands, exact inverse back-out, checks, and warnings rendered for one step."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    device: str = Field(min_length=1, max_length=128)
    vendor_id: str = Field(min_length=1, max_length=32)
    step_no: int = Field(ge=1)
    commands: list[str] = Field(default_factory=list)
    backout_commands: list[str] = Field(default_factory=list)
    pre_checks: list[str] = Field(default_factory=list)
    post_checks: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SafetyRule(BaseModel):
    """Declarative safety rule enforced by a vendor planner."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=160)
    severity: Literal["block", "warn"]
    overridable: bool = False
    description: str = ""


class VendorMeta(BaseModel):
    """Lightweight vendor capability descriptor (safe to import in ``gai-api``)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    vendor_id: str
    display_name: str = ""
    platforms: frozenset[str] = Field(min_length=1)
    capabilities: frozenset[VendorCapability] = Field(default_factory=frozenset)
    item_kinds: frozenset[ChangeItemKind] = Field(default_factory=frozenset)
    module_target: str | None = None

    @field_validator("vendor_id")
    @classmethod
    def _check_vendor_id(cls, value: str) -> str:
        if not _VENDOR_ID_RE.fullmatch(value):
            raise ValueError(
                f"vendor_id {value!r} must match ^[a-z][a-z0-9_-]{{0,31}}$"
            )
        return value

    @field_validator("platforms")
    @classmethod
    def _check_platforms(cls, value: frozenset[str]) -> frozenset[str]:
        cleaned = frozenset(p.strip().lower() for p in value if p.strip())
        if not cleaned:
            raise ValueError("platforms must contain at least one non-empty platform id")
        return cleaned

    @field_validator("module_target")
    @classmethod
    def _check_module_target(cls, value: str | None) -> str | None:
        if value is not None and not _MODULE_TARGET_RE.fullmatch(value):
            raise ValueError(
                f"module_target {value!r} must have format 'package.module:Symbol'"
            )
        return value

    @model_validator(mode="after")
    def _default_display_name(self) -> VendorMeta:
        if not self.display_name.strip():
            object.__setattr__(self, "display_name", self.vendor_id)
        return self


@runtime_checkable
class VendorModule(Protocol):
    """Contract every ``gai.vendors.<vendor>`` plugin implements."""

    vendor_id: str
    platforms: frozenset[str]
    capabilities: frozenset[VendorCapability]
    item_kinds: frozenset[ChangeItemKind]

    def command_set(self, name: str) -> list[str]: ...

    def parse(self, inputs: StateInputs) -> NetState: ...

    def render(self, step: PlannedStep, state: NetState) -> DeviceCommands: ...

    def apply_to_model(self, step: PlannedStep, state: NetState) -> NetState: ...

    def rules(self) -> list[SafetyRule]: ...

    def reserved_vlans(self, state: NetState) -> VlanSet: ...
