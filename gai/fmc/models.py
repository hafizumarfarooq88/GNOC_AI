"""Pydantic models representing FMC configuration and system entities."""

import re
from typing import Any, Literal

from pydantic import BaseModel, Field


class FmcVersion(BaseModel):
    """FMC server version and system build information."""

    major: str
    minor: str
    patch: str | None = None
    build: str | None = None
    vdb: str | None = None
    sru: str | None = None
    server_version: str

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> "FmcVersion":
        """Parse raw response from /api/fmc_platform/v1/info/serverversion."""
        item: dict[str, Any] = {}
        if isinstance(data.get("items"), list) and data["items"]:
            item = data["items"][0]
        elif "serverVersion" in data:
            item = data

        raw_ver = str(item.get("serverVersion", "Unknown"))
        major = item.get("major")
        minor = item.get("minor")
        patch = item.get("patch")
        build = item.get("build")
        vdb = item.get("vdb")
        sru = item.get("sru")

        if not major or not minor:
            # Match formats like "6.6.4 (build 66)" or "7.0.5"
            match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", raw_ver)
            if match:
                major = major or match.group(1)
                minor = minor or match.group(2)
                patch = patch or match.group(3)
            build_match = re.search(r"build\s*(\d+)", raw_ver, re.IGNORECASE)
            if build_match:
                build = build or build_match.group(1)

        return cls(
            major=str(major or "0"),
            minor=str(minor or "0"),
            patch=str(patch) if patch is not None else None,
            build=str(build) if build is not None else None,
            vdb=str(vdb) if vdb is not None else None,
            sru=str(sru) if sru is not None else None,
            server_version=raw_ver,
        )


class PolicyRefs(BaseModel):
    """UUID and name references for policies assigned to a device."""

    access_policy_uuid: str | None = None
    access_policy_name: str | None = None
    nat_policy_uuid: str | None = None
    nat_policy_name: str | None = None
    prefilter_policy_uuid: str | None = None
    prefilter_policy_name: str | None = None


class FmcDevice(BaseModel):
    """Managed FTD or Classic device record."""

    id: str
    name: str
    host_name: str | None = None
    sw_version: str | None = None
    model: str | None = None
    model_id: str | None = None
    model_type: str | None = None
    model_number: str | None = None
    health_status: str | None = None
    license_caps: list[str] = Field(default_factory=list)
    is_ha: bool = False
    ha_mode: Literal["standalone", "ha_pair"] = "standalone"
    policy_refs: PolicyRefs | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class HaPair(BaseModel):
    """High Availability FTD device pair."""

    id: str
    name: str
    primary_id: str | None = None
    secondary_id: str | None = None
    primary_name: str | None = None
    secondary_name: str | None = None
    primary_status: str | None = None
    secondary_status: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class FmcInterface(BaseModel):
    """Physical or logical interface on a device."""

    id: str
    name: str
    interface_type: str | None = None
    enabled: bool = True
    security_zone_id: str | None = None
    security_zone_name: str | None = None
    ipv4_address: str | None = None
    ipv4_mask: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class SecurityZone(BaseModel):
    """Security zone entity."""

    id: str
    name: str
    interface_mode: str | None = None
    interfaces: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class LicenseInfo(BaseModel):
    """Smart license and feature capability information."""

    smart_status: str | None = None
    registration_status: str | None = None
    virtual_account: str | None = None
    capabilities: list[str] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)
