"""The devices GAI logs in to: where each one is, what it runs and which credentials it uses.

The inventory is a TOML file kept outside git (it holds real management addresses), by default
``~/.config/gai/devices.toml`` or the file named by ``GAI_DEVICES``. One ``[[device]]`` block per
device; ``deploy/devices.example.toml`` shows the format. Adding a device is adding a block: the
next NetBox sync logs in to it, and FCRs whose addresses NetBox places on it are run there.

``output/inventory/devices.json`` (written by ``netbox-devices-sync.py``) records the name each
device reported (its hostname), which is how a device NetBox names is matched to its login.

WP-20 T2 extends this module to build the merged NetBox + ``devices.toml`` device inventory across
switches, routers, and firewalls without storing secrets.
"""
from __future__ import annotations

import datetime
import json
import os
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

import psycopg
from pydantic import BaseModel, Field, ValidationError

from gai.config import get_settings
from gai.db import audit
from gai.db import connect as db_connect
from gai.netbox_readonly import NetBoxError, ReadOnlyNetBoxClient
from gai.secrets import SecretError, validate_ref
from gai.secrets import get as get_credential

DEFAULT_PATH = Path("~/.config/gai/devices.toml")
STATE = Path("output/inventory/devices.json")

# Platforms GAI has ASA FCR scripts for. Others can be listed (NetBox may place an FCR on them) and
# are reported for an engineer.
SUPPORTED = {"cisco-asa"}
PLATFORMS = {
    "cisco-asa": "Cisco ASA",
    "cisco-ftd": "Cisco FTD",
    "cisco-fmc": "Cisco FMC (manager)",
    "cisco-ios": "Cisco IOS",
    "cisco-iosxe": "Cisco IOS-XE",
    "cisco-nxos": "Cisco Nexus (NX-OS)",
    "mellanox-onyx": "Mellanox / NVIDIA Onyx (MLNX-OS)",
    "nvidia-cumulus": "NVIDIA Cumulus Linux",
}

# Exact NetBox platform slug -> gai.devices.platform mapping.
NETBOX_PLATFORM_SLUGS: dict[str, str] = {
    "cisco-ios": "ios",
    "cisco-iosxe": "iosxe",
    "cisco-nxos": "nxos",
    "cisco-asa": "asa",
    "cisco-ftd": "ftd",
    "mellanox-onyx": "onyx",
    "nvidia-cumulus": "cumulus",
}
NETBOX_MANAGER_SLUGS: frozenset[str] = frozenset({"cisco-fmc"})
VALID_DEVICE_ROLES: frozenset[str] = frozenset(
    {"perimeter", "internal", "vpn", "switch", "router", "other"}
)
DEFAULT_ROLE_RULES: tuple[tuple[str, str], ...] = (
    ("switch", "switch"),
    ("router", "router"),
    ("firewall", "perimeter"),
)
MISSING_NETBOX_REASON = "missing_from_netbox: removed or inactive in NetBox"


class InventoryError(Exception):
    pass


class Device(BaseModel):
    host: str  # management address or DNS name
    platform: str = "cisco-asa"
    site: str  # NetBox site (data centre), e.g. "Ashburn DC"
    cred_ref: str  # credential reference of the SSH user (GAI_CRED_<REF>_USERNAME / _PASSWORD)
    enable_ref: str | None = None
    port: int = 22
    # "telnet" only for IOS / IOS-XE lab devices without SSH (QA-D-1); needs GAI_ALLOW_TELNET=1.
    transport: Literal["ssh", "telnet"] = "ssh"
    replay: str | None = None  # recorded outputs instead of SSH (tests and offline demos)
    name: str | None = None  # the hostname it reports; filled from the sync state when known
    role: str | None = None  # optional explicit gai.devices.role override
    backup: bool = True

    @property
    def supported(self) -> bool:
        return self.platform in SUPPORTED

    def login_args(self) -> list[str]:
        """Connection options for the ASA scripts."""
        args = ["--host", self.host, "--port", str(self.port)]
        if self.replay:
            return [*args, "--replay", self.replay]
        args += ["--cred-ref", self.cred_ref]
        return [*args, "--enable-ref", self.enable_ref] if self.enable_ref else args


class Inventory(BaseModel):
    devices: list[Device] = Field(default_factory=list)
    netbox_url: str | None = None
    token_ref: str = "netbox"  # noqa: S105 - the name of a credential, not a secret
    role_map: dict[str, str] = Field(default_factory=dict)

    def by_name(self, name: str) -> Device | None:
        low = name.lower()
        return next(
            (d for d in self.devices if (d.name or "").lower() == low or d.host.lower() == low),
            None,
        )


def path(given: str | None = None) -> Path:
    return Path(given or os.environ.get("GAI_DEVICES") or DEFAULT_PATH).expanduser()


def _parse_inventory_file(p: Path, state: Path, *, allow_empty: bool) -> Inventory:
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise InventoryError(f"{p} is not valid TOML: {exc}") from None
    netbox = data.get("netbox") or {}
    raw_role_map = data.get("role_map") or netbox.get("role_map") or {}
    if not isinstance(raw_role_map, dict):
        raise InventoryError(f"{p}: [role_map] must be a table")
    cleaned_role_map = {str(k): str(v) for k, v in raw_role_map.items()}
    try:
        inv = Inventory(
            devices=[Device.model_validate(d) for d in data.get("device") or []],
            netbox_url=netbox.get("url"),
            token_ref=netbox.get("token_ref", "netbox"),
            role_map=cleaned_role_map,
        )
    except ValidationError as exc:
        first = exc.errors()[0]
        raise InventoryError(f"{p}: device {first['loc']}: {first['msg']}") from None
    if not allow_empty and not inv.devices:
        raise InventoryError(f"{p} lists no [[device]]")
    names = read_state(state)
    for d in inv.devices:
        d.name = d.name or (names.get(d.host) or {}).get("name")
    return inv


def load(given: str | None = None, state: Path = STATE, *, allow_empty: bool = False) -> Inventory:
    """The inventory, with each device's reported name from the last sync.

    ``allow_empty`` accepts a file that lists no ``[[device]]`` yet (a fresh install).
    """
    p = path(given)
    if not p.exists():
        raise InventoryError(
            f"{p} does not exist: copy deploy/devices.example.toml there and list your devices"
        )
    return _parse_inventory_file(p, state, allow_empty=allow_empty)


def load_optional(given: str | None = None, state: Path = STATE) -> Inventory | None:
    """Load devices.toml if present; fail only if an explicit ``given`` path is missing."""
    p = path(given)
    if not p.exists():
        if given is not None:
            raise InventoryError(f"{p} does not exist")
        return None
    return _parse_inventory_file(p, state, allow_empty=True)


def read_state(state: Path = STATE) -> dict[str, dict[str, str]]:
    """host -> what the last sync learned (name, model, synced_at, status)."""
    try:
        data = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(entries: dict[str, dict[str, str]], state: Path = STATE) -> None:
    state.parent.mkdir(parents=True, exist_ok=True)
    merged = {**read_state(state), **entries}
    state.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")


# ----------------------------------------------------------------------------
# WP-20 T2: NetBox device inventory export, role mapping, merge, and DB apply
# ----------------------------------------------------------------------------


class ExportedDevice(BaseModel):
    """Normalized network device record exported from NetBox and/or devices.toml."""

    name: str
    platform: str
    netbox_platform_slug: str | None = None
    role: str
    netbox_role: str | None = None
    role_mapping: str
    site: str | None = None
    mgmt_host: str | None = None
    port: int = 22
    transport: Literal["ssh", "telnet"] = "ssh"
    cred_ref: str | None = None
    enable_ref: str | None = None
    netbox_id: int | None = None
    backup_enabled: bool = True
    configured_for_backup: bool = True
    not_configured_reason: str | None = None
    driver_supported: bool = True
    replay: str | None = None
    source: Literal["netbox", "devices.toml", "devices.toml+netbox"] = "netbox"


class ExportedManager(BaseModel):
    """Normalized manager (FMC) record exported from NetBox (stored in gai.managers)."""

    name: str
    kind: Literal["fmc"] = "fmc"
    netbox_platform_slug: str = "cisco-fmc"
    host: str | None = None
    port: int = 443
    site: str | None = None
    cred_ref: str | None = None
    netbox_id: int | None = None
    backup_enabled: bool = True
    configured_for_backup: bool = True
    not_configured_reason: str | None = None
    source: Literal["netbox", "devices.toml", "devices.toml+netbox"] = "netbox"


class SkippedNetBoxDevice(BaseModel):
    """NetBox device skipped because it is inactive or uses an unsupported NetBox platform slug."""

    netbox_id: int | None = None
    name: str
    status: str | None = None
    platform_slug: str | None = None
    reason: str


class InventoryExportSummary(BaseModel):
    """Summary counts for one merged NetBox + devices.toml inventory export."""

    total_devices: int = 0
    configured_for_backup: int = 0
    not_configured_for_backup: int = 0
    managers: int = 0
    skipped: int = 0
    by_platform: dict[str, int] = Field(default_factory=dict)


class InventoryExport(BaseModel):
    """Full WP-20 T2 inventory export payload (never holds resolved credentials)."""

    exported_at: datetime.datetime
    netbox_url: str | None = None
    role_map_overrides: dict[str, str] = Field(default_factory=dict)
    devices: list[ExportedDevice] = Field(default_factory=list)
    managers: list[ExportedManager] = Field(default_factory=list)
    skipped: list[SkippedNetBoxDevice] = Field(default_factory=list)
    summary: InventoryExportSummary = Field(default_factory=InventoryExportSummary)


class InventoryApplyReport(BaseModel):
    """Result summary of upserting an InventoryExport into PostgreSQL."""

    managers_upserted: int = 0
    devices_upserted: int = 0
    devices_disabled: int = 0
    failed_devices: list[str] = Field(default_factory=list)
    mark_missing_skipped: str | None = None
    mark_missing_refused: str | None = None


def _validate_target_role(role: str, source: str) -> str:
    clean = role.strip().lower()
    if clean not in VALID_DEVICE_ROLES:
        valid = ", ".join(sorted(VALID_DEVICE_ROLES))
        raise InventoryError(f"Invalid role {role!r} in {source}; expected one of: {valid}")
    return clean


def load_role_map(
    toml_role_map: Mapping[str, str] | None = None,
    env_raw: str | None = None,
) -> dict[str, str]:
    """Load editable NetBox role overrides from devices.toml [role_map] and GAI_NETBOX_ROLE_MAP."""
    merged: dict[str, str] = {}
    if toml_role_map:
        for k, v in toml_role_map.items():
            key = k.strip().lower()
            if not key:
                raise InventoryError("Empty key in devices.toml [role_map]")
            merged[key] = _validate_target_role(v, "devices.toml [role_map]")

    raw = os.environ.get("GAI_NETBOX_ROLE_MAP", "") if env_raw is None else env_raw
    raw = raw.strip()
    if raw:
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
            except ValueError as exc:
                raise InventoryError(f"GAI_NETBOX_ROLE_MAP is not valid JSON: {exc}") from None
            if not isinstance(parsed, dict):
                raise InventoryError("GAI_NETBOX_ROLE_MAP JSON must be an object mapping role->target")
            for k, v in parsed.items():
                key = str(k).strip().lower()
                if not key:
                    raise InventoryError("Empty key in GAI_NETBOX_ROLE_MAP")
                merged[key] = _validate_target_role(str(v), "GAI_NETBOX_ROLE_MAP")
        else:
            for item in raw.replace(";", ",").split(","):
                item = item.strip()
                if not item:
                    continue
                if "=" not in item:
                    raise InventoryError(
                        f"Malformed GAI_NETBOX_ROLE_MAP entry {item!r}: expected 'netbox_role=gai_role'"
                    )
                k, v = item.split("=", 1)
                key = k.strip().lower()
                if not key:
                    raise InventoryError(f"Empty key in GAI_NETBOX_ROLE_MAP entry {item!r}")
                merged[key] = _validate_target_role(v, "GAI_NETBOX_ROLE_MAP")
    return merged


def map_netbox_role(
    role_name: str | None,
    role_slug: str | None = None,
    *,
    overrides: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Map a NetBox device role to a GAI role and return ``(gai_role, mapping_explanation)``."""
    name_clean = (role_name or "").strip()
    slug_clean = (role_slug or "").strip()
    name_low = name_clean.lower()
    slug_low = slug_clean.lower()

    if overrides:
        if slug_low and slug_low in overrides:
            target = _validate_target_role(overrides[slug_low], "role_map")
            return target, f"override:slug={slug_clean}->{target}"
        if name_low and name_low in overrides:
            target = _validate_target_role(overrides[name_low], "role_map")
            return target, f"override:name={name_clean}->{target}"

    label = name_clean or slug_clean
    for needle, target in DEFAULT_ROLE_RULES:
        if needle in name_low or needle in slug_low:
            return target, f"rule:contains('{needle}'):{label}->{target}"

    return "other", f"default:{label or '<none>'}->other"


def connect_netbox_readonly(url: str | None = None, token_ref: str | None = None) -> ReadOnlyNetBoxClient:
    """Create a strictly read-only NetBox REST client using ``gai.secrets.get(token_ref)``."""
    resolved_url = (url or os.environ.get("NETBOX_URL") or "").strip()
    if not resolved_url:
        raise NetBoxError("Give --netbox-url, set NETBOX_URL, or configure [netbox] url in devices.toml")
    token = get_credential(token_ref or "netbox").password
    return ReadOnlyNetBoxClient(resolved_url, token, verify=get_settings().gai_verify_tls)


def _nested_str(obj: Mapping[str, Any], key: str, attr: str) -> str | None:
    val = obj.get(key)
    if isinstance(val, Mapping):
        raw = val.get(attr)
        return str(raw).strip() if raw is not None and str(raw).strip() else None
    return None


def _parse_bool_cf(raw: Any, *, default: bool = True) -> bool:
    if raw is None or raw == "":
        return default
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("false", "0", "no", "off"):
            return False
        if low in ("true", "1", "yes", "on"):
            return True
    return bool(raw)


def _parse_port_cf(raw: Any, *, default: int) -> tuple[int, str | None]:
    if raw is None or raw == "":
        return default, None
    if isinstance(raw, bool):
        return default, f"invalid_port: {raw!r} is not an integer port"
    try:
        port = int(raw)
    except (TypeError, ValueError):
        return default, "invalid_port: gai_port must be an integer between 1 and 65535"
    if not (1 <= port <= 65535):
        return default, f"invalid_port: gai_port {port} must be between 1 and 65535"
    return port, None


def _validate_optional_ref(raw: Any, field_name: str) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    text = str(raw).strip()
    if not text:
        return None, None
    try:
        return validate_ref(text), None
    except SecretError:
        short_field = field_name.removeprefix("gai_")
        return (
            None,
            f"invalid_{short_field}: {field_name} must use lowercase letters, digits, '-' and '_'",
        )


def _extract_mgmt_host(nb_dev: Mapping[str, Any], cf: Mapping[str, Any]) -> str | None:
    custom_host = cf.get("gai_mgmt_host")
    if isinstance(custom_host, str) and custom_host.strip():
        return custom_host.strip()
    for key in ("primary_ip4", "primary_ip"):
        ip_obj = nb_dev.get(key)
        if isinstance(ip_obj, Mapping) and ip_obj.get("address"):
            addr = str(ip_obj["address"]).strip()
            host = addr.split("/", 1)[0].strip()
            if host:
                return host
    return None


def _evaluate_backup_config(
    *,
    mgmt_host: str | None,
    cred_ref: str | None,
    cred_err: str | None,
    enable_err: str | None,
    port_err: str | None,
    gai_backup: bool,
    has_replay: bool = False,
) -> tuple[bool, str | None]:
    reasons: list[str] = []
    if not gai_backup:
        reasons.append("backup_disabled: gai_backup is false in NetBox")
    if not mgmt_host:
        reasons.append("missing_mgmt_host: no primary IPv4 and no gai_mgmt_host in NetBox")
    if cred_err:
        reasons.append(cred_err)
    elif not cred_ref and not has_replay:
        reasons.append("missing_cred_ref: gai_cred_ref is not set in NetBox")
    if enable_err:
        reasons.append(enable_err)
    if port_err:
        reasons.append(port_err)
    if reasons:
        return False, "; ".join(reasons)
    return True, None


def _toml_platform_to_gai(raw_platform: str) -> tuple[str, str | None]:
    low = raw_platform.strip().lower()
    if low in NETBOX_PLATFORM_SLUGS:
        return NETBOX_PLATFORM_SLUGS[low], low
    if low in NETBOX_PLATFORM_SLUGS.values():
        slug = next((k for k, v in NETBOX_PLATFORM_SLUGS.items() if v == low), None)
        return low, slug
    raise InventoryError(f"Unsupported platform {raw_platform!r} in devices.toml")


def _find_matching_device(
    devices: list[ExportedDevice], toml_dev: Device
) -> ExportedDevice | None:
    host_low = toml_dev.host.strip().lower()
    name_low = (toml_dev.name or "").strip().lower()
    for d in devices:
        if d.mgmt_host and d.mgmt_host.lower() == host_low:
            return d
        if name_low and d.name.lower() == name_low:
            return d
        if d.name.lower() == host_low:
            return d
    return None


def export_netbox_inventory(
    nb: ReadOnlyNetBoxClient | None,
    *,
    inventory_path: str | None = None,
    role_map: Mapping[str, str] | None = None,
    device_filter: Sequence[str] | None = None,
) -> InventoryExport:
    """Fetch active NetBox devices (all pages), merge devices.toml overrides, and classify readiness."""
    inv = load_optional(inventory_path)
    overrides = load_role_map(toml_role_map=inv.role_map if inv else None)
    if role_map:
        for k, v in role_map.items():
            key = k.strip().lower()
            if not key:
                raise InventoryError("Empty key in role_map")
            overrides[key] = _validate_target_role(v, "role_map")

    devices: list[ExportedDevice] = []
    managers: list[ExportedManager] = []
    skipped: list[SkippedNetBoxDevice] = []

    if nb is not None:
        raw_devices = nb.list("dcim/devices/", status="active")
        for raw in raw_devices:
            nb_id = raw.get("id")
            name = str(raw.get("name") or f"netbox-{nb_id}").strip()
            status_val = _nested_str(raw, "status", "value") or (
                str(raw.get("status")).strip() if raw.get("status") else None
            )
            slug = _nested_str(raw, "platform", "slug")
            if status_val != "active":
                skipped.append(
                    SkippedNetBoxDevice(
                        netbox_id=int(nb_id) if isinstance(nb_id, int) else None,
                        name=name,
                        status=status_val,
                        platform_slug=slug,
                        reason=f"inactive status: {status_val or '<none>'}",
                    )
                )
                continue

            raw_cf = raw.get("custom_fields")
            cf: Mapping[str, Any] = raw_cf if isinstance(raw_cf, Mapping) else {}
            site_name = _nested_str(raw, "site", "name")
            mgmt_host = _extract_mgmt_host(raw, cf)
            cred_ref, cred_err = _validate_optional_ref(cf.get("gai_cred_ref"), "gai_cred_ref")
            enable_ref, enable_err = _validate_optional_ref(cf.get("gai_enable_ref"), "gai_enable_ref")
            transport = str(cf.get("gai_transport") or "ssh").strip().lower()
            if transport not in ("ssh", "telnet"):
                transport = "ssh"
            gai_backup = _parse_bool_cf(cf.get("gai_backup"), default=True)

            if slug in NETBOX_MANAGER_SLUGS:
                port, port_err = _parse_port_cf(cf.get("gai_port"), default=443)
                configured, reason = _evaluate_backup_config(
                    mgmt_host=mgmt_host,
                    cred_ref=cred_ref,
                    cred_err=cred_err,
                    enable_err=enable_err,
                    port_err=port_err,
                    gai_backup=gai_backup,
                )
                managers.append(
                    ExportedManager(
                        name=name,
                        kind="fmc",
                        netbox_platform_slug=slug,
                        host=mgmt_host,
                        port=port,
                        site=site_name,
                        cred_ref=cred_ref,
                        netbox_id=int(nb_id) if isinstance(nb_id, int) else None,
                        backup_enabled=configured,
                        configured_for_backup=configured,
                        not_configured_reason=reason,
                        source="netbox",
                    )
                )
                continue

            if not slug or slug not in NETBOX_PLATFORM_SLUGS:
                skipped.append(
                    SkippedNetBoxDevice(
                        netbox_id=int(nb_id) if isinstance(nb_id, int) else None,
                        name=name,
                        status=status_val,
                        platform_slug=slug,
                        reason=f"unsupported NetBox platform slug: {slug or '<none>'}",
                    )
                )
                continue

            platform = NETBOX_PLATFORM_SLUGS[slug]
            role_name = _nested_str(raw, "role", "name")
            role_slug = _nested_str(raw, "role", "slug")
            mapped_role, mapping_used = map_netbox_role(role_name, role_slug, overrides=overrides)
            port, port_err = _parse_port_cf(cf.get("gai_port"), default=22)
            configured, reason = _evaluate_backup_config(
                mgmt_host=mgmt_host,
                cred_ref=cred_ref,
                cred_err=cred_err,
                enable_err=enable_err,
                port_err=port_err,
                gai_backup=gai_backup,
            )
            devices.append(
                ExportedDevice(
                    name=name,
                    platform=platform,
                    netbox_platform_slug=slug,
                    role=mapped_role,
                    netbox_role=role_name or role_slug,
                    role_mapping=mapping_used,
                    site=site_name,
                    mgmt_host=mgmt_host,
                    port=port,
                    transport="telnet" if transport == "telnet" and platform in ("ios", "iosxe") else "ssh",
                    cred_ref=cred_ref,
                    enable_ref=enable_ref,
                    netbox_id=int(nb_id) if isinstance(nb_id, int) else None,
                    backup_enabled=configured,
                    configured_for_backup=configured,
                    not_configured_reason=reason,
                    driver_supported=(platform != "cumulus"),
                    source="netbox",
                )
            )

    if inv is not None:
        for td in inv.devices:
            platform, slug = _toml_platform_to_gai(td.platform)
            cred_ref, cred_err = _validate_optional_ref(td.cred_ref, "gai_cred_ref")
            enable_ref, enable_err = _validate_optional_ref(td.enable_ref, "gai_enable_ref")
            port, port_err = _parse_port_cf(td.port, default=22)
            matched = _find_matching_device(devices, td)

            if td.role:
                role = _validate_target_role(td.role, "devices.toml [[device]].role")
                role_mapping = f"devices.toml:explicit->{role}"
                netbox_role = matched.netbox_role if matched else td.role
            elif matched is not None:
                role = matched.role
                role_mapping = matched.role_mapping
                netbox_role = matched.netbox_role
            else:
                role, role_mapping = map_netbox_role(
                    "firewall" if platform in ("asa", "ftd") else None,
                    overrides=overrides,
                )
                netbox_role = None

            configured, reason = _evaluate_backup_config(
                mgmt_host=td.host.strip() or None,
                cred_ref=cred_ref,
                cred_err=cred_err,
                enable_err=enable_err,
                port_err=port_err,
                gai_backup=td.backup,
                has_replay=bool(td.replay),
            )

            if matched is not None:
                matched.name = td.name or matched.name
                matched.platform = platform
                matched.netbox_platform_slug = slug or matched.netbox_platform_slug
                matched.role = role
                matched.netbox_role = netbox_role
                matched.role_mapping = role_mapping
                matched.site = td.site
                matched.mgmt_host = td.host.strip()
                matched.port = port
                matched.cred_ref = cred_ref
                matched.enable_ref = enable_ref
                matched.backup_enabled = configured
                matched.configured_for_backup = configured
                matched.not_configured_reason = reason
                matched.driver_supported = platform != "cumulus"
                matched.replay = td.replay
                matched.source = "devices.toml+netbox"
            else:
                devices.append(
                    ExportedDevice(
                        name=td.name or td.host.strip(),
                        platform=platform,
                        netbox_platform_slug=slug,
                        role=role,
                        netbox_role=netbox_role,
                        role_mapping=role_mapping,
                        site=td.site,
                        mgmt_host=td.host.strip(),
                        port=port,
                        transport=td.transport if platform in ("ios", "iosxe") else "ssh",
                        cred_ref=cred_ref,
                        enable_ref=enable_ref,
                        netbox_id=None,
                        backup_enabled=configured,
                        configured_for_backup=configured,
                        not_configured_reason=reason,
                        driver_supported=(platform != "cumulus"),
                        replay=td.replay,
                        source="devices.toml",
                    )
                )

    if device_filter:
        wanted = {item.strip().lower() for item in device_filter if item.strip()}
        devices = [
            d
            for d in devices
            if d.name.lower() in wanted or (d.mgmt_host or "").lower() in wanted
        ]

    # QA-W-5: an FTD row needs its FMC (database constraint ftd_needs_manager). Say so in the
    # preview, exactly as --apply would fail, instead of reporting it as ok.
    fmc_sites: dict[str, int] = {}
    for m in managers:
        if m.site:
            fmc_sites[m.site.lower()] = fmc_sites.get(m.site.lower(), 0) + 1
    for d in devices:
        if d.platform == "ftd" and fmc_sites.get((d.site or "").lower(), 0) != 1:
            count = fmc_sites.get((d.site or "").lower(), 0)
            why = (f"missing_manager: no FMC in NetBox for site {d.site!r}" if count == 0
                   else f"missing_manager: {count} FMCs at site {d.site!r}; GAI needs exactly one")
            d.not_configured_reason = "; ".join(x for x in (d.not_configured_reason, why) if x)
            d.configured_for_backup = False

    by_platform: dict[str, int] = {}
    for d in devices:
        by_platform[d.platform] = by_platform.get(d.platform, 0) + 1

    configured_count = sum(1 for d in devices if d.configured_for_backup)
    summary = InventoryExportSummary(
        total_devices=len(devices),
        configured_for_backup=configured_count,
        not_configured_for_backup=len(devices) - configured_count,
        managers=len(managers),
        skipped=len(skipped),
        by_platform=dict(sorted(by_platform.items())),
    )

    return InventoryExport(
        exported_at=datetime.datetime.now(datetime.UTC),
        netbox_url=nb.url if nb is not None else (inv.netbox_url if inv else None),
        role_map_overrides=overrides,
        devices=devices,
        managers=managers,
        skipped=skipped,
        summary=summary,
    )


def apply_inventory_export(
    export: InventoryExport,
    *,
    database_url: str | None = None,
    mark_missing: bool = True,
    allow_mass_disable: bool = False,
    actor: str = "netbox-device-inventory-export",
) -> InventoryApplyReport:
    """Upsert managers and devices in PostgreSQL via SECURITY DEFINER worker functions."""
    report = InventoryApplyReport()
    applied_at = export.exported_at

    with db_connect(database_url) as conn, conn.transaction():
        managers_by_site: dict[str, list[int]] = {}
        for mgr in export.managers:
            try:
                with conn.transaction():
                    row = conn.execute(
                        "SELECT gai.worker_upsert_manager("
                        "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            mgr.name,
                            mgr.host or "",
                            mgr.kind,
                            None,
                            True,
                            mgr.netbox_id,
                            mgr.site,
                            mgr.not_configured_reason,
                            applied_at,
                            mgr.port,
                            mgr.cred_ref,
                        ),
                    ).fetchone()
                    if row is not None:
                        mgr_id = int(row[0])
                        report.managers_upserted += 1
                        if mgr.site:
                            managers_by_site.setdefault(mgr.site.lower(), []).append(mgr_id)
            except (psycopg.Error, InventoryError, ValueError) as exc:
                report.failed_devices.append(f"{mgr.name}: {type(exc).__name__}: {exc}")

        for dev in export.devices:
            manager_id: int | None = None
            if dev.platform == "ftd" and dev.site:
                site_mgrs = managers_by_site.get(dev.site.lower(), [])
                if len(site_mgrs) == 1:
                    manager_id = site_mgrs[0]
            try:
                with conn.transaction():
                    conn.execute(
                        "SELECT gai.worker_upsert_device("
                        "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            dev.name,
                            dev.platform,
                            dev.role,
                            dev.mgmt_host,
                            dev.netbox_id,
                            dev.site,
                            True,
                            dev.netbox_platform_slug,
                            dev.backup_enabled,
                            dev.not_configured_reason,
                            dev.port,
                            dev.cred_ref,
                            dev.enable_ref,
                            manager_id,
                            applied_at,
                        ),
                    )
                    # QA-D-1 phase 2: the per-device transport (ssh | telnet) for scheduled backups.
                    conn.execute("SELECT gai.worker_set_device_transport(%s, %s)", (dev.name, dev.transport))
                    report.devices_upserted += 1
            except psycopg.errors.CheckViolation as exc:
                if "ftd_needs_manager" in str(exc):
                    report.failed_devices.append(
                        f"{dev.name}: an FTD needs exactly one FMC at its site ({dev.site!r}) in NetBox; "
                        "add the FMC (platform cisco-fmc) to that site and run the export again"
                    )
                else:
                    report.failed_devices.append(f"{dev.name}: {type(exc).__name__}: {exc}")
            except (psycopg.Error, InventoryError, ValueError) as exc:
                report.failed_devices.append(f"{dev.name}: {type(exc).__name__}: {exc}")

        # QA WP-20 T2 F1: only a real NetBox read may switch devices off. Without NetBox
        # (--skip-netbox) or with an empty NetBox answer, nothing is marked missing; a read that
        # would disable more than 20% of the enabled devices is refused by the database.
        netbox_seen = [d for d in export.devices if d.source != "devices.toml"]
        if mark_missing and not netbox_seen:
            report.mark_missing_skipped = (
                "no device came from NetBox in this run, so no device was marked missing"
            )
        elif mark_missing:
            seen_nb_ids = [d.netbox_id for d in export.devices if d.netbox_id is not None]
            seen_names = [d.name for d in export.devices if d.netbox_id is None]
            try:
                with conn.transaction():
                    row = conn.execute(
                        "SELECT gai.worker_mark_missing_devices("
                        "%s::integer[], %s::text[], %s, %s, %s::numeric, %s)",
                        (
                            seen_nb_ids,
                            seen_names,
                            MISSING_NETBOX_REASON,
                            applied_at,
                            None if allow_mass_disable else "0.2",
                            5,
                        ),
                    ).fetchone()
                    if row is not None:
                        report.devices_disabled = int(row[0])
            except psycopg.errors.RaiseException as exc:
                report.mark_missing_refused = str(exc.diag.message_primary or exc)

        audit(
            conn,
            actor,
            "inventory.netbox_export.apply",
            object_type="inventory",
            object_id="netbox",
            detail={
                "managers_upserted": report.managers_upserted,
                "devices_upserted": report.devices_upserted,
                "devices_disabled": report.devices_disabled,
                "mark_missing_refused": report.mark_missing_refused,
                "failed_count": len(report.failed_devices),
                "total_exported": export.summary.total_devices,
            },
            actor_type="system",
        )

    return report
