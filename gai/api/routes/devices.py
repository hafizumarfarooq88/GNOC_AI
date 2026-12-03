"""Read-only firewall inventory, NetBox IPAM context, snapshots, and config diff routes."""
from __future__ import annotations

import json
import pathlib
from typing import Annotated, Any, Literal, Protocol

import anyio.to_thread
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from gai.api.config import ApiSettings
from gai.api.models import Principal
from gai.api.rbac import Permission, require
from gai.api.read_store import (
    ConfigVersionListPage,
    DeviceDetailData,
    DeviceSummary,
    NetBoxDeviceIpam,
    ReadStoreProtocol,
    ShowOutputListPage,
    SnapshotDiffData,
    SnapshotItem,
)
from gai.api.snapshot_diff import (
    SnapshotIntegrityError,
    SnapshotMissingError,
    SnapshotTooLargeError,
)
from gai.logging import redact_text
from gai.netbox_readonly import NetBoxError, ReadOnlyNetBoxClient

router = APIRouter(prefix="/devices", tags=["devices"])
_REQUIRE_DEVICE_READ = require(Permission.DEVICE_READ)
_REQUIRE_FCR_READ = require(Permission.FCR_READ)


class NetBoxDeviceReaderProtocol(Protocol):
    """Read-only NetBox device interface/prefix/site fetcher injected on ``app.state``."""

    def get_device_ipam(self, netbox_device_id: int | None) -> NetBoxDeviceIpam: ...
    def get_device_sites(self) -> dict[str, str]: ...


class LiveNetBoxDeviceReader:
    """Default NetBox reader delegating strictly to read-only ``ReadOnlyNetBoxClient``."""

    def __init__(self, settings: ApiSettings) -> None:
        self._settings = settings

    def get_device_ipam(self, netbox_device_id: int | None) -> NetBoxDeviceIpam:
        if netbox_device_id is None or not self._settings.netbox_url:
            return NetBoxDeviceIpam(available=False)
        client = ReadOnlyNetBoxClient(
            self._settings.netbox_url,
            self._settings.netbox_read_token,
            verify=self._settings.tls_verify,
            timeout=5,
        )
        try:
            interfaces, prefixes = client.get_device_interfaces_and_prefixes(netbox_device_id)
            return NetBoxDeviceIpam(available=True, interfaces=interfaces, prefixes=prefixes)
        except NetBoxError as exc:
            return NetBoxDeviceIpam(available=False, error=redact_text(str(exc)))

    def get_device_sites(self) -> dict[str, str]:
        sites: dict[str, str] = {}
        # 1. Local sync inventory metadata written by netbox-devices-sync.py, if present.
        inv_path = pathlib.Path(self._settings.jobs_output_dir) / "inventory" / "devices.json"
        if inv_path.is_file():
            try:
                raw = json.loads(inv_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for entry in raw.values():
                        if isinstance(entry, dict) and entry.get("name") and entry.get("site"):
                            sites[str(entry["name"])] = str(entry["site"])
            except (OSError, ValueError):
                pass
        # 2. Live read-only NetBox DCIM query overrides/extends site mapping when available.
        if self._settings.netbox_url:
            client = ReadOnlyNetBoxClient(
                self._settings.netbox_url,
                self._settings.netbox_read_token,
                verify=self._settings.tls_verify,
                timeout=5,
            )
            try:
                sites.update(client.get_device_sites())
            except NetBoxError:
                pass
        return sites


@router.get("", response_model=list[DeviceSummary])
async def list_devices(
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    _fcr_perm: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    site: Annotated[str | None, Query(max_length=64)] = None,
    platform: Annotated[str | None, Query(max_length=32)] = None,
    role: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    include_managers: bool = False,
) -> list[DeviceSummary]:
    """List managed network devices (and optionally FMC managers) with backup and site metadata."""
    store: ReadStoreProtocol = request.app.state.read_store
    nb_reader: NetBoxDeviceReaderProtocol = request.app.state.netbox_reader
    site_map = await anyio.to_thread.run_sync(nb_reader.get_device_sites)
    site_devices = (
        [name for name, s in site_map.items() if s.lower() == site.lower()]
        if site
        else None
    )
    list_kwargs: dict[str, Any] = {
        "site": site,
        "site_devices": site_devices,
        "platform": platform,
        "limit": limit,
    }
    if role is not None:
        list_kwargs["role"] = role
    if offset > 0:
        list_kwargs["offset"] = offset
    if include_managers:
        list_kwargs["include_managers"] = True
    items = await anyio.to_thread.run_sync(lambda: store.list_devices(**list_kwargs))
    return [
        d.model_copy(update={"site": d.site or site_map.get(d.name)})
        for d in items
    ]


@router.get("/{device_id}", response_model=DeviceDetailData)
async def get_device_detail(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    _fcr_perm: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    target_type: Literal["device", "manager"] = "device",
) -> DeviceDetailData:
    """Return one managed device (or FMC manager), snapshots, and NetBox IPAM context."""
    store: ReadStoreProtocol = request.app.state.read_store
    nb_reader: NetBoxDeviceReaderProtocol = request.app.state.netbox_reader
    detail = await anyio.to_thread.run_sync(
        lambda: store.get_device_detail(device_id, target_type=target_type)
        if target_type != "device"
        else store.get_device_detail(device_id)
    )
    if detail is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found")
    netbox_info = (
        await anyio.to_thread.run_sync(nb_reader.get_device_ipam, detail.device.netbox_id)
        if target_type == "device"
        else NetBoxDeviceIpam(available=False)
    )
    if detail.device.site is None:
        site_map = await anyio.to_thread.run_sync(nb_reader.get_device_sites)
        if detail.device.name in site_map:
            detail = detail.model_copy(
                update={"device": detail.device.model_copy(update={"site": site_map[detail.device.name]})}
            )
    return detail.model_copy(update={"netbox": netbox_info})


@router.get("/{device_id}/snapshots", response_model=list[SnapshotItem])
async def list_device_snapshots(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    _fcr_perm: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[SnapshotItem]:
    """List recorded configuration snapshots for one firewall."""
    store: ReadStoreProtocol = request.app.state.read_store
    items = await anyio.to_thread.run_sync(lambda: store.list_device_snapshots(device_id, limit=limit))
    if items is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found")
    return items


@router.get("/{device_id}/versions", response_model=ConfigVersionListPage)
async def list_device_config_versions(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    kind: Literal["running", "startup", "fmc_policy_export", "fmc_system_backup"] | None = None,
    target_type: Literal["device", "manager"] = "device",
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ConfigVersionListPage:
    """List paged stored configuration versions for one device or FMC manager."""
    store: ReadStoreProtocol = request.app.state.read_store
    page = await anyio.to_thread.run_sync(
        lambda: store.list_device_config_versions(
            device_id, kind=kind, target_type=target_type, limit=limit, offset=offset
        )
        if target_type != "device"
        else store.list_device_config_versions(device_id, kind=kind, limit=limit, offset=offset)
    )
    if page is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found")
    return page


@router.get("/{device_id}/show-outputs", response_model=ShowOutputListPage)
async def list_device_show_outputs(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    command_set_id: Annotated[int | None, Query(ge=1)] = None,
    command: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ShowOutputListPage:
    """List paged stored show-command outputs for one device."""
    store: ReadStoreProtocol = request.app.state.read_store
    page = await anyio.to_thread.run_sync(
        lambda: store.list_device_show_outputs(
            device_id,
            command_set_id=command_set_id,
            command=command,
            limit=limit,
            offset=offset,
        )
    )
    if page is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Device {device_id} not found")
    return page


@router.get("/{device_id}/show-outputs/diff", response_model=SnapshotDiffData)
async def get_device_show_output_diff(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    from_id: Annotated[int, Query(alias="from", ge=1)],
    to_id: Annotated[int, Query(alias="to", ge=1)],
) -> SnapshotDiffData:
    """Compute a diff between two stored show-command outputs for one device."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings
    try:
        diff = await anyio.to_thread.run_sync(
            lambda: store.get_show_output_diff(
                device_id,
                from_id,
                to_id,
                configs_root=pathlib.Path(settings.configs_dir),
                max_bytes=settings.snapshot_diff_max_bytes,
            )
        )
    except SnapshotTooLargeError as exc:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)) from exc
    except SnapshotIntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except SnapshotMissingError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (PermissionError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    if diff is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Show outputs ({from_id}, {to_id}) not found for device {device_id}",
        )
    return diff


@router.get("/{device_id}/diff", response_model=SnapshotDiffData)
async def get_device_snapshot_diff(
    device_id: int,
    request: Request,
    _principal: Annotated[Principal, Depends(_REQUIRE_DEVICE_READ)],
    _fcr_perm: Annotated[Principal, Depends(_REQUIRE_FCR_READ)],
    from_ref: Annotated[int | str, Query(alias="from")],
    to_ref: Annotated[int | str, Query(alias="to")],
    kind: Literal["running", "startup", "fmc_policy_export", "fmc_system_backup"] | None = None,
    source: Literal["auto", "snapshots", "versions"] = "auto",
    target_type: Literal["device", "manager"] = "device",
) -> SnapshotDiffData:
    """Compute a configuration diff between two snapshots or stored config versions."""
    store: ReadStoreProtocol = request.app.state.read_store
    settings: ApiSettings = request.app.state.settings

    def _parse_pos_int(raw: int | str) -> int | None:
        if isinstance(raw, int):
            return raw if raw >= 1 else None
        s = raw.strip()
        if s.isdigit() and int(s) >= 1:
            return int(s)
        return None

    from_int = _parse_pos_int(from_ref)
    to_int = _parse_pos_int(to_ref)
    from_str = str(from_ref).strip()
    to_str = str(to_ref).strip()

    if source == "snapshots":
        if from_int is None or to_int is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="'from' and 'to' must be positive integers for snapshot diff",
            )
    else:
        valid_tokens = {"latest", "previous"}
        if (from_int is None and from_str not in valid_tokens) or (
            to_int is None and to_str not in valid_tokens
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="'from' and 'to' must be positive version/snapshot IDs or 'latest'/'previous'",
            )

    try:
        diff: SnapshotDiffData | None = None
        if source in {"auto", "snapshots"} and from_int is not None and to_int is not None:
            f_i, t_i = from_int, to_int
            diff = await anyio.to_thread.run_sync(
                lambda: store.get_snapshot_diff(
                    device_id,
                    f_i,
                    t_i,
                    snapshots_root=pathlib.Path(settings.snapshots_dir),
                    max_bytes=settings.snapshot_diff_max_bytes,
                )
            )
        if diff is None and source in {"auto", "versions"}:
            version_diff_fn = getattr(store, "get_config_version_diff", None)
            if callable(version_diff_fn):
                diff_kwargs: dict[str, Any] = {
                    "kind": kind,
                    "configs_root": pathlib.Path(settings.configs_dir),
                    "max_bytes": settings.snapshot_diff_max_bytes,
                }
                if target_type != "device":
                    diff_kwargs["target_type"] = target_type
                diff = await anyio.to_thread.run_sync(
                    lambda: version_diff_fn(device_id, from_str, to_str, **diff_kwargs)
                )
    except SnapshotTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except SnapshotIntegrityError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except SnapshotMissingError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (PermissionError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    if diff is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Snapshots or config versions ({from_ref}, {to_ref}) not found for device {device_id}",
        )
    return diff
