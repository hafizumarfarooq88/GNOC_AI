"""Temporal backup schedule reconciliation, RRULE parsing, and site-timezone resolution."""
from __future__ import annotations

import datetime
import os
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import psycopg
from pydantic import BaseModel, ConfigDict, Field
from temporalio.client import (
    Client,
    Schedule,
    ScheduleActionStartWorkflow,
    ScheduleCalendarSpec,
    ScheduleOverlapPolicy,
    SchedulePolicy,
    ScheduleRange,
    ScheduleSpec,
    ScheduleState,
    ScheduleUpdate,
)

from gai.config import get_settings
from gai.device_selector import selector_sites
from gai.logging import get_logger, redact_text
from gai.netbox_readonly import NetBoxError, ReadOnlyNetBoxClient
from gai.secrets import SecretError
from gai.secrets import get as get_credential
from gai.worker.models import SCRIPT_TASK_QUEUE, BackupJobInput

logger = get_logger("gai.worker.schedules")

SCHEDULE_ID_PREFIX = "gai-backup-schedule-"

_DAY_MAP: dict[str, int] = {
    "SU": 0,
    "MO": 1,
    "TU": 2,
    "WE": 3,
    "TH": 4,
    "FR": 5,
    "SA": 6,
}


class BackupScheduleRow(BaseModel):
    """Active row loaded from ``gai.backup_schedules``."""

    model_config = ConfigDict(extra="forbid")

    id: int
    name: str
    kind: Literal["config", "show"]
    command_set_id: int | None = None
    command_set_name: str | None = None
    selector: dict[str, Any] = Field(default_factory=dict)
    rrule: str
    tz: str = "UTC"
    enabled: bool = True
    version: int = 1


class ExpandedScheduleSpec(BaseModel):
    """Concrete Temporal schedule target expanded from one ``BackupScheduleRow``."""

    model_config = ConfigDict(extra="forbid")

    schedule_id: str
    db_id: int
    version: int
    enabled: bool
    tz: str
    rrule: str
    selector: dict[str, Any] = Field(default_factory=dict)
    kind: Literal["config", "show"]
    command_set_id: int | None = None
    command_set_name: str | None = None

    @property
    def state_note(self) -> str:
        return f"gai-v{self.version};tz={self.tz};rrule={self.rrule};kind={self.kind}"


def _sanitise_id_part(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw.strip()).strip("._-")
    return cleaned or "default"


def default_gai_tz() -> str:
    """Return configured fallback timezone from ``GAI_TZ`` (default ``UTC``)."""
    tz = os.environ.get("GAI_TZ", "UTC").strip() or "UTC"
    try:
        ZoneInfo(tz)
        return tz
    except ZoneInfoNotFoundError:
        logger.warning("Invalid GAI_TZ %r; falling back to UTC", tz)
        return "UTC"


def resolve_site_timezones(
    sites: Sequence[str],
    netbox_site_timezones: Mapping[str, str] | None = None,
    default_tz: str | None = None,
) -> dict[str, str]:
    """Resolve each site's IANA timezone from NetBox site metadata, falling back to ``GAI_TZ``."""
    fallback = default_tz or default_gai_tz()
    try:
        ZoneInfo(fallback)
    except ZoneInfoNotFoundError:
        fallback = "UTC"

    nb_exact = dict(netbox_site_timezones or {})
    nb_lower = {k.strip().lower(): v for k, v in nb_exact.items()}
    resolved: dict[str, str] = {}
    for site in sites:
        clean = site.strip()
        if not clean:
            continue
        candidate = nb_exact.get(clean) or nb_lower.get(clean.lower()) or fallback
        try:
            ZoneInfo(candidate)
            resolved[clean] = candidate
        except ZoneInfoNotFoundError:
            resolved[clean] = fallback
    return resolved


def _parse_rrule_parts(rrule: str) -> dict[str, str]:
    parts: dict[str, str] = {}
    for item in rrule.strip().split(";"):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"Malformed RRULE segment {item!r} in {rrule!r}")
        k, v = item.split("=", 1)
        parts[k.strip().upper()] = v.strip().upper()
    if "FREQ" not in parts:
        raise ValueError(f"RRULE missing FREQ=: {rrule!r}")
    return parts


def _parse_int_ranges(
    raw: str | None,
    *,
    default: tuple[ScheduleRange, ...],
    lo: int,
    hi: int,
) -> tuple[ScheduleRange, ...]:
    if not raw:
        return default
    ranges: list[ScheduleRange] = []
    for tok in raw.split(","):
        val = int(tok.strip())
        if not (lo <= val <= hi):
            raise ValueError(f"RRULE value {val} out of bounds [{lo}, {hi}]")
        ranges.append(ScheduleRange(val))
    return tuple(ranges)


def parse_rrule_to_schedule_spec(rrule: str, tz: str) -> ScheduleSpec:
    """Convert a supported RFC-5545 RRULE + IANA timezone into a Temporal ``ScheduleSpec``."""
    try:
        ZoneInfo(tz)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown IANA timezone {tz!r}") from exc

    parts = _parse_rrule_parts(rrule)
    freq = parts["FREQ"]
    interval = max(1, int(parts.get("INTERVAL", "1")))
    second_r = _parse_int_ranges(parts.get("BYSECOND"), default=(ScheduleRange(0),), lo=0, hi=59)
    minute_r = _parse_int_ranges(parts.get("BYMINUTE"), default=(ScheduleRange(0),), lo=0, hi=59)

    if freq == "HOURLY":
        if "BYHOUR" in parts:
            hour_r = _parse_int_ranges(parts.get("BYHOUR"), default=(ScheduleRange(0),), lo=0, hi=23)
        else:
            hour_r = (ScheduleRange(0, 23, interval),)
        cal = ScheduleCalendarSpec(second=second_r, minute=minute_r, hour=hour_r)
        return ScheduleSpec(calendars=[cal], time_zone_name=tz)

    hour_r = _parse_int_ranges(parts.get("BYHOUR"), default=(ScheduleRange(0),), lo=0, hi=23)

    if freq == "DAILY":
        day_r = (ScheduleRange(1, 31, interval),) if interval > 1 else (ScheduleRange(1, 31),)
        cal = ScheduleCalendarSpec(second=second_r, minute=minute_r, hour=hour_r, day_of_month=day_r)
        return ScheduleSpec(calendars=[cal], time_zone_name=tz)

    if freq == "WEEKLY":
        raw_days = parts.get("BYDAY", "MO")
        dow_ranges: list[ScheduleRange] = []
        for d in raw_days.split(","):
            code = d.strip().upper()[-2:]
            if code not in _DAY_MAP:
                raise ValueError(f"Unsupported BYDAY value {d!r}")
            dow_ranges.append(ScheduleRange(_DAY_MAP[code]))
        cal = ScheduleCalendarSpec(
            second=second_r,
            minute=minute_r,
            hour=hour_r,
            day_of_week=tuple(dow_ranges),
        )
        return ScheduleSpec(calendars=[cal], time_zone_name=tz)

    if freq == "MONTHLY":
        dom_r = _parse_int_ranges(parts.get("BYMONTHDAY"), default=(ScheduleRange(1),), lo=1, hi=31)
        cal = ScheduleCalendarSpec(
            second=second_r,
            minute=minute_r,
            hour=hour_r,
            day_of_month=dom_r,
        )
        return ScheduleSpec(calendars=[cal], time_zone_name=tz)

    raise ValueError(f"Unsupported RRULE FREQ={freq!r}; expected HOURLY, DAILY, WEEKLY, or MONTHLY")


def compute_next_fire_utc(
    rrule: str,
    tz: str,
    after: datetime.datetime,
) -> datetime.datetime:
    """Compute the next UTC firing timestamp strictly after ``after`` in timezone ``tz``."""
    zone = ZoneInfo(tz)
    parts = _parse_rrule_parts(rrule)
    freq = parts["FREQ"]
    interval = max(1, int(parts.get("INTERVAL", "1")))
    by_sec = sorted(int(x) for x in parts.get("BYSECOND", "0").split(","))
    by_min = sorted(int(x) for x in parts.get("BYMINUTE", "0").split(","))
    by_hour = (
        sorted(int(x) for x in parts["BYHOUR"].split(","))
        if "BYHOUR" in parts
        else (list(range(0, 24, interval)) if freq == "HOURLY" else [0])
    )

    after_utc = after.astimezone(datetime.UTC) if after.tzinfo else after.replace(tzinfo=datetime.UTC)
    local_start = after_utc.astimezone(zone)
    base_date = local_start.date()

    allowed_dows: set[int] | None = None
    if freq == "WEEKLY":
        raw_days = parts.get("BYDAY", "MO")
        py_dow_map = {"MO": 0, "TU": 1, "WE": 2, "TH": 3, "FR": 4, "SA": 5, "SU": 6}
        allowed_dows = {py_dow_map[d.strip().upper()[-2:]] for d in raw_days.split(",")}

    allowed_doms: set[int] | None = None
    if freq == "MONTHLY":
        allowed_doms = {int(x) for x in parts.get("BYMONTHDAY", "1").split(",")}

    for day_off in range(0, 400):
        cand_date = base_date + datetime.timedelta(days=day_off)
        if allowed_dows is not None and cand_date.weekday() not in allowed_dows:
            continue
        if allowed_doms is not None and cand_date.day not in allowed_doms:
            continue
        for hr in by_hour:
            for mn in by_min:
                for sc in by_sec:
                    local_dt = datetime.datetime(
                        cand_date.year,
                        cand_date.month,
                        cand_date.day,
                        hr,
                        mn,
                        sc,
                        tzinfo=zone,
                    )
                    utc_dt = local_dt.astimezone(datetime.UTC)
                    # Skip imaginary spring-forward gap times that shift hour on round-trip.
                    if utc_dt.astimezone(zone).hour != hr or utc_dt.astimezone(zone).minute != mn:
                        continue
                    if utc_dt > after_utc:
                        return utc_dt

    raise ValueError(f"Could not find next occurrence for {rrule!r} in {tz!r}")


def expand_schedule_targets(
    row: BackupScheduleRow,
    site_tz_map: Mapping[str, str],
    *,
    default_tz: str = "UTC",
) -> list[ExpandedScheduleSpec]:
    """Expand a DB schedule row into one or more timezone-pinned Temporal schedule specs."""
    base_id = f"{SCHEDULE_ID_PREFIX}{_sanitise_id_part(row.name)}"
    tz_raw = row.tz.strip()
    if tz_raw.lower() != "site":
        return [
            ExpandedScheduleSpec(
                schedule_id=base_id,
                db_id=row.id,
                version=row.version,
                enabled=row.enabled,
                tz=tz_raw,
                rrule=row.rrule,
                selector=dict(row.selector),
                kind=row.kind,
                command_set_id=row.command_set_id,
                command_set_name=row.command_set_name,
            )
        ]

    chosen_sites = selector_sites(row.selector)
    if len(chosen_sites) == 1:
        only_site = chosen_sites[0]
        resolved_tz = resolve_site_timezones([only_site], site_tz_map, default_tz=default_tz)[only_site]
        return [
            ExpandedScheduleSpec(
                schedule_id=base_id,
                db_id=row.id,
                version=row.version,
                enabled=row.enabled,
                tz=resolved_tz,
                rrule=row.rrule,
                selector=dict(row.selector),
                kind=row.kind,
                command_set_id=row.command_set_id,
                command_set_name=row.command_set_name,
            )
        ]

    by_tz: dict[str, list[str]] = defaultdict(list)
    if chosen_sites:
        # QA WP-20 T10: split only the sites the user chose; never widen to every site in a zone.
        for site_name, site_tz in sorted(
            resolve_site_timezones(chosen_sites, site_tz_map, default_tz=default_tz).items()
        ):
            by_tz[site_tz].append(site_name)
    else:
        for site_name, site_tz in sorted(site_tz_map.items()):
            by_tz[site_tz].append(site_name)

    if len(by_tz) <= 1:
        only_tz = next(iter(by_tz), default_tz)
        return [
            ExpandedScheduleSpec(
                schedule_id=base_id,
                db_id=row.id,
                version=row.version,
                enabled=row.enabled,
                tz=only_tz,
                rrule=row.rrule,
                selector=dict(row.selector),
                kind=row.kind,
                command_set_id=row.command_set_id,
                command_set_name=row.command_set_name,
            )
        ]

    out: list[ExpandedScheduleSpec] = []
    for tz_name, sites in sorted(by_tz.items()):
        tz_slug = _sanitise_id_part(tz_name.replace("/", "_"))
        out.append(
            ExpandedScheduleSpec(
                schedule_id=f"{base_id}-tz-{tz_slug}",
                db_id=row.id,
                version=row.version,
                enabled=row.enabled,
                tz=tz_name,
                rrule=row.rrule,
                selector={
                    **{k: v for k, v in row.selector.items() if k not in ("site", "sites")},
                    "sites": sites,
                },
                kind=row.kind,
                command_set_id=row.command_set_id,
                command_set_name=row.command_set_name,
            )
        )
    return out


def load_active_schedules(conn: psycopg.Connection[Any]) -> list[BackupScheduleRow]:
    """Load active ``gai.backup_schedules`` rows from Postgres."""
    rows = conn.execute(
        """
        SELECT bs.id, bs.name, bs.kind, bs.command_set_id, cs.name,
               bs.selector, bs.rrule, bs.tz, bs.enabled, bs.version
          FROM gai.backup_schedules bs
          LEFT JOIN gai.show_command_sets cs ON cs.id = bs.command_set_id
         WHERE bs.active = true
         ORDER BY bs.name ASC
        """
    ).fetchall()
    return [
        BackupScheduleRow(
            id=int(r[0]),
            name=str(r[1]),
            kind=str(r[2]),  # type: ignore[arg-type]
            command_set_id=int(r[3]) if r[3] is not None else None,
            command_set_name=str(r[4]) if r[4] is not None else None,
            selector=dict(r[5] or {}) if isinstance(r[5], Mapping) else {},
            rrule=str(r[6]),
            tz=str(r[7]),
            enabled=bool(r[8]),
            version=int(r[9]),
        )
        for r in rows
    ]


def _load_sites_from_db(conn: psycopg.Connection[Any]) -> list[str]:
    rows = conn.execute(
        "SELECT DISTINCT site FROM gai.worker_list_backup_target_details(NULL, NULL, NULL, NULL) "
        "WHERE site IS NOT NULL AND btrim(site) <> ''"
    ).fetchall()
    return [str(r[0]) for r in rows if r[0]]


def _fetch_netbox_site_timezones(
    netbox_url: str | None,
    netbox_token_ref: str = "netbox",  # noqa: S107
) -> dict[str, str]:
    url = (netbox_url or os.environ.get("NETBOX_URL") or "").strip()
    if not url:
        return {}
    try:
        token = get_credential(netbox_token_ref).password
        client = ReadOnlyNetBoxClient(url, token, verify=get_settings().gai_verify_tls, timeout=5)
        return client.get_site_timezones()
    except (SecretError, NetBoxError, OSError) as exc:
        logger.debug("NetBox site timezone lookup skipped: %s", redact_text(str(exc)))
        return {}


def _build_temporal_schedule(exp: ExpandedScheduleSpec) -> Schedule:
    inp = BackupJobInput(
        kind=exp.kind,
        backup_kind="all",
        command_set_id=exp.command_set_id,
        command_set_name=exp.command_set_name,
        schedule_id=exp.db_id,
        selector=exp.selector,
        all_targets=(not exp.selector),
        trigger="timer",
        actor="scheduler",
    )
    spec = parse_rrule_to_schedule_spec(exp.rrule, exp.tz)
    return Schedule(
        action=ScheduleActionStartWorkflow(
            "BackupJob",
            inp,
            id=f"backup-sched-{_sanitise_id_part(exp.schedule_id)}",
            task_queue=SCRIPT_TASK_QUEUE,
        ),
        spec=spec,
        policy=SchedulePolicy(overlap=ScheduleOverlapPolicy.SKIP),
        state=ScheduleState(
            note=exp.state_note,
            paused=not exp.enabled,
        ),
    )


async def reconcile_backup_schedules(
    client: Client | Any,
    schedules_or_conn: Sequence[BackupScheduleRow] | psycopg.Connection[Any],
    *,
    site_tz_map: Mapping[str, str] | None = None,
    default_tz: str | None = None,
    netbox_url: str | None = None,
    netbox_token_ref: str = "netbox",  # noqa: S107
) -> dict[str, int]:
    """Reconcile active ``gai.backup_schedules`` rows with Temporal schedules (create/update/pause/delete)."""
    resolved_default = default_tz or default_gai_tz()
    if isinstance(schedules_or_conn, psycopg.Connection):
        rows = load_active_schedules(schedules_or_conn)
        if site_tz_map is None:
            db_sites = _load_sites_from_db(schedules_or_conn)
            nb_tzs = _fetch_netbox_site_timezones(netbox_url, netbox_token_ref)
            site_tz_map = resolve_site_timezones(db_sites, nb_tzs, default_tz=resolved_default)
    else:
        rows = list(schedules_or_conn)
        if site_tz_map is None:
            site_tz_map = {}

    desired: dict[str, ExpandedScheduleSpec] = {}
    for row in rows:
        for exp in expand_schedule_targets(row, site_tz_map, default_tz=resolved_default):
            desired[exp.schedule_id] = exp

    existing: dict[str, Any] = {}
    sched_iter = await client.list_schedules()
    async for desc in sched_iter:
        if desc.id.startswith(SCHEDULE_ID_PREFIX):
            existing[desc.id] = desc

    counts = {"created": 0, "updated": 0, "paused": 0, "unpaused": 0, "deleted": 0}

    for sid, exp in desired.items():
        target_sched = _build_temporal_schedule(exp)
        if sid not in existing:
            await client.create_schedule(sid, target_sched)
            counts["created"] += 1
            continue

        cur_desc = existing[sid]
        cur_state = getattr(getattr(cur_desc, "schedule", None), "state", None)
        cur_note = getattr(cur_state, "note", None)
        cur_paused = bool(getattr(cur_state, "paused", False))
        handle = client.get_schedule_handle(sid)

        if cur_note != exp.state_note:
            def _make_updater(sched: Schedule) -> Callable[[Any], ScheduleUpdate]:
                return lambda _inp: ScheduleUpdate(schedule=sched)

            await handle.update(_make_updater(target_sched))
            counts["updated"] += 1

        want_paused = not exp.enabled
        if want_paused and not cur_paused:
            await handle.pause(note=f"Paused by GAI schedule version {exp.version}")
            counts["paused"] += 1
        elif not want_paused and cur_paused:
            await handle.unpause(note=f"Resumed by GAI schedule version {exp.version}")
            counts["unpaused"] += 1

    for sid in existing:
        if sid not in desired:
            handle = client.get_schedule_handle(sid)
            await handle.delete()
            counts["deleted"] += 1

    return counts
