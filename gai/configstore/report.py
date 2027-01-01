"""Config-integrity & drift evidence report (CSV and printable HTML)."""
from __future__ import annotations

import csv
import datetime
import html
import io
from collections.abc import Sequence
from typing import Any, Literal

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from gai.configstore.diff import parse_date_or_timestamp

STARTUP_COMPARE_PLATFORMS: frozenset[str] = frozenset({"ios", "iosxe", "nxos", "asa"})


class MatchedFcrInfo(BaseModel):
    """FCR metadata attached to a changed config version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fcr_id: int
    fcr_number: str | None = None
    gcr_number: str | None = None
    gnoc_cr_number: str | None = None
    jira_key: str | None = None


class DriftResolutionInfo(BaseModel):
    """Recorded resolution for a drifted config version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: int
    resolution: Literal["linked_fcr", "expected", "reverted"]
    fcr_id: int | None = None
    fcr_number: str | None = None
    gcr_number: str | None = None
    gnoc_cr_number: str | None = None
    reverted_by_version_id: int | None = None
    reason: str | None = None
    resolved_by: str
    resolved_at: datetime.datetime


class ChangedVersionEvidence(BaseModel):
    """Evidence record for one changed config version within the report window."""

    model_config = ConfigDict(extra="forbid")

    version_id: int
    kind: str
    collected_at: datetime.datetime
    changed_lines: int
    drift: bool
    status: Literal["fcr_matched", "resolved", "unresolved", "no_fcr_match"]
    matched_fcrs: list[MatchedFcrInfo] = Field(default_factory=list)
    resolutions: list[DriftResolutionInfo] = Field(default_factory=list)


class DeviceEvidenceSummary(BaseModel):
    """Per-device summary of backup coverage, startup/running parity, and changed versions."""

    model_config = ConfigDict(extra="forbid")

    device: str
    target_type: Literal["device", "manager"]
    platform: str
    site: str | None = None
    backup_days: int
    total_days: int
    backup_coverage_pct: float
    startup_running_status: Literal["match", "mismatch", "not_collected", "n/a"]
    startup_running_mismatch: bool | None = None
    changed_versions: list[ChangedVersionEvidence] = Field(default_factory=list)


class EvidenceReport(BaseModel):
    """Full config-integrity evidence report across devices for a date range."""

    model_config = ConfigDict(extra="forbid")

    from_at: datetime.datetime
    to_at: datetime.datetime
    total_days: int
    site: str | None = None
    generated_at: datetime.datetime = Field(default_factory=lambda: datetime.datetime.now(datetime.UTC))
    devices: list[DeviceEvidenceSummary] = Field(default_factory=list)


def _fetch_fcr_map(conn: psycopg.Connection[Any], fcr_ids: set[int]) -> dict[int, MatchedFcrInfo]:
    if not fcr_ids:
        return {}
    rows = conn.execute(
        "SELECT fcr_id, fcr_number, gcr_number, gnoc_cr_number, jira_key "
        "FROM gai.worker_fcr_metadata(%s)",
        (sorted(fcr_ids),),
    ).fetchall()
    out: dict[int, MatchedFcrInfo] = {}
    for r in rows:
        fid = int(r[0])
        out[fid] = MatchedFcrInfo(
            fcr_id=fid,
            fcr_number=str(r[1]) if r[1] else None,
            gcr_number=str(r[2]) if r[2] else None,
            gnoc_cr_number=str(r[3]) if r[3] else None,
            jira_key=str(r[4]) if r[4] else None,
        )
    return out


def build_evidence_report(
    conn: psycopg.Connection[Any],
    *,
    from_at: datetime.datetime | str,
    to_at: datetime.datetime | str,
    site: str | None = None,
    devices: Sequence[str] | None = None,
) -> EvidenceReport:
    """Query stored backups, drift resolutions, and FCR metadata to build an ``EvidenceReport``."""
    from_dt = (
        parse_date_or_timestamp(from_at, end_of_day_for_date=False)
        if isinstance(from_at, str)
        else from_at.astimezone(datetime.UTC)
    )
    to_dt = (
        parse_date_or_timestamp(to_at, end_of_day_for_date=True)
        if isinstance(to_at, str)
        else to_at.astimezone(datetime.UTC)
    )
    if to_dt < from_dt:
        raise ValueError(f"--to ({to_dt.isoformat()}) must be >= --from ({from_dt.isoformat()})")

    total_days = max(1, (to_dt.date() - from_dt.date()).days + 1)
    target_rows = conn.execute(
        "SELECT target_type, target_id, name, platform, site, enabled, backup_enabled "
        "FROM gai.worker_list_backup_targets(%s)",
        (site,),
    ).fetchall()

    device_filter = {d.strip().lower() for d in devices if d.strip()} if devices else None

    # First pass: collect per-target versions, coverage days, and FCR IDs to batch-fetch FCR metadata.
    raw_targets: list[dict[str, Any]] = []
    all_fcr_ids: set[int] = set()

    for t_type_raw, t_id_raw, t_name_raw, t_plat_raw, t_site_raw, _enabled, _bkp_en in target_rows:
        t_name = str(t_name_raw)
        if device_filter is not None and t_name.lower() not in device_filter:
            continue
        t_type: Literal["device", "manager"] = "manager" if str(t_type_raw) == "manager" else "device"
        t_id = int(t_id_raw)
        t_plat = str(t_plat_raw)
        t_site = str(t_site_raw) if t_site_raw is not None else None
        # Changed versions in [from_dt, to_dt]
        if t_type == "device":
            ver_rows = conn.execute(
                """
                SELECT id, kind, collected_at, changed_lines, matched_fcr_ids, drift, previous_version_id
                  FROM gai.config_versions
                 WHERE device_id = %s
                   AND collected_at >= %s
                   AND collected_at <= %s
                 ORDER BY collected_at ASC, id ASC
                """,
                (t_id, from_dt, to_dt),
            ).fetchall()
        else:
            ver_rows = conn.execute(
                """
                SELECT id, kind, collected_at, changed_lines, matched_fcr_ids, drift, previous_version_id
                  FROM gai.config_versions
                 WHERE manager_id = %s
                   AND collected_at >= %s
                   AND collected_at <= %s
                 ORDER BY collected_at ASC, id ASC
                """,
                (t_id, from_dt, to_dt),
            ).fetchall()

        changed_raw: list[tuple[Any, ...]] = []
        backup_dates: set[datetime.date] = set()
        for vr in ver_rows:
            collected_ts: datetime.datetime = vr[2]
            backup_dates.add(collected_ts.astimezone(datetime.UTC).date())
            if vr[6] is not None or int(vr[3]) > 0 or bool(vr[5]):
                changed_raw.append(vr)
                for fid in vr[4] or ():
                    all_fcr_ids.add(int(fid))

        # Successful job days from backup_job_devices (covers 'unchanged' days too).
        if t_type == "device":
            job_rows = conn.execute(
                """
                SELECT finished_at
                  FROM gai.backup_job_devices
                 WHERE device_id = %s
                   AND status IN ('stored', 'unchanged')
                   AND finished_at >= %s
                   AND finished_at <= %s
                """,
                (t_id, from_dt, to_dt),
            ).fetchall()
        else:
            job_rows = conn.execute(
                """
                SELECT finished_at
                  FROM gai.backup_job_devices
                 WHERE manager_id = %s
                   AND status IN ('stored', 'unchanged')
                   AND finished_at >= %s
                   AND finished_at <= %s
                """,
                (t_id, from_dt, to_dt),
            ).fetchall()
        for jr in job_rows:
            if jr[0] is not None:
                backup_dates.add(jr[0].astimezone(datetime.UTC).date())

        res_by_vid: dict[int, list[tuple[Any, ...]]] = {}
        for vr in changed_raw:
            vid = int(vr[0])
            res_rows = conn.execute(
                """
                SELECT id, resolution, fcr_id, reverted_by_version_id, reason, resolved_by, resolved_at
                  FROM gai.drift_resolutions
                 WHERE config_version_id = %s
                 ORDER BY resolved_at ASC, id ASC
                """,
                (vid,),
            ).fetchall()
            if res_rows:
                res_by_vid[vid] = res_rows
                for rr in res_rows:
                    if rr[2] is not None:
                        all_fcr_ids.add(int(rr[2]))

        # Startup != running check for IOS, IOS-XE, NX-OS, ASA as of to_dt.
        startup_status: Literal["match", "mismatch", "not_collected", "n/a"] = "n/a"
        startup_mismatch: bool | None = None
        if t_type == "device" and t_plat in STARTUP_COMPARE_PLATFORMS:
            run_row = conn.execute(
                """
                SELECT normalised_sha256
                  FROM gai.config_versions
                 WHERE device_id = %s AND kind = 'running' AND collected_at <= %s
                 ORDER BY collected_at DESC, id DESC
                 LIMIT 1
                """,
                (t_id, to_dt),
            ).fetchone()
            start_row = conn.execute(
                """
                SELECT normalised_sha256
                  FROM gai.config_versions
                 WHERE device_id = %s AND kind = 'startup' AND collected_at <= %s
                 ORDER BY collected_at DESC, id DESC
                 LIMIT 1
                """,
                (t_id, to_dt),
            ).fetchone()
            if run_row is None or start_row is None:
                startup_status = "not_collected"
                startup_mismatch = None
            elif str(run_row[0]) != str(start_row[0]):
                startup_status = "mismatch"
                startup_mismatch = True
            else:
                startup_status = "match"
                startup_mismatch = False

        raw_targets.append(
            {
                "name": t_name,
                "target_type": t_type,
                "platform": t_plat,
                "site": t_site,
                "backup_days": len(backup_dates),
                "startup_status": startup_status,
                "startup_mismatch": startup_mismatch,
                "changed_raw": changed_raw,
                "res_by_vid": res_by_vid,
            }
        )

    fcr_map = _fetch_fcr_map(conn, all_fcr_ids)
    device_summaries: list[DeviceEvidenceSummary] = []

    for entry in raw_targets:
        changed_versions: list[ChangedVersionEvidence] = []
        for vr in entry["changed_raw"]:
            vid = int(vr[0])
            matched = [
                fcr_map[int(fid)]
                for fid in (vr[4] or ())
                if int(fid) in fcr_map
            ]
            resolutions: list[DriftResolutionInfo] = []
            for rr in entry["res_by_vid"].get(vid, []):
                rfid = int(rr[2]) if rr[2] is not None else None
                finfo = fcr_map.get(rfid) if rfid is not None else None
                resolutions.append(
                    DriftResolutionInfo(
                        id=int(rr[0]),
                        resolution=rr[1],
                        fcr_id=rfid,
                        fcr_number=finfo.fcr_number if finfo else None,
                        gcr_number=finfo.gcr_number if finfo else None,
                        gnoc_cr_number=finfo.gnoc_cr_number if finfo else None,
                        reverted_by_version_id=int(rr[3]) if rr[3] is not None else None,
                        reason=str(rr[4]) if rr[4] is not None else None,
                        resolved_by=str(rr[5]),
                        resolved_at=rr[6],
                    )
                )

            is_drift = bool(vr[5])
            if is_drift:
                ch_status: Literal["fcr_matched", "resolved", "unresolved", "no_fcr_match"] = (
                    "resolved" if resolutions else "unresolved"
                )
            elif matched:
                ch_status = "fcr_matched"
            elif resolutions:
                ch_status = "resolved"
            else:
                ch_status = "no_fcr_match"

            changed_versions.append(
                ChangedVersionEvidence(
                    version_id=vid,
                    kind=str(vr[1]),
                    collected_at=vr[2],
                    changed_lines=int(vr[3]),
                    drift=is_drift,
                    status=ch_status,
                    matched_fcrs=matched,
                    resolutions=resolutions,
                )
            )

        b_days = int(entry["backup_days"])
        cov_pct = round(min(100.0, 100.0 * b_days / total_days), 2)
        device_summaries.append(
            DeviceEvidenceSummary(
                device=entry["name"],
                target_type=entry["target_type"],
                platform=entry["platform"],
                site=entry["site"],
                backup_days=b_days,
                total_days=total_days,
                backup_coverage_pct=cov_pct,
                startup_running_status=entry["startup_status"],
                startup_running_mismatch=entry["startup_mismatch"],
                changed_versions=changed_versions,
            )
        )

    return EvidenceReport(
        from_at=from_dt,
        to_at=to_dt,
        total_days=total_days,
        site=site,
        devices=device_summaries,
    )


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value: object) -> object:
    """Neutralise a text cell a spreadsheet would run as a formula (QA-C-17, OWASP CSV injection).

    Device names come from NetBox and reasons from engineers; ``=HYPERLINK(...)`` must open as text.
    Numbers are left as they are.
    """
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


class _SafeCsvWriter:
    def __init__(self, buf: io.StringIO) -> None:
        self._w = csv.writer(buf, lineterminator="\n")

    def writerow(self, row: list[object]) -> None:
        self._w.writerow([csv_safe(v) for v in row])


def render_evidence_csv(report: EvidenceReport) -> str:
    """Render an ``EvidenceReport`` as deterministic RFC-4180 CSV, with formula cells neutralised."""
    buf = io.StringIO()
    writer = _SafeCsvWriter(buf)
    writer.writerow(
        [
            "device",
            "site",
            "platform",
            "backup_days",
            "total_days",
            "backup_coverage_pct",
            "startup_running_status",
            "version_id",
            "kind",
            "collected_at",
            "changed_lines",
            "drift",
            "change_status",
            "matched_fcrs",
            "drift_resolution",
            "fcr_number",
            "gcr_number",
            "gnoc_cr_number",
            "resolution_reason",
            "resolved_by",
            "resolved_at",
        ]
    )

    for dev in report.devices:
        if not dev.changed_versions:
            writer.writerow(
                [
                    dev.device,
                    dev.site or "",
                    dev.platform,
                    dev.backup_days,
                    dev.total_days,
                    dev.backup_coverage_pct,
                    dev.startup_running_status,
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                ]
            )
            continue

        for cv in dev.changed_versions:
            latest_res = cv.resolutions[-1] if cv.resolutions else None
            matched_ids = ",".join(str(f.fcr_id) for f in cv.matched_fcrs)
            fcr_nums = ";".join(
                f.fcr_number or "" for f in cv.matched_fcrs if f.fcr_number
            ) or (latest_res.fcr_number or "" if latest_res else "")
            gcr_nums = ";".join(
                f.gcr_number or "" for f in cv.matched_fcrs if f.gcr_number
            ) or (latest_res.gcr_number or "" if latest_res else "")
            gnoc_nums = ";".join(
                f.gnoc_cr_number or "" for f in cv.matched_fcrs if f.gnoc_cr_number
            ) or (latest_res.gnoc_cr_number or "" if latest_res else "")

            writer.writerow(
                [
                    dev.device,
                    dev.site or "",
                    dev.platform,
                    dev.backup_days,
                    dev.total_days,
                    dev.backup_coverage_pct,
                    dev.startup_running_status,
                    cv.version_id,
                    cv.kind,
                    cv.collected_at.isoformat(),
                    cv.changed_lines,
                    str(cv.drift).lower(),
                    cv.status,
                    matched_ids,
                    latest_res.resolution if latest_res else "",
                    fcr_nums,
                    gcr_nums,
                    gnoc_nums,
                    latest_res.reason or "" if latest_res else "",
                    latest_res.resolved_by if latest_res else "",
                    latest_res.resolved_at.isoformat() if latest_res else "",
                ]
            )

    return buf.getvalue()


def render_evidence_html(report: EvidenceReport) -> str:
    """Render an ``EvidenceReport`` as a self-contained, printable HTML5 document."""
    esc = html.escape
    total_changes = sum(len(d.changed_versions) for d in report.devices)
    unresolved_count = sum(
        1 for d in report.devices for cv in d.changed_versions if cv.status == "unresolved"
    )
    mismatch_count = sum(1 for d in report.devices if d.startup_running_status == "mismatch")

    summary_rows_html: list[str] = []
    change_rows_html: list[str] = []

    for dev in report.devices:
        sr_cls = "badge-bad" if dev.startup_running_status == "mismatch" else "badge-ok"
        summary_rows_html.append(
            "<tr>"
            f"<td>{esc(dev.device)}</td>"
            f"<td>{esc(dev.site or '-')}</td>"
            f"<td>{esc(dev.platform)}</td>"
            f"<td>{dev.backup_days}/{dev.total_days} ({dev.backup_coverage_pct:.1f}%)</td>"
            f"<td><span class='{sr_cls}'>{esc(dev.startup_running_status)}</span></td>"
            f"<td>{len(dev.changed_versions)}</td>"
            "</tr>"
        )

        for cv in dev.changed_versions:
            fcr_labels = [
                " / ".join(
                    p for p in (f.fcr_number, f.gcr_number, f.gnoc_cr_number) if p
                )
                or f"FCR#{f.fcr_id}"
                for f in cv.matched_fcrs
            ]
            if cv.resolutions:
                res_parts = []
                for r in cv.resolutions:
                    detail: str = r.resolution
                    if r.fcr_id is not None:
                        refs = " / ".join(
                            p for p in (r.fcr_number, r.gcr_number, r.gnoc_cr_number) if p
                        )
                        detail += f" ({refs or f'FCR#{r.fcr_id}'})"
                    if r.reverted_by_version_id is not None:
                        detail += f" (by v{r.reverted_by_version_id})"
                    if r.reason:
                        detail += f": {r.reason}"
                    detail += f" [{r.resolved_by}]"
                    res_parts.append(detail)
                res_text = "; ".join(res_parts)
            else:
                res_text = "UNRESOLVED" if cv.drift else "-"

            status_cls = {
                "fcr_matched": "badge-ok",
                "resolved": "badge-warn",
                "no_fcr_match": "badge-warn",
                "unresolved": "badge-bad",
            }[cv.status]
            change_rows_html.append(
                "<tr>"
                f"<td>{esc(dev.device)}</td>"
                f"<td>v{cv.version_id} ({esc(cv.kind)})</td>"
                f"<td>{esc(cv.collected_at.isoformat())}</td>"
                f"<td>{cv.changed_lines}</td>"
                f"<td><span class='{status_cls}'>{esc(cv.status)}</span></td>"
                f"<td>{esc(', '.join(fcr_labels) if fcr_labels else '-')}</td>"
                f"<td>{esc(res_text)}</td>"
                "</tr>"
            )

    site_label = esc(report.site) if report.site else "All sites"
    return (
        "<!DOCTYPE html>\n"
        "<html lang='en'>\n"
        "<head>\n"
        "<meta charset='utf-8'>\n"
        "<title>GAI Configuration Integrity Evidence Report</title>\n"
        "<style>\n"
        "body { font-family: system-ui, -apple-system, sans-serif; margin: 24px; color: #111827; }\n"
        "h1, h2 { margin-bottom: 8px; }\n"
        ".meta { color: #4b5563; margin-bottom: 16px; font-size: 0.95rem; }\n"
        ".cards { display: flex; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }\n"
        ".card { border: 1px solid #d1d5db; border-radius: 6px; padding: 10px 16px; min-width: 140px; }\n"
        "table { border-collapse: collapse; width: 100%; margin-bottom: 24px; font-size: 0.9rem; }\n"
        "th, td { border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; }\n"
        "th { background: #f3f4f6; }\n"
        ".badge-ok { color: #065f46; font-weight: 600; }\n"
        ".badge-warn { color: #92400e; font-weight: 600; }\n"
        ".badge-bad { color: #991b1b; font-weight: 700; }\n"
        "@media print { body { margin: 12mm; } tr { break-inside: avoid; } }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<h1>GAI Configuration Integrity &amp; Drift Evidence Report</h1>\n"
        f"<div class='meta'>Period: {esc(report.from_at.isoformat())} to {esc(report.to_at.isoformat())} "
        f"| Site: {site_label} | Generated: {esc(report.generated_at.isoformat())}</div>\n"
        "<div class='cards'>"
        f"<div class='card'><strong>Devices</strong><br>{len(report.devices)}</div>"
        f"<div class='card'><strong>Changed Versions</strong><br>{total_changes}</div>"
        f"<div class='card'><strong>Unresolved Drift</strong><br>{unresolved_count}</div>"
        f"<div class='card'><strong>Startup Mismatches</strong><br>{mismatch_count}</div>"
        "</div>\n"
        "<h2>Device Coverage &amp; Startup/Running Parity</h2>\n"
        "<table><thead><tr>"
        "<th>Device</th><th>Site</th><th>Platform</th><th>Backup Coverage</th>"
        "<th>Startup vs Running</th><th>Changed Versions</th>"
        "</tr></thead><tbody>\n"
        + "\n".join(summary_rows_html)
        + "\n</tbody></table>\n"
        "<h2>Changed Versions &amp; Change Governance Evidence</h2>\n"
        "<table><thead><tr>"
        "<th>Device</th><th>Version</th><th>Collected At (UTC)</th><th>Changed Lines</th>"
        "<th>Status</th><th>Matched FCR / GCR / GNOC CR</th><th>Drift Resolution</th>"
        "</tr></thead><tbody>\n"
        + (
            "\n".join(change_rows_html)
            if change_rows_html
            else "<tr><td colspan='7'>No configuration changes recorded in this period.</td></tr>"
        )
        + "\n</tbody></table>\n"
        "</body>\n"
        "</html>\n"
    )
