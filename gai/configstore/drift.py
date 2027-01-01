"""FCR change matching, drift detection, Prometheus textfile updates, and drift resolution."""
from __future__ import annotations

import datetime
import json
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from gai.db import audit
from gai.logging import get_logger
from gai.metrics_textfile import write_config_drift_metrics

logger = get_logger("gai.configstore.drift")

# Patterns that define named objects in IOS / NX-OS / ASA / FTD / Onyx configs & FCR artifacts.
_OBJECT_DEF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\s*object(?:-group)?\s+(?:network|service|protocol|icmp-type)\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*(?:ip\s+)?access-list\s+(?:extended\s+|standard\s+)?(\S+)", re.IGNORECASE),
    re.compile(r"^\s*route-map\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*(?:ip\s+)?prefix-list\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*class-map\s+(?:type\s+\S+\s+)?(?:match-\S+\s+)?(\S+)", re.IGNORECASE),
    re.compile(r"^\s*policy-map\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*key\s+chain\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*name\s+(\S+)", re.IGNORECASE),
    re.compile(r"^\s*vlan\s+(\d+)\b", re.IGNORECASE),
)

RemarkMatcherFn = Callable[[str], int | None]


class FcrChangeContext(BaseModel):
    """FCR artifacts and plan_changes collected in the interval for drift matching."""

    model_config = ConfigDict(extra="forbid")

    fcr_id: int
    fcr_number: str | None = None
    gcr_number: str | None = None
    gnoc_cr_number: str | None = None
    jira_key: str | None = None
    artifact_texts: list[str] = Field(default_factory=list)
    plan_payloads: list[dict[str, Any]] = Field(default_factory=list)


class DriftMatchResult(BaseModel):
    """Outcome of matching changed config lines against FCR changes in the interval."""

    model_config = ConfigDict(extra="forbid")

    matched_fcr_ids: list[int] = Field(default_factory=list)
    drift: bool = False
    matched_lines: list[str] = Field(default_factory=list)
    unmatched_lines: list[str] = Field(default_factory=list)


class DriftResolutionResult(BaseModel):
    """Result of recording an append-only drift resolution row and audit entry."""

    model_config = ConfigDict(extra="forbid")

    resolution_id: int
    config_version_id: int
    resolution: Literal["linked_fcr", "expected", "reverted"]
    fcr_id: int | None = None
    reverted_by_version_id: int | None = None
    reason: str | None = None
    resolved_by: str
    unresolved_count: int = 0


def default_drift_metrics_path() -> Path:
    """Return the default Prometheus textfile path for ``gai_config_drift_unresolved``."""
    jobs_dir = Path(os.environ.get("GAI_JOBS", "/var/lib/gai-jobs"))
    return jobs_dir / "metrics" / "config_drift.prom"


def _collapse_ws(text: str) -> str:
    return " ".join(text.split())


def _extract_payload_texts_and_objects(payload: Any, texts: list[str], objects: set[str]) -> None:
    if isinstance(payload, str):
        stripped = payload.strip()
        if stripped:
            texts.append(stripped)
        return
    if isinstance(payload, list):
        for item in payload:
            _extract_payload_texts_and_objects(item, texts, objects)
        return
    if isinstance(payload, dict):
        name_val = payload.get("name")
        if isinstance(name_val, str) and name_val.strip():
            objects.add(name_val.strip())
        for k, v in payload.items():
            if k in ("id", "object_id", "rule_id") and isinstance(v, str) and v.strip():
                objects.add(v.strip())
            _extract_payload_texts_and_objects(v, texts, objects)


def _extract_defined_objects(text: str) -> set[str]:
    names: set[str] = set()
    for raw_line in text.splitlines():
        for pat in _OBJECT_DEF_PATTERNS:
            if m := pat.match(raw_line):
                tok = m.group(1).strip()
                if tok and len(tok) >= 2:
                    names.add(tok)
    return names


def _build_fcr_search_corpus(ctx: FcrChangeContext) -> tuple[str, set[str], tuple[str, ...]]:
    """Pre-compute collapsed artifact/plan text, defined object names, and FCR ticket identifiers."""
    chunks: list[str] = []
    defined_objects: set[str] = set()

    for art in ctx.artifact_texts:
        if art.strip():
            chunks.append(_collapse_ws(art))
            defined_objects.update(_extract_defined_objects(art))

    for payload in ctx.plan_payloads:
        p_texts: list[str] = []
        _extract_payload_texts_and_objects(payload, p_texts, defined_objects)
        if p_texts:
            joined = "\n".join(p_texts)
            chunks.append(_collapse_ws(joined))
            defined_objects.update(_extract_defined_objects(joined))

    refs = tuple(
        ref.strip()
        for ref in (ctx.fcr_number, ctx.gcr_number, ctx.gnoc_cr_number)
        if ref and ref.strip()
    )
    corpus = "\n".join(chunks)
    return corpus, defined_objects, refs


def _line_matches_candidate(
    collapsed_line: str,
    corpus: str,
    defined_objects: set[str],
    refs: tuple[str, ...],
) -> bool:
    if corpus and collapsed_line in corpus:
        return True
    for ref in refs:
        if ref in collapsed_line:
            return True
    for obj_name in defined_objects:
        if re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(obj_name)}(?![A-Za-z0-9_.-])", collapsed_line):
            return True
    return False


def match_changed_lines_to_fcrs(
    changed_lines: Sequence[str],
    candidates: Sequence[FcrChangeContext],
    *,
    remark_matcher: RemarkMatcherFn | None = None,
) -> DriftMatchResult:
    """Match non-empty changed config lines against FCR artifacts, plan_changes, and remark hook.

    Single entrypoint for drift matching so WP-12 T12 can plug in ``gai/remark.py`` via ``remark_matcher``.
    """
    relevant_lines = [ln for ln in changed_lines if (s := ln.strip()) and s != "!"]
    if not relevant_lines:
        return DriftMatchResult(matched_fcr_ids=[], drift=False)

    prepared = [(ctx.fcr_id, *_build_fcr_search_corpus(ctx)) for ctx in candidates]
    matched_ids: set[int] = set()
    matched_lines: list[str] = []
    unmatched_lines: list[str] = []

    for raw_line in relevant_lines:
        collapsed = _collapse_ws(raw_line)
        line_matched = False

        if remark_matcher is not None:
            hook_fcr_id = remark_matcher(raw_line)
            if hook_fcr_id is not None:
                matched_ids.add(int(hook_fcr_id))
                line_matched = True

        for fcr_id, corpus, defined_objects, refs in prepared:
            if _line_matches_candidate(collapsed, corpus, defined_objects, refs):
                matched_ids.add(fcr_id)
                line_matched = True

        if line_matched:
            matched_lines.append(raw_line)
        else:
            unmatched_lines.append(raw_line)

    return DriftMatchResult(
        matched_fcr_ids=sorted(matched_ids),
        drift=bool(unmatched_lines),
        matched_lines=matched_lines,
        unmatched_lines=unmatched_lines,
    )


def _read_artifact_text(raw_path: str, artifacts_root: Path | None = None) -> str | None:
    p = Path(raw_path)
    candidates: list[Path] = []
    if p.is_absolute():
        candidates.append(p)
    else:
        if artifacts_root is not None:
            candidates.append(artifacts_root / p)
        jobs_dir = Path(os.environ.get("GAI_JOBS", "/var/lib/gai-jobs"))
        candidates.append(jobs_dir / p)
        candidates.append(Path.cwd() / p)

    for cand in candidates:
        try:
            if cand.is_file():
                return cand.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            logger.warning("Could not read FCR artifact %s: %s", cand, exc)
    return None


def detect_drift_for_device(
    conn: psycopg.Connection[Any],
    *,
    device_id: int,
    previous_collected_at: datetime.datetime | None,
    current_collected_at: datetime.datetime,
    changed_lines: Sequence[str],
    target_type: Literal["device", "manager"] = "device",
    artifacts_root: Path | None = None,
    remark_matcher: RemarkMatcherFn | None = None,
) -> DriftMatchResult:
    """Load FCR artifacts and plan_changes in [prev - 24h, curr] and match ``changed_lines``."""
    relevant_lines = [ln for ln in changed_lines if (s := ln.strip()) and s != "!"]
    if previous_collected_at is None or not relevant_lines:
        return DriftMatchResult(matched_fcr_ids=[], drift=False)

    since = previous_collected_at - datetime.timedelta(hours=24)
    until = current_collected_at
    fn_name = (
        "gai.worker_fcr_changes_for_manager"
        if target_type == "manager"
        else "gai.worker_fcr_changes_for_device"
    )
    rows = conn.execute(
        f"""
        SELECT fcr_id, fcr_number, gcr_number, gnoc_cr_number, jira_key,
               source_kind, artifact_kind, artifact_path, plan_change_type, plan_payload
          FROM {fn_name}(%s, %s, %s)
        """,  # noqa: S608 - fn_name is selected from a two-entry literal
        (device_id, since, until),
    ).fetchall()

    by_fcr: dict[int, FcrChangeContext] = {}
    for row in rows:
        (
            fcr_id,
            fcr_number,
            gcr_number,
            gnoc_cr_number,
            jira_key,
            source_kind,
            _artifact_kind,
            artifact_path,
            _plan_change_type,
            plan_payload,
        ) = row
        fid = int(fcr_id)
        ctx = by_fcr.get(fid)
        if ctx is None:
            ctx = FcrChangeContext(
                fcr_id=fid,
                fcr_number=str(fcr_number) if fcr_number else None,
                gcr_number=str(gcr_number) if gcr_number else None,
                gnoc_cr_number=str(gnoc_cr_number) if gnoc_cr_number else None,
                jira_key=str(jira_key) if jira_key else None,
            )
            by_fcr[fid] = ctx
        if source_kind == "artifact" and artifact_path:
            art_txt = _read_artifact_text(str(artifact_path), artifacts_root=artifacts_root)
            if art_txt:
                ctx.artifact_texts.append(art_txt)
        elif source_kind == "plan_change" and plan_payload is not None:
            if isinstance(plan_payload, str):
                try:
                    loaded = json.loads(plan_payload)
                except ValueError:
                    loaded = {"text": plan_payload}
                if isinstance(loaded, dict):
                    ctx.plan_payloads.append(loaded)
                else:
                    ctx.plan_payloads.append({"items": loaded})
            elif isinstance(plan_payload, dict):
                ctx.plan_payloads.append(plan_payload)

    return match_changed_lines_to_fcrs(
        relevant_lines,
        list(by_fcr.values()),
        remark_matcher=remark_matcher,
    )


def refresh_drift_metrics(
    conn: psycopg.Connection[Any],
    *,
    metrics_file: Path | None = None,
    device_hint: str | None = None,
    strict: bool = False,
) -> dict[str, int]:
    """Query unresolved drift counts per device and write Prometheus textfile metrics atomically."""
    rows = conn.execute(
        "SELECT device, unresolved_count FROM gai.worker_unresolved_drift_counts()"
    ).fetchall()
    counts: dict[str, int] = {str(r[0]): int(r[1]) for r in rows if r[0]}
    if device_hint and device_hint not in counts:
        counts[device_hint] = 0

    target_path = metrics_file or default_drift_metrics_path()
    try:
        write_config_drift_metrics(target_path, counts)
    except OSError as exc:
        if strict or metrics_file is not None:
            raise
        logger.warning("Could not write drift metrics file %s: %s", target_path, exc)
    return counts


def resolve_drift(
    conn: psycopg.Connection[Any],
    *,
    version_id: int,
    resolution: Literal["linked_fcr", "expected", "reverted"],
    fcr_id: int | None = None,
    reverted_by_version_id: int | None = None,
    reason: str | None = None,
    resolved_by: str = "cli",
    metrics_file: Path | None = None,
) -> DriftResolutionResult:
    """Resolve a drifted config_versions row via SECURITY DEFINER worker helper, audit, and update metrics."""
    clean_reason = reason.strip() if reason is not None else None
    if resolution == "expected" and not clean_reason:
        raise ValueError('Resolution "expected" requires a non-empty --reason')
    if resolution == "linked_fcr" and fcr_id is None:
        raise ValueError('Resolution "linked_fcr" requires --linked-fcr ID')
    if resolution == "reverted":
        if reverted_by_version_id is None:
            raise ValueError('Resolution "reverted" requires --reverted-by VERSION')
        if reverted_by_version_id == version_id:
            raise ValueError("--reverted-by VERSION must differ from --version")

    actor = resolved_by.strip() or "cli"

    with conn.transaction():
        row = conn.execute(
            "SELECT gai.worker_resolve_drift(%s, %s, %s, %s, %s, %s)",
            (version_id, resolution, fcr_id, reverted_by_version_id, clean_reason, actor),
        ).fetchone()
        if row is None:
            raise RuntimeError("gai.worker_resolve_drift returned no row")
        resolution_id = int(row[0])

        audit(
            conn,
            actor,
            "config.drift_resolved",
            object_type="config_version",
            object_id=version_id,
            fcr_id=fcr_id,
            detail={
                "resolution_id": resolution_id,
                "resolution": resolution,
                "reverted_by_version_id": reverted_by_version_id,
                "reason": clean_reason,
            },
            actor_type="user" if actor not in ("system", "worker", "cli") else "system",
        )

    counts = refresh_drift_metrics(conn, metrics_file=metrics_file)
    total_unresolved = sum(counts.values())
    return DriftResolutionResult(
        resolution_id=resolution_id,
        config_version_id=version_id,
        resolution=resolution,
        fcr_id=fcr_id,
        reverted_by_version_id=reverted_by_version_id,
        reason=clean_reason,
        resolved_by=actor,
        unresolved_count=total_unresolved,
    )


# AUDIT-T12B-1: FMC exports are JSON. Matching changed JSON *lines* ("{", '"enabled": true,') against
# FCRs never succeeds, so every FMC change GAI deployed showed as drift. FMC changes are compared per
# entity instead: every object with an "id" (policy, rule, network object, ...) is one entity; a
# changed, added or removed entity gives one line "<type> <name> (id <id>)", which the normal matcher
# ties to an FCR by the name or id in its plan payload.
_FMC_REF_KEYS = frozenset({"id", "name", "type", "overridable", "uuid", "links", "version"})


def _fmc_is_reference(value: Any) -> bool:
    return isinstance(value, dict) and "id" in value and set(value) <= _FMC_REF_KEYS


def _fmc_entities(value: Any, out: dict[str, tuple[str, str, str]], path: str = "export") -> Any:
    """Collect {entity id: (type, name, canonical own content)}; return the value with child
    entities removed (kept as nothing) and references kept as "type:name:id" strings."""
    if isinstance(value, list):
        kept = [_fmc_entities(v, out, path) for v in value]
        return [k for k in kept if k is not _FMC_CHILD]
    if not isinstance(value, dict):
        return value
    if _fmc_is_reference(value):
        return f"{value.get('type', '')}:{value.get('name', '')}:{value['id']}"
    own = {k: _fmc_entities(v, out, f"{path}.{k}") for k, v in value.items()}
    own = {k: v for k, v in own.items() if v is not _FMC_CHILD}
    if "id" in value and isinstance(value["id"], str | int):
        key = str(value["id"])
        out[key] = (str(value.get("type") or path.rsplit(".", 1)[-1]), str(value.get("name") or ""),
                    json.dumps(own, sort_keys=True, separators=(",", ":")))
        return _FMC_CHILD
    return own


_FMC_CHILD = object()


def fmc_changed_entities(previous_json: str, current_json: str) -> list[str]:
    """One descriptor line per FMC entity that was added, removed or changed between two exports."""
    prev: dict[str, tuple[str, str, str]] = {}
    curr: dict[str, tuple[str, str, str]] = {}
    prev_root = _fmc_entities(json.loads(previous_json), prev)
    curr_root = _fmc_entities(json.loads(current_json), curr)
    lines: list[str] = []
    for key in sorted(set(prev) | set(curr)):
        before, after = prev.get(key), curr.get(key)
        if before is not None and after is not None and before[2] == after[2]:
            continue
        kind, name, _ = after or before  # type: ignore[misc]
        state = "added" if before is None else "removed" if after is None else "changed"
        lines.append(f"{kind} {name} (id {key}) {state}".replace("  ", " "))
    if json.dumps(prev_root, sort_keys=True) != json.dumps(curr_root, sort_keys=True):
        lines.append("export settings changed")
    return lines
