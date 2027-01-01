"""Section-aware configuration diffing (CLI blocks and canonical FMC JSON by rule/object ID)."""
from __future__ import annotations

import datetime
import difflib
import json
from pathlib import Path
from typing import Any, Literal

import psycopg
from pydantic import BaseModel, ConfigDict, Field

from gai.device_names import normalise_platform_name
from gai.fmc.canonical import canonical_json_dumps, canonicalise_fmc_value, mask_fmc_secrets


class DiffLine(BaseModel):
    """Single line inside a diff hunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    op: Literal["equal", "delete", "insert"]
    old_line_no: int | None = None
    new_line_no: int | None = None
    text: str
    section: str | None = None


class DiffHunk(BaseModel):
    """Section-annotated unified diff hunk."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    section: str | None = None
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    lines: list[DiffLine] = Field(default_factory=list)


class SideBySideRow(BaseModel):
    """Single aligned row for side-by-side configuration comparison."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    section: str | None = None
    op: Literal["equal", "delete", "insert", "replace"]
    old_line_no: int | None = None
    old_text: str = ""
    new_line_no: int | None = None
    new_text: str = ""


class ConfigDiffResult(BaseModel):
    """Structured result of comparing two configuration versions."""

    model_config = ConfigDict(extra="forbid")

    device: str | None = None
    kind: str | None = None
    from_label: str
    to_label: str
    from_version_id: int | None = None
    to_version_id: int | None = None
    identical: bool
    changed_lines: int
    added_lines: list[str] = Field(default_factory=list)
    removed_lines: list[str] = Field(default_factory=list)
    hunks: list[DiffHunk] = Field(default_factory=list)
    unified: str
    side_by_side: str
    side_by_side_rows: list[SideBySideRow] = Field(default_factory=list)


class StoredVersionRef(BaseModel):
    """Resolved database config_versions row metadata."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: int
    target_type: Literal["device", "manager"]
    target_id: int
    device_name: str
    platform: str
    kind: str
    collected_at: datetime.datetime
    normalised_sha256: str
    storage_path: str
    os_version: str | None = None


def _cli_line_sections(lines: list[str]) -> list[str | None]:
    """Map each CLI config line to its enclosing top-level section header."""
    sections: list[str | None] = []
    current_header: str | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped == "!" or stripped.startswith("##"):
            sections.append(current_header)
            continue
        if not line[0].isspace():
            current_header = stripped
            sections.append(current_header)
        else:
            sections.append(current_header)
    return sections


def _section_for_range(
    old_lines: list[str],
    old_sections: list[str | None],
    new_lines: list[str],
    new_sections: list[str | None],
    i1: int,
    i2: int,
    j1: int,
    j2: int,
) -> str | None:
    for idx in range(j1, j2):
        if idx < len(new_sections) and new_sections[idx]:
            return new_sections[idx]
    for idx in range(i1, i2):
        if idx < len(old_sections) and old_sections[idx]:
            return old_sections[idx]
    if j1 > 0 and (j1 - 1) < len(new_sections):
        return new_sections[j1 - 1]
    if i1 > 0 and (i1 - 1) < len(old_sections):
        return old_sections[i1 - 1]
    return None


def _render_side_by_side_text(
    rows: list[SideBySideRow],
    *,
    from_label: str,
    to_label: str,
    col_width: int = 56,
) -> str:
    if not rows:
        return ""
    header = f"{'':5} {from_label:<{col_width}} | {'':5} {to_label}"
    sep = "-" * len(header)
    out: list[str] = [header, sep]
    last_section: str | None = None

    for row in rows:
        if row.section and row.section != last_section:
            out.append(f"@@ {row.section} @@")
            last_section = row.section
        old_no = f"{row.old_line_no:>4}" if row.old_line_no is not None else "    "
        new_no = f"{row.new_line_no:>4}" if row.new_line_no is not None else "    "
        marker = {"equal": " ", "delete": "<", "insert": ">", "replace": "|"}[row.op]
        left = row.old_text[:col_width].ljust(col_width)
        out.append(f"{old_no}  {left} {marker} {new_no}  {row.new_text}")
    return "\n".join(out) + "\n"


def _render_unified_from_hunks(
    hunks: list[DiffHunk],
    *,
    from_label: str,
    to_label: str,
) -> str:
    if not hunks:
        return ""
    lines = [f"--- {from_label}", f"+++ {to_label}"]
    for h in hunks:
        sec_suffix = f" {h.section}" if h.section else ""
        lines.append(f"@@ -{h.old_start},{h.old_count} +{h.new_start},{h.new_count} @@{sec_suffix}")
        for dl in h.lines:
            prefix = {"equal": " ", "delete": "-", "insert": "+"}[dl.op]
            lines.append(f"{prefix}{dl.text}")
    return "\n".join(lines) + "\n"


def _split_opcode_by_section(
    tag: str,
    i1: int,
    i2: int,
    j1: int,
    j2: int,
    old_sections: list[str | None],
    new_sections: list[str | None],
) -> list[tuple[str, int, int, int, int, str | None]]:
    """Split a non-equal opcode whenever its lines cross into a new top-level section."""
    if tag == "delete":
        chunks: list[tuple[str, int, int, int, int, str | None]] = []
        cur_start = i1
        cur_sec = old_sections[i1] if i1 < len(old_sections) else None
        for idx in range(i1 + 1, i2):
            sec = old_sections[idx]
            if sec != cur_sec:
                chunks.append(("delete", cur_start, idx, j1, j1, cur_sec))
                cur_start = idx
                cur_sec = sec
        chunks.append(("delete", cur_start, i2, j1, j1, cur_sec))
        return chunks

    if tag == "insert":
        chunks = []
        cur_start_j = j1
        cur_sec = new_sections[j1] if j1 < len(new_sections) else None
        for idx in range(j1 + 1, j2):
            sec = new_sections[idx]
            if sec != cur_sec:
                chunks.append(("insert", i1, i1, cur_start_j, idx, cur_sec))
                cur_start_j = idx
                cur_sec = sec
        chunks.append(("insert", i1, i1, cur_start_j, j2, cur_sec))
        return chunks

    # For 'replace', assign the primary section from new_sections (falling back to old_sections).
    sec = (new_sections[j1] if j1 < len(new_sections) else None) or (
        old_sections[i1] if i1 < len(old_sections) else None
    )
    return [(tag, i1, i2, j1, j2, sec)]


def _diff_cli_lines(
    old_lines: list[str],
    new_lines: list[str],
    *,
    from_label: str,
    to_label: str,
    device: str | None,
    kind: str | None,
    from_version_id: int | None,
    to_version_id: int | None,
    context_lines: int,
) -> ConfigDiffResult:
    old_sections = _cli_line_sections(old_lines)
    new_sections = _cli_line_sections(new_lines)
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)

    # Collect section-tagged non-equal chunks, grouping adjacent changes only within the same section.
    change_chunks: list[tuple[str, int, int, int, int, str | None]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        change_chunks.extend(
            _split_opcode_by_section(tag, i1, i2, j1, j2, old_sections, new_sections)
        )

    grouped_chunks: list[list[tuple[str, int, int, int, int, str | None]]] = []
    for chunk in change_chunks:
        if not grouped_chunks:
            grouped_chunks.append([chunk])
            continue
        prev = grouped_chunks[-1][-1]
        same_section = chunk[5] == prev[5]
        close_in_old = (chunk[1] - prev[2]) <= (2 * context_lines)
        close_in_new = (chunk[3] - prev[4]) <= (2 * context_lines)
        if same_section and close_in_old and close_in_new:
            grouped_chunks[-1].append(chunk)
        else:
            grouped_chunks.append([chunk])

    hunks: list[DiffHunk] = []
    sbs_rows: list[SideBySideRow] = []
    added: list[str] = []
    removed: list[str] = []

    # QA-W-1: a hunk's context must never reach into another hunk's changed lines (it showed added
    # lines of the previous hunk as unchanged context) nor repeat the previous hunk's context.
    prev_end_i, prev_end_j = 0, 0
    for g_idx, group in enumerate(grouped_chunks):
        section = group[0][5]
        first = group[0]
        last = group[-1]
        nxt = grouped_chunks[g_idx + 1][0] if g_idx + 1 < len(grouped_chunks) else None
        lead_i = max(prev_end_i, first[1] - context_lines)
        lead_j = max(prev_end_j, first[3] - context_lines)
        # Keep leading/trailing context aligned and within the enclosing section when possible.
        lead_count = min(first[1] - lead_i, first[3] - lead_j)
        g_i1 = first[1] - lead_count
        g_j1 = first[3] - lead_count

        trail_i = min(len(old_lines), last[2] + context_lines, nxt[1] if nxt else len(old_lines))
        trail_j = min(len(new_lines), last[4] + context_lines, nxt[3] if nxt else len(new_lines))
        trail_count = max(0, min(trail_i - last[2], trail_j - last[4]))
        # Trailing context stays in this hunk's section: the next section's header belongs to the
        # next hunk, so it is not shown twice.
        if section is not None:
            same = 0
            while same < trail_count and new_sections[last[4] + same] == section:
                same += 1
            trail_count = same
        g_i2 = last[2] + trail_count
        g_j2 = last[4] + trail_count
        prev_end_i, prev_end_j = g_i2, g_j2

        # Rebuild interleaved equal/change opcodes inside [g_i1:g_i2] / [g_j1:g_j2]
        inner_ops: list[tuple[str, int, int, int, int]] = []
        cur_i, cur_j = g_i1, g_j1
        for ch_tag, i1, i2, j1, j2, _sec in group:
            if cur_i < i1 or cur_j < j1:
                inner_ops.append(("equal", cur_i, i1, cur_j, j1))
            inner_ops.append((ch_tag, i1, i2, j1, j2))
            cur_i, cur_j = i2, j2
        if cur_i < g_i2 or cur_j < g_j2:
            inner_ops.append(("equal", cur_i, g_i2, cur_j, g_j2))

        hunk_lines: list[DiffLine] = []
        # Ensure enclosing section header appears as context if not already in window.
        if section is not None:
            window_new_lines = new_lines[g_j1:g_j2]
            window_old_lines = old_lines[g_i1:g_i2]
            if not any(ln.strip() == section for ln in window_new_lines + window_old_lines):
                hdr_j = next(
                    (idx for idx in range(g_j1 - 1, -1, -1) if new_lines[idx].strip() == section),
                    None,
                )
                hdr_i = next(
                    (idx for idx in range(g_i1 - 1, -1, -1) if old_lines[idx].strip() == section),
                    None,
                )
                # Only a header present on both sides is unchanged context (QA-W-1).
                if hdr_j is not None and hdr_i is not None and old_lines[hdr_i] == new_lines[hdr_j]:
                    hunk_lines.append(
                        DiffLine(
                            op="equal",
                            old_line_no=hdr_i + 1,
                            new_line_no=hdr_j + 1,
                            text=new_lines[hdr_j],
                            section=section,
                        )
                    )

        for op_tag, i1, i2, j1, j2 in inner_ops:
            if op_tag == "equal":
                for offset in range(i2 - i1):
                    oi = i1 + offset
                    nj = j1 + offset
                    sec = new_sections[nj] or old_sections[oi] or section
                    hunk_lines.append(
                        DiffLine(
                            op="equal",
                            old_line_no=oi + 1,
                            new_line_no=nj + 1,
                            text=new_lines[nj],
                            section=sec,
                        )
                    )
                    sbs_rows.append(
                        SideBySideRow(
                            section=sec,
                            op="equal",
                            old_line_no=oi + 1,
                            old_text=old_lines[oi],
                            new_line_no=nj + 1,
                            new_text=new_lines[nj],
                        )
                    )
            elif op_tag == "delete":
                for oi in range(i1, i2):
                    sec = old_sections[oi] or section
                    removed.append(old_lines[oi])
                    hunk_lines.append(
                        DiffLine(
                            op="delete",
                            old_line_no=oi + 1,
                            new_line_no=None,
                            text=old_lines[oi],
                            section=sec,
                        )
                    )
                    sbs_rows.append(
                        SideBySideRow(
                            section=sec,
                            op="delete",
                            old_line_no=oi + 1,
                            old_text=old_lines[oi],
                        )
                    )
            elif op_tag == "insert":
                for nj in range(j1, j2):
                    sec = new_sections[nj] or section
                    added.append(new_lines[nj])
                    hunk_lines.append(
                        DiffLine(
                            op="insert",
                            old_line_no=None,
                            new_line_no=nj + 1,
                            text=new_lines[nj],
                            section=sec,
                        )
                    )
                    sbs_rows.append(
                        SideBySideRow(
                            section=sec,
                            op="insert",
                            new_line_no=nj + 1,
                            new_text=new_lines[nj],
                        )
                    )
            elif op_tag == "replace":
                old_slice = old_lines[i1:i2]
                new_slice = new_lines[j1:j2]
                for offset, txt in enumerate(old_slice):
                    oi = i1 + offset
                    sec = old_sections[oi] or section
                    removed.append(txt)
                    hunk_lines.append(
                        DiffLine(op="delete", old_line_no=oi + 1, new_line_no=None, text=txt, section=sec)
                    )
                for offset, txt in enumerate(new_slice):
                    nj = j1 + offset
                    sec = new_sections[nj] or section
                    added.append(txt)
                    hunk_lines.append(
                        DiffLine(op="insert", old_line_no=None, new_line_no=nj + 1, text=txt, section=sec)
                    )
                max_len = max(len(old_slice), len(new_slice))
                for offset in range(max_len):
                    has_old = offset < len(old_slice)
                    has_new = offset < len(new_slice)
                    oi = i1 + offset
                    nj = j1 + offset
                    sec = (
                        (new_sections[nj] if has_new else None)
                        or (old_sections[oi] if has_old else None)
                        or section
                    )
                    op: Literal["delete", "insert", "replace"] = (
                        "replace" if (has_old and has_new) else ("delete" if has_old else "insert")
                    )
                    sbs_rows.append(
                        SideBySideRow(
                            section=sec,
                            op=op,
                            old_line_no=(oi + 1) if has_old else None,
                            old_text=old_slice[offset] if has_old else "",
                            new_line_no=(nj + 1) if has_new else None,
                            new_text=new_slice[offset] if has_new else "",
                        )
                    )

        hunks.append(
            DiffHunk(
                section=section,
                old_start=g_i1 + 1,
                old_count=g_i2 - g_i1,
                new_start=g_j1 + 1,
                new_count=g_j2 - g_j1,
                lines=hunk_lines,
            )
        )

    unified = _render_unified_from_hunks(hunks, from_label=from_label, to_label=to_label)
    side_by_side = _render_side_by_side_text(sbs_rows, from_label=from_label, to_label=to_label)
    changed_count = len(added) + len(removed)

    return ConfigDiffResult(
        device=device,
        kind=kind,
        from_label=from_label,
        to_label=to_label,
        from_version_id=from_version_id,
        to_version_id=to_version_id,
        identical=(changed_count == 0),
        changed_lines=changed_count,
        added_lines=added,
        removed_lines=removed,
        hunks=hunks,
        unified=unified,
        side_by_side=side_by_side,
        side_by_side_rows=sbs_rows,
    )


def _index_fmc_entities_keyed(doc: dict[str, Any]) -> list[tuple[str, str, Any]]:
    """Flatten an FMC policy export JSON into ``(stable_id, display_label, payload)`` triples.

    ``stable_id`` omits mutable names when an entity ID is present so renaming a rule, policy,
    or object diffs only the changed fields instead of deleting and re-adding the entire item.
    """
    entries: list[tuple[str, str, Any]] = []

    for scalar_key in ("domain_uuid", "version_family", "server_version"):
        if scalar_key in doc:
            key = f"meta:{scalar_key}"
            entries.append((key, key, doc[scalar_key]))

    for idx, pol in enumerate(doc.get("access_policies") or []):
        if not isinstance(pol, dict):
            continue
        pid = str(pol.get("id", ""))
        pname = str(pol.get("name", pid))
        pol_meta = {k: v for k, v in pol.items() if k != "rules"}
        stable_pol = f"access_policy:{pid or idx}"
        entries.append((stable_pol, f"access_policy:{pid} ({pname})", pol_meta))
        for r_idx, rule in enumerate(pol.get("rules") or []):
            if isinstance(rule, dict):
                rid = str(rule.get("id", ""))
                rname = str(rule.get("name", rid))
                stable_rule = (
                    f"access_rule:{pid or idx}:{rid}"
                    if rid
                    else f"access_rule:{pid or idx}:idx:{r_idx} ({rname})"
                )
                entries.append((stable_rule, f"access_rule:{pid}:{rid} ({rname})", rule))

    for idx, pol in enumerate(doc.get("nat_policies") or []):
        if not isinstance(pol, dict):
            continue
        pid = str(pol.get("id", ""))
        pname = str(pol.get("name", pid))
        pol_meta = {k: v for k, v in pol.items() if k not in ("manual_rules", "auto_rules")}
        stable_pol = f"nat_policy:{pid or idx}"
        entries.append((stable_pol, f"nat_policy:{pid} ({pname})", pol_meta))
        for rule_kind in ("manual_rules", "auto_rules"):
            for r_idx, rule in enumerate(pol.get(rule_kind) or []):
                if isinstance(rule, dict):
                    rid = str(rule.get("id", ""))
                    rname = str(rule.get("name", rid))
                    stable_rule = (
                        f"nat_rule:{pid or idx}:{rule_kind}:{rid}"
                        if rid
                        else f"nat_rule:{pid or idx}:{rule_kind}:idx:{r_idx} ({rname})"
                    )
                    entries.append((stable_rule, f"nat_rule:{pid}:{rule_kind}:{rid} ({rname})", rule))

    for idx, pol in enumerate(doc.get("prefilter_policies") or []):
        if not isinstance(pol, dict):
            continue
        pid = str(pol.get("id", ""))
        pname = str(pol.get("name", pid))
        pol_meta = {k: v for k, v in pol.items() if k != "rules"}
        stable_pol = f"prefilter_policy:{pid or idx}"
        entries.append((stable_pol, f"prefilter_policy:{pid} ({pname})", pol_meta))
        for r_idx, rule in enumerate(pol.get("rules") or []):
            if isinstance(rule, dict):
                rid = str(rule.get("id", ""))
                rname = str(rule.get("name", rid))
                stable_rule = (
                    f"prefilter_rule:{pid or idx}:{rid}"
                    if rid
                    else f"prefilter_rule:{pid or idx}:idx:{r_idx} ({rname})"
                )
                entries.append((stable_rule, f"prefilter_rule:{pid}:{rid} ({rname})", rule))

    for idx, obj in enumerate(doc.get("objects") or []):
        if isinstance(obj, dict):
            otype = str(obj.get("type", "Object"))
            oid = str(obj.get("id", ""))
            oname = str(obj.get("name", oid))
            stable_obj = f"object:{otype}:{oid}" if oid else f"object:{otype}:idx:{idx} ({oname})"
            entries.append((stable_obj, f"object:{otype}:{oid} ({oname})", obj))

    for list_key in (
        "devices",
        "ha_pairs",
        "policy_assignments",
        "security_zones",
        "intrusion_policies",
        "file_policies",
        "platform_settings",
        "device_states",
    ):
        for idx, item in enumerate(doc.get(list_key) or []):
            if isinstance(item, dict):
                raw_id = item.get("id") or item.get("device_id")
                iid = str(raw_id if raw_id is not None else idx)
                iname = str(item.get("name") or item.get("device_name") or iid)
                stable_item = f"{list_key}:{raw_id}" if raw_id else f"{list_key}:idx:{idx} ({iname})"
                entries.append((stable_item, f"{list_key}:{iid} ({iname})", item))
            else:
                key = f"{list_key}:{idx}"
                entries.append((key, key, item))

    # Include any extra top-level keys not covered above.
    handled = {
        "domain_uuid",
        "version_family",
        "server_version",
        "access_policies",
        "nat_policies",
        "prefilter_policies",
        "objects",
        "devices",
        "ha_pairs",
        "policy_assignments",
        "security_zones",
        "intrusion_policies",
        "file_policies",
        "platform_settings",
        "device_states",
        "errors",
    }
    for key in sorted(doc):
        if key not in handled:
            extra_key = f"extra:{key}"
            entries.append((extra_key, extra_key, doc[key]))
    return entries


def _index_fmc_entities(doc: dict[str, Any]) -> list[tuple[str, Any]]:
    """Flatten an FMC policy export JSON into ordered ``(display_label, payload)`` pairs."""
    return [(label, val) for _stable_id, label, val in _index_fmc_entities_keyed(doc)]


def _diff_fmc_json(
    old_text: str,
    new_text: str,
    *,
    from_label: str,
    to_label: str,
    device: str | None,
    kind: str | None,
    from_version_id: int | None,
    to_version_id: int | None,
    context_lines: int,
) -> ConfigDiffResult:
    old_obj = mask_fmc_secrets(canonicalise_fmc_value(json.loads(old_text)))
    new_obj = mask_fmc_secrets(canonicalise_fmc_value(json.loads(new_text)))
    if not isinstance(old_obj, dict) or not isinstance(new_obj, dict):
        return _diff_cli_lines(
            canonical_json_dumps(old_obj).splitlines(),
            canonical_json_dumps(new_obj).splitlines(),
            from_label=from_label,
            to_label=to_label,
            device=device,
            kind=kind,
            from_version_id=from_version_id,
            to_version_id=to_version_id,
            context_lines=context_lines,
        )

    old_entries = {sid: (label, val) for sid, label, val in _index_fmc_entities_keyed(old_obj)}
    new_entries = {sid: (label, val) for sid, label, val in _index_fmc_entities_keyed(new_obj)}
    ordered_keys: list[str] = list(dict.fromkeys([*old_entries.keys(), *new_entries.keys()]))

    hunks: list[DiffHunk] = []
    sbs_rows: list[SideBySideRow] = []
    added: list[str] = []
    removed: list[str] = []

    for stable_id in ordered_keys:
        o_pair = old_entries.get(stable_id)
        n_pair = new_entries.get(stable_id)
        o_val = o_pair[1] if o_pair is not None else None
        n_val = n_pair[1] if n_pair is not None else None
        if o_val == n_val:
            continue
        entity_label = (
            (n_pair[0] if n_pair is not None else None)
            or (o_pair[0] if o_pair is not None else stable_id)
        )
        o_lines = canonical_json_dumps(o_val).splitlines() if o_val is not None else []
        n_lines = canonical_json_dumps(n_val).splitlines() if n_val is not None else []
        sub = _diff_cli_lines(
            o_lines,
            n_lines,
            from_label=from_label,
            to_label=to_label,
            device=device,
            kind=kind,
            from_version_id=from_version_id,
            to_version_id=to_version_id,
            context_lines=context_lines,
        )
        added.extend(sub.added_lines)
        removed.extend(sub.removed_lines)
        for h in sub.hunks:
            relabelled_lines = [
                dl.model_copy(update={"section": entity_label}) for dl in h.lines
            ]
            hunks.append(h.model_copy(update={"section": entity_label, "lines": relabelled_lines}))
        for row in sub.side_by_side_rows:
            sbs_rows.append(row.model_copy(update={"section": entity_label}))

    unified = _render_unified_from_hunks(hunks, from_label=from_label, to_label=to_label)
    side_by_side = _render_side_by_side_text(sbs_rows, from_label=from_label, to_label=to_label)
    changed_count = len(added) + len(removed)

    return ConfigDiffResult(
        device=device,
        kind=kind,
        from_label=from_label,
        to_label=to_label,
        from_version_id=from_version_id,
        to_version_id=to_version_id,
        identical=(changed_count == 0),
        changed_lines=changed_count,
        added_lines=added,
        removed_lines=removed,
        hunks=hunks,
        unified=unified,
        side_by_side=side_by_side,
        side_by_side_rows=sbs_rows,
    )


def diff_configs(
    old_text: str,
    new_text: str,
    *,
    platform: str = "ios",
    kind: str = "running",
    from_label: str = "from",
    to_label: str = "to",
    device: str | None = None,
    from_version_id: int | None = None,
    to_version_id: int | None = None,
    context_lines: int = 3,
) -> ConfigDiffResult:
    """Compute section-aware unified and side-by-side diffs for CLI or FMC JSON configs."""
    norm_plat = normalise_platform_name(platform)
    if norm_plat == "fmc" or kind == "fmc_policy_export":
        try:
            return _diff_fmc_json(
                old_text,
                new_text,
                from_label=from_label,
                to_label=to_label,
                device=device,
                kind=kind,
                from_version_id=from_version_id,
                to_version_id=to_version_id,
                context_lines=context_lines,
            )
        except ValueError:
            pass

    old_lines = old_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    new_lines = new_text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    return _diff_cli_lines(
        old_lines,
        new_lines,
        from_label=from_label,
        to_label=to_label,
        device=device,
        kind=kind,
        from_version_id=from_version_id,
        to_version_id=to_version_id,
        context_lines=context_lines,
    )


def parse_date_or_timestamp(raw: str, *, end_of_day_for_date: bool = True) -> datetime.datetime:
    """Parse ``YYYY-MM-DD`` or ISO-8601 timestamp into UTC ``datetime``."""
    cleaned = raw.strip()
    if len(cleaned) == 10 and cleaned[4] == "-" and cleaned[7] == "-":
        d = datetime.date.fromisoformat(cleaned)
        t = datetime.time(23, 59, 59, 999999) if end_of_day_for_date else datetime.time(0, 0, 0)
        return datetime.datetime.combine(d, t, tzinfo=datetime.UTC)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.UTC)
    return dt.astimezone(datetime.UTC)


def resolve_version_selector(
    conn: psycopg.Connection[Any],
    *,
    target_type: Literal["device", "manager"],
    target_id: int,
    device_name: str,
    platform: str,
    kind: str,
    selector: str,
) -> StoredVersionRef:
    """Resolve a version ID (integer) or date/timestamp selector to a ``StoredVersionRef``."""
    sel = selector.strip()
    if sel.isdigit():
        vid = int(sel)
        if target_type == "device":
            row = conn.execute(
                """
                SELECT id, kind, collected_at, normalised_sha256, storage_path, os_version
                  FROM gai.config_versions
                 WHERE id = %s AND device_id = %s
                """,
                (vid, target_id),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT id, kind, collected_at, normalised_sha256, storage_path, os_version
                  FROM gai.config_versions
                 WHERE id = %s AND manager_id = %s
                """,
                (vid, target_id),
            ).fetchone()
        if row is None:
            raise ValueError(f"Config version {vid} not found for {target_type} {device_name!r}")
    else:
        cutoff = parse_date_or_timestamp(sel, end_of_day_for_date=True)
        if target_type == "device":
            row = conn.execute(
                """
                SELECT id, kind, collected_at, normalised_sha256, storage_path, os_version
                  FROM gai.config_versions
                 WHERE device_id = %s AND kind = %s AND collected_at <= %s
                 ORDER BY collected_at DESC, id DESC
                 LIMIT 1
                """,
                (target_id, kind, cutoff),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT id, kind, collected_at, normalised_sha256, storage_path, os_version
                  FROM gai.config_versions
                 WHERE manager_id = %s AND kind = %s AND collected_at <= %s
                 ORDER BY collected_at DESC, id DESC
                 LIMIT 1
                """,
                (target_id, kind, cutoff),
            ).fetchone()
        if row is None:
            raise ValueError(
                f"No {kind} config version found for {device_name!r} at or before {cutoff.isoformat()}"
            )

    return StoredVersionRef(
        id=int(row[0]),
        target_type=target_type,
        target_id=target_id,
        device_name=device_name,
        platform=platform,
        kind=str(row[1]),
        collected_at=row[2],
        normalised_sha256=str(row[3]),
        storage_path=str(row[4]),
        os_version=str(row[5]) if row[5] is not None else None,
    )


def diff_device_versions(
    conn: psycopg.Connection[Any],
    *,
    device_name: str,
    from_selector: str,
    to_selector: str,
    kind: str | None = None,
    configs_root: Path | None = None,
) -> ConfigDiffResult:
    """Load two stored config versions for ``device_name`` and compute their section-aware diff."""
    from gai.configstore.store import default_configs_root, read_gzip_text, resolve_stored_path

    tgt = conn.execute(
        "SELECT target_type, target_id, name, platform FROM gai.worker_resolve_target(%s)",
        (device_name,),
    ).fetchone()
    if tgt is None:
        raise ValueError(f"Target {device_name!r} not found in gai.devices or gai.managers")

    target_type: Literal["device", "manager"] = "manager" if str(tgt[0]) == "manager" else "device"
    target_id = int(tgt[1])
    canonical_name = str(tgt[2])
    platform = str(tgt[3])
    effective_kind = kind or ("fmc_policy_export" if target_type == "manager" else "running")

    from_ref = resolve_version_selector(
        conn,
        target_type=target_type,
        target_id=target_id,
        device_name=canonical_name,
        platform=platform,
        kind=effective_kind,
        selector=from_selector,
    )
    to_ref = resolve_version_selector(
        conn,
        target_type=target_type,
        target_id=target_id,
        device_name=canonical_name,
        platform=platform,
        kind=effective_kind,
        selector=to_selector,
    )

    root = configs_root or default_configs_root()
    from_text = read_gzip_text(resolve_stored_path(root, from_ref.storage_path))
    to_text = read_gzip_text(resolve_stored_path(root, to_ref.storage_path))

    return diff_configs(
        from_text,
        to_text,
        platform=platform,
        kind=to_ref.kind,
        from_label=f"{canonical_name} v{from_ref.id} ({from_ref.collected_at.isoformat()})",
        to_label=f"{canonical_name} v{to_ref.id} ({to_ref.collected_at.isoformat()})",
        device=canonical_name,
        from_version_id=from_ref.id,
        to_version_id=to_ref.id,
    )


def list_config_sections(
    text: str,
    *,
    platform: str = "ios",
    kind: str = "running",
) -> list[str]:
    """Return ordered unique top-level section headers (or FMC entity keys) present in ``text``."""
    norm_plat = normalise_platform_name(platform)
    if norm_plat == "fmc" or kind == "fmc_policy_export":
        try:
            doc = mask_fmc_secrets(canonicalise_fmc_value(json.loads(text)))
            if isinstance(doc, dict):
                return [key for key, _val in _index_fmc_entities(doc)]
        except ValueError:
            pass

    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    sections = _cli_line_sections(lines)
    seen: set[str] = set()
    ordered: list[str] = []
    for sec in sections:
        if sec and sec not in seen:
            seen.add(sec)
            ordered.append(sec)
    return ordered


def extract_config_section(
    text: str,
    section: str,
    *,
    platform: str = "ios",
    kind: str = "running",
) -> str:
    """Extract lines belonging to ``section`` (exact header, ACL name, or FMC entity key)."""
    needle = " ".join(section.strip().split()).lower()
    if not needle:
        return text

    norm_plat = normalise_platform_name(platform)
    if norm_plat == "fmc" or kind == "fmc_policy_export":
        try:
            doc = mask_fmc_secrets(canonicalise_fmc_value(json.loads(text)))
            if isinstance(doc, dict):
                entries = _index_fmc_entities(doc)
                exact = [(k, v) for k, v in entries if k.lower() == needle]
                chosen = exact if exact else [(k, v) for k, v in entries if needle in k.lower()]
                if not chosen:
                    return ""
                return canonical_json_dumps({k: v for k, v in chosen})
        except ValueError:
            pass

    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    sections = _cli_line_sections(lines)
    exact_present = any(sec is not None and " ".join(sec.split()).lower() == needle for sec in sections)

    def _matches(sec: str | None) -> bool:
        if not sec:
            return False
        norm_sec = " ".join(sec.split()).lower()
        if exact_present:
            return norm_sec == needle
        if norm_sec == needle or norm_sec.startswith(f"{needle} "):
            return True
        tokens = norm_sec.split()
        if needle in tokens:
            return True
        return needle in norm_sec

    selected = [
        line
        for line, sec in zip(lines, sections, strict=True)
        if _matches(sec) and line.strip() != "!"
    ]
    return "\n".join(selected) + ("\n" if selected else "")
