"""Read an FCR written in Microsoft Word (.docx): header fields, the flows table and notes.

Deterministic: no AI. The flows table is found by its header row (a column for the source and
one for the destination; port/service, protocol and description columns are optional). Header
fields come from two-column (or four-column) "label | value" tables and "Label: value"
paragraphs. Everything else is kept as notes, for the reviewer (and the AI agent) to read.
"""
from __future__ import annotations

import re
from pathlib import Path

from docx import Document

from gai.fcr.intent import FcrIntent, FcrIssue, flows_from_row

# Header field label (lowercase, as written) -> FcrIntent attribute.
_FIELD_RULES: list[tuple[str, str]] = [
    (r"\b(fcr|change request|cr|request|ticket)\b.*\b(no|number|id|ref|reference|#)\b|^reference$", "fcr_id"),
    (r"\brequest(e|o)r\b|\brequested by\b|\braised by\b", "requester"),
    (r"\btitle\b|\bsubject\b|\bsummary\b", "title"),
    (r"\bpurpose\b|\bjustification\b|\breason\b|^description$", "purpose"),
]
_FCR_ID = re.compile(r"\bFCR[-\s_]?\d{2,}\b", re.I)


def _text(cell_text: str) -> str:
    return "\n".join(line.strip() for line in cell_text.splitlines() if line.strip())


def _dedupe(cells: list[str]) -> list[str]:
    """Merged cells repeat their text across the columns they span."""
    out: list[str] = []
    for c in cells:
        if not out or c != out[-1]:
            out.append(c)
    return out


def _label(text: str) -> str:
    return re.sub(r"[\s:*]+$", "", text.strip())


def _role(header: str) -> tuple[str | None, int]:
    """Column role and how sure: source/destination columns naming an IP beat zone/name columns."""
    h = header.lower()
    roles = (("source", ("source", "src", "from")), ("destination", ("destination", "dest", "dst", "to")))
    for role, words in roles:
        if any(re.search(rf"\b{w}\b", h) for w in words):
            if re.search(r"\b(ip|address|addresses|subnet|host|network)\b", h):
                return role, 3
            if re.search(r"\b(zone|name|location|dc|site|owner|team|description|hostname)\b", h):
                return role, 1
            return role, 2
    if re.search(r"\bport|\bservice|\bapplication port", h):
        return "service", 2
    if re.search(r"\bproto(col)?\b", h):
        return "protocol", 2
    if re.search(r"\b(description|purpose|comment|comments|remark|remarks|justification|application)\b", h):
        return "description", 2
    return None, 0


def _flow_columns(row: list[str]) -> dict[str, int]:
    best: dict[str, tuple[int, int]] = {}
    for i, cell in enumerate(row):
        role, score = _role(cell)
        if role and score and (role not in best or score > best[role][1]):
            best[role] = (i, score)
    cols = {role: i for role, (i, _) in best.items()}
    return cols if "source" in cols and "destination" in cols else {}


def _set_field(intent: FcrIntent, label: str, value: str) -> None:
    if not label or not value or len(label) > 60:
        return
    intent.fields.setdefault(label, value)
    for pattern, attr in _FIELD_RULES:
        if re.search(pattern, label.lower()) and not getattr(intent, attr):
            setattr(intent, attr, value.splitlines()[0].strip() if attr == "fcr_id" else value)
            return


def _read_flows(intent: FcrIntent, rows: list[list[str]], header: list[str], cols: dict[str, int]) -> None:
    """The rows under the flows table's header; row numbers count non-empty rows from 1."""
    n = 0
    for r in rows:
        if not any(r) or r == header:
            continue
        n += 1
        get = {role: (r[i] if i < len(r) else "") for role, i in cols.items()}
        flows, issues = flows_from_row(n, get["source"], get["destination"], get.get("service", ""),
                                       get.get("protocol", ""), " ".join(get.get("description", "").split()))
        intent.flows += flows
        intent.issues += issues


def read_word_fcr(path: str | Path) -> FcrIntent:
    """The FCR in ``path`` as an intent: fields, flows (one per source x destination x service) and issues."""
    doc = Document(str(path))
    intent = FcrIntent(source_file=Path(path).name)
    found_table = False
    for table in doc.tables:
        rows = [[_text(c.text) for c in r.cells] for r in table.rows]
        header_at, cols = next(((i, c) for i, r in enumerate(rows) if (c := _flow_columns(r))), (-1, {}))
        if cols:
            found_table = True
            _read_flows(intent, rows[header_at + 1:], rows[header_at], cols)
            continue
        for r in rows:
            cells = _dedupe(r)
            for k in range(0, len(cells) - 1, 2):
                _set_field(intent, _label(cells[k]), cells[k + 1])
    for p in doc.paragraphs:
        text = p.text.strip()
        if not text:
            continue
        m = re.match(r"^([^:]{2,60}):\s*(.+)$", text)
        if m and not re.search(r"\d+\.\d+\.\d+\.\d+", m.group(1)):
            _set_field(intent, _label(m.group(1)), m.group(2).strip())
        elif not p.style or not (p.style.name or "").lower().startswith(("heading", "title")):
            intent.notes.append(text)
    if not intent.fcr_id:
        everything = "\n".join([*intent.fields.values(), *intent.notes, Path(path).stem])
        if m := _FCR_ID.search(everything):
            intent.fcr_id = m.group(0).upper().replace(" ", "-").replace("_", "-")
            intent.issues.append(FcrIssue(severity="warning", field="fcr_id", text=intent.fcr_id,
                                          problem="no 'FCR number' field; taken from the document text"))
    if not found_table:
        intent.issues.append(FcrIssue(severity="error", field="document", text=Path(path).name,
                                      problem="no flows table found (a table with Source and Destination "
                                              "columns)"))
    return intent
