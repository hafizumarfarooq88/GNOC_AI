"""Read an FCR written in Microsoft Word (.docx): header fields, the flows table and notes.

Deterministic: no AI. The document is read in order, so a label and the box under it stay
together. What it understands:

- the flows table, found by its header row: a column for the source and one for the destination;
  port/service, protocol, action (permit/deny), rule (add/remove/modify) and description columns
  are optional. Only "permit" + "add" rows become flows; deny, remove and modify rows are reported
  for an engineer, never turned into permits;
- header fields in "label | value" tables (two or four columns), in tables with the labels in the
  first row and the values under them (like the GNOC FCR form), and in "Label: value" lines;
- a heading line ("BUSINESS JUSTIFICATION:", "PROJECT SUMMARY (...):") followed by a box or by
  paragraphs: the box or paragraphs are its value, and any hint after the colon is ignored;
- the asset table (a table with an "IP Address" column, like Firewall Baseline Security): kept as
  assets, and every host in a flow is checked against it;
- everything after "to be completed by GNOC / IT Security staff" belongs to the reviewers and is
  not read.

Anything else is kept as notes. An IP address mentioned outside the flows table that no flow
covers is reported, so a flow written in prose is not missed.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from pathlib import Path

from docx import Document
from docx.document import Document as DocxDocument
from docx.table import Table
from docx.text.paragraph import Paragraph

from gai.fcr.intent import FcrIntent, FcrIssue, flows_from_row

# Header field label (lowercase, as written) -> FcrIntent attribute.
_FIELD_RULES: list[tuple[str, str]] = [
    (r"\b(fcr|change request|cr|request|ticket)\b.*\b(no|number|id|ref|reference|#)\b|^reference$|"
     r"^unique id\b", "fcr_id"),
    (r"\brequest(e|o)r\b(?!.*\b(phone|email|e-mail|mail|department|contact|number|no)\b)|\brequested by\b|"
     r"\braised by\b", "requester"),
    (r"\btitle\b|\bsubject\b|^(change |request )?summary$", "title"),
    (r"\bpurpose\b|\bjustification\b|\breason\b|^description$", "purpose"),
]
_FCR_ID = re.compile(r"\bFCR[-\s_]?\d{2,}\b", re.I)
_IP = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?:/\d{1,2})?\b")
# A hint in brackets of three words or more: "(to be filled by SD)", "(Highlight the selection)".
_HINT = re.compile(r"\s*\((?:[^()\s]+\s+){2,}[^()]*\)")
_REVIEWERS = re.compile(r"\b(completed|filled)\b.*\b(by|for)\b.*\b(gnoc|it security|security team|"
                        r"service desk|reviewer)|\boffice use only\b", re.I)
_PERMIT = ("", "permit", "allow", "accept", "open")
_ADD = ("", "add", "new", "addition", "additional", "create")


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
    """A label without its hints: "Request Type:\\nNew/Additional/Delete" -> "Request Type"."""
    lines = text.strip().splitlines()
    for i, line in enumerate(lines[:-1]):
        if line.rstrip().endswith(":"):
            lines = lines[:i + 1]
            break
    joined = re.sub(r"\s*/\s*", " / ", " ".join(x.strip() for x in lines))
    return re.sub(r"[\s:*]+$", "", _HINT.sub("", joined)).strip()


def _choice(value: str) -> str:
    return " ".join(value.lower().split())


def _role(header: str) -> tuple[str | None, int]:
    """Column role and how sure: source/destination columns naming an IP beat zone/name columns."""
    h = header.lower()
    address = re.search(r"\b(ip|address|addresses|subnet|host|network)\b", h)
    if re.search(r"\bport|\bservice", h) and not address:
        return ("source_port", 2) if re.search(r"\b(source|src)\b", h) else ("service", 2)
    roles = (("source", ("source", "src", "from")), ("destination", ("destination", "dest", "dst", "to")))
    for role, words in roles:
        if any(re.search(rf"\b{w}\b", h) for w in words):
            if address:
                return role, 3
            if re.search(r"\b(zone|name|location|dc|site|owner|team|description|hostname)\b", h):
                return role, 1
            return role, 2
    if re.search(r"\bproto(col)?\b", h):
        return "protocol", 2
    if re.search(r"\baction\b|^permit|^deny", h):
        return "action", 2
    if re.search(r"^rule\b|\badd\s*/\s*remove\b|\brule (type|change|operation)\b", h):
        return "change", 2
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


def _set_field(intent: FcrIntent, label: str, value: str, replace: bool = False) -> None:
    if not label or not value or len(label) > 60:
        return
    if replace:
        intent.fields[label] = value
    else:
        intent.fields.setdefault(label, value)
    for pattern, attr in _FIELD_RULES:
        if re.search(pattern, label.lower()):
            if replace or not getattr(intent, attr):
                setattr(intent, attr, value.splitlines()[0].strip() if attr == "fcr_id" else value)
            return


def _field(intent: FcrIntent, pattern: str) -> str:
    return next((v for k, v in intent.fields.items() if re.search(pattern, k.lower())), "")


def _read_flows(intent: FcrIntent, rows: list[list[str]], header: list[str], cols: dict[str, int]) -> None:
    """The rows under the flows table's header; row numbers count non-empty rows from 1."""
    request_type = _choice(_field(intent, r"^request type\b"))
    default_change = "remove" if re.search(r"\b(delete|remove)\b", request_type) else ""
    n = 0
    for r in rows:
        if r == header:
            continue
        get = {role: (r[i] if i < len(r) else "") for role, i in cols.items()}
        if not any(get.get(k) for k in ("source", "destination", "service", "protocol")):
            continue  # an empty row of the form (it may still have its number in the # column)
        n += 1
        action, change = _choice(get.get("action", "")), _choice(get.get("change", ""))
        change = default_change or change  # "Request Type: Delete" covers every row
        if action not in _PERMIT:
            intent.issues.append(FcrIssue(
                severity="error", row=n, field="action", text=get.get("action", ""),
                problem="not a permit: GAI only prepares permits; an engineer handles deny requests"))
            continue
        if change not in _ADD:
            intent.issues.append(FcrIssue(
                severity="error", row=n, field="rule",
                text=request_type if default_change else get.get("change", ""),
                problem="removing or changing a rule is not automated: an engineer handles it"))
            continue
        if get.get("source_port") and _choice(get["source_port"]) not in ("any", "all", "-"):
            intent.issues.append(FcrIssue(
                severity="error", row=n, field="source_port", text=get["source_port"],
                problem="source ports are not supported: an engineer handles this row"))
            continue
        if "action" in cols and not action:
            intent.issues.append(FcrIssue(severity="warning", row=n, field="action", text="",
                                          problem="action not given: taken as permit"))
        flows, issues = flows_from_row(n, get["source"], get["destination"], get.get("service", ""),
                                       get.get("protocol", ""), " ".join(get.get("description", "").split()))
        intent.flows += flows
        intent.issues += issues


def _read_assets(intent: FcrIntent, rows: list[list[str]]) -> None:
    labels = [_label(c) for c in rows[0]]
    for r in rows[1:]:
        if any(r):
            intent.assets.append({k: v for k, v in zip(labels, r, strict=False) if k and v})


def _read_fields(intent: FcrIntent, rows: list[list[str]]) -> None:
    columns = len(_dedupe(rows[0]))
    if len(rows) >= 2 and (columns == 3 or columns >= 5):
        # Labels in the first row, values under them; a second value row gets "(row 2)".
        labels = [_label(c) for c in rows[0]]
        for n, r in enumerate((r for r in rows[1:] if any(r)), 1):
            for label, value in zip(labels, r, strict=False):
                _set_field(intent, label if n == 1 else f"{label} (row {n})", value)
        return
    for i, r in enumerate(rows):
        cells = _dedupe(r)
        if len(cells) == 1 and i + 1 < len(rows) and len(_dedupe(rows[i + 1])) == 1:
            _set_field(intent, _label(cells[0]), _dedupe(rows[i + 1])[0])  # label row, value row
            continue
        for k in range(0, len(cells) - 1, 2):
            if not cells[k + 1].rstrip().endswith(":"):  # "Label: | Label:": two labels, no values
                _set_field(intent, _label(cells[k]), cells[k + 1])


def _blocks(doc: DocxDocument) -> Iterator[Paragraph | Table]:
    """Paragraphs and tables in the order they appear."""
    for el in doc.element.body.iterchildren():
        if el.tag.endswith("}p"):
            yield Paragraph(el, doc)
        elif el.tag.endswith("}tbl"):
            yield Table(el, doc)


def _covered(intent: FcrIntent, ip: str) -> bool:
    try:
        net = ipaddress.IPv4Network(ip, strict=False)
    except ValueError:
        return True
    for f in intent.flows:
        for end in (f.source, f.destination):
            other = ipaddress.IPv4Network(end)
            if other.prefixlen and (net.subnet_of(other) or other.subnet_of(net)):
                return True
    return False


def _cross_checks(intent: FcrIntent) -> None:
    """A temporary change, addresses written outside the flows table, and the asset table."""
    category = _choice(_field(intent, r"^change category\b|^category\b"))
    if "temporary" in category:
        until = _field(intent, r"\bexpir")
        intent.issues.append(FcrIssue(
            severity="warning", field="change category", text=category,
            problem=f"temporary change{f' (dates: {until})' if until else ''}: GAI does not remove rules "
                    "on expiry; schedule the removal"))
    asset_ips = {ip for a in intent.assets for ip in _IP.findall(a.get("IP Address", ""))}
    prose = [*intent.fields.values(), *intent.notes]
    for ip in dict.fromkeys(m for text in prose for m in _IP.findall(text)):
        if ip not in asset_ips and not _covered(intent, ip):
            intent.issues.append(FcrIssue(
                severity="warning", field="document", text=ip,
                problem="mentioned outside the flows table but in no flow: check it isn't a missing flow"))
    if not intent.assets:
        return
    hosts = dict.fromkeys(end for f in intent.flows for end in (f.source, f.destination) if "/" not in end)
    for h in hosts:
        if h not in asset_ips:
            intent.issues.append(FcrIssue(severity="warning", field="assets", text=h,
                                          problem="no row in the asset (baseline security) table"))
    for a in intent.assets:
        nat = a.get("NAT IP", "").strip()
        if nat and nat.lower() not in ("-", "n/a", "na", "none", "no"):
            intent.issues.append(FcrIssue(
                severity="warning", field="assets", text=f"{a.get('IP Address', '?')} NAT {nat}",
                problem="this asset is NATed: check which address the firewall rule needs"))


FCR_ID_FROM_FILE_NAME = "no FCR number in the document (the service desk fills it in): using the file name"


def fcr_id_is_file_name(intent: FcrIntent) -> bool:
    """True when ``intent.fcr_id`` is only the file name (no FCR number in the document)."""
    return any(i.field == "fcr_id" and i.problem == FCR_ID_FROM_FILE_NAME for i in intent.issues)


def read_word_fcr(path: str | Path, *, source_name: str | None = None) -> FcrIntent:
    """The FCR in ``path`` as an intent: fields, flows (one per source x destination x service) and issues."""
    doc = Document(str(path))
    intent = FcrIntent(source_file=Path(path).name)
    found_table = False
    heading: tuple[str, str] | None = None  # a "LABEL:" line waiting for its box or paragraphs
    collected: list[str] = []

    def close_heading() -> None:
        nonlocal heading, collected
        if heading:
            _set_field(intent, heading[0], "\n".join(collected) or heading[1])
        heading, collected = None, []

    for block in _blocks(doc):
        if isinstance(block, Table):
            rows = [[_text(c.text) for c in r.cells] for r in block.rows]
            if not rows:
                continue
            if heading and len(_dedupe([c for r in rows for c in r])) == 1:  # the box under a heading
                _set_field(intent, heading[0], rows[0][0], replace=True)
                heading, collected = None, []
                continue
            close_heading()
            header_at, cols = next(((i, c) for i, r in enumerate(rows) if (c := _flow_columns(r))), (-1, {}))
            if cols:
                found_table = True
                _read_flows(intent, rows[header_at + 1:], rows[header_at], cols)
            elif any(_label(c).lower() == "ip address" for c in rows[0]):
                _read_assets(intent, rows)
            else:
                _read_fields(intent, rows)
            continue
        text = block.text.strip()
        if not text:
            continue
        if _REVIEWERS.search(text):
            close_heading()
            break  # the rest of the form is for the reviewers
        is_heading = bool(block.style and (block.style.name or "").lower().startswith(("heading", "title")))
        m = re.match(r"^([^:]{2,160}):\s*(.*)$", text)
        label = _label(m.group(1)) if m else ""
        if m and label and len(label) <= 60 and not re.search(r"\d+\.\d+\.\d+\.\d+", label):
            close_heading()
            if m.group(2) and not label.isupper():
                _set_field(intent, label, m.group(2).strip())
            else:  # "PROJECT SUMMARY (...):" or "BUSINESS JUSTIFICATION: <what to write here>"
                heading = (label, _HINT.sub("", m.group(2)).strip())
        elif heading and not is_heading:
            collected.append(text)
            intent.notes.append(text)  # free text: a person (or the agent) reads it too
        else:
            close_heading()
            if not is_heading:
                intent.notes.append(text)
    close_heading()
    if not intent.fcr_id:
        # The name the person gave the file, not a server temp name (QA-H-4: the portal saved
        # uploads under a temp file and used "gai-intake-xxxx" as the FCR number).
        stem = Path(source_name).stem if source_name is not None else Path(path).stem
        everything = "\n".join([*intent.fields.values(), *intent.notes, stem])
        if m := _FCR_ID.search(everything):
            intent.fcr_id = m.group(0).upper().replace(" ", "-").replace("_", "-")
            problem = "no 'FCR number' field; taken from the document text"
        else:
            intent.fcr_id = stem
            problem = FCR_ID_FROM_FILE_NAME
        intent.issues.append(FcrIssue(severity="warning", field="fcr_id", text=intent.fcr_id,
                                      problem=problem))
    if not found_table:
        intent.issues.append(FcrIssue(severity="error", field="document", text=Path(path).name,
                                      problem="no flows table found (a table with Source and Destination "
                                              "columns)"))
    _cross_checks(intent)
    return intent
