"""The evidence report for one FCR: what was asked, what GAI found, and what to configure.

Built from the files the GAI scripts leave in one run folder (``output/fcr/<FCR>/``), so it is
the same whether an engineer ran the scripts by hand, the runner ran them, or the AI agent did:

    intent.json             the request as read (fcr-word-intent-import.py), or intent-reviewed.json
    discovery-<host>.json   the firewall (asa-firewall-config-collect.py)
    locations.json          where each endpoint lives (netbox-ip-address-check.py)
    flow<N>-check.json      verdict per flow (asa-fcr-coverage-check.py)
    flow<N>-trace.json      packet-tracer evidence (asa-packet-tracer-validate.py)
    flow<N>-change.json     configuration, rollback and checks (asa-change-commands-generate.py)
    agent-notes.md          how the AI agent read the request (only when the agent ran)
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from docx import Document
from docx.document import Document as DocxDocument
from docx.shared import Pt, RGBColor
from pydantic import BaseModel, Field

from gai.asa.review import VERDICT_TEXT, render_review
from gai.fcr.intent import FcrIntent


class RunBundle(BaseModel):
    fcr_id: str
    description: str = ""
    intent: FcrIntent | None = None
    firewall: dict[str, Any] = Field(default_factory=dict)
    flows: list[dict[str, Any]] = Field(default_factory=list)  # label, check, trace, change, locations
    agent_notes: str = ""


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _endpoint_key(value: str) -> str:
    net = ipaddress.ip_network(value, strict=False)
    return str(net.network_address)


def load_run(run_dir: str | Path, fcr_id: str | None = None, description: str = "") -> RunBundle:
    """Everything the scripts wrote for one FCR."""
    d = Path(run_dir)
    raw = _read(d / "intent-reviewed.json") or _read(d / "intent.json")
    intent = FcrIntent.model_validate(raw) if raw else None
    fcr = fcr_id or (intent.fcr_id if intent else None) or d.name
    desc = description or (intent.title or intent.purpose if intent else "")
    discoveries = sorted(d.glob("discovery-*.json"))
    disc = _read(discoveries[0]) if discoveries else {}
    version = (disc or {}).get("version") or {}
    firewall = {"name": ((disc or {}).get("config") or {}).get("hostname") or (disc or {}).get("host"),
                "host": (disc or {}).get("host"), "version": version.get("version"),
                "model": version.get("model")} if disc else {}
    locations = {loc["ip"]: loc for loc in (_read(d / "locations.json") or [])}
    flows: list[dict[str, Any]] = []
    checks = sorted(d.glob("flow*-check.json"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 0))
    for check_path in checks:
        n = re.sub(r"\D", "", check_path.stem)
        check = _read(check_path)
        f = check["flow"]
        port = "" if f["protocol"] in ("ip", "icmp") else f"/{f['port']}"
        keys = [_endpoint_key(f["source"]), _endpoint_key(f["destination"])]
        flows.append({"label": f"{f['source']} -> {f['destination']} {f['protocol']}{port}", "check": check,
                      "trace": _read(d / f"flow{n}-trace.json"), "change": _read(d / f"flow{n}-change.json"),
                      "locations": [locations[k] for k in keys if k in locations]})
    notes = (d / "agent-notes.md").read_text(encoding="utf-8") if (d / "agent-notes.md").exists() else ""
    return RunBundle(fcr_id=fcr, description=desc, intent=intent, firewall=firewall, flows=flows,
                     agent_notes=notes)


# --------------------------------------------------------------------------------------------
# One configuration for the whole FCR
# --------------------------------------------------------------------------------------------

_NUMBERED = re.compile(r"^access-list\s+(\S+)\s+line\s+(\d+)\s+remark\b")


def combine_changes(changes: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """(commands, rollback) for every prepared flow, safe to paste in one go.

    Each flow's change was computed against the unchanged firewall. Objects are defined once.
    Within each ACL, insertions run from the highest line number down, so one insertion never
    shifts the line another one was computed for; rules appended at the end come last.
    """
    objects: dict[str, list[str]] = {}
    numbered: dict[str, list[tuple[int, list[str]]]] = {}
    appended: dict[str, list[str]] = {}
    order: list[str] = []
    undo_rules: list[str] = []
    undo_remarks: list[str] = []
    undo_objects: list[str] = []
    for ch in changes:
        if not ch or ch.get("status") != "ready":
            continue
        cmds: list[str] = ch.get("commands") or []
        i = 0
        while i < len(cmds):
            c = cmds[i]
            if c.startswith("object network "):
                block = [c]
                while i + 1 < len(cmds) and cmds[i + 1].startswith(" "):
                    i += 1
                    block.append(cmds[i])
                objects.setdefault(c.split()[2], block)
            elif m := _NUMBERED.match(c):
                acl = m.group(1)
                pair = [c] + ([cmds[i + 1]] if i + 1 < len(cmds) else [])
                i += 1
                numbered.setdefault(acl, []).append((int(m.group(2)), pair))
                order += [acl] if acl not in order else []
            elif c.startswith("access-list "):
                acl = c.split()[1]
                appended.setdefault(acl, []).append(c)
                order += [acl] if acl not in order else []
            i += 1
        for r in ch.get("rollback") or []:
            if r.startswith("no access-list") and " remark " in r:
                undo_remarks.append(r)
            elif r.startswith("no access-list"):
                undo_rules.append(r)
            elif r.startswith("no object") and r not in undo_objects:
                undo_objects.append(r)
    commands = [line for block in objects.values() for line in block]
    for acl in order:
        for _, pair in sorted(numbered.get(acl, []), key=lambda x: -x[0]):
            commands += pair
        commands += appended.get(acl, [])
    if commands:
        commands.append("write memory")
    rollback = undo_rules + undo_remarks + undo_objects + (["write memory"] if undo_rules else [])
    return commands, rollback


def is_override(change: dict[str, Any]) -> bool:
    """A prepared change that overrides someone's explicit deny: approved separately, never bundled."""
    return any("overrides the explicit deny" in w for w in change.get("warnings") or [])


def split_changes(b: RunBundle) -> tuple[list[dict[str, Any]], list[tuple[int, dict[str, Any]]]]:
    """(changes for the combined block, [(flow number, change)] that override an explicit deny)."""
    normal: list[dict[str, Any]] = []
    overrides: list[tuple[int, dict[str, Any]]] = []
    for i, f in enumerate(b.flows, 1):
        ch = f.get("change") or {}
        if ch.get("status") != "ready":
            continue
        if is_override(ch):
            overrides.append((i, ch))
        else:
            normal.append(ch)
    return normal, overrides


_OVERRIDE_NOTE = ("Each block below overrides a deny someone configured on purpose. Apply it only with "
                  "the written approval of the requester's manager and security, after the combined block. "
                  "If one was applied, roll it back before the combined rollback (it may use the same "
                  "objects).")


# --------------------------------------------------------------------------------------------
# Markdown (review.md)
# --------------------------------------------------------------------------------------------


def _fence(lines: list[str]) -> str:
    return "```\n" + "\n".join(lines) + "\n```" if lines else "_none_"


def render_markdown(b: RunBundle) -> str:
    """The reviewer pack: per-flow evidence, then the request as read and the combined change."""
    out = [render_review(b.fcr_id, b.description, b.firewall, b.flows).rstrip()]
    if b.intent:
        intent = b.intent
        out += ["", "## The request as read", "",
                f"From `{intent.source_file}`, read by {intent.read_by}.", ""]
        out += [f"- **{k}:** {v}" for k, v in intent.fields.items()]
        if intent.issues:
            out += ["", "**Needs the requester / assumptions made:**", ""]
            out += [f"- {x.severity}: row {x.row or '-'} {x.field} `{x.text}`: {x.problem}"
                    for x in intent.issues]
    if b.agent_notes:
        out += ["", "## How the AI agent read the request", "", b.agent_notes.strip()]
    normal, overrides = split_changes(b)
    commands, rollback = combine_changes(normal)
    out += ["", "## Combined configuration to apply (all flows)", "",
            "Apply this block, not the per-flow blocks above: objects are defined once and insertions are "
            "ordered so line numbers stay correct.", "", _fence(commands), "", "### Combined rollback", "",
            _fence(rollback), ""]
    if overrides:
        out += ["## Only with separate approval: overriding an explicit deny", "", _OVERRIDE_NOTE, ""]
        for n, ch in overrides:
            out += [f"### Flow {n}", "", _fence(ch["commands"]), "", "Rollback:", "",
                    _fence(ch["rollback"]), ""]
    return "\n".join(out)


# --------------------------------------------------------------------------------------------
# Word (.docx)
# --------------------------------------------------------------------------------------------


def _code(doc: DocxDocument, lines: list[str]) -> None:
    if not lines:
        doc.add_paragraph("None.")
        return
    p = doc.add_paragraph()
    run = p.add_run("\n".join(lines))
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)


def _table(doc: DocxDocument, header: list[str], rows: list[list[str]]) -> None:
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    for cell, text in zip(t.rows[0].cells, header, strict=True):
        cell.text = text
        for r in cell.paragraphs[0].runs:
            r.bold = True
    for row in rows:
        for cell, text in zip(t.add_row().cells, row, strict=True):
            cell.text = text
    doc.add_paragraph()


def _status_line(doc: DocxDocument, text: str, ok: bool) -> None:
    run = doc.add_paragraph().add_run(text)
    run.bold = True
    run.font.color.rgb = RGBColor(0x1B, 0x6E, 0x20) if ok else RGBColor(0xB0, 0x2A, 0x2A)


def render_docx(b: RunBundle, path: str | Path) -> Path:
    """The evidence report management and the approving engineer read, as a Word document."""
    doc = Document()
    doc.styles["Normal"].font.size = Pt(10)
    doc.add_heading(f"{b.fcr_id}: firewall change evidence", level=0)
    if b.description:
        doc.add_paragraph(b.description)
    fw = b.firewall
    by = "GAI scripts, driven by the GAI AI agent" if b.agent_notes else "GAI scripts (deterministic, no AI)"
    _table(doc, ["Item", "Value"], [
        ["FCR", b.fcr_id],
        ["Requested by", b.intent.requester if b.intent and b.intent.requester else "-"],
        ["Firewall", f"{fw.get('name')} ({fw.get('host')}), ASA {fw.get('version')} on {fw.get('model')}"],
        ["Prepared", datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")],
        ["Prepared by", by],
        ["Status", "Pending engineer approval. Nothing has been changed on any firewall."],
    ])

    doc.add_heading("1. Summary", level=1)
    rows = []
    for i, f in enumerate(b.flows, 1):
        c, t, ch = f["check"], f.get("trace") or {}, f.get("change") or {}
        path_txt = (f"{c.get('ingress_interface')} -> {c.get('egress_interface')}"
                    if c.get("ingress_interface") else "-")
        pt = (t.get("action") or "not run") + ("" if not t or t.get("agrees") else " (DISAGREES)")
        action = {"ready": "Configuration prepared", "no_change": "No change"}.get(ch.get("status", ""),
                                                                                  "Engineer")
        if ch.get("status") == "ready" and is_override(ch):
            action = "Prepared, needs override approval"
        rows.append([str(i), f["label"], path_txt, VERDICT_TEXT.get(c["verdict"], c["verdict"]), pt, action])
    _table(doc, ["#", "Flow", "Path", "GAI rule check", "Packet-tracer", "Action"], rows)
    disagree = [f["label"] for f in b.flows if (f.get("trace") or {}).get("agrees") is False]
    verdict = ("Packet-tracer on the firewall agrees with GAI on every traced flow." if not disagree else
               f"Packet-tracer disagrees on {len(disagree)} flow(s): an engineer must investigate.")
    _status_line(doc, verdict, not disagree)

    if b.intent:
        doc.add_heading("2. The request as read", level=1)
        doc.add_paragraph(f"From {b.intent.source_file}, read by {b.intent.read_by}.")
        _table(doc, ["Field", "Value"], [[k, v] for k, v in b.intent.fields.items()])
        _table(doc, ["Row", "As written (source | destination | service)", "Flow GAI checked"],
               [[str(f.row or "-"), f.as_written or "-", f.flow_arg()] for f in b.intent.flows])
        if b.intent.issues:
            doc.add_paragraph("Needs the requester / assumptions made:")
            for x in b.intent.issues:
                doc.add_paragraph(f"{x.severity}: row {x.row or '-'} {x.field} '{x.text}': {x.problem}",
                                  style="List Bullet")
    if b.agent_notes:
        doc.add_heading("How the AI agent read the request", level=2)
        for line in b.agent_notes.strip().splitlines():
            if line.strip():
                doc.add_paragraph(line.strip().lstrip("-* ").strip(),
                                  style="List Bullet" if line.lstrip().startswith(("-", "*")) else None)

    doc.add_heading("3. Evidence per flow", level=1)
    for i, f in enumerate(b.flows, 1):
        c, t, ch = f["check"], f.get("trace") or {}, f.get("change") or {}
        doc.add_heading(f"Flow {i}: {f['label']}", level=2)
        doc.add_paragraph(f"Verdict: {VERDICT_TEXT.get(c['verdict'], c['verdict'])}. {c['reason']}")
        for loc in f.get("locations") or []:
            doc.add_paragraph(f"{loc['ip']}: {loc.get('note') or 'not found in NetBox'}", style="List Bullet")
        if pr := c.get("policy_route"):
            how = f" sends it out {pr.get('egress_interface')}." if pr.get("applied") else \
                " matches; normal routing decides."
            doc.add_paragraph(f"Policy routing on {pr['interface']}: route-map {pr['route_map']} entry "
                              f"{pr['seq']}{how}")
        if r := c.get("matched_rule"):
            doc.add_paragraph(f"Inbound deciding rule: {r['acl']} line {r['line']}")
            _code(doc, [r["text"]])
        if ob := c.get("outbound"):
            r = ob.get("matched_rule")
            doc.add_paragraph(f"Outbound ACL on {ob['interface']}: {ob['acl']}"
                              + (f" line {r['line']}" if r else ", no line matches"))
            if r:
                _code(doc, [r["text"]])
        if t:
            doc.add_paragraph(f"Packet-tracer on the firewall: {t.get('command')} -> {t.get('action')}"
                              + (f" ({t['drop_reason']})" if t.get("drop_reason") else ""))
            _status_line(doc, "Agrees with GAI's rule check." if t.get("agrees") else
                         "DISAGREES with GAI's rule check: engineer must investigate.", bool(t.get("agrees")))
            for m in t.get("matches") or []:
                doc.add_paragraph(f"Same as GAI: {m}", style="List Bullet")
            for d in t.get("disagreements") or []:
                doc.add_paragraph(f"Different: {d}", style="List Bullet")
            for n in t.get("notes") or []:
                doc.add_paragraph(f"Note: {n}", style="List Bullet")
            acls = t.get("acls") or []
            applied = [f"access-group {a['acl']} {a['direction']}"
                       + (f" interface {a['interface']}" if a.get("interface") else "") + f" -> {a['result']}"
                       for a in acls]
            _code(doc, applied + [x for a in acls for x in a.get("lines", [])])
        if ch.get("status") == "ready":
            for w in ch.get("warnings") or []:
                doc.add_paragraph(f"Warning: {w}", style="List Bullet")
            doc.add_paragraph("Configuration for this flow:")
            _code(doc, ch["commands"])
        elif ch:
            doc.add_paragraph(f"No configuration: {ch.get('reason')}")

    normal, overrides = split_changes(b)
    commands, rollback = combine_changes(normal)
    doc.add_heading("4. Configuration to apply (all flows)", level=1)
    doc.add_paragraph("Apply this block, not the per-flow blocks: objects are defined once and insertions "
                      "are ordered so line numbers stay correct. Run the 'before' checks first and the "
                      "'after' checks once applied.")
    _code(doc, commands)
    if overrides:
        doc.add_heading("Only with separate approval: overriding an explicit deny", level=2)
        _status_line(doc, _OVERRIDE_NOTE, False)
        for n, ch in overrides:
            doc.add_paragraph(f"Flow {n}:")
            _code(doc, ch["commands"])
    doc.add_heading("5. Rollback", level=1)
    _code(doc, rollback)
    for n, ch in overrides:
        doc.add_paragraph(f"Rollback of the override in flow {n} (first, if it was applied):")
        _code(doc, ch["rollback"])
    doc.add_heading("6. Checks before and after", level=1)
    checks = [x for f in b.flows for x in (f.get("change") or {}).get("post_checks") or []]
    _code(doc, list(dict.fromkeys(checks)))
    doc.add_heading("7. Approval", level=1)
    _table(doc, ["Role", "Name", "Decision", "Date"], [["Approving engineer", "", "", ""],
                                                      ["Security", "", "", ""]])
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    return out
