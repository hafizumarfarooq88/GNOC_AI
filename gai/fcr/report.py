"""The evidence report for one FCR: what was asked, what GAI found, and what to configure.

Built from the files the GAI scripts leave in one run folder (``output/fcr/<FCR>/``), so it is
the same whether an engineer ran the scripts by hand, the runner ran them, or the AI agent did:

    intent.json             the request as read (fcr-word-intent-import.py), or intent-reviewed.json
    discovery-<host>.json   the firewall (asa-firewall-config-collect.py)
    locations.json          where each endpoint lives (netbox-ip-address-check.py)
    flow<N>-check.json      verdict per flow (asa-fcr-coverage-check.py)
    flow<N>-trace.json      packet-tracer evidence, with its full output (asa-packet-tracer-validate.py)
    change.json             the configuration for the whole FCR (asa-change-commands-generate.py);
                            worked out from the discovery and the checks if it is missing
    agent-notes.md          how the AI agent read the request (only when the agent ran)

For each flow that is already allowed, the report is the proof: the configuration that allows
it (interfaces, route, ACL bindings, the deciding lines with hit counts, the objects they use)
and the ASA's own packet-tracer output. For the rest it is the configuration to approve.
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

from gai.asa.discovery import Discovery
from gai.asa.flow import FlowCheck
from gai.asa.objects import Catalog
from gai.asa.prepare import FcrPlan, plan_fcr
from gai.asa.proof import flow_proof
from gai.asa.review import VERDICT_TEXT, flow_path, outcome, render_review, trace_label
from gai.fcr.intent import FcrIntent


class RunBundle(BaseModel):
    fcr_id: str
    description: str = ""
    intent: FcrIntent | None = None
    firewall: dict[str, Any] = Field(default_factory=dict)
    flows: list[dict[str, Any]] = Field(default_factory=list)  # label, check, trace, plan, proof, locations
    plan: FcrPlan | None = None
    agent_notes: str = ""
    prepared: datetime.datetime = Field(default_factory=lambda: datetime.datetime.now(datetime.UTC))

    @property
    def prepared_text(self) -> str:
        return f"{self.prepared:%Y-%m-%d %H:%M} UTC"

    @property
    def file_prefix(self) -> str:
        """What every shared file's name starts with: the FCR number, then the date and time (UTC)."""
        safe = re.sub(r"[^A-Za-z0-9._-]+", "-", self.fcr_id).strip("-.") or "FCR"
        return f"{safe}_{self.prepared:%Y-%m-%d_%H%M}UTC"


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _endpoint_key(value: str) -> str:
    net = ipaddress.ip_network(value, strict=False)
    return str(net.network_address)


def _check_model(check: dict[str, Any]) -> FlowCheck:
    return FlowCheck.model_validate({k: v for k, v in check.items() if k not in ("firewall", "host")})


def load_run(run_dir: str | Path, fcr_id: str | None = None, description: str = "") -> RunBundle:
    """Everything the scripts wrote for one FCR, with the proof per flow and the FCR plan."""
    d = Path(run_dir)
    raw = _read(d / "intent-reviewed.json") or _read(d / "intent.json")
    intent = FcrIntent.model_validate(raw) if raw else None
    fcr = fcr_id or (intent.fcr_id if intent else None) or d.name
    desc = description or (intent.title or intent.purpose if intent else "")
    discoveries = sorted(d.glob("discovery-*.json"))
    disc = Discovery.model_validate(_read(discoveries[0])) if discoveries else None
    firewall = {"name": disc.name, "host": disc.host, "version": disc.version.version,
                "model": disc.version.model} if disc else {}
    catalog = Catalog(disc) if disc else None
    locations = {loc["ip"]: loc for loc in (_read(d / "locations.json") or [])}
    flows: list[dict[str, Any]] = []
    numbers: list[int] = []
    checks = sorted(d.glob("flow*-check.json"), key=lambda p: int(re.sub(r"\D", "", p.stem) or 0))
    for check_path in checks:
        n = re.sub(r"\D", "", check_path.stem)
        numbers.append(int(n or 0))
        check = _read(check_path)
        f = check["flow"]
        port = "" if f["protocol"] in ("ip", "icmp") else f"/{f['port']}"
        keys = [_endpoint_key(f["source"]), _endpoint_key(f["destination"])]
        proof = flow_proof(disc, _check_model(check), catalog) if disc else []
        flows.append({"label": f"{f['source']} -> {f['destination']} {f['protocol']}{port}", "check": check,
                      "trace": _read(d / f"flow{n}-trace.json"), "proof": proof,
                      "locations": [locations[k] for k in keys if k in locations]})
    plan: FcrPlan | None = None
    if (saved := _read(d / "change.json")) and "flows" in saved:
        plan = FcrPlan.model_validate(saved)
    elif disc and flows:
        plan = plan_fcr(disc, [_check_model(f["check"]) for f in flows], fcr, desc, catalog, numbers)
    if plan:
        by_number = {fp.flow: fp.model_dump() for fp in plan.flows}
        for number, f in zip(numbers, flows, strict=True):
            f["plan"] = by_number.get(number)
    notes = (d / "agent-notes.md").read_text(encoding="utf-8") if (d / "agent-notes.md").exists() else ""
    return RunBundle(fcr_id=fcr, description=desc, intent=intent, firewall=firewall, flows=flows, plan=plan,
                     agent_notes=notes)


def decision(b: RunBundle) -> tuple[str, bool]:
    """(one sentence for the top of the report, whether it is good news)."""
    plan = b.plan
    disagree = [f for f in b.flows if (f.get("trace") or {}).get("agrees") is False]
    if disagree:
        return (f"Packet-tracer on the firewall disagrees with GAI on {len(disagree)} flow(s): an engineer "
                "must investigate before anything is approved.", False)
    if plan is None:
        return "No configuration was prepared (no discovery in the run folder).", False
    allowed = sum(1 for f in b.flows if f["check"].get("verdict") == "permitted")
    if plan.status == "no_change":
        rest = len(b.flows) - allowed
        return (f"Nothing to configure: {allowed} of {len(b.flows)} flow(s) are already allowed on "
                f"{b.firewall.get('name')} (proof per flow below)"
                + (f" and {rest} do not cross it." if rest else "."), True)
    if plan.status == "ready":
        return (f"Configuration prepared for the on-shift engineer's approval. {plan.reason} Already allowed "
                "flows are proved below.", True)
    return f"An engineer must decide: {plan.reason}", False


def _denied_notes(plan: FcrPlan) -> list[str]:
    """One line per explicit deny the new permits go above, with the flows it blocked until now."""
    return [f"Flow {', '.join(map(str, d.flows))}: {d.note}" for d in plan.previously_denied]


# --------------------------------------------------------------------------------------------
# Markdown (review.md)
# --------------------------------------------------------------------------------------------


def _fence(lines: list[str]) -> str:
    return "```\n" + "\n".join(lines) + "\n```" if lines else "_none_"


def _rule_rows(plan: FcrPlan) -> list[list[str]]:
    def where(line: int | None) -> str:
        return "at the end" if line is None else f"above line {line}"
    return [[str(i), r.acl, where(r.insert_before_line), r.ace, ", ".join(str(n) for n in r.flows)]
            for i, r in enumerate(plan.rules, 1)]


def _dns_rows(intent: FcrIntent) -> list[list[str]]:
    """Name, addresses (with where each is), aliases, TTL, how it was asked, what to check."""
    rows = []
    for r in intent.resolutions:
        ips = ", ".join(f"{ip} ({r.scopes.get(ip, '?')})" for ip in r.ips) or "-"
        queries = f"{r.queries} quer{'y' if r.queries == 1 else 'ies'}"
        asked = f"{queries} to {', '.join(r.servers)} at {r.resolved_at}"
        check = r.problem or "; ".join(r.highlights) or "-"
        rows.append([r.name, ips, " -> ".join(r.cnames) or "-", "-" if r.ttl is None else f"{r.ttl} s", asked,
                     check])
    return rows


DNS_HEADER = ["Name", "Addresses", "Alias of", "TTL", "Asked", "Check"]


def _assets(intent: FcrIntent) -> list[tuple[str, str]]:
    """(IP address, the rest of its row) for each asset in the baseline security table."""
    return [(a.get("IP Address", "-"),
             "; ".join(f"{k}: {v}" for k, v in a.items() if k != "IP Address") or "-") for a in intent.assets]


def render_markdown(b: RunBundle) -> str:
    """The reviewer pack: decision, per-flow proof and evidence, then the configuration to approve."""
    text, _ = decision(b)
    rules = [r.model_dump() for r in b.plan.rules] if b.plan else []
    out = [render_review(b.fcr_id, b.description, b.firewall, b.flows, rules, b.prepared_text).rstrip()]
    out[0] = out[0].replace("## Summary", f"**Decision:** {text}\n\n## Summary", 1)
    if b.intent:
        intent = b.intent
        out += ["", "## The request as read", "",
                f"From `{intent.source_file}`, read by {intent.read_by}.", ""]
        out += [f"- **{k}:** {v}" for k, v in intent.fields.items()]
        if intent.assets:
            out += ["", "**Assets (baseline security table):**", ""]
            out += [f"- `{ip}`: {details}" for ip, details in _assets(intent)]
        if intent.issues:
            out += ["", "**Needs the requester / assumptions made:**", ""]
            out += [f"- {x.severity}: row {x.row or '-'} {x.field} `{x.text}`: {x.problem}"
                    for x in intent.issues]
        if intent.resolutions:
            out += ["", "## Names resolved (DNS)", "",
                    "Looked up with the GAI VM's DNS servers (the same as the firewalls'). Names marked "
                    "**check** answer with several, changing or CDN addresses: confirm them before "
                    "approving.",
                    "", "| " + " | ".join(DNS_HEADER) + " |", "|" + " --- |" * len(DNS_HEADER)]
            out += ["| " + " | ".join([f"`{row[0]}`", *row[1:5],
                                       row[5] if row[5] == "-" else f"**check:** {row[5]}"]) + " |"
                    for row in _dns_rows(intent)]
    if b.agent_notes:
        out += ["", "## How the AI agent read the request", "", b.agent_notes.strip()]
    plan = b.plan
    if plan is None or not plan.commands:
        out += ["", "## Configuration", "", "Nothing to configure.", ""]
        return "\n".join(out)
    if plan.commands:
        out += ["", "## Configuration to approve (all flows)", "", plan.reason, "",
                "| # | ACL | Where | New rule | Flows |", "| --- | --- | --- | --- | --- |"]
        out += [f"| {' | '.join(row[:3])} | `{row[3]}` | {row[4]} |" for row in _rule_rows(plan)]
        out += [""] + [f"> **{note}**" for note in _denied_notes(plan)] if plan.previously_denied else []
        out += [""] + [f"> **{note}**" for note in plan.internet] if plan.internet else []
        out += ["", "**Objects:**", ""] + [f"- {o}" for o in plan.objects]
        out += ["", "Apply this block as it is: objects are defined once and insertions are ordered so line "
                "numbers stay correct.", "", _fence(plan.commands), "", "### Rollback", "",
                _fence(plan.rollback), "", "### Checks before (expect drop, and no FCR lines)", "",
                _fence(plan.pre_checks), "", "### Checks after (expect packet-tracer `Action: allow`)", "",
                _fence(plan.post_checks), ""]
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
    plan = b.plan
    by = "GAI scripts, driven by the GAI AI agent" if b.agent_notes else "GAI scripts (deterministic, no AI)"
    to_approve = plan is not None and bool(plan.commands)
    status = ("Pending the on-shift engineer's approval. Nothing has been changed on any firewall."
              if to_approve else "No change needed. Nothing has been changed on any firewall.")
    _table(doc, ["Item", "Value"], [
        ["FCR", b.fcr_id],
        ["Requested by", b.intent.requester if b.intent and b.intent.requester else "-"],
        ["Firewall", f"{fw.get('name')} ({fw.get('host')}), ASA {fw.get('version')} on {fw.get('model')}"],
        ["Prepared", b.prepared_text],
        ["Prepared by", by],
        ["Status", status],
    ])
    text, ok = decision(b)
    _status_line(doc, text, ok)

    doc.add_heading("1. Summary", level=1)
    rules = [r.model_dump() for r in plan.rules] if plan else []
    rows = []
    for i, f in enumerate(b.flows, 1):
        c, t = f["check"], f.get("trace") or {}
        pt = trace_label(t)
        rows.append([str(i), f["label"], flow_path(c), VERDICT_TEXT.get(c["verdict"], c["verdict"]), pt,
                     outcome(f, rules)])
    _table(doc, ["#", "Flow", "Path", "GAI rule check", "Packet-tracer", "Outcome"], rows)

    if b.intent:
        doc.add_heading("2. The request as read", level=1)
        doc.add_paragraph(f"From {b.intent.source_file}, read by {b.intent.read_by}.")
        _table(doc, ["Field", "Value"], [[k, v] for k, v in b.intent.fields.items()])
        _table(doc, ["Row", "As written (source | destination | service)", "Flow GAI checked"],
               [[str(f.row or "-"), f.as_written or "-", f.flow_arg()] for f in b.intent.flows])
        if b.intent.assets:
            doc.add_paragraph("Assets (baseline security table):")
            _table(doc, ["IP address", "As written in the FCR"], [list(a) for a in _assets(b.intent)])
        if b.intent.issues:
            doc.add_paragraph("Needs the requester / assumptions made:")
            for x in b.intent.issues:
                doc.add_paragraph(f"{x.severity}: row {x.row or '-'} {x.field} '{x.text}': {x.problem}",
                                  style="List Bullet")
        if b.intent.resolutions:
            doc.add_heading("Names resolved (DNS)", level=2)
            doc.add_paragraph("Looked up with the GAI VM's DNS servers (the same as the firewalls'). Check "
                              "the names with several, changing or CDN addresses before approving.")
            _table(doc, DNS_HEADER, _dns_rows(b.intent))
    if b.agent_notes:
        doc.add_heading("How the AI agent read the request", level=2)
        for line in b.agent_notes.strip().splitlines():
            if line.strip():
                doc.add_paragraph(line.strip().lstrip("-* ").strip(),
                                  style="List Bullet" if line.lstrip().startswith(("-", "*")) else None)

    doc.add_heading("3. Evidence and proof per flow", level=1)
    for i, f in enumerate(b.flows, 1):
        c, t, fp = f["check"], f.get("trace") or {}, f.get("plan") or {}
        doc.add_heading(f"Flow {i}: {f['label']}", level=2)
        doc.add_paragraph(f"Verdict: {VERDICT_TEXT.get(c['verdict'], c['verdict'])}. {c['reason']}")
        for loc in f.get("locations") or []:
            doc.add_paragraph(f"{loc['ip']}: {loc.get('note') or 'not found in NetBox'}", style="List Bullet")
        if f.get("proof"):
            doc.add_paragraph("Configuration on the firewall that decides this flow:")
            _code(doc, f["proof"])
        related = (c.get("partial_rules") or []) + ((c.get("outbound") or {}).get("partial_rules") or [])
        if related:
            doc.add_paragraph("Related rules (cover part of the flow):")
            _code(doc, [f"{r['acl']} line {r['line']}: {r['text']}" for r in related])
        if t:
            doc.add_paragraph(f"Packet-tracer on the firewall: {t.get('command')} -> {t.get('action')}"
                              + (f" ({t['drop_reason']})" if t.get("drop_reason") else "")
                              + (f". Full output: appendix A, flow {i}." if t.get("output") else ""))
            _status_line(doc, "Agrees with GAI's rule check." if t.get("agrees") else
                         "DISAGREES with GAI's rule check: engineer must investigate.", bool(t.get("agrees")))
            for m in t.get("matches") or []:
                doc.add_paragraph(f"Same as GAI: {m}", style="List Bullet")
            for d in t.get("disagreements") or []:
                doc.add_paragraph(f"Different: {d}", style="List Bullet")
            for n in t.get("notes") or []:
                doc.add_paragraph(f"Note: {n}", style="List Bullet")
        for w in fp.get("warnings") or []:
            doc.add_paragraph(f"Warning: {w}", style="List Bullet")
        if fp.get("status") == "ready":
            doc.add_paragraph("Allowed by new rule(s) " + ", ".join(str(n + 1) for n in fp.get("rules") or [])
                              + " in section 4.")
        elif fp:
            doc.add_paragraph(f"{outcome(f, rules)}: {fp.get('reason')}")

    doc.add_heading("4. Configuration to approve", level=1)
    if plan is None or not plan.commands:
        doc.add_paragraph("Nothing to configure.")
    if plan is not None and plan.commands:
        doc.add_paragraph(plan.reason)
        _table(doc, ["#", "ACL", "Where", "New rule", "Flows"], _rule_rows(plan))
        for note in [*_denied_notes(plan), *plan.internet]:
            _status_line(doc, note, False)
        doc.add_paragraph("Objects:")
        for o in plan.objects:
            doc.add_paragraph(o, style="List Bullet")
        doc.add_paragraph("Apply this block as it is: objects are defined once and insertions are ordered so "
                          "line numbers stay correct. Run the 'before' checks first and the 'after' checks "
                          "once applied.")
        _code(doc, plan.commands)
    if plan is not None and plan.commands:
        doc.add_heading("5. Rollback", level=1)
        _code(doc, plan.rollback)
        doc.add_heading("6. Checks before and after", level=1)
        doc.add_paragraph("Before: packet-tracer drops each flow and the ACLs hold no line for this FCR.")
        _code(doc, plan.pre_checks)
        doc.add_paragraph("After: packet-tracer allows each flow and the FCR remark is in place.")
        _code(doc, plan.post_checks)
        doc.add_heading("7. Approval", level=1)
        _table(doc, ["Role", "Name", "Decision", "Date"], [["On-shift engineer", "", "", ""],
                                                          ["Security", "", "", ""]])

    traced = [(i, f["trace"]) for i, f in enumerate(b.flows, 1) if (f.get("trace") or {}).get("output")]
    if traced:
        doc.add_heading("Appendix A. Packet-tracer output from the firewall", level=1)
        for i, t in traced:
            doc.add_heading(f"Flow {i}: {t.get('command')}", level=2)
            _code(doc, t["output"].strip().splitlines())
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out))
    return out
