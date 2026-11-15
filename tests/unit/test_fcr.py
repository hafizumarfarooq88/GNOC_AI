"""Reading FCR Word documents, checking intents, and the evidence report."""
import subprocess
import sys
from pathlib import Path

import pytest
from docx import Document

from gai.fcr.intent import FcrFlow, FcrIntent, parse_address, parse_service, split_values, validate
from gai.fcr.report import load_run, render_docx, render_markdown
from gai.fcr.word import read_word_fcr

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "tests" / "fixtures" / "fcr" / "FCR-2001-sample.docx"
LAB = ROOT / "tests" / "fixtures" / "asa" / "demo"


@pytest.mark.parametrize(("text", "net", "problem"), [
    ("10.1.1.5", "10.1.1.5", False),
    ("10.1.1.5 (web01)", "10.1.1.5", False),
    ("10.1.1.0/24", "10.1.1.0/24", False),
    ("10.1.1.0 255.255.255.0", "10.1.1.0/24", False),
    ("10.1.1.7/24", "10.1.1.0/24", True),  # not a boundary: corrected, with a warning
    ("any", "0.0.0.0/0", True),
    ("10.1.1.1-10.1.1.9", None, True),
    ("web01.example.com", None, True),
])
def test_addresses(text, net, problem):
    got, why, _ = parse_address(text)
    assert got == net and bool(why) == problem


def test_cells_with_several_values():
    assert split_values("10.1.1.5 10.1.1.6\n10.2.0.0 255.255.0.0, 10.3.3.3 (db)") == [
        "10.1.1.5", "10.1.1.6", "10.2.0.0 255.255.0.0", "10.3.3.3 (db)"]


@pytest.mark.parametrize(("text", "hint", "want", "warns"), [
    ("TCP 443", "", [("tcp", "443")], False),
    ("443/tcp", "", [("tcp", "443")], False),
    ("HTTPS", "", [("tcp", "443")], False),
    ("443", "", [("tcp", "443")], True),  # protocol assumed
    ("443", "udp", [("udp", "443")], False),
    ("TCP 8000-8080", "", [("tcp", "8000-8080")], False),
    ("Oracle DB (1521)", "", [("tcp", "1521")], False),
    ("DNS", "", [("udp", "53")], True),
    ("ICMP", "", [("icmp", "any")], False),
    ("any", "", [("ip", "any")], True),
    ("frobnicate", "", [], True),
])
def test_services(text, hint, want, warns):
    got, problems = parse_service(text, hint)
    assert got == want and bool(problems) == warns


def test_sample_fcr_is_read():
    intent = read_word_fcr(SAMPLE)
    assert (intent.fcr_id, intent.requester) == ("FCR-2001", "Web Platform Team")
    assert intent.title == "DMZ application access for the web platform"
    assert [f.flow_arg() for f in intent.flows] == [
        "10.10.0.25,10.20.20.30,tcp,8443", "10.10.0.25,10.20.10.10,tcp,443", "203.0.113.10,10.20.20.30,tcp,8443",
        "10.20.10.10,10.50.1.10,tcp,873", "10.10.0.25,10.20.20.50,tcp,1521"]
    assert intent.flows[3].as_written == "10.20.10.10 | 10.50.1.10 | rsync (873)"
    assert [(i.severity, i.row, i.text) for i in intent.issues] == [
        ("error", 6, "jump-host01"), ("warning", None, "10.10.0.40")]  # 10.10.0.40: a flow written in the notes
    assert any("10.10.0.40" in n for n in intent.notes)  # left for a person or the agent
    assert validate(intent) == []


def test_other_layouts(tmp_path):
    doc = Document()
    doc.add_paragraph("FCR No: FCR-3001")
    t = doc.add_table(rows=1, cols=4)
    t.rows[0].cells[0].text, t.rows[0].cells[1].text = "Requester", "Ops"
    t.rows[0].cells[2].text, t.rows[0].cells[3].text = "Purpose", "Monitoring"
    t = doc.add_table(rows=2, cols=4)
    for cell, text in zip(t.rows[0].cells, ("Source Zone", "Src IP", "Dst IP", "Service"), strict=True):
        cell.text = text
    for cell, text in zip(t.rows[1].cells, ("inside", "10.1.1.5, 10.1.1.6", "10.2.2.8", "TCP 443, 8443"),
                          strict=True):
        cell.text = text
    path = tmp_path / "fcr.docx"
    doc.save(str(path))
    intent = read_word_fcr(path)
    assert (intent.fcr_id, intent.requester, intent.purpose) == ("FCR-3001", "Ops", "Monitoring")
    assert sorted(f.flow_arg() for f in intent.flows) == [
        "10.1.1.5,10.2.2.8,tcp,443", "10.1.1.5,10.2.2.8,tcp,8443",
        "10.1.1.6,10.2.2.8,tcp,443", "10.1.1.6,10.2.2.8,tcp,8443"]


def test_document_without_a_flows_table(tmp_path):
    doc = Document()
    doc.add_paragraph("Please open 10.1.1.5 to 10.2.2.8 on 443. FCR-4001")
    path = tmp_path / "fcr.docx"
    doc.save(str(path))
    intent = read_word_fcr(path)
    assert intent.fcr_id == "FCR-4001" and not intent.flows
    assert any(i.field == "document" and i.severity == "error" for i in intent.issues)


def test_validate_catches_hand_edits():
    intent = FcrIntent(flows=[FcrFlow(source="10.1.1.300", destination="10.2.2.0/24", port="http"),
                              FcrFlow(source="10.1.1.5", destination="10.2.2.1/24", protocol="sctp")])
    problems = {(i.field, i.text) for i in validate(intent)}
    assert {("fcr_id", ""), ("source", "10.1.1.300"), ("port", "http"), ("destination", "10.2.2.1/24"),
            ("protocol", "sctp")} <= problems


def test_whole_fcr_from_word_to_evidence_report(tmp_path):
    run = tmp_path / "FCR-2001"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "run-all-asa-fcr-steps.py"), "--fcr-file", str(SAMPLE),
                        "--host", "fw-dc1-edge01", "--replay", str(LAB), "--skip-netbox", "--out-dir", str(run),
                        "--json"], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-3000:]
    assert (run / "intent.json").exists()
    reports = list(run.glob("FCR-2001_20??-??-??_????UTC_evidence.docx"))
    assert len(reports) == 1 and Path(str(reports[0]).replace("_evidence.docx", "_config.txt")).exists()
    bundle = load_run(run)
    assert bundle.fcr_id == "FCR-2001" and len(bundle.flows) == 5
    assert all((f["trace"] or {}).get("agrees") for f in bundle.flows)
    plan = bundle.plan
    assert plan is not None and plan.status == "ready" and (run / "change.json").exists()
    assert [d.flows for d in plan.previously_denied] == [[5]]  # prepared above the deny, and quoted
    assert [f["plan"]["status"] for f in bundle.flows].count("no_change") >= 1  # flow 2 is already allowed
    assert any("DMZ_APP_DB" in c for c in plan.commands)
    md = render_markdown(bundle)
    assert "PREVIOUSLY DENIED by" in md and "jump-host01" in md and "**Decision:**" in md
    allowed = next(f for f in bundle.flows if f["check"]["verdict"] == "permitted")
    assert any(line.startswith("access-group ") for line in allowed["proof"])
    assert allowed["trace"]["output"].count("Phase:") >= 3  # the full packet-tracer output is kept
    doc = Document(str(render_docx(bundle, tmp_path / "report.docx")))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "4. Configuration to approve" in text and "Appendix A. Packet-tracer output" in text
    assert "Nothing has been changed" in "\n".join(c.text for t in doc.tables for row in t.rows for c in row.cells)


def _form(path, flows, header=("FCR-2002", "Web Platform Team", "", "", "", "New", "Normal", "")):
    """A document laid out like the Afiniti FCR form (labels in the first row, boxes under headings)."""
    doc = Document()
    doc.add_paragraph("FIREWALL CHANGE REQUEST FORM")
    t = doc.add_table(rows=2, cols=8)
    labels = ("Unique ID (to be filled by SD)", "Requester's Name", "Requester's Phone#", "Requester's Email",
              "Department", "Request Type:\nNew/Additional/Delete", "Change Category:\nNormal/Temporary/Emergency",
              "Date of Request/\nProposed Change Date/Expiration Date")
    for cell, text in zip(t.rows[0].cells, labels, strict=True):
        cell.text = text
    for cell, text in zip(t.rows[1].cells, header, strict=True):
        cell.text = text
    doc.add_paragraph("PROJECT SUMMARY (Mention the detailed background of the project due to which this change "
                      "is required):")
    doc.add_paragraph("Release of the API tier; the backup host 10.30.0.9 also polls it.")
    doc.add_paragraph("FIREWALL RULE REQUEST:")
    cols = ("#", "Source Address\n/Subnet Mask", "Destination Address\n/Subnet Mask", "Destination Port",
            "Protocol (TCP/UDP)", "Action: Deny/Permit", "Rule: Add/Remove/Modify", "Description")
    t = doc.add_table(rows=1, cols=8)
    for cell, text in zip(t.rows[0].cells, cols, strict=True):
        cell.text = text
    for row in [*flows, ("9", "", "", "", "", "", "", "")]:  # the form's empty numbered row
        for cell, text in zip(t.add_row().cells, row, strict=True):
            cell.text = text
    doc.add_paragraph("BUSINESS JUSTIFICATION: This is not PROJECT SUMMARY, but this should explain why this "
                      "change is necessary")
    doc.add_table(rows=1, cols=1).rows[0].cells[0].text = "Customers need the new API."
    doc.add_paragraph("FIREWALL BASELINE SECURITY (FBS): (Fill all the fields in the below table for all assets "
                      "involved in the FCR)")
    t = doc.add_table(rows=2, cols=4)
    for cell, text in zip(t.rows[0].cells, ("IP Address", "NAT IP", "Server Details", "SMBv1 Disabled"),
                          strict=True):
        cell.text = text
    for cell, text in zip(t.rows[1].cells, ("10.10.0.25", "", "client", "Y"), strict=True):
        cell.text = text
    doc.add_paragraph("The following section is to be completed by GNOC/IT Security staff:")
    doc.add_table(rows=1, cols=2).rows[0].cells[1].text = "Change Request Number: 10.99.99.99"
    doc.save(str(path))
    return path


def test_the_fcr_form_layout(tmp_path):
    intent = read_word_fcr(_form(tmp_path / "form.docx", [
        ("1", "10.10.0.25", "10.20.20.30", "8443, 9443", "TCP", "Permit", "Add", "App API"),
        ("2", "10.10.0.0/24", "10.20.10.10", "53", "TCP/UDP", "", "", "DNS"),
        ("3", "10.10.0.25", "10.20.20.50", "1521", "TCP", "Deny", "Add", "block"),
        ("4", "10.10.0.26", "10.20.20.30", "22", "TCP", "Permit", "Remove", "old rule"),
        ("5", "10.10.0.27", "10.20.20.30", "4317\n4318", "TCP\nUDP", "Permit", "Add", "one per line"),
    ]))
    assert (intent.fcr_id, intent.requester, intent.purpose) == ("FCR-2002", "Web Platform Team",
                                                                 "Customers need the new API.")
    assert intent.fields["Request Type"] == "New" and "PROJECT SUMMARY" in intent.fields
    assert [f.flow_arg() for f in intent.flows] == [
        "10.10.0.25,10.20.20.30,tcp,8443", "10.10.0.25,10.20.20.30,tcp,9443",
        "10.10.0.0/24,10.20.10.10,tcp,53", "10.10.0.0/24,10.20.10.10,udp,53",
        "10.10.0.27,10.20.20.30,tcp,4317", "10.10.0.27,10.20.20.30,udp,4317",
        "10.10.0.27,10.20.20.30,tcp,4318", "10.10.0.27,10.20.20.30,udp,4318"]
    assert not any(i.row == 5 for i in intent.issues if i.field == "service")  # nothing assumed
    problems = {(i.row, i.field, i.text): i.severity for i in intent.issues}
    assert problems[(3, "action", "Deny")] == "error" and problems[(4, "rule", "Remove")] == "error"
    assert problems[(2, "action", "")] == "warning"  # blank action: taken as permit
    assert problems[(None, "document", "10.30.0.9")] == "warning"  # written in prose, in no flow
    assert problems[(None, "assets", "10.20.20.30")] == "warning"  # no baseline security row
    assert not any("10.99.99.99" in (i.text + i.problem) for i in intent.issues)  # the reviewers' part
    assert intent.assets == [{"IP Address": "10.10.0.25", "Server Details": "client", "SMBv1 Disabled": "Y"}]
    assert "This is not PROJECT SUMMARY" not in str(intent.model_dump())  # the form's hint is not a value


def test_the_blank_form_and_a_temporary_change(tmp_path):
    blank = read_word_fcr(_form(tmp_path / "blank.docx", [], header=("",) * 8))
    assert blank.fcr_id == "blank" and not blank.flows  # the service desk hasn't numbered it yet
    assert not blank.errors and blank.issues[0].field == "fcr_id"  # no errors for the form's empty rows
    temp = read_word_fcr(_form(tmp_path / "temp.docx", [("1", "10.10.0.25", "10.20.20.30", "443", "TCP",
                                                         "Permit", "Add", "")],
                               header=("FCR-2003", "Ops", "", "", "", "Delete", "Temporary", "-/-/2026-12-31")))
    assert not temp.flows and any(i.field == "rule" and i.severity == "error" for i in temp.issues)
    assert any("2026-12-31" in i.problem for i in temp.issues if i.field == "change category")


def test_a_drop_only_at_delivery_is_labelled_as_such():
    from gai.asa.review import trace_label
    phases = [{"type": "ACCESS-LIST", "result": "ALLOW"}, {"type": "ROUTE-LOOKUP", "result": "ALLOW"}]
    t = {"action": "drop", "drop_reason": "(no-adjacency) No valid adjacency", "agrees": True, "phases": phases}
    assert trace_label(t).startswith("policy allows; dropped only because the host does not answer ARP")
    denied = {**t, "phases": [*phases, {"type": "ACCESS-LIST", "result": "DROP"}]}
    assert trace_label(denied) == "drop"
    assert trace_label({**t, "agrees": False}).endswith("(DISAGREES)") and trace_label({}) == "not run"


def test_another_document_with_the_same_fcr_number_gets_its_own_folder(tmp_path):
    def run(name):
        doc = _form(tmp_path / name, [("1", "10.10.0.25", "10.20.10.10", "443", "TCP", "Permit", "Add", "")])
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "run-all-asa-fcr-steps.py"), "--fcr-file",
                               str(doc), "--host", "fw-dc1-edge01", "--replay", str(LAB), "--skip-netbox"],
                              cwd=tmp_path, capture_output=True, text=True, timeout=300,
                              env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin"})
    for name in ("first.docx", "second.docx", "second.docx"):
        r = run(name)
        assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    runs = tmp_path / "output" / "fcr"
    assert (runs / "FCR-2002" / "flow1-check.json").exists()  # the first document's evidence is kept
    assert sorted(p.name for p in runs.iterdir() if p.name != "_intake") == ["FCR-2002", "FCR-2002_second"]
