"""Reading FCR Word documents, checking intents, and the evidence report."""
import subprocess
import sys
from pathlib import Path

import pytest
from docx import Document

from gai.fcr.intent import FcrFlow, FcrIntent, parse_address, parse_service, split_values, validate
from gai.fcr.report import combine_changes, load_run, render_docx, render_markdown, split_changes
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
    assert [(i.severity, i.row, i.text) for i in intent.issues] == [("error", 6, "jump-host01")]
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


def test_combined_config_orders_insertions_and_defines_objects_once():
    a = {"status": "ready", "commands": [
        "object network GAI_H_10.0.0.1", " host 10.0.0.1",
        "access-list A line 3 remark FCR-1", "access-list A line 4 extended permit tcp object GAI_H_10.0.0.1 any",
        "write memory"], "rollback": ["no access-list A extended permit tcp object GAI_H_10.0.0.1 any",
                                      "no access-list A remark FCR-1", "no object network GAI_H_10.0.0.1",
                                      "write memory"]}
    b = {"status": "ready", "commands": [
        "object network GAI_H_10.0.0.1", " host 10.0.0.1",
        "access-list A line 7 remark FCR-1", "access-list A line 8 extended permit udp object GAI_H_10.0.0.1 any",
        "access-list B remark FCR-1", "access-list B extended permit udp object GAI_H_10.0.0.1 any",
        "write memory"], "rollback": ["no object network GAI_H_10.0.0.1", "write memory"]}
    commands, rollback = combine_changes([a, b, {"status": "no_change"}])
    assert commands.count("object network GAI_H_10.0.0.1") == 1
    lines = [c for c in commands if c.startswith("access-list A line")]
    assert [c.split()[3] for c in lines] == ["7", "8", "3", "4"]  # highest insertion first
    assert commands[-3:] == ["access-list B remark FCR-1", "access-list B extended permit udp object "
                             "GAI_H_10.0.0.1 any", "write memory"]
    assert rollback == ["no access-list A extended permit tcp object GAI_H_10.0.0.1 any",
                        "no access-list A remark FCR-1", "no object network GAI_H_10.0.0.1", "write memory"]


def test_whole_fcr_from_word_to_evidence_report(tmp_path):
    run = tmp_path / "FCR-2001"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "run-all-asa-fcr-steps.py"), "--fcr-file", str(SAMPLE),
                        "--host", "fw-dc1-edge01", "--replay", str(LAB), "--skip-netbox", "--out-dir", str(run),
                        "--json"], cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr[-3000:]
    assert (run / "intent.json").exists() and (run / "FCR-2001-evidence.docx").exists()
    bundle = load_run(run)
    assert bundle.fcr_id == "FCR-2001" and len(bundle.flows) == 5
    assert all((f["trace"] or {}).get("agrees") for f in bundle.flows)
    normal, overrides = split_changes(bundle)
    assert [n for n, _ in overrides] == [5] and len(normal) == 3  # flow 2 is already allowed
    md = render_markdown(bundle)
    assert "Only with separate approval" in md and "jump-host01" in md
    combined = md.split("## Combined configuration")[1].split("### Combined rollback")[0]
    assert "DMZ_APP_DB" not in combined  # the explicit-deny override is never bundled
    doc = Document(str(render_docx(bundle, tmp_path / "report.docx")))
    text = "\n".join(p.text for p in doc.paragraphs)
    assert "4. Configuration to apply (all flows)" in text and "Nothing has been changed" in "\n".join(
        c.text for t in doc.tables for row in t.rows for c in row.cells)
