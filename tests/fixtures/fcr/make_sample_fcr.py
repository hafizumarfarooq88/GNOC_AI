"""Build the sample FCR Word document used by the tests and both demos.

    python tests/fixtures/fcr/make_sample_fcr.py

Made-up addresses on the synthetic ASA in tests/fixtures/asa/demo (private ranges and RFC 5737).
Each row exercises one case: already allowed, new inbound + outbound rules, outbound only,
policy-routed, explicit deny, and a host name the deterministic import can't use. The notes
ask for one more flow in free text, which only a person or the AI agent will pick up.
"""
from pathlib import Path

from docx import Document
from docx.shared import Pt

OUT = Path(__file__).with_name("FCR-2001-sample.docx")

FIELDS = [
    ("FCR Number", "FCR-2001"),
    ("Title", "DMZ application access for the web platform"),
    ("Requested by", "Web Platform Team"),
    ("Request date", "2026-10-20"),
    ("Data centre", "DC1"),
    ("Firewall(s)", "FW-DC1-EDGE01"),
    ("Business justification", "Launch of the customer portal v2: users, the partner API and nightly "
                               "backups must reach the new application tier."),
    ("Change window", "2026-10-24 22:00-23:00"),
    ("Risk", "Low"),
]

FLOWS = [
    ("1", "10.10.0.25", "Inside (users)", "10.20.20.30", "DMZ-App", "8443", "TCP", "Portal users to the app API"),
    ("2", "10.10.0.25", "Inside (users)", "10.20.10.10", "DMZ-Web", "HTTPS", "TCP", "Portal users to the web tier"),
    ("3", "203.0.113.10", "Partner", "10.20.20.30", "DMZ-App", "8443", "TCP", "Partner API calls"),
    ("4", "10.20.10.10", "DMZ-Web", "10.50.1.10", "Backup DC", "rsync (873)", "", "Nightly backup of the web tier"),
    ("5", "10.10.0.25", "Inside (users)", "10.20.20.50", "DMZ-App DB", "Oracle DB (1521)", "",
     "Reporting queries"),
    ("6", "jump-host01", "Inside (admins)", "10.20.10.10\n10.20.10.11", "DMZ-Web", "SSH", "TCP",
     "Administration"),
]

NOTES = [
    "Notes from the requester:",
    "The monitoring server 10.10.0.40 also needs SSH (TCP 22) to the web server 10.20.10.10 for "
    "health checks. Please include it in this change.",
    "Rollback: remove the rules added by this FCR.",
]


def build(path: Path = OUT) -> Path:
    doc = Document()
    doc.styles["Normal"].font.size = Pt(10)
    doc.add_heading("Firewall Change Request (FCR)", level=0)
    doc.add_heading("1. Request details", level=1)
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    for label, value in FIELDS:
        cells = t.add_row().cells
        cells[0].text, cells[1].text = label, value
    doc.add_heading("2. Requested flows", level=1)
    header = ("#", "Source IP", "Source Zone", "Destination IP", "Destination Zone", "Port / Service",
              "Protocol", "Description")
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    for cell, text in zip(t.rows[0].cells, header, strict=True):
        cell.text = text
    for row in FLOWS:
        for cell, text in zip(t.add_row().cells, row, strict=True):
            cell.text = text
    doc.add_heading("3. Additional information", level=1)
    for line in NOTES:
        doc.add_paragraph(line)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(path))
    return path


if __name__ == "__main__":
    print(build())
