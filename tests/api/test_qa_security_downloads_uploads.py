"""QA campaign 2026-12 (Claude, sections F02/F04/F05): upload and download defects.

Uses the in-memory store and runner from ``test_actions_api`` so no Postgres or Temporal is
needed. Each xfail turns green when its finding is fixed.
"""
from __future__ import annotations

import io
import pathlib
import zipfile

import pytest
from docx import Document

from .test_actions_api import _build_env, _make_docx

_EML = b"From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nOK\r\n"


def _upload(client, headers, *, word_name: str, word: bytes, email_name: str = "hod.eml", cr: str):  # type: ignore[no-untyped-def]
    return client.post(
        "/api/v1/fcrs/upload",
        data={
            "sd_ticket": "SD-QA-1",
            "email_subject": "Approved",
            "gcr_number": "GCR-QA-1",
            "gnoc_cr_number": cr,
            "business_reason": "QA",
            "rule_owner": "QA owner",
        },
        files=[
            ("word_file", (word_name, word, "application/octet-stream")),
            ("approval_emails", (email_name, _EML, "message/rfc822")),
        ],
        headers=headers,
    )


def _docx_without_fcr_number() -> bytes:
    doc = Document()
    table = doc.add_table(rows=2, cols=6)
    for idx, head in enumerate(["Source IP", "Destination IP", "Port/Service", "Protocol", "Action", "Rule"]):
        table.cell(0, idx).text = head
    for idx, val in enumerate(["192.0.2.10", "198.51.100.20", "443", "TCP", "Permit", "Add"]):
        table.cell(1, idx).text = val
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _docx_with_extra_members(extra: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_make_docx())) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        for name, data in extra.items():
            zout.writestr(name, data)
    return out.getvalue()


@pytest.mark.xfail(
    strict=True,
    reason="QA-H-3: attachment download returns HTTP 500 when the uploaded file name is not Latin-1 "
    "(Content-Disposition built from the raw name)",
)
def test_attachment_download_with_non_ascii_filename_succeeds(tmp_path: pathlib.Path) -> None:
    client, store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    resp = _upload(client, headers, word_name="\u0637\u0644\u0628.docx", word=_make_docx(), cr="GNOC-CR-QA-3")
    assert resp.status_code == 202
    fcr_id = resp.json()["fcr_id"]
    att = store.attachments[fcr_id][0]
    try:
        dl = client.get(f"/api/v1/fcrs/{fcr_id}/attachments/{att.id}", headers=headers)
    except UnicodeEncodeError:
        pytest.fail("server raised UnicodeEncodeError building Content-Disposition")
    assert dl.status_code == 200
    assert dl.headers["content-disposition"].startswith("attachment;")


@pytest.mark.xfail(
    strict=True,
    reason="QA-H-4: a Word FCR with no FCR number is stored with the API's temp file name "
    "(gai-intake-xxxx) as fcr_number instead of falling back to the GNOC CR number",
)
def test_upload_without_fcr_number_falls_back_to_gnoc_cr(tmp_path: pathlib.Path) -> None:
    client, store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    resp = _upload(client, headers, word_name="request.docx", word=_docx_without_fcr_number(), cr="GNOC-CR-QA-4")
    assert resp.status_code == 202
    stored = store.fcrs[resp.json()["fcr_id"]].fcr_number
    assert stored is not None
    assert not stored.startswith("gai-intake-")
    assert stored == "GNOC-CR-QA-4"


@pytest.mark.xfail(
    strict=True,
    reason="QA-H-4: Word preview prefills the API's temp file name (gai-preview-xxxx) as FCR number",
)
def test_preview_without_fcr_number_does_not_leak_temp_name(tmp_path: pathlib.Path) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    resp = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("request.docx", _docx_without_fcr_number(), "application/octet-stream")},
        headers=headers,
    )
    assert resp.status_code == 200
    assert not (resp.json()["fcr_number"] or "").startswith("gai-preview-")


@pytest.mark.xfail(
    strict=True,
    reason="QA-H-5: .docx with embedded OLE objects or ActiveX controls is accepted and later "
    "served to reviewers",
)
@pytest.mark.parametrize(
    "member",
    ["word/embeddings/oleObject1.bin", "word/activeX/activeX1.bin"],
)
def test_preview_refuses_embedded_active_content(tmp_path: pathlib.Path, member: str) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    data = _docx_with_extra_members({member: b"\xd0\xcf\x11\xe0qa-active-content"})
    resp = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("embedded.docx", data, "application/octet-stream")},
        headers=headers,
    )
    assert resp.status_code == 422


def test_document_xml_entities_are_not_expanded(tmp_path: pathlib.Path) -> None:
    """XXE regression guard: an external entity in word/document.xml never reaches the prefill."""
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    marker = tmp_path / "marker.txt"
    marker.write_text("QA-XXE-MARKER", encoding="utf-8")
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_make_docx())) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "word/document.xml":
                decl = f'<!DOCTYPE x [<!ENTITY e SYSTEM "file://{marker}">]>'.encode()
                data = data.replace(b"<w:document", decl + b"<w:document", 1).replace(b"FCR-8100", b"&e;", 1)
            zout.writestr(item, data)
    resp = client.post(
        "/api/v1/fcrs/preview-word",
        files={"word_file": ("xxe.docx", out.getvalue(), "application/octet-stream")},
        headers=headers,
    )
    assert "QA-XXE-MARKER" not in resp.text
