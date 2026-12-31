"""QA campaign batch: H-11 (form limits), H-15 (odd numeric ids), H-18 (log wording), H-23 (LIKE)."""
from __future__ import annotations

import logging
import pathlib

import pytest

from gai.api.read_store import _is_db_id, _like_escape

from .test_actions_api import _build_env, _make_docx

_EML = b"From: hod@example.com\r\nSubject: Approved\r\nDate: Mon, 30 Nov 2026 09:00:00 +0000\r\n\r\nOK\r\n"


def _form(**over: str) -> dict[str, str]:
    base = {"sd_ticket": "SD-1001", "email_subject": "Approved", "gcr_number": "GCR-1001",
            "gnoc_cr_number": "GNOCCR-1001", "business_reason": "QA", "rule_owner": "QA owner"}
    base.update(over)
    return base


@pytest.mark.parametrize(("text", "escaped"), [("50%", "50\\%"), ("a_b", "a\\_b"), ("c\\d", "c\\\\d"), ("plain", "plain")])
def test_like_escape(text: str, escaped: str) -> None:
    assert _like_escape(text) == escaped


@pytest.mark.parametrize(("text", "ok"), [("42", True), ("\u00b2", False), ("\u0663", False), ("1" * 19, False), ("12a", False)])
def test_is_db_id(text: str, ok: bool) -> None:
    assert _is_db_id(text) is ok


@pytest.mark.parametrize(("field", "limit"), [("gnoc_cr_number", 64), ("email_subject", 255), ("business_reason", 4000)])
def test_upload_text_fields_have_length_limits(tmp_path: pathlib.Path, field: str, limit: int) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    resp = client.post(
        "/api/v1/fcrs/upload",
        data=_form(**{field: "x" * (limit + 1)}),
        files=[("word_file", ("f.docx", _make_docx(), "application/octet-stream")),
               ("approval_emails", ("a.eml", _EML, "message/rfc822"))],
        headers=headers,
    )
    assert resp.status_code == 422


def test_upload_caps_approval_emails(tmp_path: pathlib.Path) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}"}
    files = [("word_file", ("f.docx", _make_docx(), "application/octet-stream"))]
    files += [("approval_emails", (f"a{i}.eml", _EML, "message/rfc822")) for i in range(11)]
    resp = client.post("/api/v1/fcrs/upload", data=_form(), files=files, headers=headers)
    assert resp.status_code == 422
    assert "At most 10 approval emails" in resp.text


def test_rejection_before_auth_is_not_called_unauthenticated(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    client, _store, _runner, kp, _audit = _build_env(tmp_path)
    headers = {"Authorization": f"Bearer {kp.mint_token(roles=['gai-engineer'])}",
               "Content-Type": "multipart/form-data; boundary=broken"}
    with caplog.at_level(logging.WARNING):
        client.post("/api/v1/fcrs/upload", content=b"--broken\r\nnot a part", headers=headers)
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("Rejected POST")]
    assert lines, "the rejection was not logged"
    assert all("unauthenticated" not in line for line in lines)
