"""Unit tests for the shared FcrIntake validation contract in gai.fcr.intake."""
from __future__ import annotations

import datetime
import uuid

import pytest

from gai.fcr.intake import FcrIntake, IntakeAttachment
from gai.fcr.intent import FcrFlow


def _future_date() -> datetime.date:
    return datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days=14)


def _sample_flow() -> FcrFlow:
    return FcrFlow(
        row=1,
        source="192.0.2.10",
        destination="198.51.100.20",
        protocol="tcp",
        port="443",
        description="Partner API access",
    )


def test_word_upload_intake_validates_required_fields() -> None:
    intake = FcrIntake(
        source="word_upload",
        sd_ticket="SD-101",
        email_subject="FW: Approved Partner Connectivity",
        gcr_number="GCR-0001",
        gnoc_cr_number="GNOC-CR-0001",
        uploaded_by="eng1@example.com",
        fcr_number="FCR-2001",
        summary="Partner HTTPS access",
        requester="Web Team",
        business_reason="Customer portal partner API",
        rule_owner="Web Platform Owner",
        access_until=_future_date(),
        flows=[_sample_flow()],
        standard_fields={"rule_owner": "Web Platform Owner", "gcr_number": "GCR-0001"},
        attachments=[
            IntakeAttachment(
                kind="fcr_word",
                original_name="FCR-2001.docx",
                stored_name=uuid.uuid4(),
                media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                size=1024,
                sha256="a" * 64,
                uploaded_by="eng1@example.com",
            )
        ],
    )
    assert intake.resolved_status == "received"

    with pytest.raises(ValueError, match="sd_ticket"):
        FcrIntake(
            source="word_upload",
            sd_ticket=None,
            email_subject="Approved",
            gcr_number="GCR-0001",
            gnoc_cr_number="GNOC-CR-0001",
            summary="Missing SD ticket",
            business_reason="Reason",
            rule_owner="Owner",
            flows=[_sample_flow()],
        )

    with pytest.raises(ValueError, match="email_subject"):
        FcrIntake(
            source="word_upload",
            sd_ticket="SD-101",
            email_subject="",
            gcr_number="GCR-0001",
            gnoc_cr_number="GNOC-CR-0001",
            summary="Missing subject",
            business_reason="Reason",
            rule_owner="Owner",
            flows=[_sample_flow()],
        )

    with pytest.raises(ValueError, match="business_reason"):
        FcrIntake(
            source="word_upload",
            sd_ticket="SD-101",
            email_subject="Approved",
            gcr_number="GCR-0001",
            gnoc_cr_number="GNOC-CR-0001",
            summary="Missing reason",
            business_reason=None,
            rule_owner="Owner",
            flows=[_sample_flow()],
        )


def test_jira_missing_rule_owner_enters_needs_clarification() -> None:
    intake = FcrIntake(
        source="jira",
        jira_key="GNOC-55",
        gcr_number="GCR-55",
        gnoc_cr_number="GNOC-CR-55",
        summary="Jira ticket awaiting rule owner",
        business_reason="Partner API",
        rule_owner=None,
        flows=[_sample_flow()],
    )
    assert intake.resolved_status == "needs_clarification"


def test_rejects_past_access_until_and_non_standard_fields() -> None:
    yesterday = datetime.datetime.now(datetime.UTC).date() - datetime.timedelta(days=1)
    with pytest.raises(ValueError, match="access_until"):
        FcrIntake(
            source="jira",
            jira_key="GNOC-56",
            gcr_number="GCR-56",
            gnoc_cr_number="GNOC-CR-56",
            summary="Past expiry",
            business_reason="Partner API",
            rule_owner="Owner",
            access_until=yesterday,
            flows=[_sample_flow()],
        )

    with pytest.raises(ValueError, match="STANDARD_FCR_FIELDS"):
        FcrIntake(
            source="jira",
            jira_key="GNOC-57",
            gcr_number="GCR-57",
            gnoc_cr_number="GNOC-CR-57",
            summary="Bad field key",
            business_reason="Partner API",
            rule_owner="Owner",
            flows=[_sample_flow()],
            standard_fields={"customfield_99999": "raw"},
        )
