"""QA PR #19: sample-ticket preview lines stay transient, and live STEP lines reach the browser.

C3 says sample-ticket values travel only as Valkey stream lines. The worker runs scripts through
``gai.steps``, which echoes child stderr to its own stderr (container logs), can tee it to a log
file, and keeps it as the error text of a failed run (Temporal history, worker_idempotency ledger).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import responses

from gai.api.admin.integrations import _parse_valkey_message
from gai.secrets import Credential
from gai.steps import _stream_with_cancel
from gai.ticketing.jira_cloud.client import JiraClient, JiraHttpError

CANARY = "CANARY-SAMPLE-SUMMARY-7731"

_CHILD = (
    "import json, sys\n"
    "print('STEP ' + json.dumps({'id': 'auth', 'status': 'pass'}), file=sys.stderr, flush=True)\n"
    f"print('PREVIEW ' + json.dumps({{'rows': [{{'value': '{CANARY}'}}]}}), file=sys.stderr, flush=True)\n"
    "print('boom: not json')\n"
    "sys.exit(3)\n"
)


def test_preview_lines_reach_on_line_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    seen: list[str] = []
    log = tmp_path / "run.log"

    rc, out, err, cancelled = _stream_with_cancel(
        [sys.executable, "-c", _CHILD], "child", log, on_line=seen.append
    )

    assert rc == 3 and not cancelled
    assert any(line.startswith("PREVIEW ") and CANARY in line for line in seen)
    # Never kept in the stderr buffer that becomes a failed run's error text (history, ledger).
    assert CANARY not in err
    assert "STEP " in err, "ordinary stderr lines are still kept"
    # Never echoed to the worker's own stderr/stdout (container logs) or teed to the log file.
    captured = capsys.readouterr()
    assert CANARY not in captured.err and CANARY not in captured.out
    assert CANARY not in log.read_text(encoding="utf-8")
    assert CANARY not in out


def test_parser_reads_step_lines_as_forwarded_by_the_worker() -> None:
    step = {"id": "auth", "label": "Sign-in", "status": "pass", "summary": "ok"}
    # gai.steps forwards child stderr as "    | <line>"; the SSE parser must see through it.
    event = _parse_valkey_message(json.dumps({"type": "line", "text": "    | STEP " + json.dumps(step)}))
    assert event == {"kind": "step", "step": step}

    preview = {"rows": [{"field": "Summary", "value": "x"}]}
    event = _parse_valkey_message(json.dumps({"type": "line", "text": "PREVIEW " + json.dumps(preview)}))
    assert event == {"kind": "preview", "rows": preview["rows"]}

    event = _parse_valkey_message(json.dumps({"type": "line", "text": "    | plain"}))
    assert event == {"kind": "line", "text": "plain"}


@responses.activate
@pytest.mark.parametrize("cloud_id", ["../../evil", "abc?x=1", "", "00000000-0000-4000-8000-00000000123"])
def test_scoped_token_refuses_non_uuid_cloud_id(cloud_id: str) -> None:
    responses.add(
        responses.GET,
        "https://example.atlassian.net/_edge/tenant_info",
        json={"cloudId": cloud_id},
        status=200,
    )
    client = JiraClient(
        site_url="https://example.atlassian.net",
        token_type="scoped",
        credential=Credential(username="gai-bot@example.com", password="fake-scoped-token"),
    )
    with pytest.raises(JiraHttpError):
        client.resolve_api_base()
