"""QA-H-14/16/19 guard: error-page headers, Alloy redaction templates, refresh-token rotation."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_caddy_error_responses_keep_the_security_headers() -> None:
    text = (ROOT / "deploy/caddy/Caddyfile").read_text()
    snippet = text[text.index("(gai_common_headers)"):]
    snippet = snippet[: snippet.index("\n}\n") + 3]
    assert "handle_errors" in snippet and "import gai_security_headers" in snippet


def test_alloy_redaction_has_no_unexpanded_templates() -> None:
    text = (ROOT / "deploy/alloy/config.alloy").read_text()
    assert "${1}" not in text


def test_refresh_tokens_rotate_for_the_portal() -> None:
    realm = json.loads((ROOT / "deploy/keycloak/gai-realm.json").read_text())
    assert realm.get("revokeRefreshToken") is True and realm.get("refreshTokenMaxReuse") == 0
    assert ".revokeRefreshToken = true" in (ROOT / "install.sh").read_text()
