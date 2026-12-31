"""QA-C-9: masked tags are keyed per installation, and the key change does not cause false drift."""
from __future__ import annotations

import argparse
import datetime
import hashlib
from pathlib import Path

import pytest

from gai.drivers.ios import mask_ios_secrets
from gai.masking_key import blank_masked_tags, mask_key_since, masked_digest


def _tag(text: str) -> str:
    return text.split("sha256:")[1][:8]


def test_masked_tag_does_not_confirm_a_guessed_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_MASK_KEY", "installation-key-for-tests-only")
    tag = _tag(mask_ios_secrets("snmp-server community public RO\n"))
    assert hashlib.sha256(b"public").hexdigest()[:8] != tag


def test_same_secret_same_tag_inside_one_installation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_MASK_KEY", "k1-for-tests-only")
    assert masked_digest("s3cret") == masked_digest("s3cret")
    first = masked_digest("s3cret")
    monkeypatch.setenv("GAI_MASK_KEY", "k2-for-tests-only")
    assert masked_digest("s3cret") != first


def test_without_a_key_the_old_tag_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GAI_MASK_KEY", raising=False)
    assert masked_digest("public") == hashlib.sha256(b"public").hexdigest()[:8]


def test_blank_masked_tags() -> None:
    text = "enable secret 5 <masked sha256:0a1b2c3d>\nhostname sw1\n"
    assert blank_masked_tags(text) == "enable secret 5 <masked>\nhostname sw1\n"


def test_mask_key_since(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GAI_MASK_KEY", "k")
    monkeypatch.setenv("GAI_MASK_KEY_SINCE", "2026-12-31T23:10:00Z")
    assert mask_key_since() == datetime.datetime(2026, 12, 31, 23, 10, tzinfo=datetime.UTC)
    monkeypatch.delenv("GAI_MASK_KEY")
    assert mask_key_since() is None


def test_manual_store_without_key_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from gai.backups import cli

    monkeypatch.setenv("GAI_DATABASE_URL", "postgresql+psycopg://u:p@127.0.0.1:1/gai")
    monkeypatch.delenv("GAI_MASK_KEY", raising=False)
    monkeypatch.delenv("GAI_TEMPORAL_ADDRESS", raising=False)
    args = argparse.Namespace(configs_dir=str(tmp_path), replay=None, selectors=None, all_targets=True,
                              devices=None, parallel=None)
    result = cli.execute_fanout_cli(args, collector="device-backups-run", kind="config")
    assert "GAI_MASK_KEY" in result.model_dump_json()
