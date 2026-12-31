"""QA campaign correctness batch: H-20 (service parser), C-17 (CSV formulas), C-25 (replay store)."""
from __future__ import annotations

import argparse
from pathlib import Path

import pytest

from gai.configstore.report import csv_safe
from gai.fcr.intent import parse_service


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        ("tcp 443 | redir disk0:/x", "unexpected character"),
        ("tcp/www;wr", "unexpected character"),
        ("tcp/-1", "cannot be negative"),
        ("tcp/0", "1 to 65535"),
        ("tcp/70000", "1 to 65535"),
        ("TCP 443, 8443", "one service at a time"),
        ("tcp 443 and 8443", "one service at a time"),
    ],
)
def test_service_parser_refuses_instead_of_guessing(value: str, problem: str) -> None:
    services, problems = parse_service(value)
    assert services == []
    assert problems and problem in problems[0][0] and problems[0][1] is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [("443", ("tcp", "443")), ("tcp/443", ("tcp", "443")), ("Oracle (1521)", ("tcp", "1521")),
     ("TCP 8000-8080", ("tcp", "8000-8080")), ("udp 53", ("udp", "53")), ("HTTPS", ("tcp", "443")),
     ("pop3", ("tcp", "110")), ("SSH (22)", ("tcp", "22"))],
)
def test_service_parser_still_reads_normal_services(value: str, expected: tuple[str, str]) -> None:
    services, _ = parse_service(value)
    assert services == [expected]


@pytest.mark.parametrize("cell", ['=HYPERLINK("http://198.51.100.9/x","x")', "+1", "-1+2", "@SUM(A1)", "\t=1", "\r=1"])
def test_csv_formula_cells_are_neutralised(cell: str) -> None:
    assert csv_safe(cell) == "'" + cell


@pytest.mark.parametrize("cell", ["sw-dc1-01", "FCR-2001", 12, -3, ""])
def test_csv_plain_cells_are_unchanged(cell: object) -> None:
    assert csv_safe(cell) == cell


def test_replay_without_configs_dir_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from gai.backups import cli

    monkeypatch.delenv("GAI_JOBS", raising=False)
    args = argparse.Namespace(configs_dir=None, replay=str(tmp_path), selectors=None, all_targets=True,
                              devices=None, parallel=None)
    result = cli.execute_fanout_cli(args, collector="device-backups-run", kind="config")
    text = result.model_dump_json()
    assert "--configs-dir" in text
    assert not any(r.status == "ok" for r in result.results)
