"""Unit and Hypothesis property tests for WP-20 T8 (gai.configstore + CLI scripts)."""
from __future__ import annotations

import csv
import datetime
import gzip
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from gai.configstore.diff import diff_configs
from gai.configstore.drift import (
    FcrChangeContext,
    match_changed_lines_to_fcrs,
    resolve_drift,
)
from gai.configstore.report import (
    ChangedVersionEvidence,
    DeviceEvidenceSummary,
    DriftResolutionInfo,
    EvidenceReport,
    MatchedFcrInfo,
    render_evidence_csv,
    render_evidence_html,
)
from gai.configstore.retention import (
    RetentionCandidate,
    RetentionPolicy,
    select_prunable_items,
)
from gai.configstore.store import (
    config_storage_paths,
    mask_for_platform,
    normalise_for_platform,
    read_gzip_text,
    resolve_stored_path,
    store_config_artifact,
    store_fmc_policy_export,
    write_gzip_atomic,
)
from gai.drivers.base import ConfigArtifact
from gai.metrics_textfile import write_config_drift_metrics
from gai.worker.allowlist import ALLOWED_SCRIPTS, ScriptValidationError, validate_script_call

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures"

_PLAIN_TOKEN = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=6,
    max_size=24,
)


class _FakeConn:
    """Minimal mock psycopg connection for unit testing store/drift DB orchestration."""

    def __init__(self, *, handlers: list[Any] | None = None) -> None:
        self.executed: list[tuple[str, Any]] = []
        self._handlers = list(handlers or [])
        self._idx = 0

    def execute(self, query: str, params: Any = None) -> MagicMock:
        self.executed.append((query, params))
        cur = MagicMock()
        if self._idx < len(self._handlers):
            val = self._handlers[self._idx]
            self._idx += 1
            if callable(val):
                val = val(query, params)
            if isinstance(val, list):
                cur.fetchall.return_value = val
                cur.fetchone.return_value = val[0] if val else None
            else:
                cur.fetchone.return_value = val
                cur.fetchall.return_value = [val] if val is not None else []
        else:
            cur.fetchone.return_value = None
            cur.fetchall.return_value = []
        return cur

    def transaction(self) -> Any:
        conn = self

        class _Tx:
            def __enter__(self) -> _FakeConn:
                return conn

            def __exit__(self, *args: object) -> None:
                return None

        return _Tx()


# ---------------------------------------------------------------------------
# 1. Hypothesis property tests: timestamp-only changes & masking idempotency
# ---------------------------------------------------------------------------


@settings(max_examples=40)
@given(
    hour=st.integers(0, 23),
    minute=st.integers(0, 59),
    second=st.integers(0, 59),
    day=st.integers(1, 28),
    nbytes=st.integers(100, 99999),
    trailing=st.text(alphabet=" \t", max_size=5),
)
def test_hypothesis_timestamp_only_change_produces_identical_normalised_hash(
    hour: int,
    minute: int,
    second: int,
    day: int,
    nbytes: int,
    trailing: str,
) -> None:
    """Property: changing only timestamps, byte count headers, or trailing whitespace keeps hash identical."""
    ts = f"{hour:02d}:{minute:02d}:{second:02d} UTC Mon Nov {day:02d} 2026"
    ios_a = (
        "Building configuration...\n"
        "Current configuration : 1234 bytes\n"
        "! Last configuration change at 01:02:03 UTC Sun Nov 01 2026 by netops\n"
        "! NVRAM config last updated at 01:02:05 UTC Sun Nov 01 2026 by netops\n"
        "hostname sw-lab-01\n"
        "ntp clock-period 17179869\n"
        "interface GigabitEthernet1/0/1\n"
        " switchport mode access\n"
        " switchport access vlan 120\n"
        "end\n"
    )
    ios_b = (
        f"sw-lab-01#show running-config{trailing}\r\n"
        "Building configuration...\r\n"
        f"Current configuration : {nbytes} bytes{trailing}\r\n"
        f"! Last configuration change at {ts} by automation\r\n"
        f"! NVRAM config last updated at {ts} by automation\r\n"
        f"hostname sw-lab-01{trailing}\r\n"
        "ntp clock-period 17179999\r\n"
        "interface GigabitEthernet1/0/1\r\n"
        f" switchport mode access{trailing}\r\n"
        " switchport access vlan 120\r\n"
        "end\r\n"
        "sw-lab-01#\r\n"
    )
    assert normalise_for_platform("ios", "running", ios_a) == normalise_for_platform(
        "ios", "running", ios_b, prompt="sw-lab-01#"
    )

    nxos_a = "!Command: show running-config\n!Time: Mon Nov 01 01:02:03 2026\nhostname nx-core-01\n"
    nxos_b = f"!Command: show running-config\n!Time: {ts}\n!Running configuration last done at: {ts}\nhostname nx-core-01{trailing}\n"
    assert normalise_for_platform("nxos", "running", nxos_a) == normalise_for_platform("nxos", "running", nxos_b)

    asa_a = ": Saved\n: Written by admin at 01:02:03 UTC Nov 1 2026\nhostname asa-lab-01\nCryptochecksum:1111222233334444\n"
    asa_b = f": Saved\n: Written by netops at {ts}\nhostname asa-lab-01{trailing}\nCryptochecksum:deadbeefcafebabe\n"
    assert normalise_for_platform("asa", "running", asa_a) == normalise_for_platform("asa", "running", asa_b)

    onyx_a = "## Running database \"initial\"\n## Generated at 2026/11/01 01:02:03\nhostname onyx-leaf-01\n"
    onyx_b = f"## Running database \"active\"\n## Generated at 2026/11/{day:02d} {hour:02d}:{minute:02d}:{second:02d}\nhostname onyx-leaf-01{trailing}\n"
    assert normalise_for_platform("onyx", "running", onyx_a) == normalise_for_platform("onyx", "running", onyx_b)


@settings(max_examples=30)
@given(
    secret_a=_PLAIN_TOKEN,
    secret_b=_PLAIN_TOKEN,
    platform=st.sampled_from(["ios", "iosxe", "nxos", "asa", "ftd", "onyx"]),
)
def test_hypothesis_masking_twice_equals_masking_once(
    secret_a: str,
    secret_b: str,
    platform: str,
) -> None:
    """Property: mask_for_platform is idempotent across every CLI platform."""
    # A generated "secret" that is also part of the fixed text (e.g. "commun" in "community") can
    # never be absent from the output; such examples test the generator, not the masker.
    fixed = f"hostname dev-{platform}-01 username admin secret snmp-server community RO interface Ethernet1/1 description server-uplink masked sha256"
    assume(secret_a not in fixed and secret_b not in fixed)
    sample = (
        f"hostname dev-{platform}-01\n"
        f"username admin secret {secret_a}\n"
        f"snmp-server community {secret_b} RO\n"
        "interface Ethernet1/1\n"
        " description server-uplink\n"
    )
    once = mask_for_platform(platform, sample)
    twice = mask_for_platform(platform, once)
    assert once == twice
    assert secret_a not in once
    assert secret_b not in once
    assert "<masked sha256:" in once


def test_fmc_json_timestamp_and_masking_idempotent() -> None:
    """Volatile FMC metadata fields produce identical normalised canonical JSON and idempotent masking."""
    doc_a = {
        "server_version": {"serverVersion": "7.0.5"},
        "version_family": "7.0",
        "domain_uuid": "00000000-0000-0000-0000-000000000001",
        "access_policies": [
            {
                "id": "acp-1",
                "name": "Perimeter-ACP",
                "metadata": {"timestamp": 1000, "lastUser": {"name": "alice"}},
                "links": {"self": "https://fmc.example.com/a"},
                "rules": [
                    {
                        "id": "rule-1",
                        "name": "Allow-App",
                        "action": "ALLOW",
                        "metadata": {"timestamp": 1001},
                    }
                ],
            }
        ],
        "platform_settings": [
            {"id": "ps-1", "name": "Base", "snmpCommunity": "labcommword"}
        ],
    }
    doc_b = {
        "server_version": {"serverVersion": "7.0.5"},
        "version_family": "7.0",
        "domain_uuid": "00000000-0000-0000-0000-000000000001",
        "access_policies": [
            {
                "id": "acp-1",
                "name": "Perimeter-ACP",
                "metadata": {"timestamp": 9999, "lastUser": {"name": "bob"}},
                "links": {"self": "https://fmc.example.com/b"},
                "rules": [
                    {
                        "id": "rule-1",
                        "name": "Allow-App",
                        "action": "ALLOW",
                        "metadata": {"timestamp": 9998},
                    }
                ],
            }
        ],
        "platform_settings": [
            {"id": "ps-1", "name": "Base", "snmpCommunity": "labcommword"}
        ],
    }
    norm_a = normalise_for_platform("fmc", "fmc_policy_export", json.dumps(doc_a))
    norm_b = normalise_for_platform("fmc", "fmc_policy_export", json.dumps(doc_b))
    assert norm_a == norm_b
    assert "labcommword" not in norm_a
    assert mask_for_platform("fmc", norm_a, kind="fmc_policy_export") == norm_a


# ---------------------------------------------------------------------------
# 2. Storage layout, gzip, permissions, atomic writes, path traversal, dedup
# ---------------------------------------------------------------------------


def test_storage_layout_permissions_atomic_and_path_traversal(tmp_path: pathlib.Path) -> None:
    configs_root = tmp_path / "configs"
    configs_root.mkdir(mode=0o750)
    ts = datetime.datetime(2026, 11, 15, 1, 30, tzinfo=datetime.UTC)
    digest = "a" * 64

    # Traversal names must stay strictly inside configs_root.
    for bad_name in ("../etc/passwd", "../../escape", "..", "sw/../../bad"):
        norm_p, raw_p, rel = config_storage_paths(configs_root, bad_name, "running", ts, digest)
        assert norm_p.resolve().is_relative_to(configs_root.resolve())
        assert raw_p.resolve().is_relative_to(configs_root.resolve())
        assert ".." not in rel
        assert resolve_stored_path(configs_root, rel) == norm_p.resolve()

    with pytest.raises(ValueError, match=r"escape|traversal|invalid|inside"):
        resolve_stored_path(configs_root, "../../etc/passwd")

    norm_p, raw_p, _rel = config_storage_paths(configs_root, "sw-lab-01", "running", ts, digest)
    write_gzip_atomic(norm_p, "hostname sw-lab-01\n")
    write_gzip_atomic(raw_p, "sw-lab-01#show running-config\nhostname sw-lab-01\n")

    assert norm_p.suffix == ".gz" and norm_p.name.endswith(".txt.gz")
    assert raw_p.name.endswith(".raw.txt.gz")
    assert stat.S_IMODE(norm_p.stat().st_mode) == 0o640
    assert stat.S_IMODE(norm_p.parent.stat().st_mode) == 0o2750
    assert read_gzip_text(norm_p) == "hostname sw-lab-01\n"
    assert gzip.decompress(norm_p.read_bytes()).decode("utf-8") == "hostname sw-lab-01\n"
    assert list(norm_p.parent.glob("*.tmp")) == []


def test_store_deduplicates_timestamp_only_change_and_stores_new_version(tmp_path: pathlib.Path) -> None:
    configs_root = tmp_path / "configs"
    metrics_file = tmp_path / "metrics" / "config_drift.prom"
    ts1 = datetime.datetime(2026, 11, 1, 1, 0, tzinfo=datetime.UTC)
    ts2 = datetime.datetime(2026, 11, 2, 1, 0, tzinfo=datetime.UTC)

    art1 = ConfigArtifact(
        kind="running",
        content="! Last configuration change at 01:00:00 UTC Nov 1 2026\nhostname sw-01\nusername admin secret labwordone\n",
        os_version="17.9.4",
        collected_at=ts1,
        command="show running-config",
    )
    # Only timestamp changed -> same normalised sha256!
    art2_same = ConfigArtifact(
        kind="running",
        content="! Last configuration change at 02:00:00 UTC Nov 2 2026\nhostname sw-01\nusername admin secret labwordone\n",
        os_version="17.9.4",
        collected_at=ts2,
        command="show running-config",
    )

    # First store: worker_resolve_target -> latest config_version (None) -> record_config_version (inserted=True)
    conn1 = _FakeConn(
        handlers=[
            ("device", 10, "sw-01", "ios", "dc1", True),
            None,
            (101, True, None, "device", 10),
        ]
    )
    res1 = store_config_artifact(
        conn1,  # type: ignore[arg-type]
        device_name="sw-01",
        platform="ios",
        artifact=art1,
        configs_root=configs_root,
        metrics_file=metrics_file,
    )
    assert res1.status == "stored"
    assert res1.version_id == 101
    assert res1.drift is False
    assert "labwordone" not in read_gzip_text(configs_root / res1.storage_path)
    assert "labwordone" not in read_gzip_text(configs_root / res1.raw_storage_path)

    # Second store with timestamp-only change: latest matches normalised_sha256 -> unchanged!
    conn2 = _FakeConn(
        handlers=[
            ("device", 10, "sw-01", "ios", "dc1", True),
            (101, res1.normalised_sha256, res1.storage_path, ts1),
        ]
    )
    res2 = store_config_artifact(
        conn2,  # type: ignore[arg-type]
        device_name="sw-01",
        platform="ios",
        artifact=art2_same,
        configs_root=configs_root,
        metrics_file=metrics_file,
    )
    assert res2.status == "unchanged"
    assert res2.version_id == 101


def test_store_fmc_policy_export_uses_fmc_policy_export_kind(tmp_path: pathlib.Path) -> None:
    configs_root = tmp_path / "configs"
    ts = datetime.datetime(2026, 11, 3, 1, 0, tzinfo=datetime.UTC)
    payload = json.dumps(
        {
            "server_version": {"serverVersion": "7.0.5"},
            "version_family": "7.0",
            "domain_uuid": "00000000-0000-0000-0000-000000000001",
            "devices": [{"id": "d1", "name": "ftd-01"}],
            "platform_settings": [{"id": "p1", "apiToken": "fmcplainword"}],
        }
    )
    conn = _FakeConn(
        handlers=[
            ("manager", 20, "fmc-dc1", "fmc", "dc1", True),
            None,
            (201, True, None, "manager", 20),
        ]
    )
    res = store_fmc_policy_export(
        conn,  # type: ignore[arg-type]
        manager_name="fmc-dc1",
        export_json=payload,
        collected_at=ts,
        os_version="7.0.5",
        configs_root=configs_root,
    )
    assert res.status == "stored"
    assert res.kind == "fmc_policy_export"
    assert res.target_type == "manager"
    stored = read_gzip_text(configs_root / res.storage_path)
    assert "fmcplainword" not in stored
    assert "<masked sha256:" in stored


# ---------------------------------------------------------------------------
# 3. Section-aware diff (CLI & FMC JSON, unified & side-by-side)
# ---------------------------------------------------------------------------


def test_diff_cli_section_aware_unified_and_side_by_side() -> None:
    cfg_old = (
        "hostname sw-lab-01\n"
        "!\n"
        "interface GigabitEthernet1/0/1\n"
        " description Server-Port-A\n"
        " switchport mode access\n"
        " switchport access vlan 110\n"
        " spanning-tree portfast\n"
        " no shutdown\n"
        "!\n"
        "interface GigabitEthernet1/0/2\n"
        " description Uplink\n"
        " switchport mode trunk\n"
        " switchport trunk allowed vlan 110,120\n"
        " no shutdown\n"
    )
    cfg_new = (
        "hostname sw-lab-01\n"
        "!\n"
        "interface GigabitEthernet1/0/1\n"
        " description Server-Port-A\n"
        " switchport mode access\n"
        " switchport access vlan 120\n"
        " spanning-tree portfast\n"
        " no shutdown\n"
        "!\n"
        "interface GigabitEthernet1/0/2\n"
        " description Uplink\n"
        " switchport mode trunk\n"
        " switchport trunk allowed vlan 110,120,130\n"
        " no shutdown\n"
    )
    res = diff_configs(cfg_old, cfg_new, platform="ios", kind="running", from_label="v1", to_label="v2")
    assert res.identical is False
    assert res.changed_lines == 4
    assert " switchport access vlan 120" in res.added_lines
    assert " switchport access vlan 110" in res.removed_lines
    assert " switchport trunk allowed vlan 110,120,130" in res.added_lines
    assert " switchport trunk allowed vlan 110,120" in res.removed_lines
    assert "interface GigabitEthernet1/0/1" in res.unified
    assert "interface GigabitEthernet1/0/2" in res.unified
    assert "interface GigabitEthernet1/0/1" in res.side_by_side
    assert "switchport access vlan 120" in res.side_by_side
    sections = {h.section for h in res.hunks}
    assert "interface GigabitEthernet1/0/1" in sections
    assert "interface GigabitEthernet1/0/2" in sections


def test_diff_fmc_json_by_rule_and_object_id() -> None:
    fmc_old = json.dumps(
        {
            "access_policies": [
                {
                    "id": "acp-1",
                    "name": "Corp-ACP",
                    "rules": [
                        {"id": "rule-100", "name": "Allow-DNS", "action": "ALLOW"},
                        {"id": "rule-200", "name": "Allow-App", "action": "ALLOW", "enabled": True},
                    ],
                }
            ],
            "objects": [
                {"id": "obj-1", "type": "Host", "name": "app-srv-1", "value": "192.0.2.10"},
            ],
        },
        sort_keys=True,
        indent=2,
    )
    fmc_new = json.dumps(
        {
            "access_policies": [
                {
                    "id": "acp-1",
                    "name": "Corp-ACP",
                    "rules": [
                        {"id": "rule-100", "name": "Allow-DNS", "action": "ALLOW"},
                        {"id": "rule-200", "name": "Allow-App", "action": "BLOCK", "enabled": True},
                    ],
                }
            ],
            "objects": [
                {"id": "obj-1", "type": "Host", "name": "app-srv-1", "value": "192.0.2.11"},
            ],
        },
        sort_keys=True,
        indent=2,
    )
    res = diff_configs(fmc_old, fmc_new, platform="fmc", kind="fmc_policy_export")
    assert res.identical is False
    sections = {h.section for h in res.hunks}
    assert any(s and "rule-200" in s for s in sections)
    assert any(s and "obj-1" in s for s in sections)
    assert not any(s and "rule-100" in s for s in sections)
    assert "rule-200" in res.unified
    assert "obj-1" in res.side_by_side


# ---------------------------------------------------------------------------
# 4. Drift matcher, metrics, audit, and drift resolution
# ---------------------------------------------------------------------------


def test_drift_matcher_matched_vs_unmatched_and_remark_hook() -> None:
    fcr_ctx = FcrChangeContext(
        fcr_id=42,
        fcr_number="FCR-2026-042",
        gcr_number="GCR-90042",
        gnoc_cr_number="GNOC-CR-90042",
        artifact_texts=[
            "object network WEB_SRV_01\n host 192.0.2.50\n"
            "access-list OUTSIDE_IN extended permit tcp any object WEB_SRV_01 eq https\n",
        ],
        plan_payloads=[{"commands": ["vlan 120", "name APP_VLAN_120"]}],
    )

    # Exact whitespace-collapsed match + object name match + FCR/GCR/GNOC CR match -> drift=False
    matched = match_changed_lines_to_fcrs(
        [
            "  object   network   WEB_SRV_01  ",
            "access-list OUTSIDE_IN remark Approved via GCR-90042",
            "access-list OUTSIDE_IN extended permit tcp any object WEB_SRV_01 eq https",
            " vlan 120",
        ],
        [fcr_ctx],
    )
    assert matched.drift is False
    assert matched.matched_fcr_ids == [42]
    assert matched.unmatched_lines == []

    # Unexpected line added alongside a matched line -> matched_fcr_ids=[42], drift=True
    partial = match_changed_lines_to_fcrs(
        [
            "object network WEB_SRV_01",
            "username backdoor secret labtestword",
        ],
        [fcr_ctx],
    )
    assert partial.drift is True
    assert partial.matched_fcr_ids == [42]
    assert partial.unmatched_lines == ["username backdoor secret labtestword"]

    # Optional WP-12 T12 remark hook matches a line via callback.
    with_hook = match_changed_lines_to_fcrs(
        ["access-list OUTSIDE_IN remark GAI-FCR-99"],
        [],
        remark_matcher=lambda ln: 99 if "GAI-FCR-99" in ln else None,
    )
    assert with_hook.drift is False
    assert with_hook.matched_fcr_ids == [99]


def test_drift_metric_written_atomically_and_resolve_refuses_blank_expected(tmp_path: pathlib.Path) -> None:
    metrics_path = tmp_path / "metrics" / "config_drift.prom"
    write_config_drift_metrics(metrics_path, {"sw-01": 2, "fw-02": 0})
    text = metrics_path.read_text(encoding="utf-8")
    assert 'gai_config_drift_unresolved{device="sw-01"} 2' in text
    assert 'gai_config_drift_unresolved{device="fw-02"} 0' in text

    conn = _FakeConn()
    with pytest.raises(ValueError, match="reason"):
        resolve_drift(
            conn,  # type: ignore[arg-type]
            version_id=10,
            resolution="expected",
            reason="   ",
            resolved_by="eng1",
            metrics_file=metrics_path,
        )

    conn_ok = _FakeConn(
        handlers=[
            (55,),  # worker_resolve_drift -> id
            (1, "rowhash"),  # gai.audit_log insert
            [],  # worker_unresolved_drift_counts
        ]
    )
    res = resolve_drift(
        conn_ok,  # type: ignore[arg-type]
        version_id=10,
        resolution="expected",
        reason="Planned certificate rollover",
        resolved_by="eng1",
        metrics_file=metrics_path,
    )
    assert res.resolution_id == 55
    assert res.unresolved_count == 0
    assert any("gai.audit_log" in q for q, _ in conn_ok.executed)


# ---------------------------------------------------------------------------
# 5. Retention policy
# ---------------------------------------------------------------------------


def test_retention_policy_windows_and_protection_floors() -> None:
    now = datetime.datetime(2026, 12, 1, 0, 0, tzinfo=datetime.UTC)
    policy = RetentionPolicy(
        keep_every_days=90,
        keep_weekly_days=365,
        keep_monthly=True,
        min_latest_versions=10,
        protect_fcr_linked=True,
        protect_drift_resolved=True,
    )

    items: list[RetentionCandidate] = []
    # 12 versions within 90 days (all kept, and top 10 are latest floor)
    for i in range(12):
        items.append(
            RetentionCandidate(
                id=1000 - i,
                group_key=("device", 1, "running"),
                collected_at=now - datetime.timedelta(days=i * 5),
                storage_path=f"sw/running/2026/{i}.txt.gz",
            )
        )
    # Two versions in same ISO week at ~120 days ago (Mon & Tue of same week): keep newest, prune older
    items.append(
        RetentionCandidate(
            id=501,
            group_key=("device", 1, "running"),
            collected_at=now - datetime.timedelta(days=119),
            storage_path="sw/running/2026/w1a.txt.gz",
        )
    )
    items.append(
        RetentionCandidate(
            id=500,
            group_key=("device", 1, "running"),
            collected_at=now - datetime.timedelta(days=120),
            storage_path="sw/running/2026/w1b.txt.gz",
        )
    )
    # Two versions in same month at ~400 days ago, one FCR-linked
    items.append(
        RetentionCandidate(
            id=402,
            group_key=("device", 1, "running"),
            collected_at=now - datetime.timedelta(days=400),
            storage_path="sw/running/2025/m1a.txt.gz",
        )
    )
    items.append(
        RetentionCandidate(
            id=401,
            group_key=("device", 1, "running"),
            collected_at=now - datetime.timedelta(days=405),
            storage_path="sw/running/2025/m1b.txt.gz",
            protected=True,  # FCR-linked or drift-resolved
        )
    )
    items.append(
        RetentionCandidate(
            id=400,
            group_key=("device", 1, "running"),
            collected_at=now - datetime.timedelta(days=406),
            storage_path="sw/running/2025/m1c.txt.gz",
        )
    )

    keep, delete = select_prunable_items(items, policy=policy, now=now, min_latest=10)
    keep_ids = {k.id for k in keep}
    del_ids = {d.id for d in delete}
    assert 501 in keep_ids
    assert 500 in del_ids
    assert 402 in keep_ids
    assert 401 in keep_ids  # protected even though another version in same month is kept
    assert 400 in del_ids


# ---------------------------------------------------------------------------
# 6. Evidence report (CSV & printable HTML)
# ---------------------------------------------------------------------------


def test_evidence_report_csv_and_html_cover_fcr_unresolved_coverage_and_mismatch() -> None:
    report = EvidenceReport(
        from_at=datetime.datetime(2026, 11, 1, 0, 0, tzinfo=datetime.UTC),
        to_at=datetime.datetime(2026, 11, 10, 23, 59, 59, tzinfo=datetime.UTC),
        total_days=10,
        site="dc1",
        devices=[
            DeviceEvidenceSummary(
                device="sw-core-01",
                target_type="device",
                platform="iosxe",
                site="dc1",
                backup_days=9,
                total_days=10,
                backup_coverage_pct=90.0,
                startup_running_status="mismatch",
                startup_running_mismatch=True,
                changed_versions=[
                    ChangedVersionEvidence(
                        version_id=11,
                        kind="running",
                        collected_at=datetime.datetime(2026, 11, 3, 1, 0, tzinfo=datetime.UTC),
                        changed_lines=4,
                        drift=False,
                        status="fcr_matched",
                        matched_fcrs=[
                            MatchedFcrInfo(
                                fcr_id=7,
                                fcr_number="FCR-107",
                                gcr_number="GCR-107",
                                gnoc_cr_number="GNOC-CR-107",
                            )
                        ],
                    ),
                    ChangedVersionEvidence(
                        version_id=12,
                        kind="running",
                        collected_at=datetime.datetime(2026, 11, 5, 1, 0, tzinfo=datetime.UTC),
                        changed_lines=2,
                        drift=True,
                        status="unresolved",
                    ),
                ],
            ),
            DeviceEvidenceSummary(
                device="fw-asa-01",
                target_type="device",
                platform="asa",
                site="dc1",
                backup_days=10,
                total_days=10,
                backup_coverage_pct=100.0,
                startup_running_status="match",
                startup_running_mismatch=False,
                changed_versions=[
                    ChangedVersionEvidence(
                        version_id=21,
                        kind="running",
                        collected_at=datetime.datetime(2026, 11, 6, 1, 0, tzinfo=datetime.UTC),
                        changed_lines=1,
                        drift=True,
                        status="resolved",
                        resolutions=[
                            DriftResolutionInfo(
                                id=99,
                                resolution="expected",
                                reason="<script>alert(1)</script> Cert rotate",
                                resolved_by="eng1",
                                resolved_at=datetime.datetime(2026, 11, 6, 8, 0, tzinfo=datetime.UTC),
                            )
                        ],
                    )
                ],
            ),
        ],
    )

    csv_text = render_evidence_csv(report)
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(rows) == 3
    assert rows[0]["fcr_number"] == "FCR-107"
    assert rows[0]["gcr_number"] == "GCR-107"
    assert rows[0]["gnoc_cr_number"] == "GNOC-CR-107"
    assert rows[0]["startup_running_status"] == "mismatch"
    assert rows[0]["backup_coverage_pct"] == "90.0"
    assert rows[1]["change_status"] == "unresolved"
    assert rows[2]["drift_resolution"] == "expected"

    html_text = render_evidence_html(report)
    assert "<html" in html_text.lower()
    assert "@media print" in html_text
    assert "unresolved" in html_text.lower()
    assert "mismatch" in html_text.lower()
    assert "FCR-107" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


# ---------------------------------------------------------------------------
# 7. CLI scripts & worker allowlist
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "script_name",
    [
        "device-config-diff.py",
        "device-drift-resolve.py",
        "device-config-retention-apply.py",
        "device-drift-evidence-report.py",
    ],
)
def test_t8_scripts_registered_in_worker_allowlist_and_dry_run_help(script_name: str) -> None:
    assert script_name in ALLOWED_SCRIPTS
    spec = ALLOWED_SCRIPTS[script_name]
    assert spec.retry_safe is True
    assert "--database-url" in spec.blocked_flags

    res = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script_name), "--help"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "--dry-run" in res.stdout
    assert "--json" in res.stdout


def test_device_drift_resolve_script_refuses_expected_without_reason() -> None:
    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "device-drift-resolve.py"),
            "--version",
            "10",
            "--expected",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0


def test_device_config_retention_apply_defaults_to_dry_run(tmp_path: pathlib.Path) -> None:
    res = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "device-config-retention-apply.py"),
            "--configs-dir",
            str(tmp_path),
            "--json",
        ],
        cwd=ROOT,
        env={k: v for k, v in os.environ.items() if k != "GAI_DATABASE_URL"},
        capture_output=True,
        text=True,
        check=True,
    )
    doc = json.loads(res.stdout)
    assert doc["collector"] == "device-config-retention-apply"
    assert doc["results"][0]["status"] == "ok"


def test_worker_allowlist_rejects_traversal_on_t8_scripts() -> None:
    with pytest.raises(ScriptValidationError):
        validate_script_call(
            "device-drift-evidence-report.py",
            ["--from", "2026-11-01", "--to", "2026-11-10", "--output", "/etc/passwd"],
        )


def test_d5_store_fmc_policy_export_refuses_incomplete_export(tmp_path: pathlib.Path) -> None:
    """D-5: store_fmc_policy_export refuses exports containing any collection errors."""
    from gai.fmc.export import FmcExportError, FmcPolicyExport

    configs_root = tmp_path / "configs"
    conn = _FakeConn()
    incomplete = FmcPolicyExport(
        server_version={"serverVersion": "7.0.5"},
        version_family="7.0",
        domain_uuid="00000000-0000-0000-0000-000000000001",
        errors=[
            FmcExportError(
                section="objects",
                resource_id="host-1",
                resource_name="Host",
                error="ReadTimeout: Read timed out",
            )
        ],
    )
    with pytest.raises(ValueError, match="incomplete"):
        store_fmc_policy_export(
            conn,  # type: ignore[arg-type]
            manager_name="fmc-dc1",
            export_json=incomplete,
            configs_root=configs_root,
        )
    assert not list(configs_root.rglob("*.gz"))


def test_d6_store_fmc_policy_export_runs_drift_detection(tmp_path: pathlib.Path) -> None:
    """D-6: FMC manager policy changes must be checked for drift via worker_fcr_changes_for_manager."""
    configs_root = tmp_path / "configs"
    metrics_file = tmp_path / "metrics" / "config_drift.prom"
    t0 = datetime.datetime(2026, 11, 1, 1, 0, tzinfo=datetime.UTC)
    t1 = datetime.datetime(2026, 11, 2, 1, 0, tzinfo=datetime.UTC)

    old_doc = json.dumps(
        {
            "server_version": {"serverVersion": "7.0.5"},
            "version_family": "7.0",
            "domain_uuid": "00000000-0000-0000-0000-000000000001",
            "access_policies": [
                {"id": "acp-1", "name": "ACP-MAIN", "rules": [{"id": "r-1", "name": "Allow-DNS", "action": "ALLOW"}]}
            ],
        },
        sort_keys=True,
    )
    new_doc = json.dumps(
        {
            "server_version": {"serverVersion": "7.0.5"},
            "version_family": "7.0",
            "domain_uuid": "00000000-0000-0000-0000-000000000001",
            "access_policies": [
                {"id": "acp-1", "name": "ACP-MAIN", "rules": [{"id": "r-1", "name": "Allow-DNS-Renamed", "action": "ALLOW"}]}
            ],
        },
        sort_keys=True,
    )
    # Pre-seed previous version on disk.
    from gai.device_names import sha256_hex

    old_norm = normalise_for_platform("fmc", "fmc_policy_export", old_doc)
    old_sha = sha256_hex(old_norm)
    old_norm_path, old_raw_path, old_rel = config_storage_paths(
        configs_root, "fmc-dc1", "fmc_policy_export", t0, old_sha
    )
    write_gzip_atomic(old_norm_path, old_norm, configs_root=configs_root)
    write_gzip_atomic(old_raw_path, old_norm, configs_root=configs_root)

    conn = _FakeConn(
        handlers=[
            ("manager", 10, "fmc-dc1", "fmc", "dc1", True),  # worker_resolve_target
            (100, old_sha, old_rel, t0),  # latest config_versions
            [],  # worker_fcr_changes_for_manager -> no matching FCRs
            (101, True, 100, "manager", 10),  # worker_record_config_version
            (1, "audithash"),  # audit_log insert (drift_detected)
            [("fmc-dc1", 1)],  # worker_unresolved_drift_counts
        ]
    )
    res = store_fmc_policy_export(
        conn,  # type: ignore[arg-type]
        manager_name="fmc-dc1",
        export_json=new_doc,
        collected_at=t1,
        configs_root=configs_root,
        metrics_file=metrics_file,
    )
    assert res.drift is True
    assert res.changed_lines == 2
    assert any("worker_fcr_changes_for_manager" in q for q, _ in conn.executed)


def test_d7_evidence_report_does_not_label_fcr_matched_when_no_fcr_matched() -> None:
    """D-7: a non-drift changed version with no matched FCRs must not be labelled 'fcr_matched'."""
    from gai.configstore.report import build_evidence_report

    t0 = datetime.datetime(2026, 11, 1, 0, 0, tzinfo=datetime.UTC)
    t1 = datetime.datetime(2026, 11, 10, 23, 59, 59, tzinfo=datetime.UTC)
    conn = _FakeConn(
        handlers=[
            [("manager", 1, "fmc-dc1", "fmc", "dc1", True, True)],  # worker_list_backup_targets
            [
                # (id, kind, collected_at, changed_lines, matched_fcr_ids, drift, previous_version_id)
                (11, "fmc_policy_export", t0 + datetime.timedelta(days=1), 51, [], False, 10),
            ],
            [],  # backup_job_devices
            [],  # drift_resolutions
        ]
    )
    report = build_evidence_report(conn, from_at=t0, to_at=t1)  # type: ignore[arg-type]
    assert len(report.devices) == 1
    cv = report.devices[0].changed_versions[0]
    assert cv.status != "fcr_matched"
    assert cv.status == "no_fcr_match"
    csv_text = render_evidence_csv(report)
    assert "fcr_matched" not in csv_text
    assert "no_fcr_match" in csv_text
    html_text = render_evidence_html(report)
    assert "badge-ok'>no_fcr_match" not in html_text
    assert "no_fcr_match" in html_text


def test_d13_diff_fmc_rule_rename_shows_only_name_line() -> None:
    """D-13: renaming an FMC access rule diffs only the changed 'name' line, not the whole rule."""
    rule_base = {
        "id": "rule-100",
        "name": "Allow-App-Traffic",
        "action": "ALLOW",
        "enabled": True,
        "sourceZones": {"objects": [{"id": "z1", "name": "INSIDE", "type": "SecurityZone"}]},
        "destinationZones": {"objects": [{"id": "z2", "name": "DMZ", "type": "SecurityZone"}]},
        "sourceNetworks": {"objects": [{"id": "n1", "name": "CORP_NET", "type": "Network"}]},
        "destinationNetworks": {"objects": [{"id": "n2", "name": "APP_SRV", "type": "Host"}]},
        "destinationPorts": {"objects": [{"id": "p1", "name": "HTTPS", "type": "ProtocolPortObject"}]},
        "logBegin": False,
        "logEnd": True,
        "sendEventsToFMC": True,
    }
    fmc_old = json.dumps(
        {
            "access_policies": [
                {"id": "acp-1", "name": "Corp-ACP", "rules": [rule_base]}
            ]
        },
        sort_keys=True,
        indent=2,
    )
    rule_renamed = dict(rule_base)
    rule_renamed["name"] = "Allow-App-Traffic-GAI-LAB-TEST"
    fmc_new = json.dumps(
        {
            "access_policies": [
                {"id": "acp-1", "name": "Corp-ACP", "rules": [rule_renamed]}
            ]
        },
        sort_keys=True,
        indent=2,
    )

    res = diff_configs(fmc_old, fmc_new, platform="fmc", kind="fmc_policy_export")
    assert res.identical is False
    assert res.changed_lines == 2
    assert res.removed_lines == ['  "name": "Allow-App-Traffic",']
    assert res.added_lines == ['  "name": "Allow-App-Traffic-GAI-LAB-TEST",']
    assert len(res.hunks) == 1
    assert "rule-100" in (res.hunks[0].section or "")

