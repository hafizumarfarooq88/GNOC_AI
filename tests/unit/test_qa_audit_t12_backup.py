"""QA audit of PR #99 (WP-20 T12 backup defects D-5..D-19): findings AUDIT-T12B-n.

Each test describes the correct behaviour and is marked ``xfail(strict=True)`` until the finding
is fixed. Merge each test together with its fix (strict-xfail merge order), never on its own.
All addresses are RFC 5737; no network access (``responses`` mocks only).
"""
from __future__ import annotations

import datetime
import json
import pathlib
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
import responses

from gai.configstore.store import (
    config_storage_paths,
    normalise_for_platform,
    store_config_artifact,
    store_fmc_policy_export,
    write_gzip_atomic,
)
from gai.device_names import sha256_hex
from gai.drivers.base import ConfigArtifact
from gai.drivers.ios import normalise_ios_config
from gai.fmc.client import FmcClient, FmcError
from gai.secrets import Credential

FMC = "https://fmc.example.com"
DOMAIN = "domain-123"


class _DispatchConn:
    """Fake psycopg connection that answers by SQL text, so a fix may reorder or skip queries."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.executed: list[str] = []

    def execute(self, query: str, params: Any = None) -> MagicMock:
        self.executed.append(query)
        cur = MagicMock()
        val: Any = None
        for needle, answer in self.answers.items():
            if needle in query:
                val = answer
                break
        if isinstance(val, list):
            cur.fetchall.return_value = val
            cur.fetchone.return_value = val[0] if val else None
        else:
            cur.fetchone.return_value = val
            cur.fetchall.return_value = [val] if val is not None else []
        return cur

    def transaction(self) -> Any:
        conn = self

        class _Tx:
            def __enter__(self) -> _DispatchConn:
                return conn

            def __exit__(self, *args: object) -> None:
                return None

        return _Tx()


def _fmc_doc(rules: list[dict[str, Any]]) -> str:
    return json.dumps(
        {
            "server_version": {"serverVersion": "7.0.5"},
            "version_family": "7.0",
            "domain_uuid": "00000000-0000-0000-0000-000000000001",
            "access_policies": [{"id": "acp-1", "name": "ACP-MAIN", "rules": rules}],
        },
        sort_keys=True,
    )


def test_audit_t12b_1_fmc_rule_added_by_matching_fcr_is_not_drift(tmp_path: pathlib.Path) -> None:
    configs_root = tmp_path / "configs"
    t0 = datetime.datetime(2026, 11, 1, 1, 0, tzinfo=datetime.UTC)
    t1 = datetime.datetime(2026, 11, 2, 1, 0, tzinfo=datetime.UTC)
    base = [{"id": "r-1", "name": "Allow-DNS", "action": "ALLOW", "enabled": True}]
    new_rule = {
        "id": "r-2",
        "name": "Allow-Web-FCR-1001",
        "action": "ALLOW",
        "enabled": True,
        "destinationNetworks": {
            "objects": [{"id": "o-1", "name": "net-198-51-100-0", "type": "Network"}]
        },
    }
    old_norm = normalise_for_platform("fmc", "fmc_policy_export", _fmc_doc(base))
    old_sha = sha256_hex(old_norm)
    norm_path, raw_path, rel = config_storage_paths(
        configs_root, "fmc-dc1", "fmc_policy_export", t0, old_sha
    )
    write_gzip_atomic(norm_path, old_norm, configs_root=configs_root)
    write_gzip_atomic(raw_path, old_norm, configs_root=configs_root)

    # The FCR's plan_change payload is exactly the rule that appeared on the FMC.
    fcr_row = (
        7, "FCR-1001", None, None, None, "plan_change", None, None, "add_access_rule", new_rule,
    )
    conn = _DispatchConn(
        {
            "worker_resolve_target": ("manager", 10, "fmc-dc1", "fmc", "dc1", True),
            "FROM gai.config_versions": (100, old_sha, rel, t0),
            "worker_fcr_changes_for_manager": [fcr_row],
            "worker_record_config_version": (101, True, 100, "manager", 10),
            "worker_unresolved_drift_counts": [],
        }
    )
    res = store_fmc_policy_export(
        conn,  # type: ignore[arg-type]
        manager_name="fmc-dc1",
        export_json=_fmc_doc([*base, new_rule]),
        collected_at=t1,
        configs_root=configs_root,
        metrics_file=tmp_path / "metrics" / "config_drift.prom",
    )
    assert res.matched_fcr_ids == [7]
    assert res.drift is False


def test_audit_t12b_2_ios_header_normaliser_change_does_not_flag_drift_on_upgrade(
    tmp_path: pathlib.Path,
) -> None:
    configs_root = tmp_path / "configs"
    t0 = datetime.datetime(2026, 12, 30, 1, 0, tzinfo=datetime.UTC)
    t1 = datetime.datetime(2027, 1, 2, 1, 0, tzinfo=datetime.UTC)
    body = "!\nversion 15.9\nhostname rtr-01\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\nend\n"
    # What the previous release stored as the normalised startup (header not stripped then).
    old_norm = "Using 1398 out of 524288 bytes\n" + body
    old_sha = sha256_hex(old_norm)
    norm_path, raw_path, rel = config_storage_paths(configs_root, "rtr-01", "startup", t0, old_sha)
    write_gzip_atomic(norm_path, old_norm, configs_root=configs_root)
    write_gzip_atomic(raw_path, old_norm, configs_root=configs_root)

    conn = _DispatchConn(
        {
            "worker_resolve_target": ("device", 5, "rtr-01", "ios", "dc1", True),
            "FROM gai.config_versions": (100, old_sha, rel, t0),
            "worker_fcr_changes_for_device": [],
            "worker_record_config_version": (101, True, 100, "device", 5),
            "worker_unresolved_drift_counts": [],
        }
    )
    res = store_config_artifact(
        conn,  # type: ignore[arg-type]
        device_name="rtr-01",
        platform="ios",
        artifact=ConfigArtifact(
            kind="startup",
            content="Using 1398 out of 524288 bytes\n" + body,
            os_version="15.9",
            collected_at=t1,
        ),
        configs_root=configs_root,
        metrics_file=tmp_path / "metrics" / "config_drift.prom",
    )
    assert res.drift is False
    assert res.changed_lines == 0


def test_audit_t12b_3_fmc_get_retries_one_transient_read_timeout() -> None:
    cred = Credential(username="gai-api-user", password="dummy-test-password-123")
    url = f"{FMC}/api/fmc_config/v1/domain/{DOMAIN}/object/hosts/h-1"
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(
            responses.POST,
            f"{FMC}/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": DOMAIN},
            status=204,
        )
        rsps.add(responses.GET, url, body=requests.exceptions.ReadTimeout("Read timed out."))
        rsps.add(responses.GET, url, json={"id": "h-1", "name": "h-198-51-100-10"}, status=200)
        rsps.add(responses.POST, f"{FMC}/api/fmc_platform/v1/auth/revokeaccess", status=204)
        with FmcClient("fmc.example.com", cred, verify=False) as client:
            assert client.get_item("/object/hosts/h-1")["id"] == "h-1"


def test_audit_t12b_4_fmc_get_all_refuses_pagination_cut_short() -> None:
    cred = Credential(username="gai-api-user", password="dummy-test-password-123")
    url = f"{FMC}/api/fmc_config/v1/domain/{DOMAIN}/object/hosts"
    page = {
        "items": [{"id": "h-1"}, {"id": "h-2"}],
        "paging": {"offset": 0, "limit": 2, "count": 3, "pages": 2},
    }
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        rsps.add(
            responses.POST,
            f"{FMC}/api/fmc_platform/v1/auth/generatetoken",
            headers={"X-auth-access-token": "token-xyz", "DOMAIN_UUID": DOMAIN},
            status=204,
        )
        rsps.add(responses.GET, url, json=page, status=200)
        rsps.add(responses.POST, f"{FMC}/api/fmc_platform/v1/auth/revokeaccess", status=204)
        with FmcClient("fmc.example.com", cred, verify=False) as client:
            with pytest.raises(FmcError):
                client.get_all("/object/hosts")


def test_audit_t12b_5_banner_line_like_size_header_still_diffs() -> None:
    a = "banner motd ^C\nUsing 10 out of 20 bytes, authorised users only\n^C\nhostname rtr-01\nend\n"
    b = "banner motd ^C\nUsing 99 out of 20 bytes, changed text\n^C\nhostname rtr-01\nend\n"
    assert normalise_ios_config(a) != normalise_ios_config(b)
    assert "authorised users only" in normalise_ios_config(a)


def test_audit_t12b_6_worker_allowlist_refuses_insecure_for_device_backups() -> None:
    from gai.worker.allowlist import ScriptValidationError, validate_script_call

    with pytest.raises(ScriptValidationError):
        validate_script_call("device-backups-run.py", ["--all", "--insecure"])


def test_fmc_entity_changes_unauthorised_rule_edit_is_still_drift() -> None:
    """The per-entity FMC matcher must still flag what no FCR authorised."""
    from gai.configstore.drift import FcrChangeContext, fmc_changed_entities, match_changed_lines_to_fcrs

    rule = {"id": "r-1", "name": "Allow-DNS", "action": "ALLOW", "enabled": True,
            "destinationNetworks": {"objects": [{"id": "o-1", "name": "dns-servers", "type": "Network"}]}}
    edited = {**rule, "destinationNetworks": {"objects": [{"id": "o-9", "name": "any-ipv4", "type": "Network"}]}}
    lines = fmc_changed_entities(_fmc_doc([rule]), _fmc_doc([edited]))
    assert len(lines) == 1  # one changed entity: the rule
    assert "r-1" in lines[0] and "changed" in lines[0]
    unrelated = FcrChangeContext(fcr_id=9, fcr_number="FCR-9", gcr_number=None, gnoc_cr_number=None,
                                 artifact_texts=[], plan_payloads=[{"name": "Other-Rule", "id": "r-77"}])
    res = match_changed_lines_to_fcrs(lines, [unrelated])
    assert res.drift is True and res.matched_fcr_ids == []


def test_fmc_entity_changes_ignore_reordered_export() -> None:
    from gai.configstore.drift import fmc_changed_entities

    a = {"id": "r-1", "name": "A", "enabled": True}
    b = {"id": "r-2", "name": "B", "enabled": False}
    assert fmc_changed_entities(_fmc_doc([a, b]), _fmc_doc([a, b])) == []
