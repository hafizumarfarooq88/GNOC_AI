"""Tests for snapshot diff safety (413 limit, symlink/traversal, SHA-256) and FCR attribution."""
from __future__ import annotations

import datetime
import hashlib
import pathlib
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gai.api.app import create_app
from gai.api.auth import JwksClient
from gai.api.config import ApiSettings
from gai.api.rbac import ROLE_PERMISSIONS, Permission, Role
from gai.api.read_store import (
    DeviceDetailData,
    DeviceSummary,
    FcrDetailData,
    FcrListPage,
    NetBoxDeviceIpam,
    NetBoxSyncSummary,
    ReadStoreProtocol,
    RunDetailData,
    RunListPage,
    RunReplayData,
    SearchHit,
    SnapshotDiffData,
    SnapshotItem,
    StoredAttachmentRecord,
)
from gai.api.routes.devices import NetBoxDeviceReaderProtocol
from gai.api.snapshot_diff import (
    SnapshotIntegrityError,
    SnapshotMissingError,
    SnapshotTooLargeError,
    attribute_diff_lines,
    compute_unified_diff_and_added_lines,
    extract_diff_candidate_tokens,
    read_verified_snapshot_text,
)
from gai.api.sse import RunEventPubSubProtocol, SseConnectionTracker

from .helpers import ConfigurableReadinessChecker, KeyPair, RecordingAuditWriter

FIXTURES_DIR = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "asa" / "snapshots"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_attribution_links_gai_remark_and_objects_and_skips_manual_and_missing_fcrs() -> None:
    before = (FIXTURES_DIR / "host-443-before.cfg").read_text(encoding="utf-8")
    after = (FIXTURES_DIR / "host-443-after.cfg").read_text(encoding="utf-8")
    # Also inject a remark + object naming an FCR that does not exist in gai.fcrs, plus a manual remark.
    after_extended = after.replace(
        "access-list ACL_b5e743 extended deny ip any any",
        (
            "access-list ACL_b5e743 remark 99999 Missing FCR should not link\n"
            "access-list ACL_b5e743 extended permit tcp object-group GAI_99999_SRC any eq 8080\n"
            "access-list ACL_b5e743 remark Manual engineer change\n"
            "access-list ACL_b5e743 extended permit tcp host 10.64.222.51 host 10.64.216.51 eq 9443\n"
            "access-list ACL_b5e743 extended deny ip any any"
        ),
    )

    _, added_count, removed_count, added_map = compute_unified_diff_and_added_lines(
        before, after_extended, from_label="snap-1", to_label="snap-2"
    )
    assert removed_count == 0
    assert added_count == len(added_map)

    tokens = extract_diff_candidate_tokens(after_extended, added_map)
    assert "01234" in tokens
    assert "99999" in tokens

    # Only FCR 01234 exists in gai.fcrs (id=2). 99999 does NOT exist.
    resolved = {"01234": (2, "01234")}
    attrs = attribute_diff_lines(after_extended, added_map, resolved)
    attributed_lines = {a.line_text: a for a in attrs}

    # GAI object-group and its members + GAI remark + GAI rule all link to FCR 2 / 01234.
    assert attributed_lines["object-group network GAI_01234_SRC"].fcr_id == 2
    assert attributed_lines["object-group network GAI_01234_SRC"].fcr_number == "01234"
    assert attributed_lines[" network-object host 10.64.222.99"].fcr_id == 2
    assert attributed_lines[" network-object host 10.64.222.100"].fcr_id == 2
    assert attributed_lines["access-list ACL_4cc7ce remark 01234 Telemetry TCP access in DC1 lab"].fcr_id == 2
    assert (
        attributed_lines[
            "access-list ACL_4cc7ce extended permit tcp object-group GAI_01234_SRC host 10.64.216.241 eq 3100"
        ].fcr_id
        == 2
    )

    # Unrelated manual lines and non-existent FCR 99999 lines MUST NOT be linked.
    assert "access-list ACL_b5e743 extended permit tcp host 10.64.222.50 host 10.64.216.50 eq 8443" not in attributed_lines
    assert "access-list ACL_b5e743 remark 99999 Missing FCR should not link" not in attributed_lines
    assert "access-list ACL_b5e743 extended permit tcp object-group GAI_99999_SRC any eq 8080" not in attributed_lines
    assert "access-list ACL_b5e743 remark Manual engineer change" not in attributed_lines
    assert "access-list ACL_b5e743 extended permit tcp host 10.64.222.51 host 10.64.216.51 eq 9443" not in attributed_lines


def test_attribution_does_not_bleed_past_unchanged_rule_or_into_swapped_diff() -> None:
    before = (
        "access-list ACL_1 remark 01234 Existing FCR\n"
        "access-list ACL_1 extended permit tcp host 10.0.0.1 host 10.0.0.2 eq 443\n"
        "access-list ACL_1 extended deny ip any any\n"
    )
    after = (
        "access-list ACL_1 remark 01234 Existing FCR\n"
        "access-list ACL_1 extended permit tcp host 10.0.0.1 host 10.0.0.2 eq 443\n"
        "access-list ACL_1 extended permit tcp host 10.0.0.99 host 10.0.0.100 eq 22\n"
        "access-list ACL_1 extended deny ip any any\n"
    )
    _, _, _, added_map = compute_unified_diff_and_added_lines(before, after, from_label="s1", to_label="s2")
    attrs = attribute_diff_lines(after, added_map, {"01234": (2, "01234")})
    assert attrs == []

    # Swapping after -> before on fixture snapshots adds zero GAI lines.
    fx_before = (FIXTURES_DIR / "host-443-before.cfg").read_text(encoding="utf-8")
    fx_after = (FIXTURES_DIR / "host-443-after.cfg").read_text(encoding="utf-8")
    _, add_cnt, rem_cnt, swap_added = compute_unified_diff_and_added_lines(
        fx_after, fx_before, from_label="s2", to_label="s1"
    )
    assert add_cnt == 0
    assert rem_cnt == 6
    assert attribute_diff_lines(fx_before, swap_added, {"01234": (2, "01234")}) == []


def test_safe_snapshot_read_enforces_limit_symlinks_traversal_and_hash(tmp_path: pathlib.Path) -> None:
    root = tmp_path / "snapshots"
    root.mkdir()
    ok_text = "hostname fw-dc1.example.com\n"
    ok_file = root / "ok.cfg"
    ok_file.write_text(ok_text, encoding="utf-8")
    assert (
        read_verified_snapshot_text(
            "ok.cfg", _sha(ok_text), snapshots_root=root, max_bytes=1024, snapshot_id=1
        )
        == ok_text
    )

    big_file = root / "big.cfg"
    big_text = "x" * 2048
    big_file.write_text(big_text, encoding="utf-8")
    with pytest.raises(SnapshotTooLargeError, match="exceeds"):
        read_verified_snapshot_text(
            "big.cfg", _sha(big_text), snapshots_root=root, max_bytes=1024, snapshot_id=2
        )

    with pytest.raises(SnapshotIntegrityError, match="SHA-256"):
        read_verified_snapshot_text(
            "ok.cfg", "0" * 64, snapshots_root=root, max_bytes=1024, snapshot_id=1
        )

    with pytest.raises(PermissionError):
        read_verified_snapshot_text(
            "../etc/passwd", "a" * 64, snapshots_root=root, max_bytes=1024, snapshot_id=3
        )

    sym = root / "sym.cfg"
    sym.symlink_to(ok_file)
    with pytest.raises(PermissionError):
        read_verified_snapshot_text(
            "sym.cfg", _sha(ok_text), snapshots_root=root, max_bytes=1024, snapshot_id=4
        )

    with pytest.raises(SnapshotMissingError):
        read_verified_snapshot_text(
            "missing.cfg", "a" * 64, snapshots_root=root, max_bytes=1024, snapshot_id=5
        )


class _DiffTestStore(ReadStoreProtocol):
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        now = datetime.datetime(2026, 10, 21, 20, 0, tzinfo=datetime.UTC)
        before_text = (FIXTURES_DIR / "host-443-before.cfg").read_text(encoding="utf-8")
        after_text = (FIXTURES_DIR / "host-443-after.cfg").read_text(encoding="utf-8")
        big_text = "access-list ACL_BIG extended permit ip any any\n" * 100

        (root / "before.cfg").write_text(before_text, encoding="utf-8")
        (root / "after.cfg").write_text(after_text, encoding="utf-8")
        (root / "big.cfg").write_text(big_text, encoding="utf-8")

        self.snaps = {
            10: SnapshotItem(
                id=10,
                device_id=1,
                source="asa_cli",
                taken_at=now - datetime.timedelta(days=1),
                storage_path="before.cfg",
                sha256=_sha(before_text),
                size_bytes=len(before_text.encode("utf-8")),
                versions={"asa": "9.16(4)"},
                created_at=now - datetime.timedelta(days=1),
            ),
            11: SnapshotItem(
                id=11,
                device_id=1,
                source="asa_cli",
                taken_at=now,
                storage_path="after.cfg",
                sha256=_sha(after_text),
                size_bytes=len(after_text.encode("utf-8")),
                versions={"asa": "9.16(4)"},
                created_at=now,
            ),
            12: SnapshotItem(
                id=12,
                device_id=1,
                source="asa_cli",
                taken_at=now + datetime.timedelta(hours=1),
                storage_path="big.cfg",
                sha256=_sha(big_text),
                size_bytes=len(big_text.encode("utf-8")),
                versions={"asa": "9.16(4)"},
                created_at=now + datetime.timedelta(hours=1),
            ),
        }

    def list_fcrs(self, **kwargs: Any) -> FcrListPage:
        return FcrListPage(items=[], total=0, limit=50, offset=0)

    def get_fcr_detail(self, fcr_id: int) -> FcrDetailData | None:
        return None

    def list_runs(self, **kwargs: Any) -> RunListPage:
        return RunListPage(items=[], total=0, limit=25, offset=0)

    def get_run_detail(self, run_id: str) -> RunDetailData | None:
        return None

    def get_run_replay(self, run_id: str, *, after_seq: int = 0) -> RunReplayData | None:
        return None

    def get_artifact(self, artifact_id: int) -> Any:
        return None

    def get_fcr_attachment(self, fcr_id: int, attachment_id: int) -> StoredAttachmentRecord | None:
        return None

    def list_devices(self, **kwargs: Any) -> list[DeviceSummary]:
        return [
            DeviceSummary(
                id=1,
                name="host-443.example.com",
                platform="asa",
                role="perimeter",
                site="DC1",
                mgmt_host="192.0.2.1",
                ha_mode="standalone",
                netbox_id=42,
                enabled=True,
            )
        ]

    def get_device_detail(self, device_id: int) -> DeviceDetailData | None:
        if device_id != 1:
            return None
        now = datetime.datetime(2026, 10, 21, 20, 0, tzinfo=datetime.UTC)
        return DeviceDetailData(
            device=self.list_devices()[0],
            snapshots=[self.snaps[11], self.snaps[10]],
            last_netbox_sync=NetBoxSyncSummary(
                run_id="11111111-1111-4111-8111-111111111111",
                collector_run_id=7,
                status="ok",
                started_at=now,
                finished_at=now,
                device_status="ok",
                summary="read host-443.example.com: 4 interface(s)",
            ),
        )

    def list_device_snapshots(self, device_id: int, *, limit: int = 100) -> list[SnapshotItem] | None:
        return [self.snaps[11], self.snaps[10]] if device_id == 1 else None

    def get_snapshot_diff(
        self,
        device_id: int,
        from_id: int,
        to_id: int,
        *,
        snapshots_root: pathlib.Path,
        max_bytes: int = 5 * 1024 * 1024,
    ) -> SnapshotDiffData | None:
        if device_id != 1:
            return None
        s1, s2 = self.snaps.get(from_id), self.snaps.get(to_id)
        if s1 is None or s2 is None:
            return None
        t1 = read_verified_snapshot_text(
            s1.storage_path, s1.sha256, snapshots_root=snapshots_root, max_bytes=max_bytes, snapshot_id=s1.id
        )
        t2 = read_verified_snapshot_text(
            s2.storage_path, s2.sha256, snapshots_root=snapshots_root, max_bytes=max_bytes, snapshot_id=s2.id
        )
        diff_text, added, removed, added_map = compute_unified_diff_and_added_lines(
            t1, t2, from_label=f"snapshot-{s1.id}", to_label=f"snapshot-{s2.id}"
        )
        attrs = attribute_diff_lines(t2, added_map, {"01234": (2, "01234")})
        return SnapshotDiffData(
            device_id=device_id,
            from_snapshot=s1,
            to_snapshot=s2,
            added_lines=added,
            removed_lines=removed,
            diff=diff_text,
            from_content=t1,
            to_content=t2,
            attributions=attrs,
        )

    def search(self, query: str, *, limit: int = 25) -> list[SearchHit]:
        return []

    def get_dashboard(self, **kwargs: Any) -> Any:
        return None


class _NbReader(NetBoxDeviceReaderProtocol):
    def get_device_ipam(self, netbox_device_id: int | None) -> NetBoxDeviceIpam:
        return NetBoxDeviceIpam(available=False, error="NetBox unreachable")

    def get_device_sites(self) -> dict[str, str]:
        return {"host-443.example.com": "DC1"}


class _NoopPubSub(RunEventPubSubProtocol):
    async def subscribe(self, channel: str) -> Any:
        raise NotImplementedError


def test_device_diff_route_returns_413_when_snapshot_exceeds_limit_and_enforces_rbac(
    tmp_path: pathlib.Path,
    api_settings: ApiSettings,
    jwks_client: JwksClient,
    audit_spy: RecordingAuditWriter,
    readiness_checker: ConfigurableReadinessChecker,
    primary_keypair: KeyPair,
) -> None:
    snap_dir = tmp_path / "snapshots"
    snap_dir.mkdir()
    store = _DiffTestStore(snap_dir)
    cfg = api_settings.model_copy(
        update={
            "snapshots_dir": str(snap_dir),
            "snapshot_diff_max_bytes": 2500,
        }
    )
    app = create_app(
        settings=cfg,
        jwks_client=jwks_client,
        audit_writer=audit_spy,
        readiness_checker=readiness_checker,
        read_store=store,
        run_pubsub=_NoopPubSub(),
        netbox_reader=_NbReader(),
        sse_tracker=SseConnectionTracker(),
    )
    client = TestClient(app)

    with client:
        # Unauthenticated -> 401
        assert client.get("/api/v1/devices/1/diff?from=10&to=11").status_code == 401
        # Ungrouped -> 403
        no_role = primary_keypair.mint_token(roles=[])
        assert (
            client.get(
                "/api/v1/devices/1/diff?from=10&to=11",
                headers={"Authorization": f"Bearer {no_role}"},
            ).status_code
            == 403
        )

        # Every role with device.read + fcr.read gets 200 on normal diff and 413 on oversized snapshot
        for role in Role:
            tok = primary_keypair.mint_token(roles=[role.value])
            headers = {"Authorization": f"Bearer {tok}"}
            expected = (
                200
                if (
                    Permission.DEVICE_READ in ROLE_PERMISSIONS[role]
                    and Permission.FCR_READ in ROLE_PERMISSIONS[role]
                )
                else 403
            )
            ok = client.get("/api/v1/devices/1/diff?from=10&to=11", headers=headers)
            assert ok.status_code == expected
            if expected == 200:
                body = ok.json()
                assert body["added_lines"] == 6
                assert body["removed_lines"] == 0
                assert len(body["attributions"]) == 5
                assert all(a["fcr_id"] == 2 and a["fcr_number"] == "01234" for a in body["attributions"])

            too_big = client.get("/api/v1/devices/1/diff?from=10&to=12", headers=headers)
            assert too_big.status_code == 413
            assert "too large to diff" in too_big.json()["detail"].lower()

            detail = client.get("/api/v1/devices/1", headers=headers)
            assert detail.status_code == 200
            assert detail.json()["last_netbox_sync"]["status"] == "ok"
            assert detail.json()["last_netbox_sync"]["collector_run_id"] == 7
