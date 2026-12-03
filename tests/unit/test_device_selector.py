"""QA WP-20 T10: one selector for portal, API, runner and schedules; unknown keys never widen a job."""
from __future__ import annotations

import pytest

from gai.backups.models import BackupTarget
from gai.backups.runner import MemoryBackupJobStore
from gai.device_selector import SelectorError, parse_selector, selector_sites
from gai.worker.schedules import BackupScheduleRow, expand_schedule_targets


def _match(sel: dict, **dev: object) -> bool:
    base: dict[str, object] = {
        "name": "core-sw-01",
        "platform": "nxos",
        "role": "switch",
        "site": "Site-A",
        "backup_enabled": True,
    }
    base.update(dev)
    return parse_selector(sel).matches(**base)  # type: ignore[arg-type]


def test_empty_selector_matches_everything() -> None:
    assert parse_selector({}).is_empty
    assert parse_selector(None).is_empty
    assert _match({})


@pytest.mark.parametrize(
    ("sel", "expected"),
    [
        ({"platforms": ["nxos"]}, True),
        ({"platforms": ["asa"]}, False),
        ({"platforms": ["cisco-nxos"]}, True),
        ({"platform": "ASA"}, False),
        ({"sites": ["site-a", "site-b"]}, True),
        ({"sites": ["site-b"]}, False),
        ({"site": "SITE-A"}, True),
        ({"roles": ["router"]}, False),
        ({"role": "Switch"}, True),
        ({"tags": ["core"]}, True),
        ({"tags": ["edge"]}, False),
        ({"name_glob": "core-*-0?"}, True),
        ({"name_glob": "core"}, False),
        ({"name_glob": "core-sw-[01]"}, False),
        ({"sites": ["site-a"], "platforms": ["asa"]}, False),
    ],
)
def test_selector_rules(sel: dict, expected: bool) -> None:
    assert _match(sel) is expected


def test_unconfigured_devices_need_opt_in() -> None:
    assert not _match({"sites": ["site-a"]}, backup_enabled=False)
    assert _match({"sites": ["site-a"], "include_unconfigured": True}, backup_enabled=False)


@pytest.mark.parametrize(
    "bad",
    [
        {"platfroms": ["asa"]},
        {"device_ids": [1]},
        {"sites": "x" * 200},
        {"sites": [1]},
        {"sites": {"a": 1}},
        {"include_unconfigured": "yes"},
        {"tags": ["t"] * 501},
        ["sites"],
    ],
)
def test_bad_selectors_are_refused(bad: object) -> None:
    with pytest.raises(SelectorError):
        parse_selector(bad)  # type: ignore[arg-type]


def test_selector_sites_merges_singular_and_plural() -> None:
    assert selector_sites({"site": "B", "sites": ["A"]}) == ["A", "B"]
    assert selector_sites({}) == []


def _target(i: int, name: str, platform: str, site: str, backup: bool = True) -> BackupTarget:
    return BackupTarget(
        target_type="device",
        target_id=i,
        name=name,
        platform=platform,
        role="firewall" if platform == "asa" else "switch",
        site=site,
        mgmt_host=f"192.0.2.{i}",
        enabled=True,
        backup_enabled=backup,
    )


def test_runner_honours_plural_selector_keys() -> None:
    """Before the fix {"platforms": ["asa"]} was ignored and every device was backed up."""
    store = MemoryBackupJobStore(
        targets=[
            _target(1, "fw-a", "asa", "Site-A"),
            _target(2, "sw-a", "nxos", "Site-A"),
            _target(3, "fw-b", "asa", "Site-B"),
            _target(4, "fw-c", "asa", "Site-A", backup=False),
        ]
    )
    got = store.list_targets(selector={"platforms": ["asa"], "sites": ["site-a"]})
    assert [t.name for t in got] == ["fw-a"]


def _row(selector: dict) -> BackupScheduleRow:
    return BackupScheduleRow(
        id=1,
        name="nightly",
        kind="config",
        command_set_id=None,
        command_set_name=None,
        selector=selector,
        rrule="FREQ=DAILY;BYHOUR=1;BYMINUTE=0",
        tz="site",
        enabled=True,
        version=1,
    )


SITE_TZ = {"Site-A": "Europe/London", "Site-B": "Europe/London", "Site-C": "Asia/Karachi"}


def test_schedule_split_keeps_the_users_sites() -> None:
    """Before the fix the per-time-zone split replaced the chosen sites with every site in the zone."""
    specs = expand_schedule_targets(_row({"sites": ["Site-A", "Site-C"], "platforms": ["asa"]}), SITE_TZ)
    sites = sorted(s for spec in specs for s in spec.selector["sites"])
    assert sites == ["Site-A", "Site-C"]
    assert all(spec.selector["platforms"] == ["asa"] for spec in specs)


def test_schedule_single_chosen_site_uses_its_zone() -> None:
    specs = expand_schedule_targets(_row({"sites": ["Site-C"]}), SITE_TZ)
    assert len(specs) == 1
    assert specs[0].tz == "Asia/Karachi"
