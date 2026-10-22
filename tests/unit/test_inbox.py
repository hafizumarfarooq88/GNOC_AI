"""The FCR inbox: device inventory, picking devices from NetBox locations, and the inbox job.

Runs offline: the demo ASA (tests/fixtures/asa/demo) replays recorded outputs instead of SSH.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from gai.fcr.devices import endpoint_ip, pick
from gai.inventory import Device, Inventory, InventoryError, load
from gai.joblock import job_lock

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "tests" / "fixtures" / "asa" / "demo"
SAMPLE = ROOT / "tests" / "fixtures" / "fcr" / "FCR-2001-sample.docx"

TOML = """
[netbox]
url = "http://192.0.2.50:8000"

[[device]]
host = "192.0.2.10"
site = "DC1"
cred_ref = "asa-lab"
enable_ref = "asa-enable"

[[device]]
host = "192.0.2.30"
platform = "cisco-nxos"
site = "DC1"
cred_ref = "nexus"
"""


def test_inventory_is_read_with_names_from_the_last_sync(tmp_path):
    inv_file, state = tmp_path / "devices.toml", tmp_path / "devices.json"
    inv_file.write_text(TOML, encoding="utf-8")
    state.write_text(json.dumps({"192.0.2.10": {"name": "FW-DC1-EDGE01"}}), encoding="utf-8")
    inv = load(str(inv_file), state)
    assert inv.netbox_url == "http://192.0.2.50:8000" and inv.token_ref == "netbox"
    fw, nexus = inv.devices
    assert fw.name == "FW-DC1-EDGE01" and fw.supported and not nexus.supported
    assert inv.by_name("fw-dc1-edge01") is fw and inv.by_name("192.0.2.30") is nexus
    assert fw.login_args() == ["--host", "192.0.2.10", "--port", "22", "--cred-ref", "asa-lab",
                               "--enable-ref", "asa-enable"]


@pytest.mark.parametrize("text, problem", [
    (None, "does not exist"),
    ("[[device]]\nhost = 1", "device"),
    ("[netbox]\n", r"lists no \[\[device\]\]"),
    ("[[device]", "not valid TOML"),
])
def test_inventory_problems_are_explained(tmp_path, text, problem):
    f = tmp_path / "devices.toml"
    if text is not None:
        f.write_text(text, encoding="utf-8")
    with pytest.raises(InventoryError, match=problem):
        load(str(f), tmp_path / "none.json")


def _loc(ip, fw=None, prefix="10.0.0.0/24", zone="dmz", others=()):
    return {"ip": ip, "found": fw is not None, "firewall": fw, "prefix": prefix, "zone": zone,
            "other_firewalls": list(others)}


def _inv():
    return Inventory(devices=[Device(host="192.0.2.10", site="DC1", cred_ref="a", name="FW1"),
                              Device(host="192.0.2.20", site="DC2", cred_ref="a", name="FW2"),
                              Device(host="192.0.2.30", site="DC1", cred_ref="a", name="NX1",
                                     platform="cisco-nxos")])


def test_devices_are_picked_from_where_netbox_places_each_address():
    locs = [_loc("10.1.0.5", "FW1"), _loc("10.2.0.5", "FW2"), _loc("10.1.0.6", "FW1"),
            _loc("198.51.100.7"), _loc("10.9.0.1", "NX1"), _loc("10.8.0.1", "FW9")]
    sel = pick([("10.1.0.5", "10.2.0.5"),          # between DMZs of two firewalls: both
                ("10.1.0.6/32", "198.51.100.7"),   # to an address behind a router: FW1 only
                ("198.51.100.7", "203.0.113.9"),   # neither end placed: for an engineer
                ("10.1.0.0/24", "10.9.0.1"),       # FW1 and a Nexus (no GAI scripts yet)
                ("any", "10.8.0.1")], locs, _inv())  # a device NetBox knows but the inventory doesn't
    by = {r.name: r for r in sel.runs}
    assert [r.name for r in sel.runs] == ["FW1", "FW2", "NX1", "FW9"]
    assert by["FW1"].flows == [1, 2] and by["FW2"].flows == [1] and by["NX1"].flows == [4]
    assert by["FW1"].problem is None and by["FW2"].problem is None
    assert "no FCR scripts" in (by["NX1"].problem or "") and "not in the device inventory" in (by["FW9"].problem or "")
    assert len(sel.unplaced) == 1 and sel.unplaced[0].startswith("flow 3 ")
    assert "10.1.0.5 is in 10.0.0.0/24 (dmz) on FW1: flow 1" in by["FW1"].why


def test_a_network_shared_by_two_firewalls_runs_on_both():
    sel = pick([("10.1.0.5", "198.51.100.1")], [_loc("10.1.0.5", "FW1", others=["FW2"])], _inv())
    assert [r.name for r in sel.runs] == ["FW1", "FW2"]


def test_endpoint_addresses():
    assert endpoint_ip("10.1.2.0/24") == "10.1.2.0" and endpoint_ip("10.1.2.3") == "10.1.2.3"
    assert endpoint_ip("any") is None and endpoint_ip("jump-host01") is None


def test_one_job_at_a_time(tmp_path):
    lock = tmp_path / "jobs.lock"
    with job_lock("first", lock) as first:
        with job_lock("second", lock) as second:
            assert first and not second
    with job_lock("third", lock) as third:
        assert third


def test_the_inbox_job_runs_each_new_fcr_and_files_it(tmp_path):
    inbox, out = tmp_path / "inbox", tmp_path / "out"
    inbox.mkdir()
    shutil.copy(SAMPLE, inbox / "FCR-2001.docx")
    (inbox / "~$FCR-2001.docx").write_bytes(b"lock")  # Word's lock file: left alone
    (inbox / "old.pdf").write_bytes(b"%PDF")  # can't be read: filed with the reason
    old = time.time() - 60
    for f in inbox.iterdir():
        os.utime(f, (old, old))
    (inbox / "copying.docx").write_bytes(b"half")  # still being copied: next run
    inv = tmp_path / "devices.toml"
    inv.write_text(f'[[device]]\nhost = "fw-dc1-edge01"\nsite = "DC1"\ncred_ref = "x"\nreplay = "{LAB}"\n',
                   encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "fcr-inbox-poll.py"), "--inbox", str(inbox),
                        "--out-dir", str(out), "--inventory", str(inv), "--all-devices", "--skip-netbox", "--json"],
                       cwd=ROOT, capture_output=True, text=True, timeout=300,
                       env={**os.environ, "GAI_JOB_LOCK": str(tmp_path / "jobs.lock")})  # not the live lock
    assert r.returncode != 0  # the PDF is reported as failed
    results = {x["device"]: x for x in json.loads(r.stdout)["results"]}
    assert results["FCR-2001"]["status"] == "ok" and results["old.pdf"]["status"] == "failed"
    assert (inbox / "processed" / "FCR-2001.docx").exists()
    assert "Save As" in (inbox / "failed" / "old.pdf.reason.txt").read_text(encoding="utf-8")
    assert {p.name for p in inbox.iterdir() if p.is_file()} == {"~$FCR-2001.docx", "copying.docx"}
    run = out / "FCR-2001"
    summary = next(run.glob("FCR-2001_*UTC_summary.md")).read_text(encoding="utf-8")
    assert "| fw-dc1-edge01 | 1, 2, 3, 4, 5 | Configuration prepared" in summary
    assert list((run / "fw-dc1-edge01").glob("FCR-2001_*UTC_evidence.docx"))
    assert list((run / "fw-dc1-edge01").glob("*_steps.log"))


def test_chained_job_steps_show_live_and_go_to_the_log(tmp_path, capsys):
    """A device run's steps appear as they happen (the journal is not silent for minutes)."""
    from gai.steps import _stream

    code = ("import sys, json; sys.stderr.write('=== Step 1: collect\\n'); "
            "print(json.dumps({'status': 'ok', 'big': 'x' * 200000}))")
    log = tmp_path / "dev" / "steps.log"
    rc, out, err = _stream([sys.executable, "-c", code], "scripts/x.py", log)
    assert rc == 0
    assert len(out) > 200000 and "Step 1" in err
    assert "    | === Step 1: collect" in capsys.readouterr().err
    assert log.read_text(encoding="utf-8").startswith("$ scripts/x.py\n=== Step 1: collect")
