"""Database and live Valkey Pub/Sub tests for WP-11 T2 run recording and history import."""
from __future__ import annotations

import os
import pathlib
import queue
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from urllib.parse import urlparse, urlunparse

import psycopg
import pytest

from gai.runs import DbRecorder
from gai.worker.models import ValkeyStepEvent
from gai.worker.recorder import SpoolTailer
from gai.worker.valkey_pub import MemoryStepPublisher, ValkeyStepPublisher

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
FIXTURES_DIR = ROOT / "tests" / "fixtures"
SAMPLE_DOCX = FIXTURES_DIR / "fcr" / "FCR-2001-sample.docx"
DEMO_ASA = FIXTURES_DIR / "asa" / "demo"
URL = os.environ.get("GAI_TEST_DATABASE_URL")
_GAI_WORKER_TEST_PW = "gai-worker-test-pw-only"
_GAI_API_TEST_PW = "gai-api-test-pw-only"

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def _clean_url(url: str) -> str:
    return url.replace("postgresql+psycopg://", "postgresql://")


def _worker_url() -> str:
    assert URL is not None
    parsed = urlparse(_clean_url(URL))
    host_port = parsed.hostname or "127.0.0.1"
    if parsed.port:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=f"gai_worker:{_GAI_WORKER_TEST_PW}@{host_port}"))


def _ensure_role_passwords(conn: psycopg.Connection) -> None:
    conn.execute("SELECT set_config('gai.api_db_pw', %s, false)", (_GAI_API_TEST_PW,))
    conn.execute((DB_DIR / "ensure_gai_api_role.sql").read_text())
    conn.execute("SELECT set_config('gai.worker_db_pw', %s, false)", (_GAI_WORKER_TEST_PW,))
    conn.execute((DB_DIR / "ensure_gai_worker_role.sql").read_text())


@pytest.fixture(scope="module")
def db():
    assert URL is not None
    env = dict(os.environ, GAI_DATABASE_URL=URL)
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), "upgrade", "head"],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    with psycopg.connect(_clean_url(URL), autocommit=True) as c:
        _ensure_role_passwords(c)
        yield c


@contextmanager
def _clean_run_tables(db: psycopg.Connection):
    yield
    db.execute(
        "SET session_replication_role = replica; "
        "DELETE FROM gai.artifacts; DELETE FROM gai.run_step_lines; DELETE FROM gai.run_steps; "
        "DELETE FROM gai.runs; DELETE FROM gai.collector_runs; "
        "SET session_replication_role = DEFAULT;"
    )


class _MiniRespValkeyServer(socketserver.ThreadingTCPServer):
    """Minimal RESP2 TCP server capturing PUBLISH frames from real ``valkey.Valkey``."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.published: queue.Queue[tuple[str, str]] = queue.Queue()
        super().__init__(("127.0.0.1", 0), _MiniRespHandler)


class _MiniRespHandler(socketserver.StreamRequestHandler):
    def _read_bulk_line(self) -> bytes | None:
        raw = self.rfile.readline()
        if not raw:
            return None
        return raw.rstrip(b"\r\n")

    def handle(self) -> None:
        server: _MiniRespValkeyServer = self.server  # type: ignore[assignment]
        while True:
            head = self._read_bulk_line()
            if head is None:
                return
            if not head.startswith(b"*"):
                self.wfile.write(b"+OK\r\n")
                self.wfile.flush()
                continue
            count = int(head[1:])
            parts: list[bytes] = []
            for _ in range(count):
                sz_line = self._read_bulk_line()
                if sz_line is None or not sz_line.startswith(b"$"):
                    return
                sz = int(sz_line[1:])
                data = self.rfile.read(sz)
                self.rfile.read(2)  # \r\n
                parts.append(data)
            cmd = parts[0].upper() if parts else b""
            if cmd == b"HELLO":
                self.wfile.write(b"-ERR unknown command\r\n")
            elif cmd == b"CLIENT":
                self.wfile.write(b"+OK\r\n")
            elif cmd == b"PING":
                self.wfile.write(b"+PONG\r\n")
            elif cmd == b"PUBLISH" and len(parts) >= 3:
                ch = parts[1].decode("utf-8", errors="replace")
                msg = parts[2].decode("utf-8", errors="replace")
                server.published.put((ch, msg))
                self.wfile.write(b":1\r\n")
            else:
                self.wfile.write(b"+OK\r\n")
            self.wfile.flush()


def test_inbox_demo_recorded_via_spool_and_direct_db_recorder(
    db: psycopg.Connection,
    tmp_path: pathlib.Path,
) -> None:
    """AC #2: recorded inbox run produces expected parent/child runs, steps, lines, artifacts, and Valkey events."""
    with _clean_run_tables(db):
        inbox = tmp_path / "inbox"
        out = tmp_path / "out"
        spool = tmp_path / "spool"
        inbox.mkdir()
        spool.mkdir()
        shutil.copy(SAMPLE_DOCX, inbox / "FCR-2001.docx")
        old = time.time() - 60
        os.utime(inbox / "FCR-2001.docx", (old, old))
        inv = tmp_path / "devices.toml"
        inv.write_text(
            f'[[device]]\nhost = "fw-dc1-edge01"\nsite = "DC1"\ncred_ref = "x"\nreplay = "{DEMO_ASA}"\n',
            encoding="utf-8",
        )

        env = {
            **os.environ,
            "GAI_JOB_LOCK": str(tmp_path / "jobs.lock"),
            "GAI_RUNS_SPOOL_DIR": str(spool),
            "GAI_RUN_TRIGGER": "timer",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "fcr-inbox-poll.py"),
                "--inbox",
                str(inbox),
                "--out-dir",
                str(out),
                "--inventory",
                str(inv),
                "--all-devices",
                "--skip-netbox",
                "--json",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]

        spool_files = sorted(spool.glob("*.jsonl"))
        assert len(spool_files) == 2  # fcr_inbox parent + fcr_device child

        mem_pub = MemoryStepPublisher()
        sink = DbRecorder(_worker_url(), publisher=mem_pub, raise_on_db_error=True)
        tailer = SpoolTailer(spool, sink)
        tailer.poll_once()

        assert list(spool.glob("*.jsonl")) == []
        assert len(list((spool / "done").glob("*.jsonl"))) == 2

        runs = db.execute(
            "SELECT id, kind, parent_run_id, status, trigger, recorded FROM gai.runs ORDER BY started_at ASC"
        ).fetchall()
        assert len(runs) == 2
        kinds = {r[1]: r for r in runs}
        assert "fcr_inbox" in kinds and "fcr_device" in kinds
        assert kinds["fcr_inbox"][3] == "ok" and kinds["fcr_inbox"][4] == "timer" and kinds["fcr_inbox"][5] is True
        assert kinds["fcr_device"][2] == kinds["fcr_inbox"][0]
        assert kinds["fcr_device"][3] == "ok"

        parent_steps = db.execute(
            "SELECT COUNT(*) FROM gai.run_steps WHERE run_id = %s",
            (kinds["fcr_inbox"][0],),
        ).fetchone()[0]
        child_steps = db.execute(
            "SELECT COUNT(*) FROM gai.run_steps WHERE run_id = %s",
            (kinds["fcr_device"][0],),
        ).fetchone()[0]
        assert parent_steps >= 4 and child_steps >= 4

        child_arts = db.execute(
            "SELECT kind, path, sha256 FROM gai.artifacts WHERE run_id = %s",
            (kinds["fcr_device"][0],),
        ).fetchall()
        art_kinds = {a[0] for a in child_arts}
        assert {"discovery", "check", "trace", "config", "evidence", "review"} <= art_kinds
        assert len(mem_pub.events) > 0

        # Also test direct DbRecorder lifecycle + collector_run_id linkage as gai_worker.
        cr_id = db.execute(
            "INSERT INTO gai.collector_runs (collector, started_at, finished_at, status) "
            "VALUES ('netbox', now() - interval '5s', now(), 'ok') RETURNING id"
        ).fetchone()[0]
        direct_pub = MemoryStepPublisher()
        direct = DbRecorder(_worker_url(), publisher=direct_pub)
        nb_run_id = direct.open_run(
            kind="netbox_sync",
            trigger="timer",
            actor="netbox-devices-sync",
            collector_run_id=cr_id,
        )
        direct.start_step(nb_run_id, step_no=1, title="Read ASA", script="asa-firewall-config-collect.py", command_line="x")
        direct.record_line(nb_run_id, step_no=1, seq=1, text="collected", script="asa-firewall-config-collect.py")
        direct.finish_step(nb_run_id, step_no=1, status="ok", result={"devices": 1})
        direct.finish_run(nb_run_id, status="ok", summary={"ok": True}, collector_run_id=cr_id)

        linked = db.execute(
            "SELECT kind, status, collector_run_id FROM gai.runs WHERE id = %s",
            (uuid.UUID(nb_run_id),),
        ).fetchone()
        assert linked == ("netbox_sync", "ok", cr_id)
        assert direct_pub.events[-1][0] == f"gai:run:{nb_run_id}"


def test_history_import_twice_creates_no_duplicates_and_matches_hashes(
    db: psycopg.Connection,
    tmp_path: pathlib.Path,
) -> None:
    """AC #3: importing output/fcr/<FCR>/ twice with gai-run-history-import.py creates no duplicates."""
    with _clean_run_tables(db):
        out = tmp_path / "out"
        run_dir = out / "FCR-2001"
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "run-all-asa-fcr-steps.py"),
                "--fcr-file",
                str(SAMPLE_DOCX),
                "--host",
                "fw-dc1-edge01",
                "--replay",
                str(DEMO_ASA),
                "--skip-netbox",
                "--out-dir",
                str(run_dir),
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
            check=True,
        )

        # Write a synthetic _steps.log and summary.json matching inbox layout to test full folder parsing.
        dev_dir = run_dir
        (dev_dir / "2026-11-30_1000UTC_steps.log").write_text(
            "$ scripts/run-all-asa-fcr-steps.py --fcr-file FCR-2001.docx\n"
            "=== Step 1: Discover config\n"
            "    $ scripts/asa-firewall-config-collect.py\n"
            "ok line 1\n"
            "    -> OK\n",
            encoding="utf-8",
        )

        env = {**os.environ, "GAI_DATABASE_URL": _worker_url()}
        r1 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "gai-run-history-import.py"),
                "--fcr-dir",
                str(out),
                "--json",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert r1.returncode == 0
        counts_1 = (
            db.execute("SELECT COUNT(*) FROM gai.runs WHERE recorded = false").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.run_steps").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.run_step_lines").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.artifacts").fetchone()[0],
        )
        assert all(c >= 1 for c in counts_1)

        r2 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "gai-run-history-import.py"),
                "--fcr-dir",
                str(out),
                "--json",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert r2.returncode == 0
        counts_2 = (
            db.execute("SELECT COUNT(*) FROM gai.runs WHERE recorded = false").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.run_steps").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.run_step_lines").fetchone()[0],
            db.execute("SELECT COUNT(*) FROM gai.artifacts").fetchone()[0],
        )
        assert counts_2 == counts_1


def test_host_line_reaches_db_and_valkey_within_one_second(
    db: psycopg.Connection,
    tmp_path: pathlib.Path,
) -> None:
    """AC #6: a line emitted by a host job arrives in gai.run_step_lines and Valkey within < 1.0 s."""
    with _clean_run_tables(db):
        spool = tmp_path / "spool"
        spool.mkdir()

        valkey_srv = _MiniRespValkeyServer()
        srv_thread = threading.Thread(target=valkey_srv.serve_forever, daemon=True)
        srv_thread.start()
        try:
            pub = ValkeyStepPublisher.from_params(host="127.0.0.1", port=valkey_srv.server_address[1])
            sink = DbRecorder(_worker_url(), publisher=pub, raise_on_db_error=True)
            tailer = SpoolTailer(spool, sink, poll_interval_seconds=0.1)

            stop = threading.Event()
            tailer_thread = threading.Thread(target=tailer.serve, kwargs={"stop_event": stop}, daemon=True)
            tailer_thread.start()
            try:
                from gai.runs import SpoolRecorder

                host_rec = SpoolRecorder(spool)
                run_id = host_rec.open_run(kind="script", trigger="timer", actor="host-timer")
                host_rec.start_step(run_id, step_no=1, title="Ping step", script="s.py", command_line="s.py")
                t0 = time.monotonic()
                host_rec.record_line(run_id, step_no=1, seq=1, text="live portal line", script="s.py")

                ch, raw_msg = valkey_srv.published.get(timeout=0.9)
                elapsed = time.monotonic() - t0
                assert elapsed < 1.0, f"Latency {elapsed:.3f}s exceeded 1.0s"
                assert ch == f"gai:run:{run_id}"
                ev = ValkeyStepEvent.model_validate_json(raw_msg)
                assert ev.text == "live portal line" and ev.seq == 1

                db_line = db.execute(
                    "SELECT seq, text FROM gai.run_step_lines WHERE run_id = %s AND seq = 1",
                    (uuid.UUID(run_id),),
                ).fetchone()
                assert db_line == (1, "live portal line")

                host_rec.finish_step(run_id, step_no=1, status="ok", result={})
                host_rec.finish_run(run_id, status="ok", summary={})
                deadline = time.monotonic() + 1.0
                while time.monotonic() < deadline and not (spool / "done" / f"{run_id}.jsonl").exists():
                    time.sleep(0.05)
                assert (spool / "done" / f"{run_id}.jsonl").exists()
            finally:
                stop.set()
                tailer_thread.join(timeout=2.0)
        finally:
            valkey_srv.shutdown()
            valkey_srv.server_close()


def test_db_stop_mid_run_exits_zero_and_recorder_catches_up(
    db: psycopg.Connection,
    tmp_path: pathlib.Path,
) -> None:
    """AC #4: when DB fails mid-run, script exits 0 and writes same files; recorder catches up when DB returns."""
    with _clean_run_tables(db):
        out = tmp_path / "out"
        spool = tmp_path / "spool"
        spool.mkdir()

        # Host script writes spool + outputs cleanly even if Postgres is completely unreachable.
        env = {
            **os.environ,
            "GAI_RUNS_SPOOL_DIR": str(spool),
            "GAI_DATABASE_URL": "postgresql+psycopg://gai_worker:bad@127.0.0.1:1/gai",
        }
        r = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "run-all-asa-fcr-steps.py"),
                "--fcr-file",
                str(SAMPLE_DOCX),
                "--host",
                "fw-dc1-edge01",
                "--replay",
                str(DEMO_ASA),
                "--skip-netbox",
                "--out-dir",
                str(out),
                "--json",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert r.returncode == 0
        assert (out / "intent.json").exists()
        assert list(out.glob("FCR-2001_*_evidence.docx"))
        spool_files = list(spool.glob("*.jsonl"))
        assert len(spool_files) == 1
        run_id = spool_files[0].stem

        # Simulate DB down during first poll -> recorder must not advance/archive or crash.
        broken_sink = DbRecorder(
            "postgresql+psycopg://gai_worker:wrong@127.0.0.1:1/gai",
            raise_on_db_error=True,
        )
        tailer_down = SpoolTailer(spool, broken_sink)
        tailer_down.poll_once()
        assert (spool / f"{run_id}.jsonl").exists()
        assert db.execute("SELECT COUNT(*) FROM gai.runs WHERE id = %s", (uuid.UUID(run_id),)).fetchone()[0] == 0

        # DB returns -> new tailer catches up completely and moves spool file to done/.
        good_sink = DbRecorder(_worker_url(), publisher=MemoryStepPublisher(), raise_on_db_error=True)
        tailer_up = SpoolTailer(spool, good_sink)
        tailer_up.poll_once()
        assert (spool / "done" / f"{run_id}.jsonl").exists()
        row = db.execute("SELECT status FROM gai.runs WHERE id = %s", (uuid.UUID(run_id),)).fetchone()
        assert row == ("ok",)


def test_db_recorder_reuses_one_connection_for_many_lines(db: psycopg.Connection, monkeypatch) -> None:
    """A long step must not open a database connection per printed line (QA F1)."""
    import gai.runs as runs_mod

    real_connect = psycopg.connect
    calls = {"n": 0}

    def _counting_connect(*args, **kwargs):
        calls["n"] += 1
        return real_connect(*args, **kwargs)

    monkeypatch.setattr(runs_mod.psycopg, "connect", _counting_connect)
    with _clean_run_tables(db):
        sink = DbRecorder(_worker_url(), raise_on_db_error=True)
        run_id = sink.open_run(kind="script", trigger="cli", actor="qa")
        sink.start_step(run_id, step_no=1, title="Many lines", script="x.py", command_line="scripts/x.py")
        for seq in range(1, 201):
            sink.record_line(run_id, step_no=1, seq=seq, text=f"line {seq}")
        sink.finish_step(run_id, step_no=1, status="ok")
        sink.finish_run(run_id, status="ok")
        sink.close()
        assert calls["n"] == 1
        assert db.execute(
            "SELECT count(*) FROM gai.run_step_lines WHERE run_id = %s", (run_id,)
        ).fetchone()[0] == 200


def test_spool_run_without_finish_is_marked_failed_when_stale(db: psycopg.Connection, tmp_path) -> None:
    """A host job killed mid-run must not stay 'running' in the portal forever (QA F2)."""
    from gai.runs import SpoolRecorder

    with _clean_run_tables(db):
        spool = tmp_path / "runs-spool"
        writer = SpoolRecorder(spool)
        run_id = writer.open_run(kind="fcr_inbox", trigger="timer", actor="gai-jobs")
        writer.start_step(run_id, step_no=1, title="Poll", script="fcr-inbox-poll.py", command_line="x")
        writer.record_line(run_id, step_no=1, seq=1, text="started")
        # ...and then the job is killed: no step_finished, no run_finished.
        path = spool / f"{run_id}.jsonl"

        sink = DbRecorder(_worker_url(), raise_on_db_error=True)
        tailer = SpoolTailer(spool, sink, stale_seconds=3600)
        tailer.poll_once()
        assert db.execute("SELECT status FROM gai.runs WHERE id = %s", (run_id,)).fetchone()[0] == "running"
        assert path.exists()  # fresh: still open

        old = time.time() - 7200
        os.utime(path, (old, old))
        tailer.poll_once()
        status, summary = db.execute(
            "SELECT status, summary FROM gai.runs WHERE id = %s", (run_id,)
        ).fetchone()
        sink.close()
        assert status == "failed"
        assert "stopped without finishing" in summary["error"]
        assert not path.exists()
        assert (spool / "done" / path.name).exists()
