"""Database tests for WP-10 T2: tamper-evident audit log (0004_audit_chain)."""
from __future__ import annotations

import datetime
import itertools
import json
import os
import pathlib
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import psycopg
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from psycopg.types.json import Jsonb

from gai.db import (
    GENESIS_PREV_HASH,
    audit,
    canonical_audit_row_json,
    connect,
    verify_audit_chain,
)
from gai.logging import get_logger

ROOT = pathlib.Path(__file__).resolve().parents[2]
DB_DIR = ROOT / "db"
VERIFY_SCRIPT = ROOT / "scripts" / "gai-audit-chain-verify.py"
URL = os.environ.get("GAI_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")

logger = get_logger("tests.audit_chain")


def _alembic(*args: str) -> None:
    env = dict(os.environ, GAI_DATABASE_URL=URL or "")
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(DB_DIR / "alembic.ini"), *args],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )


def _conn(autocommit: bool = True) -> psycopg.Connection[Any]:
    assert URL is not None
    return psycopg.connect(URL.replace("postgresql+psycopg://", "postgresql://"), autocommit=autocommit)


def _wipe_audit_log(conn: psycopg.Connection[Any]) -> None:
    conn.execute("SET session_replication_role = replica")
    try:
        conn.execute("DELETE FROM gai.audit_log")
    finally:
        conn.execute("SET session_replication_role = DEFAULT")


def _superuser_exec(conn: psycopg.Connection[Any], stmt: str, params: tuple[Any, ...]) -> None:
    conn.execute("SET session_replication_role = replica")
    try:
        conn.execute(stmt, params)
    finally:
        conn.execute("SET session_replication_role = DEFAULT")


def _run_verify_script(*extra_args: str, anchor_file: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, GAI_DATABASE_URL=URL or "")
    cmd = [sys.executable, str(VERIFY_SCRIPT)]
    if anchor_file is not None:
        cmd.extend(["--anchor-file", str(anchor_file)])
    cmd.extend(extra_args)
    return subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False)


@pytest.fixture(scope="module")
def db() -> Any:
    _alembic("upgrade", "head")
    with _conn() as c:
        yield c


def test_migration_up_down_up_chains_existing_rows(db: psycopg.Connection[Any], tmp_path: pathlib.Path) -> None:
    """Criterion 1: Up -> down -> up migration works; existing rows are chained on upgrade."""
    _wipe_audit_log(db)
    _alembic("downgrade", "0003")

    # Verify 0004 columns are absent at 0003
    cols_0003 = {
        r[0]
        for r in db.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'gai' AND table_name = 'audit_log'"
        )
    }
    assert "chain_seq" not in cols_0003
    assert "prev_hash" not in cols_0003
    assert "row_hash" not in cols_0003

    # Insert pre-existing rows while on 0003 (including NULLs, nested detail, and fcr_id)
    db.execute(
        "SET session_replication_role = replica; "
        "DELETE FROM gai.fcrs WHERE jira_key = 'GNOC-AUDIT-1'; "
        "SET session_replication_role = DEFAULT;"
    )
    fcr_id = db.execute(
        "INSERT INTO gai.fcrs (jira_key, summary) VALUES ('GNOC-AUDIT-1', 'audit migration test') RETURNING id"
    ).fetchone()[0]

    r1 = db.execute(
        "INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail) "
        "VALUES ('system', 'installer', 'db.seed', NULL, NULL, NULL) RETURNING id"
    ).fetchone()[0]
    r2 = db.execute(
        "INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, fcr_id, detail) "
        "VALUES ('user', 'eng1', 'fcr.created', 'fcr', %s, %s, %s) RETURNING id",
        (str(fcr_id), fcr_id, Jsonb({"flows": 3, "site": "DC1", "nested": {"ok": True}})),
    ).fetchone()[0]
    r3 = db.execute(
        "INSERT INTO gai.audit_log (actor_type, actor, action, object_type, object_id, detail) "
        "VALUES ('agent', 'intake', 'intent.parsed', 'intent', '10', %s) RETURNING id",
        (Jsonb({"version": 1, "items": ["a", "b"]}),),
    ).fetchone()[0]

    # Upgrade to head (0004) — must chain existing rows in id order with chain_seq 1..3
    _alembic("upgrade", "head")

    rows = db.execute(
        "SELECT id, chain_seq, prev_hash, row_hash FROM gai.audit_log ORDER BY id ASC"
    ).fetchall()
    assert [row[0] for row in rows] == [r1, r2, r3]
    assert [row[1] for row in rows] == [1, 2, 3]
    assert rows[0][2] == GENESIS_PREV_HASH
    assert rows[1][2] == rows[0][3]
    assert rows[2][2] == rows[1][3]

    v = verify_audit_chain(db, anchor_path=tmp_path / "anchor.json")
    assert v.ok is True
    assert v.row_count == 3
    assert v.head_chain_seq == 3
    assert v.head_row_hash == rows[2][3]

    # Downgrade to 0003 and upgrade to head again
    _alembic("downgrade", "0003")
    cols_after_down = {
        r[0]
        for r in db.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'gai' AND table_name = 'audit_log'"
        )
    }
    assert "chain_seq" not in cols_after_down
    assert "prev_hash" not in cols_after_down
    assert "row_hash" not in cols_after_down

    _alembic("upgrade", "head")
    rows_reup = db.execute(
        "SELECT id, chain_seq, prev_hash, row_hash FROM gai.audit_log ORDER BY id ASC"
    ).fetchall()
    assert rows_reup == rows


def test_trigger_fills_chain_and_overwrites_spoofed_values(db: psycopg.Connection[Any]) -> None:
    """Trigger assigns chain_seq, prev_hash, and row_hash even if a caller passes spoofed values."""
    _wipe_audit_log(db)

    # Insert with spoofed chain_seq, prev_hash, row_hash
    row1 = db.execute(
        "INSERT INTO gai.audit_log (chain_seq, actor_type, actor, action, prev_hash, row_hash) "
        "VALUES (999, 'system', 'test', 'act.one', %s, %s) "
        "RETURNING id, chain_seq, prev_hash, row_hash",
        ("f" * 64, "e" * 64),
    ).fetchone()
    assert row1 is not None
    assert row1[1] == 1
    assert row1[2] == GENESIS_PREV_HASH
    assert row1[3] != "e" * 64

    # Insert via gai.db.audit()
    entry2 = audit(db, "collector", "act.two", "device", 42, {"ok": True})
    row2 = db.execute(
        "SELECT id, chain_seq, prev_hash, row_hash FROM gai.audit_log WHERE id = %s",
        (entry2.id,),
    ).fetchone()
    assert row2 is not None
    assert row2[1] == 2
    assert row2[2] == row1[3]
    assert row2[3] == entry2.row_hash

    v = verify_audit_chain(db, anchor_path=None, dry_run=True)
    assert v.ok is True
    assert v.row_count == 2


# Postgres text/jsonb forbids U+0000 (\x00) and lone UTF-16 surrogates.
_PG_TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),
        blacklist_characters=("\x00",),
    ),
    min_size=0,
    max_size=40,
)
_PG_NONEMPTY_TEXT = st.text(
    alphabet=st.characters(
        blacklist_categories=("Cs",),
        blacklist_characters=("\x00",),
    ),
    min_size=1,
    max_size=40,
)
_JSON_PRIMITIVE = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**53), max_value=2**53)
    | st.floats(allow_nan=False, allow_infinity=False, width=64)
    | _PG_TEXT
)
_JSON_VALUE = st.recursive(
    _JSON_PRIMITIVE,
    lambda children: st.lists(children, max_size=5) | st.dictionaries(_PG_TEXT, children, max_size=5),
    max_leaves=15,
)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    row_id=st.integers(min_value=1, max_value=10**12),
    chain_seq=st.integers(min_value=1, max_value=10**9),
    actor_type=st.sampled_from(["user", "agent", "system"]),
    actor=_PG_NONEMPTY_TEXT,
    action=_PG_NONEMPTY_TEXT,
    object_type=st.none() | _PG_TEXT,
    object_id=st.none() | _PG_TEXT,
    fcr_id=st.none() | st.integers(min_value=1, max_value=10**9),
    detail=st.none() | st.dictionaries(_PG_TEXT, _JSON_VALUE, max_size=6) | st.lists(_JSON_VALUE, max_size=5),
)
def test_canonical_json_matches_postgres_hypothesis(
    db: psycopg.Connection[Any],
    row_id: int,
    chain_seq: int,
    actor_type: str,
    actor: str,
    action: str,
    object_type: str | None,
    object_id: str | None,
    fcr_id: int | None,
    detail: Any,
) -> None:
    """Hypothesis test: random detail values and top-level text fields with quotes, backslashes,
    control characters and non-ASCII match PostgreSQL's gai.audit_row_canonical_json output.
    """
    at = datetime.datetime(2026, 11, 15, 10, 30, 45, 123456, tzinfo=datetime.UTC)
    detail_param = Jsonb(detail) if detail is not None else None
    row = db.execute(
        "SELECT gai.audit_row_canonical_json(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s), (%s::jsonb)::text",
        (
            row_id,
            chain_seq,
            at,
            actor_type,
            actor,
            action,
            object_type,
            object_id,
            fcr_id,
            detail_param,
            detail_param,
        ),
    ).fetchone()
    assert row is not None
    pg_canonical, pg_detail_text = row[0], row[1]

    py_canonical = canonical_audit_row_json(
        row_id=row_id,
        chain_seq=chain_seq,
        at=at,
        actor_type=actor_type,
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=object_id,
        fcr_id=fcr_id,
        detail_text=pg_detail_text,
    )
    assert py_canonical == pg_canonical


def test_tampered_row_detected_by_verify_script(db: psycopg.Connection[Any], tmp_path: pathlib.Path) -> None:
    """Criterion 2: A row changed by a superuser (triggers disabled) is detected by
    scripts/gai-audit-chain-verify.py, which exits 1 and names the row.
    """
    _wipe_audit_log(db)
    anchor = tmp_path / "audit-chain-anchor.json"

    e1 = audit(db, "user-a", "login.ok", "user", "user-a", {"ip": "192.0.2.10"})
    e2 = audit(db, "user-b", "plan.approved", "plan", 101, {"sha256": "abc123"})
    e3 = audit(db, "system", "collector.fmc", "manager", 1, {"devices": 4})

    # Clean chain passes with exit code 0 and writes the anchor
    proc_ok = _run_verify_script("--json", anchor_file=anchor)
    assert proc_ok.returncode == 0, proc_ok.stderr
    doc_ok = json.loads(proc_ok.stdout)
    assert doc_ok["results"][0]["status"] == "ok"
    assert anchor.is_file()
    anchor_data = json.loads(anchor.read_text(encoding="utf-8"))
    assert anchor_data["chain_seq"] == 3
    assert anchor_data["row_hash"] == e3.row_hash
    assert anchor_data["row_count"] == 3

    # Superuser disables triggers and tampers with row 2
    _superuser_exec(
        db,
        "UPDATE gai.audit_log SET actor = 'mallory' WHERE id = %s",
        (e2.id,),
    )

    # Verify script exits 1 and names the tampered row (both human and --json output)
    proc_fail = _run_verify_script(anchor_file=anchor)
    assert proc_fail.returncode == 1
    assert f"id={e2.id}" in proc_fail.stdout
    assert "chain_seq=2" in proc_fail.stdout

    proc_fail_json = _run_verify_script("--json", anchor_file=anchor)
    assert proc_fail_json.returncode == 1
    doc_fail = json.loads(proc_fail_json.stdout)
    assert doc_fail["results"][0]["status"] == "failed"
    assert f"id={e2.id}" in doc_fail["results"][0]["error"]
    assert "chain_seq=2" in doc_fail["results"][0]["error"]
    assert e1.id != e2.id


def test_chain_seq_gap_and_tail_truncation_detected(db: psycopg.Connection[Any], tmp_path: pathlib.Path) -> None:
    """Gap in chain_seq, tail truncation (lower head than anchor), and anchor hash mismatch
    are all detected by scripts/gai-audit-chain-verify.py with exit code 1.
    """
    _wipe_audit_log(db)
    anchor = tmp_path / "anchor.json"

    audit(db, "u1", "a1")
    e2 = audit(db, "u2", "a2")
    e3 = audit(db, "u3", "a3")

    # Save anchor at chain_seq=3
    res_ok = _run_verify_script(anchor_file=anchor)
    assert res_ok.returncode == 0

    # 1. Delete middle row (chain_seq=2) -> gap in chain_seq reported by number
    _superuser_exec(
        db,
        "DELETE FROM gai.audit_log WHERE id = %s",
        (e2.id,),
    )
    res_gap = _run_verify_script(anchor_file=anchor)
    assert res_gap.returncode == 1
    assert "chain_seq" in res_gap.stdout
    assert "2" in res_gap.stdout
    assert f"id={e3.id}" in res_gap.stdout

    # 2. Tail truncation: rebuild 3 clean rows, anchor at 3, then delete row 3
    _wipe_audit_log(db)
    anchor_trunc = tmp_path / "anchor-trunc.json"
    audit(db, "u1", "a1")
    audit(db, "u2", "a2")
    t3 = audit(db, "u3", "a3")

    assert _run_verify_script(anchor_file=anchor_trunc).returncode == 0

    _superuser_exec(
        db,
        "DELETE FROM gai.audit_log WHERE id = %s",
        (t3.id,),
    )
    res_trunc = _run_verify_script(anchor_file=anchor_trunc)
    assert res_trunc.returncode == 1
    assert "truncat" in res_trunc.stdout.lower() or "anchor" in res_trunc.stdout.lower()
    assert "3" in res_trunc.stdout and "2" in res_trunc.stdout

    # 3. Anchor hash mismatch: rewrite row 2's content AND recompute its row_hash under replica mode
    # so the 2-row chain is internally valid, and anchor is at chain_seq=2 with the original hash.
    _wipe_audit_log(db)
    anchor_rewrite = tmp_path / "anchor-rewrite.json"
    audit(db, "u1", "a1")
    r2 = audit(db, "u2", "a2")
    assert _run_verify_script(anchor_file=anchor_rewrite).returncode == 0

    _superuser_exec(
        db,
        """
        UPDATE gai.audit_log
           SET actor = 'rewritten',
               row_hash = gai.compute_audit_row_hash(
                 prev_hash,
                 gai.audit_row_canonical_json(
                   id, chain_seq, at, actor_type, 'rewritten', action, object_type, object_id, fcr_id, detail
                 )
               )
         WHERE id = %s
        """,
        (r2.id,),
    )
    res_rewrite = _run_verify_script(anchor_file=anchor_rewrite)
    assert res_rewrite.returncode == 1
    assert "anchor" in res_rewrite.stdout.lower()
    assert "chain_seq=2" in res_rewrite.stdout


def test_deterministic_out_of_id_order_chaining(db: psycopg.Connection[Any], tmp_path: pathlib.Path) -> None:
    """Condition 3: Insert a row with a high id using OVERRIDING SYSTEM VALUE, then one with a
    lower id; assert chain_seq order differs from id order and the verifier passes.
    """
    _wipe_audit_log(db)

    db.execute(
        "INSERT INTO gai.audit_log (id, actor_type, actor, action) "
        "OVERRIDING SYSTEM VALUE VALUES (500000, 'system', 'first-writer', 'high.id')"
    )
    db.execute(
        "INSERT INTO gai.audit_log (id, actor_type, actor, action) "
        "OVERRIDING SYSTEM VALUE VALUES (499999, 'system', 'second-writer', 'low.id')"
    )
    # Advance the identity sequence past 500000 so subsequent inserts do not collide
    db.execute("SELECT setval(pg_get_serial_sequence('gai.audit_log', 'id'), 500001, true)")

    rows = db.execute(
        "SELECT id, chain_seq, prev_hash, row_hash FROM gai.audit_log ORDER BY chain_seq ASC"
    ).fetchall()
    assert [r[0] for r in rows] == [500000, 499999]
    assert [r[1] for r in rows] == [1, 2]
    assert rows[0][2] == GENESIS_PREV_HASH
    assert rows[1][2] == rows[0][3]

    # Verify script passes when chain_seq order differs from id order
    res = _run_verify_script(anchor_file=tmp_path / "anchor.json")
    assert res.returncode == 0, res.stdout + res.stderr


def test_repeatable_read_blocks_fork_with_unique_error(db: psycopg.Connection[Any]) -> None:
    """Condition 4: Under REPEATABLE READ, a transaction whose snapshot started before a
    concurrent commit does not see the newly committed row, and UNIQUE (chain_seq) stops
    its insert with a UniqueViolation error rather than creating a fork.
    """
    _wipe_audit_log(db)
    audit(db, "init", "seed")

    with _conn(autocommit=False) as conn_rr, _conn(autocommit=False) as conn_rc:
        conn_rr.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        # Take the repeatable-read snapshot before conn_rc inserts and commits
        conn_rr.execute("SELECT count(*) FROM gai.audit_log")

        # conn_rc (READ COMMITTED) inserts chain_seq=2 and commits
        audit(conn_rc, "writer-rc", "action.rc")
        conn_rc.commit()

        # conn_rr now attempts to insert; its trigger snapshot only sees chain_seq=1,
        # so it computes chain_seq=2, which UNIQUE (chain_seq) rejects.
        with pytest.raises(psycopg.errors.UniqueViolation):
            audit(conn_rr, "writer-rr", "action.rr")
        conn_rr.rollback()

    v = verify_audit_chain(db, anchor_path=None, dry_run=True)
    assert v.ok is True
    assert v.row_count == 2


def test_thousand_concurrent_inserts_produce_valid_chain(
    db: psycopg.Connection[Any], tmp_path: pathlib.Path
) -> None:
    """Criterion 3: 1,000 concurrent inserts with random pre-commit sleeps produce a valid chain."""
    _wipe_audit_log(db)
    total = 1000
    workers = 20

    def _insert_batch(worker_idx: int, count: int) -> None:
        rng = random.Random(1000 + worker_idx)  # noqa: S311
        with connect(URL) as conn:
            conn.autocommit = True
            for i in range(count):
                with conn.transaction():
                    audit(
                        conn,
                        actor=f"worker-{worker_idx}",
                        action="concurrent.insert",
                        object_type="item",
                        object_id=f"{worker_idx}-{i}",
                        detail={"worker": worker_idx, "seq": i},
                    )
                    time.sleep(rng.uniform(0.0002, 0.002))

    per_worker = total // workers
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_insert_batch, w, per_worker) for w in range(workers)]
        for f in futures:
            f.result()

    rows = db.execute(
        "SELECT id, chain_seq, prev_hash, row_hash FROM gai.audit_log ORDER BY chain_seq ASC"
    ).fetchall()
    assert len(rows) == total
    assert [r[1] for r in rows] == list(range(1, total + 1))
    assert len({r[3] for r in rows}) == total

    ids = [r[0] for r in rows]
    inversions = sum(1 for a, b in itertools.pairwise(ids) if a > b)
    logger.info("1,000 concurrent inserts completed: %d id/chain_seq inversions observed", inversions)

    anchor = tmp_path / "concurrent-anchor.json"
    res = _run_verify_script(anchor_file=anchor)
    assert res.returncode == 0, res.stdout + res.stderr


def test_unwritable_anchor_fails_instead_of_passing_silently(
    db: psycopg.Connection[Any], tmp_path: pathlib.Path
) -> None:
    """QA regression (PR #8): if the anchor can't be written, the run fails (exit 1) rather than
    reporting OK with tail-truncation detection silently switched off.
    """
    _wipe_audit_log(db)
    audit(db, "u1", "a1")
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    anchor = blocker / "audit-chain-anchor.json"  # parent is a file, so every write fails

    res = _run_verify_script(anchor_file=anchor)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "could not be written" in res.stdout

    # --dry-run never writes the anchor, so the same path passes
    assert _run_verify_script("--dry-run", anchor_file=anchor).returncode == 0


@pytest.mark.parametrize(
    "content",
    ["[]", '"text"', "{}", '{"chain_seq": "3", "row_hash": "ab"}', '{"chain_seq": 2}', "not json"],
)
def test_malformed_anchor_file_is_reported(
    db: psycopg.Connection[Any], tmp_path: pathlib.Path, content: str
) -> None:
    """QA regression (PR #8): a malformed anchor file is a clean failure (exit 1), never a
    crash and never a silent pass.
    """
    _wipe_audit_log(db)
    audit(db, "u1", "a1")
    anchor = tmp_path / "anchor.json"
    anchor.write_text(content, encoding="utf-8")

    res = _run_verify_script(anchor_file=anchor)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "unreadable anchor file" in res.stdout
    assert "Traceback" not in res.stderr
