"""Tests for gai.locks device advisory lock."""

import time
from unittest.mock import MagicMock

import pytest

from gai.locks import DeviceBusyError, device_lock, hash_lock_key


def test_hash_lock_key_consistency():
    key1 = hash_lock_key("fmc", "fmc-lab-01")
    key2 = hash_lock_key("fmc", "fmc-lab-01")
    assert key1 == key2
    assert isinstance(key1, int)
    # Check that it fits in signed 64-bit int (-2^63 to 2^63-1)
    assert -(2**63) <= key1 <= 2**63 - 1

    key_diff = hash_lock_key("fmc", "fmc-lab-02")
    assert key1 != key_diff


def test_device_lock_success():
    conn = MagicMock()
    # Mock pg_try_advisory_lock returning True
    conn.execute.return_value.fetchone.return_value = (True,)

    with device_lock(conn, "fmc", "fmc-lab-01", wait_s=1):
        pass

    # Verify try lock was called, and unlock was called on exit
    calls = [c[0][0] for c in conn.execute.call_args_list]
    assert any("pg_try_advisory_lock" in q for q in calls)
    assert any("pg_advisory_unlock" in q for q in calls)


def test_device_lock_busy():
    conn = MagicMock()
    # Mock pg_try_advisory_lock returning False
    conn.execute.return_value.fetchone.return_value = (False,)

    with pytest.raises(DeviceBusyError) as exc_info:
        with device_lock(conn, "fmc", "fmc-lab-01", wait_s=0):
            pass

    assert "busy" in str(exc_info.value).lower()
    assert "fmc-lab-01" in str(exc_info.value)


def test_device_lock_release_on_exception():
    conn = MagicMock()
    conn.execute.return_value.fetchone.return_value = (True,)

    with pytest.raises(RuntimeError):
        with device_lock(conn, "fmc", "fmc-lab-01", wait_s=1):
            raise RuntimeError("Operation failure inside block")

    calls = [c[0][0] for c in conn.execute.call_args_list]
    assert any("pg_advisory_unlock" in q for q in calls)


def test_device_lock_retry_success(monkeypatch):
    conn = MagicMock()
    # First attempt fails, second succeeds
    conn.execute.side_effect = [
        MagicMock(fetchone=MagicMock(return_value=(False,))),
        MagicMock(fetchone=MagicMock(return_value=(True,))),
        MagicMock(fetchone=MagicMock(return_value=(True,))),  # for unlock
    ]
    monkeypatch.setattr(time, "sleep", lambda s: None)

    with device_lock(conn, "fmc", "fmc-lab-01", wait_s=5):
        pass

    assert conn.execute.call_count >= 2
