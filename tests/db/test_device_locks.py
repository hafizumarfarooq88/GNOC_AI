"""Tests for gai.locks PostgreSQL advisory locking against a real database."""

import os
import subprocess
import sys
import time

import pytest

from gai.db import connect
from gai.locks import DeviceBusyError, device_lock

URL = os.environ.get("GAI_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="GAI_TEST_DATABASE_URL not set")


def test_device_lock_acquire_and_busy_on_same_device():
    with connect(URL) as conn1, connect(URL) as conn2:
        with device_lock(conn1, "fmc", "fmc-test-01", wait_s=1):
            # Same device from conn2 with wait_s=0 must fail with DeviceBusyError
            with pytest.raises(DeviceBusyError):
                with device_lock(conn2, "fmc", "fmc-test-01", wait_s=0):
                    pass

        # After conn1 exits, conn2 must be able to acquire
        with device_lock(conn2, "fmc", "fmc-test-01", wait_s=1):
            pass


def test_device_lock_different_devices_concurrent():
    with connect(URL) as conn1, connect(URL) as conn2:
        with device_lock(conn1, "fmc", "fmc-test-01", wait_s=1):
            with device_lock(conn2, "fmc", "fmc-test-02", wait_s=1):
                pass


def test_device_lock_freed_on_sigkill():
    # Helper script to acquire lock and wait
    code = f"""
import os, sys, time
from gai.db import connect
from gai.locks import device_lock

url = {URL!r}
with connect(url) as conn:
    with device_lock(conn, "fmc", "fmc-test-sigkill", wait_s=5):
        sys.stdout.write("READY\\n")
        sys.stdout.flush()
        time.sleep(30)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # Wait until child has acquired lock
        line = proc.stdout.readline() if proc.stdout else ""
        assert "READY" in line

        with connect(URL) as conn2:
            with pytest.raises(DeviceBusyError):
                with device_lock(conn2, "fmc", "fmc-test-sigkill", wait_s=0):
                    pass

            # Kill child with SIGKILL
            proc.kill()
            proc.wait(timeout=5)

            # DB releases advisory lock within 5 seconds of backend connection closing
            acquired = False
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    with device_lock(conn2, "fmc", "fmc-test-sigkill", wait_s=0):
                        acquired = True
                        break
                except DeviceBusyError:
                    time.sleep(0.5)

            assert acquired, "Lock was not released within 5 seconds of holder process SIGKILL"
    finally:
        if proc.poll() is None:
            proc.kill()
