"""The live lock check must not fail just because an upstream package released a new version."""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "qa"))

import check_locks  # noqa: E402


def test_verify_compile_starts_from_the_committed_lock(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """2026-12-01: opentelemetry-api 1.45.3 was released and every PR failed G13 until a re-lock.
    uv keeps the pins of an existing output file, so the compile must start from the committed lock."""
    seen: dict[str, str] = {}

    def fake_compile(in_path: pathlib.Path, out_path: pathlib.Path, svc: str, root: pathlib.Path) -> None:
        seen[svc] = out_path.read_text(encoding="utf-8")

    monkeypatch.setattr(check_locks, "_uv_compile", fake_compile)
    check_locks.check_repo_locks(ROOT, verify_compile=True)
    assert set(seen) == {"api", "worker", "tools"}
    for svc, text in seen.items():
        assert text == (ROOT / "deploy" / svc / "requirements.txt").read_text(encoding="utf-8"), svc
