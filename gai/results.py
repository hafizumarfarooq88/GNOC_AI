"""Data models representing collector and script execution results."""

import datetime
from typing import Literal

from pydantic import BaseModel, Field


class DeviceResult(BaseModel):
    """Result of an operation on a single firewall or managed device."""

    device: str
    status: Literal["ok", "failed", "skipped", "skipped_busy", "missing", "stale", "cancelled"] = "ok"
    changes: list[str] = Field(default_factory=list)
    error: str | None = None


class RunResult(BaseModel):
    """Overall result of a collector or maintenance script run."""

    collector: str
    started_at: datetime.datetime
    finished_at: datetime.datetime
    results: list[DeviceResult] = Field(default_factory=list)
    cancelled: bool = False

    def exit_code(self) -> int:
        """Calculate script exit code: 0 = success, 1 = total failure or cancelled, 2 = partial failure."""
        if self.cancelled:
            return 1
        if not self.results:
            return 0

        failed_count = sum(1 for r in self.results if r.status in ("failed", "cancelled"))
        if failed_count == 0:
            return 0
        if failed_count == len(self.results):
            return 1
        return 2
