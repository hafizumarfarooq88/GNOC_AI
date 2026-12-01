"""Locust load test against 100,000 seeded FCRs (WP-11 T3 acceptance gate)."""
from __future__ import annotations

import os
import random

from locust import HttpUser, between, task

_TOKEN = os.environ.get("GAI_LOAD_JWT", "")
_MIN_ID = int(os.environ.get("GAI_LOAD_FCR_MIN_ID", "1"))
_MAX_ID = int(os.environ.get("GAI_LOAD_FCR_MAX_ID", "100000"))

_SEARCH_TERMS = (
    "GNOC-CR-054321",
    "FCR-012345",
    "SD-150000",
    "192.0.2.42",
    "requester-42@example.com",
    "fw-dc1-edge01",
    "inside_partner_42",
)


class PortalReadUser(HttpUser):
    """Simulates concurrent portal users browsing FCR queue, detail, and search."""

    wait_time = between(0.05, 0.15)

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {_TOKEN}"}

    @task(3)
    def get_dashboard(self) -> None:
        self.client.get(
            "/api/v1/dashboard",
            name="/api/v1/dashboard",
            headers=self._headers(),
        )

    @task(4)
    def list_fcrs(self) -> None:
        self.client.get(
            "/api/v1/fcrs?limit=50&offset=0",
            name="/api/v1/fcrs",
            headers=self._headers(),
        )

    @task(3)
    def get_fcr_detail(self) -> None:
        fid = random.randint(_MIN_ID, _MAX_ID)  # noqa: S311
        self.client.get(
            f"/api/v1/fcrs/{fid}",
            name="/api/v1/fcrs/{fcr_id}",
            headers=self._headers(),
        )

    @task(3)
    def search_all(self) -> None:
        term = random.choice(_SEARCH_TERMS)  # noqa: S311
        self.client.get(
            f"/api/v1/search?q={term}",
            name="/api/v1/search",
            headers=self._headers(),
        )
