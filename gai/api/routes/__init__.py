"""Read-only API route modules for WP-11 visibility."""
from __future__ import annotations

from gai.api.routes.actions import router as actions_router
from gai.api.routes.artifacts import router as artifacts_router
from gai.api.routes.backups import router as backups_router
from gai.api.routes.dashboard import router as dashboard_router
from gai.api.routes.devices import router as devices_router
from gai.api.routes.fcrs import router as fcrs_router
from gai.api.routes.network import router as network_router
from gai.api.routes.runs import router as runs_router
from gai.api.routes.search import router as search_router

__all__ = [
    "actions_router",
    "artifacts_router",
    "backups_router",
    "dashboard_router",
    "devices_router",
    "fcrs_router",
    "network_router",
    "runs_router",
    "search_router",
]
