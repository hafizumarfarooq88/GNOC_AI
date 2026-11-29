"""Jira Cloud ticketing provider package."""
from __future__ import annotations

from gai.ticketing.base import register_provider
from gai.ticketing.jira_cloud.provider import JiraCloudProvider


def register_jira_cloud_provider() -> None:
    """Register the built-in Jira Cloud provider instance."""
    register_provider(JiraCloudProvider())


__all__ = ["JiraCloudProvider", "register_jira_cloud_provider"]
