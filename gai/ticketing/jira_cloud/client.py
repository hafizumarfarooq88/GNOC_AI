"""Read-only HTTP client for Jira Cloud REST API v3 (supports Classic and Scoped tokens)."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import requests

from gai.logging import register_secret
from gai.secrets import Credential
from gai.ticketing.jira_cloud.models import TokenType, validate_jira_site_url

# Atlassian cloudIds are UUIDs; anything else must never be spliced into the gateway URL path.
_CLOUD_ID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ALLOWED_READ_POST_SUFFIXES = frozenset({"rest/api/3/jql/parse", "rest/api/3/search/jql"})


@dataclass
class JiraHttpError(Exception):
    """Structured error raised by ``JiraClient`` with human-readable fix hints."""

    message: str
    status_code: int | None = None
    hint: str | None = None

    def __str__(self) -> str:
        return self.message


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    timeout: float = 10.0,
    ca_bundle: str | None = None,
) -> tuple[bool, str]:
    """Verify DNS resolution, TCP reachability, and TLS certificate validation."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False, "Refusing raw IP literal for Jira TLS connection"
    except ValueError:
        pass

    ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cipher = tls_sock.cipher()
                version = tls_sock.version() or "TLS"
                cipher_name = cipher[0] if cipher else "verified"
                return True, f"{version} handshake verified ({cipher_name})"
    except TimeoutError:
        return False, f"Connection timed out after {int(timeout)}s reaching {host}:{port}"
    except ssl.SSLCertVerificationError as exc:
        return False, f"TLS certificate verification failed for {host}: {exc.reason}"
    except ssl.SSLError as exc:
        return False, f"TLS handshake error for {host}: {exc}"
    except OSError as exc:
        return False, f"Network or DNS failure reaching {host}:{port}: {exc}"


def _parse_retry_after(raw: str | None) -> float:
    if not raw:
        return 1.0
    try:
        seconds = float(raw.strip())
        return min(max(seconds, 0.1), 15.0)
    except ValueError:
        return 1.0


class JiraClient:
    """Bounded, read-only Jira Cloud HTTP client using ``requests.Session``."""

    def __init__(
        self,
        *,
        site_url: str,
        token_type: TokenType,
        credential: Credential,
        allowed_hosts: Sequence[str] = (),
        ca_bundle: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.site_url = validate_jira_site_url(site_url, allowed_hosts=allowed_hosts)
        self.token_type = token_type
        self.credential = credential
        register_secret(credential.password)
        self.timeout = timeout
        env_ca = os.environ.get("GAI_JIRA_CA_BUNDLE") or None
        self.ca_bundle = ca_bundle if ca_bundle is not None else env_ca
        self._session = requests.Session()
        self._session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
        self._api_base: str | None = None

    def close(self) -> None:
        self._session.close()

    def target_host(self) -> str:
        if self.token_type == "scoped":  # noqa: S105
            # Scoped tokens first check site_url for /_edge/tenant_info and hit api.atlassian.com gateway.
            return "api.atlassian.com"
        return urlsplit(self.site_url).hostname or ""

    def resolve_api_base(self) -> str:
        if self._api_base is not None:
            return self._api_base
        if self.token_type == "classic":  # noqa: S105
            self._api_base = f"{self.site_url}/rest/api/3"
            return self._api_base

        # Scoped token resolves cloudId via /_edge/tenant_info on the tenant site origin.
        tenant_info = self._raw_request("GET", f"{self.site_url}/_edge/tenant_info", authenticated=False)
        cloud_id = str(tenant_info.get("cloudId") or "").strip() if isinstance(tenant_info, dict) else ""
        if not _CLOUD_ID_RE.fullmatch(cloud_id):
            raise JiraHttpError(
                "Could not determine Atlassian cloudId from /_edge/tenant_info",
                hint="Check site_url or switch token type to Classic if using a non-standard host.",
            )
        self._api_base = f"https://api.atlassian.com/ex/jira/{cloud_id}/rest/api/3"
        return self._api_base

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> Any:
        base = self.resolve_api_base()
        cleaned = path.lstrip("/")
        return self._raw_request("GET", f"{base}/{cleaned}", params=params, authenticated=True)

    def read_post(self, path: str, *, json_body: dict[str, Any]) -> Any:
        cleaned = path.lstrip("/")
        full_suffix = f"rest/api/3/{cleaned}"
        if full_suffix not in _ALLOWED_READ_POST_SUFFIXES:
            raise JiraHttpError(f"Disallowed POST path '{full_suffix}': client is strictly read-only")
        base = self.resolve_api_base()
        return self._raw_request("POST", f"{base}/{cleaned}", json_body=json_body, authenticated=True)

    def _raw_request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        authenticated: bool = True,
    ) -> Any:
        verify: bool | str = self.ca_bundle if self.ca_bundle else True
        auth = (self.credential.username, self.credential.password) if authenticated else None
        retries_429 = 0
        retries_5xx = 0

        while True:
            try:
                resp = self._session.request(
                    method=method,
                    url=url,
                    params=params,
                    json=json_body,
                    auth=auth,
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=verify,
                )
            except requests.exceptions.Timeout as exc:
                raise JiraHttpError(
                    f"Request timed out after {int(self.timeout)}s calling Jira",
                    hint="Verify outbound firewall, HTTPS_PROXY, or Jira Cloud availability.",
                ) from exc
            except requests.exceptions.SSLError as exc:
                raise JiraHttpError(
                    f"TLS verification failed calling Jira: {exc}",
                    hint="Configure GAI_JIRA_CA_BUNDLE if using a corporate TLS inspection proxy.",
                ) from exc
            except requests.exceptions.RequestException as exc:
                raise JiraHttpError(
                    f"Network error calling Jira: {exc}",
                    hint="Verify DNS resolution, outbound egress, and HTTPS_PROXY settings.",
                ) from exc

            if 300 <= resp.status_code < 400:
                raise JiraHttpError(
                    f"Jira returned HTTP redirect ({resp.status_code}); redirects are not followed",
                    status_code=resp.status_code,
                    hint="Ensure site_url points directly to the canonical tenant origin.",
                )

            if resp.status_code == 429:
                if retries_429 >= 3:
                    raise JiraHttpError(
                        "Jira rate limit exceeded (HTTP 429) after 3 retries",
                        status_code=429,
                        hint="Wait briefly before re-running the connection check.",
                    )
                retries_429 += 1
                time.sleep(_parse_retry_after(resp.headers.get("Retry-After")))
                continue

            if 500 <= resp.status_code < 600:
                if retries_5xx >= 2:
                    raise JiraHttpError(
                        f"Jira server error (HTTP {resp.status_code}) after retries",
                        status_code=resp.status_code,
                        hint="Check Atlassian status or retry later.",
                    )
                retries_5xx += 1
                time.sleep(0.5 * retries_5xx)
                continue

            if resp.status_code >= 400:
                raise JiraHttpError(
                    f"Jira returned HTTP {resp.status_code}",
                    status_code=resp.status_code,
                )

            if not resp.content:
                return {}
            try:
                return resp.json()
            except ValueError as exc:
                raise JiraHttpError(
                    "Jira returned a non-JSON response",
                    status_code=resp.status_code,
                    hint="Verify site_url is a Jira Cloud REST endpoint and not an SSO login page.",
                ) from exc
