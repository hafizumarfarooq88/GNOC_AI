"""Non-interactive, read-only FMC client wrapping FMCToolkit."""

import builtins
import getpass
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import requests

from fwexpert.scripts.fmc_toolkit import FMCToolkit
from gai.fmc.endpoints import (
    ENDPOINT_AUTH_GENERATE,
    ENDPOINT_AUTH_REFRESH,
    ENDPOINT_AUTH_REVOKE,
    ENDPOINT_SERVER_VERSION,
)
from gai.fmc.models import FmcVersion
from gai.logging import get_logger, register_secret
from gai.secrets import Credential

logger = get_logger("gai.fmc")

ALLOWED_WRITE_PATHS: tuple[str, ...] = (
    ENDPOINT_AUTH_GENERATE,
    ENDPOINT_AUTH_REFRESH,
    ENDPOINT_AUTH_REVOKE,
)


class FmcError(Exception):
    """Base exception for FMC client errors."""


class ReadOnlyViolation(FmcError):
    """Raised when a write operation is attempted through the read-only FMC client."""


class NonInteractiveError(FmcError):
    """Raised when an interactive prompt is attempted in non-interactive mode."""


class FmcSessionLostError(FmcError):
    """Raised when FMC session is terminated repeatedly due to concurrent logins."""

    def __init__(
        self,
        message: str = "api_session_lost: Is someone using GAI's FMC API user in the FMC web interface?",
    ) -> None:
        super().__init__(message)
        self.reason = "api_session_lost"
        self.hint = "Is someone using GAI's FMC API user in the FMC web interface?"


class TokenBucket:
    """Thread-safe token bucket rate limiter to stay under FMC's rate limit (<100 req/min)."""

    def __init__(self, capacity: float = 100.0, refill_rate: float = 1.5) -> None:
        self.capacity = capacity
        self.tokens = capacity
        self.refill_rate = refill_rate
        self.last_update = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, count: float = 1.0) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_update
            self.last_update = now
            self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
            if self.tokens < count:
                wait_time = (count - self.tokens) / self.refill_rate
                time.sleep(wait_time)
                self.tokens = 0.0
            else:
                self.tokens -= count


@contextmanager
def _non_interactive() -> Iterator[None]:
    """Context manager to guarantee any interactive prompt raises NonInteractiveError."""
    orig_input = builtins.input
    orig_getpass = getpass.getpass

    def _fail_input(*args: Any, **kwargs: Any) -> Any:
        raise NonInteractiveError("Interactive prompt input() called in non-interactive client")

    def _fail_getpass(*args: Any, **kwargs: Any) -> Any:
        raise NonInteractiveError("Interactive prompt getpass() called in non-interactive client")

    builtins.input = _fail_input
    getpass.getpass = _fail_getpass
    try:
        yield
    finally:
        builtins.input = orig_input
        getpass.getpass = orig_getpass


class FmcClient:
    """Read-only FMC client wrapping FMCToolkit with rate limiting and strict guards."""

    def __init__(
        self,
        host: str,
        credential: Credential | Any,
        verify: bool | str = True,
        timeout: int = 30,
        port: int = 443,
    ) -> None:
        self.host = host
        self.port = port
        self.verify = verify
        self.timeout = timeout
        self.base_url = f"https://{host}" if port == 443 else f"https://{host}:{port}"

        if hasattr(credential, "username") and hasattr(credential, "password"):
            self.username = credential.username
            self.password = credential.password
        elif isinstance(credential, (tuple, list)) and len(credential) == 2:
            self.username = credential[0]
            self.password = credential[1]
        else:
            self.username = getattr(credential, "username", "admin")
            self.password = str(credential)

        register_secret(self.password)

        self._token: str | None = None
        self._refresh_token: str | None = None
        self._domain_uuid: str | None = None
        self._reauth_count: int = 0
        self._rate_limiter = TokenBucket(capacity=100.0, refill_rate=1.5)

        # Initialize underlying FMCToolkit
        self.toolkit = FMCToolkit(
            host=self.host,
            username=self.username,
            password=self.password,
            port=self.port,
            verify=self.verify,
            dry_run=False,
            plan_mode=False,
            reauth_password_fn=lambda _u, _h: self.password,
        )

        # Enforce read-only guard on the wrapped toolkit
        self._install_toolkit_guard()

    def _install_toolkit_guard(self) -> None:
        """Patch wrapped toolkit request mechanism to enforce read-only guard."""
        orig_request_with_retry = self.toolkit._request_with_retry

        def guarded_request_with_retry(method: Any, url: str, *args: Any, **kwargs: Any) -> Any:
            m_name = getattr(method, "__name__", str(method)).lower()
            if m_name != "get":
                if m_name == "post" and any(p in url for p in ALLOWED_WRITE_PATHS):
                    pass
                else:
                    raise ReadOnlyViolation(
                        f"Write operation refused through toolkit: {m_name.upper()} {url}"
                    )
            return orig_request_with_retry(method, url, *args, **kwargs)

        self.toolkit._request_with_retry = guarded_request_with_retry

    def authenticate(self) -> bool:
        """Authenticate with FMC and store auth token and domain UUID."""
        with _non_interactive():
            url = f"{self.base_url}{ENDPOINT_AUTH_GENERATE}"
            self._rate_limiter.acquire()
            try:
                resp = requests.post(  # qa: allow-write: authenticate to FMC
                    url,
                    auth=(self.username, self.password),
                    verify=self.verify,
                    timeout=self.timeout,
                )
                if not resp.ok:
                    logger.warning("FMC authentication returned HTTP %s", resp.status_code)
                    return False

                self._token = resp.headers.get("X-auth-access-token")
                self._refresh_token = resp.headers.get("X-auth-refresh-token")
                self._domain_uuid = resp.headers.get("DOMAIN_UUID")

                # Handle domains list in JSON body if present
                if not self._domain_uuid and resp.content:
                    try:
                        data = resp.json()
                        domains = data.get("domains", [])
                        if len(domains) > 1:
                            raise FmcError(
                                f"More than one domain returned ({len(domains)} domains); "
                                "single domain expected"
                            )
                        if domains:
                            self._domain_uuid = domains[0].get("uuid")
                    except ValueError:
                        pass

                if not self._token:
                    logger.error("Failed to extract X-auth-access-token from FMC response")
                    return False

                # Sync with toolkit
                self.toolkit.token = self._token
                self.toolkit.refresh_token = self._refresh_token
                self.toolkit.domain_uuid = self._domain_uuid
                self.toolkit.headers = {
                    "X-auth-access-token": self._token,
                    "Content-Type": "application/json",
                }
                return True
            except FmcError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.error("FMC authentication failed: %s", exc)
                return False

    def domain_uuid(self) -> str:
        """Return the unique domain UUID for this FMC."""
        if not self._token or not self._domain_uuid:
            if not self.authenticate():
                raise FmcError("Failed to authenticate to FMC to resolve domain UUID")
        if not self._domain_uuid:
            raise FmcError("Domain UUID could not be determined from FMC")
        return self._domain_uuid

    def refresh_token(self) -> None:
        """Refresh auth token using refresh token endpoint."""
        with _non_interactive():
            url = f"{self.base_url}{ENDPOINT_AUTH_REFRESH}"
            headers = {
                "X-auth-access-token": self._token or "",
                "X-auth-refresh-token": self._refresh_token or "",
            }
            self._rate_limiter.acquire()
            resp = requests.post(  # qa: allow-write: refresh token on FMC
                url,
                headers=headers,
                verify=self.verify,
                timeout=self.timeout,
            )
            if resp.ok:
                new_token = resp.headers.get("X-auth-access-token")
                if new_token:
                    self._token = new_token
                    self.toolkit.token = new_token
                    self.toolkit.headers["X-auth-access-token"] = new_token
                new_refresh = resp.headers.get("X-auth-refresh-token")
                if new_refresh:
                    self._refresh_token = new_refresh
                    self.toolkit.refresh_token = new_refresh

    def revoke(self) -> None:
        """Revoke auth token on FMC platform upon exit."""
        if not self._token:
            return
        with _non_interactive():
            url = f"{self.base_url}{ENDPOINT_AUTH_REVOKE}"
            headers = {
                "X-auth-access-token": self._token,
            }
            if self._refresh_token:
                headers["X-auth-refresh-token"] = self._refresh_token

            try:
                self._rate_limiter.acquire()
                requests.post(  # qa: allow-write: revoke FMC session token on exit
                    url,
                    headers=headers,
                    verify=self.verify,
                    timeout=min(self.timeout, 10),
                )
                logger.info("FMC session token revoked successfully")
            except Exception as exc:  # noqa: BLE001
                logger.warning("Failed to revoke FMC session token: %s", exc)
            finally:
                self._token = None
                self._refresh_token = None

    def _request_get(self, url: str) -> requests.Response:
        """Execute a GET request with rate limiting, 401 reauth, and retry."""
        with _non_interactive():
            if not self._token:
                if not self.authenticate():
                    raise FmcError("FMC authentication failed")

            max_retries = 3
            for _attempt in range(max_retries):
                self._rate_limiter.acquire()
                headers = {
                    "X-auth-access-token": self._token or "",
                    "Content-Type": "application/json",
                }
                resp = requests.get(url, headers=headers, verify=self.verify, timeout=self.timeout)

                if resp.status_code == 429:
                    retry_after = int(resp.headers.get("Retry-After", 2))
                    logger.warning("FMC rate limited (429). Retrying in %ds...", retry_after)
                    time.sleep(retry_after)
                    continue

                if resp.status_code == 401:
                    self._reauth_count += 1
                    if self._reauth_count > 2:
                        raise FmcSessionLostError()
                    logger.warning("FMC session expired (401). Attempting re-authentication...")
                    if not self.authenticate():
                        raise FmcError("Re-authentication after 401 failed")
                    continue

                return resp

            return resp

    def server_version(self) -> FmcVersion:
        """Fetch and parse FMC server version."""
        url = f"{self.base_url}{ENDPOINT_SERVER_VERSION}"
        resp = self._request_get(url)
        resp.raise_for_status()
        return FmcVersion.from_api(resp.json())

    def get_all(self, path: str, expanded: bool = True) -> list[dict[str, Any]]:
        """Fetch all items from a paginated FMC endpoint."""
        if not path.startswith("/api/"):
            clean_path = path if path.startswith("/") else f"/{path}"
            url = f"{self.base_url}/api/fmc_config/v1/domain/{self.domain_uuid()}{clean_path}"
        else:
            url = f"{self.base_url}{path}" if not path.startswith("http") else path

        # Add expanded and limit parameters
        separator = "&" if "?" in url else "?"
        if expanded and "expanded=" not in url:
            url += f"{separator}expanded=true"
            separator = "&"
        if "limit=" not in url:
            url += f"{separator}limit=1000"

        items: list[dict[str, Any]] = []
        current_url: str | None = url

        while current_url:
            resp = self._request_get(current_url)
            if resp.status_code != 200:
                logger.warning("GET %s returned HTTP %s", current_url, resp.status_code)
                break
            data = resp.json()
            if isinstance(data, dict):
                page_items = data.get("items", [])
                items.extend(page_items)

                # Resolve next page link from paging.next or links.next
                next_url: str | None = None
                paging = data.get("paging", {})
                if isinstance(paging, dict) and paging.get("next"):
                    next_val = paging["next"]
                    if isinstance(next_val, list) and next_val:
                        next_url = str(next_val[0])
                    elif isinstance(next_val, str):
                        next_url = next_val

                if not next_url and isinstance(data.get("links"), dict):
                    next_url = data["links"].get("next")

                if next_url:
                    if next_url.startswith("http"):
                        current_url = next_url
                    else:
                        current_url = f"{self.base_url}{next_url}"
                else:
                    current_url = None
            else:
                break

        return items

    # Explicit write guards on client
    def post(self, path: str, *args: Any, **kwargs: Any) -> Any:
        full_path = path if path.startswith("/") else f"/{path}"
        if not any(p in full_path for p in ALLOWED_WRITE_PATHS):
            raise ReadOnlyViolation(f"Write operation refused: POST {path}")
        # Allow internal token endpoints if called through post
        with _non_interactive():
            url = f"{self.base_url}{full_path}" if not path.startswith("http") else path
            self._rate_limiter.acquire()
            return requests.post(  # qa: allow-write: token endpoints
                url, *args, verify=self.verify, timeout=self.timeout, **kwargs
            )

    def put(self, path: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused: PUT {path}")

    def patch(self, path: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused: PATCH {path}")

    def delete(self, path: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused: DELETE {path}")

    def __enter__(self) -> "FmcClient":
        self._guard_ctx = _non_interactive()
        self._guard_ctx.__enter__()
        self.authenticate()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            self.revoke()
        finally:
            if hasattr(self, "_guard_ctx"):
                self._guard_ctx.__exit__(exc_type, exc_val, exc_tb)
