"""Non-interactive, read-only FMC client wrapping FMCToolkit."""

import builtins
import functools
import getpass
import logging
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any
from urllib.parse import urlsplit

import requests

from fwexpert.scripts import fmc_toolkit
from fwexpert.scripts.fmc_toolkit import FMCToolkit
from gai.fmc.endpoints import (
    ENDPOINT_AUTH_GENERATE,
    ENDPOINT_AUTH_REFRESH,
    ENDPOINT_AUTH_REVOKE,
    ENDPOINT_SERVER_VERSION,
)
from gai.fmc.models import FmcVersion
from gai.logging import RedactingFilter, get_logger
from gai.secrets import Credential

logger = get_logger("gai.fmc")

# fmc_toolkit attaches its own DEBUG handler on stdout, which bypasses GAI's redaction and breaks
# --json output. Remove it so toolkit records reach only GAI's redacting stderr handler, at the
# level the script configured.
for _handler in list(fmc_toolkit.logger.handlers):
    fmc_toolkit.logger.removeHandler(_handler)
fmc_toolkit.logger.setLevel(logging.NOTSET)
fmc_toolkit.logger.addFilter(RedactingFilter())

# The only POSTs the read-only client may send, matched on the exact path of the client's own FMC.
ALLOWED_WRITE_PATHS: frozenset[str] = frozenset(
    {ENDPOINT_AUTH_GENERATE, ENDPOINT_AUTH_REFRESH, ENDPOINT_AUTH_REVOKE}
)

# FMCToolkit methods reachable through FmcClient.toolkit. Each was checked to send only GETs
# (plus token refreshes). Every other toolkit method writes, deploys or locks policies.
TOOLKIT_READ_METHODS: frozenset[str] = frozenset(
    {"get_fmc_version", "get_all_items", "get_single_item"}
)

# FMC access tokens last 30 minutes, so normal expiry can't cause three re-authentications
# inside this window; a web-interface login with GAI's API user can.
SESSION_LOST_WINDOW_S = 30 * 60
SESSION_LOST_REAUTHS = 3



def _auth_error_cause(exc: Exception, host: str, timeout: object) -> str:
    """Plain-words cause of a failed FMC login request."""
    text = str(exc)
    if isinstance(exc, requests.exceptions.SSLError) or "CERTIFICATE_VERIFY_FAILED" in text:
        return (
            "the FMC's TLS certificate could not be verified (self-signed, unknown CA, or "
            "hostname mismatch): install the CA certificate under /etc/gai-jobs/certs and set "
            "GAI_VERIFY_TLS=/etc/gai-jobs/certs/<file>.pem in /etc/gai/gai.env (portal and scheduled "
            "runs) and /etc/gai-jobs/jobs.env (scripts run by hand), or pass --ca-bundle FILE; on a "
            "lab FMC with a factory self-signed certificate only, set GAI_VERIFY_TLS=0 there or "
            "pass --insecure"
        )
    if isinstance(exc, requests.exceptions.Timeout):
        return f"no answer from {host} within {timeout} s (address, port or firewall?)"
    if isinstance(exc, requests.exceptions.ConnectionError):
        if "refused" in text.lower():
            return f"connection refused by {host} (is HTTPS enabled on that port?)"
        return f"cannot connect to {host}: {type(exc).__name__}"
    return f"{type(exc).__name__}: {text[:200]}"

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


def _host_port(url: str) -> tuple[str, int]:
    """(host, port) of an https URL, so https://fmc and https://fmc:443 compare equal."""
    parts = urlsplit(url)
    return (parts.hostname or "", parts.port or 443)


def _is_token_endpoint(url: str, fmc: tuple[str, int]) -> bool:
    """True only for this FMC's own token paths, matched exactly (no query string)."""
    parts = urlsplit(url)
    return (
        parts.scheme == "https"
        and _host_port(url) == fmc
        and parts.path.rstrip("/") in ALLOWED_WRITE_PATHS
        and not parts.query
    )


class _ReadOnlyRequests:
    """Stand-in for the `requests` module inside fmc_toolkit while the client calls into it.

    The toolkit calls requests.post/delete directly in places (rollback, trigger_deployment),
    bypassing _request_with_retry, so the guard sits on the module the toolkit uses. GETs and
    this FMC's token endpoints pass through; every other write raises ReadOnlyViolation.
    """

    def __init__(self, fmc: tuple[str, int]) -> None:
        self._fmc = fmc

    def __getattr__(self, name: str) -> Any:
        # Exceptions, status codes, utils and anything else the toolkit reads.
        return getattr(requests, name)

    def get(self, url: str, *args: Any, **kwargs: Any) -> requests.Response:
        timeout = kwargs.pop("timeout", 30)
        return requests.get(url, *args, timeout=timeout, **kwargs)

    def post(self, url: str, *args: Any, **kwargs: Any) -> requests.Response:
        if not _is_token_endpoint(url, self._fmc):
            raise ReadOnlyViolation(f"Write operation refused through toolkit: POST {url}")
        timeout = kwargs.pop("timeout", 30)
        return requests.post(  # qa: allow-write: FMC token endpoints only
            url, *args, timeout=timeout, **kwargs
        )

    def request(self, method: str, url: str, *args: Any, **kwargs: Any) -> requests.Response:
        if method.upper() == "GET":
            return self.get(url, *args, **kwargs)
        if method.upper() == "POST":
            return self.post(url, *args, **kwargs)  # qa: allow-write: guarded token-only post
        raise ReadOnlyViolation(f"Write operation refused through toolkit: {method.upper()} {url}")

    def put(self, url: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused through toolkit: PUT {url}")

    def patch(self, url: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused through toolkit: PATCH {url}")

    def delete(self, url: str, *args: Any, **kwargs: Any) -> Any:
        raise ReadOnlyViolation(f"Write operation refused through toolkit: DELETE {url}")

    def Session(self, *args: Any, **kwargs: Any) -> Any:  # mirrors requests.Session
        raise ReadOnlyViolation("requests.Session is not available to the toolkit in read-only mode")


class _ReadOnlyToolkit:
    """What FmcClient.toolkit returns: only the toolkit's checked read methods, each run with
    prompts disabled and the module-level write guard in place."""

    def __init__(self, client: "FmcClient") -> None:
        self._client = client

    def __getattr__(self, name: str) -> Any:
        if name not in TOOLKIT_READ_METHODS:
            raise ReadOnlyViolation(
                f"FMCToolkit.{name} is not available through the read-only FMC client"
            )
        method = getattr(self._client._toolkit, name)

        @functools.wraps(method)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            with _non_interactive(), self._client._toolkit_read_only():
                return method(*args, **kwargs)

        return guarded


class FmcClient:
    """Read-only FMC client wrapping FMCToolkit with rate limiting and strict guards."""

    def __init__(
        self,
        host: str,
        credential: Credential,
        verify: bool | str = True,
        timeout: int = 30,
        port: int = 443,
    ) -> None:
        if not isinstance(credential, Credential):
            raise TypeError("FmcClient needs a gai.secrets.Credential")
        self.host = host
        self.port = port
        self.verify = verify
        if verify is False:
            # AUDIT-T12B-7: insecure mode is never silent: one clear warning per FMC client.
            logger.warning(
                "TLS certificate verification is OFF for FMC %s (GAI_VERIFY_TLS=0 or --insecure); "
                "set GAI_VERIFY_TLS=<CA certificate file> instead", host,
            )
        self.timeout = timeout
        self.base_url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
        self._fmc = _host_port(self.base_url)
        # The password stays inside the Credential (which registers it for log redaction).
        self._credential = credential

        self._token: str | None = None
        self.last_auth_error: str | None = None
        self._refresh_token: str | None = None
        self._domain_uuid: str | None = None
        self._reauth_times: deque[float] = deque()
        # Small burst so several exports in a row stay under FMC's per-minute limit (QA-D-7).
        self._rate_limiter = TokenBucket(capacity=20.0, refill_rate=1.5)

        # FMCToolkit's constructor takes the password itself; it is never stored on this client.
        self._toolkit = FMCToolkit(
            host=self.host,
            username=credential.username,
            password=credential.password,
            port=self.port,
            verify=self.verify,
            dry_run=False,
            plan_mode=False,
            reauth_password_fn=lambda _u, _h: self._credential.password,
        )

    @property
    def toolkit(self) -> _ReadOnlyToolkit:
        """The wrapped FMCToolkit, limited to its read methods."""
        return _ReadOnlyToolkit(self)

    @contextmanager
    def _toolkit_read_only(self) -> Iterator[None]:
        """Swap the toolkit module's `requests` for the read-only guard while it runs."""
        original = fmc_toolkit.requests
        fmc_toolkit.requests = _ReadOnlyRequests(self._fmc)
        try:
            yield
        finally:
            fmc_toolkit.requests = original

    def authenticate(self) -> bool:
        """Authenticate with FMC and store auth token and domain UUID.

        On failure ``last_auth_error`` says why in plain words (QA-W-6: a certificate problem or a
        refused port used to be reported as "authentication failed").
        """
        self.last_auth_error = None
        with _non_interactive():
            url = f"{self.base_url}{ENDPOINT_AUTH_GENERATE}"
            self._rate_limiter.acquire()
            try:
                resp = requests.post(  # qa: allow-write: authenticate to FMC
                    url,
                    auth=(self._credential.username, self._credential.password),
                    verify=self.verify,
                    timeout=self.timeout,
                )
                if not resp.ok:
                    logger.warning("FMC authentication returned HTTP %s", resp.status_code)
                    self.last_auth_error = (
                        "HTTP 401: the username or password is wrong" if resp.status_code == 401
                        else f"the FMC refused the login (HTTP {resp.status_code})"
                    )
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
                    self.last_auth_error = "the FMC answered without an access token (is this an FMC?)"
                    return False

                # Sync with toolkit
                self._toolkit.token = self._token
                self._toolkit.refresh_token = self._refresh_token
                self._toolkit.domain_uuid = self._domain_uuid
                self._toolkit.headers = {
                    "X-auth-access-token": self._token,
                    "Content-Type": "application/json",
                }
                return True
            except FmcError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.error("FMC authentication failed: %s", exc)
                self.last_auth_error = _auth_error_cause(exc, self.host, self.timeout)
                return False

    def domain_uuid(self) -> str:
        """Return the unique domain UUID for this FMC."""
        if not self._token or not self._domain_uuid:
            if not self.authenticate():
                raise FmcError(f"FMC authentication failed: {self.last_auth_error or 'unknown reason'}")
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
                    self._toolkit.token = new_token
                    self._toolkit.headers["X-auth-access-token"] = new_token
                new_refresh = resp.headers.get("X-auth-refresh-token")
                if new_refresh:
                    self._refresh_token = new_refresh
                    self._toolkit.refresh_token = new_refresh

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

    def _note_reauth(self) -> None:
        """Record a 401-triggered re-authentication; too many in the window means session lost."""
        now = time.monotonic()
        self._reauth_times.append(now)
        while self._reauth_times and now - self._reauth_times[0] > SESSION_LOST_WINDOW_S:
            self._reauth_times.popleft()
        if len(self._reauth_times) >= SESSION_LOST_REAUTHS:
            raise FmcSessionLostError()

    def _request_get(self, url: str) -> requests.Response:
        """Execute a GET request with rate limiting, 401 reauth, and retry.

        Returns the response once FMC answers with anything other than 429 or 401; raises
        FmcError if it still answers 429/401 after the last attempt.
        """
        with _non_interactive():
            if not self._token:
                if not self.authenticate():
                    raise FmcError("FMC authentication failed")

            # QA-D-7: FMC allows about 120 requests a minute per user. Three 2-second retries gave
            # up inside the same minute; back off (honouring Retry-After) for up to ~2 minutes.
            max_retries = 7
            status = 0
            for _attempt in range(max_retries):
                self._rate_limiter.acquire()
                headers = {
                    "X-auth-access-token": self._token or "",
                    "Content-Type": "application/json",
                }
                try:
                    resp = requests.get(url, headers=headers, verify=self.verify, timeout=self.timeout)
                except (requests.exceptions.Timeout, requests.exceptions.ConnectionError) as exc:
                    # AUDIT-T12B-3 (plan D-5): a busy FMC times out now and then (three in one lab
                    # run). Retry with the same back-off instead of failing the whole backup; a
                    # TLS error is a ConnectionError subclass that must not be retried.
                    if isinstance(exc, requests.exceptions.SSLError) or _attempt == max_retries - 1:
                        raise
                    wait = min(60, 2 ** (_attempt + 1))
                    logger.warning("FMC request %s (%s). Retrying in %ds...",
                                   "timed out" if isinstance(exc, requests.exceptions.Timeout)
                                   else "could not connect", urlsplit(url).path, wait)
                    status = 0
                    time.sleep(wait)
                    continue
                status = resp.status_code

                if status == 429:
                    try:
                        retry_after = int(resp.headers.get("Retry-After", 0))
                    except ValueError:
                        retry_after = 0
                    wait = min(60, max(retry_after, 2 ** (_attempt + 1)))
                    logger.warning("FMC rate limited (429). Retrying in %ds...", wait)
                    time.sleep(wait)
                    continue

                if status == 401:
                    self._note_reauth()
                    logger.warning("FMC session expired (401). Attempting re-authentication...")
                    if not self.authenticate():
                        raise FmcError("Re-authentication after 401 failed")
                    continue

                return resp

            raise FmcError(
                f"GET {urlsplit(url).path} failed: HTTP {status} after {max_retries} attempts"
            )

    def server_version(self) -> FmcVersion:
        """Fetch and parse FMC server version."""
        url = f"{self.base_url}{ENDPOINT_SERVER_VERSION}"
        resp = self._request_get(url)
        resp.raise_for_status()
        return FmcVersion.from_api(resp.json())

    def get_pages(
        self, path: str, expanded: bool = True, limit: int | None = 1000
    ) -> Iterator[dict[str, Any]]:
        """Yield every page of an FMC endpoint as returned, following paging links.

        Raises FmcError on any page that is not HTTP 200, so a caller never mistakes part of
        a list for all of it.
        """
        if not path.startswith("/api/"):
            clean_path = path if path.startswith("/") else f"/{path}"
            url = f"{self.base_url}/api/fmc_config/v1/domain/{self.domain_uuid()}{clean_path}"
        else:
            url = f"{self.base_url}{path}"

        separator = "&" if "?" in url else "?"
        if expanded and "expanded=" not in url:
            url += f"{separator}expanded=true"
            separator = "&"
        if limit is not None and "limit=" not in url:
            url += f"{separator}limit={limit}"

        current_url: str | None = url
        seen: set[str] = set()
        while current_url:
            if current_url in seen:
                raise FmcError(f"FMC paging loops back to {urlsplit(current_url).path}")
            seen.add(current_url)
            resp = self._request_get(current_url)
            if resp.status_code != 200:
                raise FmcError(
                    f"GET {urlsplit(current_url).path} returned HTTP {resp.status_code}; "
                    "stopping rather than returning a partial list"
                )
            data = resp.json()
            if not isinstance(data, dict):
                raise FmcError(f"GET {urlsplit(current_url).path} did not return a JSON object")
            yield data
            current_url = self._next_page_url(data)

    def _next_page_url(self, data: dict[str, Any]) -> str | None:
        """Next page from paging.next or links.next, kept on this FMC."""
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
        if not next_url:
            return None
        if not next_url.startswith("http"):
            return f"{self.base_url}{next_url}"
        if _host_port(next_url) != self._fmc:
            raise FmcError("FMC paging link points to a different host")
        return next_url

    def get_all(self, path: str, expanded: bool = True) -> list[dict[str, Any]]:
        """Fetch all items from a paginated FMC endpoint."""
        items: list[dict[str, Any]] = []
        expected: int | None = None
        for page in self.get_pages(path, expanded=expanded):
            items.extend(page.get("items", []))
            paging = page.get("paging")
            if expected is None and isinstance(paging, dict) and isinstance(paging.get("count"), int):
                expected = paging["count"]
        # AUDIT-T12B-4: paging that stops before paging.count is a partial list, never "all".
        if expected is not None and len(items) < expected:
            raise FmcError(
                f"GET {path} returned {len(items)} of {expected} items (paging ended early); "
                "stopping rather than storing a partial export"
            )
        return items

    def get_item(self, path: str) -> dict[str, Any]:
        """Fetch a single JSON object from a read-only FMC GET endpoint."""
        if not path.startswith("/api/"):
            clean_path = path if path.startswith("/") else f"/{path}"
            url = f"{self.base_url}/api/fmc_config/v1/domain/{self.domain_uuid()}{clean_path}"
        else:
            url = f"{self.base_url}{path}"
        resp = self._request_get(url)
        if resp.status_code != 200:
            raise FmcError(
                f"GET {urlsplit(url).path} returned HTTP {resp.status_code}"
            )
        data = resp.json()
        if not isinstance(data, dict):
            raise FmcError(f"GET {urlsplit(url).path} did not return a JSON object")
        return data

    # Explicit write guards on client
    def post(self, path: str, *args: Any, **kwargs: Any) -> Any:
        url = path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"
        if not _is_token_endpoint(url, self._fmc):
            raise ReadOnlyViolation(f"Write operation refused: POST {path}")
        with _non_interactive():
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
        try:
            if not self.authenticate():
                raise FmcError(
                    f"FMC authentication to {self.host} failed: {self.last_auth_error or 'unknown reason'}"
                )
        except BaseException as exc:
            # __exit__ won't run when __enter__ raises: restore input/getpass here.
            self._guard_ctx.__exit__(type(exc), exc, exc.__traceback__)
            raise
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            self.revoke()
        finally:
            if hasattr(self, "_guard_ctx"):
                self._guard_ctx.__exit__(exc_type, exc_val, exc_tb)
