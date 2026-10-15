"""Credential handling and secret providers for GAI."""
import os
import re
from pathlib import Path
from typing import Protocol

import requests

from gai.config import Settings, get_settings
from gai.logging import register_secret

# Credential references are names like "fmc-lab" or "jira": they become part of an OpenBao path
# and an environment variable name, so nothing else (no "/", "..", spaces) is accepted.
_REF_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class SecretError(Exception):
    """Base exception for secret retrieval errors."""


class SecretNotFoundError(SecretError):
    """Raised when a requested credential reference cannot be found."""


class OpenBaoError(SecretError):
    """Raised when OpenBao cannot be reached, is sealed, or encounters an auth error."""


class Credential:
    """A username and password. The password never appears in repr, str or logs.

    Deliberately not a dataclass or Pydantic model, so ``dataclasses.asdict``, ``vars`` and
    model serialisation can't copy the password into a result, a JSON document or the database.
    Creating one registers the password for log redaction.
    """

    __slots__ = ("_password", "_username")
    _username: str
    _password: str

    def __init__(self, username: str, password: str) -> None:
        object.__setattr__(self, "_username", username)
        object.__setattr__(self, "_password", password)
        register_secret(password)

    @property
    def username(self) -> str:
        return self._username

    @property
    def password(self) -> str:
        return self._password

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Credential is immutable")

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Credential):
            return NotImplemented
        return (self._username, self._password) == (other._username, other._password)

    def __hash__(self) -> int:
        return hash((self._username, self._password))

    def __repr__(self) -> str:
        return f"Credential(username={self._username!r}, password='***')"

    def __str__(self) -> str:
        return f"Credential(username={self._username}, password=***)"


def validate_ref(ref: str) -> str:
    """Return ``ref`` if it is a valid credential reference, else raise ``SecretError``."""
    if not isinstance(ref, str) or not _REF_RE.match(ref):
        raise SecretError(
            f"Invalid credential reference {ref!r}: use lowercase letters, digits, '-' and '_' only"
        )
    return ref


class CredentialProvider(Protocol):
    """Protocol for credential backends."""

    def get(self, ref: str) -> Credential:
        """Retrieve credential by reference name."""
        ...


class EnvProvider:
    """Credential provider reading from environment variables.

    For ref 'fmc-lab', reads GAI_CRED_FMC_LAB_USERNAME and GAI_CRED_FMC_LAB_PASSWORD.
    """

    def get(self, ref: str) -> Credential:
        normalized = validate_ref(ref).upper().replace("-", "_")
        user_var = f"GAI_CRED_{normalized}_USERNAME"
        pass_var = f"GAI_CRED_{normalized}_PASSWORD"

        username = os.environ.get(user_var)
        password = os.environ.get(pass_var)

        if not username or password is None:
            raise SecretNotFoundError(
                f"Credential '{ref}' not found in environment (expected {user_var} and {pass_var})"
            )
        return Credential(username=username, password=password)


class OpenBaoProvider:
    """Credential provider reading KV v2 secrets from OpenBao HTTP API."""

    def __init__(
        self,
        bao_addr: str = "http://127.0.0.1:8200",
        token_file: Path | None = None,
        verify: bool | str = True,
        timeout: int = 15,
    ) -> None:
        self.bao_addr = bao_addr.rstrip("/")
        self.token_file = token_file
        self.verify = verify
        self.timeout = timeout

    def _read_token(self) -> str:
        if not self.token_file or not self.token_file.is_file():
            raise OpenBaoError(f"OpenBao token file '{self.token_file}' does not exist or is not a file")
        try:
            token = self.token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OpenBaoError(f"Failed to read OpenBao token file '{self.token_file}': {exc}") from exc
        if not token:
            raise OpenBaoError(f"OpenBao token file '{self.token_file}' is empty")
        register_secret(token)
        return token

    def get(self, ref: str) -> Credential:
        validate_ref(ref)
        token = self._read_token()
        url = f"{self.bao_addr}/v1/secret/data/gai/creds/{ref}"
        headers = {"X-Vault-Token": token}

        try:
            resp = requests.get(url, headers=headers, verify=self.verify, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OpenBaoError(
                f"Failed to connect to OpenBao for ref '{ref}': {type(exc).__name__}"
            ) from None

        if resp.status_code == 404:
            raise SecretNotFoundError(f"Credential '{ref}' not found in OpenBao")
        if resp.status_code == 503:
            raise OpenBaoError(f"OpenBao is sealed or down (status 503) when retrieving '{ref}'")
        if resp.status_code == 403:
            raise OpenBaoError(f"Permission denied (status 403) accessing credential '{ref}' in OpenBao")
        if not resp.ok:
            raise OpenBaoError(f"OpenBao returned HTTP {resp.status_code} for credential '{ref}'")

        try:
            data = resp.json()["data"]["data"]
            username = data["username"]
            password = data["password"]
        except (KeyError, ValueError, TypeError) as exc:
            raise OpenBaoError(f"Malformed credential payload in OpenBao for '{ref}'") from exc

        return Credential(username=str(username), password=str(password))


def get_credential_provider(settings: Settings | None = None) -> CredentialProvider:
    """Return configured CredentialProvider based on settings."""
    cfg = settings or get_settings()
    if cfg.gai_secrets_backend == "openbao":
        return OpenBaoProvider(
            bao_addr=cfg.bao_addr,
            token_file=cfg.bao_token_file,
            verify=cfg.gai_verify_tls,
        )
    return EnvProvider()


def get(ref: str) -> Credential:
    """Retrieve credential for ref using current settings."""
    return get_credential_provider().get(ref)
