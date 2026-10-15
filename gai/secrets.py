"""Credential handling and secret providers for GAI."""
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import requests

from gai.config import Settings, get_settings


class SecretError(Exception):
    """Base exception for secret retrieval errors."""


class SecretNotFoundError(SecretError):
    """Raised when a requested credential reference cannot be found."""


class OpenBaoError(SecretError):
    """Raised when OpenBao cannot be reached, is sealed, or encounters an auth error."""


@dataclass(frozen=True)
class Credential:
    """A username and password credential pair with safe string representations."""

    username: str
    password: str

    def __repr__(self) -> str:
        return f"Credential(username={self.username!r}, password='***')"

    def __str__(self) -> str:
        return f"Credential(username={self.username}, password=***)"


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
        normalized = ref.upper().replace("-", "_").strip()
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
        return token

    def get(self, ref: str) -> Credential:
        token = self._read_token()
        url = f"{self.bao_addr}/v1/secret/data/gai/creds/{ref}"
        headers = {"X-Vault-Token": token}

        try:
            resp = requests.get(url, headers=headers, verify=self.verify, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OpenBaoError(f"Failed to connect to OpenBao for ref '{ref}': {exc}") from exc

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
