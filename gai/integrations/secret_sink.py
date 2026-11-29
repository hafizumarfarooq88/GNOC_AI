"""Write-only OpenBao KV v2 secret writer used by GAI API for integration credentials."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Protocol

import requests

from gai.logging import register_secret

_CRED_REF_RE = re.compile(r"^ticketing-[a-z0-9][a-z0-9_-]{0,53}$")


class SecretSinkError(RuntimeError):
    """Raised when writing an integration secret to OpenBao fails (never leaks token values)."""


class SecretSinkProtocol(Protocol):
    """Minimal write-only credential sink protocol."""

    def write_token(self, ref: str, username: str, secret: str) -> None:
        """Persist an external integration secret without ever reading it back."""


class OpenBaoWriteOnlySecretSink:
    """Writes credentials to OpenBao KV v2 using an ACL token with create/update capability only."""

    def __init__(
        self,
        *,
        bao_addr: str | None = None,
        token_file: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        self._bao_addr = (bao_addr or os.environ.get("BAO_ADDR") or "http://openbao:8200").rstrip("/")
        raw_token_file = (
            token_file or os.environ.get("BAO_API_WRITE_TOKEN_FILE") or "/run/gai/bao-api-secret-write.token"
        )
        self._token_file = Path(raw_token_file)
        self._timeout = timeout

    def _load_write_token(self) -> str:
        if not self._token_file.is_file():
            raise SecretSinkError(f"OpenBao write token file does not exist: {self._token_file}")
        token = self._token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise SecretSinkError(f"OpenBao write token file is empty: {self._token_file}")
        register_secret(token)
        return token

    def write_token(self, ref: str, username: str, secret: str) -> None:
        """POST a credential payload to ``secret/data/gai/creds/<ref>``; never reads or lists."""
        if not _CRED_REF_RE.match(ref):
            raise SecretSinkError(
                "Invalid integration credential reference (expected 'ticketing-<provider>-<name>')"
            )
        if not username or not username.strip():
            raise SecretSinkError("Credential username cannot be empty")
        if not secret or not secret.strip():
            raise SecretSinkError("Credential secret cannot be empty")

        clean_secret = secret.strip()
        register_secret(clean_secret)
        vault_token = self._load_write_token()

        url = f"{self._bao_addr}/v1/secret/data/gai/creds/{ref}"
        try:
            resp = requests.post(
                url,
                headers={"X-Vault-Token": vault_token},
                json={"data": {"username": username.strip(), "password": clean_secret}},
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise SecretSinkError("Failed to connect to OpenBao secret sink") from exc

        if resp.status_code not in (200, 204):
            raise SecretSinkError(f"OpenBao secret write refused (HTTP {resp.status_code})")
