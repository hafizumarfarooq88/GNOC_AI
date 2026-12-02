"""Configuration settings for GAI."""
import os
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


def _parse_verify_tls(raw: str | None) -> bool | str:
    if raw is None or raw == "":
        return True
    lowered = raw.strip().lower()
    if lowered in ("true", "1", "yes"):
        return True
    if lowered in ("false", "0", "no"):
        return False
    return raw.strip()


def _parse_positive_float(raw: str | None, default: float, name: str) -> float:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive number, got {raw!r}") from exc
    if val <= 0:
        raise ValueError(f"{name} must be > 0, got {val}")
    return val


def _parse_nonneg_int(raw: str | None, default: int, name: str) -> int:
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a non-negative integer, got {raw!r}") from exc
    if val < 0:
        raise ValueError(f"{name} must be >= 0, got {val}")
    return val


class Settings(BaseModel):
    """GAI runtime settings populated from environment variables."""

    gai_database_url: str | None = Field(default=None)
    gai_snapshot_dir: Path = Field(default=Path("/var/lib/gai/snapshots"))
    netbox_url: str | None = Field(default=None)
    netbox_token_ref: str | None = Field(default=None)
    gai_secrets_backend: Literal["openbao", "env"] = Field(default="env")
    bao_addr: str = Field(default="http://127.0.0.1:8200")
    bao_token_file: Path | None = Field(default=None)
    gai_verify_tls: bool | str = Field(default=True)
    gai_driver_connect_timeout_s: float = Field(default=15.0)
    gai_driver_command_timeout_s: float = Field(default=120.0)
    gai_driver_running_config_timeout_s: float = Field(default=300.0)
    gai_driver_device_timeout_s: float = Field(default=600.0)
    gai_driver_connect_retries: int = Field(default=1)
    gai_asa_backup_unmasked: bool = Field(default=False)

    @classmethod
    def from_env(cls) -> "Settings":
        """Load settings from os.environ."""
        backend_raw = os.environ.get("GAI_SECRETS_BACKEND", "env").strip().lower()
        if backend_raw not in ("openbao", "env"):
            raise ValueError(
                f"GAI_SECRETS_BACKEND must be 'openbao' or 'env', not {backend_raw!r}"
            )
        backend: Literal["openbao", "env"] = "openbao" if backend_raw == "openbao" else "env"

        snapshot_dir = Path(os.environ.get("GAI_SNAPSHOT_DIR", "/var/lib/gai/snapshots"))
        bao_token_raw = os.environ.get("BAO_TOKEN_FILE")
        bao_token_file = Path(bao_token_raw) if bao_token_raw else None

        return cls(
            gai_database_url=os.environ.get("GAI_DATABASE_URL"),
            gai_snapshot_dir=snapshot_dir,
            netbox_url=os.environ.get("NETBOX_URL"),
            netbox_token_ref=os.environ.get("NETBOX_TOKEN_REF"),
            gai_secrets_backend=backend,
            bao_addr=os.environ.get("BAO_ADDR", "http://127.0.0.1:8200"),
            bao_token_file=bao_token_file,
            gai_verify_tls=_parse_verify_tls(os.environ.get("GAI_VERIFY_TLS")),
            gai_driver_connect_timeout_s=_parse_positive_float(
                os.environ.get("GAI_DRIVER_CONNECT_TIMEOUT_S"),
                15.0,
                "GAI_DRIVER_CONNECT_TIMEOUT_S",
            ),
            gai_driver_command_timeout_s=_parse_positive_float(
                os.environ.get("GAI_DRIVER_COMMAND_TIMEOUT_S"),
                120.0,
                "GAI_DRIVER_COMMAND_TIMEOUT_S",
            ),
            gai_driver_running_config_timeout_s=_parse_positive_float(
                os.environ.get("GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S"),
                300.0,
                "GAI_DRIVER_RUNNING_CONFIG_TIMEOUT_S",
            ),
            gai_driver_device_timeout_s=_parse_positive_float(
                os.environ.get("GAI_DRIVER_DEVICE_TIMEOUT_S"),
                600.0,
                "GAI_DRIVER_DEVICE_TIMEOUT_S",
            ),
            gai_driver_connect_retries=_parse_nonneg_int(
                os.environ.get("GAI_DRIVER_CONNECT_RETRIES"),
                1,
                "GAI_DRIVER_CONNECT_RETRIES",
            ),
            gai_asa_backup_unmasked=os.environ.get("GAI_ASA_BACKUP_UNMASKED", "0")
            .strip()
            .lower()
            in ("1", "true", "yes", "on"),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance loaded from environment."""
    return Settings.from_env()
