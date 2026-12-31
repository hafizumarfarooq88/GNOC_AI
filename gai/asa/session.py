"""Read-only SSH session to an ASA, and a replay session that reads recorded outputs instead.

Only `show …` and `packet-tracer …` commands are sent. Anything else, and any output redirect
(`| redirect`, `| append`, `| tee`), raises ``ReadOnlyViolation`` before reaching the device.
"""
from __future__ import annotations

import re
from pathlib import Path
from types import TracebackType
from typing import Any, Protocol

from gai.drivers.readonly import pipe_or_path_violation
from gai.logging import get_logger
from gai.secrets import Credential

logger = get_logger("gai.asa.session")

ALLOWED_PREFIXES = ("show ", "packet-tracer ")
_REDIRECT_RE = re.compile(r"\|\s*(redirect|append|tee)\b", re.I)


class ReadOnlyViolation(Exception):
    """A command that could change the ASA (or write a file on it) was refused."""


class AsaError(Exception):
    """The ASA could not be reached or did not answer as expected."""


def check_read_only(command: str) -> str:
    cmd = " ".join(command.split())
    if (
        not cmd.lower().startswith(ALLOWED_PREFIXES)
        or _REDIRECT_RE.search(cmd)
        or any(ch in command for ch in "\n\r;<>")
        or pipe_or_path_violation(cmd)
    ):
        raise ReadOnlyViolation(f"Refused: {cmd!r} is not a read-only show or packet-tracer command")
    return cmd


def command_filename(command: str) -> str:
    """File name a recorded output of ``command`` is stored under (same rule as the recorder)."""
    return re.sub(r"[^A-Za-z0-9.-]+", "_", " ".join(command.split())).strip("_") + ".txt"


class AsaCommandRunner(Protocol):
    host: str

    def run(self, command: str) -> str: ...

    def __enter__(self) -> AsaCommandRunner: ...

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None: ...


class AsaSession:
    """SSH to an ASA with netmiko. Use as a context manager; it always disconnects."""

    def __init__(self, host: str, credential: Credential, enable: Credential | None = None,
                 port: int = 22, timeout: int = 30) -> None:
        self.host = host
        self._credential = credential
        self._enable = enable
        self._port = port
        self._timeout = timeout
        self._conn: Any = None

    def __enter__(self) -> AsaSession:
        import netmiko  # imported here so offline (replay) use doesn't need an SSH stack

        from gai.sshkeys import get_ssh_host_key_mode, get_ssh_known_hosts, verify_host_key

        try:
            known_hosts = get_ssh_known_hosts()
            mode = get_ssh_host_key_mode()
            verify_host_key(
                self.host,
                self._port,
                known_hosts=known_hosts,
                mode=mode,
                timeout=self._timeout,
            )
            params: dict[str, Any] = {
                "device_type": "cisco_asa",
                "host": self.host,
                "port": self._port,
                "username": self._credential.username,
                "password": self._credential.password,
                "timeout": self._timeout,
                "conn_timeout": self._timeout,
                "fast_cli": False,
                "ssh_strict": True,
                "system_host_keys": False,
                "alt_host_keys": True,
                "alt_key_file": str(known_hosts),
            }
            if self._enable is not None:
                params["secret"] = self._enable.password
            self._conn = netmiko.ConnectHandler(**params)
            if self._enable is not None:
                self._conn.enable()
        except Exception as exc:
            raise AsaError(f"SSH to {self.host}:{self._port} failed: {type(exc).__name__}: {exc}") from exc
        logger.info("Connected to %s", self.host)
        return self

    def run(self, command: str) -> str:
        cmd = check_read_only(command)
        if self._conn is None:
            raise AsaError("not connected")
        logger.info("%s# %s", self.host, cmd)
        out = self._conn.send_command(cmd, read_timeout=120)
        return str(out)

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        if self._conn is not None:
            try:
                self._conn.disconnect()
            except Exception as err:  # noqa: BLE001
                logger.debug("disconnect from %s failed: %s", self.host, err)
            self._conn = None


class ReplaySession:
    """Answers commands from files recorded earlier (offline demo and tests)."""

    def __init__(self, directory: Path | str, host: str = "replay") -> None:
        self.directory = Path(directory)
        self.host = host
        if not self.directory.is_dir():
            raise AsaError(f"Recorded-output folder {self.directory} does not exist")

    def __enter__(self) -> ReplaySession:
        return self

    def run(self, command: str) -> str:
        cmd = check_read_only(command)
        path = self.directory / command_filename(cmd)
        if not path.is_file():
            raise AsaError(f"No recorded output for {cmd!r} (expected {path})")
        logger.info("replay %s# %s", self.host, cmd)
        return path.read_text(encoding="utf-8")

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        return None


def open_session(host: str, cred_ref: str | None, enable_ref: str | None = None,
                 replay_dir: str | None = None, port: int = 22) -> AsaCommandRunner:
    """A live session, or a replay session when ``replay_dir`` is given."""
    if replay_dir:
        return ReplaySession(replay_dir, host=host)
    if not cred_ref:
        raise AsaError("--cred-ref is required for a live ASA")
    from gai.secrets import get as get_credential

    cred = get_credential(cred_ref)
    enable = get_credential(enable_ref) if enable_ref else None
    return AsaSession(host, cred, enable=enable, port=port)
