"""Device SSH host-key verification (TOFU and strict known_hosts) before Netmiko login."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import importlib
import os
import socket
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

from gai.logging import get_logger

if TYPE_CHECKING:
    import paramiko  # type: ignore[import-untyped]  # paramiko==4.0.0 ships without PEP 561 stubs

logger = get_logger("gai.sshkeys")


def _paramiko() -> Any:
    """Import Paramiko on first use: the API image imports this module but ships without it."""
    return importlib.import_module("paramiko")

HostKeyMode = Literal["tofu", "strict"]

DEFAULT_HOST_KEY_MODE: Final[HostKeyMode] = "tofu"
DEFAULT_KNOWN_HOSTS: Final[Path] = Path("/var/lib/gai-jobs/ssh/known_hosts")
VALID_HOST_KEY_MODES: Final[frozenset[str]] = frozenset({"tofu", "strict"})


class SshHostKeyError(Exception):
    """Base error for SSH host-key configuration and verification failures."""


class SshHostKeyConfigError(SshHostKeyError, ValueError):
    """Raised when GAI_SSH_HOST_KEY_MODE or GAI_SSH_KNOWN_HOSTS is invalid."""


class HostKeyChangedError(SshHostKeyError):
    """Raised when a device presents a different SSH host key than recorded in known_hosts."""


class UnknownHostKeyError(SshHostKeyError):
    """Raised in strict mode when a device SSH host key is not yet in known_hosts."""


def _validate_mode(raw: str) -> HostKeyMode:
    cleaned = raw.strip().lower()
    if cleaned == "tofu":
        return "tofu"
    if cleaned == "strict":
        return "strict"
    raise SshHostKeyConfigError(
        f"Invalid GAI_SSH_HOST_KEY_MODE {raw!r}: expected 'tofu' or 'strict'"
    )


def get_ssh_host_key_mode(env: Mapping[str, str] | None = None) -> HostKeyMode:
    """Return configured SSH host-key mode from ``GAI_SSH_HOST_KEY_MODE`` (default ``tofu``)."""
    environ = os.environ if env is None else env
    raw = environ.get("GAI_SSH_HOST_KEY_MODE")
    if raw is None or raw.strip() == "":
        return DEFAULT_HOST_KEY_MODE
    return _validate_mode(raw)


def get_ssh_known_hosts(env: Mapping[str, str] | None = None) -> Path:
    """Return configured ``known_hosts`` path from ``GAI_SSH_KNOWN_HOSTS``."""
    environ = os.environ if env is None else env
    raw = (environ.get("GAI_SSH_KNOWN_HOSTS") or "").strip()
    if not raw:
        return DEFAULT_KNOWN_HOSTS
    return Path(raw)


def known_hosts_entry_name(host: str, port: int = 22) -> str:
    """Format OpenSSH known_hosts host identifier (``host`` for port 22, ``[host]:port`` otherwise)."""
    clean_host = host.strip()
    if not clean_host:
        raise SshHostKeyConfigError("SSH host must be non-empty")
    if port == 22:
        return clean_host
    return f"[{clean_host}]:{port}"


def _key_bytes(key: Any) -> bytes:
    if hasattr(key, "asbytes"):
        return bytes(key.asbytes())
    return base64.b64decode(key.get_base64())


def key_sha256_fingerprint(key: Any) -> str:
    """Return OpenSSH-compatible ``SHA256:...`` fingerprint for a Paramiko host key."""
    digest = hashlib.sha256(_key_bytes(key)).digest()
    encoded = base64.b64encode(digest).decode("ascii").rstrip("=")
    return f"SHA256:{encoded}"


def _load_host_keys(known_hosts: Path) -> paramiko.HostKeys:
    if known_hosts.exists():
        if known_hosts.is_dir():
            raise SshHostKeyConfigError(
                f"GAI_SSH_KNOWN_HOSTS points to a directory, expected a file: {known_hosts}"
            )
        try:
            return _paramiko().HostKeys(str(known_hosts))
        except OSError as exc:
            raise SshHostKeyError(f"Cannot read known_hosts file {known_hosts}: {exc}") from exc
    return _paramiko().HostKeys()


def _preferred_kex_key_types(existing_keys: Mapping[str, Any] | None) -> list[str]:
    if not existing_keys:
        return []
    preferred: list[str] = []
    for key_type in existing_keys.keys():
        if key_type == "ssh-rsa":
            for rsa_alg in ("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"):
                if rsa_alg not in preferred:
                    preferred.append(rsa_alg)
        elif key_type not in preferred:
            preferred.append(key_type)
    return preferred


def _open_transport(host: str, port: int, timeout: float) -> tuple[Any, socket.socket | None]:
    transport_cls = _paramiko().Transport
    if getattr(transport_cls, "__module__", "").startswith("paramiko"):
        sock = socket.create_connection((host, port), timeout=timeout)
        try:
            return transport_cls(sock), sock
        except BaseException:
            sock.close()
            raise
    return transport_cls((host, port)), None


def _fetch_server_key(
    host: str,
    port: int,
    *,
    timeout: float,
    preferred_key_types: Sequence[str] = (),
) -> Any:
    transport, sock = _open_transport(host, port, timeout)
    try:
        if hasattr(transport, "banner_timeout"):
            transport.banner_timeout = timeout
        if hasattr(transport, "handshake_timeout"):
            transport.handshake_timeout = timeout
        if preferred_key_types and hasattr(transport, "get_security_options"):
            sec_opts = transport.get_security_options()
            current = getattr(sec_opts, "key_types", None)
            if isinstance(current, (list, tuple)):
                ordered = [kt for kt in preferred_key_types if kt in current]
                ordered.extend(kt for kt in current if kt not in ordered)
                sec_opts.key_types = ordered
        transport.start_client(timeout=timeout)
        server_key = transport.get_remote_server_key()
        if server_key is None:
            if hasattr(transport, "is_active") and not transport.is_active():
                exc = transport.get_exception() if hasattr(transport, "get_exception") else None
                if exc is not None:
                    raise exc
            raise TimeoutError(f"Timed out waiting for SSH host key from {host}:{port}")
        return server_key
    finally:
        try:
            transport.close()
        finally:
            if sock is not None:
                sock.close()


def _check_host_key(
    host_keys: paramiko.HostKeys,
    *,
    host: str,
    port: int,
    entry_name: str,
    server_key: Any,
) -> Literal["match", "unknown"]:
    known_for_host = host_keys.lookup(entry_name)
    if not known_for_host:
        return "unknown"

    key_type = str(server_key.get_name())
    fp = key_sha256_fingerprint(server_key)
    expected = known_for_host.get(key_type)
    if expected is not None and _key_bytes(expected) == _key_bytes(server_key):
        return "match"

    forget_cmd = f"sudo gaictl ssh-key-forget {host}" + (f" {port}" if port != 22 else "")
    raise HostKeyChangedError(
        f"SSH host key changed for {host}:{port} (entry {entry_name!r}). "
        f"Server presented {key_type} key with fingerprint {fp}. "
        "Refusing to connect in case the device address is spoofed. "
        f"If the device was legitimately replaced or re-keyed, verify {fp} on the device console "
        f"and remove the old key with: {forget_cmd}"
    )


def _append_tofu_key(
    known_hosts: Path,
    *,
    host: str,
    port: int,
    entry_name: str,
    server_key: Any,
) -> None:
    if not known_hosts.parent.exists():
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        # QA F1: the worker container and the host jobs run as different users of the jobs group,
        # so the folder and file are group-shared (public keys are not secret; integrity matters).
        os.chmod(known_hosts.parent, 0o2770)  # noqa: S103 - group-shared by design (QA F1)

    fd = os.open(known_hosts, os.O_RDWR | os.O_CREAT, 0o660)
    try:
        if os.fstat(fd).st_uid == os.geteuid():
            os.fchmod(fd, 0o660)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            host_keys = _load_host_keys(known_hosts)
            status = _check_host_key(
                host_keys,
                host=host,
                port=port,
                entry_name=entry_name,
                server_key=server_key,
            )
            if status == "match":
                return

            key_type = str(server_key.get_name())
            key_b64 = str(server_key.get_base64())
            fp = key_sha256_fingerprint(server_key)
            size = os.fstat(fd).st_size
            prefix = b""
            if size > 0 and os.pread(fd, 1, size - 1) != b"\n":
                prefix = b"\n"
            os.lseek(fd, 0, os.SEEK_END)
            line = f"{entry_name} {key_type} {key_b64}\n".encode()
            os.write(fd, prefix + line)
            os.fsync(fd)
            logger.warning(
                "Trusting SSH host key on first use (TOFU) for %s:%d (%s %s); recorded in %s",
                host,
                port,
                key_type,
                fp,
                known_hosts,
            )
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def verify_host_key(
    host: str,
    port: int = 22,
    *,
    known_hosts: Path | None = None,
    mode: HostKeyMode | str | None = None,
    timeout: float = 15.0,
) -> str:
    """Verify a device's SSH host key before login using TOFU or strict ``known_hosts``.

    Returns the verified ``SHA256:...`` fingerprint.
    """
    resolved_mode = _validate_mode(mode) if mode is not None else get_ssh_host_key_mode()
    resolved_known_hosts = Path(known_hosts) if known_hosts is not None else get_ssh_known_hosts()
    if not (1 <= port <= 65535):
        raise SshHostKeyConfigError(f"SSH port must be between 1 and 65535, got {port}")
    if timeout <= 0:
        raise SshHostKeyConfigError(f"SSH host-key timeout must be > 0, got {timeout}")

    entry_name = known_hosts_entry_name(host, port)
    host_keys = _load_host_keys(resolved_known_hosts)
    existing_for_host = host_keys.lookup(entry_name)
    preferred_key_types = _preferred_kex_key_types(existing_for_host)

    server_key = _fetch_server_key(
        host.strip(),
        port,
        timeout=timeout,
        preferred_key_types=preferred_key_types,
    )
    fp = key_sha256_fingerprint(server_key)
    status = _check_host_key(
        host_keys,
        host=host.strip(),
        port=port,
        entry_name=entry_name,
        server_key=server_key,
    )
    if status == "match":
        return fp

    if resolved_mode == "strict":
        key_type = str(server_key.get_name())
        raise UnknownHostKeyError(
            f"Unknown SSH host key for {host}:{port} (entry {entry_name!r}) in "
            f"{resolved_known_hosts} (mode=strict). Server presented {key_type} key with "
            f"fingerprint {fp}. Compare {fp} on the device console before trusting it, then "
            f"record the key in {resolved_known_hosts} (or temporarily use GAI_SSH_HOST_KEY_MODE=tofu)."
        )

    _append_tofu_key(
        resolved_known_hosts,
        host=host.strip(),
        port=port,
        entry_name=entry_name,
        server_key=server_key,
    )
    return fp
