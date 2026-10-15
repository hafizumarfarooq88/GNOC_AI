"""Logging with secret redaction.

Redaction happens in two places, so a secret is caught whichever way it reaches a log:

- ``RedactingFilter`` on every logger returned by ``get_logger`` rewrites the message.
- ``RedactingFormatter`` on the handler installed by ``configure_logging`` rewrites the final
  formatted text, including exception tracebacks and records from other libraries (netmiko,
  paramiko, urllib3) that never pass through a GAI logger.

Scripts call ``configure_logging`` once (``gai.script_common.run`` does this); library code only
calls ``get_logger``.
"""
import logging
import re
import sys
import threading

REDACTED = "[REDACTED]"

_REGISTERED_SECRETS: set[str] = set()
_LOCK = threading.Lock()

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)\b(password|passwd|secret|api_token|token)(\s*[:=]\s*)(['\"]?)[^'\"\s,;&]+\3"),
     rf"\1\2\3{REDACTED}\3"),
    (re.compile(r"(?i)\b(password|passwd)(\s+)(?!is\b|for\b|of\b)\S+"), rf"\1\2{REDACTED}"),
    (re.compile(r"(?i)(X-auth-access-token|X-auth-refresh-token|X-Vault-Token)(['\"]?\s*[:=]\s*['\"]?)"
                r"[^'\"\s,}]+"), rf"\1\2{REDACTED}"),
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+"), rf"\1 {REDACTED}"),
    (re.compile(r"\bhvs\.[A-Za-z0-9_-]{8,}"), REDACTED),
]


def register_secret(secret: str | None) -> None:
    """Register a secret value so it is redacted from every log line from now on."""
    if secret and len(secret) >= 4:
        with _LOCK:
            _REGISTERED_SECRETS.add(secret)


def redact_text(text: str) -> str:
    """Return ``text`` with registered secrets and known credential patterns replaced."""
    if not text:
        return text
    with _LOCK:
        secrets = sorted(_REGISTERED_SECRETS, key=len, reverse=True)
    for secret in secrets:
        if secret in text:
            text = text.replace(secret, REDACTED)
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    """Rewrites a record's message with secrets redacted, before any handler sees it."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(record.getMessage())
            record.args = None
        except Exception:  # noqa: BLE001 - redaction must never break logging
            record.msg = "[log message dropped: could not be redacted]"
            record.args = None
        return True


class RedactingFormatter(logging.Formatter):
    """Formatter whose whole output, tracebacks included, is redacted."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_text(super().format(record))


_LOG_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def configure_logging(level: int = logging.WARNING) -> None:
    """Send all logging (GAI and third-party) to stderr through one redacting handler.

    Safe to call more than once: the GAI handler is replaced, never duplicated.
    """
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, "_gai_handler", False):
            root.removeHandler(handler)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(RedactingFormatter(_LOG_FORMAT))
    handler.addFilter(RedactingFilter())
    handler._gai_handler = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(level)


def get_logger(name: str) -> logging.Logger:
    """Return a logger whose messages are redacted at source."""
    logger = logging.getLogger(name)
    if not any(isinstance(f, RedactingFilter) for f in logger.filters):
        logger.addFilter(RedactingFilter())
    return logger
