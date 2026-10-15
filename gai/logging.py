"""Logging utilities with automatic secret and sensitive pattern redaction."""
import logging
import re
import sys

_REGISTERED_SECRETS: set[str] = set()

_PATTERNS = [
    (re.compile(r"(?i)\bpassword\s*([:=])\s*['\"]?([^'\"\s,]+)['\"]?"), r"password\1[REDACTED]"),
    (re.compile(r"(?i)X-auth-access-token:\s*([^\s,]+)"), r"X-auth-access-token: [REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+([^\s,]+)"), r"Bearer [REDACTED]"),
]


def register_secret(secret: str) -> None:
    """Register a secret string to be redacted from all future logs."""
    if secret and len(secret) >= 3:
        _REGISTERED_SECRETS.add(secret)


def redact_text(text: str) -> str:
    """Redact registered secrets and known sensitive patterns from text."""
    if not text:
        return text

    result = text
    # 1. Registered literal secrets
    for secret in sorted(_REGISTERED_SECRETS, key=len, reverse=True):
        if secret in result:
            result = result.replace(secret, "[REDACTED]")

    # 2. Known regex patterns
    for pat, repl in _PATTERNS:
        result = pat.sub(repl, result)

    return result


class RedactingFilter(logging.Filter):
    """Logging filter that redacts sensitive values from records before formatting."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.args:
                # Format full message first so sensitive args are redacted
                msg = record.getMessage()
                record.msg = redact_text(msg)
                record.args = None
            elif isinstance(record.msg, str):
                record.msg = redact_text(record.msg)
        except Exception:  # noqa: BLE001, S110
            # Best-effort redaction; never crash during logging
            pass
        return True


def get_logger(name: str) -> logging.Logger:
    """Get or configure a logger with redaction of secrets and sensitive tokens."""
    logger = logging.getLogger(name)

    # Avoid adding duplicate RedactingFilter
    if not any(isinstance(f, RedactingFilter) for f in logger.filters):
        logger.addFilter(RedactingFilter())

    # Add default stderr handler if logger has no handlers and propagate is False,
    # or ensure handlers also have the filter
    if not logger.handlers and not logger.parent:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
        handler.addFilter(RedactingFilter())
        logger.addHandler(handler)

    return logger
