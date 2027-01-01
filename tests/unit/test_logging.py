"""Tests for gai.logging secret redaction and logging configuration."""
import logging
import subprocess
import sys
import textwrap

import pytest

from gai.logging import configure_logging, get_logger, redact_text, register_secret
from gai.secrets import Credential


def test_logging_redacts_registered_secret(caplog):
    logger = get_logger("test_logging_secret")
    test_secret = "test_custom_secret_value_xyz"
    register_secret(test_secret)

    with caplog.at_level(logging.DEBUG):
        logger.info("Connecting using %s to device", test_secret)

    assert test_secret not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_logging_redacts_credential_object(caplog):
    logger = get_logger("test_logging_cred")
    secret_pass = "test_cred_pass_456"
    cred = Credential(username="test_admin", password=secret_pass)
    register_secret(cred.password)

    with caplog.at_level(logging.DEBUG):
        logger.info("Using credential %s", cred)
        logger.debug("Raw password field was %s", cred.password)

    assert secret_pass not in caplog.text
    assert "test_admin" in caplog.text


@pytest.mark.parametrize(
    "msg,expected_pattern_absent",
    [
        ("Connecting with password=test_secret_foo_123 on port 22", "test_secret_foo_123"),
        ("Header X-auth-access-token: test_token_xyz_987 in request", "test_token_xyz_987"),
        ("Authorization header Bearer test_jwt_token_payload received", "test_jwt_token_payload"),
    ],
)
def test_logging_redacts_sensitive_patterns(caplog, msg, expected_pattern_absent):
    logger = get_logger("test_patterns")
    with caplog.at_level(logging.DEBUG):
        logger.info("%s", msg)

    assert expected_pattern_absent not in caplog.text
    assert "[REDACTED]" in caplog.text


def test_logging_preserves_standard_messages(caplog):
    logger = get_logger("test_standard")
    with caplog.at_level(logging.INFO):
        logger.info("Device check completed successfully with 0 errors")

    assert "Device check completed successfully with 0 errors" in caplog.text


# --- Added in audit WP-01 T1 (findings F1, F2): redaction must hold on every path to stderr ---



def _run_python(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)],
                          capture_output=True, text=True, timeout=60)


def test_third_party_and_child_loggers_are_redacted():
    r = _run_python("""
        import logging
        from gai.logging import configure_logging, register_secret
        configure_logging(logging.DEBUG)
        register_secret("LibLeak999")
        logging.getLogger("netmiko").debug("sending LibLeak999")
        logging.getLogger("gai.child").info("child logger LibLeak999")
    """)
    assert "LibLeak999" not in r.stderr
    assert r.stderr.count("[REDACTED]") == 2


def test_exception_traceback_is_redacted():
    r = _run_python("""
        import logging
        from gai.logging import configure_logging, get_logger, register_secret
        configure_logging(logging.INFO)
        register_secret("TraceSecret42")
        try:
            raise RuntimeError("login failed with TraceSecret42")
        except RuntimeError:
            get_logger("gai.x").exception("failed")
    """)
    assert "RuntimeError" in r.stderr
    assert "TraceSecret42" not in r.stderr


def test_configure_logging_shows_info_and_is_not_duplicated():
    r = _run_python("""
        import logging
        from gai.logging import configure_logging, get_logger
        configure_logging(logging.INFO)
        configure_logging(logging.INFO)
        get_logger("gai.x").info("visible-once")
    """)
    assert r.stderr.count("visible-once") == 1


@pytest.mark.parametrize("line,secret", [
    ('headers={"X-Vault-Token": "test-vault-token-123"}', "test-vault-token-123"),
    ("X-auth-refresh-token: test-refresh-456", "test-refresh-456"),
    ("Authorization: Basic dGVzdDp0ZXN0", "dGVzdDp0ZXN0"),
    ("token=test-plain-token-789&x=1", "test-plain-token-789"),
    ("sending password test-netmiko-pw", "test-netmiko-pw"),
])
def test_more_credential_patterns(line, secret):
    assert secret not in redact_text(line)


def test_configure_logging_callable_in_process():
    configure_logging(logging.WARNING)  # must not raise


def test_password_rule_does_not_cross_a_line_break() -> None:
    """T12 lab gate D-17: netmiko's advice list lost its "2." to the password rule."""
    from gai.logging import redact_text

    text = "1. Invalid username and password\n2. Incorrect SSH-key file"
    assert redact_text(text) == text
    assert "hunter2" not in redact_text("login password hunter2")
