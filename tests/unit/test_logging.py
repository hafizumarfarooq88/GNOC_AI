"""Tests for gai.logging secret redaction and logging configuration."""
import logging

import pytest

from gai.logging import get_logger, register_secret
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
