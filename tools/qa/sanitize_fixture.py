#!/usr/bin/env python3
"""Sanitize fixture files (JSON and text) to remove secrets, public IPs, and proprietary names.

Thin CLI wrapper around gai.sanitize.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Ensure repo root is in sys.path when executed directly
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from gai.sanitize import (  # noqa: E402
    CISCO_BUILTINS,
    PRESERVED_IPS,
    SENSITIVE_JSON_KEYS,
    SanitizationRefusalError,
    Sanitizer,
    main,
    sanitize_content,
    sanitize_file,
)

__all__ = [
    "CISCO_BUILTINS",
    "PRESERVED_IPS",
    "SENSITIVE_JSON_KEYS",
    "SanitizationRefusalError",
    "Sanitizer",
    "main",
    "sanitize_content",
    "sanitize_file",
]

if __name__ == "__main__":
    sys.exit(main())
