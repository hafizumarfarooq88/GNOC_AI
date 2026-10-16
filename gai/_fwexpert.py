"""Thin import bridge for fwexpert.

Puts fwexpert on the import path and exposes fwexpert.scripts.fmc_toolkit
without copying any fwexpert code.
"""
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# Import fmc_toolkit to verify importability and expose it
from fwexpert.scripts import fmc_toolkit  # noqa: E402

__all__ = ["fmc_toolkit"]
