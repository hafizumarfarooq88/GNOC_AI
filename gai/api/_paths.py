"""Safe root-contained path resolution for read endpoints."""
from __future__ import annotations

import os
import pathlib


def resolve_safe_path(
    stored_path: str,
    root: pathlib.Path,
    *,
    strip_output_prefix: bool = False,
) -> pathlib.Path:
    """Resolve ``stored_path`` inside ``root``, rejecting traversal and symlink escapes."""
    if not stored_path or "\x00" in stored_path:
        raise PermissionError("Invalid artifact path")
    raw_p = pathlib.Path(stored_path)
    if ".." in raw_p.parts:
        raise PermissionError("Path traversal segments are forbidden")

    resolved_root = pathlib.Path(os.path.realpath(root))
    if not raw_p.is_absolute():
        rel_parts = raw_p.parts
        if strip_output_prefix and len(rel_parts) >= 2 and rel_parts[0] == "output":
            raw_p = pathlib.Path(*rel_parts[1:])
        candidate = resolved_root / raw_p
    else:
        candidate = raw_p

    resolved_target = pathlib.Path(os.path.realpath(candidate))
    if not resolved_target.is_relative_to(resolved_root):
        raise PermissionError("Resolved file path escapes the permitted root directory")
    return resolved_target
