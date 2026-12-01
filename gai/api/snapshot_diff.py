"""Safe single-descriptor snapshot reading, diffing, and deterministic FCR attribution."""
from __future__ import annotations

import difflib
import errno
import hashlib
import os
import pathlib
import re
import stat

from pydantic import BaseModel, ConfigDict

from gai.api._paths import resolve_safe_path

_CHUNK_SIZE = 65536

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_REMARK_RE = re.compile(
    r"^\s*access-list\s+(?P<acl>\S+)\s+(?:line\s+\d+\s+)?remark\s+(?P<text>.+)$",
    re.IGNORECASE,
)
_ACL_RULE_RE = re.compile(r"^\s*access-list\s+(?P<acl>\S+)\s+", re.IGNORECASE)
_GAI_OBJECT_DEF_RE = re.compile(
    r"^object(?:-group)?\s+\S+\s+(?P<name>GAI_(?P<fcr>[A-Za-z0-9_-]+?)_(?:SRC|DST|SVC)(?:_\d+)?)\b"
)
_GAI_OBJECT_REF_RE = re.compile(
    r"\b(?P<name>GAI_(?P<fcr>[A-Za-z0-9_-]+?)_(?:SRC|DST|SVC)(?:_\d+)?)\b"
)


class SnapshotMissingError(FileNotFoundError):
    """Raised when a recorded snapshot file does not exist on disk."""


class SnapshotTooLargeError(ValueError):
    """Raised when a snapshot file exceeds the configured diff size limit."""


class SnapshotIntegrityError(RuntimeError):
    """Raised when a snapshot file's SHA-256 digest does not match the database record."""


class DiffLineAttribution(BaseModel):
    """Deterministic attribution of an added diff line to an existing FCR."""

    model_config = ConfigDict(extra="forbid")

    line_no: int
    line_text: str
    fcr_id: int
    fcr_number: str
    reason: str


def normalize_fcr_token(raw: str) -> str:
    """Normalize an FCR identifier the same way ``gai.asa.prepare`` sanitizes object names."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", raw.strip())[:40].upper()


def read_verified_snapshot_text(
    storage_path: str,
    expected_sha256: str,
    *,
    snapshots_root: pathlib.Path,
    max_bytes: int,
    snapshot_id: int,
) -> str:
    """Read one snapshot via a single ``O_NOFOLLOW`` descriptor, enforcing size limit and SHA-256."""
    safe_path = resolve_safe_path(storage_path, snapshots_root)
    raw_p = pathlib.Path(storage_path)
    resolved_root = pathlib.Path(os.path.realpath(snapshots_root))
    unfollowed = raw_p if raw_p.is_absolute() else (resolved_root / raw_p)
    if unfollowed.is_symlink():
        raise PermissionError("Symlink snapshots are forbidden")
    parent_real = pathlib.Path(os.path.realpath(unfollowed.parent))
    if not parent_real.is_relative_to(resolved_root):
        raise PermissionError("Resolved file path escapes the permitted root directory")
    open_target = parent_real / unfollowed.name
    if open_target != safe_path and open_target.is_symlink():
        raise PermissionError("Symlink snapshots are forbidden")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(open_target, flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise SnapshotMissingError(f"Snapshot {snapshot_id} file not found on disk") from exc
        if exc.errno == errno.ELOOP:
            raise PermissionError("Symlink snapshots are forbidden") from exc
        raise PermissionError("Snapshot file could not be opened safely") from exc

    fh = os.fdopen(fd, "rb")
    try:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Snapshot target is not a regular file")
        if st.st_size > max_bytes:
            raise SnapshotTooLargeError(
                f"Snapshot {snapshot_id} is too large to diff "
                f"({st.st_size} bytes exceeds the {max_bytes} byte limit)."
            )

        digest = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        while chunk := fh.read(_CHUNK_SIZE):
            total += len(chunk)
            if total > max_bytes:
                raise SnapshotTooLargeError(
                    f"Snapshot {snapshot_id} is too large to diff "
                    f"(exceeds the {max_bytes} byte limit)."
                )
            digest.update(chunk)
            chunks.append(chunk)
    finally:
        fh.close()

    actual_sha = digest.hexdigest().lower()
    if actual_sha != expected_sha256.lower():
        raise SnapshotIntegrityError(
            "Snapshot file changed since it was recorded (SHA-256 mismatch)"
        )
    return b"".join(chunks).decode("utf-8", errors="replace")


def compute_unified_diff_and_added_lines(
    from_text: str,
    to_text: str,
    *,
    from_label: str,
    to_label: str,
) -> tuple[str, int, int, dict[int, str]]:
    """Return ``(unified_diff, added_count, removed_count, added_line_no_to_text)``."""
    t1 = from_text.splitlines(keepends=True)
    t2 = to_text.splitlines(keepends=True)
    diff_lines = list(difflib.unified_diff(t1, t2, fromfile=from_label, tofile=to_label))
    diff_text = "".join(diff_lines)

    added_map: dict[int, str] = {}
    added_count = 0
    removed_count = 0
    cur_new: int | None = None

    for raw_ln in diff_text.splitlines():
        if raw_ln.startswith(("---", "+++")):
            continue
        if raw_ln.startswith("@@"):
            m = _HUNK_RE.match(raw_ln)
            cur_new = int(m.group(1)) if m else None
            continue
        if cur_new is None:
            continue
        if raw_ln.startswith("+"):
            added_count += 1
            added_map[cur_new] = raw_ln[1:]
            cur_new += 1
        elif raw_ln.startswith("-"):
            removed_count += 1
        elif raw_ln.startswith(" "):
            cur_new += 1

    return diff_text, added_count, removed_count, added_map


def _remark_token(text: str) -> str | None:
    stripped = text.strip()
    if not stripped:
        return None
    token = stripped.split()[0].rstrip(":,.")
    return token or None


def extract_diff_candidate_tokens(to_text: str, added_lines: dict[int, str]) -> set[str]:
    """Collect candidate FCR identifiers from added GAI remarks and ``GAI_<FCR>_*`` object names."""
    if not added_lines:
        return set()
    tokens: set[str] = set()
    for line_no, raw in enumerate(to_text.splitlines(), 1):
        if line_no not in added_lines:
            continue
        if m_rem := _REMARK_RE.match(raw):
            if tok := _remark_token(m_rem.group("text")):
                tokens.add(tok)
        for m_obj in _GAI_OBJECT_REF_RE.finditer(raw):
            tokens.add(m_obj.group("fcr"))
    return tokens


def attribute_diff_lines(
    to_text: str,
    added_lines: dict[int, str],
    resolved_fcrs: dict[str, tuple[int, str]],
) -> list[DiffLineAttribution]:
    """Deterministically link added GAI-authored lines to existing FCRs in ``resolved_fcrs``.

    ``resolved_fcrs`` maps exact/normalized candidate tokens (both raw case-insensitive and
    sanitized ``normalize_fcr_token`` forms) to ``(fcr_id, canonical_fcr_number)``.
    Manual lines and remarks naming non-existent FCRs are never attributed.
    """
    if not added_lines or not resolved_fcrs:
        return []

    lookup: dict[str, tuple[int, str]] = {}
    for key, val in resolved_fcrs.items():
        lookup[key.strip().upper()] = val
        lookup[normalize_fcr_token(key)] = val

    def _resolve(token: str | None) -> tuple[int, str] | None:
        if not token:
            return None
        return lookup.get(token.strip().upper()) or lookup.get(normalize_fcr_token(token))

    by_line: dict[int, DiffLineAttribution] = {}
    active_remark: tuple[str, int, str] | None = None  # (acl_name, fcr_id, fcr_number)
    active_object: tuple[int, str, str] | None = None  # (fcr_id, fcr_number, obj_name)

    for line_no, line in enumerate(to_text.splitlines(), 1):
        is_added = line_no in added_lines

        # 1. Track added GAI_<FCR>_* object/object-group blocks and their indented members.
        if not line.startswith((" ", "\t")):
            m_def = _GAI_OBJECT_DEF_RE.match(line)
            if m_def and is_added:
                hit = _resolve(m_def.group("fcr"))
                if hit is not None:
                    active_object = (hit[0], hit[1], m_def.group("name"))
                else:
                    active_object = None
            else:
                active_object = None
        elif active_object is not None and is_added:
            fcr_id, fcr_num, obj_name = active_object
            by_line[line_no] = DiffLineAttribution(
                line_no=line_no,
                line_text=line,
                fcr_id=fcr_id,
                fcr_number=fcr_num,
                reason=f"Member of {obj_name}",
            )

        # 2. Track added GAI ACL remarks and contiguous added rules in the same ACL.
        if m_rem := _REMARK_RE.match(line):
            acl = m_rem.group("acl")
            hit = _resolve(_remark_token(m_rem.group("text"))) if is_added else None
            if hit is not None:
                active_remark = (acl, hit[0], hit[1])
                by_line[line_no] = DiffLineAttribution(
                    line_no=line_no,
                    line_text=line,
                    fcr_id=hit[0],
                    fcr_number=hit[1],
                    reason=f"GAI ACL remark in {acl}",
                )
            else:
                active_remark = None
        elif m_rule := _ACL_RULE_RE.match(line):
            acl = m_rule.group("acl")
            if is_added and active_remark is not None and active_remark[0] == acl:
                _, fcr_id, fcr_num = active_remark
                by_line[line_no] = DiffLineAttribution(
                    line_no=line_no,
                    line_text=line,
                    fcr_id=fcr_id,
                    fcr_number=fcr_num,
                    reason=f"Below GAI ACL remark in {acl}",
                )
            else:
                active_remark = None
        else:
            active_remark = None

        # 3. Direct GAI_<FCR>_* object reference on any added line.
        if is_added:
            for m_ref in _GAI_OBJECT_REF_RE.finditer(line):
                hit = _resolve(m_ref.group("fcr"))
                if hit is None:
                    continue
                obj_name = m_ref.group("name")
                existing = by_line.get(line_no)
                if existing is not None and existing.fcr_id == hit[0]:
                    if existing.reason.startswith("Below GAI ACL remark"):
                        by_line[line_no] = existing.model_copy(
                            update={"reason": f"{existing.reason} and object {obj_name}"}
                        )
                else:
                    by_line[line_no] = DiffLineAttribution(
                        line_no=line_no,
                        line_text=line,
                        fcr_id=hit[0],
                        fcr_number=hit[1],
                        reason=f"GAI object {obj_name}",
                    )
                break

    return [by_line[k] for k in sorted(by_line)]
