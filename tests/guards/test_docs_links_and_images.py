"""Guards for docs/how-to/ markdown links, portal guide screenshots, and how-to accuracy."""
from __future__ import annotations

import pathlib
import re

from gai.api.rbac import Permission, Role

ROOT = pathlib.Path(__file__).resolve().parents[2]
HOWTO_DIR = ROOT / "docs" / "how-to"
PORTAL_GUIDE = HOWTO_DIR / "09-use-the-portal.md"
OPERATE_GUIDE = HOWTO_DIR / "08-operate-the-portal.md"
PLAIN_GUIDE = HOWTO_DIR / "00-gai-in-plain-words.md"
IMG_DIR = HOWTO_DIR / "img" / "09"
MAX_PNG_BYTES = 300 * 1024  # 300 KB cap per WP-11 T9

_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_MD_LINK_RE = re.compile(r"(!?)\[([^\]]+)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*$", re.MULTILINE)


def _strip_code_blocks(text: str) -> str:
    return _FENCE_RE.sub("", text)


def _github_slug(heading: str) -> str:
    clean = re.sub(r"[`*_~]", "", heading.strip().lower())
    clean = re.sub(r"[^\w\s-]", "", clean)
    return re.sub(r"\s+", "-", clean).strip("-")


def _heading_slugs(md_path: pathlib.Path) -> set[str]:
    text = _strip_code_blocks(md_path.read_text(encoding="utf-8"))
    counts: dict[str, int] = {}
    slugs: set[str] = set()
    for m in _HEADING_RE.finditer(text):
        base = _github_slug(m.group(1))
        if not base:
            continue
        idx = counts.get(base, 0)
        counts[base] = idx + 1
        slug = base if idx == 0 else f"{base}-{idx}"
        slugs.add(slug)
    return slugs


def test_howto_markdown_links_resolve() -> None:
    """Every relative markdown link and heading anchor inside docs/how-to/ must resolve."""
    assert HOWTO_DIR.is_dir()
    broken: list[str] = []

    for md_path in sorted(HOWTO_DIR.glob("*.md")):
        cleaned = _strip_code_blocks(md_path.read_text(encoding="utf-8"))
        for m in _MD_LINK_RE.finditer(cleaned):
            _is_img, _label, raw_target = m.groups()
            if raw_target.startswith(("http://", "https://", "mailto:")):
                continue
            if raw_target.startswith("#"):
                anchor = raw_target[1:]
                if anchor not in _heading_slugs(md_path):
                    broken.append(f"{md_path.name}: missing local anchor #{anchor}")
                continue
            path_part, _, anchor = raw_target.partition("#")
            target = (md_path.parent / path_part).resolve()
            if not target.exists():
                broken.append(f"{md_path.name}: broken link target {raw_target}")
                continue
            if anchor and target.suffix.lower() == ".md":
                if anchor not in _heading_slugs(target):
                    broken.append(f"{md_path.name}: missing anchor #{anchor} in {path_part}")

    assert not broken, "Broken markdown links in docs/how-to/:\n" + "\n".join(broken)

    readme_text = (HOWTO_DIR / "README.md").read_text(encoding="utf-8")
    assert "09-use-the-portal.md" in readme_text


def test_portal_guide_screenshots_bijection_and_size() -> None:
    """Every image linked in 09-use-the-portal.md exists, is <= 300 KB PNG, and no PNG is unlinked."""
    assert PORTAL_GUIDE.is_file(), "docs/how-to/09-use-the-portal.md must exist"
    assert IMG_DIR.is_dir(), "docs/how-to/img/09/ must exist"

    cleaned = _strip_code_blocks(PORTAL_GUIDE.read_text(encoding="utf-8"))
    linked_images: list[pathlib.Path] = []
    for m in _MD_LINK_RE.finditer(cleaned):
        is_img, _label, raw_target = m.groups()
        if is_img != "!":
            continue
        assert raw_target.startswith("img/09/"), (
            f"Portal guide image must live under img/09/: {raw_target}"
        )
        img_path = (HOWTO_DIR / raw_target).resolve()
        assert img_path.is_file(), f"Linked screenshot does not exist: {raw_target}"
        assert img_path.suffix.lower() == ".png", f"Screenshot must be PNG: {raw_target}"
        raw = img_path.read_bytes()
        assert raw.startswith(b"\x89PNG\r\n\x1a\n"), f"Not a valid PNG file: {raw_target}"
        assert len(raw) <= MAX_PNG_BYTES, (
            f"Screenshot {raw_target} is {len(raw)} bytes (limit {MAX_PNG_BYTES})"
        )
        linked_images.append(img_path)

    assert linked_images, "09-use-the-portal.md must link at least one screenshot"

    actual_pngs = sorted(p.resolve() for p in IMG_DIR.glob("*.png"))
    assert actual_pngs, "docs/how-to/img/09/ must contain PNG screenshots"

    non_png = [p.name for p in IMG_DIR.iterdir() if p.suffix.lower() != ".png"]
    assert not non_png, f"Only PNG files are allowed in docs/how-to/img/09/: {non_png}"

    unlinked = sorted(p.name for p in actual_pngs if p not in set(linked_images))
    assert not unlinked, f"Orphan PNGs in docs/how-to/img/09/ not linked in 09-use-the-portal.md: {unlinked}"


def test_portal_guide_required_promises_and_rbac_coverage() -> None:
    """09-use-the-portal.md states Release 1 read-only / no-requester rules and covers gai/api/rbac.py."""
    text = PORTAL_GUIDE.read_text(encoding="utf-8")
    lower = text.lower()

    assert "requesters do not sign in" in lower
    assert "no portal action changes a firewall" in lower
    assert "invalid username or password" in lower
    assert "failed to fetch" in lower

    for role in Role:
        assert role.value in text, f"Role {role.value} missing from 09-use-the-portal.md"

    for perm in (
        Permission.FCR_READ,
        Permission.FCR_SUBMIT,
        Permission.FCR_ANALYSE,
        Permission.NETBOX_SYNC,
        Permission.FLOW_CHECK,
        Permission.DEVICE_READ,
        Permission.ADMIN_INTEGRATIONS_READ,
        Permission.ADMIN_INTEGRATIONS_MANAGE,
    ):
        assert perm.value in text, f"Permission {perm.value} missing from 09-use-the-portal.md"

    plain_text = PLAIN_GUIDE.read_text(encoding="utf-8")
    assert "## 3. The portal" in plain_text
    assert "09-use-the-portal.md" in plain_text


def test_howto_08_covers_uploads_backup_and_run_history_import() -> None:
    """08-operate-the-portal.md documents uploads backup/restore check and verified run-history-import flags."""
    text = OPERATE_GUIDE.read_text(encoding="utf-8")
    assert "gai-jobs-uploads.tgz.age" in text
    assert "/var/lib/gai-jobs/uploads" in text
    assert "sudo ls -la /var/lib/gai-jobs/uploads" in text
    assert "gaictl run-history-import" in text
    assert "scripts/gai-run-history-import.py" in text
    assert '"collector": "gai-run-history-import"' in text
    # Verify no invented flags are suggested for gaictl run-history-import / script.
    for line in text.splitlines():
        if "gai-run-history-import.py" in line and "--" in line:
            flags = re.findall(r"--[a-z0-9-]+", line)
            allowed = {"--fcr-dir", "--database-url", "--output", "--dry-run", "--json", "--device", "--verbose", "--help"}
            unknown = [f for f in flags if f not in allowed]
            assert not unknown, f"Unknown flag(s) for gai-run-history-import.py in how-to 08: {unknown}"
