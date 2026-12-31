"""Each specialist role exists for both agents, with the same text (docs/workpackages/WORKFLOW.md)."""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLAUDE_DIR = ROOT / ".claude" / "agents"
AGY_DIR = ROOT / ".agents" / "skills"
FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n(.*)\Z", re.S)


def _split(path: pathlib.Path) -> tuple[dict[str, str], str]:
    match = FRONTMATTER.match(path.read_text(encoding="utf-8"))
    assert match, f"{path}: missing --- frontmatter ---"
    meta = {}
    for line in match.group(1).splitlines():
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip().strip('"')
    return meta, match.group(2)


def _claude_roles() -> dict[str, pathlib.Path]:
    return {p.stem: p for p in sorted(CLAUDE_DIR.glob("*.md"))}


def _agy_roles() -> dict[str, pathlib.Path]:
    return {p.parent.name: p for p in sorted(AGY_DIR.glob("*/SKILL.md"))}


def test_roles_exist_for_both_agents() -> None:
    claude, agy = _claude_roles(), _agy_roles()
    assert claude, "no roles in .claude/agents"
    assert set(claude) == set(agy), (
        f"only for Claude: {sorted(set(claude) - set(agy))}; only for agy: {sorted(set(agy) - set(claude))}"
    )


def test_role_text_identical_for_both_agents() -> None:
    agy = _agy_roles()
    for name, path in _claude_roles().items():
        c_meta, c_body = _split(path)
        a_meta, a_body = _split(agy[name])
        assert c_meta.get("name") == name == a_meta.get("name"), f"{name}: name field mismatch"
        assert c_meta.get("description") and c_meta.get("description") == a_meta.get("description"), (
            f"{name}: descriptions differ"
        )
        assert c_body == a_body, f"{name}: body differs between {path} and {agy[name]}"


def test_roles_listed_in_workflow() -> None:
    workflow = (ROOT / "docs" / "workpackages" / "WORKFLOW.md").read_text(encoding="utf-8")
    missing = [name for name in _claude_roles() if f"`{name}`" not in workflow]
    assert not missing, f"roles missing from WORKFLOW.md: {missing}"
