"""Negative tests proving tools/qa/web-design-guard.sh catches every design-system violation."""
from __future__ import annotations

import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GUARD = ROOT / "tools" / "qa" / "web-design-guard.sh"


def _make_clean_web_copy(tmp_path: pathlib.Path) -> pathlib.Path:
    web = tmp_path / "web"
    (web / "src" / "styles").mkdir(parents=True)
    (web / "src" / "pages").mkdir(parents=True)
    (web / "package.json").write_text('{"name": "test"}\n', encoding="utf-8")
    (web / "package-lock.json").write_text('{"name": "test"}\n', encoding="utf-8")
    (web / "components.json").write_text('{"style": "new-york"}\n', encoding="utf-8")
    (web / "src" / "styles" / "globals.css").write_text(
        ":root { --primary: 203.5 94% 26.1%; }\n", encoding="utf-8"
    )
    (web / "src" / "pages" / "HomePage.tsx").write_text(
        "export function HomePage() { return <div className='bg-background text-foreground' />; }\n",
        encoding="utf-8",
    )
    return tmp_path


def _run_guard(root_dir: pathlib.Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(GUARD)],
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "GAI_WEB_GUARD_ROOT": str(root_dir)},
        capture_output=True,
        text=True,
    )


def test_web_design_guard_passes_on_clean_repo() -> None:
    res = _run_guard(ROOT)
    # Only assert against actual repo once web/ exists; see parameterized negative tests below.
    if (ROOT / "web" / "src" / "styles" / "globals.css").exists():
        assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    ("rel_path", "bad_content"),
    [
        ("web/package.json", '{"scripts": {"add": "npx shadcn@latest add button"}}\n'),
        ("web/components.json", '{"note": "shadcn@latest"}\n'),
        ("web/src/styles/globals.css", ":root { --primary: 358 72% 50%; }\n"),
        ("web/src/pages/HomePage.tsx", "export const x = '#045081';\n"),
        ("web/src/pages/HomePage.tsx", "export function P() { return <span className='bg-red-500' />; }\n"),
        (
            "web/src/pages/HomePage.tsx",
            "export function P() { return <div dangerouslySetInnerHTML={{__html: 'x'}} />; }\n",
        ),
        ("web/src/pages/HomePage.tsx", "localStorage.setItem('access_token', 'abc');\n"),
    ],
)
def test_web_design_guard_fails_on_planted_violations(
    tmp_path: pathlib.Path,
    rel_path: str,
    bad_content: str,
) -> None:
    root = _make_clean_web_copy(tmp_path)
    assert _run_guard(root).returncode == 0
    (root / rel_path).write_text(bad_content, encoding="utf-8")
    res = _run_guard(root)
    assert res.returncode != 0, f"Guard unexpectedly passed for {rel_path}"
