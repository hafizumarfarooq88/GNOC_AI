"""T12 lab gate D-2: a database password handed to psql must never be echoed into a log.

`psql -q` still prints the result of a SELECT, so `SELECT set_config('gai.api_db_pw', :'_pw', false);`
wrote the password into the world-readable /var/log/gai/install-*.log. Every set_config that
carries a psql variable must send its result to /dev/null with `\\g /dev/null`.
"""
from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
SHELL = [p for p in [ROOT / "install.sh", ROOT / "bin" / "gaictl", *(ROOT / "deploy").rglob("*.sh"),
                     *(ROOT / "tools").rglob("*.sh")] if p.is_file()]
SET_CONFIG_VAR = re.compile(r"set_config\([^)]*:'[A-Za-z_]+'[^)]*\)(?P<tail>[^\"\n]*)")


def test_set_config_with_a_psql_variable_is_never_printed() -> None:
    offenders = []
    for path in SHELL:
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in SET_CONFIG_VAR.finditer(line):
                if "\\g /dev/null" not in m.group("tail"):
                    offenders.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()}")
    assert not offenders, "set_config result would be printed (add \\g /dev/null):\n" + "\n".join(offenders)


def test_guard_sees_the_scripts_that_set_passwords() -> None:
    names = {p.name for p in SHELL}
    assert {"install.sh", "ci-compose-e2e.sh", "ci-restore-test.sh"} <= names
