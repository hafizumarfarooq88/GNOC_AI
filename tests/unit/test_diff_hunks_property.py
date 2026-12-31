"""QA-W-1: every diff line is exactly what the old and new configs say at that line number."""
from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from gai.configstore.diff import diff_configs

SECTIONS = ["vlan 10", "vlan 20", "vlan 30", "interface Gi1/0/1", "interface Gi1/0/2", "router ospf 1"]
CHILDREN = [" name A", " name B", " switchport access vlan 10", " switchport access vlan 30",
            " shutdown", " network 10.0.0.0 0.0.0.255 area 0", " description uplink"]


def _config(draw_sections: list[tuple[str, list[str]]]) -> str:
    lines = ["hostname sw1"]
    for header, kids in draw_sections:
        lines.append(header)
        lines.extend(kids)
    return "\n".join(lines) + "\n"


configs = st.lists(
    st.tuples(st.sampled_from(SECTIONS), st.lists(st.sampled_from(CHILDREN), max_size=3)), max_size=8
).map(_config)


def _check(old: str, new: str) -> None:
    old_lines, new_lines = old.splitlines(), new.splitlines()
    r = diff_configs(old, new, platform="iosxe", kind="running")
    seen_new: set[int] = set()
    added = removed = 0
    for hunk in r.hunks:
        for dl in hunk.lines:
            if dl.op in ("equal", "delete"):
                assert dl.old_line_no is not None
                assert old_lines[dl.old_line_no - 1] == dl.text or dl.op == "equal"
            if dl.op in ("equal", "insert"):
                assert dl.new_line_no is not None
                assert new_lines[dl.new_line_no - 1] == dl.text
            if dl.op == "insert":
                assert dl.new_line_no not in seen_new, "a line was shown as added twice"
                seen_new.add(dl.new_line_no)
                added += 1
            if dl.op == "delete":
                assert old_lines[dl.old_line_no - 1] == dl.text  # type: ignore[operator]
                removed += 1
            if dl.op == "equal" and dl.old_line_no is not None:
                # an unchanged line exists unchanged on both sides
                assert old_lines[dl.old_line_no - 1] == new_lines[dl.new_line_no - 1]  # type: ignore[operator]
    assert added == len(r.added_lines)
    assert removed == len(r.removed_lines)


def test_writer_reported_case() -> None:
    old = ("hostname sw1\nvlan 10\n name A\nvlan 20\n name B\ninterface Gi1/0/1\n switchport access vlan 10\n"
           "interface Gi1/0/2\n switchport access vlan 20\n")
    new = ("hostname sw1\nvlan 10\n name A\nvlan 20\n name B\nvlan 30\n name C\ninterface Gi1/0/1\n"
           " switchport access vlan 30\ninterface Gi1/0/2\n switchport access vlan 20\n")
    _check(old, new)
    unified = diff_configs(old, new, platform="iosxe", kind="running").unified
    assert unified.count("+vlan 30") == 1
    lines = unified.splitlines()
    assert " vlan 30" not in lines  # an added line is never shown as unchanged context
    assert "  switchport access vlan 30" not in lines


@settings(max_examples=300, deadline=None)
@given(configs, configs)
def test_every_hunk_line_matches_the_configs(old: str, new: str) -> None:
    _check(old, new)
