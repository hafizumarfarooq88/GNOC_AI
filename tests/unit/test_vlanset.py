"""Unit and property tests for gai.netstate.vlanset (WP-22 T4 acceptance 1)."""
from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import BaseModel

from gai.netstate.vlanset import VlanSet


@given(st.lists(st.integers(min_value=1, max_value=4094), max_size=250))
@settings(max_examples=200)
def test_hypothesis_vlanset_compress_parse_roundtrip_ids(ids: list[int]) -> None:
    vset = VlanSet.from_ids(ids)
    compressed = vset.compress()
    assert VlanSet.parse(compressed) == vset


@given(
    st.lists(
        st.tuples(
            st.integers(min_value=1, max_value=4094),
            st.integers(min_value=1, max_value=4094),
        ),
        max_size=40,
    )
)
@settings(max_examples=200)
def test_hypothesis_vlanset_compress_parse_roundtrip_ranges(
    pairs: list[tuple[int, int]],
) -> None:
    ids: list[int] = []
    for a, b in pairs:
        lo, hi = min(a, b), max(a, b)
        ids.extend(range(lo, hi + 1))
    vset = VlanSet.from_ids(ids)
    assert VlanSet.parse(vset.compress()) == vset


def test_vlanset_all_none_and_except() -> None:
    all_vlans = VlanSet.parse("all")
    assert all_vlans == VlanSet.all()
    assert len(all_vlans) == 4094
    assert 1 in all_vlans and 4094 in all_vlans
    assert all_vlans.is_all
    assert all_vlans.compress() == "1-4094"

    none_vlans = VlanSet.parse("NONE")
    assert none_vlans == VlanSet.none()
    assert len(none_vlans) == 0
    assert none_vlans.is_empty
    assert none_vlans.compress() == "none"

    exc = VlanSet.parse("except 1,100-105,4094")
    assert 1 not in exc
    assert 100 not in exc
    assert 105 not in exc
    assert 4094 not in exc
    assert 2 in exc and 99 in exc and 106 in exc and 4093 in exc
    assert len(exc) == 4094 - 8
    assert VlanSet.parse(exc.compress()) == exc

    all_exc = VlanSet.parse("all except 10,20-22")
    assert all_exc == VlanSet.all() - VlanSet.parse("10,20-22")


def test_vlanset_continuation_lines() -> None:
    multiline = "10,20,30-35,\n  40, 50-52,\r\n  100"
    parsed = VlanSet.parse(multiline)
    assert parsed == VlanSet.from_ids([10, 20, 30, 31, 32, 33, 34, 35, 40, 50, 51, 52, 100])
    assert parsed.compress() == "10,20,30-35,40,50-52,100"

    multiline_except = "except 1,100-102,\n  4094"
    assert VlanSet.parse(multiline_except) == VlanSet.parse("except 1,100-102,4094")

    multiline_all_except = "all except\n  1,4094"
    assert VlanSet.parse(multiline_all_except) == VlanSet.parse("except 1,4094")

    leading_comma_cont = "10\n  ,20-22"
    assert VlanSet.parse(leading_comma_cont) == VlanSet.parse("10,20-22")


def test_vlanset_algebra_and_helpers() -> None:
    a = VlanSet.parse("10,20-22")
    b = VlanSet.parse("21-25,30")
    assert (a | b).compress() == "10,20-25,30"
    assert (a & b).compress() == "21-22"
    assert (a - b).compress() == "10,20"
    assert a.to_list() == [10, 20, 21, 22]
    assert a.to_ranges() == [(10, 10), (20, 22)]
    assert hash(a) == hash(VlanSet.from_ids([10, 20, 21, 22]))


def test_vlanset_pydantic_integration() -> None:
    class SampleModel(BaseModel):
        vlans: VlanSet

    m1 = SampleModel.model_validate({"vlans": "10,20-22"})
    m2 = SampleModel.model_validate({"vlans": [10, 20, 21, 22]})
    assert m1 == m2
    assert m1.model_dump(mode="json") == {"vlans": "10,20-22"}
    schema = SampleModel.model_json_schema()
    assert "vlans" in schema["properties"]


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "  ",
        "0",
        "4095",
        "20-10",
        "10,,20",
        ",10",
        "10,",
        "add 10",
        "remove 10",
        "1_0",
        "\u0661\u0660",
        "10\nreload",
        "10;reload",
        "except",
        "except 0",
    ],
)
def test_vlanset_invalid_inputs_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        VlanSet.parse(bad)
