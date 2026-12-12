"""Malformed provider JSON and inventories fail at their public boundaries."""

import json
import sys

import pytest

from bench import adapters, nextest, targets
from bench.execution import ExecResult

TEST_ID = "pkg::it t::valid"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("[" * (max(10_000, sys.getrecursionlimit() + 10)) + "]" * (max(10_000, sys.getrecursionlimit() + 10)), id="nesting"),
        pytest.param("9" * 5000, id="oversized-int", marks=pytest.mark.skipif(
            not hasattr(sys, "get_int_max_str_digits") or not 0 < sys.get_int_max_str_digits() < 5000,
            reason="interpreter integer digit limit is unset or higher than the fixture",
        )),
        pytest.param("NaN", id="nan"),
        pytest.param("Infinity", id="infinity"),
        pytest.param("1e999", id="float-overflow"),
    ],
)
def test_invalid_json_values_fail_at_each_boundary(tmp_path, monkeypatch, value):
    def inject(doc):
        return json.dumps(doc)[:-1] + ', "extra": ' + value + '}'

    path = tmp_path / "inventory.json"
    path.write_text(inject({"schemaVersion": 2, "tests": [TEST_ID]}), encoding="utf-8")
    with pytest.raises(nextest.InventoryError, match="cannot read inventory"):
        targets.load_inventory_file(path)

    with pytest.raises(nextest.InventoryError, match="invalid nextest list JSON"):
        nextest.parse_list_json(inject({"rust-suites": {"pkg::it": _valid_suite()}}), 0)

    assert _prediction(monkeypatch, inject({"scopeExecuted": "full"})).disposition == "error"


def _valid_suite():
    return {"testcases": {"t::valid": {"kind": "test", "filter-match": {"status": "matches"}}}}


def _prediction(monkeypatch, stdout):
    monkeypatch.setattr(adapters, "exec_argv", lambda *args: ExecResult(("ledgerful",), 0, stdout, ""))
    return adapters.LedgerfulAdapter().predict(".", [TEST_ID])


@pytest.mark.parametrize("bad_suite", [
    [], {}, {"testcases": []}, {"testcases": {"t::broken": None}},
    {"testcases": {"t::broken": {"kind": "test", "ignored": "false"}}},
])
def test_malformed_nextest_suite_refuses_partial_inventory(bad_suite):
    doc = {"rust-suites": {"pkg::it": _valid_suite(), "pkg::broken": bad_suite}}
    with pytest.raises(nextest.InventoryError):
        nextest.parse_list_json(json.dumps(doc), 0)


@pytest.mark.parametrize("override", [
    {"tests": {TEST_ID: True}}, {"tests": [True]}, {"ignoredIds": "ignored"},
    {"ignoredIds": [{}]}, {"nextest": []}, {"schemaVersion": 2.0},
])
def test_cached_inventory_rejects_malformed_fields(tmp_path, override):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"schemaVersion": 2, "tests": [TEST_ID], **override}), encoding="utf-8")
    with pytest.raises(nextest.InventoryError):
        targets.load_inventory_file(path)


def test_cached_inventory_rejects_invalid_utf8(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_bytes(b"\xff")
    with pytest.raises(nextest.InventoryError, match="cannot read inventory"):
        targets.load_inventory_file(path)


@pytest.mark.parametrize("doc", [
    {"scopeExecuted": "full", "fallbackReason": 1},
    {"scopeExecuted": "fast", "steps": [None]},
    {"scopeExecuted": "fast", "steps": [{"command": ["nextest"]}]},
])
def test_malformed_ledgerful_fields_produce_no_selection(monkeypatch, doc):
    got = _prediction(monkeypatch, json.dumps(doc))
    assert got.disposition == "error"
    assert not got.tests


@pytest.mark.parametrize("optional", [{}, {"ignoredIds": None}])
def test_preexisting_optional_cache_fields_default_to_empty(tmp_path, optional):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps({"schemaVersion": 2, "tests": [TEST_ID], **optional}), encoding="utf-8")
    loaded = targets.load_inventory_file(path)
    assert loaded.ignored == ()
    assert loaded.nextest is None


def test_valid_cached_inventory_formats(tmp_path):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(["legacy_name"]), encoding="utf-8")
    assert targets.load_inventory_file(path).identity == "legacy-bare"

    expected = nextest.make_inventory([TEST_ID], ["pkg::it t::ignored"], "0.9.140")
    targets.write_inventory_file(path, expected)
    loaded = targets.load_inventory_file(path)
    assert loaded.identity == "canonical"
    assert (loaded.tests, loaded.ignored, loaded.nextest) == (expected.tests, expected.ignored, expected.nextest)
