"""Inventory identity and file contract, CLI output safety, determinism,
UTF-8 round trips and the report schema.

Predict-only runs with a fake target and the retest-all baseline: no cargo, no git."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import adapters as adapters_mod  # noqa: E402
from bench import cli  # noqa: E402
from bench import nextest as nx  # noqa: E402
from bench import runner  # noqa: E402
from bench import targets as targets_mod  # noqa: E402
from bench.runner import CaseError  # noqa: E402

ALL = ["pr t::a", "pr t::b", "pr::it c", "pr t::café"]


class InventoryTarget:
    name = "rust-nextest"

    def __init__(self, version: str = "0.9.140") -> None:
        self._version = version

    def available(self, repo: str) -> bool:
        return True

    def version(self, repo: str) -> str:
        return self._version

    def list_inventory(self, repo: str) -> nx.Inventory:
        return nx.make_inventory(ALL, ["pr t::ignored"], self._version)

    def run(self, *args, **kwargs):  # pragma: no cover - predict-only must never call this
        raise AssertionError("predict-only runs must not execute the suite")


@pytest.fixture
def target(monkeypatch):
    t = InventoryTarget()
    monkeypatch.setattr(targets_mod, "get", lambda name, **kw: t)
    return t


def _normalise(report: dict) -> str:
    """Only durationSecs and the absolute repo path may vary between runs."""
    doc = json.loads(json.dumps(report))
    doc.pop("repo", None)
    for case in doc["cases"]:
        case.pop("durationSecs", None)
    return json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True)


def test_written_json_uses_lf_on_every_host__no_carriage_returns(tmp_path: Path, target) -> None:
    out = tmp_path / "out"
    assert _run_cli(tmp_path, out) == 0
    raw = (out / "retest-all__rust-nextest.json").read_bytes()
    assert b"\r" not in raw
    inv_path = tmp_path / "inv.json"
    targets_mod.write_inventory_file(inv_path, target.list_inventory("."))
    assert b"\r" not in inv_path.read_bytes()


def _run_cli(tmp_path: Path, out: Path, extra=()) -> int:
    cases = tmp_path / "cases.json"
    cases.write_text(json.dumps([{"id": "c1", "file": "x.rs", "find": "x", "replace": "y"}]), encoding="utf-8")
    return cli.main(["run", "--repo", str(tmp_path), "--target", "rust-nextest", "--tool", "retest-all",
                     "--cases", str(cases), "--out", str(out), *extra])


def test_default_output_directory_is_output_not_the_retained_results(tmp_path: Path) -> None:
    assert cli.DEFAULT_OUT == "output"
    assert cli.DEFAULT_OUT != "results"


def test_two_predict_only_runs_produce_identical_reports_after_normalising(tmp_path: Path, target) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    assert _run_cli(tmp_path, a) == 0
    assert _run_cli(tmp_path, b) == 0
    ra = json.loads((a / "retest-all__rust-nextest.json").read_text(encoding="utf-8"))
    rb = json.loads((b / "retest-all__rust-nextest.json").read_text(encoding="utf-8"))
    assert _normalise(ra) == _normalise(rb)


def test_report_schema_carries_the_expected_keys(tmp_path: Path, target) -> None:
    out = tmp_path / "out"
    assert _run_cli(tmp_path, out) == 0
    report = json.loads((out / "retest-all__rust-nextest.json").read_text(encoding="utf-8"))
    assert report["schemaVersion"] == 2
    assert report["runStatus"] == "complete"
    assert report["qualification"]["parserQualified"] is True
    assert report["qualification"]["controlsRun"] == report["qualification"]["controlsPassed"] > 0
    assert report["inventory"]["identity"] == "canonical"
    assert report["ignoredTests"] == 1
    agg = report["aggregate"]
    assert agg["requestedCases"] == 1 and agg["executedCases"] == 1
    assert agg["safetyVerdict"] == "not-measured"
    assert report["cases"][0]["oracleStatus"] == "not-run"
    assert report["cases"][0]["apfdReason"] == "not-measured"


def test_cli_refuses_an_existing_report_without_force(tmp_path: Path, target) -> None:
    out = tmp_path / "out"
    assert _run_cli(tmp_path, out) == 0
    before = (out / "retest-all__rust-nextest.json").read_bytes()
    assert _run_cli(tmp_path, out) == 2
    assert (out / "retest-all__rust-nextest.json").read_bytes() == before
    assert _run_cli(tmp_path, out, ("--force",)) == 0


def test_non_ascii_test_id_round_trips_inventory_and_report(tmp_path: Path, target) -> None:
    inv_path = tmp_path / "inventory.json"
    targets_mod.write_inventory_file(inv_path, target.list_inventory("."))
    loaded = targets_mod.load_inventory_file(inv_path)
    assert "pr t::café" in loaded.tests
    assert loaded.identity == "canonical"

    out = tmp_path / "out"
    cases = tmp_path / "cases.json"
    # One non-mutation case: retest-all predicts the whole inventory, so the id reaches the report.
    cases.write_text(json.dumps([{"id": "c1", "file": "x.rs", "find": "x", "replace": "y"}]), encoding="utf-8")
    code = cli.main(["run", "--repo", str(tmp_path), "--target", "rust-nextest", "--tool", "retest-all",
                     "--cases", str(cases), "--out", str(out), "--tests-file", str(inv_path)])
    assert code == 0
    raw = (out / "retest-all__rust-nextest.json").read_text(encoding="utf-8")
    assert "pr t::café" in raw, "the report keeps the id as UTF-8, not an escape"
    report = json.loads(raw)
    assert "pr t::café" in report["cases"][0]["predicted"]
    again = targets_mod.load_inventory_file(inv_path)
    assert again.tests == loaded.tests


def test_v2_inventory_file__has_version_and_ignored_ids_and_is_sorted(tmp_path: Path, target) -> None:
    path = tmp_path / "inv.json"
    targets_mod.write_inventory_file(path, target.list_inventory("."))
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["schemaVersion"] == 2
    assert doc["nextest"] == "0.9.140"
    assert doc["ignoredIds"] == ["pr t::ignored"]
    assert doc["tests"] == sorted(doc["tests"])


def test_legacy_bare_inventory__predict_only_ok_and_refused_for_ground_truth(tmp_path: Path, target) -> None:
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps(["alpha_zero", "beta_zero"]), encoding="utf-8")
    loaded = targets_mod.load_inventory_file(legacy)
    assert loaded.identity == "legacy-bare"
    report = runner.run_benchmark(
        repo=str(tmp_path), target_name="rust-nextest", tool_name="retest-all", cases=[],
        ground_truth=False, timeout=60, tests_file=str(legacy),
    )
    assert report["inventory"]["identity"] == "legacy-bare"
    with pytest.raises(CaseError, match="Regenerate"):
        runner.run_benchmark(
            repo=str(tmp_path), target_name="rust-nextest", tool_name="retest-all", cases=[],
            ground_truth=True, timeout=60, tests_file=str(legacy),
        )


def test_inventory_file_refuses_duplicates_and_non_lists(tmp_path: Path) -> None:
    dup = tmp_path / "dup.json"
    dup.write_text(json.dumps(["a", "a"]), encoding="utf-8")
    with pytest.raises(nx.InventoryError):
        targets_mod.load_inventory_file(dup)
    junk = tmp_path / "junk.json"
    junk.write_text(json.dumps({"hello": 1}), encoding="utf-8")
    with pytest.raises(nx.InventoryError):
        targets_mod.load_inventory_file(junk)


def test_allow_unqualified_nextest__is_recorded_as_parser_unqualified(tmp_path: Path, monkeypatch) -> None:
    t = InventoryTarget(version="0.9.999")
    monkeypatch.setattr(targets_mod, "get", lambda name, **kw: t)
    report = runner.run_benchmark(
        repo=str(tmp_path), target_name="rust-nextest", tool_name="retest-all", cases=[],
        ground_truth=False, timeout=60, allow_unqualified_nextest=True,
    )
    assert report["qualification"]["nextest"] == "0.9.999"
    assert report["qualification"]["parserQualified"] is False


def test_unqualified_run_status_is_never_a_number(tmp_path: Path) -> None:
    out = nx.parse_run("", "", 100, qualified=False)
    assert out.status == "unqualified" and out.failing == frozenset()


def test_per_case_oracle_fields_are_camel_case_by_schema_contract(tmp_path: Path, target) -> None:
    """Schema 2 uses camelCase for case oracle fields."""
    out = tmp_path / "out"
    assert _run_cli(tmp_path, out) == 0
    case = json.loads((out / "retest-all__rust-nextest.json").read_text(encoding="utf-8"))["cases"][0]
    assert case["oracleStatus"] == "not-run"
    assert case["oracleReasons"] == []
    assert case["flaky"] == []
    assert case["measured"] is False


def test_ledgerful_adapter_name_is_stable() -> None:
    assert adapters_mod.get("retest-all").name == "retest-all"


def test_qualification_records_the_nextest_profile_and_repo_config(tmp_path: Path, target, monkeypatch) -> None:
    """A repo `.config/nextest.toml` (and NEXTEST_PROFILE) can narrow
    BOTH the inventory and the run through `default-filter`. That tier must be recorded,
    never implied."""
    monkeypatch.delenv("NEXTEST_PROFILE", raising=False)

    def report() -> dict:
        return runner.run_benchmark(repo=str(tmp_path), target_name="rust-nextest", tool_name="retest-all",
                                    cases=[], ground_truth=False, timeout=60)

    plain = report()["qualification"]
    assert plain["profile"] == "default"
    assert plain["profileConfigPresent"] is False
    assert plain["defaultFilterPresent"] is False

    (tmp_path / ".config").mkdir()
    (tmp_path / ".config" / "nextest.toml").write_text(
        '[profile.default]\ndefault-filter = "not (test(/__slow$/))"\n', encoding="utf-8")
    configured = report()["qualification"]
    assert configured["profileConfigPresent"] is True
    assert configured["defaultFilterPresent"] is True

    monkeypatch.setenv("NEXTEST_PROFILE", "slow")
    assert report()["qualification"]["profile"] == "slow"


def test_inventory_write_refuses_an_existing_file_without_force(tmp_path: Path, target) -> None:
    """`inventory --write` obeys the same guard as `run --out`."""
    path = tmp_path / "inv.json"
    path.write_text("keep-me", encoding="utf-8")
    argv = ["inventory", "--repo", str(tmp_path), "--target", "rust-nextest", "--write", str(path)]
    assert cli.main(argv) == 2
    assert path.read_text(encoding="utf-8") == "keep-me", "the existing file must be untouched"
    assert cli.main(argv + ["--force"]) == 0
    assert json.loads(path.read_text(encoding="utf-8"))["schemaVersion"] == 2


def test_inventory_write_refuses_a_nested_results_directory(tmp_path: Path, target) -> None:
    nested = tmp_path / "results" / "archive" / "2026"
    nested.mkdir(parents=True)
    path = nested / "inv.json"
    code = cli.main(["inventory", "--repo", str(tmp_path), "--target", "rust-nextest", "--write", str(path)])
    assert code == 2
    assert not path.exists()
