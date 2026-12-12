"""The runner fails closed. Fake target and adapter (no cargo); temporary git
repositories only where the clean-tree and verified-revert rules need real git."""

from __future__ import annotations

import json
import subprocess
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
from bench.adapters import Prediction  # noqa: E402
from bench.nextest import RunOutcome  # noqa: E402
from bench.runner import (  # noqa: E402
    CaseError,
    RepositoryLeftModified,
    RepositoryNotClean,
    revert_mutation,
)

ALL = ["pr t::a", "pr t::b", "pr::it c"]
LIB = "src/lib.txt"


def complete(failing=()) -> RunOutcome:
    return RunOutcome("complete", 100 if failing else 0, failing=frozenset(failing))


class FakeTarget:
    """Returns scripted outcomes in order; the first call is the parent control."""

    name = "rust-nextest"

    def __init__(self, outcomes=()) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def available(self, repo: str) -> bool:
        return True

    def list_inventory(self, repo: str) -> nx.Inventory:
        return nx.make_inventory(ALL, (), "0.9.140")

    def run(self, repo, selection, timeout, expected=None) -> RunOutcome:
        self.calls += 1
        return self.outcomes.pop(0) if self.outcomes else complete()


class FakeAdapter:
    name = "fake-scoped"

    def predict(self, repo: str, all_tests) -> Prediction:
        return Prediction("scoped", tests=frozenset({"pr t::a"}), order=("pr t::a",))


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


def make_repo(tmp_path: Path, text: str = "value = x\n") -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "bench@test.invalid")
    git(repo, "config", "user.name", "bench-test")
    git(repo, "config", "core.autocrlf", "false")
    (repo / LIB).write_bytes(text.encode("utf-8"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    return repo


def mutation(name: str = "m1", find: str = "x", replace: str = "y", **extra) -> dict:
    return {"id": name, "kind": "mutation", "file": LIB, "find": find, "replace": replace, **extra}


@pytest.fixture
def fake(monkeypatch):
    """Install a scripted target and the fake adapter behind the real registry names."""
    holder = {}

    def install(outcomes=()):
        target = FakeTarget(outcomes)
        holder["target"] = target
        monkeypatch.setattr(targets_mod, "get", lambda name, **kw: target)
        monkeypatch.setattr(adapters_mod, "get", lambda name, **kw: FakeAdapter())
        return target

    return install


def run_gt(repo: Path, cases, **kw):
    return runner.run_benchmark(
        repo=str(repo), target_name="rust-nextest", tool_name="fake-scoped", cases=cases,
        ground_truth=True, timeout=60, **kw,
    )


# --- oracle status is consumed, never assumed green ------------------------------------

def test_oracle_exit_code_is_consumed__build_failure_is_not_zero_failures(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake([complete(), RunOutcome("infra-error", 101, reasons=("build-failed",))])
    report = run_gt(repo, [mutation()])
    case = report["cases"][0]
    assert case["oracleStatus"] == "infra-error"
    assert case["measured"] is False
    assert case["failing"] == []
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"


def test_parent_not_green__short_circuits_and_no_mutation_is_applied(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    before = (repo / LIB).read_bytes()
    target = fake([RunOutcome("complete", 100, failing=frozenset({"pr t::a"}))])
    report = run_gt(repo, [mutation()])
    assert (repo / LIB).read_bytes() == before
    assert target.calls == 1, "only the parent control runs; no case oracle"
    case = report["cases"][0]
    assert case["disposition"] == "skipped"
    assert set(case["unmeasuredReasons"]) == {"disposition-skipped", "parent-not-green"}
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"
    assert report["controls"]["parent"]["failing"] == ["pr t::a"]


def test_clean_tree_precondition__untracked_file_refuses_ground_truth(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    (repo / "generated.lock").write_text("stale", encoding="utf-8")
    fake()
    with pytest.raises(RepositoryNotClean, match="generated.lock"):
        run_gt(repo, [mutation()])


def test_failed_revert__run_aborts_keeps_partial_report_and_is_inconclusive(tmp_path, fake, monkeypatch) -> None:
    repo = make_repo(tmp_path)

    def boom(repo_, case):
        raise RepositoryLeftModified("git checkout failed for src/lib.txt", [LIB])

    monkeypatch.setattr(runner, "revert_mutation", boom)
    fake()
    report = run_gt(repo, [mutation("m1"), mutation("m2")])
    assert report["runStatus"] == "aborted"
    assert "git checkout failed" in report["abortReason"]
    assert len(report["cases"]) == 1, "the case that could not be reverted is kept; later cases never run"
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"


def test_limit__run_is_limited_and_inconclusive(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake()
    report = run_gt(repo, [mutation("m1")], requested_cases=2)
    assert report["runStatus"] == "limited"
    assert report["aggregate"]["requestedCases"] == 2
    assert report["aggregate"]["executedCases"] == 1
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"


def test_refused_case__makes_the_verdict_inconclusive_not_reassuring(tmp_path, fake, monkeypatch) -> None:
    class Refusing(FakeAdapter):
        def predict(self, repo, all_tests):
            return Prediction("refused", note="declined")

    repo = make_repo(tmp_path)
    fake()
    monkeypatch.setattr(adapters_mod, "get", lambda name, **kw: Refusing())
    report = run_gt(repo, [mutation("m1")])
    assert report["aggregate"]["refusedCases"] == 1
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"


# --- expectFailure ------------------------------------------------------------------

def test_expect_failure__bool_list_and_invalid_forms() -> None:
    assert runner.parse_expect_failure({}) is None
    assert runner.parse_expect_failure({"expectFailure": True}) is True
    assert runner.parse_expect_failure({"expectFailure": False}) is False
    assert runner.parse_expect_failure({"expectFailure": ["pr t::b", "pr t::a"]}) == ("pr t::a", "pr t::b")
    for bad in (["bare_name"], [], "yes", 1):
        with pytest.raises(CaseError):
            runner.parse_expect_failure({"id": "x", "expectFailure": bad})


def test_expect_failure__invalid_case_refuses_before_any_suite_run(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    target = fake()
    with pytest.raises(CaseError):
        run_gt(repo, [mutation(expectFailure=["bare"])])
    assert target.calls == 0


def test_expect_failure__mismatch_is_unmeasured(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake([complete(), complete()])
    report = run_gt(repo, [mutation(expectFailure=True)])
    assert report["cases"][0]["measured"] is False
    assert any(r.startswith("expectation-mismatch") for r in report["cases"][0]["unmeasuredReasons"])


# --- ground truth needs mutation cases and a qualified target ----------------------------

def test_ground_truth_refuses_non_mutation_cases(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake()
    with pytest.raises(CaseError, match="mutation"):
        run_gt(repo, [{"id": "plain", "file": LIB}])


def test_python_target_ground_truth_is_refused_as_unqualified(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(targets_mod.PythonTarget, "available", lambda self, repo: True)
    with pytest.raises(CaseError, match="not qualified"):
        runner.run_benchmark(
            repo=str(tmp_path), target_name="python-pytest", tool_name="retest-all",
            cases=[mutation()], ground_truth=True, timeout=60,
        )


def test_python_target_inventory_still_works_on_the_primary_host(tmp_path) -> None:
    """Keep pytest inventory working while ground truth is refused. `python3` on
    Windows is usually the Store alias stub (exit 9009), so the target must fall back
    to a real interpreter instead of hardcoding the name."""
    (tmp_path / "test_ok.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    target = targets_mod.PythonTarget()
    assert target.interpreter(), "no interpreter resolved"
    assert target.available(str(tmp_path)), f"interpreter {target.interpreter()!r} cannot run pytest"
    ids = target.list_tests(str(tmp_path))
    assert any(i.endswith("test_ok.py::test_ok") for i in ids), ids


# --- verified revert uses the whole-repository status ------------------------------

def test_clean_revert__leaves_the_repository_clean_and_the_file_restored(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    before = (repo / LIB).read_bytes()
    fake([complete(), complete()])
    report = run_gt(repo, [mutation()])
    assert (repo / LIB).read_bytes() == before
    assert runner.repo_status(str(repo)) == []
    assert report["runStatus"] == "complete"


def test_mutation_refuses_a_file_with_uncommitted_changes(tmp_path) -> None:
    repo = make_repo(tmp_path)
    (repo / LIB).write_text("value = x  # my work\n", encoding="utf-8")
    ok, note = runner.apply_mutation(str(repo), mutation())
    assert ok is False
    assert "REFUSED" in note


# --- the CLI maps outcomes to exit codes --------------------------------------------

def _cases_file(tmp_path: Path, cases) -> Path:
    p = tmp_path / "cases.json"
    p.write_text(json.dumps(cases), encoding="utf-8")
    return p


def test_cli_exit_2__aborted_run_writes_partial_report(tmp_path, fake, monkeypatch) -> None:
    repo = make_repo(tmp_path)
    fake()

    def stuck(repo_, case):
        raise RepositoryLeftModified("stuck", [LIB])

    monkeypatch.setattr(runner, "revert_mutation", stuck)
    out = tmp_path / "out"
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "fake-scoped",
                     "--cases", str(_cases_file(tmp_path, [mutation()])), "--ground-truth", "--out", str(out)])
    assert code == 2
    report = json.loads((out / "fake-scoped__rust-nextest.json").read_text(encoding="utf-8"))
    assert report["runStatus"] == "aborted"


def test_cli_exit_3__limited_run_is_inconclusive(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake()
    cases = _cases_file(tmp_path, [mutation("m1"), mutation("m2")])
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "fake-scoped",
                     "--cases", str(cases), "--ground-truth", "--out", str(tmp_path / "out"), "--limit", "1"])
    assert code == 3


def test_cli_exit_0__measured_fault_fully_selected_is_no_omissions_observed(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake([complete(), complete(["pr t::a"])])  # the case fails pr t::a; the adapter selects pr t::a
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "fake-scoped",
                     "--cases", str(_cases_file(tmp_path, [mutation()])), "--ground-truth",
                     "--out", str(tmp_path / "out")])
    assert code == 0
    report = json.loads((tmp_path / "out" / "fake-scoped__rust-nextest.json").read_text(encoding="utf-8"))
    assert report["aggregate"]["safetyVerdict"] == "no-omissions-observed"


def test_cli_exit_1__observed_failure_not_selected_is_unsafe(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake([complete(), complete(["pr t::b"])])  # the case fails pr t::b; the adapter selects only pr t::a
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "fake-scoped",
                     "--cases", str(_cases_file(tmp_path, [mutation()])), "--ground-truth",
                     "--out", str(tmp_path / "out")])
    assert code == 1
    report = json.loads((tmp_path / "out" / "fake-scoped__rust-nextest.json").read_text(encoding="utf-8"))
    assert report["aggregate"]["safetyVerdict"] == "unsafe"
    assert report["cases"][0]["omitted"] == ["pr t::b"]


def test_cli_refuses_to_overwrite_without_force(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake()
    args = ["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "fake-scoped",
            "--cases", str(_cases_file(tmp_path, [mutation()])), "--ground-truth", "--out", str(tmp_path / "o")]
    assert cli.main(args) in (0, 1, 3)
    fake()
    assert cli.main(args) == 2
    fake()
    assert cli.main(args + ["--force"]) in (0, 1, 3)


def test_cli_refuses_a_results_directory_without_force(tmp_path, fake) -> None:
    repo = make_repo(tmp_path)
    fake()
    results = tmp_path / "results"
    results.mkdir()
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "retest-all",
                     "--cases", str(_cases_file(tmp_path, [])), "--out", str(results)])
    assert code == 2
    assert not any(results.iterdir())


def test_cli_refuses_a_nested_results_directory_without_force(tmp_path, fake) -> None:
    """`results/archive/2026/` is still the retained-evidence tree."""
    repo = make_repo(tmp_path)
    fake()
    nested = tmp_path / "results" / "archive" / "2026"
    nested.mkdir(parents=True)
    code = cli.main(["run", "--repo", str(repo), "--target", "rust-nextest", "--tool", "retest-all",
                     "--cases", str(_cases_file(tmp_path, [])), "--out", str(nested)])
    assert code == 2
    assert not any(nested.iterdir())


def test_repair_control_not_green__that_case_is_unmeasured(tmp_path, fake) -> None:
    """After the revert, the suite must be green again; a red repair control makes the case
    inconclusive even when its own oracle completed."""
    repo = make_repo(tmp_path)
    fake([complete(), complete(), RunOutcome("complete", 100, failing=frozenset({"pr t::a"}))])
    report = runner.run_benchmark(
        repo=str(repo), target_name="rust-nextest", tool_name="fake-scoped", cases=[mutation()],
        ground_truth=True, timeout=60, repair_control=True,
    )
    case = report["cases"][0]
    assert case["oracleStatus"] == "complete"
    assert case["measured"] is False
    assert "repair-not-green" in case["unmeasuredReasons"]
    assert report["aggregate"]["safetyVerdict"] == "inconclusive"


LOCKFILE = """\
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "fixture_rust"
version = "0.1.0"
"""

MANIFEST = '[package]\nname="fixture_rust"\nversion="0.1.0"\nedition="2024"\n'
SHARED = {
    "id": "shared-manifest",
    "kind": "mutation",
    "file": "Cargo.toml",
    "find": 'version="0.1.0"',
    "replace": 'version="0.1.1"',
}


def _lock_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "bench@test.invalid")
    git(repo, "config", "user.name", "bench-test")
    git(repo, "config", "core.autocrlf", "false")
    (repo / "Cargo.toml").write_bytes(MANIFEST.encode("utf-8"))
    (repo / "Cargo.lock").write_bytes(LOCKFILE.encode("utf-8"))
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    return repo


def test_revert_restores_the_one_line_lockfile_version_mirror(tmp_path: Path) -> None:
    repo = _lock_repo(tmp_path)
    toml = (repo / "Cargo.toml").read_text(encoding="utf-8")
    (repo / "Cargo.toml").write_text(
        toml.replace('version="0.1.0"', 'version="0.1.1"', 1), encoding="utf-8", newline="\n"
    )
    lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
    (repo / "Cargo.lock").write_text(
        lock.replace('version = "0.1.0"', 'version = "0.1.1"', 1), encoding="utf-8", newline="\n"
    )
    revert_mutation(str(repo), SHARED)
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=repo, check=True, capture_output=True, text=True
    )
    assert status.stdout == ""
    assert 'version = "0.1.0"' in (repo / "Cargo.lock").read_text(encoding="utf-8")
    assert 'version="0.1.0"' in (repo / "Cargo.toml").read_text(encoding="utf-8")


def test_revert_rejects_an_extra_lockfile_line(tmp_path: Path) -> None:
    repo = _lock_repo(tmp_path)
    toml = (repo / "Cargo.toml").read_text(encoding="utf-8")
    (repo / "Cargo.toml").write_text(
        toml.replace('version="0.1.0"', 'version="0.1.1"', 1), encoding="utf-8", newline="\n"
    )
    lock = (repo / "Cargo.lock").read_text(encoding="utf-8")
    (repo / "Cargo.lock").write_text(
        lock.replace('version = "0.1.0"', 'version = "0.1.1"', 1) + 'checksum = "abc"\n',
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(RepositoryLeftModified):
        revert_mutation(str(repo), SHARED)
    assert (repo / "Cargo.lock").read_text(encoding="utf-8").endswith('checksum = "abc"\n')
