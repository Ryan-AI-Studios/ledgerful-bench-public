"""Nextest classification over recorded real transcripts, plus synthetic
corruptions that must never be read as "zero failures".

Fixtures live in tests/fixtures/nextest/<name>/{stdout,stderr,exit,argv.json,version.txt}
and were captured from cargo-nextest 0.9.140 by tests/capture_nextest_fixtures.py.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bench import nextest as nx  # noqa: E402

FIX = Path(__file__).parent / "fixtures" / "nextest"


def load(name: str) -> tuple[str, str, int]:
    d = FIX / name
    return (
        (d / "stdout").read_text(encoding="utf-8"),
        (d / "stderr").read_text(encoding="utf-8"),
        int((d / "exit").read_text(encoding="utf-8").strip()),
    )


def run_fixture(name: str, **kw) -> nx.RunOutcome:
    so, se, code = load(name)
    return nx.parse_run(so, se, code, **kw)


# --------------------------------------------------------------------------- #
# Recorded transcripts
# --------------------------------------------------------------------------- #


def test_stderr_only_failure_is_detected__all_output_on_stderr() -> None:
    so, se, code = load("one_fail")
    assert so.strip() == "", "nextest 0.9.140 writes status lines to stderr only"
    out = nx.parse_run(so, se, code)
    assert out.status == "complete"
    assert out.failing == frozenset({"pr t::bad_one", "pr::it it_bad"})


def test_same_test_name_in_two_binaries__two_distinct_ids() -> None:
    out = run_fixture("one_fail")
    assert {"pr t::ok_one", "pr::it ok_one"} <= out.passed
    assert len(out.passed | out.failing) == 8
    assert out.summary["testsRun"] == 8


def test_ignored_test__reported_as_skipped_never_an_outcome() -> None:
    out = run_fixture("one_fail")
    assert out.skipped == frozenset({"pr t::ignored_one"})
    assert "pr t::ignored_one" not in out.passed | out.failing


def test_retry_then_fail__terminal_trY_2_FAIL_counts_as_failure() -> None:
    out = run_fixture("retry_then_fail")
    assert out.status == "complete"
    assert out.failing == frozenset({"pr t::bad_one", "pr::it it_bad"})
    assert out.flaky == frozenset()


def test_retry_then_pass__is_flaky_not_failing() -> None:
    out = run_fixture("retry_pass_flaky")
    assert out.status == "complete"
    assert out.flaky == frozenset({"pr t::flaky_once"})
    assert out.failing == frozenset()
    assert out.summary["(flaky)"] == 1


@pytest.mark.parametrize("name", ["timeout_no_retry", "timeout_with_retry"])
def test_timeout_token__is_a_failing_terminal_status(name: str) -> None:
    """TIMEOUT (no retries) and TMT (retries) both fail; in-progress SLOW/TERMINATING
    and TRMNTG lines are ignored for outcomes."""
    out = run_fixture(name)
    assert out.status == "complete"
    assert out.failing == frozenset({"pr t::sleeps"})
    assert out.summary["timed out"] == 1


def test_in_progress_lines_are_not_terminal_outcomes() -> None:
    """The SLOW/TERMINATING lines in the timeout fixtures must not create a second result."""
    out = run_fixture("timeout_no_retry")
    assert "pr t::sleeps" in out.failing
    assert "pr t::sleeps" not in out.passed


def test_slow_pass__recap_slow_line_is_a_pass_and_the_summary_agrees() -> None:
    """A slow test that PASSED is reprinted in the recap as `SLOW [ <elapsed>]` (no `>`).

    Reading that form as an unknown token made every run containing a slow test
    `malformed` (found 2026-10-20 with a real 0.9.140 run: `2 passed (1 slow)`).
    """
    out = run_fixture("slow_pass")
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset()
    assert "pr t::sleeps" in out.passed
    assert out.summary["(slow)"] == 1


def test_slow_pass__a_summary_slow_clause_that_disagrees_with_the_recap_is_malformed() -> None:
    so, se, code = load("slow_pass")
    tampered = se.replace("8 passed (1 slow)", "8 passed (0 slow)")
    assert tampered != se
    out = nx.parse_run(so, tampered, code)
    assert out.status == "malformed"
    assert any(r.startswith("summary-slow-mismatch") for r in out.reasons)


def test_recap_only_skip__cannot_excuse_an_id_from_the_expected_set() -> None:
    """A skip removes an id from the expected set, so the live stream and the recap must
    name the SAME skipped ids; a recap-only SKIP must not hide a test the live stream
    never reported."""
    so, se, code = load("all_pass")
    ran = nx.parse_run(so, se, code)
    expected = sorted(ran.passed) + ["pr t::ignored_one"]
    head, tail = se.split("Summary", 1)
    assert "SKIP [         ] pr t::ignored_one" in head
    tampered = head.replace("        SKIP [         ] pr t::ignored_one\n", "", 1) + "Summary" + tail
    out = nx.parse_run(so, tampered, code, expected=expected)
    assert out.status == "malformed"
    assert any(r.startswith("live-recap-skip-mismatch") for r in out.reasons)


def test_summary_skipped_count_that_disagrees_with_the_skipped_ids__is_malformed() -> None:
    so, se, code = load("all_pass")
    tampered = se.replace("8 passed, 1 skipped", "8 passed, 0 skipped")
    assert tampered != se
    out = nx.parse_run(so, tampered, code)
    assert out.status == "malformed"
    assert any(r.startswith("summary-skipped-mismatch") for r in out.reasons)


def test_skip_lines_with_blank_elapsed__skipped_not_failed() -> None:
    out = run_fixture("all_pass")
    assert out.skipped == frozenset({"pr t::ignored_one"})
    assert out.status == "complete"


def test_abort_token__is_a_failure_not_malformed() -> None:
    """A test binary that aborts (exit 100, `ABORT [ 0.128s]`) is a FAILING test. Dropping
    that mapping would turn a real crash into `unrecognized-status` -> `malformed`."""
    out = run_fixture("abort")
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset({"pr t::aborts"})


def test_leak_token__is_a_passing_leaky_test() -> None:
    """`LEAK` plus the Summary clause `(1 leaky)` is a PASS with a recorded leak."""
    out = run_fixture("leak")
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset()
    assert out.leaky == frozenset({"pr t::leaks"})
    assert out.summary["(leaky)"] == 1


def test_leak_fail_token__is_a_failure_with_a_leaky_fail_summary_clause() -> None:
    """`LEAK-FAIL` plus `1 failed (1 due to being leaky)` is a failure, and the
    parenthetical clause is `leaky_fail`, not `leaky` (an easy adjacent-regex breakage)."""
    out = run_fixture("leak_fail")
    assert out.status == "complete", out.reasons
    assert out.failing == frozenset({"pr t::leaks"})
    assert out.summary["(leaky_fail)"] == 1


def test_build_failure__infra_error_build_failed() -> None:
    out = run_fixture("compile_error")
    assert out.status == "infra-error"
    assert "build-failed" in out.reasons


def test_empty_selection__infra_error_no_tests_to_run() -> None:
    out = run_fixture("empty_selection")
    assert out.status == "infra-error"
    assert "no-tests-to-run" in out.reasons


def test_config_error_exit_95__infra_error_not_zero_failures() -> None:
    """Exit 95 is the config-parse error the setup fixture actually produced. A real
    setup-script failure (exit 102) could not be produced on this host (gap row)."""
    out = run_fixture("setup_failure")
    assert out.status == "infra-error"
    assert out.failing == frozenset()


def test_pinned_argv_matches_the_captured_argv__no_user_config_can_leak_in() -> None:
    captured = json.loads((FIX / "all_pass" / "argv.json").read_text(encoding="utf-8"))
    assert nx.run_argv() == captured
    assert "--user-config-file" in captured and captured[captured.index("--user-config-file") + 1] == "none"


def test_user_status_level_fail_is_malformed_unpinned_and_fixed_when_pinned() -> None:
    """A profile/user config with status-level=fail removes PASS lines: un-pinned output
    is detected as malformed (recap disagrees with the live stream); the pinned run is
    complete with the real failing set."""
    assert run_fixture("profile_levels_unpinned").status == "malformed"
    pinned = run_fixture("profile_levels_pinned")
    assert pinned.status == "complete"
    assert pinned.failing == frozenset({"pr t::bad_one", "pr::it it_bad"})


def test_unpinned_default_levels_are_malformed() -> None:
    out = run_fixture("unpinned_default_levels")
    assert out.status == "malformed"
    assert any(r.startswith("summary-count-mismatch") for r in out.reasons)


# --------------------------------------------------------------------------- #
# Synthetic corruptions: each must NEVER read as zero failures
# --------------------------------------------------------------------------- #


def _corrupt(name: str, old: str, new: str, count: int = 1) -> tuple[str, str, int]:
    so, se, code = load(name)
    assert se.count(old) >= count, f"anchor {old!r} not in fixture {name}"
    return so, se.replace(old, new, count), code


def test_unknown_status_token__malformed() -> None:
    so, se, code = load("all_pass")
    out = nx.parse_run(so, se.replace("PASS [", "WEIRD [", 1), code)
    assert out.status == "malformed"
    assert "unrecognized-status:WEIRD" in out.reasons


def test_exit_0_with_a_failing_id__malformed() -> None:
    so, se, _ = load("one_fail")
    out = nx.parse_run(so, se, 0)
    assert out.status == "malformed"
    assert "exit-0-with-failing-ids" in out.reasons


def test_exit_100_without_a_failing_id__malformed() -> None:
    so, se, _ = load("all_pass")
    out = nx.parse_run(so, se, 100)
    assert out.status == "malformed"
    assert "exit-100-without-failing-ids" in out.reasons


def test_recap_disagrees_with_live_stream__malformed() -> None:
    """The recap after Summary is authoritative; a recap that calls a live FAIL a PASS is a
    contradiction, never a pass. Only the recap section is corrupted here."""
    so, se, code = load("one_fail")
    head, tail = se.split("Summary", 1)
    corrupted = head + "Summary" + tail.replace("FAIL [   0.046s] pr t::bad_one", "PASS [   0.046s] pr t::bad_one", 1)
    out = nx.parse_run(so, corrupted, code)
    assert out.status == "malformed"
    assert "live-recap-class-mismatch" in out.reasons


def test_summary_count_disagrees_with_ids__malformed() -> None:
    so, se, code = _corrupt("one_fail", "8 tests run:", "9 tests run:")
    out = nx.parse_run(so, se, code)
    assert out.status == "malformed"
    assert any(r.startswith("summary-count-mismatch") for r in out.reasons)


def test_no_summary_line__incomplete() -> None:
    so, se, code = load("one_fail")
    truncated = se.split("Summary", 1)[0]
    out = nx.parse_run(so, truncated, code)
    assert out.status == "incomplete"
    assert out.reasons == ("no-summary-line",)


def test_expected_id_missing__incomplete_not_passed() -> None:
    so, se, code = load("all_pass")
    ran = nx.parse_run(so, se, code)
    expected = sorted(ran.passed | ran.failing) + ["pr t::never_ran"]
    out = nx.parse_run(so, se, code, expected=expected)
    assert out.status == "incomplete"
    assert out.reasons == ("missing-ids(1)",)


def test_expected_id_that_is_skipped__is_not_missing() -> None:
    """Terminal IDs equal expected MINUS skippedIds. A skipped test ran nothing, so
    it cannot be a missing id."""
    so, se, code = load("all_pass")
    ran = nx.parse_run(so, se, code)
    assert "pr t::ignored_one" in ran.skipped
    out = nx.parse_run(so, se, code, expected=sorted(ran.passed) + ["pr t::ignored_one"])
    assert out.status == "complete", out.reasons
    assert "pr t::ignored_one" not in out.passed | out.failing


def test_unexpected_id__malformed() -> None:
    so, se, code = load("all_pass")
    out = nx.parse_run(so, se, code, expected=["pr t::ok_one"])
    assert out.status == "malformed"
    assert any(r.startswith("unexpected-ids") for r in out.reasons)


def test_ansi_escapes_are_stripped_before_matching() -> None:
    so, se, code = load("one_fail")
    coloured = se.replace("FAIL [", "\x1b[31mFAIL\x1b[0m [")
    assert nx.parse_run(so, coloured, code).failing == nx.parse_run(so, se, code).failing


def test_harness_timeout__status_timeout_not_zero_failures() -> None:
    out = nx.parse_run("", "", None, timed_out=True)
    assert out.status == "timeout"
    assert out.failing == frozenset()


def test_unqualified_version__unqualified_status() -> None:
    so, se, code = load("all_pass")
    assert nx.parse_run(so, se, code, qualified=False).status == "unqualified"


# --------------------------------------------------------------------------- #
# Version and identity
# --------------------------------------------------------------------------- #


def test_version_is_parsed_from_the_captured_version_text() -> None:
    text = (FIX / "one_fail" / "version.txt").read_text(encoding="utf-8")
    assert nx.parse_version(text) == "0.9.140"
    assert nx.is_qualified_version("0.9.140")
    assert not nx.is_qualified_version("0.9.141")
    assert nx.parse_version("no version here") is None


def test_canonical_id_round_trips_and_rejects_bare_names() -> None:
    cid = nx.canonical_id("pr::it", "ok_one")
    assert nx.split_id(cid) == ("pr::it", "ok_one")
    assert nx.is_canonical(cid)
    assert not nx.is_canonical("ok_one")


def test_filterset_is_factored_by_binary_and_escaped() -> None:
    expr = nx.build_filterset(["pr t::a", "pr::it b", "pr t::c"])
    # The test NAME is the part after the binary id, so "pr t::a" matches "t::a".
    assert expr == "(binary_id(=pr) & (test(=t::a) | test(=t::c))) | (binary_id(=pr::it) & (test(=b)))"


def test_filterset_refuses_a_bare_name() -> None:
    with pytest.raises(ValueError):
        nx.build_filterset(["bare_name"])


def test_oversized_selection__selection_too_large() -> None:
    many = [f"pr t::test_{i:06d}_{'x' * 40}" for i in range(2000)]
    with pytest.raises(nx.SelectionTooLarge):
        nx.build_filterset(many)


# --------------------------------------------------------------------------- #
# Inventory
# --------------------------------------------------------------------------- #


def _list_doc() -> str:
    return json.dumps({
        "test-count": 6,
        "rust-suites": {
            "pr": {"testcases": {
                "t::ok": {"kind": "test", "ignored": False, "filter-match": {"status": "matches"}},
                "t::ign": {"kind": "test", "ignored": True, "filter-match": {"status": "matches"}},
                "t::filtered": {"kind": "test", "ignored": False,
                                "filter-match": {"status": "mismatch", "reason": "expression"}},
                "t::bench": {"kind": "bench", "ignored": False, "filter-match": {"status": "matches"}},
            }},
            "pr::it": {"testcases": {
                "t::ok": {"kind": "test", "ignored": False, "filter-match": {"status": "matches"}},
            }},
        },
    })


def test_inventory_excludes_ignored_filtered_and_non_tests() -> None:
    inv = nx.parse_list_json(_list_doc(), 0, "0.9.140")
    assert inv.tests == ("pr t::ok", "pr::it t::ok")
    assert inv.ignored == ("pr t::ign",)


def test_inventory_size_is_the_runnable_count_not_test_count() -> None:
    inv = nx.parse_list_json(_list_doc(), 0, "0.9.140")
    assert len(inv.tests) == 2
    assert json.loads(_list_doc())["test-count"] == 6


def test_same_name_in_two_binaries_is_two_inventory_entries() -> None:
    inv = nx.parse_list_json(_list_doc(), 0, "0.9.140")
    assert "pr t::ok" in inv.tests and "pr::it t::ok" in inv.tests


def test_inventory_refuses_a_failed_list() -> None:
    with pytest.raises(nx.InventoryError):
        nx.parse_list_json(_list_doc(), 1)


def test_inventory_refuses_unparseable_json() -> None:
    with pytest.raises(nx.InventoryError):
        nx.parse_list_json("{not json", 0)


def test_inventory_refuses_an_empty_suite() -> None:
    with pytest.raises(nx.InventoryError):
        nx.parse_list_json(json.dumps({"rust-suites": {}}), 0)


def test_inventory_refuses_duplicate_canonical_ids() -> None:
    with pytest.raises(nx.InventoryError):
        nx.make_inventory(["pr t::a", "pr t::a"])


def test_inventory_refuses_a_testcase_without_a_filter_match_status() -> None:
    """The reader requires an explicit status; guessing "runnable" would admit a test the
    reader never established."""
    doc = json.dumps({"rust-suites": {"pr": {"testcases": {"t::ok": {"kind": "test", "ignored": False}}}}})
    with pytest.raises(nx.InventoryError):
        nx.parse_list_json(doc, 0)


def test_inventory_refuses_an_unknown_filter_match_status() -> None:
    doc = json.dumps({"rust-suites": {"pr": {"testcases": {
        "t::ok": {"kind": "test", "ignored": False, "filter-match": {"status": "maybe"}}}}}})
    with pytest.raises(nx.InventoryError):
        nx.parse_list_json(doc, 0)


def test_recorded_list_fixture_yields_eight_runnable_and_one_ignored() -> None:
    so, _, code = load("list_json")
    inv = nx.parse_list_json(so, code, "0.9.140")
    assert len(inv.tests) == 8
    assert inv.ignored == ("pr t::ignored_one",)
    assert "pr t::ignored_one" not in inv.tests


# --------------------------------------------------------------------------- #
# Canonical identity through a filtered selection
# --------------------------------------------------------------------------- #


def test_filtered_selection__canonical_identity_is_compared_not_bare_names() -> None:
    """The older pilot fixtures use bare names. This capture tests canonical identity with

        -E "binary_id(=pr::it) & (test(=ok_one) | test(=it_bad))"

    so exactly those two canonical ids may run, and `expected` must be compared as
    canonical ids - a bare name and the sibling binary's `ok_one` are different ids.
    """
    out = run_fixture("filtered_selection")

    assert out.status == "complete", out.reasons
    assert out.failing == frozenset()
    assert out.passed == frozenset({"pr::it ok_one", "pr::it it_bad"})
    assert out.skipped == frozenset()

    # The canonical expectation is accepted...
    accepted = run_fixture(
        "filtered_selection", expected=["pr::it ok_one", "pr::it it_bad"]
    )
    assert accepted.status == "complete", accepted.reasons

    # ...the same bare suffix under a different binary is a different id...
    wrong_binary = run_fixture(
        "filtered_selection", expected=["pr ok_one", "pr::it it_bad"]
    )
    assert wrong_binary.status == "malformed"
    assert any(r.startswith("unexpected-ids(") for r in wrong_binary.reasons), (
        wrong_binary.reasons
    )
    assert any(r.startswith("missing-ids(") for r in wrong_binary.reasons), (
        wrong_binary.reasons
    )

    # ...and a bare name is not a canonical id at all.
    bare = run_fixture("filtered_selection", expected=["ok_one", "it_bad"])
    assert bare.status == "malformed", bare.reasons


def _parse_single_binary(expression: str) -> tuple[str, frozenset[str]]:
    """Parse `binary_id(=B) & (test(=T1) | test(=T2))`, allowing one outer paren pair.

    Structural rather than substring: `&` vs `|`, missing inner parentheses, and a
    dropped `binary_id` must all fail rather than pass.
    """
    text = expression.strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    match = re.fullmatch(
        r"binary_id\(=([^()]+)\)\s*&\s*\((test\(=[^()]+\)(?:\s*\|\s*test\(=[^()]+\))*)\)",
        text,
    )
    assert match, f"expected a single-binary conjunction, got {expression!r}"
    return (
        match.group(1),
        frozenset(part.strip() for part in match.group(2).split("|")),
    )


def test_build_filterset__agrees_with_the_captured_filtered_selection_expression() -> None:
    """Compare the generated expression with the recorded filter.
    It cannot be exact string equality - `build_filterset` sorts the matchers and
    parenthesises per binary while the capture was typed by hand - so both sides are
    parsed and compared structurally."""
    argv = json.loads((FIX / "filtered_selection" / "argv.json").read_text(encoding="utf-8"))
    recorded = argv[argv.index("-E") + 1]
    built = nx.build_filterset(["pr::it ok_one", "pr::it it_bad"])

    assert _parse_single_binary(built) == _parse_single_binary(recorded) == (
        "pr::it",
        frozenset({"test(=ok_one)", "test(=it_bad)"}),
    )
    # The filterset requires canonical IDs with both binary and test names.
    with pytest.raises(ValueError):
        nx.build_filterset(["ok_one"])


def test_list_json_filtered__filter_match_keeps_only_the_canonical_id() -> None:
    """The recorded filter matches one canonical ID and excludes the sibling binary's
    test with the same suffix."""
    stdout, _, exit_code = load("list_json_filtered")

    inventory = nx.parse_list_json(stdout, exit_code)

    assert inventory.tests == ("pr::it ok_one",)
    assert inventory.ignored == ("pr t::ignored_one",)
