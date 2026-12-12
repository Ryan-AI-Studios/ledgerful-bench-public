"""Command line entry point.

    python -m bench inventory --repo PATH --target rust-nextest [--write FILE]
    python -m bench run --repo PATH --target rust-nextest --tool ledgerful \
                        --cases cases.json [--ground-truth] [--out output/]
    python -m bench selfcheck

Exit codes for `run`:
    0  ran; verdict `no-omissions-observed` (with denominators) or `not-measured`
    1  ran; verdict `unsafe` (an observed failure was not selected)
    2  could not run, or the run aborted (nothing/partial measured)
    3  ran; verdict `inconclusive` (an unmeasured case, a truncated run, ...)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import selfcheck
from . import targets as targets_mod
from .jsonio import loads_json, read_json
from .nextest import InventoryError
from .reproduce import reproduce
from .runner import CaseError, run_benchmark
from .validate import audit_bundle

EXIT_OK, EXIT_UNSAFE, EXIT_CANNOT_RUN, EXIT_INCONCLUSIVE = 0, 1, 2, 3
DEFAULT_OUT = "output"


def cmd_inventory(args) -> int:
    # The SAME guard as `run --out`: `--write` must not overwrite
    # a cached inventory or retained evidence without --force, and never inside a
    # `results/` directory. Checked before the (expensive) inventory walk.
    if args.write:
        refusal = _guard_overwrite(args, Path(args.write))
        if refusal:
            print(f"ERROR: {refusal}", file=sys.stderr)
            return EXIT_CANNOT_RUN
    target = targets_mod.get(args.target)
    if not getattr(target, "available", lambda _r: True)(args.repo):
        print(f"ERROR: target {args.target} unavailable in {args.repo}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    try:
        if hasattr(target, "list_inventory"):
            inv = target.list_inventory(args.repo)
            tests, ignored = list(inv.tests), list(inv.ignored)
            if args.write:
                targets_mod.write_inventory_file(args.write, inv)
                print(f"wrote {args.write}", file=sys.stderr)
        else:
            tests, ignored = target.list_tests(args.repo), []
    except InventoryError as exc:
        print(f"ERROR: inventory failed: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    print(json.dumps({"target": target.name, "count": len(tests), "ignored": len(ignored),
                      "tests": tests[:50]}, indent=2, ensure_ascii=False))
    print(f"\n{len(tests)} tests discovered", file=sys.stderr)
    return EXIT_OK


def _report_path(args, report: dict) -> Path:
    out_dir = Path(args.out)
    stem = f"{report['tool']}__{report['target']}"
    return out_dir / f"{stem}.json"


def _guard_overwrite(args, path: Path) -> str | None:
    """Never replace retained evidence: refuse unless --force.

    Any component of the resolved path named ``results`` is treated as the retained
    evidence directory, at ANY depth (`results/archive/2026/x.json` is not exempt).
    A checkout that itself lives under a directory named ``results`` therefore also
    needs ``--force``; that is the safe direction for a guard.
    """
    if args.force:
        return None
    resolved = path.resolve()
    if any(part.lower() == "results" for part in resolved.parts[:-1]):
        return f"refusing to write into a 'results' directory without --force: {resolved}"
    if resolved.exists():
        return f"refusing to overwrite an existing file without --force: {resolved}"
    return None


def _print_summary(report: dict) -> None:
    agg = report["aggregate"]
    print(f"\n=== {report['tool']} on {report['target']} ===")
    print(f"  run status         : {report['runStatus']}  ({agg['executedCases']}/{agg['requestedCases']} cases)")
    print(f"  cases              : {agg['cases']}  (scoped {agg['scopedCases']}, full {agg['fullCases']}, "
          f"refused {agg['refusedCases']}, error {agg['errorCases']}, skipped {agg['skippedCases']})")
    print(f"  scope rate         : {agg['scopeRate']:.1%}")
    print(f"  mean reduction     : {agg['meanReduction']:.1%}" if agg['meanReduction'] is not None else "  mean reduction     : n/a")
    print(f"  reduction (scoped) : {agg['meanReductionScopedOnly']:.1%}" if agg['meanReductionScopedOnly'] is not None else "  reduction (scoped) : n/a")
    if report["groundTruthMeasured"]:
        print(f"  measured cases     : {agg['measuredCases']} of {agg['cases']}  "
              f"(unmeasured: {agg['cases'] - agg['measuredCases']})")
        print(f"  fault-bearing      : {agg['faultBearingCases']}  benign: {agg['benignCases']}")
        print(f"  occurrences        : {agg['failureOccurrences']} failing, "
              f"{agg['detectedOccurrences']} detected, {agg['omittedOccurrences']} omitted "
              f"(repeats across cases; not independent samples)")
        print(f"  unique tests       : {agg['uniqueFailingTests']} failing, "
              f"{agg['uniqueTestsOmittedInAnyCase']} omitted in any case, "
              f"{agg['uniqueTestsDetectedInAnyCase']} detected in any case, "
              f"{agg['uniqueTestsNeverDetected']} never detected")
        print(f"  cases w/ omissions : {agg['casesWithOmissions']} of {agg['faultBearingCases']}")
        if agg["worstCaseRecall"] is not None:
            print(f"  worst-case recall  : {agg['worstCaseRecall']:.3f}   mean recall: {agg['meanRecall']:.3f}")
    else:
        print("  (ground truth not measured -- this run CANNOT speak to failure detection)")
    print(f"  VERDICT            : {agg['safetyVerdict']}")
    for reason in agg["safetyVerdictReasons"]:
        print(f"      - {reason}")
    if report.get("abortReason"):
        print(f"  ABORTED            : {report['abortReason']}")


def cmd_run(args) -> int:
    cases_path = Path(args.cases)
    try:
        cases = read_json(cases_path)
    except (OSError, ValueError) as exc:
        print(f"ERROR: cannot read cases file: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN
    if not isinstance(cases, list):
        print("ERROR: cases file must be a JSON array", file=sys.stderr)
        return EXIT_CANNOT_RUN
    requested = len(cases)
    if args.limit:
        cases = cases[: args.limit]

    # Resolve and guard the output path BEFORE spending any suite runs.
    probe_path = Path(args.out) / f"{args.tool}__{args.target}.json"
    refusal = _guard_overwrite(args, probe_path)
    if refusal:
        print(f"ERROR: {refusal}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    try:
        tool_kwargs = loads_json(args.tool_kwargs) if args.tool_kwargs else None
    except ValueError as exc:
        print(f"ERROR: cannot read tool arguments: {exc}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    try:
        report = run_benchmark(
            repo=args.repo,
            target_name=args.target,
            tool_name=args.tool,
            cases=cases,
            ground_truth=args.ground_truth,
            timeout=args.timeout,
            tool_kwargs=tool_kwargs,
            tests_file=args.tests_file or None,
            repair_control=args.repair_control,
            allow_unqualified_nextest=args.allow_unqualified_nextest,
            requested_cases=requested,
        )
    except CaseError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return EXIT_CANNOT_RUN

    out_path = _report_path(args, report)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",  # same bytes on every host: no CRLF from Windows text mode
    )
    _print_summary(report)
    print(f"\n  wrote {out_path}")

    if report["runStatus"] == "aborted":
        return EXIT_CANNOT_RUN
    verdict = report["aggregate"]["safetyVerdict"]
    if verdict == "unsafe":
        return EXIT_UNSAFE
    if verdict == "inconclusive":
        return EXIT_INCONCLUSIVE
    return EXIT_OK


def cmd_reproduce(args) -> int:
    return reproduce(Path(args.binary), force=args.force)


def cmd_validate(args) -> int:
    result = audit_bundle(Path(args.directory))
    if result.summary is not None:
        print(*result.summary, sep="\n")
    return result.exit_code


def cmd_selfcheck(_args) -> int:
    results = selfcheck.run_controls()
    for name, ok in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}")
    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} controls passed")
    return 0 if not failed else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bench", description="Impact-recall benchmark harness")
    sub = ap.add_subparsers(dest="cmd", required=True)

    inv = sub.add_parser("inventory", help="list the target suite's tests")
    inv.add_argument("--repo", required=True)
    inv.add_argument("--target", required=True)
    inv.add_argument("--write", default="", help="write a v2 inventory file usable with --tests-file")
    inv.add_argument("--force", action="store_true",
                     help="allow overwriting an existing inventory file or writing into a 'results' directory")
    inv.set_defaults(func=cmd_inventory)

    run = sub.add_parser("run", help="evaluate a tool's test selection")
    run.add_argument("--repo", required=True)
    run.add_argument("--target", required=True)
    run.add_argument("--tool", required=True)
    run.add_argument("--cases", required=True)
    run.add_argument("--ground-truth", action="store_true",
                     help="ALSO run the full suite per case (slow; required for recall)")
    run.add_argument("--repair-control", action="store_true",
                     help="re-run the suite after each revert and require it green (doubles cost)")
    run.add_argument("--allow-unqualified-nextest", action="store_true",
                     help="accept a nextest version outside the qualified set (report marks parserQualified=false)")
    run.add_argument("--timeout", type=int, default=3600)
    run.add_argument("--limit", type=int, default=0,
                     help="evaluate only the first N cases (the run is then 'limited' and inconclusive)")
    run.add_argument("--out", default=DEFAULT_OUT)
    run.add_argument("--force", action="store_true",
                     help="allow overwriting an existing report or writing into a 'results' directory")
    run.add_argument("--tool-kwargs", default="")
    run.add_argument("--tests-file", default="",
                     help="reuse a cached test inventory (v2 object; legacy lists are predict-only)")
    run.set_defaults(func=cmd_run)

    sc = sub.add_parser("selfcheck", help="run the embedded metric/parser controls")
    sc.set_defaults(func=cmd_selfcheck)

    rep = sub.add_parser("reproduce", help="reconstruct the diagnostic cohort into output/reproduction/")
    rep.add_argument("--binary", required=True, help="readable ledgerful binary; any path, no PATH search")
    rep.add_argument("--force", action="store_true", help="replace an existing bundle directory for this second")
    rep.set_defaults(func=cmd_reproduce)

    val = sub.add_parser("validate", help="audit a reproduction bundle without writing")
    val.add_argument("directory", help="bundle directory under output/reproduction/")
    val.set_defaults(func=cmd_validate)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
