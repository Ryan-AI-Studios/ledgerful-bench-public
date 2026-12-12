"""Read-only audit of a reproduction bundle.

Exit 1 is the product result ``unsafe`` after every integrity check has passed.
Exit 4 is integrity. A corrupt bundle does not exit 1. This module does not
write ``validation.json`` or rewrite ``artifact-sha256.json``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from .corpus import PIN_PATH, load_pin
from .evidence import _replace_prefixes, env_name_is_sensitive, is_evidence_path, manifest_rows
from .jsonio import read_json
from .metrics import CaseResult, aggregate
from .nextest import is_canonical, split_id

REPORT_REL = "reports/ledgerful__rust-nextest.json"
MANIFEST_NAME = "artifact-sha256.json"
ALLOWED_OUTCOMES = frozenset({"reproduced-counterexample", "repaired-outcome", "not-compared"})
CLAIM_LIMIT = "diagnostic-pilot"

COMPARE_KEYS = (
    "safetyVerdict",
    "failureOccurrences",
    "detectedOccurrences",
    "omittedOccurrences",
    "observedFailureRecall",
    "faultBearingCases",
    "casesWithOmissions",
    "casesWithoutOmissions",
    "uniqueFailingTests",
    "uniqueTestsOmittedInAnyCase",
    "uniqueTestsDetectedInAnyCase",
    "uniqueTestsNeverDetected",
    "benignCases",
    "measuredCases",
    "scopedCases",
    "fullCases",
    "refusedCases",
    "errorCases",
    "skippedCases",
    "scopeRate",
    "meanReduction",
)

_CREDENTIAL = re.compile(r"sk-[A-Za-z0-9]|ghp_|github_pat_")
_FAST_KEYS = ("exit", "oracleExit", "repairExit", "false_green", "qualified", "failureTokens")


@dataclass(frozen=True)
class BundleAudit:
    exit_code: int
    summary: tuple[str, str, str] | None = None


def _diagnostic(reason: str, exit_code: int = 4) -> BundleAudit:
    print(f"validate: {reason}", file=sys.stderr)
    return BundleAudit(exit_code)


def _hex_digest(value, length: int) -> str | None:
    if isinstance(value, str) and len(value) == length and re.fullmatch("[0-9a-f]+", value):
        return value
    return None


def _historical_comparison(
    observed: dict, candidate_digest: str | None, historical_digest: str | None,
    recorded_match: bool | None,
) -> str:
    outcome = observed["outcomeClass"]
    if outcome == "reproduced-counterexample":
        return "historical counterexample reproduced"
    if outcome == "not-compared":
        return "historical comparison unavailable"

    unavailable = "historical comparison details unavailable"
    differences = observed.get("oracleDifferences")
    if not isinstance(differences, list) or not differences:
        return unavailable
    if not all(isinstance(key, str) and key.strip() for key in differences):
        return unavailable

    if candidate_digest is None or historical_digest is None or recorded_match is None:
        return unavailable
    if recorded_match != (candidate_digest == historical_digest):
        return unavailable
    if differences == ["binarySha256Matched"] and not recorded_match:
        return "recorded hash-only marker (comparison not re-verified)"
    if "binarySha256Matched" not in differences:
        return "recorded oracle differences (comparison not re-verified)"
    return unavailable


def _historical_engine(observed: dict, pin: dict) -> tuple[str, str, str]:
    package = observed.get("enginePackage")
    source = _hex_digest(observed.get("engineSource"), 40)
    schema = observed.get("engineSchemaVersion")
    if (
        isinstance(package, str)
        and re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+(?:[-+][A-Za-z0-9.-]+)*", package)
        and source is not None
        and type(schema) is int and schema > 0
        and package == pin.get("enginePackage")
        and source == pin.get("engineSource")
        and type(pin.get("engineSchemaVersion")) is int
        and schema == pin["engineSchemaVersion"]
    ):
        return package, source, str(schema)
    return ("unavailable",) * 3


def _product_summary(recomputed: dict, observed: dict, pin: dict) -> tuple[str, str, str]:
    candidate = _hex_digest(observed.get("binarySha256"), 64)
    historical = _hex_digest(pin.get("binarySha256"), 64)
    match = observed.get("binarySha256Matched")
    if not isinstance(match, bool):
        match = None
    comparison = _historical_comparison(observed, candidate, historical, match)
    package, source, schema = _historical_engine(observed, pin) if historical else ("unavailable",) * 3
    return (
        f"safetyVerdict={recomputed['safetyVerdict']} "
        f"detectedOccurrences={recomputed['detectedOccurrences']} "
        f"failureOccurrences={recomputed['failureOccurrences']} "
        f"omittedOccurrences={recomputed['omittedOccurrences']} "
        f"claimLimit={CLAIM_LIMIT}",
        f"historicalComparison={comparison}",
        f"candidateBinarySha256={candidate or 'unavailable'} "
        f"historicalBinarySha256={historical or 'unavailable'} "
        f"recordedMatchesHistoricalPin={str(match).lower() if match is not None else 'unavailable'} "
        f"historicalEnginePackage={package} historicalEngineSource={source} "
        f"historicalEngineSchemaVersion={schema}",
    )


def _read_json(path: Path):
    return read_json(path)


def _norm(value):
    return json.loads(json.dumps(value))


def _case_result(case: dict) -> CaseResult:
    reasons = list(case.get("unmeasuredReasons") or [])
    disposition = case.get("disposition") or ""
    oracle_status = case.get("oracleStatus") or ""
    oracle_reasons = tuple(case.get("oracleReasons") or [])
    explained = set()
    if disposition not in ("scoped", "full"):
        explained.add(f"disposition-{disposition}")
    if oracle_status != "complete":
        explained.add(f"oracle-{oracle_status}")
        explained.update(f"oracle:{item}" for item in oracle_reasons)
    control = ""
    extras = [item for item in reasons if item not in explained and not str(item).startswith("expectation-mismatch")]
    if extras:
        control = str(extras[0])
    failing = list(case.get("failing") or [])
    expect = None
    if any(str(item).startswith("expectation-mismatch") for item in reasons) and not explained and not control:
        expect = False if failing else True
    return CaseResult(
        case_id=str(case.get("caseId") or ""),
        all_tests=int(case.get("allTests") or 0),
        failing=frozenset(failing),
        predicted=frozenset(case.get("predicted") or []),
        disposition=disposition or "scoped",
        oracle_status=oracle_status or "not-run",
        oracle_reasons=oracle_reasons,
        flaky=frozenset(case.get("flaky") or []),
        schedule_kind=str(case.get("scheduleKind") or ""),
        duration_secs=case.get("durationSecs"),
        note=str(case.get("note") or ""),
        expect_failure=expect,
        control_failure=control,
    )


def _tokens(case: dict) -> list[str]:
    names = []
    for test_id in case.get("omitted") or []:
        _binary, name = split_id(str(test_id))
        names.append(name)
    return sorted(names)


def oracle_differences(report: dict, document: dict | None, template: dict | None,
                       full_exit: int | None, pin: dict) -> list[str]:
    """Product fields that disagree with the corpus pin. Empty means they match."""
    diffs: list[str] = []
    expected = pin.get("omissions", {})
    pin_aggregate = pin.get("aggregate", {})
    fast_pin = pin.get("fast", {})
    if (not isinstance(expected, dict) or not isinstance(pin_aggregate, dict)
            or not isinstance(fast_pin, dict)
            or any(not isinstance(value, list) or not all(isinstance(item, str) for item in value)
                   for value in expected.values())
            or any(not isinstance(fast_pin.get(label, {}), dict) for label in ("document", "template"))):
        raise ValueError("pin.json has invalid oracle shape")
    if not isinstance(report.get("aggregate"), dict):
        raise ValueError("report aggregate is not an object")
    by_id = {case.get("caseId"): case for case in report.get("cases") or []}
    for case_id in sorted(expected):
        case = by_id.get(case_id)
        if case is None:
            diffs.append(f"omitted:{case_id}:missing")
            continue
        got = _tokens(case)
        want = sorted(expected[case_id])
        if got != want:
            diffs.append(f"omitted:{case_id}")
    aggregate_doc = report.get("aggregate") or {}
    for key, want in sorted(pin_aggregate.items()):
        if _norm(aggregate_doc.get(key)) != _norm(want):
            diffs.append(f"aggregate:{key}")
    for label, payload in (("document", document), ("template", template)):
        want = fast_pin.get(label) or {}
        if payload is None:
            diffs.append(f"fast:{label}:missing")
            continue
        for key in _FAST_KEYS:
            got = payload.get(key)
            if key == "failureTokens":
                got = sorted(got or [])
                expect = sorted(want.get(key) or [])
            else:
                expect = want.get(key)
            if _norm(got) != _norm(expect):
                diffs.append(f"fast:{label}:{key}")
    if full_exit is None:
        diffs.append("fullDocumentExit:missing")
    elif full_exit != pin.get("fullDocumentExit"):
        diffs.append("fullDocumentExit")
    return diffs


def _host_needles() -> list[str]:
    needles: list[str] = []
    for name in ("USERPROFILE", "HOME", "RUSTUP_HOME", "CARGO_HOME"):
        value = os.environ.get(name) or ""
        if len(value) >= 3:
            needles.append(value)
            needles.append(value.replace("\\", "/"))
    for home_name in ("USERPROFILE", "HOME"):
        home = os.environ.get(home_name) or ""
        if len(home) < 3:
            continue
        for suffix in ("\\.rustup", "/.rustup"):
            needles.append(home.rstrip("\\/") + suffix)
    unique: list[str] = []
    seen: set[str] = set()
    for needle in needles:
        if needle and needle not in seen:
            seen.add(needle)
            unique.append(needle)
    return unique


def _sensitive_values() -> list[str]:
    found: set[str] = set()
    for name, value in os.environ.items():
        if env_name_is_sensitive(name) and len(value) >= 8:
            found.add(value)
    return sorted(found)


def _scan_secrets(bundle: Path) -> str | None:
    needles = _host_needles()
    secrets = _sensitive_values()
    current_root = str(bundle.resolve())
    for path in sorted(p for p in bundle.rglob("*") if p.is_file()):
        relative = path.relative_to(bundle).as_posix()
        if not is_evidence_path(relative):
            continue
        text = path.read_bytes().decode("utf-8", errors="replace")
        # Only the bundle's current location is knowable after transfer.
        # Decode JSON backslash escaping as well as the plain-text form.
        if len(current_root) >= 3 and any(
            _replace_prefixes(candidate, [(current_root, "<BUNDLE>")]) != candidate
            for candidate in (text, text.replace("\\\\", "\\"))
        ):
            return f"current bundle path remains in {relative}"
        if _CREDENTIAL.search(text):
            return f"credential pattern remains in {relative}"
        for value in secrets:
            if value in text:
                return f"sensitive environment value remains in {relative}"
        for needle in needles:
            if needle in text:
                return f"operator home or rustup home remains in {relative}"
    return None


def _manifest_disagrees(bundle: Path) -> str | None:
    manifest_path = bundle / MANIFEST_NAME
    if not manifest_path.is_file():
        return "artifact-sha256.json is missing"
    try:
        stored = _read_json(manifest_path)
    except (OSError, ValueError) as exc:
        return f"artifact-sha256.json cannot be read: {exc}"
    rows = stored.get("files") if isinstance(stored, dict) else None
    if not isinstance(rows, list):
        return "artifact-sha256.json has no files list"
    if rows != manifest_rows(bundle):
        return "artifact-sha256.json disagrees with the bundle files"
    return None


def _safe_bundle_path(bundle: Path, value: object, required_root: str) -> Path:
    """Accept only relative evidence paths with no redirected components."""
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("invalid receipt path")
    path = PurePosixPath(value)
    if (path.is_absolute() or PureWindowsPath(value).is_absolute()
            or PureWindowsPath(value).drive or any(":" in part for part in path.parts)
            or any(part.endswith((".", " ")) or bool(re.fullmatch(
                r"(?i)(?:con|prn|aux|nul|conin\$|conout\$|com[1-9ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¹ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â²ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³]|lpt[1-9ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â¹ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â²ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â³])(?:\..*)?", part))
                   for part in path.parts)
            or ".." in path.parts
            or not path.parts or path.parts[0] != required_root):
        raise ValueError("receipt path escapes its evidence directory")
    root = bundle.resolve(strict=True)
    current = root
    for part in path.parts:
        current = current / part
        try:
            stat = current.lstat()
        except FileNotFoundError:
            continue
        if current.is_symlink() or getattr(stat, "st_file_attributes", 0) & 0x400:
            raise ValueError("receipt path contains a symlink or junction")
    if not current.resolve().is_relative_to(root):
        raise ValueError("receipt path escapes bundle")
    return current


def _claimed_fast_missing(bundle: Path, observed: dict) -> str | None:
    fast = observed.get("fast")
    if fast is None:
        return None
    if not isinstance(fast, dict):
        return "fast claims are not an object"
    for name in sorted(fast):
        rel = fast[name]
        if not isinstance(rel, str):
            return f"fast claim {name} is not a path"
        try:
            path = _safe_bundle_path(bundle, rel, "fast")
        except (OSError, ValueError):
            return "invalid fast receipt path"
        if not path.is_file():
            return f"fast receipt {rel} is missing"
        try:
            payload = _read_json(path)
        except (OSError, ValueError):
            return f"fast receipt {rel} cannot be read"
        if not isinstance(payload, dict) or not isinstance(payload.get("receipts", []), list):
            return "fast receipt has invalid receipts"
        for receipt in payload.get("receipts") or []:
            try:
                receipt_path = _safe_bundle_path(bundle, receipt, "commands")
            except (OSError, ValueError):
                return "invalid fast receipt directory"
            if not receipt_path.is_dir():
                return f"fast receipt directory {receipt} is missing"
            files = [item for item in receipt_path.rglob("*") if item.is_file()]
            if not files:
                return f"fast receipt directory {receipt} is empty"
            listed = {row["path"] for row in manifest_rows(bundle)}
            for item in files:
                try:
                    relative = item.relative_to(bundle.resolve(strict=True)).as_posix()
                    _safe_bundle_path(bundle, relative, "commands")
                except (OSError, ValueError):
                    return "invalid fast receipt file"
                if relative not in listed:
                    return f"fast receipt {relative} is not in the manifest"
    return None


def validate_bundle(bundle: Path) -> int:
    """Audit ``bundle`` without writing and return its established exit code."""
    return audit_bundle(bundle).exit_code


def audit_bundle(bundle: Path) -> BundleAudit:
    """Return the audit exit code and a summary only for validated product results."""
    bundle = Path(bundle)
    try:
        stat = bundle.lstat()
        if bundle.is_symlink() or getattr(stat, "st_file_attributes", 0) & 0x400:
            return _diagnostic("bundle root is a symlink or junction")
        if not bundle.is_dir():
            return _diagnostic("bundle cannot be read", 2)
    except OSError:
        return _diagnostic("bundle cannot be read", 2)
    try:
        pending = [bundle / name for name in
                   ("pin-observed.json", "artifact-sha256.json", "reports", "fast", "commands")]
        while pending:
            item = pending.pop()
            try:
                stat = item.lstat()
            except FileNotFoundError:
                continue
            if item.is_symlink() or getattr(stat, "st_file_attributes", 0) & 0x400:
                return _diagnostic("evidence contains a symlink or junction")
            if item.is_dir():
                pending.extend(item.iterdir())
    except OSError:
        return _diagnostic("bundle cannot be read", 2)
    envelope = bundle / "pin-observed.json"
    try:
        observed = _read_json(envelope)
    except (OSError, ValueError):
        return _diagnostic("bundle cannot be read", 2)
    if not isinstance(observed, dict):
        return _diagnostic("bundle cannot be read", 2)

    try:
        manifest_reason = _manifest_disagrees(bundle)
        if manifest_reason:
            return _diagnostic(manifest_reason)
        secret = _scan_secrets(bundle)
        if secret:
            return _diagnostic(secret)
    except OSError:
        return _diagnostic("bundle evidence cannot be read", 2)
    except RecursionError:
        return _diagnostic("bundle evidence exceeds nesting limit")

    report_path = bundle / REPORT_REL
    try:
        report = _read_json(report_path)
    except (OSError, ValueError) as exc:
        return _diagnostic(f"ledgerful report cannot be read: {exc}")
    if not isinstance(report, dict):
        return _diagnostic("ledgerful report is not an object")

    if report.get("schemaVersion") != 2 or observed.get("claimLimit") != CLAIM_LIMIT:
        return _diagnostic("schemaVersion is not 2 or claimLimit is not diagnostic-pilot")
    outcome = observed.get("outcomeClass")
    if not isinstance(outcome, str) or outcome not in ALLOWED_OUTCOMES:
        return _diagnostic(f"outcomeClass {outcome!r} is not a diagnostic outcome")

    cases = report.get("cases")
    if not isinstance(cases, list):
        return _diagnostic("report cases are not a list")
    id_fields = ("failing", "predicted", "omitted", "flaky")
    for case in cases:
        if not isinstance(case, dict):
            return _diagnostic("a case is not an object")
        for field in id_fields:
            values = case.get(field) or []
            if not isinstance(values, list):
                return _diagnostic(f"case {case.get('caseId')} {field} is not a list")
            for test_id in values:
                if not isinstance(test_id, str) or not is_canonical(test_id):
                    return _diagnostic(f"case {case.get('caseId')} test id is not canonical")
        apfd = case.get("apfd")
        if apfd is not None and (case.get("omitted") or not case.get("scheduleKind")):
            return _diagnostic(f"case {case.get('caseId')} stores apfd without a schedule or with omissions")

    try:
        rebuilt = [_case_result(case) for case in cases]
        recomputed = aggregate(
            rebuilt,
            ground_truth=bool(report.get("groundTruthMeasured", True)),
            run_status=str(report.get("runStatus") or "complete"),
            requested_cases=len(rebuilt),
        ).as_dict()
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        return _diagnostic(f"aggregate cannot be rebuilt: {exc}")
    stored = report.get("aggregate")
    if not isinstance(stored, dict):
        return _diagnostic("report aggregate is not an object")
    try:
        for key in COMPARE_KEYS:
            if _norm(stored.get(key)) != _norm(recomputed.get(key)):
                return _diagnostic(f"aggregate {key} disagrees with aggregate()")
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        return _diagnostic(f"aggregate cannot be compared: {exc}")

    try:
        fast_reason = _claimed_fast_missing(bundle, observed)
    except OSError:
        return _diagnostic("bundle evidence cannot be read", 2)
    if fast_reason:
        return _diagnostic(fast_reason)

    exact = outcome == "reproduced-counterexample"
    if exact and observed.get("binarySha256Matched") is not True:
        return _diagnostic("reproduced-counterexample requires binarySha256Matched true")
    try:
        pin = load_pin()
        if not isinstance(pin, dict):
            raise ValueError("pin.json is not an object")
    except (OSError, ValueError) as exc:
        if exact:
            return _diagnostic(f"pin.json cannot be read: {exc}")
        pin = {}

    identity = observed.get("corpusIdentity")
    if identity is not None:
        if identity != "copied-bytes-v1":
            return _diagnostic("unsupported corpusIdentity")
        if not pin or observed.get("corpusSha256") != pin.get("corpusSha256"):
            return _diagnostic("measured corpusSha256 disagrees with pin.json")

    if exact:
        if str(observed.get("binarySha256") or "") != str(pin.get("binarySha256") or ""):
            return _diagnostic("reproduced-counterexample binarySha256 disagrees with pin.json")
        document = template = None
        full_exit = None
        fast_map = observed.get("fast") if isinstance(observed.get("fast"), dict) else {}
        try:
            if fast_map.get("document"):
                document = _read_json(bundle / fast_map["document"])
            if fast_map.get("template"):
                template = _read_json(bundle / fast_map["template"])
            if fast_map.get("fullDocument"):
                full_doc = _read_json(bundle / fast_map["fullDocument"])
                if not isinstance(full_doc, dict):
                    raise ValueError("full fast oracle is not an object")
                full_exit = full_doc.get("exit")
            if any(value is not None and not isinstance(value, dict) for value in (document, template)):
                raise ValueError("fast oracle is not an object")
        except (OSError, ValueError, TypeError) as exc:
            return _diagnostic(f"fast oracle cannot be read: {exc}")
        try:
            diffs = oracle_differences(report, document, template, full_exit, pin)
        except (ValueError, TypeError, RecursionError) as exc:
            return _diagnostic(f"invalid oracle data: {exc}")
        if diffs:
            return _diagnostic("reproduced-counterexample disagrees with pin.json: " + ", ".join(diffs[:8]))
        if not PIN_PATH.is_file():
            return _diagnostic("pin.json is missing")

    verdict = recomputed["safetyVerdict"]
    exit_code = {"no-omissions-observed": 0, "unsafe": 1, "inconclusive": 3}.get(verdict)
    if exit_code is None:
        return _diagnostic(f"unsupported safetyVerdict {verdict!r}")
    return BundleAudit(exit_code, _product_summary(recomputed, observed, pin))
