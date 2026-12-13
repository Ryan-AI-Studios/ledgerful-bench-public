"""Reconstruct the diagnostic cohort and write a bundle under output/reproduction/.

``--binary`` may be any readable file. ``pin-observed.json`` records the
observed candidate digest and whether it matches the historical pin. A
different digest can produce the legacy ``repaired-outcome`` class by itself.
A missing file is exit 2. The command does not search PATH.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import time
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import nextest as nx
from .corpus import (
    CANDIDATE_SHA256 as HISTORICAL_PIN_SHA256,
    CASES_PATH,
    CONFIG_SHA256,
    CORPUS_ROOT,
    REPO_ROOT,
    corpus_sha256,
    load_pin,
)
from .evidence import (
    ENV_OVERLAY,
    EVIDENCE,
    EvidenceSink,
    EvidenceTimeout,
    env_name_is_sensitive,
    prefix_list,
    sanitize,
    sensitive_env_values,
    write_json,
    write_manifest,
)
from .jsonio import read_json
from .execution import exec_argv
from .runner import (
    CaseError,
    RepositoryLeftModified,
    apply_mutation,
    revert_mutation,
    run_benchmark,
)
from .validate import oracle_differences

WALL_SECONDS = 60 * 60
VERIFY_TIMEOUT = 300
NEXTEST_TIMEOUT = 180


def inspect_binary(path: Path) -> tuple[str, bool]:
    """Hash a readable file. Raise ``FileNotFoundError`` when it is not one."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest, digest == HISTORICAL_PIN_SHA256


def _overlay(work: Path, config: Path, build_dir: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        if env_name_is_sensitive(key):
            continue
        env[key] = value
    home = work / "home"
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["GIT_CONFIG_GLOBAL"] = str(home / "gitconfig")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["LEDGERFUL_DEFAULT_CONFIG"] = str(config)
    env["CARGO_NET_OFFLINE"] = "true"
    env["CARGO_TARGET_DIR"] = str(build_dir)
    env.pop("NEXTEST_PROFILE", None)
    profile = os.environ.get("USERPROFILE") or os.environ.get("HOME") or ""
    if "RUSTUP_HOME" not in env and profile:
        rustup = Path(profile) / ".rustup"
        if rustup.is_dir():
            env["RUSTUP_HOME"] = str(rustup)
    if "CARGO_HOME" not in env and profile:
        cargo_home = Path(profile) / ".cargo"
        if cargo_home.is_dir():
            env["CARGO_HOME"] = str(cargo_home)
    return env


def _operator_homes(overlay: dict[str, str]) -> dict[str, str]:
    homes: dict[str, str] = {}
    if os.environ.get("USERPROFILE"):
        homes["<USERPROFILE>"] = os.environ["USERPROFILE"]
    if os.environ.get("HOME"):
        homes["<HOME>"] = os.environ["HOME"]
    if overlay.get("RUSTUP_HOME"):
        homes["<RUSTUP_HOME>"] = overlay["RUSTUP_HOME"]
    if overlay.get("CARGO_HOME"):
        homes["<CARGO_HOME>"] = overlay["CARGO_HOME"]
    return homes


def _run(argv: list[str], cwd: Path, timeout: float, label: str):
    result = exec_argv(argv, cwd, timeout, label=label)
    if result.error:
        raise CaseError(f"{label} could not start: {result.error}")
    return result


def _ok(result, label: str) -> None:
    if result.timed_out or result.returncode != 0:
        tail = (result.stderr or result.stdout or "")[-500:]
        raise CaseError(f"{label} failed (exit {result.returncode}, timeout={result.timed_out}): {tail}")


def _git(repo: Path, args: list[str], label: str, hooks: Path):
    argv = ["git", "-c", f"core.hooksPath={hooks}", "-c", "core.autocrlf=false",
            "-c", "core.quotePath=false", *args]
    return _run(argv, repo, 120, label)


def _configure_git(repo: Path, hooks: Path, label: str) -> None:
    for key, value in (
        ("user.name", "Benchmark Fixture"),
        ("user.email", "fixture@example.invalid"),
        ("core.autocrlf", "false"),
        ("core.hooksPath", str(hooks)),
    ):
        _ok(_git(repo, ["config", key, value], f"{label}-config-{key.split('.')[-1]}", hooks), key)


def _exclude_home(repo: Path) -> None:
    exclude = repo / ".git" / "info" / "exclude"
    current = exclude.read_text(encoding="utf-8") if exclude.is_file() else ""
    if "home/" in current.splitlines():
        return
    if current and not current.endswith("\n"):
        current += "\n"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    exclude.write_text(current + "home/\n", encoding="utf-8", newline="\n")


def _porcelain(repo: Path, hooks: Path, label: str) -> list[str]:
    result = _git(repo, ["status", "--porcelain"], label, hooks)
    _ok(result, label)
    paths = []
    for line in result.stdout.splitlines():
        if len(line) < 4:
            continue
        paths.append(line[3:].strip())
    return paths


def _commit_if_only(repo: Path, hooks: Path, allowed: set[str], message: str, label: str) -> None:
    dirty = _porcelain(repo, hooks, f"{label}-status")
    if not dirty:
        return
    if not set(dirty) <= allowed:
        raise RepositoryLeftModified(
            f"{label} dirtied a file the mutation did not name: " + ", ".join(dirty[:10]),
            dirty,
        )
    _ok(_git(repo, ["add", "--", *sorted(allowed)], f"{label}-add", hooks), f"{label}-add")
    _ok(_git(repo, ["commit", "-m", message], f"{label}-commit", hooks), f"{label}-commit")


def _copy_corpus(dest: Path, config_bytes: bytes) -> str:
    """Hash the actual work-copy bytes plus the separately retained config."""
    lines = [f"{hashlib.sha256(config_bytes).hexdigest()}  default-config.toml\n"]
    for path in CORPUS_ROOT.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(CORPUS_ROOT).as_posix()
        if relative in ("pin.json", "default-config.toml"):
            continue
        target = dest / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
        lines.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {relative}\n")
    return hashlib.sha256("".join(sorted(lines)).encode("utf-8")).hexdigest()


def _init_and_index(repo: Path, binary: Path, hooks: Path, label: str) -> None:
    _ok(_run([str(binary), "init"], repo, 180, f"ledgerful-init-{label}"), f"ledgerful-init-{label}")
    _commit_if_only(repo, hooks, {".gitignore"}, "Initialize fixture tooling", f"tooling-{label}")
    _ok(_run([str(binary), "index", "--json"], repo, 180, f"ledgerful-index-{label}"), f"ledgerful-index-{label}")


def _receipts_since(bundle: Path, start: int) -> list[str]:
    root = bundle / "commands"
    if not root.is_dir():
        return []
    found = []
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        head = path.name.split("-", 1)[0]
        if head.isdigit() and int(head) > start:
            found.append(path.relative_to(bundle).as_posix())
    return found


def _failure_tokens(stdout: str, stderr: str, exit_code: int | None, timed_out: bool,
                    qualified: bool) -> tuple[list[str], str]:
    outcome = nx.parse_run(stdout, stderr, exit_code, timed_out=timed_out, qualified=qualified)
    tokens = sorted({nx.split_id(test_id)[1] for test_id in outcome.failing})
    return tokens, outcome.status


def _fast_arm(bundle: Path, work: Path, binary: Path, hooks: Path, case: dict, label: str,
              sink: EvidenceSink, parser_qualified: bool) -> dict:
    dest = bundle / f"copy-{label}"
    _ok(_run(["git", "clone", "--no-local", str(work), str(dest)], bundle, 180, f"git-clone-{label}"),
        f"git-clone-{label}")
    _configure_git(dest, hooks, f"copy-{label}")
    _init_and_index(dest, binary, hooks, label)
    start = sink.seq
    _ok(_run(["cargo", "fmt", "--all"], dest, 120, f"cargo-fmt-{label}"), f"cargo-fmt-{label}")
    formatted = _porcelain(dest, hooks, f"fmt-seen-{label}")
    if any(path.replace("\\", "/") == "Cargo.lock" for path in formatted):
        raise RepositoryLeftModified(f"cargo fmt dirtied Cargo.lock on {label}", formatted)
    _ok(_git(dest, ["add", "--all"], f"fmt-add-{label}", hooks), f"fmt-add-{label}")
    _ok(_git(dest, ["commit", "--allow-empty", "-m", "Format fixture"], f"fmt-commit-{label}", hooks),
        f"fmt-commit-{label}")
    dirty = _porcelain(dest, hooks, f"fmt-after-{label}")
    if dirty:
        raise RepositoryLeftModified(f"cargo fmt left {label} dirty: " + ", ".join(dirty[:10]), dirty)
    ok, note = apply_mutation(str(dest), case)
    if not ok:
        raise CaseError(f"{label} mutation was not applied: {note}")
    fast = _run([str(binary), "verify", "--scope", "fast", "--json"], dest, VERIFY_TIMEOUT,
                f"verify-fast-{label}")
    oracle = _run(nx.run_argv(None), dest, NEXTEST_TIMEOUT, f"oracle-{label}")
    tokens, oracle_status = _failure_tokens(
        oracle.stdout, oracle.stderr, oracle.returncode, oracle.timed_out, parser_qualified,
    )
    revert_mutation(str(dest), case)
    repair = _run(nx.run_argv(None), dest, NEXTEST_TIMEOUT, f"repair-{label}")
    false_green = fast.returncode == 0 and oracle.returncode == 100 and repair.returncode == 0
    qualified = (
        parser_qualified
        and not fast.timed_out and not oracle.timed_out and not repair.timed_out
        and oracle_status == "complete" and fast.returncode is not None
    )
    payload = {
        "exit": fast.returncode,
        "failureTokens": tokens,
        "false_green": false_green,
        "oracleExit": oracle.returncode,
        "qualified": qualified,
        "receipts": _receipts_since(bundle, start),
        "repairExit": repair.returncode,
    }
    write_json(bundle / "fast" / f"{label}.json", payload)
    return payload


def _full_document(bundle: Path, work: Path, binary: Path, hooks: Path, case: dict,
                   sink: EvidenceSink) -> dict:
    dest = bundle / "copy-full"
    _ok(_run(["git", "clone", "--no-local", str(work), str(dest)], bundle, 180, "git-clone-full"),
        "git-clone-full")
    _configure_git(dest, hooks, "copy-full")
    _init_and_index(dest, binary, hooks, "full")
    start = sink.seq
    ok, note = apply_mutation(str(dest), case)
    if not ok:
        raise CaseError(f"full-document mutation was not applied: {note}")
    full = _run([str(binary), "verify", "--scope", "full", "--json"], dest, VERIFY_TIMEOUT,
                "verify-full-document")
    payload = {"exit": full.returncode, "receipts": _receipts_since(bundle, start)}
    write_json(bundle / "fast" / "full-document.json", payload)
    return payload


def _sanitize_report(value, sink: EvidenceSink):
    """Sanitize text recursively without changing report fields or numeric values."""
    if isinstance(value, str):
        return sanitize(value, sink.prefixes, sink.sensitive)
    if isinstance(value, list):
        return [_sanitize_report(item, sink) for item in value]
    if isinstance(value, dict):
        return {key: _sanitize_report(item, sink) for key, item in value.items()}
    return value


def _store_report(bundle: Path, report: dict, sink: EvidenceSink) -> dict:
    stored = _sanitize_report(report, sink)
    stored["repo"] = "work"
    write_json(bundle / "reports" / f"{report['tool']}__{report['target']}.json", stored)
    return stored


def _is_reparse(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return path.is_symlink() or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _check_output_path(root: Path, path: Path) -> None:
    """Refuse a redirected output ancestor or a path outside the checkout."""
    base = root.resolve(strict=True)
    relative = path.relative_to(root)
    current = root
    for part in relative.parts:
        current = current / part
        if _is_reparse(current):
            raise CaseError("output path contains a symlink or junction")
    if not path.resolve().is_relative_to(base):
        raise CaseError("output path escapes the checkout")


def _check_removal_tree(root: Path, target: Path, *, backup: bool = False) -> None:
    parent = root / "output" / "reproduction"
    pattern = r"\.\d{8}T\d{6}Z\.backup" if backup else r"\d{8}T\d{6}Z"
    if (not re.fullmatch(pattern, target.name)
            or target.parent != parent):
        raise CaseError("bundle is not a direct timestamp child")
    _check_output_path(root, target)
    if target.resolve() != parent.resolve() / target.name:
        raise CaseError("bundle resolved outside its expected location")
    if not target.is_dir():
        raise CaseError("existing bundle is not a directory")
    def fail_walk(error: OSError) -> None:
        raise error

    for directory, dirs, files in os.walk(target, followlinks=False, onerror=fail_walk):
        for name in dirs + files:
            if _is_reparse(Path(directory) / name):
                raise CaseError("existing bundle contains a symlink or junction")


@contextmanager
def _stamp_lock(root: Path, stamp: str):
    parent = root / "output" / "reproduction"
    _check_output_path(root, parent)
    parent.mkdir(parents=True, exist_ok=True)
    _check_output_path(root, parent)
    lock = parent / ("." + stamp + ".lock")
    try:
        lock.mkdir()
    except FileExistsError as exc:
        raise CaseError(
            f"timestamp lock exists at {lock}. Another reproduction may be active. Inspect the lock before recovery."
        ) from exc
    try:
        yield lock
    finally:
        lock.rmdir()


def _reproduce(binary: Path, digest: str, matched: bool, force: bool) -> int:
    pin = load_pin()
    if not isinstance(pin, dict):
        raise CaseError("pin.json must contain an object")
    observed_corpus = corpus_sha256()
    if observed_corpus != pin.get("corpusSha256"):
        print("ERROR: committed corpus hash drifted", file=sys.stderr)
        return 2
    config_path_src = CORPUS_ROOT / "default-config.toml"
    config_bytes = config_path_src.read_bytes()
    if hashlib.sha256(config_bytes).hexdigest() != CONFIG_SHA256:
        print("ERROR: committed default-config.toml hash drifted", file=sys.stderr)
        return 2
    cases = read_json(CASES_PATH)
    if not isinstance(cases, list):
        print("ERROR: cases file must be a JSON array", file=sys.stderr)
        return 2
    if (not all(isinstance(case, dict) and isinstance(case.get("id"), str) for case in cases)
            or len({case["id"] for case in cases}) != len(cases)):
        raise CaseError("cases must have unique string IDs")
    by_id = {case["id"]: case for case in cases}
    if not {"referenced-document", "referenced-template"} <= by_id.keys():
        raise CaseError("cases missing required document or template ID")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle = REPO_ROOT / "output" / "reproduction" / stamp
    if any(part.lower() == "results" for part in bundle.parts):
        print(f"ERROR: refusing to write into a results directory: {bundle}", file=sys.stderr)
        return 2
    with _stamp_lock(REPO_ROOT, stamp) as lock:
        return _reproduce_owned(binary, digest, matched, force, pin, config_bytes, cases, by_id, stamp, lock)


def _reproduce_owned(binary, digest, matched, force, pin, config_bytes, cases, by_id, stamp, lock):
    bundle = REPO_ROOT / "output" / "reproduction" / stamp
    if any(part.lower() == "results" for part in bundle.parts):
        print(f"ERROR: refusing to write into a results directory: {bundle}", file=sys.stderr)
        return 2
    parent = REPO_ROOT / "output" / "reproduction"
    build_parent = REPO_ROOT / "output" / "build"
    if (not re.fullmatch(r"\d{8}T\d{6}Z", stamp)
            or bundle.parent != parent or lock != parent / ("." + stamp + ".lock")
            or not lock.is_dir() or _is_reparse(lock)):
        raise CaseError("bundle ownership is invalid")
    _check_output_path(REPO_ROOT, bundle)
    _check_output_path(REPO_ROOT, build_parent)
    if (bundle.resolve() != parent.resolve() / stamp
            or build_parent.resolve() != REPO_ROOT.resolve() / "output" / "build"
            or bundle.resolve() == build_parent.resolve()
            or bundle.resolve() in build_parent.resolve().parents):
        raise CaseError("bundle or build directory is redirected")
    backup = parent / ("." + stamp + ".backup")
    _check_output_path(REPO_ROOT, backup)
    if backup.exists() or _is_reparse(backup):
        raise CaseError(f"a previous bundle backup requires operator inspection: {backup}")
    previous = None
    if bundle.exists():
        if not force:
            print(f"ERROR: {bundle} already exists (pass --force to replace it)", file=sys.stderr)
            return 2
        _check_removal_tree(REPO_ROOT, bundle)
        previous = bundle.lstat()
        bundle.rename(backup)
    created = None
    try:
        bundle.mkdir()
        if previous is not None:
            created = bundle.lstat()
        result = _populate_bundle(binary, digest, matched, pin, config_bytes, cases, by_id, stamp, bundle, build_parent)
    except BaseException:
        if previous is not None:
            _restore_previous(bundle, backup, previous, created)
        raise
    if result != 0:
        if previous is not None:
            _restore_previous(bundle, backup, previous, created)
        return result
    if previous is not None:
        _check_removal_tree(REPO_ROOT, backup, backup=True)
        if not previous.st_ino or not os.path.samestat(previous, backup.lstat()):
            raise CaseError("backup identity no longer matches the previous bundle")
        _check_output_path(REPO_ROOT, bundle)
        try:
            completed = bundle.lstat()
        except FileNotFoundError:
            completed = None
        if created is None or not created.st_ino or completed is None or not os.path.samestat(created, completed):
            raise CaseError(f"completed replacement identity changed; previous bundle retained at {backup}")
        shutil.rmtree(backup)
    return result


_RENAME_REFUSES_EXISTING_DESTINATION = os.name == "nt"


def _restore_previous(
    bundle: Path, backup: Path, previous: os.stat_result, created: os.stat_result | None,
) -> None:
    try:
        _check_output_path(REPO_ROOT, bundle)
        try:
            current = bundle.lstat()
        except FileNotFoundError:
            current = None
        if current is not None and (
            created is None or not created.st_ino or not os.path.samestat(created, current)
        ):
            raise CaseError("replacement path is occupied by an unowned directory or file")
        _check_output_path(REPO_ROOT, backup)
        if not previous.st_ino or not os.path.samestat(previous, backup.lstat()):
            raise CaseError("backup identity no longer matches the previous bundle")
        if not _RENAME_REFUSES_EXISTING_DESTINATION:
            raise CaseError("directory rename may replace an existing destination on this platform")
        if current is not None:
            # Keep the failed attempt for inspection rather than recursively deleting it.
            failed = Path(tempfile.mkdtemp(prefix=f".{bundle.name}.failed-", dir=bundle.parent)) / bundle.name
            bundle.rename(failed)
            print(f"Failed reproduction retained at {failed}", file=sys.stderr)
        backup.rename(bundle)
    except (CaseError, OSError) as exc:
        print(f"ERROR: previous bundle was not restored; inspect {backup} and {bundle}: {exc}", file=sys.stderr)


def _populate_bundle(binary, digest, matched, pin, config_bytes, cases, by_id, stamp, bundle, build_parent):
    work = bundle / "work"
    work.mkdir()
    build_parent.mkdir(parents=True, exist_ok=True)
    _check_output_path(REPO_ROOT, build_parent)
    build_dir = Path(tempfile.mkdtemp(prefix=stamp + "-", dir=build_parent))
    config_path = bundle / "default-config.toml"
    config_path.write_bytes(config_bytes)
    observed_corpus = _copy_corpus(work, config_path.read_bytes())
    if observed_corpus != pin.get("corpusSha256"):
        print("ERROR: copied corpus hash drifted", file=sys.stderr)
        return 2
    home = work / "home"
    hooks = home / "hooks"
    hooks.mkdir(parents=True)
    (home / "gitconfig").write_bytes(b"")

    overlay = _overlay(work, config_path, build_dir)
    sink = EvidenceSink(
        root=bundle,
        work_root=work,
        prefixes=prefix_list(work, {"<BUNDLE>": str(bundle), "<BUILD>": str(build_dir),
                                    **_operator_homes(overlay)}),
        binary=binary,
        sensitive=sensitive_env_values(),
        deadline=time.monotonic() + WALL_SECONDS,
    )
    evidence_token = EVIDENCE.set(sink)
    env_token = ENV_OVERLAY.set(overlay)
    try:
        _ok(_git(work, ["init"], "git-init", hooks), "git-init")
        _configure_git(work, hooks, "baseline")
        _exclude_home(work)
        _ok(_git(work, ["add", "--all"], "git-add-baseline", hooks), "git-add-baseline")
        _ok(_git(work, ["commit", "-m", "Fixture baseline"], "git-commit-baseline", hooks), "git-commit-baseline")
        version = _run(list(nx.VERSION_ARGV), work, 60, "nextest-version")
        _ok(version, "nextest-version")
        parsed_version = nx.parse_version((version.stdout or "") + (version.stderr or ""))
        parser_qualified = bool(nx.is_qualified_version(parsed_version))
        _init_and_index(work, binary, hooks, "cohort")
        reports = {}
        for tool, kwargs in (
            ("ledgerful", {"binary": str(binary)}),
            ("changed-files-only", None),
            ("retest-all", None),
        ):
            report = run_benchmark(
                repo=str(work),
                target_name="rust-nextest",
                tool_name=tool,
                cases=cases,
                ground_truth=True,
                timeout=NEXTEST_TIMEOUT,
                tool_kwargs=kwargs,
                repair_control=True,
            )
            reports[tool] = _store_report(bundle, report, sink)
        document = _fast_arm(
            bundle, work, binary, hooks, by_id["referenced-document"], "document", sink, parser_qualified,
        )
        template = _fast_arm(
            bundle, work, binary, hooks, by_id["referenced-template"], "template", sink, parser_qualified,
        )
        full = _full_document(bundle, work, binary, hooks, by_id["referenced-document"], sink)
        ledger = reports["ledgerful"]
        measured = bool(ledger.get("cases")) and all(case.get("measured") for case in ledger["cases"])
        if ledger.get("runStatus") == "complete" and measured:
            diffs = oracle_differences(ledger, document, template, full.get("exit"), pin)
            if not diffs and matched:
                outcome = "reproduced-counterexample"
            else:
                outcome = "repaired-outcome"
                if not diffs and not matched:
                    diffs = ["binarySha256Matched"]
        else:
            outcome = "not-compared"
            diffs = ["not-compared"]
        write_json(bundle / "pin-observed.json", {
            "binarySha256": digest,
            "binarySha256Matched": matched,
            "bundleSchemaVersion": 1,
            "claimLimit": "diagnostic-pilot",
            "configSha256": CONFIG_SHA256,
            "corpusSha256": observed_corpus,
            "corpusIdentity": "copied-bytes-v1",
            "enginePackage": pin.get("enginePackage"),
            "engineSchemaVersion": pin.get("engineSchemaVersion"),
            "engineSource": pin.get("engineSource"),
            "fast": {
                "document": "fast/document.json",
                "fullDocument": "fast/full-document.json",
                "template": "fast/template.json",
            },
            "oracleDifferences": diffs,
            "outcomeClass": outcome,
            "reportSchemaVersion": 2,
        })
        write_manifest(bundle)
    finally:
        EVIDENCE.reset(evidence_token)
        ENV_OVERLAY.reset(env_token)

    try:
        shown = bundle.relative_to(Path.cwd())
    except ValueError:
        shown = bundle
    print(shown.as_posix())
    return 0


def reproduce(binary: Path, force: bool = False) -> int:
    try:
        digest, matched = inspect_binary(binary)
    except FileNotFoundError:
        print("ERROR: --binary is not a readable file", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERROR: --binary cannot be read: {exc}", file=sys.stderr)
        return 2
    try:
        return _reproduce(Path(binary).resolve(), digest, matched, force)
    except EvidenceTimeout as exc:
        print(f"ERROR: stopped at 60 minutes; last command {exc.label}", file=sys.stderr)
        return 2
    except (CaseError, RepositoryLeftModified, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
