"""Offline checks for same-stamp ownership and safe bundle replacement."""
from pathlib import Path
import json
import sys
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import bench.reproduce as r
from bench.runner import CaseError
from bench.validate import _claimed_fast_missing


def test_stamp_lock_excludes_concurrent_owner_and_releases(tmp_path):
    with r._stamp_lock(tmp_path, "20261212T120000Z") as lock:
        with pytest.raises(CaseError, match="(?i)another reproduction") as error:
            with r._stamp_lock(tmp_path, "20261212T120000Z"):
                pass
        assert str(lock) in str(error.value)
        with r._stamp_lock(tmp_path, "20261212T120001Z"):
            pass
    with r._stamp_lock(tmp_path, "20261212T120000Z"):
        pass


def test_force_replaces_only_owned_bundle_and_keeps_other_evidence(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    kept = target.parent / "other" / "evidence"
    kept.parent.mkdir()
    kept.write_text("keep")
    old_build = tmp_path / "output" / "build" / stamp
    old_build.mkdir(parents=True)
    (old_build / "evidence").write_text("keep build")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "_copy_corpus", lambda work, config: "mismatch")
    with r._stamp_lock(tmp_path, stamp) as lock:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True,
                                  {"corpusSha256": "expected"}, b"config", [], {}, stamp, lock) == 2
    assert (target / "old").read_text() == "old"
    assert kept.read_text() == "keep"
    assert (old_build / "evidence").read_text() == "keep build"


def test_force_rejects_symlink_without_following_it(tmp_path):
    target = tmp_path / "output" / "reproduction" / "20261212T120000Z"
    target.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evidence").write_text("safe")
    try:
        (target / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks unavailable")
    with pytest.raises(CaseError, match="symlink or junction"):
        r._check_removal_tree(tmp_path, target)
    assert (outside / "evidence").read_text() == "safe"


@pytest.mark.parametrize("claim", ["../outside.json", "/absolute.json", "C:/outside.json", "fast/../../outside.json", "fast\\outside.json"])
def test_fast_claim_rejects_escaping_paths_without_reading(tmp_path, claim):
    assert _claimed_fast_missing(tmp_path, {"fast": {"document": claim}}) == "invalid fast receipt path"


@pytest.mark.parametrize("receipt", ["../outside", "/outside", "commands/../../outside", "C:/outside"])
def test_nested_receipt_rejects_escape(tmp_path, receipt):
    (tmp_path / "fast").mkdir()
    (tmp_path / "fast" / "document.json").write_text(json.dumps({"receipts": [receipt]}))
    assert _claimed_fast_missing(tmp_path, {"fast": {"document": "fast/document.json"}}) == "invalid fast receipt directory"


def test_missing_or_malformed_source_is_normal_diagnostic(tmp_path, monkeypatch, capsys):
    binary = tmp_path / "bin"
    binary.write_bytes(b"dummy")
    monkeypatch.setattr(r, "load_pin", lambda: (_ for _ in ()).throw(FileNotFoundError("missing")))
    assert r.reproduce(binary) == 2
    assert "ERROR:" in capsys.readouterr().err
    monkeypatch.setattr(r, "load_pin", lambda: (_ for _ in ()).throw(json.JSONDecodeError("bad", "x", 0)))
    assert r.reproduce(binary) == 2


def test_junction_or_reparse_entry_is_refused_without_deletion(tmp_path, monkeypatch):
    target = tmp_path / "output" / "reproduction" / "20261212T120000Z"
    target.mkdir(parents=True)
    marker = target / "redirect"
    marker.mkdir()
    original = r._is_reparse
    monkeypatch.setattr(r, "_is_reparse", lambda path: path == marker or original(path))
    with pytest.raises(CaseError, match="symlink or junction"):
        r._check_removal_tree(tmp_path, target)
    assert marker.is_dir()


def test_required_case_ids_rejected_before_bundle_creation(tmp_path, monkeypatch, capsys):
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    config = b"config"
    (corpus / "default-config.toml").write_bytes(config)
    cases = tmp_path / "cases.json"
    cases.write_text('[{"id":"other"}]')
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "CORPUS_ROOT", corpus)
    monkeypatch.setattr(r, "CASES_PATH", cases)
    monkeypatch.setattr(r, "CONFIG_SHA256", __import__("hashlib").sha256(config).hexdigest())
    monkeypatch.setattr(r, "load_pin", lambda: {"corpusSha256": "pinned"})
    monkeypatch.setattr(r, "corpus_sha256", lambda: "pinned")
    assert r.reproduce(binary) == 2
    assert "missing required" in capsys.readouterr().err
    assert not (tmp_path / "output").exists()


def test_non_object_pin_is_normal_input_error(tmp_path, monkeypatch, capsys):
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    monkeypatch.setattr(r, "load_pin", lambda: [])
    assert r.reproduce(binary) == 2
    assert "pin.json must contain an object" in capsys.readouterr().err


def test_fast_receipt_non_object_is_diagnostic(tmp_path):
    (tmp_path / "fast").mkdir()
    (tmp_path / "fast" / "document.json").write_text("[]")
    assert _claimed_fast_missing(tmp_path, {"fast": {"document": "fast/document.json"}}) == "fast receipt has invalid receipts"


def test_results_guard_runs_before_lock_or_output_creation(tmp_path, monkeypatch, capsys):
    root = tmp_path / "results" / "checkout"
    root.mkdir(parents=True)
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    config = b"config"
    (corpus / "default-config.toml").write_bytes(config)
    cases = tmp_path / "cases.json"
    cases.write_text('[{"id":"referenced-document"},{"id":"referenced-template"}]')
    monkeypatch.setattr(r, "REPO_ROOT", root)
    monkeypatch.setattr(r, "CORPUS_ROOT", corpus)
    monkeypatch.setattr(r, "CASES_PATH", cases)
    monkeypatch.setattr(r, "CONFIG_SHA256", __import__("hashlib").sha256(config).hexdigest())
    monkeypatch.setattr(r, "load_pin", lambda: {"corpusSha256": "pinned"})
    monkeypatch.setattr(r, "corpus_sha256", lambda: "pinned")
    monkeypatch.setattr(r, "_stamp_lock", lambda *args: pytest.fail("lock created"))
    assert r.reproduce(binary) == 2
    assert "results directory" in capsys.readouterr().err
    assert not (root / "output").exists()


@pytest.mark.parametrize("claim", ["fast/doc.json:stream", "fast/C:relative", "fast/sub/D:relative"])
def test_ads_and_embedded_drive_rejected_before_lstat(tmp_path, monkeypatch, claim):
    from bench.validate import _safe_bundle_path
    monkeypatch.setattr(Path, "lstat", lambda *_args, **_kwargs: pytest.fail("lstat called"))
    with pytest.raises(ValueError):
        _safe_bundle_path(tmp_path, claim, "fast")


def test_force_checks_build_before_removing_old_bundle(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    bundle = tmp_path / "output" / "reproduction" / stamp
    bundle.mkdir(parents=True)
    (bundle / "evidence").write_text("retain")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    original = r._check_output_path
    def checked(root, path):
        if path == root / "output" / "build":
            raise CaseError("redirected build")
        return original(root, path)
    monkeypatch.setattr(r, "_check_output_path", checked)
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(CaseError, match="redirected build"):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True,
                               {}, b"config", [], {}, stamp, lock)
    assert (bundle / "evidence").read_text() == "retain"


def test_removal_requires_exact_direct_timestamp_child(tmp_path):
    other = tmp_path / "output" / "elsewhere" / "20261212T120000Z"
    other.mkdir(parents=True)
    (other / "evidence").write_text("retain")
    with pytest.raises(CaseError, match="direct timestamp child"):
        r._check_removal_tree(tmp_path, other)
    assert (other / "evidence").read_text() == "retain"


def test_bundle_is_atomically_created_while_stamp_lock_is_held(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    bundle = tmp_path / "output" / "reproduction" / stamp
    lock = bundle.parent / ("." + stamp + ".lock")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "_copy_corpus", lambda work, config: "mismatch")
    real_mkdir = Path.mkdir
    seen = []
    def recording_mkdir(path, *args, **kwargs):
        if path == bundle:
            assert lock.is_dir()
            assert not kwargs.get("parents", False)
            assert not kwargs.get("exist_ok", False)
            seen.append(path)
        return real_mkdir(path, *args, **kwargs)
    monkeypatch.setattr(Path, "mkdir", recording_mkdir)
    with r._stamp_lock(tmp_path, stamp) as owned:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, False,
                                  {"corpusSha256": "expected"}, b"config", [], {}, stamp, owned) == 2
    assert seen == [bundle]


@pytest.mark.parametrize("claim", ["fast/name. ", "fast/.. /evil", "fast/dir./x", "fast/NUL.txt", "fast/COM1"])
def test_windows_normalized_or_reserved_components_rejected_before_lstat(tmp_path, monkeypatch, claim):
    from bench.validate import _safe_bundle_path
    monkeypatch.setattr(Path, "lstat", lambda *_args, **_kwargs: pytest.fail("lstat called"))
    with pytest.raises(ValueError):
        _safe_bundle_path(tmp_path, claim, "fast")


def test_walk_error_aborts_force_before_previous_bundle_moves(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "evidence").write_text("retain")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    def fail_walk(_path, *, followlinks, onerror):
        onerror(PermissionError("unreadable subtree"))
        yield
    monkeypatch.setattr(r.os, "walk", fail_walk)
    monkeypatch.setattr(r.shutil, "rmtree", lambda *_args, **_kwargs: pytest.fail("deleted"))
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(PermissionError):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock)
    assert (target / "evidence").read_text() == "retain"
    assert not (target.parent / ("." + stamp + ".backup")).exists()


@pytest.mark.skipif(not r._RENAME_REFUSES_EXISTING_DESTINATION, reason="needs Windows no-replace rename")
def test_force_restores_previous_bundle_after_exception(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "evidence").write_text("retain")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    def fail(*args):
        bundle = args[-2]
        (bundle / "partial").write_text("partial")
        raise OSError("failure")
    monkeypatch.setattr(r, "_populate_bundle", fail)
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(OSError, match="failure"):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock)
    assert (target / "evidence").read_text() == "retain"
    assert not (target / "partial").exists()
    assert not (target.parent / ("." + stamp + ".backup")).exists()
    partial = list(target.parent.glob(f".{stamp}.failed-*/{stamp}/partial"))
    assert len(partial) == 1 and partial[0].read_text() == "partial"


def test_force_does_not_delete_canonical_directory_that_wins_mkdir(tmp_path, monkeypatch, capsys):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "_populate_bundle", lambda *args: args[-2].mkdir())
    mkdir = Path.mkdir

    def race(path, *args, **kwargs):
        if path == target:
            mkdir(path)
            (path / "foreign").write_text("keep")
        return mkdir(path, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", race)
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(FileExistsError):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock)
    backup = target.parent / f".{stamp}.backup"
    assert (target / "foreign").read_text() == "keep"
    assert (backup / "old").read_text() == "old"
    assert "unowned directory" in capsys.readouterr().err


def test_force_preserves_changed_canonical_identity(tmp_path, monkeypatch, capsys):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    elsewhere = target.parent / "moved-attempt"

    def fail(*_args):
        target.rename(elsewhere)
        target.mkdir()
        (target / "foreign").write_text("keep")
        return 2

    monkeypatch.setattr(r, "_populate_bundle", fail)
    with r._stamp_lock(tmp_path, stamp) as lock:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock) == 2
    backup = target.parent / f".{stamp}.backup"
    assert (target / "foreign").read_text() == "keep"
    assert (backup / "old").read_text() == "old"
    assert elsewhere.is_dir()
    assert "unowned directory" in capsys.readouterr().err


def test_force_retains_both_when_rename_can_clobber(tmp_path, monkeypatch, capsys):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "_RENAME_REFUSES_EXISTING_DESTINATION", False)

    def fail(*_args):
        (target / "partial").write_text("partial")
        return 2

    monkeypatch.setattr(r, "_populate_bundle", fail)
    with r._stamp_lock(tmp_path, stamp) as lock:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock) == 2
    backup = target.parent / f".{stamp}.backup"
    assert (target / "partial").read_text() == "partial"
    assert (backup / "old").read_text() == "old"
    assert "may replace an existing destination" in capsys.readouterr().err


@pytest.mark.skipif(not r._RENAME_REFUSES_EXISTING_DESTINATION, reason="needs Windows no-replace rename")
def test_force_does_not_overwrite_late_empty_destination(tmp_path, monkeypatch, capsys):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    backup = target.parent / f".{stamp}.backup"
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(r, "_populate_bundle", lambda *_: 2)
    rename = Path.rename

    def race(path, destination):
        if path == backup:
            target.mkdir()
        return rename(path, destination)

    monkeypatch.setattr(Path, "rename", race)
    with r._stamp_lock(tmp_path, stamp) as lock:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock) == 2
    assert target.is_dir() and not list(target.iterdir())
    assert (backup / "old").read_text() == "old"
    assert "previous bundle was not restored" in capsys.readouterr().err


def test_force_does_not_remove_a_replaced_backup_after_success(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    backup = target.parent / f".{stamp}.backup"
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    elsewhere = target.parent / "moved-backup"

    def complete(*_args):
        backup.rename(elsewhere)
        backup.mkdir()
        (backup / "foreign").write_text("keep")
        (target / "complete").write_text("new")
        return 0

    monkeypatch.setattr(r, "_populate_bundle", complete)
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(CaseError, match="backup identity"):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock)
    assert (target / "complete").read_text() == "new"
    assert (backup / "foreign").read_text() == "keep"
    assert (elsewhere / "old").read_text() == "old"


def test_force_keeps_old_backup_if_completed_replacement_moved(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    backup = target.parent / f".{stamp}.backup"
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    elsewhere = target.parent / "moved-replacement"

    def complete(*_args):
        (target / "complete").write_text("new")
        target.rename(elsewhere)
        target.mkdir()
        (target / "foreign").write_text("keep")
        return 0

    monkeypatch.setattr(r, "_populate_bundle", complete)
    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(CaseError, match="completed replacement identity changed"):
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock)
    assert (backup / "old").read_text() == "old"
    assert (elsewhere / "complete").read_text() == "new"
    assert (target / "foreign").read_text() == "keep"


def test_force_reports_existing_backup_for_manual_recovery(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    backup = tmp_path / "output" / "reproduction" / f".{stamp}.backup"
    backup.mkdir(parents=True)
    (backup / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)

    with r._stamp_lock(tmp_path, stamp) as lock:
        with pytest.raises(CaseError, match="previous bundle backup") as error:
            r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True,
                               {}, b"config", [], {}, stamp, lock)

    assert str(backup) in str(error.value)
    assert (backup / "old").read_text() == "old"
    assert not (backup.parent / stamp).exists()


def test_force_reports_backup_when_completed_replacement_disappears(tmp_path, monkeypatch, capsys):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    backup = target.parent / f".{stamp}.backup"
    elsewhere = target.parent / "moved-replacement"
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)

    def complete(*_args):
        (target / "complete").write_text("new")
        target.rename(elsewhere)
        return 0

    monkeypatch.setattr(r, "_populate_bundle", complete)
    with r._stamp_lock(tmp_path, stamp) as lock:
        monkeypatch.setattr(r, "inspect_binary", lambda _: ("0" * 64, False))
        monkeypatch.setattr(r, "_reproduce", lambda *args: r._reproduce_owned(
            tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock))
        assert r.reproduce(tmp_path / "bin", force=True) == 2
    diagnostic = capsys.readouterr().err
    assert "completed replacement identity changed" in diagnostic
    assert str(backup) in diagnostic
    assert (backup / "old").read_text() == "old"
    assert (elsewhere / "complete").read_text() == "new"
    assert not target.exists()


def test_force_discards_backup_only_after_complete_result(tmp_path, monkeypatch):
    stamp = "20261212T120000Z"
    target = tmp_path / "output" / "reproduction" / stamp
    target.mkdir(parents=True)
    (target / "old").write_text("old")
    monkeypatch.setattr(r, "REPO_ROOT", tmp_path)
    def complete(*args):
        bundle = args[-2]
        assert (bundle.parent / ("." + stamp + ".backup") / "old").is_file()
        (bundle / "artifact-sha256.json").write_text("complete")
        return 0
    monkeypatch.setattr(r, "_populate_bundle", complete)
    with r._stamp_lock(tmp_path, stamp) as lock:
        assert r._reproduce_owned(tmp_path / "bin", "0" * 64, False, True, {}, b"config", [], {}, stamp, lock) == 0
    assert (target / "artifact-sha256.json").read_text() == "complete"
    assert not (target.parent / ("." + stamp + ".backup")).exists()


def test_reproduce_maps_invalid_nested_oracle_to_input_diagnostic(tmp_path, monkeypatch, capsys):
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    def invalid_oracle(*_args):
        from bench.validate import oracle_differences
        return oracle_differences({"aggregate": {}, "cases": []}, None, None, None,
                                  {"fast": ["invalid"]})
    monkeypatch.setattr(r, "_reproduce", invalid_oracle)
    assert r.reproduce(binary) == 2
    assert "invalid oracle shape" in capsys.readouterr().err


@pytest.mark.parametrize("invalid", ["{\"x\":" + "9" * 5000 + "}", "[" * 20000 + "0" + "]" * 20000], ids=["large-integer", "deep-nesting"])
@pytest.mark.parametrize("kind", ["pin", "cases"])
def test_reproduce_degenerate_json_is_input_diagnostic(tmp_path, monkeypatch, capsys, invalid, kind):
    import bench.corpus as corpus
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    bad = tmp_path / "invalid.json"
    bad.write_text(invalid, encoding="utf-8")
    if kind == "pin":
        monkeypatch.setattr(r, "load_pin", lambda: corpus.load_pin(bad))
    else:
        source = tmp_path / "source"
        source.mkdir()
        config = b"config"
        (source / "default-config.toml").write_bytes(config)
        monkeypatch.setattr(r, "CORPUS_ROOT", source)
        monkeypatch.setattr(r, "CASES_PATH", bad)
        monkeypatch.setattr(r, "CONFIG_SHA256", __import__("hashlib").sha256(config).hexdigest())
        monkeypatch.setattr(r, "load_pin", lambda: {"corpusSha256": "pinned"})
        monkeypatch.setattr(r, "corpus_sha256", lambda: "pinned")
    assert r.reproduce(binary) == 2
    assert "ERROR:" in capsys.readouterr().err
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("number", ["1e400", "-1e400", "Infinity", "-Infinity", "NaN"])
@pytest.mark.parametrize("kind", ["pin", "cases"])
def test_reproduce_nonfinite_json_is_diagnostic(tmp_path, monkeypatch, capsys, number, kind):
    import bench.corpus as corpus
    binary = tmp_path / "binary"
    binary.write_bytes(b"dummy")
    bad = tmp_path / "invalid.json"
    bad.write_text('{"x":' + number + '}', encoding="utf-8")
    if kind == "pin":
        monkeypatch.setattr(r, "load_pin", lambda: corpus.load_pin(bad))
    else:
        source = tmp_path / "source"
        source.mkdir()
        config = b"config"
        (source / "default-config.toml").write_bytes(config)
        monkeypatch.setattr(r, "CORPUS_ROOT", source)
        monkeypatch.setattr(r, "CASES_PATH", bad)
        monkeypatch.setattr(r, "CONFIG_SHA256", __import__("hashlib").sha256(config).hexdigest())
        monkeypatch.setattr(r, "load_pin", lambda: {"corpusSha256": "pinned"})
        monkeypatch.setattr(r, "corpus_sha256", lambda: "pinned")
    assert r.reproduce(binary) == 2
    assert "ERROR:" in capsys.readouterr().err


@pytest.mark.parametrize("raw", ["1e400", "-1e400", "Infinity", "-Infinity", "NaN", "9" * 5000, "[" * 20000 + "0" + "]" * 20000], ids=["positive-overflow", "negative-overflow", "infinity", "negative-infinity", "nan", "large-integer", "deep"])
def test_run_cases_json_parser_failures_are_diagnostic(tmp_path, monkeypatch, capsys, raw):
    from bench import cli
    path = tmp_path / "cases.json"
    path.write_text("[" + raw + "]", encoding="utf-8")
    monkeypatch.setattr(cli, "run_benchmark", lambda **_kwargs: pytest.fail("run started"))
    code = cli.main(["run", "--repo", str(tmp_path), "--target", "rust-nextest", "--tool", "retest-all", "--cases", str(path)])
    assert code == 2
    assert capsys.readouterr().out == ""


def test_shared_json_accepts_finite_values():
    from bench.jsonio import loads_json
    assert loads_json('{"x":1.25,"y":-2e-3,"z":42}') == {"x": 1.25, "y": -0.002, "z": 42}


def test_run_nonfinite_tool_arguments_stop_before_benchmark(tmp_path, monkeypatch, capsys):
    from bench import cli
    path = tmp_path / "cases.json"
    path.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(cli, "run_benchmark", lambda **_kwargs: pytest.fail("run started"))
    code = cli.main(["run", "--repo", str(tmp_path), "--target", "rust-nextest", "--tool", "retest-all", "--cases", str(path), "--tool-kwargs", '{"value":1e400}'])
    assert code == 2
    assert capsys.readouterr().out == ""
