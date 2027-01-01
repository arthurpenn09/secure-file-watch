import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from fim import (
    calculate_hash,
    check_integrity,
    create_baseline,
    get_files_in_dir,
    log_path_for_baseline,
    print_report,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIM_SCRIPT = REPO_ROOT / "fim.py"


@pytest.fixture
def monitored_dir(tmp_path):
    target = tmp_path / "watched"
    target.mkdir()
    (target / "config.txt").write_text("port=8080\n", encoding="utf-8")
    (target / "data.csv").write_text("user,score\nadmin,100\n", encoding="utf-8")
    nested = target / "nested"
    nested.mkdir()
    (nested / "notes.txt").write_text("keep me\n", encoding="utf-8")
    return target


@pytest.fixture
def baseline_path(tmp_path):
    return tmp_path / "baseline.json"


def test_calculate_hash_matches_sha256(monitored_dir):
    path = monitored_dir / "config.txt"
    expected = hashlib.sha256(path.read_bytes()).hexdigest()
    digest = calculate_hash(path)
    assert digest == expected
    assert len(digest) == 64


def test_calculate_hash_reads_large_file_in_chunks(tmp_path):
    path = tmp_path / "large.bin"
    payload = b"a" * (65536 * 2 + 123)
    path.write_bytes(payload)
    assert calculate_hash(path) == hashlib.sha256(payload).hexdigest()


def test_calculate_hash_missing_file_returns_none(tmp_path):
    assert calculate_hash(tmp_path / "missing.txt") is None


def test_scan_includes_nested_files_and_skips_hidden(monitored_dir):
    (monitored_dir / ".secret").write_text("hidden\n", encoding="utf-8")
    hidden_dir = monitored_dir / ".git"
    hidden_dir.mkdir()
    (hidden_dir / "HEAD").write_text("ref\n", encoding="utf-8")
    (monitored_dir / "baseline.json").write_text("{}", encoding="utf-8")
    (monitored_dir / "audit.log").write_text("log\n", encoding="utf-8")

    files, unreadable = get_files_in_dir(
        monitored_dir, ignore_files=["baseline.json", "audit.log"]
    )

    assert unreadable == []
    assert set(files) == {"config.txt", "data.csv", os.path.join("nested", "notes.txt")}


def test_create_baseline_writes_hashes(monitored_dir, baseline_path, capsys):
    assert create_baseline(monitored_dir, baseline_path) is True
    payload = json.loads(baseline_path.read_text(encoding="utf-8"))

    assert payload["file_count"] == 3
    assert payload["target_dir"] == os.path.abspath(monitored_dir)
    assert payload["files"]["config.txt"]["hash"] == calculate_hash(monitored_dir / "config.txt")
    assert "Saved baseline with 3 files" in capsys.readouterr().out


def test_intact_baseline_is_clean(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    results = check_integrity(monitored_dir, baseline_path)

    assert results["clean"] is True
    assert results["modified"] == []
    assert results["new"] == []
    assert results["deleted"] == []
    assert results["unreadable"] == []


def test_detect_modified_file(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    (monitored_dir / "config.txt").write_text("port=8080\ninjected_line=true\n", encoding="utf-8")

    results = check_integrity(monitored_dir, baseline_path)

    assert results["clean"] is False
    assert len(results["modified"]) == 1
    assert results["modified"][0]["path"] == "config.txt"
    assert results["modified"][0]["old_hash"] != results["modified"][0]["new_hash"]


def test_detect_new_file(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    (monitored_dir / "extra.txt").write_text("new content", encoding="utf-8")

    results = check_integrity(monitored_dir, baseline_path)

    assert results["clean"] is False
    assert results["new"] == ["extra.txt"]


def test_detect_deleted_file(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    (monitored_dir / "data.csv").unlink()

    results = check_integrity(monitored_dir, baseline_path)

    assert results["clean"] is False
    assert results["deleted"] == ["data.csv"]


def test_detect_nested_file_change(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    nested = monitored_dir / "nested" / "notes.txt"
    nested.write_text("changed\n", encoding="utf-8")

    results = check_integrity(monitored_dir, baseline_path)

    assert results["clean"] is False
    assert results["modified"][0]["path"] == os.path.join("nested", "notes.txt")


def test_missing_baseline_returns_none(monitored_dir, tmp_path, capsys):
    missing = tmp_path / "no-such-baseline.json"
    assert check_integrity(monitored_dir, missing) is None
    assert "not found" in capsys.readouterr().out


def test_missing_directory_is_rejected(tmp_path, baseline_path, capsys):
    missing_dir = tmp_path / "does-not-exist"
    assert create_baseline(missing_dir, baseline_path) is False
    assert "not found" in capsys.readouterr().out


def test_invalid_baseline_json_returns_none(monitored_dir, baseline_path, capsys):
    baseline_path.write_text("{not-json", encoding="utf-8")
    assert check_integrity(monitored_dir, baseline_path) is None
    assert "Could not read baseline file" in capsys.readouterr().out


def test_unreadable_file_is_not_reported_as_deleted(monitored_dir, baseline_path):
    create_baseline(monitored_dir, baseline_path)
    target = monitored_dir / "config.txt"
    target.chmod(0)
    try:
        if os.access(target, os.R_OK):
            pytest.skip("process can still read mode 000 files")
        results = check_integrity(monitored_dir, baseline_path)
    finally:
        target.chmod(stat.S_IRUSR | stat.S_IWUSR)

    assert results["clean"] is False
    assert "config.txt" in results["unreadable"]
    assert "config.txt" not in results["deleted"]


def test_print_report_writes_audit_log(monitored_dir, baseline_path, tmp_path, capsys):
    create_baseline(monitored_dir, baseline_path)
    (monitored_dir / "config.txt").write_text("changed\n", encoding="utf-8")
    results = check_integrity(monitored_dir, baseline_path)
    log_path = tmp_path / "audit.log"

    print_report(results, log_path=log_path)

    log_text = log_path.read_text(encoding="utf-8")
    assert "MODIFIED: config.txt" in log_text
    assert "WARNING: Changes detected!" in capsys.readouterr().out


def test_log_path_sits_beside_baseline(tmp_path):
    baseline = tmp_path / "state" / "custom-baseline.json"
    assert log_path_for_baseline(baseline) == str(tmp_path / "state" / "audit.log")


def run_cli(*args, cwd):
    return subprocess.run(
        [sys.executable, str(FIM_SCRIPT), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_init_check_and_detect_change(monitored_dir, tmp_path):
    baseline = tmp_path / "cli-baseline.json"

    init = run_cli("--init", str(monitored_dir), "--baseline", str(baseline), cwd=tmp_path)
    assert init.returncode == 0
    assert baseline.exists()

    clean = run_cli("--check", str(monitored_dir), "--baseline", str(baseline), cwd=tmp_path)
    assert clean.returncode == 0
    assert "Everything looks good!" in clean.stdout

    (monitored_dir / "config.txt").write_text("port=9090\n", encoding="utf-8")
    dirty = run_cli("--check", str(monitored_dir), "--baseline", str(baseline), cwd=tmp_path)
    assert dirty.returncode == 1
    assert "Modified files" in dirty.stdout
    assert (tmp_path / "audit.log").exists()


def test_cli_rejects_non_positive_interval(monitored_dir, tmp_path):
    result = run_cli(
        "--watch",
        str(monitored_dir),
        "--interval",
        "0",
        cwd=tmp_path,
    )
    assert result.returncode == 2
    assert "positive integer" in result.stdout
