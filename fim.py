import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime

CHUNK_SIZE = 65536
DEFAULT_BASELINE = "baseline.json"
DEFAULT_LOG_NAME = "audit.log"


def calculate_hash(filepath):
    """Return the SHA-256 hex digest of a file, or None if it cannot be read."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as handle:
            while True:
                data = handle.read(CHUNK_SIZE)
                if not data:
                    break
                sha256.update(data)
        return sha256.hexdigest()
    except OSError:
        return None


def ignore_names(baseline_path):
    """File names skipped during a scan (baseline, audit log, and hidden files)."""
    names = {DEFAULT_BASELINE, DEFAULT_LOG_NAME, os.path.basename(baseline_path)}
    return names


def get_files_in_dir(target_dir, ignore_files=None):
    """Walk target_dir and return ({rel_path: {hash, size}}, unreadable_rel_paths)."""
    if ignore_files is None:
        ignore_files = []

    files_dict = {}
    unreadable = []
    target_dir = os.path.abspath(target_dir)

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [name for name in dirs if not name.startswith(".")]
        for file_name in files:
            full_path = os.path.join(root, file_name)
            # Skip baseline file, log file, and hidden files
            if file_name in ignore_files or file_name.startswith("."):
                continue

            rel_path = os.path.relpath(full_path, target_dir)
            file_hash = calculate_hash(full_path)
            if not file_hash:
                if os.path.lexists(full_path):
                    unreadable.append(rel_path)
                continue

            try:
                size = os.path.getsize(full_path)
            except OSError:
                unreadable.append(rel_path)
                continue

            files_dict[rel_path] = {
                "hash": file_hash,
                "size": size,
            }

    unreadable.sort()
    return files_dict, unreadable


def _require_directory(target_dir):
    if not os.path.isdir(target_dir):
        print(f"Error: Directory '{target_dir}' not found.")
        return False
    return True


def create_baseline(target_dir, baseline_path=DEFAULT_BASELINE):
    if not _require_directory(target_dir):
        return False

    print(f"Scanning files in '{target_dir}'...")
    files_data, unreadable = get_files_in_dir(
        target_dir, ignore_files=ignore_names(baseline_path)
    )

    payload = {
        "created_at": str(datetime.now()),
        "target_dir": os.path.abspath(target_dir),
        "file_count": len(files_data),
        "files": files_data,
    }

    with open(baseline_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=4)

    print(f"Done! Saved baseline with {len(files_data)} files to '{baseline_path}'.")
    if unreadable:
        print(f"Warning: skipped {len(unreadable)} unreadable file(s).")
        for path in unreadable:
            print(f"  ? {path}")
    return True


def check_integrity(target_dir, baseline_path=DEFAULT_BASELINE):
    if not os.path.exists(baseline_path):
        print(f"Error: Baseline file '{baseline_path}' not found. Run with --init first.")
        return None

    if not _require_directory(target_dir):
        return None

    try:
        with open(baseline_path, "r", encoding="utf-8") as handle:
            saved_data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: Could not read baseline file '{baseline_path}': {exc}")
        return None

    if not isinstance(saved_data, dict) or not isinstance(saved_data.get("files", {}), dict):
        print(f"Error: Baseline file '{baseline_path}' is not a valid baseline.")
        return None

    baseline_files = saved_data.get("files", {})
    current_files, unreadable = get_files_in_dir(
        target_dir, ignore_files=ignore_names(baseline_path)
    )
    unreadable_set = set(unreadable)

    modified = []
    new_files = []
    deleted = []

    # Check for modified or deleted files
    for path, info in baseline_files.items():
        if path in unreadable_set:
            continue
        if path not in current_files:
            deleted.append(path)
        elif current_files[path]["hash"] != info["hash"]:
            modified.append(
                {
                    "path": path,
                    "old_hash": info["hash"],
                    "new_hash": current_files[path]["hash"],
                }
            )

    # Check for newly created files
    for path in current_files:
        if path not in baseline_files:
            new_files.append(path)

    modified.sort(key=lambda item: item["path"])
    new_files.sort()
    deleted.sort()

    return {
        "clean": (
            len(modified) == 0
            and len(new_files) == 0
            and len(deleted) == 0
            and len(unreadable) == 0
        ),
        "modified": modified,
        "new": new_files,
        "deleted": deleted,
        "unreadable": unreadable,
    }


def log_path_for_baseline(baseline_path=DEFAULT_BASELINE):
    baseline_dir = os.path.dirname(os.path.abspath(baseline_path))
    return os.path.join(baseline_dir, DEFAULT_LOG_NAME)


def log_alert(text, log_path=DEFAULT_LOG_NAME):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(f"[{now}] {text}\n")


def print_report(results, log_path=DEFAULT_LOG_NAME):
    print("\n--- Integrity Check Report ---")
    if results["clean"]:
        print("Everything looks good! All files match the baseline.")
    else:
        print("WARNING: Changes detected!")

        if results["modified"]:
            print(f"\nModified files ({len(results['modified'])}):")
            for item in results["modified"]:
                print(f"  - {item['path']}")
                print(f"    Expected: {item['old_hash'][:12]}...")
                print(f"    Current:  {item['new_hash'][:12]}...")
                log_alert(f"MODIFIED: {item['path']}", log_path=log_path)

        if results["new"]:
            print(f"\nNew files ({len(results['new'])}):")
            for path in results["new"]:
                print(f"  + {path}")
                log_alert(f"NEW FILE: {path}", log_path=log_path)

        if results["deleted"]:
            print(f"\nDeleted files ({len(results['deleted'])}):")
            for path in results["deleted"]:
                print(f"  - {path}")
                log_alert(f"DELETED: {path}", log_path=log_path)

        unreadable = results.get("unreadable") or []
        if unreadable:
            print(f"\nUnreadable files ({len(unreadable)}):")
            for path in unreadable:
                print(f"  ? {path}")
                log_alert(f"UNREADABLE: {path}", log_path=log_path)

    print("------------------------------\n")


def watch_directory(target_dir, baseline_path=DEFAULT_BASELINE, interval=5):
    print(f"Monitoring '{target_dir}' every {interval} seconds. Press Ctrl+C to stop.\n")
    log_path = log_path_for_baseline(baseline_path)
    try:
        while True:
            results = check_integrity(target_dir, baseline_path)
            time_str = datetime.now().strftime("%H:%M:%S")
            if results is None:
                return 2
            if results["clean"]:
                print(f"[{time_str}] Status: OK")
            else:
                print(f"[{time_str}] Status: ALERT (Changes detected)")
                print_report(results, log_path=log_path)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped monitoring.")
        return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Simple File Integrity Monitor using SHA-256")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", help="Create baseline for directory")
    group.add_argument("--check", help="Check directory against baseline")
    group.add_argument("--watch", help="Continuously monitor directory")

    parser.add_argument("--baseline", default=DEFAULT_BASELINE, help="Path to baseline file")
    parser.add_argument(
        "--interval", type=int, default=5, help="Scan interval in seconds for --watch"
    )

    args = parser.parse_args(argv)

    if args.interval <= 0:
        print("Error: --interval must be a positive integer.")
        return 2

    if args.init:
        return 0 if create_baseline(args.init, args.baseline) else 2
    if args.check:
        results = check_integrity(args.check, args.baseline)
        if results is None:
            return 2
        print_report(results, log_path=log_path_for_baseline(args.baseline))
        return 0 if results["clean"] else 1
    if args.watch:
        return watch_directory(args.watch, args.baseline, args.interval)
    return 2


if __name__ == "__main__":
    sys.exit(main())
