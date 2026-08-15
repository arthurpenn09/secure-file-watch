import os
import hashlib
import json
import time
import argparse
from datetime import datetime


def calculate_hash(filepath):
    # Read file in 64kb chunks to handle larger files without crashing memory
    sha256 = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            while True:
                data = f.read(65536)
                if not data:
                    break
                sha256.update(data)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError):
        return None


def get_files_in_dir(target_dir, ignore_files=None):
    if ignore_files is None:
        ignore_files = []

    files_dict = {}
    target_dir = os.path.abspath(target_dir)

    for root, _, files in os.walk(target_dir):
        for file in files:
            full_path = os.path.join(root, file)
            # Skip baseline file, log file, and hidden files
            if file in ignore_files or file.startswith('.'):
                continue

            rel_path = os.path.relpath(full_path, target_dir)
            file_hash = calculate_hash(full_path)
            if file_hash:
                files_dict[rel_path] = {
                    'hash': file_hash,
                    'size': os.path.getsize(full_path)
                }

    return files_dict


def create_baseline(target_dir, baseline_path='baseline.json'):
    print(f"Scanning files in '{target_dir}'...")
    ignore = [os.path.basename(baseline_path), 'audit.log', 'baseline.json']
    files_data = get_files_in_dir(target_dir, ignore_files=ignore)

    payload = {
        'created_at': str(datetime.now()),
        'target_dir': os.path.abspath(target_dir),
        'file_count': len(files_data),
        'files': files_data
    }

    with open(baseline_path, 'w') as f:
        json.dump(payload, f, indent=4)

    print(f"Done! Saved baseline with {len(files_data)} files to '{baseline_path}'.")


def check_integrity(target_dir, baseline_path='baseline.json'):
    if not os.path.exists(baseline_path):
        print(f"Error: Baseline file '{baseline_path}' not found. Run with --init first.")
        return None

    with open(baseline_path, 'r') as f:
        saved_data = json.load(f)

    baseline_files = saved_data.get('files', {})
    ignore = [os.path.basename(baseline_path), 'audit.log', 'baseline.json']
    current_files = get_files_in_dir(target_dir, ignore_files=ignore)

    modified = []
    new_files = []
    deleted = []

    # Check for modified or deleted files
    for path, info in baseline_files.items():
        if path not in current_files:
            deleted.append(path)
        elif current_files[path]['hash'] != info['hash']:
            modified.append({
                'path': path,
                'old_hash': info['hash'],
                'new_hash': current_files[path]['hash']
            })

    # Check for newly created files
    for path in current_files:
        if path not in baseline_files:
            new_files.append(path)

    return {
        'clean': len(modified) == 0 and len(new_files) == 0 and len(deleted) == 0,
        'modified': modified,
        'new': new_files,
        'deleted': deleted
    }


def log_alert(text):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open('audit.log', 'a') as f:
        f.write(f"[{now}] {text}\n")


def print_report(results):
    print("\n--- Integrity Check Report ---")
    if results['clean']:
        print("Everything looks good! All files match the baseline.")
    else:
        print("WARNING: Changes detected!")

        if results['modified']:
            print(f"\nModified files ({len(results['modified'])}):")
            for item in results['modified']:
                print(f"  - {item['path']}")
                print(f"    Expected: {item['old_hash'][:12]}...")
                print(f"    Current:  {item['new_hash'][:12]}...")
                log_alert(f"MODIFIED: {item['path']}")

        if results['new']:
            print(f"\nNew files ({len(results['new'])}):")
            for path in results['new']:
                print(f"  + {path}")
                log_alert(f"NEW FILE: {path}")

        if results['deleted']:
            print(f"\nDeleted files ({len(results['deleted'])}):")
            for path in results['deleted']:
                print(f"  - {path}")
                log_alert(f"DELETED: {path}")

    print("------------------------------\n")


def watch_directory(target_dir, baseline_path='baseline.json', interval=5):
    print(f"Monitoring '{target_dir}' every {interval} seconds. Press Ctrl+C to stop.\n")
    try:
        while True:
            results = check_integrity(target_dir, baseline_path)
            time_str = datetime.now().strftime("%H:%M:%S")
            if results and results['clean']:
                print(f"[{time_str}] Status: OK")
            elif results:
                print(f"[{time_str}] Status: ALERT (Changes detected)")
                print_report(results)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nStopped monitoring.")


def main():
    parser = argparse.ArgumentParser(description="Simple File Integrity Monitor using SHA-256")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", help="Create baseline for directory")
    group.add_argument("--check", help="Check directory against baseline")
    group.add_argument("--watch", help="Continuously monitor directory")

    parser.add_argument("--baseline", default="baseline.json", help="Path to baseline file")
    parser.add_argument("--interval", type=int, default=5, help="Scan interval in seconds for --watch")

    args = parser.parse_args()

    if args.init:
        create_baseline(args.init, args.baseline)
    elif args.check:
        res = check_integrity(args.check, args.baseline)
        if res:
            print_report(res)
    elif args.watch:
        watch_directory(args.watch, args.baseline, args.interval)


if __name__ == '__main__':
    main()
