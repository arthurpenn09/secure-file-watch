# SecureFileWatch (File Integrity Monitor)

A simple Python tool to detect when files in a directory are modified, created, or deleted using SHA-256 hashes.

## Why I made this
In security and systems administration, it is important to know if sensitive files (like server configuration files or logs) have been changed without authorization. A File Integrity Monitor creates a trusted "fingerprint" (hash) of every file and alerts you if anything changes.

## Features
- Calculates SHA-256 hashes for all files in a folder (reads in chunks so it works with large files too).
- Saves a `baseline.json` file storing the original hashes.
- Detects:
  - Modified files (hash changed)
  - New files added
  - Deleted files
- Logs alerts with timestamps to `audit.log`.
- No external libraries required (uses Python built-ins only).

## How to use

### 1. Create a baseline
Run this first to scan a folder and save its current state:
```bash
python fim.py --init /path/to/folder
```

### 2. Check for changes (one-time check)
```bash
python fim.py --check /path/to/folder
```

### 3. Continuous monitoring (watch mode)
Checks every 5 seconds (or custom interval):
```bash
python fim.py --watch /path/to/folder --interval 5
```

## Running tests
You can run the tests with:
```bash
python test_fim.py
```
