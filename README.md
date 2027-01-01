# SecureFileWatch

[![CI](https://github.com/arthurpenn09/secure-file-watch/actions/workflows/ci.yml/badge.svg)](https://github.com/arthurpenn09/secure-file-watch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A small Python command-line tool that detects modified, added, and deleted files in a directory by comparing SHA-256 hashes against a saved baseline.

## Why this exists

In security and systems administration, it is useful to know if sensitive files such as server configuration or logs have changed. SecureFileWatch stores a fingerprint of each scanned file and reports later differences.

## Features

- Calculates SHA-256 hashes for files in a folder, reading in 64 KiB chunks so large files do not need to be loaded into memory at once.
- Recursively scans nested directories.
- Saves a JSON baseline (`baseline.json` by default) with each file's hash and size.
- Detects modified files, newly added files, and deleted files.
- Reports files that exist but cannot be read, instead of treating them as deleted.
- Logs alerts with timestamps to `audit.log` next to the baseline file.
- Supports a one-time check or continuous watch mode with a configurable interval.
- Uses only the Python standard library at runtime.

Hidden files and directories (names starting with `.`) are skipped, as are the baseline file and `audit.log`.

## Requirements

- Python 3.10 or newer

## Install

```bash
git clone https://github.com/arthurpenn09/secure-file-watch.git
cd secure-file-watch
```

No third-party packages are required to run the tool.

To install development tools for linting and tests:

```bash
python -m pip install -r requirements-dev.txt
```

## Usage

### 1. Create a baseline

Scan a folder and save its current state:

```bash
python fim.py --init /path/to/folder
```

### 2. Check for changes

```bash
python fim.py --check /path/to/folder
```

A clean check exits with status `0`. Detected changes exit with status `1`. Errors such as a missing baseline exit with status `2`.

### 3. Continuous monitoring

Checks every 5 seconds by default, or on a custom interval:

```bash
python fim.py --watch /path/to/folder --interval 5
```

Press `Ctrl+C` to stop.

### Optional flags

```bash
python fim.py --init /path/to/folder --baseline /path/to/baseline.json
python fim.py --check /path/to/folder --baseline /path/to/baseline.json
```

## Example

```bash
mkdir demo
echo "port=8080" > demo/config.txt
python fim.py --init demo
echo "port=9090" > demo/config.txt
python fim.py --check demo
```

The check reports `config.txt` as modified and appends a timestamped line to `audit.log`.

## Running tests

```bash
python -m pip install -r requirements-dev.txt
ruff check .
pytest
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
