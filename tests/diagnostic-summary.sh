#!/usr/bin/env bash
# Runs the deterministic diagnostic summary packet unit test suite (#35).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_diagnostic_summary.py"
