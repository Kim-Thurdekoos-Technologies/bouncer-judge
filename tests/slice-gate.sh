#!/usr/bin/env bash
# Runs the deterministic slice-gate unit test suite covering slices #62-#65.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_slice_gate.py"
