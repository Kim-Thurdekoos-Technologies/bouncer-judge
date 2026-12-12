#!/usr/bin/env bash
# Runs the offline diagnostic Step Summary pipeline & workflow parity tests (#36).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_diagnostic_summary_pipeline.py"
