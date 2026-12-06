#!/usr/bin/env bash
# Runs Slice 03 (done-when-activation) qualification trials when rustc is available, plus stored record check.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
if command -v rustc > /dev/null 2>&1; then
  python3 -B "$repo_root/tests/run_qualification_trials.py" --verify-stored-records
else
  echo "qualification-trials: skipping rustc compilation trials (rustc not installed on this runner; run via qualification-trials.yml)"
fi
