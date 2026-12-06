#!/usr/bin/env bash
# Runs Slice 01 (done-when-activation) tests: trial matrix, record checker, legacy inventory, cutover controls.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_activation_slice01.py"
