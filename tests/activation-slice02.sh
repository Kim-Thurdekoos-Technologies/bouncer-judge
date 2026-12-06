#!/usr/bin/env bash
# Runs Slice 02 (done-when-activation) tests: isolated worker job, privileged verdict job, public log isolation.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_activation_slice02.py"
