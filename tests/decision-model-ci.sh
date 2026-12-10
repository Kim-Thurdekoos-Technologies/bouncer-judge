#!/usr/bin/env bash
# Runs offline unit tests for privileged decision-model CI Check-Run runner & workflow (#82).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_ci.py"
