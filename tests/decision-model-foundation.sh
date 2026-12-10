#!/usr/bin/env bash
# Runs the offline decision-model foundation unit tests (#79).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_foundation.py"
