#!/usr/bin/env bash
# Runs offline unit tests and CLI self-test for the local Qwen 4 Arena (#82).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_arena.py"
python3 -B "$repo_root/actions/decision-model/arena.py" --self-test > /dev/null
