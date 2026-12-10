#!/usr/bin/env bash
# Runs offline unit tests and CLI self-test for the Arena backends and guardrails (#82, #97).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_arena.py"
python3 -B "$repo_root/tests/test_decision_model_arena_backends.py"
python3 -B "$repo_root/actions/decision-model/arena.py" --self-test > /dev/null
