#!/usr/bin/env bash
# Runs offline unit tests for QuestionSpec, 11-Principle Trigger, and 5-stream telemetry,
# and executes the 11-Principle Trigger CLI over actions/decision-model/specs.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_spec_telemetry.py"
python3 -B "$repo_root/actions/decision-model/principles_lint.py" --dir "$repo_root/actions/decision-model/specs"
