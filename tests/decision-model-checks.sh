#!/usr/bin/env bash
# Runs offline unit tests for shared-state parallel noul checks (#80)
# and verifies all shipped QuestionSpecs pass the 11-Principle Trigger linter.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_checks.py"
python3 -B "$repo_root/actions/decision-model/principles_lint.py" --dir "$repo_root/actions/decision-model/specs" --require-specs
