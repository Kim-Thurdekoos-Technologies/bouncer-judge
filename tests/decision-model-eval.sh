#!/usr/bin/env bash
# Runs offline unit tests for mutant-triage choice check & golden/control calibration harness (#81),
# plus CLI verification of all shipped QuestionSpecs and offline controls.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_decision_model_eval.py"
python3 -B "$repo_root/tests/test_decision_model_mutant_prefilter.py"
python3 -B "$repo_root/tests/test_decision_model_mutant_tree.py"
python3 -B "$repo_root/tests/test_decision_model_radar.py"
python3 -B "$repo_root/actions/decision-model/principles_lint.py" --dir "$repo_root/actions/decision-model/specs" --require-specs > /dev/null
python3 -B "$repo_root/actions/decision-model/calibration.py" --offline --controls-dir "$repo_root/evals/controls"
python3 -B "$repo_root/actions/decision-model/hard_case_radar.py" --self-test > /dev/null
