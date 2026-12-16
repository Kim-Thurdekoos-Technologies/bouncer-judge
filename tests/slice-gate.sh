#!/usr/bin/env bash
# Runs the deterministic slice-gate unit test suite covering slices #30 and #62-#65.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_slice_gate_assignment.py"
python3 -B "$repo_root/tests/test_slice_gate_collector.py"
python3 -B "$repo_root/tests/test_slice_gate_contract_parser.py"
python3 -B "$repo_root/tests/test_slice_gate_strength.py"
python3 -B "$repo_root/tests/test_slice_gate_verdict.py"
python3 -B "$repo_root/tests/test_slice_gate_worker_verdict.py"
