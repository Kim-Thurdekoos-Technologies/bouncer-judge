#!/usr/bin/env bash
# Runs the deterministic engine-grade requirements register tests (#54).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_engine_grade_register.py"
