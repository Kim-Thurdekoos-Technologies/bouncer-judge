#!/usr/bin/env bash
# Runs the offline end-to-end engine-grade CI worker, verdict, and workflow contract tests (#46).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_engine_grade_ci.py"
