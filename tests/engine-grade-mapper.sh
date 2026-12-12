#!/usr/bin/env bash
# Runs the deterministic engine-grade Rust test claim mapper tests (#55).
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B "$repo_root/tests/test_engine_grade_mapper.py"
