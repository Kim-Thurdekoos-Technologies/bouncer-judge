#!/usr/bin/env bash
# Runs the offline deterministic check-marker test suite for scripts/check.sh.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B -m unittest discover -s "$repo_root/tests" -p 'test_check_markers.py' -v
