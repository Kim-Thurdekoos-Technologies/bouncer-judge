#!/usr/bin/env bash
# Runs the offline deterministic watch-agents TUI test suite.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)
python3 -B -m unittest discover -s "$repo_root/tests" -p 'test_watch_agents.py' -v
