"""Shared paths, sys.path wiring, and fixtures for slice-gate unit tests."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
SLICE_WORKER_DIR = REPO_ROOT / "actions" / "slice-worker"
SLICE_VERDICT_DIR = REPO_ROOT / "actions" / "slice-verdict"

REPO = "Kim-Thurdekoos-Technologies/bouncer"

VALID_SLICE_MD = """# Judge supplied results against the required measurements

## Outcome

A caller of bouncer-core gets a verdict.

## Done when

- Missing type size holds the verdict even with unrelated passing results.
  `required_measurements::missing_type_size_holds`
- An empty report names every missing required measurement.
  `required_measurements::empty_report_names_all` `required_measurements::unavailable_results_hold`

## Not in this slice

- PDF parsing.

## Read first

- AGENTS.md
"""


def add_slice_gate_paths() -> None:
    """Insert slice-gate, slice-worker, and slice-verdict onto sys.path."""
    for directory in (SLICE_GATE_DIR, SLICE_WORKER_DIR, SLICE_VERDICT_DIR):
        path_str = str(directory)
        if path_str not in sys.path:
            sys.path.insert(0, path_str)
