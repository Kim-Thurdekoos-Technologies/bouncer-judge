#!/usr/bin/env python3
"""Live Fastino GLiDE decision-model calibration & option-shuffle eval case (#81).

Invoked by `scripts/eval.sh --live` after container-only `eval.env` (mode 0600,
outside git) has been validated and exported into the process environment.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
sys.path.insert(0, str(DM_DIR))

import calibration  # noqa: E402


def main() -> int:
    workers = os.environ.get("JUDGE_LIVE_WORKERS", "").strip() or "8"
    shuffle_mode = os.environ.get("JUDGE_LIVE_SHUFFLE_MODE", "").strip() or "cyclic"
    argv = [
        "--live",
        "--controls-dir",
        str(REPO_ROOT / "evals" / "controls"),
        "--workers",
        workers,
        "--shuffle-mode",
        shuffle_mode,
        "--report",
    ]
    min_cat_ho_lb = os.environ.get("JUDGE_MIN_CAT_HO_BINOM_LB", "").strip()
    if min_cat_ho_lb:
        argv.extend(["--min-category-held-out-binom-lb", min_cat_ho_lb])
    private_env = os.environ.get("JUDGE_PRIVATE_EVAL_DIR", "").strip()
    if private_env:
        argv.extend(["--private-dir", private_env])
    elif os.path.lexists(calibration.DEFAULT_PRIVATE_LOCKBOX_DIR):
        argv.extend(["--private-dir", str(calibration.DEFAULT_PRIVATE_LOCKBOX_DIR)])
    return calibration.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
