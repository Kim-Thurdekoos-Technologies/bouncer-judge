#!/usr/bin/env python3
"""Unit tests for worker mutation-count collection and verdict redaction (slice #65)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import REPO, REPO_ROOT, add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from public_log import assert_public_payload_isolated  # noqa: E402
from verify import VerdictError, run_privileged_verdict  # noqa: E402
from worker_collect import (  # noqa: E402
    collect_worker_evidence,
    parse_cargo_mutants_outcomes_with_counts,
)


class Slice65WorkerVerdictTests(unittest.TestCase):
    def test_worker_and_verdict_zero_viable_enum_redaction(self) -> None:
        """Worker records per-selector counts without patch diffs and verdict fails closed cleanly."""
        sel = "required_measurements::missing_type_size_holds"
        enum_slice_md = (
            "# Enum return slice\n\n## Outcome\n\nReturns custom non-Default enum.\n\n"
            f"## Done when\n\n- Custom enum status is checked.\n  `{sel}`\n\n"
            "## Not in this slice\n\n- Other modules.\n\n## Read first\n\n- AGENTS.md\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mout = root / "mutants.out"
            (mout / "diff").mkdir(parents=True)
            (mout / "diff" / "m1.diff").write_text(
                "--- src/lib.rs\n+++ replace initial_verdict -> Verdict with Default::default()\n"
                "@@ -1,3 +1,3 @@\n-Verdict::Hold\n+Default::default() /* ~ changed by cargo-mutants ~ */\n",
                encoding="utf-8",
            )
            (mout / "outcomes.json").write_text(
                json.dumps(
                    {
                        "outcomes": [
                            {"scenario": "Baseline", "summary": "Success", "log_path": "log/baseline.log"},
                            {
                                "scenario": {"Mutant": {"name": "src/lib.rs:8:5: replace initial_verdict -> Verdict with Default::default()", "replacement": "Default::default()"}},
                                "summary": "Unviable",
                                "diff_path": "diff/m1.diff",
                            },
                            {
                                "scenario": {"Mutant": {"name": "src/lib.rs:14:5: replace fallback_verdict -> Verdict with Default::default()", "replacement": "Default::default()"}},
                                "summary": "Unviable",
                                "diff_path": "diff/m2.diff",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            records, counts = parse_cargo_mutants_outcomes_with_counts(mout, {sel: sel})
            expected_counts = {"viable": 0, "caught": 0, "missed": 0, "unviable": 2, "timeout": 0, "build_error": 0}
            self.assertEqual(counts[sel], expected_counts)

            cand, out_dir = root / "cand", root / "out"
            cand.mkdir()
            collected = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree="1" * 40,
                head_sha="a" * 40,
                base_sha="b" * 40,
                run_id="99111",
                run_attempt=1,
                selectors=[sel],
                selector_commands={sel: [sys.executable, "-c", "print('ok')"]},
                rust_mutations_by_selector=records,
                rust_mutant_counts_by_selector=counts,
            )
            ev_text = (out_dir / "worker-evidence.json").read_text(encoding="utf-8")
            pub_text = (out_dir / "public-summary.json").read_text(encoding="utf-8")
            for forbidden in ("Default::default()", "changed by cargo-mutants", "diff_path", "replace initial_verdict"):
                self.assertNotIn(forbidden, ev_text)
                self.assertNotIn(forbidden, pub_text)
            assert_public_payload_isolated(pub_text)
            self.assertEqual(collected["evidence"]["rust_mutant_counts_by_selector"][sel], expected_counts)

            slice_path = "issues/required-measurements/01-check-required-results.md"
            ctx_obj = {
                "event_name": "pull_request",
                "repository": REPO,
                "pr_number": 711,
                "head_sha": "a" * 40,
                "main_sha": "c" * 40,
                "authoritative_tree": "1" * 40,
                "run_id": "99111",
                "run_attempt": 1,
                "expected_evidence_sha256": collected["evidence_sha256"],
                "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                "deleted_paths": [],
                "commit_messages": [f"Add enum\n\nCloses-slice: {slice_path}"],
                "main_files": {slice_path: enum_slice_md},
                "issue_metadata": {
                    slice_path: {
                        "state": "open",
                        "labels": ["approved-to-build"],
                        "approved_by": "athurdekoos",
                        "approval_credential": "maintainer",
                    }
                },
                "judge_policy": {"pr_assignments": [], "completed_slices": []},
                "controls_path": str(REPO_ROOT / "actions" / "slice-gate" / "policy" / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }
            with self.assertRaises(VerdictError) as vctx:
                run_privileged_verdict(evidence_path=out_dir / "worker-evidence.json", context=ctx_obj, candidate_dir=cand)
            vdiag = vctx.exception.public_diagnostic or ""
            self.assertIn(sel, vdiag)
            self.assertIn("viable=0, unviable=2", vdiag)
            assert_public_payload_isolated(vdiag)

            ctx_path = root / "ctx.json"
            ctx_path.write_text(json.dumps(ctx_obj), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable, str(REPO_ROOT / "actions" / "slice-verdict" / "verify.py"),
                    "--evidence-file", str(out_dir / "worker-evidence.json"),
                    "--context-json", str(ctx_path), "--candidate-dir", str(cand),
                    "--run-id", "99111", "--run-attempt", "1",
                ],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("slice-gate: status=FAIL", proc.stdout)
            self.assertIn("slice-gate: diagnostic=", proc.stdout)
            self.assertIn(sel, proc.stdout)
            self.assertIn("viable=0, unviable=2", proc.stdout)
            assert_public_payload_isolated(proc.stdout)
            self.assertNotIn("Default::default()", proc.stdout)

if __name__ == "__main__":
    unittest.main(verbosity=2)
