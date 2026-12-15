#!/usr/bin/env python3
"""Unit tests for slice-gate evidence collection, isolation, and provenance (slice #64)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import REPO_ROOT, VALID_SLICE_MD, add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from collector import (  # noqa: E402
    CollectorError,
    assert_worker_isolated,
    build_isolated_worker_env,
    compute_assignment_digest,
    run_bounded_command,
    verify_evidence_bundle,
)
from contract_parser import parse_slice_contract  # noqa: E402


class Slice64CollectorTests(unittest.TestCase):
    def test_collector_isolates_worker(self) -> None:
        """collector::isolates_worker"""
        dirty_env = {
            "PATH": "/usr/bin:/bin",
            "GITHUB_TOKEN": "ghs_secret",
            "JUDGE_SECRET_SIGNING": "topsecret",
            "VERDICT_STORE_TOKEN": "nope",
            "NEGATIVE_CONTROL_KEY": "hidden",
        }
        clean_env = build_isolated_worker_env(dirty_env)
        assert_worker_isolated(clean_env, ["/tmp/candidate-work"])
        self.assertNotIn("GITHUB_TOKEN", clean_env)
        self.assertNotIn("JUDGE_SECRET_SIGNING", clean_env)

        with self.assertRaises(CollectorError):
            assert_worker_isolated(dirty_env, ["/tmp/candidate-work"])
        with self.assertRaises(CollectorError):
            assert_worker_isolated(clean_env, ["/srv/verdict-store/out.json"])

    def _valid_bundle(self, contract, tree: str, run_id: str) -> dict:
        return {
            "candidate_tree": tree,
            "assignment_digest": compute_assignment_digest(contract),
            "run_id": run_id,
            "trusted_collector_signature": "collector-hmac-v1",
            "items": {
                "1": {
                    "selectors": {
                        "required_measurements::missing_type_size_holds": {
                            "executed_tests": ["required_measurements::missing_type_size_holds"],
                            "skipped": False,
                            "status": "passed",
                            "stdout": "PASS",
                            "stderr": "",
                            "stdout_truncated": False,
                            "stderr_truncated": False,
                        }
                    }
                },
                "2": {
                    "selectors": {
                        "required_measurements::empty_report_names_all": {
                            "executed_tests": ["required_measurements::empty_report_names_all"],
                            "skipped": False,
                            "status": "passed",
                            "stdout": "PASS",
                            "stderr": "",
                            "stdout_truncated": False,
                            "stderr_truncated": False,
                        },
                        "required_measurements::unavailable_results_hold": {
                            "executed_tests": ["required_measurements::unavailable_results_hold"],
                            "skipped": False,
                            "status": "passed",
                            "stdout": "PASS",
                            "stderr": "",
                            "stdout_truncated": False,
                            "stderr_truncated": False,
                        },
                    }
                },
            },
        }

    def test_collector_requires_all_tests(self) -> None:
        """collector::requires_all_tests"""
        contract = parse_slice_contract(
            slice_path="issues/required-measurements/01-check-required-results.md",
            planning_sha="p1",
            markdown=VALID_SLICE_MD,
        )
        bundle = self._valid_bundle(contract, "tree1", "run1")
        verified = verify_evidence_bundle(
            contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=bundle
        )
        self.assertEqual(verified["status"], "verified")

        # Skipped test fails.
        skipped = self._valid_bundle(contract, "tree1", "run1")
        skipped["items"]["1"]["selectors"]["required_measurements::missing_type_size_holds"]["skipped"] = True
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=skipped
            )

        # Missing test fails.
        missing = self._valid_bundle(contract, "tree1", "run1")
        del missing["items"]["2"]["selectors"]["required_measurements::unavailable_results_hold"]
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=missing
            )

        # Ambiguous match (2 tests executed for 1 selector) fails.
        ambig = self._valid_bundle(contract, "tree1", "run1")
        ambig["items"]["1"]["selectors"]["required_measurements::missing_type_size_holds"][
            "executed_tests"
        ] = ["required_measurements::missing_type_size_holds", "other::test"]
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=ambig
            )

    def test_collector_checks_provenance(self) -> None:
        """collector::checks_provenance"""
        contract = parse_slice_contract(
            slice_path="issues/required-measurements/01-check-required-results.md",
            planning_sha="p1",
            markdown=VALID_SLICE_MD,
        )
        # Wrong tree fails.
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract,
                expected_tree="tree_expected",
                expected_run_id="run1",
                bundle=self._valid_bundle(contract, "tree_other", "run1"),
            )
        # Wrong run fails.
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract,
                expected_tree="tree1",
                expected_run_id="run_expected",
                bundle=self._valid_bundle(contract, "tree1", "run_other"),
            )
        # Wrong assignment digest fails.
        bad_assign = self._valid_bundle(contract, "tree1", "run1")
        bad_assign["assignment_digest"] = "0" * 64
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=bad_assign
            )

    def test_collector_rejects_oversized_evidence(self) -> None:
        """collector::rejects_oversized_evidence"""
        contract = parse_slice_contract(
            slice_path="issues/required-measurements/01-check-required-results.md",
            planning_sha="p1",
            markdown=VALID_SLICE_MD,
        )
        # Live bounded command captures truncation flag.
        cap = run_bounded_command(
            [sys.executable, "-c", "print('A' * 500)"],
            cwd=str(REPO_ROOT),
            env=build_isolated_worker_env({"PATH": "/usr/bin:/bin"}),
            max_stream_bytes=64,
        )
        self.assertTrue(cap.stdout_truncated)

        oversized = self._valid_bundle(contract, "tree1", "run1")
        oversized["items"]["1"]["selectors"]["required_measurements::missing_type_size_holds"][
            "stdout_truncated"
        ] = True
        with self.assertRaises(CollectorError):
            verify_evidence_bundle(
                contract=contract, expected_tree="tree1", expected_run_id="run1", bundle=oversized
            )

if __name__ == "__main__":
    unittest.main(verbosity=2)
