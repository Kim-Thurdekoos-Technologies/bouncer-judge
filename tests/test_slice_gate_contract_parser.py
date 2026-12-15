#!/usr/bin/env python3
"""Unit tests for slice-gate contract parsing and amendments (slice #63)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import VALID_SLICE_MD, add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from contract_parser import (  # noqa: E402
    ContractError,
    apply_amendment,
    parse_slice_contract,
)


class Slice63ContractParserTests(unittest.TestCase):
    def test_criterion_reads_exact_sentence(self) -> None:
        """criterion::reads_exact_sentence"""
        c = parse_slice_contract(
            slice_path="issues/required-measurements/01-check-required-results.md",
            planning_sha="sha123",
            markdown=VALID_SLICE_MD,
        )
        self.assertEqual(len(c.items), 2)
        self.assertEqual(
            c.items[0].sentence,
            "Missing type size holds the verdict even with unrelated passing results.",
        )
        self.assertEqual(c.items[0].selectors, ("required_measurements::missing_type_size_holds",))
        self.assertEqual(
            c.items[1].selectors,
            (
                "required_measurements::empty_report_names_all",
                "required_measurements::unavailable_results_hold",
            ),
        )

    def test_criterion_rejects_unreadable_contract(self) -> None:
        """criterion::rejects_unreadable_contract"""
        # Empty Done when.
        with self.assertRaises(ContractError):
            parse_slice_contract(
                slice_path="issues/a/01-a.md",
                planning_sha="s1",
                markdown="# Title\n\n## Done when\n\n## Not in this slice\n- None\n",
            )
        # Missing selector line.
        with self.assertRaises(ContractError):
            parse_slice_contract(
                slice_path="issues/a/01-a.md",
                planning_sha="s1",
                markdown="# Title\n\n## Done when\n\n- Only a sentence with `inline` tick.\n",
            )
        # Unrecognized line.
        with self.assertRaises(ContractError):
            parse_slice_contract(
                slice_path="issues/a/01-a.md",
                planning_sha="s1",
                markdown="# Title\n\n## Done when\n\nRandom line\n",
            )

    def test_criterion_tracks_amendment(self) -> None:
        """criterion::tracks_amendment"""
        prior = [{"pr_number": 50, "head_sha": "head_v1", "approval_id": "appr_v1"}]

        # Cannot silently overwrite verdict on head_v1.
        with self.assertRaises(ContractError):
            apply_amendment(
                prior_verdicts=prior,
                pr_number=50,
                head_sha="head_v1",
                old_approval_id="appr_v1",
                new_approval_id="appr_v2",
                supersedes_approval="appr_v1",
            )

        # Unlinked amendment missing supersedes fails.
        with self.assertRaises(ContractError):
            apply_amendment(
                prior_verdicts=prior,
                pr_number=50,
                head_sha="head_v2",
                old_approval_id="appr_v1",
                new_approval_id="appr_v2",
                supersedes_approval=None,
            )

        # Linked amendment on a new head applies cleanly and requires fresh check.
        linked = apply_amendment(
            prior_verdicts=prior,
            pr_number=50,
            head_sha="head_v2",
            old_approval_id="appr_v1",
            new_approval_id="appr_v2",
            supersedes_approval="appr_v1",
        )
        self.assertEqual(linked["approval_id"], "appr_v2")
        self.assertTrue(linked["fresh_check_required"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
