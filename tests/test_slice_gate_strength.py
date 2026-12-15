#!/usr/bin/env python3
"""Unit tests for slice-gate mutation strength and negative controls (slice #65)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from contract_parser import parse_slice_contract  # noqa: E402
from public_log import PublicLogError, assert_public_payload_isolated  # noqa: E402
from strength import (  # noqa: E402
    StrengthError,
    verify_contract_strength,
    verify_rust_mutation_records,
)


class Slice65StrengthTests(unittest.TestCase):
    def test_strength_requires_named_assertion(self) -> None:
        """strength::requires_named_assertion"""
        res = verify_rust_mutation_records(
            selector="required_measurements::missing_type_size_holds",
            mutant_records=[
                {
                    "outcome": "CaughtMutant",
                    "failed_tests": ["required_measurements::missing_type_size_holds"],
                    "assertion_reached": True,
                }
            ],
        )
        self.assertEqual(res["caught_mutants"], 1)

        with self.assertRaises(StrengthError):
            verify_rust_mutation_records(
                selector="required_measurements::missing_type_size_holds",
                mutant_records=[{"outcome": "MissedMutant", "failed_tests": []}],
            )

    def test_strength_rejects_other_failures(self) -> None:
        """strength::rejects_other_failures"""
        bad_records = [
            {"outcome": "Unviable", "failed_tests": []},
            {"outcome": "Timeout", "failed_tests": []},
            {
                "outcome": "CaughtMutant",
                "failed_tests": ["some_other_test"],
                "assertion_reached": True,
            },
            {
                "outcome": "CaughtMutant",
                "failed_tests": ["required_measurements::missing_type_size_holds"],
                "assertion_reached": False,
            },
        ]
        with self.assertRaises(StrengthError):
            verify_rust_mutation_records(
                selector="required_measurements::missing_type_size_holds",
                mutant_records=bad_records,
            )

    def test_strength_requires_supported_control(self) -> None:
        """strength::requires_supported_control"""
        script_slice = """# Check issue form

## Outcome

Validator rejects broken documents.

## Done when

- Removing a required heading fails the issue validator.
  `scripts/issue-check.sh`

## Not in this slice

- Other scripts.

## Read first

- AGENTS.md
"""
        contract = parse_slice_contract(
            slice_path="issues/demo/01-check.md",
            planning_sha="p1",
            markdown=script_slice,
        )

        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "cand"
            (cand / "scripts").mkdir(parents=True)
            (cand / "issues" / "demo").mkdir(parents=True)
            (cand / "issues" / "demo" / "01-check.md").write_text(script_slice, encoding="utf-8")

            # Real script that checks for "## Done when" heading.
            checker = cand / "scripts" / "issue-check.sh"
            checker.write_text(
                "#!/usr/bin/env bash\n"
                "grep -q '^## Done when$' issues/demo/01-check.md || { echo 'missing ## Done when'; exit 1; }\n",
                encoding="utf-8",
            )
            checker.chmod(0o755)

            controls_file = Path(tmp) / "controls.json"
            controls_file.write_text(
                json.dumps(
                    {
                        "controls_version": "v1",
                        "controls": {
                            "scripts/issue-check.sh": {
                                "operation": "remove_heading",
                                "target_file": "issues/demo/01-check.md",
                                "heading": "## Done when",
                                "command": ["bash", "scripts/issue-check.sh"],
                                "expected_failed_assertion": "missing ## Done when",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Matching behavioral negative control passes (and leaves candidate intact!).
            out = verify_contract_strength(
                contract=contract,
                rust_mutations_by_selector={},
                controls_path=controls_file,
                pinned_controls_version="v1",
                candidate_dir=cand,
            )
            self.assertEqual(out[0]["matched_assertion"], "missing ## Done when")
            self.assertIn("## Done when", (cand / "issues" / "demo" / "01-check.md").read_text())

            # Generic nonzero exit without expected assertion fails.
            checker.write_text("#!/usr/bin/env bash\necho 'unrelated error'; exit 1\n", encoding="utf-8")
            with self.assertRaises(StrengthError):
                verify_contract_strength(
                    contract=contract,
                    rust_mutations_by_selector={},
                    controls_path=controls_file,
                    pinned_controls_version="v1",
                    candidate_dir=cand,
                )

            # Unsupported selector (absent from pinned controls) stays incomplete.
            controls_file.write_text(
                json.dumps({"controls_version": "v1", "controls": {}}),
                encoding="utf-8",
            )
            with self.assertRaises(StrengthError):
                verify_contract_strength(
                    contract=contract,
                    rust_mutations_by_selector={},
                    controls_path=controls_file,
                    pinned_controls_version="v1",
                    candidate_dir=cand,
                )

    def test_strength_zero_viable_custom_enum_and_counts_validation(self) -> None:
        """Zero-viable custom-enum mutants fail closed with actionable selector + counts and no diff leaks."""
        sel = "enum_status::starts_held"
        unviable_records = [{"outcome": "Unviable", "failed_tests": [], "assertion_reached": False}] * 5
        counts_7 = {"viable": 0, "caught": 0, "missed": 0, "unviable": 7, "timeout": 0, "build_error": 0}
        with self.assertRaises(StrengthError) as ctx:
            verify_rust_mutation_records(selector=sel, mutant_records=unviable_records, mutant_counts=counts_7)
        diag = ctx.exception.public_diagnostic or ""
        self.assertIn(sel, diag)
        self.assertIn("viable=0, unviable=7", diag)
        assert_public_payload_isolated(diag)

        # Weak assertion-free test: viable mutants exist, but selector caught 0.
        weak_counts = {"viable": 3, "caught": 0, "missed": 3, "unviable": 0, "timeout": 0, "build_error": 0}
        with self.assertRaises(StrengthError) as weak_ctx:
            verify_rust_mutation_records(selector=sel, mutant_records=[], mutant_counts=weak_counts)
        weak_diag = weak_ctx.exception.public_diagnostic or ""
        self.assertIn(sel, weak_diag)
        self.assertIn("viable=3, caught=0, missed=3", weak_diag)
        assert_public_payload_isolated(weak_diag)

        # Strong test returns caught count and validated per-selector counts.
        strong_counts = {"viable": 2, "caught": 1, "missed": 1, "unviable": 0, "timeout": 0, "build_error": 0}
        strong_res = verify_rust_mutation_records(
            selector=sel,
            mutant_records=[{"outcome": "CaughtMutant", "failed_tests": [sel], "assertion_reached": True}],
            mutant_counts=strong_counts,
        )
        self.assertEqual(strong_res["caught_mutants"], 1)
        self.assertEqual(strong_res["mutant_counts"], strong_counts)

        # Tampered counts or smuggled diff fields fail closed.
        for bad_counts in (
            {**counts_7, "caught": 1, "viable": 1},
            {**counts_7, "diff": "--- a/lib.rs\n+++ b/lib.rs"},
            {**counts_7, "viable": 5},
            {**counts_7, "unviable": True},
        ):
            with self.assertRaises(StrengthError):
                verify_rust_mutation_records(selector=sel, mutant_records=unviable_records, mutant_counts=bad_counts)

        with self.assertRaises(StrengthError) as smuggle_ctx:
            verify_rust_mutation_records(
                selector=sel,
                mutant_records=[
                    {
                        "outcome": "CaughtMutant",
                        "failed_tests": [sel],
                        "assertion_reached": True,
                        "diff": "--- src/lib.rs\n+++ replace f -> E with Default::default()",
                    }
                ],
            )
        self.assertNotIn("Default::default()", smuggle_ctx.exception.public_diagnostic or "")

        # Public log sanitizer rejects mutation patch diffs and replacement text.
        for leaked_patch in (
            "--- src/lib.rs\n+++ replace initial_verdict -> Verdict with Default::default()\n@@ -1,3 +1,3 @@",
            "pub fn f() -> Verdict { Default::default() /* ~ changed by cargo-mutants ~ */ }",
            "diff --git a/src/lib.rs b/src/lib.rs",
            "mutants.out/diff/src__lib.rs_line_8_col_5.diff",
            "src/lib.rs:8:5: replace initial_verdict -> Verdict with Default::default()",
        ):
            with self.assertRaises(PublicLogError):
                assert_public_payload_isolated(leaked_patch)

if __name__ == "__main__":
    unittest.main(verbosity=2)
