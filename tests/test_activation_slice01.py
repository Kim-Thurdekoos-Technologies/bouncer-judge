#!/usr/bin/env python3
"""Tests for issues/done-when-activation/01-freeze-trial-matrix.md (bouncer#183)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
POLICY_DIR = SLICE_GATE_DIR / "policy"
sys.path.insert(0, str(SLICE_GATE_DIR))

from trial_matrix import (  # noqa: E402
    TrialMatrixError,
    evaluate_cutover_control,
    load_and_validate_trial_matrix,
    load_legacy_inventory,
    run_cutover_negative_control,
    verify_legacy_inventory,
    verify_predeclared_cutover_controls,
    verify_trial_records,
)

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
TREE_A = "1" * 40
CONFIG_DIGEST = "sha256:" + ("9" * 64)

CONFORMING_SLICE = """# Conforming slice

## Outcome

Works deterministically.

## Done when

- Checks the input and rejects bad values.
  `core::checks_input`

## Not in this slice

- Nothing else.

## Read first

- `PLAN.md`
"""

LEGACY_SLICE = """# Legacy slice

## Outcome

Older free-form slice.

## Done when

- Works under original rules without a selector line.

## Not in this slice

- Nothing else.

## Read first

- `PLAN.md`
"""


def _make_passing_records(matrix: dict, phase: str, judge_rev: str = SHA_A) -> list[dict]:
    records = []
    for entry in matrix["phases"][phase]:
        records.append(
            {
                "trial_id": entry["id"],
                "phase": phase,
                "candidate_tree": TREE_A,
                "judge_revision": judge_rev,
                "configuration_digest": CONFIG_DIGEST,
                "runner_host": entry["runner_host"],
                "run_id": f"run-{entry['id'].replace('::', '-')}",
                "expected_outcome": entry["expected_outcome"],
                "actual_outcome": entry["expected_outcome"],
            }
        )
    return records


class ActivationSlice01Tests(unittest.TestCase):
    def test_freezes_trial_matrix(self) -> None:
        """activation::freezes_trial_matrix"""
        matrix = load_and_validate_trial_matrix(POLICY_DIR / "trial-matrix.json")
        self.assertEqual(matrix["schema_version"], 1)
        self.assertEqual(
            matrix["queue_fixture_repository"],
            "Kim-Thurdekoos-Technologies/bouncer-judge-fixture",
        )

        pre_ids = {e["id"] for e in matrix["phases"]["pre_cutover"]}
        cut_ids = {e["id"] for e in matrix["phases"]["cutover"]}
        post_ids = {e["id"] for e in matrix["phases"]["post_cutover"]}

        # Strict non-overlapping partitions with prefix separation.
        self.assertTrue(all(i.startswith("trial::") for i in pre_ids))
        self.assertTrue(all(i.startswith("cutover::") for i in cut_ids))
        self.assertTrue(all(i.startswith("verify::") for i in post_ids))
        self.assertEqual(pre_ids & cut_ids, set())
        self.assertEqual(pre_ids & post_ids, set())
        self.assertEqual(cut_ids & post_ids, set())

        # Mandatory pre-cutover coverage including unapproved, closed-slice replay, override, queue.
        for required in (
            "trial::event_pr_resolution",
            "trial::protected_storage",
            "trial::worker_isolation",
            "trial::isolated_public_logs",
            "trial::passing_candidate",
            "trial::relevant_break",
            "trial::missing_test",
            "trial::build_failure",
            "trial::judge_outage",
            "trial::wrong_slice",
            "trial::closed_slice_replay",
            "trial::unapproved_slice",
            "trial::override_precedence",
            "trial::inaccurate_same_run",
            "trial::stale_planning_head",
            "trial::mixed_merge_group",
        ):
            self.assertIn(required, pre_ids)

        self.assertEqual(
            cut_ids,
            {"cutover::pins_qualified_judge_sha", "cutover::bouncer_pr_lookup"},
        )
        self.assertEqual(
            post_ids,
            {
                "verify::bouncer_push_main_lookup",
                "verify::bouncer_stale_base_blocks",
                "verify::pilot_required_measurements_01",
            },
        )

        # Broken matrices fail closed (wrong prefix, missing mandatory case, duplicate ID).
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad-matrix.json"

            # Wrong phase prefix
            bad = json.loads((POLICY_DIR / "trial-matrix.json").read_text(encoding="utf-8"))
            bad["phases"]["pre_cutover"].append(
                {
                    "id": "verify::wrong_phase",
                    "expected_outcome": "pass",
                    "runner_host": "Kim-Thurdekoos-Technologies/bouncer-judge",
                    "description": "misplaced",
                }
            )
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(TrialMatrixError):
                load_and_validate_trial_matrix(bad_path)

            # Missing closed-slice replay case
            bad2 = json.loads((POLICY_DIR / "trial-matrix.json").read_text(encoding="utf-8"))
            bad2["phases"]["pre_cutover"] = [
                e for e in bad2["phases"]["pre_cutover"] if e["id"] != "trial::closed_slice_replay"
            ]
            bad_path.write_text(json.dumps(bad2), encoding="utf-8")
            with self.assertRaises(TrialMatrixError):
                load_and_validate_trial_matrix(bad_path)

    def test_validates_trial_records(self) -> None:
        """activation::validates_trial_records"""
        matrix = load_and_validate_trial_matrix(POLICY_DIR / "trial-matrix.json")
        good_records = _make_passing_records(matrix, "pre_cutover", judge_rev=SHA_A)

        out = verify_trial_records(
            matrix=matrix,
            records=good_records,
            phase="pre_cutover",
            required_judge_revision=SHA_A,
            required_config_digest=CONFIG_DIGEST,
        )
        self.assertEqual(out["status"], "verified")
        self.assertEqual(out["verified_count"], len(matrix["phases"]["pre_cutover"]))

        # Missing one required trial fails.
        with self.assertRaises(TrialMatrixError) as ctx:
            verify_trial_records(
                matrix=matrix,
                records=good_records[1:],
                phase="pre_cutover",
                required_judge_revision=SHA_A,
                required_config_digest=CONFIG_DIGEST,
            )
        self.assertIn("missing", str(ctx.exception).lower())

        # Missing required fields (tree, judge_revision, configuration_digest, expected, actual) fail.
        for field in (
            "candidate_tree",
            "judge_revision",
            "configuration_digest",
            "expected_outcome",
            "actual_outcome",
        ):
            mutated = json.loads(json.dumps(good_records))
            mutated[0][field] = ""
            with self.assertRaises(TrialMatrixError, msg=f"empty {field} should fail"):
                verify_trial_records(
                    matrix=matrix,
                    records=mutated,
                    phase="pre_cutover",
                    required_judge_revision=SHA_A,
                    required_config_digest=CONFIG_DIGEST,
                )

        # Judge revision mismatch fails.
        wrong_rev = json.loads(json.dumps(good_records))
        wrong_rev[0]["judge_revision"] = SHA_B
        with self.assertRaises(TrialMatrixError):
            verify_trial_records(
                matrix=matrix,
                records=wrong_rev,
                phase="pre_cutover",
                required_judge_revision=SHA_A,
                required_config_digest=CONFIG_DIGEST,
            )

        # Configuration digest mismatch fails.
        wrong_cfg = json.loads(json.dumps(good_records))
        wrong_cfg[0]["configuration_digest"] = "sha256:" + ("0" * 64)
        with self.assertRaises(TrialMatrixError):
            verify_trial_records(
                matrix=matrix,
                records=wrong_cfg,
                phase="pre_cutover",
                required_judge_revision=SHA_A,
                required_config_digest=CONFIG_DIGEST,
            )

        # Actual outcome != expected outcome fails.
        wrong_actual = json.loads(json.dumps(good_records))
        wrong_actual[0]["actual_outcome"] = (
            "fail" if wrong_actual[0]["expected_outcome"] == "pass" else "pass"
        )
        with self.assertRaises(TrialMatrixError):
            verify_trial_records(
                matrix=matrix,
                records=wrong_actual,
                phase="pre_cutover",
                required_judge_revision=SHA_A,
                required_config_digest=CONFIG_DIGEST,
            )

        # Expected outcome disagrees with frozen matrix fails (cannot weaken expected outcome).
        wrong_expected = json.loads(json.dumps(good_records))
        flipped = "fail" if wrong_expected[0]["expected_outcome"] == "pass" else "pass"
        wrong_expected[0]["expected_outcome"] = flipped
        wrong_expected[0]["actual_outcome"] = flipped
        with self.assertRaises(TrialMatrixError):
            verify_trial_records(
                matrix=matrix,
                records=wrong_expected,
                phase="pre_cutover",
                required_judge_revision=SHA_A,
                required_config_digest=CONFIG_DIGEST,
            )

    def test_inventories_legacy_slices(self) -> None:
        """activation::inventories_legacy_slices"""
        inv = load_legacy_inventory(POLICY_DIR / "legacy-slices.json")
        self.assertEqual(inv["schema_version"], 1)
        self.assertEqual(len(inv["entries"]), 15)

        by_path = {e["slice_path"]: e for e in inv["entries"]}
        self.assertEqual(
            by_path["issues/judge-gaps/01-judge-covers-every-file.md"]["disposition"],
            "finish_under_original_rules",
        )
        self.assertEqual(
            by_path["issues/codex-workflow/01-launch.md"]["disposition"],
            "await_amendment",
        )
        self.assertEqual(
            by_path["issues/shape-diff-comment/01-post-or-update.md"]["disposition"],
            "await_amendment",
        )

        # Synthetic repo with all 15 legacy slices + 1 conforming slice passes inventory check.
        main_slices = {p: LEGACY_SLICE for p in by_path}
        main_slices["issues/required-measurements/01-check-required-results.md"] = CONFORMING_SLICE
        summary = verify_legacy_inventory(
            inventory=inv,
            main_slice_markdowns=main_slices,
        )
        self.assertEqual(summary["legacy_count"], 15)
        self.assertEqual(summary["conforming_count"], 1)

        # An unclassified legacy slice on main fails closed.
        main_with_extra = dict(main_slices)
        main_with_extra["issues/unlisted/01-rogue.md"] = LEGACY_SLICE
        with self.assertRaises(TrialMatrixError) as ctx:
            verify_legacy_inventory(inventory=inv, main_slice_markdowns=main_with_extra)
        self.assertIn("unclassified legacy slice", str(ctx.exception).lower())

        # Cutover settlement check: open finish_under_original_rules slice blocks cutover.
        issue_meta = {
            p: {"state": "closed" if e["disposition"] == "finish_under_original_rules" else "open", "labels": []}
            for p, e in by_path.items()
        }
        settled = verify_legacy_inventory(
            inventory=inv,
            main_slice_markdowns=main_slices,
            issue_metadata=issue_meta,
            require_settled=True,
        )
        self.assertTrue(settled["settled"])

        unsettled_meta = json.loads(json.dumps(issue_meta))
        unsettled_meta["issues/judge-gaps/01-judge-covers-every-file.md"]["state"] = "open"
        with self.assertRaises(TrialMatrixError) as ctx:
            verify_legacy_inventory(
                inventory=inv,
                main_slice_markdowns=main_slices,
                issue_metadata=unsettled_meta,
                require_settled=True,
            )
        self.assertIn("unsettled legacy slice", str(ctx.exception).lower())

        # An await_amendment legacy slice carrying approved-to-build blocks cutover.
        bad_label_meta = json.loads(json.dumps(issue_meta))
        bad_label_meta["issues/codex-workflow/01-launch.md"]["labels"] = ["approved-to-build"]
        with self.assertRaises(TrialMatrixError) as ctx:
            verify_legacy_inventory(
                inventory=inv,
                main_slice_markdowns=main_slices,
                issue_metadata=bad_label_meta,
                require_settled=True,
            )
        self.assertIn("await_amendment", str(ctx.exception))

    def test_predeclares_cutover_controls(self) -> None:
        """activation::predeclares_cutover_controls"""
        matrix = load_and_validate_trial_matrix(POLICY_DIR / "trial-matrix.json")
        controls_path = POLICY_DIR / "controls.json"
        controls_data = json.loads(controls_path.read_text(encoding="utf-8"))
        version = controls_data["controls_version"]

        predecl = verify_predeclared_cutover_controls(
            controls_path=controls_path,
            expected_controls_version=version,
            matrix=matrix,
        )
        self.assertEqual(
            set(predecl["cutover_controls"]),
            {"cutover::pins_qualified_judge_sha", "cutover::bouncer_pr_lookup"},
        )

        # Build a valid cutover candidate and verify both cutover controls pass on valid inputs
        # and fail with specific expected assertions on broken cutover inputs.
        inv = load_legacy_inventory(POLICY_DIR / "legacy-slices.json")
        passing_pre = _make_passing_records(matrix, "pre_cutover", judge_rev=SHA_A)
        main_slices = {e["slice_path"]: LEGACY_SLICE for e in inv["entries"]}
        cutover_slice_path = "issues/done-when-activation/04-pin-caller-workflow.md"
        cutover_slice_md = (
            "# Pin Bouncer caller workflow\n\n## Outcome\n\nPins judge.\n\n## Done when\n\n"
            "- Pins qualified judge SHA.\n  `cutover::pins_qualified_judge_sha`\n"
            "- Resolves Bouncer PR lookup.\n  `cutover::bouncer_pr_lookup`\n"
        )
        main_slices[cutover_slice_path] = cutover_slice_md

        issue_meta = {
            e["slice_path"]: {
                "state": "closed" if e["disposition"] == "finish_under_original_rules" else "open",
                "labels": [],
            }
            for e in inv["entries"]
        }
        issue_meta[cutover_slice_path] = {
            "state": "open",
            "labels": ["approved-to-build"],
            "approved_by": "athurdekoos",
            "approval_credential": "maintainer",
        }

        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "bouncer"
            (cand / ".github" / "workflows").mkdir(parents=True)
            (cand / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\njobs:\n  judge:\n"
                f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{SHA_A}\n",
                encoding="utf-8",
            )

            valid_ctx = {
                "changed_paths": [".github/workflows/ci.yml"],
                "deleted_paths": [],
                "matrix_path": str(POLICY_DIR / "trial-matrix.json"),
                "legacy_inventory_path": str(POLICY_DIR / "legacy-slices.json"),
                "trial_records": passing_pre,
                "required_config_digest": CONFIG_DIGEST,
                "main_slice_markdowns": main_slices,
                "issue_metadata": issue_meta,
                "ruleset": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": ["judge / verdict"],
                },
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 210,
                "head_sha": SHA_C,
                "main_sha": SHA_B,
                "commit_messages": [f"Pin caller workflow\n\nCloses-slice: {cutover_slice_path}"],
                "judge_policy": {"pr_assignments": [], "completed_slices": []},
            }

            # 1. Clean cutover::pins_qualified_judge_sha passes.
            res1 = evaluate_cutover_control(
                selector="cutover::pins_qualified_judge_sha",
                controls_path=controls_path,
                expected_controls_version=version,
                candidate_dir=cand,
                context=valid_ctx,
            )
            self.assertEqual(res1["status"], "passed")
            self.assertEqual(res1["pinned_sha"], SHA_A)

            # Negative control 1a: unqualified judge SHA in ci.yml fails with expected assertion.
            (cand / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\njobs:\n  judge:\n"
                f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{SHA_B}\n",
                encoding="utf-8",
            )
            with self.assertRaises(TrialMatrixError) as ctx:
                evaluate_cutover_control(
                    selector="cutover::pins_qualified_judge_sha",
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=valid_ctx,
                )
            self.assertIn(
                controls_data["controls"]["cutover::pins_qualified_judge_sha"][
                    "expected_failed_assertion"
                ],
                str(ctx.exception),
            )

            # Restore valid ci.yml and verify extra changed file, unsettled legacy slice, and non-strict ruleset fail.
            (cand / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\njobs:\n  judge:\n"
                f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{SHA_A}\n",
                encoding="utf-8",
            )
            bad_files_ctx = dict(valid_ctx, changed_paths=[".github/workflows/ci.yml", "README.md"])
            with self.assertRaises(TrialMatrixError):
                evaluate_cutover_control(
                    selector="cutover::pins_qualified_judge_sha",
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=bad_files_ctx,
                )

            # Non-strict ruleset still passes when 'judge / verdict' is required (Decision 2a).
            non_strict_ctx = dict(
                valid_ctx,
                ruleset={
                    "strict_required_status_checks_policy": False,
                    "required_status_checks": ["judge / verdict"],
                },
            )
            res_non_strict = evaluate_cutover_control(
                selector="cutover::pins_qualified_judge_sha",
                controls_path=controls_path,
                expected_controls_version=version,
                candidate_dir=cand,
                context=non_strict_ctx,
            )
            self.assertEqual(res_non_strict["status"], "passed")

            # Ruleset missing required 'judge / verdict' check still fails closed.
            bad_rules_ctx = dict(
                valid_ctx,
                ruleset={
                    "strict_required_status_checks_policy": False,
                    "required_status_checks": ["other-check"],
                },
            )
            with self.assertRaises(TrialMatrixError):
                evaluate_cutover_control(
                    selector="cutover::pins_qualified_judge_sha",
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=bad_rules_ctx,
                )

            # 2. Clean cutover::bouncer_pr_lookup passes.
            res2 = evaluate_cutover_control(
                selector="cutover::bouncer_pr_lookup",
                controls_path=controls_path,
                expected_controls_version=version,
                candidate_dir=cand,
                context=valid_ctx,
            )
            self.assertEqual(res2["status"], "passed")
            self.assertEqual(res2["slice_path"], cutover_slice_path)

            # Negative control 2a: missing Closes-slice trailer fails with expected assertion.
            no_trailer_ctx = dict(valid_ctx, commit_messages=["Pin caller workflow without slice"])
            with self.assertRaises(TrialMatrixError) as ctx:
                evaluate_cutover_control(
                    selector="cutover::bouncer_pr_lookup",
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=no_trailer_ctx,
                )
            self.assertIn(
                controls_data["controls"]["cutover::bouncer_pr_lookup"][
                    "expected_failed_assertion"
                ],
                str(ctx.exception),
            )

            # Negative control 2b: mismatched Closes-slice trailer fails.
            wrong_slice_ctx = dict(
                valid_ctx,
                commit_messages=["Pin\n\nCloses-slice: issues/required-measurements/01-check-required-results.md"],
            )
            with self.assertRaises(TrialMatrixError):
                evaluate_cutover_control(
                    selector="cutover::bouncer_pr_lookup",
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=wrong_slice_ctx,
                )

            # Predeclared behavioral negative controls execute cleanly on disposable copies.
            for sel in ("cutover::pins_qualified_judge_sha", "cutover::bouncer_pr_lookup"):
                neg = run_cutover_negative_control(
                    selector=sel,
                    controls_path=controls_path,
                    expected_controls_version=version,
                    candidate_dir=cand,
                    context=valid_ctx,
                )
                self.assertEqual(neg["kind"], "cutover_negative_control")
                self.assertEqual(
                    neg["matched_assertion"],
                    controls_data["controls"][sel]["expected_failed_assertion"],
                )
            # Original candidate ci.yml stays intact after disposable negative control runs.
            self.assertIn(SHA_A, (cand / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
