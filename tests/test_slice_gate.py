#!/usr/bin/env python3
"""Unit tests covering every Done-when selector for slices #62, #63, #64, and #65."""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
for _dir in (
    REPO_ROOT / "actions" / "slice-gate",
    REPO_ROOT / "actions" / "slice-worker",
    REPO_ROOT / "actions" / "slice-verdict",
):
    if str(_dir) not in sys.path:
        sys.path.insert(0, str(_dir))

from assignment import (  # noqa: E402
    AssignmentError,
    resolve_event_assignments,
    resolve_pr_assignment,
)
from collector import (  # noqa: E402
    CollectorError,
    assert_worker_isolated,
    build_isolated_worker_env,
    compute_assignment_digest,
    run_bounded_command,
    verify_evidence_bundle,
)
from contract_parser import (  # noqa: E402
    ContractError,
    apply_amendment,
    parse_slice_contract,
)
from public_log import PublicLogError, assert_public_payload_isolated  # noqa: E402
from strength import (  # noqa: E402
    StrengthError,
    verify_contract_strength,
    verify_rust_mutation_records,
)
import verify as slice_verdict_verify  # noqa: E402
from verify import (  # noqa: E402
    VerdictError,
    _gh_api_json,
    _load_live_context,
    collect_main_completed_slices,
    load_verdicts_completed_slices,
    run_privileged_verdict,
)
from worker_collect import (  # noqa: E402
    collect_worker_evidence,
    parse_cargo_mutants_outcomes_with_counts,
)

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


class Slice62AssignmentTests(unittest.TestCase):
    def test_assignment_requires_authorized_slice(self) -> None:
        """assignment::requires_authorized_slice"""
        slice_path = "issues/required-measurements/01-check-required-results.md"
        main_files = {slice_path: VALID_SLICE_MD}

        # Unauthorized: missing approved-to-build label.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=200,
                head_sha="head1",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Implement check\n\nCloses-slice: {slice_path}"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={slice_path: {"labels": [], "approved_by": "Mia", "approval_credential": "maintainer"}},
                judge_policy={},
            )

        # Unauthorized: label claimed by builder credential.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=200,
                head_sha="head1",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Implement check\n\nCloses-slice: {slice_path}"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={
                    slice_path: {
                        "labels": ["approved-to-build"],
                        "approved_by": "bouncer-builder",
                        "approval_credential": "builder",
                    }
                },
                judge_policy={},
            )

        # Authorized by Mia's approved-to-build label on an open slice.
        res = resolve_pr_assignment(
            event_name="pull_request",
            repository=REPO,
            pr_number=200,
            head_sha="head1",
            changed_paths=["crates/bouncer-core/src/lib.rs"],
            deleted_paths=[],
            commit_messages=[f"Implement check\n\nCloses-slice: {slice_path}"],
            main_sha="main1",
            main_files=main_files,
            issue_metadata={
                slice_path: {
                    "state": "open",
                    "labels": ["approved-to-build"],
                    "approved_by": "Mia",
                    "approval_credential": "maintainer",
                }
            },
            judge_policy={},
        )
        self.assertEqual(res.slice_path, slice_path)
        self.assertEqual(res.planning_sha, "main1")

        # Closed-slice replay fails closed on pull_request (even with approved-to-build label).
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=205,
                head_sha="head5",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Sneaky\n\nCloses-slice: {slice_path}"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={
                    slice_path: {
                        "state": "closed",
                        "labels": ["approved-to-build"],
                        "approved_by": "Mia",
                        "approval_credential": "maintainer",
                    }
                },
                judge_policy={},
            )

        # Missing issue state fails closed on pull_request.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=206,
                head_sha="head6",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Sneaky\n\nCloses-slice: {slice_path}"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={
                    slice_path: {
                        "labels": ["approved-to-build"],
                        "approved_by": "Mia",
                        "approval_credential": "maintainer",
                    }
                },
                judge_policy={},
            )

        # Already-landed slice in completed_slices fails closed on pull_request even if state is open.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=207,
                head_sha="head7",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Replay\n\nCloses-slice: {slice_path}"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={
                    slice_path: {
                        "state": "open",
                        "labels": ["approved-to-build"],
                        "approved_by": "Mia",
                        "approval_credential": "maintainer",
                    }
                },
                judge_policy={"completed_slices": [slice_path]},
            )

        # Conflicting Closes-slice against Mia's explicit judge override fails.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=201,
                head_sha="head2",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=["Wrong\n\nCloses-slice: issues/other/01-other.md"],
                main_sha="main1",
                main_files=main_files,
                issue_metadata={},
                judge_policy={
                    "pr_assignments": [
                        {
                            "repository": REPO,
                            "pr_number": 201,
                            "slice_path": slice_path,
                            "planning_sha": "main1",
                            "approved_by": "Mia",
                            "approval_credential": "maintainer",
                        }
                    ]
                },
            )

    def test_assignment_resolves_each_event(self) -> None:
        """assignment::resolves_each_event"""
        slice_path = "issues/required-measurements/01-check-required-results.md"
        main_files = {slice_path: VALID_SLICE_MD}
        issue_meta = {
            slice_path: {
                "state": "open",
                "labels": ["approved-to-build"],
                "approved_by": "Mia",
                "approval_credential": "maintainer",
            }
        }
        policy: dict = {}

        # Mixed merge_group with one implementation PR and one planning-only PR.
        mg = resolve_event_assignments(
            event_name="merge_group",
            repository=REPO,
            constituent_prs=[
                {
                    "pr_number": 209,
                    "head_sha": "impl_head",
                    "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                    "commit_messages": [f"Done\n\nCloses-slice: {slice_path}"],
                },
                {
                    "pr_number": 210,
                    "head_sha": "plan_head",
                    "changed_paths": ["issues/new-epic/epic.md", "issues/new-epic/01-a.md"],
                    "commit_messages": ["Plan new epic"],
                },
            ],
            main_sha="main1",
            main_files=main_files,
            issue_metadata=issue_meta,
            judge_policy=policy,
        )
        self.assertEqual([r.classification for r in mg], ["implementation", "planning"])

        # Push to main resolves constituent PR cleanly even after issue-sync closes the issue.
        closed_meta = {
            slice_path: {
                "state": "closed",
                "labels": ["approved-to-build"],
                "approved_by": "Mia",
                "approval_credential": "maintainer",
            }
        }
        pushed = resolve_event_assignments(
            event_name="push",
            repository=REPO,
            constituent_prs=[
                {
                    "pr_number": 209,
                    "head_sha": "impl_head",
                    "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                    "commit_messages": [f"Done\n\nCloses-slice: {slice_path}"],
                }
            ],
            main_sha="main1",
            main_files=main_files,
            issue_metadata=closed_meta,
            judge_policy=policy,
        )
        self.assertEqual(pushed[0].event_name, "push")

    def test_assignment_enforces_scope(self) -> None:
        """assignment::enforces_scope"""
        slice_path = "issues/required-measurements/01-check-required-results.md"
        # Unassigned implementation PR fails.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=220,
                head_sha="h1",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=["No trailer"],
                main_sha="m1",
                main_files={slice_path: VALID_SLICE_MD},
                issue_metadata={},
                judge_policy={},
            )

        # Mixed planning + implementation PR fails.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=221,
                head_sha="h2",
                changed_paths=[slice_path, "crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=[f"Mixed\n\nCloses-slice: {slice_path}"],
                main_sha="m1",
                main_files={slice_path: VALID_SLICE_MD},
                issue_metadata={},
                judge_policy={},
            )

        # Native GitHub Override-slice review bound to an earlier head commit is rejected.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=222,
                head_sha="new_head",
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                deleted_paths=[],
                commit_messages=["Hotfix without slice"],
                main_sha="m1",
                main_files={},
                issue_metadata={},
                judge_policy={},
                pr_author="athurdekoos-bot",
                pr_reviews=[
                    {
                        "user_login": "athurdekoos",
                        "state": "APPROVED",
                        "commit_id": "old_head",
                        "body": "Override-slice: stale review",
                    }
                ],
            )

    def test_assignment_validates_retirement(self) -> None:
        """assignment::validates_retirement"""
        base_files = {
            "issues/done-epic/epic.md": "# Done",
            "issues/done-epic/01-a.md": VALID_SLICE_MD,
        }
        retire_policy: dict = {}

        # Open epic cannot be retired.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=230,
                head_sha="ret_head",
                changed_paths=list(base_files.keys()),
                deleted_paths=list(base_files.keys()),
                commit_messages=["Retire"],
                main_sha="m1",
                main_files=base_files,
                issue_metadata={"issues/done-epic/epic.md": {"state": "OPEN"}},
                judge_policy=retire_policy,
            )

        # Partial retirement of closed epic fails.
        with self.assertRaises(AssignmentError):
            resolve_pr_assignment(
                event_name="pull_request",
                repository=REPO,
                pr_number=230,
                head_sha="ret_head",
                changed_paths=["issues/done-epic/01-a.md"],
                deleted_paths=["issues/done-epic/01-a.md"],
                commit_messages=["Partial retire"],
                main_sha="m1",
                main_files=base_files,
                issue_metadata={"issues/done-epic/epic.md": {"state": "CLOSED"}},
                judge_policy=retire_policy,
            )

        # Full approved retirement of closed epic passes.
        res = resolve_pr_assignment(
            event_name="pull_request",
            repository=REPO,
            pr_number=230,
            head_sha="ret_head",
            changed_paths=list(base_files.keys()),
            deleted_paths=list(base_files.keys()),
            commit_messages=["Retire closed epic"],
            main_sha="m1",
            main_files=base_files,
            issue_metadata={"issues/done-epic/epic.md": {"state": "CLOSED"}},
            judge_policy=retire_policy,
        )
        self.assertEqual(res.classification, "retirement")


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


class Slice30MainHistoryReplayGuardTests(unittest.TestCase):
    """Issue #30: main git history closed-slice replay guard and strict verdicts.json validation."""

    SLICE_A = "issues/required-measurements/01-check-required-results.md"
    SLICE_B = "issues/required-measurements/02-report-summary.md"
    SLICE_LEGACY = "issues/legacy-epic/01-old-slice.md"
    HEAD_SHA, BASE_SHA, MAIN_SHA, TREE_SHA = "a" * 40, "b" * 40, "c" * 40, "1" * 40

    def _run_live(
        self,
        *,
        event_name: str,
        target_slice: str,
        main_commits_by_page: dict[int, list[dict]],
        verdicts_doc: dict | None = None,
        issue_state: str = "open",
        pr_number: int = 310,
        commit_api_error: Exception | None = None,
        verify_verdict: bool = True,
    ) -> tuple[dict, dict | None]:
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            cand, out_dir, pol_dir = tmp / "cand", tmp / "out", tmp / "policy"
            for d in (cand, out_dir, pol_dir):
                d.mkdir(parents=True, exist_ok=True)

            real_pol = REPO_ROOT / "actions" / "slice-gate" / "policy"
            for name in ("assignments.json", "controls.json", "legacy-slices.json", "trial-matrix.json", "trial-records.json"):
                (pol_dir / name).write_text((real_pol / name).read_text(encoding="utf-8"), encoding="utf-8")
            (pol_dir / "verdicts.json").write_text(
                json.dumps(verdicts_doc if verdicts_doc is not None else {"schema_version": 1, "verdicts": []}),
                encoding="utf-8",
            )

            selectors = [
                "required_measurements::missing_type_size_holds",
                "required_measurements::empty_report_names_all",
                "required_measurements::unavailable_results_hold",
            ]
            collected = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=self.TREE_SHA,
                head_sha=self.HEAD_SHA,
                base_sha=self.BASE_SHA,
                run_id="99300",
                run_attempt=1,
                selectors=selectors,
                selector_commands={s: [sys.executable, "-c", "print('ok')"] for s in selectors},
                rust_mutations_by_selector={
                    s: [{"outcome": "CaughtMutant", "failed_tests": [s], "assertion_reached": True}]
                    for s in selectors
                },
            )
            ev_path = out_dir / "worker-evidence.json"
            args = argparse.Namespace(
                evidence_file=ev_path,
                context_json=None,
                candidate_dir=cand,
                public_output=None,
                event_name=event_name,
                repository=REPO,
                head_sha=self.HEAD_SHA,
                base_sha=self.BASE_SHA,
                pr_number=str(pr_number) if event_name == "pull_request" else "",
                run_id="99300",
                run_attempt=1,
                expected_evidence_sha256=collected["evidence_sha256"],
            )
            footer = f"_This text is kept in `{target_slice}` on `main`. An edit made here is overwritten._"
            encoded_slice = base64.b64encode(VALID_SLICE_MD.encode("utf-8")).decode("ascii")

            def fake_gh_api(path: str, _token: str):
                if path == f"/repos/{REPO}/git/commits/{self.HEAD_SHA}":
                    return {"sha": self.HEAD_SHA, "tree": {"sha": self.TREE_SHA}}
                if path == f"/repos/{REPO}/git/ref/heads/main":
                    return {"object": {"sha": self.MAIN_SHA}}
                if path.startswith(f"/repos/{REPO}/commits?sha={self.MAIN_SHA}&per_page=100&page="):
                    if commit_api_error is not None:
                        raise commit_api_error
                    return main_commits_by_page.get(int(path.rsplit("page=", 1)[1]), [])
                if path == f"/repos/{REPO}/commits/{self.HEAD_SHA}/pulls":
                    return [{"number": pr_number}]
                if path.startswith(f"/repos/{REPO}/issues?state=all&per_page=100&page="):
                    return (
                        [{"number": 50, "state": issue_state, "body": f"{footer}\n", "labels": [{"name": "approved-to-build"}]}]
                        if path.endswith("page=1")
                        else []
                    )
                if path.startswith(f"/repos/{REPO}/issues/50/events?per_page=100&page="):
                    return (
                        [{"event": "labeled", "label": {"name": "approved-to-build"}, "actor": {"login": "athurdekoos"}}]
                        if path.endswith("page=1")
                        else []
                    )
                if path == f"/repos/{REPO}/contents/{target_slice}?ref={self.MAIN_SHA}":
                    return {"content": encoded_slice}
                if path == f"/repos/{REPO}/rules/branches/main":
                    return []
                if path == f"/repos/{REPO}/contents/.github/workflows/ci.yml?ref={self.HEAD_SHA}":
                    raise VerdictError("not found")
                if path.startswith(f"/repos/{REPO}/pulls/{pr_number}/files?per_page=100&page="):
                    return [{"filename": "crates/bouncer-core/src/lib.rs", "status": "modified"}] if path.endswith("page=1") else []
                if path.startswith(f"/repos/{REPO}/pulls/{pr_number}/commits?per_page=100&page="):
                    return (
                        [
                            {
                                "sha": "d" * 40,
                                "commit": {"message": f"Implement\n\nCloses-slice: {target_slice}", "verification": {"verified": True}},
                                "author": {"login": "athurdekoos-bot"},
                                "committer": {"login": "athurdekoos-bot"},
                            }
                        ]
                        if path.endswith("page=1")
                        else []
                    )
                if path == f"/repos/{REPO}/pulls/{pr_number}":
                    return {"head": {"sha": self.HEAD_SHA}, "user": {"login": "athurdekoos-bot"}}
                if path.startswith(f"/repos/{REPO}/pulls/{pr_number}/reviews?per_page=100&page="):
                    return []
                raise AssertionError(f"unexpected GitHub API path in test: {path}")

            with (
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}),
                mock.patch.object(slice_verdict_verify, "POLICY_DIR", pol_dir),
                mock.patch.object(slice_verdict_verify, "_gh_api_json", side_effect=fake_gh_api),
            ):
                ctx = _load_live_context(args, ev_path)
            res = run_privileged_verdict(evidence_path=ev_path, context=ctx, candidate_dir=cand) if verify_verdict else None
            return ctx, res

    def test_prior_merge_replay_rejected_while_issue_open(self) -> None:
        """PR and merge_group targeting a slice in main Closes-slice history fail closed even when issue is open."""
        page1 = [{"sha": f"{i:040x}", "commit": {"message": f"chore: {i}"}} for i in range(100)]
        page2 = [{"sha": "e" * 40, "commit": {"message": f"Implement\n\nCloses-slice: {self.SLICE_A}\n"}}]
        for event_name in ("pull_request", "merge_group"):
            with self.assertRaises(VerdictError) as cm:
                self._run_live(event_name=event_name, target_slice=self.SLICE_A, main_commits_by_page={1: page1, 2: page2})
            self.assertIn("closed-slice replay", str(cm.exception))

        # Merging verdicts.json completed_slices with main history rejects replay from either source.
        p1 = [{"sha": "f" * 40, "commit": {"message": f"Prior\n\nCloses-slice: {self.SLICE_B}"}}]
        vdoc = {"schema_version": 1, "verdicts": [], "completed_slices": [self.SLICE_A]}
        ctx, _ = self._run_live(
            event_name="pull_request", target_slice=self.SLICE_A, main_commits_by_page={1: p1}, verdicts_doc=vdoc, verify_verdict=False
        )
        self.assertEqual(ctx["constituent_prs"][0]["judge_policy"]["completed_slices"], sorted([self.SLICE_A, self.SLICE_B]))
        with self.assertRaises(VerdictError):
            self._run_live(event_name="pull_request", target_slice=self.SLICE_A, main_commits_by_page={1: p1}, verdicts_doc=vdoc)

        # Multiline or exotic-whitespace Closes-slice cannot bypass main-history replay detection.
        for tricky_msg in (f"Work\n\nCloses-slice:\n{self.SLICE_A}", f"Work\n\nCloses-slice:\xa0{self.SLICE_A}"):
            with self.assertRaises(AssignmentError):
                resolve_pr_assignment(
                    event_name="pull_request",
                    repository=REPO,
                    pr_number=312,
                    head_sha=self.HEAD_SHA,
                    changed_paths=["crates/bouncer-core/src/lib.rs"],
                    deleted_paths=[],
                    commit_messages=[tricky_msg],
                    main_sha=self.MAIN_SHA,
                    main_files={self.SLICE_A: VALID_SLICE_MD},
                    issue_metadata={self.SLICE_A: {"state": "open", "labels": ["approved-to-build"], "approved_by": "athurdekoos", "approval_credential": "maintainer"}},
                    judge_policy={},
                )

    def test_clean_first_time_pr_passes_with_other_slices_on_main(self) -> None:
        """First-time PR passes when main history and verdicts.json only contain other slices."""
        page1 = [
            {"sha": "1" * 40, "commit": {"message": f"Other\n\n  Closes-slice: {self.SLICE_B}"}},
            {"sha": "2" * 40, "commit": {"message": "Docs\n\nCloses-slice: <path>"}},
        ]
        ctx, res = self._run_live(
            event_name="pull_request",
            target_slice=self.SLICE_A,
            main_commits_by_page={1: page1},
            verdicts_doc={"schema_version": 1, "verdicts": [], "completed_slices": [self.SLICE_LEGACY]},
        )
        self.assertEqual(ctx["constituent_prs"][0]["judge_policy"]["completed_slices"], sorted([self.SLICE_B, self.SLICE_LEGACY]))
        assert res is not None
        self.assertEqual(res["overall_status"], "PASS")

    def test_post_merge_push_does_not_falsely_reject_just_landed_slice(self) -> None:
        """Post-merge push to main passes even when main contains the just-landed Closes-slice commit."""
        page1 = [
            {"sha": self.HEAD_SHA, "commit": {"message": f"Merge PR #310\n\nCloses-slice: {self.SLICE_A}"}},
            {"sha": "e" * 40, "commit": {"message": f"Prior\n\nCloses-slice: {self.SLICE_B}"}},
        ]
        for issue_state in ("open", "closed"):
            _, res = self._run_live(event_name="push", target_slice=self.SLICE_A, main_commits_by_page={1: page1}, issue_state=issue_state)
            assert res is not None
            self.assertEqual(res["overall_status"], "PASS")

        with mock.patch.object(slice_verdict_verify, "_gh_api_json", return_value=page1):
            found = collect_main_completed_slices(repo=REPO, main_sha=self.MAIN_SHA, token="t", exclude_shas={self.HEAD_SHA})
        self.assertEqual(found, [self.SLICE_B])

    def test_main_history_bounding_and_api_error_fail_closed(self) -> None:
        """Pagination is bounded by max_pages and API/payload errors fail closed."""
        seen_pages: list[int] = []

        def bounded_api(path: str, _token: str):
            page = int(path.rsplit("page=", 1)[1])
            seen_pages.append(page)
            if page > 2:
                raise AssertionError("exceeded max_pages bound")
            return [{"sha": f"{page}{i:039x}", "commit": {"message": f"p{page}-{i}"}} for i in range(100)]

        with mock.patch.object(slice_verdict_verify, "_gh_api_json", side_effect=bounded_api):
            self.assertEqual(collect_main_completed_slices(repo=REPO, main_sha=self.MAIN_SHA, token="t", max_pages=2), [])
        self.assertEqual(seen_pages, [1, 2])

        with self.assertRaises(VerdictError):
            self._run_live(
                event_name="pull_request",
                target_slice=self.SLICE_A,
                main_commits_by_page={},
                commit_api_error=VerdictError("HTTP 503"),
            )

        for exc in (urllib.error.URLError("down"), http.client.RemoteDisconnected("closed"), TimeoutError("timed out")):
            with mock.patch("urllib.request.urlopen", side_effect=exc), self.assertRaises(VerdictError):
                _gh_api_json(f"/repos/{REPO}/commits?sha={self.MAIN_SHA}", "t")

        for bad_payload in (
            {"message": "rate limit"},
            [],
            ["not-a-dict"],
            [{"sha": "", "commit": {"message": "x"}}],
            [{"sha": "a" * 40, "commit": None}],
            [{"sha": "a" * 40, "commit": {"message": 123}}],
        ):
            with mock.patch.object(slice_verdict_verify, "_gh_api_json", return_value=bad_payload), self.assertRaises(VerdictError):
                collect_main_completed_slices(repo=REPO, main_sha=self.MAIN_SHA, token="t")

    def test_malformed_verdicts_json_fails_closed(self) -> None:
        """Malformed verdicts.json or judge_policy.completed_slices entries fail closed."""
        self.assertIsInstance(load_verdicts_completed_slices(REPO_ROOT / "actions" / "slice-gate" / "policy" / "verdicts.json"), list)

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            with self.assertRaises(VerdictError):
                load_verdicts_completed_slices(tmp / "missing.json")
            bad_json = tmp / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(VerdictError):
                load_verdicts_completed_slices(bad_json)

            malformed_docs = [
                [],
                "oops",
                {"verdicts": []},
                {"schema_version": 2, "verdicts": []},
                {"schema_version": True, "verdicts": []},
                {"schema_version": 1, "verdicts": [], "completed_slice": [self.SLICE_A]},
                {"schema_version": 1, "verdicts": "not-a-list"},
                {"schema_version": 1, "verdicts": ["not-a-dict"]},
                {"schema_version": 1, "verdicts": [{"slice_path": "invalid"}]},
                {"schema_version": 1, "verdicts": [], "completed_slices": self.SLICE_A},
                {"schema_version": 1, "verdicts": [], "completed_slices": None},
                {"schema_version": 1, "verdicts": [], "completed_slices": [123]},
                {"schema_version": 1, "verdicts": [], "completed_slices": [{"slice_path": self.SLICE_A}]},
                {"schema_version": 1, "verdicts": [], "completed_slices": [""]},
                {"schema_version": 1, "verdicts": [], "completed_slices": ["issues/demo/epic.md"]},
                {"schema_version": 1, "verdicts": [], "completed_slices": [f"{self.SLICE_A} "]},
                {"schema_version": 1, "verdicts": [], "completed_slices": [f"{self.SLICE_A}\n"]},
                {"schema_version": 1, "verdicts": [], "completed_slices": ["../etc/passwd"]},
            ]
            for idx, doc in enumerate(malformed_docs):
                p = tmp / f"malformed-{idx}.json"
                p.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(VerdictError, msg=f"doc[{idx}]={doc!r}"):
                    load_verdicts_completed_slices(p)

        with self.assertRaises(VerdictError):
            self._run_live(
                event_name="push",
                target_slice=self.SLICE_A,
                main_commits_by_page={},
                verdicts_doc={"schema_version": 1, "verdicts": [], "completed_slices": ["bad/path"]},
            )

        for bad_completed in (self.SLICE_A, None, [123], ["not-a-slice"], [f"{self.SLICE_A}\n"]):
            with self.assertRaises(AssignmentError):
                resolve_pr_assignment(
                    event_name="pull_request",
                    repository=REPO,
                    pr_number=311,
                    head_sha=self.HEAD_SHA,
                    changed_paths=["crates/bouncer-core/src/lib.rs"],
                    deleted_paths=[],
                    commit_messages=[f"Work\n\nCloses-slice: {self.SLICE_A}"],
                    main_sha=self.MAIN_SHA,
                    main_files={self.SLICE_A: VALID_SLICE_MD},
                    issue_metadata={self.SLICE_A: {"state": "open", "labels": ["approved-to-build"], "approved_by": "athurdekoos", "approval_credential": "maintainer"}},
                    judge_policy={"completed_slices": bad_completed},
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
