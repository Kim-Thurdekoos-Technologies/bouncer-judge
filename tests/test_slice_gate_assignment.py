#!/usr/bin/env python3
"""Unit tests for slice-gate assignment and authorization (slice #62)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import REPO, VALID_SLICE_MD, add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from assignment import (  # noqa: E402
    AssignmentError,
    resolve_event_assignments,
    resolve_pr_assignment,
)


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

if __name__ == "__main__":
    unittest.main(verbosity=2)
