#!/usr/bin/env python3
"""Unit tests for verdict replay guard and verdicts.json validation (issue #30)."""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_TESTS_DIR = Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _slice_gate_helpers import REPO, REPO_ROOT, VALID_SLICE_MD, add_slice_gate_paths  # noqa: E402

add_slice_gate_paths()

from assignment import AssignmentError, resolve_pr_assignment  # noqa: E402
import verify as slice_verdict_verify  # noqa: E402
from verify import (  # noqa: E402
    VerdictError,
    _gh_api_json,
    _load_live_context,
    collect_main_completed_slices,
    load_verdicts_completed_slices,
    run_privileged_verdict,
)
from worker_collect import collect_worker_evidence  # noqa: E402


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
