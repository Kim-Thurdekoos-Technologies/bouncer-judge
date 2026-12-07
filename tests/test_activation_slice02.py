#!/usr/bin/env python3
"""Tests for issues/done-when-activation/02-wire-slice-gate-workflow.md (bouncer#184)."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
WORKER_DIR = REPO_ROOT / "actions" / "slice-worker"
VERDICT_DIR = REPO_ROOT / "actions" / "slice-verdict"
POLICY_DIR = SLICE_GATE_DIR / "policy"
JUDGE_YML = REPO_ROOT / ".github" / "workflows" / "judge.yml"

for d in (SLICE_GATE_DIR, WORKER_DIR, VERDICT_DIR):
    sys.path.insert(0, str(d))

from public_log import (  # noqa: E402
    PublicLogError,
    assert_public_payload_isolated,
    build_public_summary,
    format_public_log_lines,
)
from verify import VerdictError, _extract_issue_source_path, run_privileged_verdict  # noqa: E402
from worker_collect import collect_worker_evidence, parse_cargo_mutants_outcomes  # noqa: E402

SHA_HEAD = "a" * 40
SHA_BASE = "b" * 40
SHA_MAIN = "c" * 40
TREE_SHA = "1" * 40

SAMPLE_SLICE_PATH = "issues/required-measurements/01-check-required-results.md"
SAMPLE_SLICE_MD = """# Check required results

## Outcome

Rejects missing required measurements.

## Done when

- Missing required measurements fail the check.
  `core::rejects_missing_measurement`

## Not in this slice

- Other modules.

## Read first

- `PLAN.md`
"""


def _extract_job_block(workflow_text: str, job_name: str) -> str:
    lines = workflow_text.splitlines()
    start = None
    for idx, line in enumerate(lines):
        if re.match(rf"^  {re.escape(job_name)}:\s*$", line):
            start = idx
            break
    if start is None:
        return ""
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", line):
            break
        out.append(line)
    return "\n".join(out)


class ActivationSlice02Tests(unittest.TestCase):
    def test_wires_isolated_worker_job(self) -> None:
        """activation::wires_isolated_worker_job"""
        wf = JUDGE_YML.read_text(encoding="utf-8")
        worker_block = _extract_job_block(wf, "slice-worker")
        self.assertTrue(worker_block, "judge.yml must define a 'slice-worker' job")

        # Worker must be pinned by 40-hex SHA, persist-credentials: false, read-only minimal permissions,
        # and have no judge secrets, no private controls, and no verdict storage access.
        self.assertIn("persist-credentials: false", worker_block)
        self.assertRegex(
            worker_block,
            r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/slice-worker@[0-9a-f]{40}",
        )
        self.assertIn("contents: read", worker_block)
        for forbidden in (
            "contents: write",
            "issues: write",
            "pull-requests: write",
            "secrets.",
            "controls.json",
            "verdicts.json",
            "VERDICT_STORE",
            "JUDGE_SECRET",
            "NEGATIVE_CONTROL",
        ):
            self.assertNotIn(forbidden, worker_block)

        # Worker action directory must not bundle private controls or verdict storage files.
        worker_files = {p.name for p in WORKER_DIR.rglob("*") if p.is_file()}
        self.assertNotIn("controls.json", worker_files)
        self.assertNotIn("verdicts.json", worker_files)
        self.assertNotIn("assignments.json", worker_files)

        # Executing the worker strips privileged env vars before running candidate commands.
        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "cand"
            cand.mkdir()
            out_dir = Path(tmp) / "out"
            out_dir.mkdir()

            poisoned_env = {
                "PATH": "/usr/bin:/bin",
                "GITHUB_TOKEN": "ghs_secret_token",
                "GH_TOKEN": "ghp_secret_token",
                "JUDGE_SECRET_KEY": "supersecret",
                "VERDICT_STORE_TOKEN": "storesecret",
                "NEGATIVE_CONTROL_MAP": "private_ctrl",
                "OPENAI_API_KEY": "sk-secret",
            }
            probe_cmd = [
                sys.executable,
                "-c",
                (
                    "import os, sys; "
                    "leaked = [k for k in os.environ if k in ('GITHUB_TOKEN','GH_TOKEN','JUDGE_SECRET_KEY','VERDICT_STORE_TOKEN','NEGATIVE_CONTROL_MAP','OPENAI_API_KEY')]; "
                    "assert not leaked, f'leaked: {leaked}'; "
                    "assert os.environ.get('BOUNCER_JUDGE_ISOLATED_WORKER') == '1'; "
                    "print('isolated ok')"
                ),
            ]
            res = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99001",
                run_attempt=1,
                selectors=["core::rejects_missing_measurement"],
                selector_commands={"core::rejects_missing_measurement": probe_cmd},
                rust_mutations_by_selector={
                    "core::rejects_missing_measurement": [
                        {
                            "outcome": "CaughtMutant",
                            "failed_tests": ["core::rejects_missing_measurement"],
                            "assertion_reached": True,
                        }
                    ]
                },
                base_env=poisoned_env,
            )
            self.assertEqual(res["evidence"]["candidate_tree"], TREE_SHA)
            self.assertEqual(res["evidence"]["run_id"], "99001")
            self.assertEqual(
                res["evidence"]["selectors"]["core::rejects_missing_measurement"]["status"],
                "passed",
            )
            ev_bytes = (out_dir / "worker-evidence.json").read_bytes()
            self.assertEqual(res["evidence_sha256"], hashlib.sha256(ev_bytes).hexdigest())

    def test_wires_privileged_verdict_job(self) -> None:
        """activation::wires_privileged_verdict_job"""
        wf = JUDGE_YML.read_text(encoding="utf-8")
        verdict_job = _extract_job_block(wf, "slice-verdict")
        final_verdict = _extract_job_block(wf, "verdict")

        self.assertTrue(verdict_job, "judge.yml must define a 'slice-verdict' job")
        self.assertIn("slice-worker", verdict_job)
        self.assertRegex(
            verdict_job,
            r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/slice-verdict@[0-9a-f]{40}",
        )
        # Privileged verdict job must NEVER execute PR code (no cargo, no candidate scripts/ci.sh).
        for forbidden_exec in ("cargo ", "scripts/ci.sh", "rustup "):
            self.assertNotIn(forbidden_exec, verdict_job)

        # Required final `verdict` job (`judge / verdict`) must depend on both slice-worker and slice-verdict.
        self.assertIn("slice-worker", final_verdict)
        self.assertIn("slice-verdict", final_verdict)

        # End-to-end privileged verdict verification: binds provenance and fails closed on breaks.
        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "cand"
            cand.mkdir()
            out_dir = Path(tmp) / "out"
            out_dir.mkdir()

            collected = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99002",
                run_attempt=1,
                selectors=["core::rejects_missing_measurement"],
                selector_commands={
                    "core::rejects_missing_measurement": [sys.executable, "-c", "print('ok')"]
                },
                rust_mutations_by_selector={
                    "core::rejects_missing_measurement": [
                        {
                            "outcome": "CaughtMutant",
                            "failed_tests": ["core::rejects_missing_measurement"],
                            "assertion_reached": True,
                        }
                    ]
                },
            )
            ev_path = out_dir / "worker-evidence.json"

            base_ctx = {
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 301,
                "head_sha": SHA_HEAD,
                "main_sha": SHA_MAIN,
                "authoritative_tree": TREE_SHA,
                "run_id": "99002",
                "run_attempt": 1,
                "expected_evidence_sha256": collected["evidence_sha256"],
                "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                "deleted_paths": [],
                "commit_messages": [f"Implement check\n\nCloses-slice: {SAMPLE_SLICE_PATH}"],
                "main_files": {SAMPLE_SLICE_PATH: SAMPLE_SLICE_MD},
                "issue_metadata": {
                    SAMPLE_SLICE_PATH: {
                        "state": "open",
                        "labels": ["approved-to-build"],
                        "approved_by": "athurdekoos",
                        "approval_credential": "maintainer",
                    }
                },
                "judge_policy": {"pr_assignments": [], "completed_slices": []},
                "controls_path": str(POLICY_DIR / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }

            ok = run_privileged_verdict(
                evidence_path=ev_path,
                context=base_ctx,
                candidate_dir=cand,
            )
            self.assertEqual(ok["overall_status"], "PASS")
            self.assertEqual(ok["candidate_tree"], TREE_SHA)

            # Tampered evidence digest fails closed.
            bad_digest = dict(base_ctx, expected_evidence_sha256="0" * 64)
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bad_digest, candidate_dir=cand)

            # Mismatched authoritative tree fails closed.
            bad_tree = dict(base_ctx, authoritative_tree="2" * 40)
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bad_tree, candidate_dir=cand)

            # Missing selector in worker evidence fails closed.
            missing_ev = json.loads(ev_path.read_text(encoding="utf-8"))
            missing_ev["selectors"] = {}
            bad_ev_path = out_dir / "missing.json"
            bad_ev_bytes = json.dumps(missing_ev).encode("utf-8")
            bad_ev_path.write_bytes(bad_ev_bytes)
            bad_ctx = dict(base_ctx, expected_evidence_sha256=hashlib.sha256(bad_ev_bytes).hexdigest())
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=bad_ev_path, context=bad_ctx, candidate_dir=cand)

            # Unverified / weak test (empty mutation records) fails closed.
            weak_ev = json.loads(ev_path.read_text(encoding="utf-8"))
            weak_ev["rust_mutations_by_selector"] = {"core::rejects_missing_measurement": []}
            weak_path = out_dir / "weak.json"
            weak_bytes = json.dumps(weak_ev).encode("utf-8")
            weak_path.write_bytes(weak_bytes)
            weak_ctx = dict(base_ctx, expected_evidence_sha256=hashlib.sha256(weak_bytes).hexdigest())
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=weak_path, context=weak_ctx, candidate_dir=cand)

            # Missing evidence file fails closed.
            with self.assertRaises(VerdictError):
                run_privileged_verdict(
                    evidence_path=out_dir / "nonexistent.json",
                    context=base_ctx,
                    candidate_dir=cand,
                )

            # Footer parser matches scripts/issue-sync.sh exact footer format.
            body_with_sync_footer = (
                "## Outcome\n\nPins judge.\n\n"
                "_This text is kept in `issues/done-when-activation/04-pin-caller-workflow.md` on `main`. "
                "An edit made here is overwritten._\n"
            )
            self.assertEqual(
                _extract_issue_source_path(body_with_sync_footer),
                "issues/done-when-activation/04-pin-caller-workflow.md",
            )
            self.assertEqual(_extract_issue_source_path("No footer here"), "")

    def test_wires_public_log_isolation(self) -> None:
        """activation::wires_public_log_isolation"""
        controls = json.loads((POLICY_DIR / "controls.json").read_text(encoding="utf-8"))
        private_markers: list[str] = []
        for spec in controls["controls"].values():
            for key in ("expected_failed_assertion", "operation", "heading", "find", "replace"):
                val = spec.get(key)
                if isinstance(val, str) and val.strip():
                    private_markers.append(val.strip())

        summary = build_public_summary(
            run_id="99003",
            candidate_tree=TREE_SHA,
            attempt_count=1,
            overall_status="PASS",
            items=[
                {
                    "item": 1,
                    "status": "PASS",
                    "test_names": ["core::rejects_missing_measurement"],
                    "attempt_count": 1,
                    # Extra private fields passed by caller must be stripped by build_public_summary!
                    "expected_failed_assertion": 'the heading "## Done when" is missing',
                    "operation": "remove_heading",
                    "raw_stdout": "internal control output",
                }
            ],
        )

        # Public summary JSON must contain ONLY allowed public keys.
        self.assertEqual(
            set(summary.keys()),
            {"schema_version", "run_id", "candidate_tree", "attempt_count", "overall_status", "items"},
        )
        self.assertEqual(
            set(summary["items"][0].keys()),
            {"item", "status", "test_names", "attempt_count"},
        )

        serialized = json.dumps(summary, sort_keys=True)
        lines = format_public_log_lines(summary)
        combined_public = serialized + "\n" + "\n".join(lines)

        assert_public_payload_isolated(combined_public, private_markers)
        self.assertTrue(
            any(
                "item=1" in ln
                and "status=PASS" in ln
                and "core::rejects_missing_measurement" in ln
                and "attempts=1" in ln
                for ln in lines
            )
        )

        # Leaking any private negative-control detail into public output must be caught.
        for leaked_sample in (
            'slice-gate: failed: the heading "## Done when" is missing',
            "slice-gate: ran operation=remove_heading on controls.json",
            "slice-gate: NEGATIVE_CONTROL_SPEC=unqualified_judge_pin",
        ):
            with self.assertRaises(PublicLogError):
                assert_public_payload_isolated(leaked_sample, private_markers)

        # Workflow artifact upload in judge.yml must upload only the isolated artifact directory/files.
        wf = JUDGE_YML.read_text(encoding="utf-8")
        self.assertIn("actions/upload-artifact@", wf)
        self.assertIn("actions/download-artifact@", wf)
        self.assertNotIn("controls.json", _extract_job_block(wf, "slice-worker"))

    def test_parses_cargo_mutants_outcomes_per_selector(self) -> None:
        """Parses cargo-mutants v27 outcomes.json + nextest logs per Rust selector."""
        with tempfile.TemporaryDirectory() as tmp:
            mout = Path(tmp) / "mutants.out"
            log_dir = mout / "log"
            log_dir.mkdir(parents=True)

            # Mutant 1: caught by both sel_a (Rust 1.100 tid format) and sel_b (ANSI colored log).
            (log_dir / "m1.log").write_text(
                "\x1b[31mFAIL\x1b[0m [   0.002s] (1/2) bouncer-core required_measurements::missing_type_size_holds\n"
                "--- STDOUT: bouncer-core required_measurements::missing_type_size_holds ---\n"
                "test required_measurements::missing_type_size_holds ... FAILED\n"
                "---- required_measurements::missing_type_size_holds stdout ----\n"
                "thread 'required_measurements::missing_type_size_holds' (12345) panicked at crates/bouncer-core/src/lib.rs:42:9:\n"
                "assertion `left == right` failed\n"
                "FAIL [   0.003s] (2/2) bouncer-core tests::required_measurements::empty_report_names_all\n"
                "---- tests::required_measurements::empty_report_names_all stdout ----\n"
                "thread 'tests::required_measurements::empty_report_names_all' panicked at crates/bouncer-core/src/lib.rs:58:9:\n"
                "assertion failed\n",
                encoding="utf-8",
            )
            # Mutant 2: sel_c failed without reaching any assertion (e.g. harness crash).
            (log_dir / "m2.log").write_text(
                "FAIL [   0.001s] bouncer-core required_measurements::no_assert_test\n"
                "killed by signal\n",
                encoding="utf-8",
            )
            (mout / "outcomes.json").write_text(
                json.dumps(
                    {
                        "outcomes": [
                            {"scenario": "Baseline", "summary": "Success", "log_path": "log/baseline.log"},
                            {"scenario": {"Mutant": {"function": "judge"}}, "summary": "CaughtMutant", "log_path": "log/m1.log"},
                            {"scenario": {"Mutant": {"function": "helper"}}, "summary": "CaughtMutant", "log_path": "log/m2.log"},
                            {"scenario": {"Mutant": {"function": "other"}}, "summary": "MissedMutant", "log_path": "log/m3.log"},
                            {"scenario": {"Mutant": {"function": "bad"}}, "summary": "Unviable", "log_path": "log/m4.log"},
                        ]
                    }
                ),
                encoding="utf-8",
            )

            parsed = parse_cargo_mutants_outcomes(
                mout,
                {
                    "required_measurements::missing_type_size_holds": "required_measurements::missing_type_size_holds",
                    "required_measurements::empty_report_names_all": "tests::required_measurements::empty_report_names_all",
                    "required_measurements::no_assert_test": "required_measurements::no_assert_test",
                    "required_measurements::uncaught_test": "required_measurements::uncaught_test",
                },
            )
            self.assertEqual(
                parsed["required_measurements::missing_type_size_holds"],
                [
                    {
                        "outcome": "CaughtMutant",
                        "failed_tests": ["required_measurements::missing_type_size_holds"],
                        "assertion_reached": True,
                    }
                ],
            )
            self.assertEqual(
                parsed["required_measurements::empty_report_names_all"],
                [
                    {
                        "outcome": "CaughtMutant",
                        "failed_tests": ["required_measurements::empty_report_names_all"],
                        "assertion_reached": True,
                    }
                ],
            )
            # Failed without assertion must have assertion_reached=False (rejected by strength.py).
            self.assertEqual(
                parsed["required_measurements::no_assert_test"][0]["assertion_reached"],
                False,
            )
            # Selector catching zero mutants gets non-caught fallback records (rejected by strength.py).
            self.assertTrue(
                all(r["outcome"] != "CaughtMutant" for r in parsed["required_measurements::uncaught_test"])
            )

    def test_judge_pin_update_requires_maintainer_policy_and_cutover_control(self) -> None:
        """Authorizes .github/workflows/ci.yml-only pin bumps only via Mia policy + qualified records."""
        records_data = json.loads((POLICY_DIR / "trial-records.json").read_text(encoding="utf-8"))
        inv_data = json.loads((POLICY_DIR / "legacy-slices.json").read_text(encoding="utf-8"))
        qual_rev = records_data["qualified_judge_revision"]
        cfg_digest = records_data["configuration_digest"]

        with tempfile.TemporaryDirectory() as tmp:
            cand = Path(tmp) / "cand"
            (cand / ".github" / "workflows").mkdir(parents=True)
            (cand / ".github" / "workflows" / "ci.yml").write_text(
                "name: ci\njobs:\n  judge:\n"
                f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{qual_rev}\n",
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "out"
            col = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99010",
                run_attempt=1,
                selectors=[],
                changed_paths=[".github/workflows/ci.yml"],
            )
            ev_path = out_dir / "worker-evidence.json"

            main_slices = {
                e["slice_path"]: "# Legacy\n\n## Outcome\n\nOld.\n\n## Done when\n\n- Old.\n"
                for e in inv_data["entries"]
            }
            issue_meta = {
                e["slice_path"]: {
                    "state": "closed" if e["disposition"] == "finish_under_original_rules" else "open",
                    "labels": [],
                }
                for e in inv_data["entries"]
            }
            base_ctx = {
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 505,
                "head_sha": SHA_HEAD,
                "main_sha": SHA_MAIN,
                "authoritative_tree": TREE_SHA,
                "run_id": "99010",
                "run_attempt": 1,
                "expected_evidence_sha256": col["evidence_sha256"],
                "changed_paths": [".github/workflows/ci.yml"],
                "deleted_paths": [],
                "commit_messages": ["Pin bouncer-judge caller workflow for #187"],
                "main_files": main_slices,
                "main_slice_markdowns": main_slices,
                "issue_metadata": issue_meta,
                "matrix_path": str(POLICY_DIR / "trial-matrix.json"),
                "legacy_inventory_path": str(POLICY_DIR / "legacy-slices.json"),
                "trial_records": records_data["records"],
                "required_config_digest": cfg_digest,
                "qualified_judge_revision": qual_rev,
                "called_judge_workflow_sha": qual_rev,
                "ruleset": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": ["judge / verdict"],
                },
                "judge_policy": {
                    "pr_assignments": [],
                    "completed_slices": [],
                    "qualified_judge_revision": qual_rev,
                    "judge_pin_updates": [
                        {
                            "repository": "Kim-Thurdekoos-Technologies/bouncer",
                            "target_judge_revision": qual_rev,
                            "approved_by": "athurdekoos",
                            "approval_credential": "maintainer",
                        }
                    ],
                },
                "controls_path": str(POLICY_DIR / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }

            ok = run_privileged_verdict(evidence_path=ev_path, context=base_ctx, candidate_dir=cand)
            self.assertEqual(ok["overall_status"], "PASS")
            self.assertEqual(ok["items"][0]["test_names"], ["cutover::pins_qualified_judge_sha"])

            # Empty judge_pin_updates falls through to governance lane (native GitHub owner review).
            no_pol = dict(base_ctx, judge_policy={"pr_assignments": [], "completed_slices": [], "qualified_judge_revision": qual_rev, "judge_pin_updates": []})
            ok_gov = run_privileged_verdict(evidence_path=ev_path, context=no_pol, candidate_dir=cand)
            self.assertEqual(ok_gov["overall_status"], "PASS")
            self.assertEqual(ok_gov["items"][0]["test_names"], ["governance::approved"])

            # Bot actor inside explicit judge_pin_updates fails closed.
            bot_pol = dict(
                base_ctx,
                judge_policy={
                    "pr_assignments": [],
                    "completed_slices": [],
                    "qualified_judge_revision": qual_rev,
                    "judge_pin_updates": [
                        {
                            "repository": "Kim-Thurdekoos-Technologies/bouncer",
                            "target_judge_revision": qual_rev,
                            "approved_by": "athurdekoos-bot",
                            "approval_credential": "maintainer",
                        }
                    ],
                },
            )
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bot_pol, candidate_dir=cand)

            # Mixing ci.yml (governance) with crates/ (product) fails closed.
            extra_file = dict(base_ctx, changed_paths=[".github/workflows/ci.yml", "crates/bouncer-core/src/lib.rs"])
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=extra_file, candidate_dir=cand)

    def test_pr_override_requires_exact_maintainer_blob_binding(self) -> None:
        blob_sha = "cf004d1af885b46e85c125dba4f3e2030b68303f"
        other_blob = "0" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cand = root / "candidate"
            out_dir = root / "worker_out"
            src = cand / "crates" / "bouncer-core" / "src" / "lib.rs"
            src.parent.mkdir(parents=True)
            src.write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")

            col = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99020",
                run_attempt=1,
                selectors=[],
                changed_paths=["crates/bouncer-core/src/lib.rs"],
            )
            ev_path = out_dir / "worker-evidence.json"

            override_entry = {
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 207,
                "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                "deleted_paths": [],
                "file_blob_shas": {"crates/bouncer-core/src/lib.rs": blob_sha},
                "approved_by": "athurdekoos",
                "approval_credential": "maintainer",
                "reason": "Emergency product hotfix without slice",
            }
            base_ctx = {
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 207,
                "head_sha": SHA_HEAD,
                "main_sha": SHA_MAIN,
                "authoritative_tree": TREE_SHA,
                "run_id": "99020",
                "run_attempt": 1,
                "expected_evidence_sha256": col["evidence_sha256"],
                "changed_paths": ["crates/bouncer-core/src/lib.rs"],
                "deleted_paths": [],
                "changed_file_blobs": {"crates/bouncer-core/src/lib.rs": blob_sha},
                "commit_messages": ["Emergency product hotfix"],
                "main_files": {},
                "issue_metadata": {},
                "judge_policy": {
                    "pr_assignments": [],
                    "completed_slices": [],
                    "pr_overrides": [override_entry],
                },
                "controls_path": str(POLICY_DIR / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }

            ok = run_privileged_verdict(evidence_path=ev_path, context=base_ctx)
            self.assertEqual(ok["overall_status"], "PASS")
            self.assertEqual(ok["items"][0]["test_names"], ["pr_override::approved"])

            # Post-merge push event resolves the same approved PR override.
            push_ctx = dict(base_ctx, event_name="push")
            ok_push = run_privileged_verdict(evidence_path=ev_path, context=push_ctx)
            self.assertEqual(ok_push["overall_status"], "PASS")

            # 1-byte file edit (blob SHA mismatch) fails closed.
            bad_blob = dict(base_ctx, changed_file_blobs={"crates/bouncer-core/src/lib.rs": other_blob})
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bad_blob)

            # Missing changed_file_blobs fails closed.
            no_blobs = dict(base_ctx, changed_file_blobs=None)
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=no_blobs)

            # Different PR number fails closed (product PR has no slice or override).
            other_pr = dict(base_ctx, pr_number=208)
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=other_pr)

            # Extra changed file fails closed.
            extra_path = dict(
                base_ctx,
                changed_paths=["crates/bouncer-core/src/lib.rs", "crates/bouncer-cli/src/main.rs"],
                changed_file_blobs={
                    "crates/bouncer-core/src/lib.rs": blob_sha,
                    "crates/bouncer-cli/src/main.rs": other_blob,
                },
            )
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=extra_path)

            # Bot actor fails closed.
            bot_entry = dict(override_entry, approved_by="athurdekoos-bot")
            bot_ctx = dict(base_ctx, judge_policy={"pr_assignments": [], "completed_slices": [], "pr_overrides": [bot_entry]})
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bot_ctx)

            # Missing reason fails closed.
            no_reason = dict(override_entry, reason="   ")
            no_reason_ctx = dict(base_ctx, judge_policy={"pr_assignments": [], "completed_slices": [], "pr_overrides": [no_reason]})
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=no_reason_ctx)

            # Conflicting Closes-slice fails closed.
            with_slice = dict(
                base_ctx,
                commit_messages=["Fix crate\n\nCloses-slice: issues/required-measurements/01-check-required-results.md"],
            )
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=with_slice)

    def test_governance_and_planning_lanes_use_native_github_owner_review(self) -> None:
        """Governance, docs, hook+test, and planning PRs pass without judge-side approval commits."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cand = root / "candidate"
            cand.mkdir()
            out_dir = root / "worker_out"
            col = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99040",
                run_attempt=1,
                selectors=[],
                changed_paths=[".agents/hooks/worktree-guard.sh", "scripts/tests/guards.sh"],
            )
            ev_path = out_dir / "worker-evidence.json"

            # 1. Hook fix + its tests passes in governance lane with empty judge policy.
            gov_ctx = {
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 250,
                "head_sha": SHA_HEAD,
                "main_sha": SHA_MAIN,
                "authoritative_tree": TREE_SHA,
                "run_id": "99040",
                "run_attempt": 1,
                "expected_evidence_sha256": col["evidence_sha256"],
                "changed_paths": [".agents/hooks/worktree-guard.sh", "scripts/tests/guards.sh"],
                "deleted_paths": [],
                "commit_messages": ["Fix worktree-guard and add regression tests"],
                "main_files": {},
                "issue_metadata": {},
                "judge_policy": {},
                "controls_path": str(POLICY_DIR / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }
            res_gov = run_privileged_verdict(evidence_path=ev_path, context=gov_ctx)
            self.assertEqual(res_gov["overall_status"], "PASS")
            self.assertEqual(res_gov["items"][0]["test_names"], ["governance::approved"])

            # 2. Coherent governance PR (ADR + docs + AGENTS.md + CODEOWNERS) passes.
            adr_ctx = dict(
                gov_ctx,
                changed_paths=[
                    "docs/adr/0005-builder-identity-and-judge-enforcement.md",
                    "docs/development.md",
                    "AGENTS.md",
                    ".github/CODEOWNERS",
                ],
            )
            res_adr = run_privileged_verdict(evidence_path=ev_path, context=adr_ctx)
            self.assertEqual(res_adr["overall_status"], "PASS")
            self.assertEqual(res_adr["items"][0]["test_names"], ["governance::approved"])

            # 3. Planning-only PR passes natively without planning_approvals in bouncer-judge.
            plan_ctx = dict(
                gov_ctx,
                changed_paths=["issues/demo/epic.md", "issues/demo/01-first.md"],
            )
            res_plan = run_privileged_verdict(evidence_path=ev_path, context=plan_ctx)
            self.assertEqual(res_plan["overall_status"], "PASS")
            self.assertEqual(res_plan["items"][0]["test_names"], ["planning::approved"])

            # 4. Product PR with native @athurdekoos APPROVED review + Override-slice passes.
            prod_ctx = dict(
                gov_ctx,
                changed_paths=["crates/bouncer-core/src/lib.rs"],
                commit_messages=["Hotfix without slice"],
                pr_author="athurdekoos-bot",
                pr_reviews=[
                    {
                        "user_login": "athurdekoos",
                        "state": "APPROVED",
                        "commit_id": SHA_HEAD,
                        "body": "Looks good.\nOverride-slice: urgent hotfix approved by Mia",
                    }
                ],
            )
            res_override = run_privileged_verdict(evidence_path=ev_path, context=prod_ctx)
            self.assertEqual(res_override["overall_status"], "PASS")
            self.assertEqual(res_override["items"][0]["test_names"], ["pr_override::approved"])

            # 5. Native override fails closed on bot reviewer, stale commit_id, missing reason, or non-APPROVED state.
            for label, bad_rev in (
                ("bot reviewer", {"user_login": "athurdekoos-bot", "state": "APPROVED", "commit_id": SHA_HEAD, "body": "Override-slice: spoof"}),
                ("stale commit", {"user_login": "athurdekoos", "state": "APPROVED", "commit_id": SHA_BASE, "body": "Override-slice: old"}),
                ("plain approval without Override-slice", {"user_login": "athurdekoos", "state": "APPROVED", "commit_id": SHA_HEAD, "body": "LGTM"}),
                ("comment-only review", {"user_login": "athurdekoos", "state": "COMMENTED", "commit_id": SHA_HEAD, "body": "Override-slice: nope"}),
            ):
                with self.assertRaises(VerdictError, msg=f"expected failure for {label}"):
                    run_privileged_verdict(evidence_path=ev_path, context=dict(prod_ctx, pr_reviews=[bad_rev]))

            # 6. Maintainer-authored verified PR with Override-slice commit trailer passes; unverified fails.
            maint_ctx = dict(
                prod_ctx,
                pr_author="athurdekoos",
                pr_reviews=[],
                pr_commits_all_maintainer_verified=True,
                commit_messages=["Hotfix\n\nOverride-slice: direct maintainer fix"],
            )
            res_maint = run_privileged_verdict(evidence_path=ev_path, context=maint_ctx)
            self.assertEqual(res_maint["overall_status"], "PASS")
            self.assertEqual(res_maint["items"][0]["test_names"], ["pr_override::approved"])

            with self.assertRaises(VerdictError):
                run_privileged_verdict(
                    evidence_path=ev_path,
                    context=dict(maint_ctx, pr_commits_all_maintainer_verified=False),
                )

            # 7. Native Override-slice never bypasses an explicit Closes-slice trailer.
            with self.assertRaises(VerdictError):
                run_privileged_verdict(
                    evidence_path=ev_path,
                    context=dict(prod_ctx, commit_messages=[f"Work\n\nCloses-slice: {SAMPLE_SLICE_PATH}"]),
                )

    def test_planning_approval_blob_binding_survives_main_merge_and_rejects_tamper(self) -> None:
        epic_path = "issues/demo-epic/epic.md"
        slice_path = "issues/demo-epic/01-first.md"
        epic_blob = "a" * 40
        slice_blob = "b" * 40
        other_blob = "c" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cand = root / "candidate"
            out_dir = root / "worker_out"
            (cand / "issues" / "demo-epic").mkdir(parents=True)
            (cand / epic_path).write_text("# Demo\n", encoding="utf-8")
            (cand / slice_path).write_text("# First\n", encoding="utf-8")

            col = collect_worker_evidence(
                candidate_dir=cand,
                output_dir=out_dir,
                candidate_tree=TREE_SHA,
                head_sha=SHA_HEAD,
                base_sha=SHA_BASE,
                run_id="99030",
                run_attempt=1,
                selectors=[],
                changed_paths=[epic_path, slice_path],
            )
            ev_path = out_dir / "worker-evidence.json"

            appr_entry = {
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 213,
                "changed_paths": [epic_path, slice_path],
                "deleted_paths": [],
                "file_blob_shas": {epic_path: epic_blob, slice_path: slice_blob},
                "approved_by": "athurdekoos",
                "approval_credential": "maintainer",
            }
            base_ctx = {
                "event_name": "pull_request",
                "repository": "Kim-Thurdekoos-Technologies/bouncer",
                "pr_number": 213,
                "head_sha": SHA_HEAD,
                "main_sha": SHA_MAIN,
                "authoritative_tree": TREE_SHA,
                "run_id": "99030",
                "run_attempt": 1,
                "expected_evidence_sha256": col["evidence_sha256"],
                "changed_paths": [epic_path, slice_path],
                "deleted_paths": [],
                "changed_file_blobs": {epic_path: epic_blob, slice_path: slice_blob},
                "commit_messages": ["Plan demo-epic"],
                "main_files": {},
                "issue_metadata": {},
                "judge_policy": {
                    "planning_approvals": [appr_entry],
                    "pr_assignments": [],
                    "completed_slices": [],
                },
                "controls_path": str(POLICY_DIR / "controls.json"),
                "pinned_controls_version": "2026-12-06-v2",
            }

            ok = run_privileged_verdict(evidence_path=ev_path, context=base_ctx)
            self.assertEqual(ok["overall_status"], "PASS")
            self.assertEqual(ok["items"][0]["test_names"], ["planning::approved"])

            # Post-merge push event resolves the same blob-bound planning approval.
            ok_push = run_privileged_verdict(evidence_path=ev_path, context=dict(base_ctx, event_name="push"))
            self.assertEqual(ok_push["overall_status"], "PASS")

            # 1-byte tamper (blob mismatch) fails closed.
            bad_blob = dict(base_ctx, changed_file_blobs={epic_path: epic_blob, slice_path: other_blob})
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bad_blob)

            # Missing changed_file_blobs fails closed.
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=dict(base_ctx, changed_file_blobs=None))

            # Extra planning file fails closed.
            extra_path = "issues/demo-epic/02-extra.md"
            extra_ctx = dict(
                base_ctx,
                changed_paths=[epic_path, slice_path, extra_path],
                changed_file_blobs={epic_path: epic_blob, slice_path: slice_blob, extra_path: other_blob},
            )
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=extra_ctx)

            # Bot actor fails closed.
            bot_ctx = dict(
                base_ctx,
                judge_policy={
                    "planning_approvals": [dict(appr_entry, approved_by="athurdekoos-bot")],
                    "pr_assignments": [],
                    "completed_slices": [],
                },
            )
            with self.assertRaises(VerdictError):
                run_privileged_verdict(evidence_path=ev_path, context=bot_ctx)


if __name__ == "__main__":
    unittest.main(verbosity=2)
