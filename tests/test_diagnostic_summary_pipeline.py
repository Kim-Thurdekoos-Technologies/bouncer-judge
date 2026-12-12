#!/usr/bin/env python3
"""Offline tests for diagnostic summary collection, publishing, and fail-closed guards (#36)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
JUDGE_DIR = REPO_ROOT / "actions" / "judge"
PUBLISH_SCRIPT = JUDGE_DIR / "publish_summary.py"
if str(JUDGE_DIR) not in sys.path:
    sys.path.insert(0, str(JUDGE_DIR))

import publish_summary  # noqa: E402
import summary  # noqa: E402

HEAD_SHA = "a" * 40
TREE_SHA = "b" * 40
REPO = "Kim-Thurdekoos-Technologies/bouncer"


def _run_cli(args: list[str], *, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-I", str(PUBLISH_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _stage_pass_fragments(frags_dir: Path) -> None:
    publish_summary.collect_job_fragment(
        job="outer-gate",
        output_file=frags_dir / "diag-outer-gate" / "fragment.json",
        outcomes={"compare": "success", "pr_guards": "success", "candidate_tree": "success"},
        logs={},
    )
    publish_summary.collect_job_fragment(
        job="checks",
        output_file=frags_dir / "diag-checks" / "fragment.json",
        outcomes={"verify_tree": "success", "test_ledger": "success", "ci": "success", "bats_junit": "success"},
        logs={},
    )
    publish_summary.collect_job_fragment(
        job="workflows",
        output_file=frags_dir / "diag-workflows" / "fragment.json",
        outcomes={"zizmor": "success"},
        logs={},
    )
    publish_summary.collect_job_fragment(
        job="slice-verdict",
        output_file=frags_dir / "diag-slice-verdict" / "fragment.json",
        outcomes={"slice_verdict": "success"},
        logs={},
    )


class DiagnosticSummaryPipelineTests(unittest.TestCase):
    def test_clean_pass_run_is_concise_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            # Even if huge passing raw CI logs exist, PASS must never dump them.
            ci_dir = root / "ci"
            run_dir = ci_dir / TREE_SHA
            run_dir.mkdir(parents=True)
            (run_dir / "result").write_text("PASS\n", encoding="utf-8")
            (run_dir / "test.log").write_text("RAW_NOISE_LINE\n" * 500, encoding="utf-8")

            _stage_pass_fragments(frags)
            sum1, sum2 = root / "summary1.md", root / "summary2.md"
            json1, json2 = root / "packet1.json", root / "packet2.json"

            base_args = [
                "publish",
                "--fragments-dir", str(frags),
                "--repository", REPO,
                "--event-name", "pull_request",
                "--head-sha", HEAD_SHA,
                "--candidate-tree", TREE_SHA,
                "--run-id", "42001",
                "--run-attempt", "1",
                "--outer-gate-result", "success",
                "--checks-result", "success",
                "--workflows-result", "success",
                "--slice-worker-result", "success",
                "--slice-verdict-result", "success",
                "--pr-number", "77",
                "--pr-author", "builder-bot",
                "--pr-title", "Add <script>alert(1)</script> guard",
                "--base-ref", "main",
                "--head-ref", "feat/diag",
            ]
            r1 = _run_cli([*base_args, "--json-out", str(json1)], env_extra={"GITHUB_STEP_SUMMARY": str(sum1)})
            r2 = _run_cli([*base_args, "--json-out", str(json2)], env_extra={"GITHUB_STEP_SUMMARY": str(sum2)})
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)

            md1, md2 = sum1.read_text(encoding="utf-8"), sum2.read_text(encoding="utf-8")
            self.assertEqual(md1, md2)
            self.assertEqual(json1.read_text(encoding="utf-8"), json2.read_text(encoding="utf-8"))
            self.assertIn("# Bouncer Judge Diagnostic Summary: PASS", md1)
            self.assertNotIn("## Tripped Rules", md1)
            self.assertNotIn("## Failing Excerpts", md1)
            self.assertNotIn("RAW_NOISE_LINE", md1)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", md1)
            self.assertNotIn("<script>", md1)

    def test_policy_and_pr_guards_fail_publish_structured_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            cmp_log = root / "compare.log"
            cmp_log.write_text(
                "judge: same       clippy.toml\n"
                "judge: DIFFERENT  scripts/ci.sh  (the file in the change is not the judge's copy)\n"
                "judge: UNKNOWN    .clippy.toml  (shadow config file is not allowed)\n"
                "judge: FAIL  the check files or policy do not match the judge.\n",
                encoding="utf-8",
            )
            publish_summary.collect_job_fragment(
                job="outer-gate",
                output_file=frags / "diag-outer-gate" / "fragment.json",
                outcomes={"compare": "failure", "pr_guards": "skipped", "candidate_tree": "skipped"},
                logs={"compare": cmp_log},
            )
            publish_summary.collect_job_fragment(
                job="workflows",
                output_file=frags / "diag-workflows" / "fragment.json",
                outcomes={"zizmor": "success"},
                logs={},
            )

            out_md = root / "step-summary.md"
            pkt, md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=out_md,
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                job_results={
                    "outer-gate": "failure",
                    "checks": "skipped",
                    "workflows": "success",
                    "slice-worker": "skipped",
                    "slice-verdict": "skipped",
                },
            )
            self.assertEqual(pkt["status"], "FAIL")
            self.assertIn("# Bouncer Judge Diagnostic Summary: FAIL", md)
            rules = {f["rule_id"] for f in pkt["findings"]}
            self.assertIn("policy.different", rules)
            self.assertIn("policy.unknown", rules)
            self.assertIn("job.checks.skipped", rules)
            self.assertEqual(len(pkt["excerpts"]), 1)
            self.assertEqual(pkt["excerpts"][0]["step"], "outer-gate/compare")
            self.assertNotIn("judge: same", pkt["excerpts"][0]["content"])
            self.assertEqual(out_md.read_text(encoding="utf-8"), md)

            # Static pr-guards failure (mixed PR) and test-ledger failure.
            pg_log = root / "pg.log"
            pg_log.write_text(
                "judge: FAIL  PR mixes planning files with product (crates/Cargo) files.\n"
                "judge: planning files:\n  - issues/demo/01-one.md\n",
                encoding="utf-8",
            )
            pg_frag = publish_summary.collect_job_fragment(
                job="outer-gate",
                output_file=root / "pg-frag.json",
                outcomes={"compare": "success", "pr_guards": "failure", "candidate_tree": "skipped"},
                logs={"pr_guards": pg_log},
            )
            self.assertEqual(pg_frag["findings"][0]["rule_id"], "pr-guards.mixed_pr")

            tl_log = root / "tl.log"
            tl_log.write_text(
                "judge: FAIL  deleted, skipped, or loosened tests detected:\n"
                "  - DELETED  bouncer-core::tests::must_hold\n"
                "  - IGNORED  bouncer-cli::tests::cli_check (was active on base)\n",
                encoding="utf-8",
            )
            tl_frag = publish_summary.collect_job_fragment(
                job="checks",
                output_file=root / "tl-frag.json",
                outcomes={"test_ledger": "failure", "ci": "skipped", "bats_junit": "skipped"},
                logs={"test_ledger": tl_log},
            )
            self.assertEqual({f["rule_id"] for f in tl_frag["findings"]}, {"test-ledger.deleted", "test-ledger.ignored"})

            # Real compare.sh failure output (including diff -u) flows cleanly through collect + publish.
            cand = root / "cand"
            cand.mkdir()
            (cand / "scripts").mkdir()
            (cand / "scripts" / "ci.sh").write_text("#!/usr/bin/env bash\necho tampered\n", encoding="utf-8")
            cmp_proc = subprocess.run(
                [str(JUDGE_DIR / "compare.sh")],
                cwd=cand,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cmp_proc.returncode, 0)
            real_cmp_log = root / "real-compare.log"
            real_cmp_log.write_text(cmp_proc.stdout + cmp_proc.stderr, encoding="utf-8")
            real_frag = publish_summary.collect_job_fragment(
                job="outer-gate",
                output_file=root / "real-cmp-frag.json",
                outcomes={"compare": "failure", "pr_guards": "skipped", "candidate_tree": "skipped"},
                logs={"compare": real_cmp_log},
            )
            self.assertTrue(any(f["rule_id"] == "policy.different" and f["target"] == "scripts/ci.sh" for f in real_frag["findings"]))
            self.assertEqual(len(real_frag["excerpts"]), 1)

            # Workflows zizmor failure parses GitHub annotation format.
            zm_log = root / "zizmor.log"
            zm_log.write_text(
                "::error file=.github/workflows/ci.yml,line=12::unpinned-uses: action is not pinned to a SHA\n",
                encoding="utf-8",
            )
            zm_frag = publish_summary.collect_job_fragment(
                job="workflows",
                output_file=root / "zm-frag.json",
                outcomes={"zizmor": "failure"},
                logs={"zizmor": zm_log},
            )
            self.assertEqual(zm_frag["findings"][0]["rule_id"], "workflows.zizmor")
            self.assertEqual(zm_frag["findings"][0]["target"], ".github/workflows/ci.yml")

    def test_ci_sh_fail_prunes_excerpts_to_80_lines_and_8kb_and_handles_void(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            _stage_pass_fragments(frags)

            ci_dir = root / ".bouncer-dev" / "ci"
            run_dir = ci_dir / TREE_SHA
            run_dir.mkdir(parents=True)
            (run_dir / "result").write_text("FAIL\n", encoding="utf-8")
            (run_dir / "steps.tsv").write_text(
                "fmt\t0\t1\tcargo fmt --all --check\n"
                "clippy\t101\t4\tcargo clippy --workspace --all-targets --locked -- -D warnings\n"
                "test\t100\t8\tcargo nextest run --workspace --locked --profile ci\n",
                encoding="utf-8",
            )
            (run_dir / "fmt.log").write_text("fmt ok\n", encoding="utf-8")
            (run_dir / "clippy.log").write_text(
                "".join(f"warning line {i}: clippy check detail\n" for i in range(1, 201)),
                encoding="utf-8",
            )
            (run_dir / "test.log").write_text(
                "".join(f"test failure payload {i:03d}: " + ("x" * 200) + "\n" for i in range(80)),
                encoding="utf-8",
            )
            ci_log = root / "ci.log"
            ci_log.write_text(f"  ok    fmt        1s\n  FAIL  clippy     4s\nci: FAIL  tree {TREE_SHA}\n", encoding="utf-8")

            publish_summary.collect_job_fragment(
                job="checks",
                output_file=frags / "diag-checks" / "fragment.json",
                outcomes={"verify_tree": "success", "test_ledger": "success", "ci": "failure", "bats_junit": "skipped"},
                logs={"ci": ci_log},
                ci_dir=ci_dir,
                ci_exit_code=1,
            )

            out_md = root / "ci-fail-summary.md"
            pkt, md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=out_md,
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results={
                    "outer-gate": "success",
                    "checks": "failure",
                    "workflows": "success",
                    "slice-worker": "success",
                    "slice-verdict": "skipped",
                },
            )
            self.assertEqual(pkt["status"], "FAIL")
            ex_by_step = {ex["step"]: ex for ex in pkt["excerpts"]}
            self.assertEqual(set(ex_by_step), {"checks/ci/clippy", "checks/ci/test"})
            self.assertLessEqual(ex_by_step["checks/ci/clippy"]["line_count"], summary.MAX_EXCERPT_LINES)
            self.assertEqual(ex_by_step["checks/ci/clippy"]["original_lines"], 200)
            self.assertTrue(ex_by_step["checks/ci/clippy"]["truncated"])
            self.assertIn(summary.TRUNCATION_MARKER, ex_by_step["checks/ci/clippy"]["content"])
            self.assertLessEqual(ex_by_step["checks/ci/test"]["byte_count"], summary.MAX_EXCERPT_BYTES)
            self.assertTrue(ex_by_step["checks/ci/test"]["truncated"])
            self.assertIn("`ci.clippy`", md)
            self.assertIn("`ci.test`", md)

            # VOID status when scripts/ci.sh exits 3.
            (run_dir / "result").write_text("VOID\n", encoding="utf-8")
            void_log = root / "void.log"
            void_log.write_text(f"ci: VOID  tree {TREE_SHA}\nci: the files changed during the run.\n", encoding="utf-8")
            publish_summary.collect_job_fragment(
                job="checks",
                output_file=frags / "diag-checks" / "fragment.json",
                outcomes={"verify_tree": "success", "test_ledger": "success", "ci": "failure", "bats_junit": "skipped"},
                logs={"ci": void_log},
                ci_dir=ci_dir,
                ci_exit_code=3,
            )
            void_pkt, void_md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=root / "void-summary.md",
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results={
                    "outer-gate": "success",
                    "checks": "failure",
                    "workflows": "success",
                    "slice-worker": "success",
                    "slice-verdict": "skipped",
                },
            )
            self.assertEqual(void_pkt["status"], "VOID")
            self.assertIn("# Bouncer Judge Diagnostic Summary: VOID", void_md)
            self.assertIn("`ci.void`", void_md)

    def test_slice_verdict_fail_and_incomplete_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            _stage_pass_fragments(frags)
            sv_log = root / "sv.log"
            sv_log.write_text(
                "slice-gate: status=FAIL run=42002 attempts=1\n"
                "slice-gate: diagnostic=item 1: Rust test 'core::check' missed viable mutants\n"
                "slice-gate: fail-closed verdict (VerdictError)\n",
                encoding="utf-8",
            )
            publish_summary.collect_job_fragment(
                job="slice-verdict",
                output_file=frags / "diag-slice-verdict" / "fragment.json",
                outcomes={"slice_verdict": "failure"},
                logs={"slice_verdict": sv_log},
            )
            pkt, md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=root / "sv-summary.md",
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results={
                    "outer-gate": "success",
                    "checks": "success",
                    "workflows": "success",
                    "slice-worker": "success",
                    "slice-verdict": "failure",
                },
            )
            self.assertEqual(pkt["status"], "FAIL")
            self.assertIn("`slice-verdict.failed`", md)
            self.assertIn("missed viable mutants", md)

            # INCOMPLETE when checks/slice-worker are cancelled and slice-verdict is skipped.
            inc_pkt, inc_md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=root / "inc-summary.md",
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results={
                    "outer-gate": "success",
                    "checks": "cancelled",
                    "workflows": "success",
                    "slice-worker": "cancelled",
                    "slice-verdict": "skipped",
                },
            )
            self.assertEqual(inc_pkt["status"], "INCOMPLETE")
            self.assertIn("# Bouncer Judge Diagnostic Summary: INCOMPLETE", inc_md)
            self.assertIn("`job.checks.cancelled`", inc_md)

    def test_redaction_leaks_fail_closed_and_refuse_to_publish(self) -> None:
        leak_samples = [
            ("secret_before_truncation", "token=ghp_1234567890abcdef1234567890\n" + ("ok\n" * 150)),
            ("fastino_secret", "Authorization failure for fast_sk_deadbeef123456"),
            ("private_control_marker", "error reading controls.json expected_failed_assertion"),
            ("mutation_patch_diff", "diff --git a/crates/core/src/lib.rs b/crates/core/src/lib.rs\n@@ -1,2 +1,2 @@\n"),
        ]
        for name, leaked_text in leak_samples:
            with self.subTest(leak=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                frags = root / "frags"
                _stage_pass_fragments(frags)

                ci_dir = root / ".bouncer-dev" / "ci"
                run_dir = ci_dir / TREE_SHA
                run_dir.mkdir(parents=True)
                (run_dir / "result").write_text("FAIL\n", encoding="utf-8")
                (run_dir / "steps.tsv").write_text("test\t1\t2\tcargo nextest run\n", encoding="utf-8")
                (run_dir / "test.log").write_text(leaked_text, encoding="utf-8")

                frag_out = frags / "diag-checks" / "fragment.json"
                c_res = _run_cli([
                    "collect",
                    "--job", "checks",
                    "--output-file", str(frag_out),
                    "--test-ledger-outcome", "success",
                    "--ci-outcome", "failure",
                    "--ci-exit-code", "1",
                    "--ci-dir", str(ci_dir),
                ])
                self.assertEqual(c_res.returncode, 3, c_res.stderr)
                frag_text = frag_out.read_text(encoding="utf-8")
                self.assertIn('"redaction_blocked": true', frag_text)
                self.assertNotIn("ghp_1234567890", frag_text)
                self.assertNotIn("fast_sk_deadbeef", frag_text)
                self.assertNotIn("controls.json", frag_text)
                self.assertNotIn("diff --git", frag_text)

                step_summary = root / "GITHUB_STEP_SUMMARY.md"
                p_res = _run_cli(
                    [
                        "publish",
                        "--fragments-dir", str(frags),
                        "--repository", REPO,
                        "--event-name", "pull_request",
                        "--head-sha", HEAD_SHA,
                        "--candidate-tree", TREE_SHA,
                        "--outer-gate-result", "success",
                        "--checks-result", "failure",
                        "--workflows-result", "success",
                        "--slice-worker-result", "success",
                        "--slice-verdict-result", "skipped",
                    ],
                    env_extra={"GITHUB_STEP_SUMMARY": str(step_summary)},
                )
                self.assertEqual(p_res.returncode, 3)
                self.assertFalse(step_summary.exists(), "leaked summary must never be written")
                self.assertNotIn("ghp_1234567890", p_res.stderr)
                self.assertNotIn("fast_sk_deadbeef", p_res.stderr)

        # Live controls.json marker leaked in slice-verdict must fail closed even if outcome=success.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sv_log = root / "sv-leak.log"
            sv_log.write_text("slice-gate: ran operation=remove_heading on slice\n", encoding="utf-8")
            with self.assertRaises(summary.RedactionError):
                publish_summary.collect_job_fragment(
                    job="slice-verdict",
                    output_file=root / "sv-frag.json",
                    outcomes={"slice_verdict": "success"},
                    logs={"slice_verdict": sv_log},
                )

        # Direct tampered fragment bypassing collect is STILL blocked by publish without touching summary file.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            _stage_pass_fragments(frags)
            poison = {
                "schema_version": 1,
                "job": "checks",
                "checks": [{"name": "checks/ci", "status": "FAIL"}],
                "findings": [
                    {
                        "rule_id": "ci.test",
                        "status": "FAIL",
                        "step": "checks/ci",
                        "target": "scripts/ci.sh",
                        "expected": "exits 0",
                        "observed": "leaked fast_sk_poison123456789",
                    }
                ],
                "excerpts": [],
            }
            (frags / "diag-checks" / "fragment.json").write_text(json.dumps(poison), encoding="utf-8")
            step_summary = root / "summary-untouched.md"
            with self.assertRaises(summary.RedactionError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=step_summary,
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results={
                        "outer-gate": "success",
                        "checks": "failure",
                        "workflows": "success",
                        "slice-worker": "success",
                        "slice-verdict": "skipped",
                    },
                )
            self.assertFalse(step_summary.exists())

    def test_size_cap_symlinks_and_tampering_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            _stage_pass_fragments(frags)
            step_summary = root / "summary.md"

            # Total size bound exceeded fails closed without writing summary.
            with self.assertRaises(summary.PacketSizeError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=step_summary,
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results={
                        "outer-gate": "success",
                        "checks": "success",
                        "workflows": "success",
                        "slice-worker": "success",
                        "slice-verdict": "success",
                    },
                    max_markdown_bytes=64,
                )
            self.assertFalse(step_summary.exists())

            # Symlinked CI step log fails closed.
            ci_dir = root / "ci"
            run_dir = ci_dir / TREE_SHA
            run_dir.mkdir(parents=True)
            (run_dir / "result").write_text("FAIL\n", encoding="utf-8")
            (run_dir / "steps.tsv").write_text("fmt\t1\t1\tcargo fmt --check\n", encoding="utf-8")
            secret_target = root / "outside.txt"
            secret_target.write_text("outside data\n", encoding="utf-8")
            (run_dir / "fmt.log").symlink_to(secret_target)
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.collect_job_fragment(
                    job="checks",
                    output_file=root / "sym-frag.json",
                    outcomes={"ci": "failure"},
                    logs={},
                    ci_dir=ci_dir,
                    ci_exit_code=1,
                )

            # Cross-job check namespace spoofing fails closed.
            spoofed = {
                "schema_version": 1,
                "job": "checks",
                "checks": [{"name": "outer-gate/compare", "status": "FAIL"}],
                "findings": [],
                "excerpts": [],
            }
            (frags / "diag-checks" / "fragment.json").write_text(json.dumps(spoofed), encoding="utf-8")
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=step_summary,
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results={
                        "outer-gate": "success",
                        "checks": "failure",
                        "workflows": "success",
                        "slice-worker": "success",
                        "slice-verdict": "skipped",
                    },
                )

            # Forged PASS fragment on a failed job still produces FAIL (authoritative job_results wins).
            _stage_pass_fragments(frags)
            forged_pkt, _ = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=step_summary,
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                job_results={
                    "outer-gate": "success",
                    "checks": "failure",
                    "workflows": "success",
                    "slice-worker": "success",
                    "slice-verdict": "skipped",
                },
            )
            self.assertEqual(forged_pkt["status"], "FAIL")
            self.assertTrue(any(f["rule_id"] == "job.checks.failed" for f in forged_pkt["findings"]))

            # Missing fragment on a successful job fails closed.
            (frags / "diag-checks" / "fragment.json").unlink()
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=root / "missing-frag.md",
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results={
                        "outer-gate": "success",
                        "checks": "success",
                        "workflows": "success",
                        "slice-worker": "success",
                        "slice-verdict": "success",
                    },
                )

            # Broken symlink fragment fails closed (even though Path.exists() is False).
            (frags / "diag-checks" / "fragment.json").symlink_to(root / "nonexistent-target.json")
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=root / "broken-sym.md",
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results={
                        "outer-gate": "success",
                        "checks": "failure",
                        "workflows": "success",
                        "slice-worker": "success",
                        "slice-verdict": "skipped",
                    },
                )

            # ANSI-only failing log emits structured finding without crashing prune_excerpt.
            ansi_log = root / "ansi.log"
            ansi_log.write_text("\x1b[31m   \x1b[0m\n", encoding="utf-8")
            ansi_frag = publish_summary.collect_job_fragment(
                job="workflows",
                output_file=root / "ansi-frag.json",
                outcomes={"zizmor": "failure"},
                logs={"zizmor": ansi_log},
            )
            self.assertEqual(ansi_frag["excerpts"], [])
            self.assertEqual(ansi_frag["findings"][0]["rule_id"], "workflows.zizmor")

            # Leading-dash untrusted PR metadata (e.g. --help / -WIP) parses cleanly with --flag=value syntax.
            (frags / "diag-checks" / "fragment.json").unlink()
            _stage_pass_fragments(frags)
            dash_summary = root / "dash-summary.md"
            dash_res = _run_cli(
                [
                    "publish",
                    f"--fragments-dir={frags}",
                    f"--repository={REPO}",
                    "--event-name=pull_request",
                    f"--head-sha={HEAD_SHA}",
                    f"--candidate-tree={TREE_SHA}",
                    "--outer-gate-result=success",
                    "--checks-result=success",
                    "--workflows-result=success",
                    "--slice-worker-result=success",
                    "--slice-verdict-result=success",
                    "--pr-number=88",
                    "--pr-author=-bot",
                    "--pr-title=--help -WIP fix",
                    "--base-ref=main",
                    "--head-ref=-feature",
                ],
                env_extra={"GITHUB_STEP_SUMMARY": str(dash_summary)},
            )
            self.assertEqual(dash_res.returncode, 0, dash_res.stderr)
            dash_md = dash_summary.read_text(encoding="utf-8")
            self.assertIn("pr_title: --help -WIP fix", dash_md)
            self.assertIn("head_ref: -feature", dash_md)
            action_yml = (REPO_ROOT / "actions" / "diagnostic-summary" / "action.yml").read_text(encoding="utf-8")
            for flag in ("--pr-title=", "--pr-author=", "--base-ref=", "--head-ref="):
                self.assertIn(flag, action_yml)

    def test_judge_workflow_diagnostic_summary_wiring_and_sha_pins(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "judge.yml").read_text(encoding="utf-8")

        def _job_block(name: str) -> str:
            lines = wf_text.splitlines()
            start = next((i for i, ln in enumerate(lines) if re.match(rf"^  {re.escape(name)}:\s*$", ln)), None)
            self.assertIsNotNone(start, f"judge.yml missing job {name!r}")
            assert start is not None
            out = [lines[start]]
            for ln in lines[start + 1 :]:
                if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", ln) or re.match(r"^[a-zA-Z0-9_-]+:", ln):
                    break
                out.append(ln)
            return "\n".join(out)

        for job in ("outer-gate", "checks", "workflows", "slice-verdict"):
            blk = _job_block(job)
            self.assertIn(f"job: {job}", blk)
            self.assertIn(f"name: diag-{job}", blk)
            self.assertIn("mode: collect", blk)
            self.assertIn("if: always()", blk)

        verdict_blk = _job_block("verdict")
        self.assertIn("permissions: {}", verdict_blk)
        self.assertIn("pattern: diag-*", verdict_blk)
        self.assertIn("mode: publish", verdict_blk)
        pub_idx = verdict_blk.find("Publish deterministic diagnostic Step Summary")
        chk_idx = verdict_blk.find("Every job must have passed")
        self.assertTrue(0 <= pub_idx < chk_idx, "publish-summary must run before final verdict check")

        is_shallow = (
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "rev-parse", "--is-shallow-repository"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            == "true"
        )
        for action_name in ("judge", "pr-guards", "slice-verdict", "diagnostic-summary"):
            pins = set(
                re.findall(
                    rf"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/{re.escape(action_name)}@([0-9a-f]{{40}})\b",
                    wf_text,
                )
            )
            self.assertEqual(len(pins), 1, f"expected one consistent 40-char pin for actions/{action_name}, got {pins}")
            pinned = next(iter(pins))
            if not is_shallow:
                self.assertEqual(
                    subprocess.run(
                        ["git", "-C", str(REPO_ROOT), "merge-base", "--is-ancestor", pinned, "HEAD"],
                        check=False,
                    ).returncode,
                    0,
                    f"pinned SHA {pinned} for actions/{action_name} is not an ancestor of HEAD",
                )
                self.assertEqual(
                    subprocess.run(
                        ["git", "-C", str(REPO_ROOT), "diff", "--quiet", pinned, "HEAD", "--", f"actions/{action_name}"],
                        check=False,
                    ).returncode,
                    0,
                    f"actions/{action_name} drifted from pinned SHA {pinned}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
