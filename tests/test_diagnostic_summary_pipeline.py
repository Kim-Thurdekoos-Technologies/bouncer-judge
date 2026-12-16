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


def _all_pass_results(**overrides: str) -> dict[str, str]:
    results = {job: "success" for job in publish_summary.UPSTREAM_JOBS}
    results.update(overrides)
    return results


def _stage_pass_fragments(frags_dir: Path, *, lane_logs: dict[str, Path] | None = None) -> None:
    lane_logs = lane_logs or {}
    publish_summary.collect_job_fragment(
        job="outer-gate",
        output_file=frags_dir / "diag-outer-gate" / "fragment.json",
        outcomes={"compare": "success", "pr_guards": "success", "candidate_tree": "success"},
        logs={},
    )
    publish_summary.collect_job_fragment(
        job="checks-lint",
        output_file=frags_dir / "diag-checks-lint" / "fragment.json",
        outcomes={"pre_verify": "success", "lane": "success", "post_verify": "success"},
        logs={"lane": lane_logs.get("checks-lint")},
    )
    publish_summary.collect_job_fragment(
        job="checks-rust",
        output_file=frags_dir / "diag-checks-rust" / "fragment.json",
        outcomes={"pre_verify": "success", "test_ledger": "success", "lane": "success", "post_verify": "success"},
        logs={"lane": lane_logs.get("checks-rust")},
    )
    publish_summary.collect_job_fragment(
        job="checks-shell",
        output_file=frags_dir / "diag-checks-shell" / "fragment.json",
        outcomes={"pre_verify": "success", "lane": "success", "bats_junit": "success", "post_verify": "success"},
        logs={"lane": lane_logs.get("checks-shell")},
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
    publish_summary.collect_job_fragment(
        job="engine-grade-verdict",
        output_file=frags_dir / "diag-engine-grade-verdict" / "fragment.json",
        outcomes={"engine_grade_verdict": "success"},
        logs={},
    )


class DiagnosticSummaryPipelineTests(unittest.TestCase):
    def test_clean_pass_run_is_concise_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            # Even if huge passing raw lane logs exist, PASS must never dump them.
            big_lane_log = root / "rust-lane.log"
            big_lane_log.write_text("RAW_NOISE_LINE\n" * 500, encoding="utf-8")

            _stage_pass_fragments(frags, lane_logs={"checks-rust": big_lane_log})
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
                "--checks-lint-result", "success",
                "--checks-rust-result", "success",
                "--checks-shell-result", "success",
                "--workflows-result", "success",
                "--slice-worker-result", "success",
                "--slice-verdict-result", "success",
                "--engine-grade-worker-result", "success",
                "--engine-grade-verdict-result", "success",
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
            self.assertIn("`checks-lint/lint`", md1)
            self.assertIn("`checks-rust/rust`", md1)
            self.assertIn("`checks-shell/shell`", md1)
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
                job_results=_all_pass_results(
                    **{
                        "outer-gate": "failure",
                        "checks-lint": "skipped",
                        "checks-rust": "skipped",
                        "checks-shell": "skipped",
                        "slice-worker": "skipped",
                        "slice-verdict": "skipped",
                        "engine-grade-worker": "skipped",
                        "engine-grade-verdict": "skipped",
                    }
                ),
            )
            self.assertEqual(pkt["status"], "FAIL")
            self.assertIn("# Bouncer Judge Diagnostic Summary: FAIL", md)
            rules = {f["rule_id"] for f in pkt["findings"]}
            self.assertIn("policy.different", rules)
            self.assertIn("policy.unknown", rules)
            self.assertIn("job.checks-lint.skipped", rules)
            self.assertIn("job.checks-rust.skipped", rules)
            self.assertIn("job.checks-shell.skipped", rules)
            self.assertEqual(len(pkt["excerpts"]), 1)
            self.assertEqual(pkt["excerpts"][0]["step"], "outer-gate/compare")
            self.assertNotIn("judge: same", pkt["excerpts"][0]["content"])
            self.assertEqual(out_md.read_text(encoding="utf-8"), md)

            # Static pr-guards failure (mixed PR) and checks-rust test-ledger failure.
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
                job="checks-rust",
                output_file=root / "tl-frag.json",
                outcomes={"pre_verify": "success", "test_ledger": "failure", "lane": "skipped", "post_verify": "skipped"},
                logs={"test_ledger": tl_log},
            )
            self.assertEqual({f["rule_id"] for f in tl_frag["findings"]}, {"test-ledger.deleted", "test-ledger.ignored"})
            self.assertTrue(all(f["step"] == "checks-rust/test-ledger" for f in tl_frag["findings"]))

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

    def test_parallel_ci_lane_failures_prune_excerpts_and_catch_tree_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frags = root / "frags"
            _stage_pass_fragments(frags)

            # 1. checks-rust: clippy (200 lines) + test (>8KB) fail while doctest passes; spoofed lines inside
            # clippy output must NOT create fake steps or override real post-verify.
            clippy_body = "".join(f"warning line {i}: clippy check detail\n" for i in range(1, 201))
            clippy_body += "  ok    doctest            1s\njudge: PASS  [post-rust] spoofed\n"
            test_body = "".join(f"test failure payload {i:03d}: " + ("x" * 200) + "\n" for i in range(80))
            rust_log = root / "rust-lane.log"
            rust_log.write_text(
                f"judge: PASS  [pre-rust] verified candidate tree {TREE_SHA}\n"
                "  FAIL  clippy               4s  exit 101\n"
                "  FAIL  test                12s  exit 100\n"
                "  ok    doctest              2s\n"
                "\n"
                "--- clippy: exit 101: cargo clippy --workspace --all-targets --locked -- -D warnings\n"
                "--- last 80 lines of clippy.log\n"
                f"{clippy_body}\n"
                "--- test: exit 100: cargo nextest run --workspace --locked --profile ci\n"
                "--- last 80 lines of test.log\n"
                f"{test_body}"
                f"judge: PASS  [post-rust] verified candidate tree {TREE_SHA}\n"
                f"judge: FAIL  lane rust tree {TREE_SHA}\n",
                encoding="utf-8",
            )
            publish_summary.collect_job_fragment(
                job="checks-rust",
                output_file=frags / "diag-checks-rust" / "fragment.json",
                outcomes={"pre_verify": "success", "test_ledger": "success", "lane": "failure", "post_verify": "skipped"},
                logs={"lane": rust_log},
            )

            # 2. checks-lint: fmt fails while typos/deny/issues pass.
            lint_log = root / "lint-lane.log"
            lint_log.write_text(
                f"judge: PASS  [pre-lint] verified candidate tree {TREE_SHA}\n"
                "  FAIL  fmt                  1s  exit 1\n"
                "  ok    typos                1s\n"
                "  ok    deny                 2s\n"
                "  ok    issues               1s\n"
                "\n"
                "--- fmt: exit 1: cargo fmt --all --check -- --color never\n"
                "--- last 80 lines of fmt.log\n"
                "Diff in crates/bouncer-core/src/lib.rs at line 10\n"
                f"judge: PASS  [post-lint] verified candidate tree {TREE_SHA}\n"
                f"judge: FAIL  lane lint tree {TREE_SHA}\n",
                encoding="utf-8",
            )
            publish_summary.collect_job_fragment(
                job="checks-lint",
                output_file=frags / "diag-checks-lint" / "fragment.json",
                outcomes={"pre_verify": "success", "lane": "failure", "post_verify": "skipped"},
                logs={"lane": lint_log},
            )

            # 3. checks-shell: guards fails AND bats-junit fails.
            shell_log = root / "shell-lane.log"
            shell_log.write_text(
                f"judge: PASS  [pre-shell] verified candidate tree {TREE_SHA}\n"
                "  FAIL  guards               2s  exit 1\n"
                "  ok    agent                1s\n"
                "  ok    stack                1s\n"
                "  ok    tree-hash            1s\n"
                "  ok    issue-check          1s\n"
                "  ok    issue-sync           1s\n"
                "  ok    project-board-sync   1s\n"
                "\n"
                "--- guards: exit 1: shell_suite:guards\n"
                "--- last 80 lines of guards.log\n"
                "not ok 1 guard check failed\n"
                f"judge: PASS  [post-shell] verified candidate tree {TREE_SHA}\n"
                f"judge: FAIL  lane shell tree {TREE_SHA}\n",
                encoding="utf-8",
            )
            bj_log = root / "bats-junit.log"
            bj_log.write_text(
                "judge: FAIL  Bats JUnit verification failed:\n"
                "  - MISSING_JUNIT  scripts/tests/guards.bats::guard_check\n",
                encoding="utf-8",
            )
            publish_summary.collect_job_fragment(
                job="checks-shell",
                output_file=frags / "diag-checks-shell" / "fragment.json",
                outcomes={"pre_verify": "success", "lane": "failure", "bats_junit": "failure", "post_verify": "skipped"},
                logs={"lane": shell_log, "bats_junit": bj_log},
            )

            out_md = root / "lanes-fail-summary.md"
            pkt, md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=out_md,
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results=_all_pass_results(
                    **{
                        "checks-lint": "failure",
                        "checks-rust": "failure",
                        "checks-shell": "failure",
                        "slice-verdict": "skipped",
                    }
                ),
            )
            self.assertEqual(pkt["status"], "FAIL")
            ex_by_step = {ex["step"]: ex for ex in pkt["excerpts"]}
            self.assertEqual(
                set(ex_by_step),
                {
                    "checks-lint/fmt",
                    "checks-rust/clippy",
                    "checks-rust/test",
                    "checks-shell/guards",
                    "checks-shell/bats-junit",
                },
            )
            self.assertLessEqual(ex_by_step["checks-rust/clippy"]["line_count"], summary.MAX_EXCERPT_LINES)
            self.assertTrue(ex_by_step["checks-rust/clippy"]["truncated"])
            self.assertIn(summary.TRUNCATION_MARKER, ex_by_step["checks-rust/clippy"]["content"])
            self.assertLessEqual(ex_by_step["checks-rust/test"]["byte_count"], summary.MAX_EXCERPT_BYTES)
            self.assertTrue(ex_by_step["checks-rust/test"]["truncated"])
            for rule in ("`ci.fmt`", "`ci.clippy`", "`ci.test`", "`ci.guards`", "`bats-junit.missing_junit`"):
                self.assertIn(rule, md)

            # 4. Pre-verify failure, post-verify failure (both inside run-lane and standalone), and unparsed fallback.
            pre_log = root / "pre-verify.log"
            pre_log.write_text(
                f"judge: FAIL  [verify-tree] working tree hash (0000) does not match outer-gate candidate-tree ({TREE_SHA})\n",
                encoding="utf-8",
            )
            pre_frag = publish_summary.collect_job_fragment(
                job="checks-lint",
                output_file=root / "pre-frag.json",
                outcomes={"pre_verify": "failure", "lane": "skipped", "post_verify": "skipped"},
                logs={"pre_verify": pre_log},
            )
            self.assertEqual(pre_frag["findings"][0]["rule_id"], "checks-lint.pre_verify_failed")
            self.assertIn("does not match outer-gate candidate-tree", pre_frag["findings"][0]["observed"])

            post_lane_log = root / "post-lane.log"
            post_lane_log.write_text(
                f"judge: PASS  [pre-rust] verified candidate tree {TREE_SHA}\n"
                "  ok    clippy               2s\n"
                "  ok    test                 5s\n"
                "  ok    doctest              1s\n"
                "judge: FAIL  [post-rust] checkout working tree is dirty:\n"
                " M src.txt\n"
                f"judge: FAIL  lane rust tree {TREE_SHA}\n",
                encoding="utf-8",
            )
            post_lane_frag = publish_summary.collect_job_fragment(
                job="checks-rust",
                output_file=root / "post-lane-frag.json",
                outcomes={"pre_verify": "success", "test_ledger": "success", "lane": "failure", "post_verify": "skipped"},
                logs={"lane": post_lane_log},
            )
            self.assertEqual(post_lane_frag["findings"][0]["rule_id"], "checks-rust.post_verify_failed")
            self.assertEqual(post_lane_frag["findings"][0]["step"], "checks-rust/post-rust")
            self.assertIn("M src.txt", post_lane_frag["excerpts"][0]["content"])

            standalone_post = root / "standalone-post.log"
            standalone_post.write_text(
                "judge: FAIL  [verify-tree] checkout working tree is dirty:\n?? rogue.txt\n",
                encoding="utf-8",
            )
            post_frag = publish_summary.collect_job_fragment(
                job="checks-shell",
                output_file=root / "post-frag.json",
                outcomes={"pre_verify": "success", "lane": "success", "bats_junit": "success", "post_verify": "failure"},
                logs={"post_verify": standalone_post},
            )
            self.assertEqual(post_frag["findings"][0]["rule_id"], "checks-shell.post_verify_failed")
            self.assertEqual(post_frag["findings"][0]["step"], "checks-shell/post-verify")

            fallback_log = root / "fallback.log"
            fallback_log.write_text(
                "judge: FAIL  shell lane requires an existing non-symlink bats-junit-dir.\n",
                encoding="utf-8",
            )
            fb_frag = publish_summary.collect_job_fragment(
                job="checks-shell",
                output_file=root / "fb-frag.json",
                outcomes={"pre_verify": "success", "lane": "failure", "bats_junit": "skipped", "post_verify": "skipped"},
                logs={"lane": fallback_log},
            )
            self.assertEqual(fb_frag["findings"][0]["rule_id"], "ci.shell.failed")
            self.assertIn("non-symlink bats-junit-dir", fb_frag["findings"][0]["observed"])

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
                job_results=_all_pass_results(**{"slice-verdict": "failure"}),
            )
            self.assertEqual(pkt["status"], "FAIL")
            self.assertIn("`slice-verdict.failed`", md)
            self.assertIn("missed viable mutants", md)

            # INCOMPLETE when checks-rust/slice-worker are cancelled and slice-verdict is skipped.
            inc_pkt, inc_md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=root / "inc-summary.md",
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                candidate_tree=TREE_SHA,
                job_results=_all_pass_results(
                    **{
                        "checks-rust": "cancelled",
                        "slice-worker": "cancelled",
                        "slice-verdict": "skipped",
                    }
                ),
            )
            self.assertEqual(inc_pkt["status"], "INCOMPLETE")
            self.assertIn("# Bouncer Judge Diagnostic Summary: INCOMPLETE", inc_md)
            self.assertIn("`job.checks-rust.cancelled`", inc_md)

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

                lane_log = root / "rust-leak.log"
                lane_log.write_text(
                    f"judge: PASS  [pre-rust] verified candidate tree {TREE_SHA}\n"
                    "  FAIL  test                 2s  exit 1\n"
                    "\n"
                    "--- test: exit 1: cargo nextest run --workspace --locked --profile ci\n"
                    "--- last 80 lines of test.log\n"
                    f"{leaked_text}\n"
                    f"judge: PASS  [post-rust] verified candidate tree {TREE_SHA}\n"
                    f"judge: FAIL  lane rust tree {TREE_SHA}\n",
                    encoding="utf-8",
                )

                frag_out = frags / "diag-checks-rust" / "fragment.json"
                c_res = _run_cli([
                    "collect",
                    "--job", "checks-rust",
                    "--output-file", str(frag_out),
                    "--pre-verify-outcome", "success",
                    "--test-ledger-outcome", "success",
                    "--lane-outcome", "failure",
                    "--lane-log", str(lane_log),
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
                        "--checks-lint-result", "success",
                        "--checks-rust-result", "failure",
                        "--checks-shell-result", "success",
                        "--workflows-result", "success",
                        "--slice-worker-result", "success",
                        "--slice-verdict-result", "skipped",
                        "--engine-grade-worker-result", "success",
                        "--engine-grade-verdict-result", "success",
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
                "job": "checks-rust",
                "checks": [{"name": "checks-rust/test", "status": "FAIL"}],
                "findings": [
                    {
                        "rule_id": "ci.test",
                        "status": "FAIL",
                        "step": "checks-rust/test",
                        "target": "actions/ci-lane (rust/test)",
                        "expected": "exits 0",
                        "observed": "leaked fast_sk_poison123456789",
                    }
                ],
                "excerpts": [],
            }
            (frags / "diag-checks-rust" / "fragment.json").write_text(json.dumps(poison), encoding="utf-8")
            step_summary = root / "summary-untouched.md"
            with self.assertRaises(summary.RedactionError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=step_summary,
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results=_all_pass_results(**{"checks-rust": "failure", "slice-verdict": "skipped"}),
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
                    job_results=_all_pass_results(),
                    max_markdown_bytes=64,
                )
            self.assertFalse(step_summary.exists())

            # Symlinked lane log fails closed.
            secret_target = root / "outside.txt"
            secret_target.write_text("outside data\n", encoding="utf-8")
            sym_lane = root / "lane.log"
            sym_lane.symlink_to(secret_target)
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.collect_job_fragment(
                    job="checks-lint",
                    output_file=root / "sym-frag.json",
                    outcomes={"lane": "failure"},
                    logs={"lane": sym_lane},
                )

            # Cross-job check namespace spoofing (including lane-to-lane spoofing) fails closed.
            for bad_name in ("outer-gate/compare", "checks-lint/fmt"):
                spoofed = {
                    "schema_version": 1,
                    "job": "checks-rust",
                    "checks": [{"name": bad_name, "status": "FAIL"}],
                    "findings": [],
                    "excerpts": [],
                }
                (frags / "diag-checks-rust" / "fragment.json").write_text(json.dumps(spoofed), encoding="utf-8")
                with self.assertRaises(summary.SchemaValidationError):
                    publish_summary.publish_step_summary(
                        fragments_dir=frags,
                        summary_file=step_summary,
                        repository=REPO,
                        event_name="pull_request",
                        head_sha=HEAD_SHA,
                        job_results=_all_pass_results(**{"checks-rust": "failure", "slice-verdict": "skipped"}),
                    )

            # Forged PASS fragment on a failed lane job still produces FAIL (authoritative job_results wins).
            _stage_pass_fragments(frags)
            forged_pkt, _ = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=step_summary,
                repository=REPO,
                event_name="pull_request",
                head_sha=HEAD_SHA,
                job_results=_all_pass_results(**{"checks-lint": "failure", "slice-verdict": "skipped"}),
            )
            self.assertEqual(forged_pkt["status"], "FAIL")
            self.assertTrue(any(f["rule_id"] == "job.checks-lint.failed" for f in forged_pkt["findings"]))

            # Missing fragment on a successful lane job fails closed.
            (frags / "diag-checks-shell" / "fragment.json").unlink()
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=root / "missing-frag.md",
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results=_all_pass_results(),
                )

            # Broken symlink fragment fails closed (even though Path.exists() is False).
            (frags / "diag-checks-shell" / "fragment.json").symlink_to(root / "nonexistent-target.json")
            with self.assertRaises(summary.SchemaValidationError):
                publish_summary.publish_step_summary(
                    fragments_dir=frags,
                    summary_file=root / "broken-sym.md",
                    repository=REPO,
                    event_name="pull_request",
                    head_sha=HEAD_SHA,
                    job_results=_all_pass_results(**{"checks-shell": "failure", "slice-verdict": "skipped"}),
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
            (frags / "diag-checks-shell" / "fragment.json").unlink()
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
                    "--checks-lint-result=success",
                    "--checks-rust-result=success",
                    "--checks-shell-result=success",
                    "--workflows-result=success",
                    "--slice-worker-result=success",
                    "--slice-verdict-result=success",
                    "--engine-grade-worker-result=success",
                    "--engine-grade-verdict-result=success",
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

    def test_ci_lane_action_log_file_wrapper_isolation(self) -> None:
        action_yml = (REPO_ROOT / "actions" / "ci-lane" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("log-file:", action_yml)
        self.assertIn("unset CI_LANE_LOG_FILE JUDGE_LOG_FILE", action_yml)
        self.assertIn('pipe_rc=("${PIPESTATUS[@]}")', action_yml)
        self.assertIn('[ -L "$log_file" ]', action_yml)
        for rel in (
            "actions/ci-lane/action.yml",
            "actions/judge/action.yml",
            "actions/pr-guards/action.yml",
            "actions/slice-verdict/action.yml",
            ".github/workflows/judge.yml",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("PIPESTATUS[1]", txt, f"{rel} must copy PIPESTATUS[@] in one statement")

        run_m = re.search(r"      run: \|\n((?:        .*\n?)+)", action_yml)
        self.assertIsNotNone(run_m, "failed to extract run: script from actions/ci-lane/action.yml")
        assert run_m is not None
        wrapper_script = "\n".join(ln[8:] if ln.startswith("        ") else "" for ln in run_m.group(1).splitlines())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            (repo / "scripts").mkdir(parents=True)
            subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], check=True)
            (repo / "scripts" / "issue-check.sh").write_text(
                '#!/usr/bin/env bash\n'
                '[ -z "${CI_LANE_LOG_FILE:-}" ] || exit 41\n'
                '[ -z "${JUDGE_LOG_FILE:-}" ] || exit 42\n'
                'echo "simulated issue-check failure"\n'
                'exit 7\n',
                encoding="utf-8",
            )
            (repo / "scripts" / "issue-check.sh").chmod(0o755)
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
            tree = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()

            stub_bin = root / "bin"
            stub_bin.mkdir()
            for tool in ("cargo", "typos"):
                p = stub_bin / tool
                p.write_text(
                    '#!/usr/bin/env bash\n'
                    '[ -z "${CI_LANE_LOG_FILE:-}" ] || exit 41\n'
                    '[ -z "${JUDGE_LOG_FILE:-}" ] || exit 42\n'
                    'exit 0\n',
                    encoding="utf-8",
                )
                p.chmod(0o755)

            log_path = root / "diag" / "lane.log"
            env = {
                "PATH": f"{stub_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "GITHUB_ACTION_PATH": str(REPO_ROOT / "actions" / "ci-lane"),
                "JUDGE_CI_LANE_MODE": "run-lane",
                "JUDGE_EXPECTED_TREE": tree,
                "JUDGE_CI_LANE": "lint",
                "JUDGE_BATS_JUNIT_DIR": "",
                "CI_LANE_LOG_FILE": str(log_path),
                "JUDGE_LOG_FILE": str(log_path),
            }
            proc = subprocess.run(["bash", "-c", wrapper_script], cwd=repo, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertTrue(log_path.is_file())
            self.assertEqual(
                subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True).stdout,
                "",
            )
            frag = publish_summary.collect_job_fragment(
                job="checks-lint",
                output_file=root / "diag-out" / "fragment.json",
                outcomes={"pre_verify": "success", "lane": "failure", "post_verify": "skipped"},
                logs={"lane": log_path},
            )
            self.assertEqual(
                frag["checks"],
                [
                    {"name": "checks-lint/fmt", "status": "PASS"},
                    {"name": "checks-lint/typos", "status": "PASS"},
                    {"name": "checks-lint/deny", "status": "PASS"},
                    {"name": "checks-lint/issues", "status": "FAIL"},
                ],
            )
            self.assertEqual(frag["findings"][0]["rule_id"], "ci.issues")
            self.assertIn("simulated issue-check failure", frag["excerpts"][0]["content"])
            self.assertEqual(frag["excerpts"][0]["exit_code"], 7)

            # Symlink log-file fails closed before executing run.sh.
            sym_log = root / "sym.log"
            sym_log.symlink_to(root / "outside.log")
            env_sym = {**env, "CI_LANE_LOG_FILE": str(sym_log)}
            sym_proc = subprocess.run(["bash", "-c", wrapper_script], cwd=repo, env=env_sym, capture_output=True, text=True, check=False)
            self.assertNotEqual(sym_proc.returncode, 0)
            self.assertIn("refusing symlink log-file", sym_proc.stderr)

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

        for job in ("outer-gate", "checks-lint", "checks-rust", "checks-shell", "workflows", "slice-verdict", "engine-grade-verdict"):
            blk = _job_block(job)
            self.assertIn(f"job: {job}", blk)
            self.assertIn(f"name: diag-{job}", blk)
            self.assertIn("mode: collect", blk)
            self.assertIn("if: always()", blk)

        for lane_job in ("checks-lint", "checks-rust", "checks-shell"):
            blk = _job_block(lane_job)
            post_idx = blk.rfind("mode: verify-tree")
            collect_idx = blk.find(f"Collect {lane_job} diagnostic fragment")
            upload_idx = blk.find(f"Upload {lane_job} diagnostic fragment")
            self.assertTrue(0 < post_idx < collect_idx < upload_idx, f"{lane_job} collect/upload must follow post-verify")
            self.assertIn(f"log-file: ${{{{ runner.temp }}}}/diag-{lane_job}/lane.log", blk)

        verdict_blk = _job_block("verdict")
        self.assertIn("permissions: {}", verdict_blk)
        self.assertIn("pattern: diag-*", verdict_blk)
        self.assertIn("mode: publish", verdict_blk)
        for job in publish_summary.UPSTREAM_JOBS:
            self.assertIn(f"{job}-result: ${{{{ needs.{job}.result }}}}", verdict_blk)
        pub_idx = verdict_blk.find("Publish deterministic diagnostic Step Summary")
        chk_idx = verdict_blk.find("Every required job must have passed")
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
        for action_name in ("ci-lane", "judge", "pr-guards", "slice-verdict", "diagnostic-summary"):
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
