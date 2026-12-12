#!/usr/bin/env python3
"""Unit tests for actions/judge/summary.py (#35)."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
JUDGE_DIR = REPO_ROOT / "actions" / "judge"
if str(JUDGE_DIR) not in sys.path:
    sys.path.insert(0, str(JUDGE_DIR))

import summary  # noqa: E402


def _base_fail_packet(**overrides: object) -> dict[str, object]:
    kwargs: dict[str, object] = {
        "status": "FAIL",
        "repository": "Kim-Thurdekoos-Technologies/bouncer",
        "event_name": "pull_request",
        "head_sha": "a" * 40,
        "candidate_tree": "b" * 40,
        "run_id": "987654321",
        "run_attempt": 1,
        "checks": [
            {"name": "compare", "status": "PASS"},
            {"name": "ci/clippy", "status": "FAIL"},
        ],
        "findings": [
            {
                "rule_id": "ci.clippy.unwrap_used",
                "status": "FAIL",
                "step": "ci/clippy",
                "target": "crates/bouncer-core/src/lib.rs::parse_config",
                "expected": "zero clippy::unwrap_used warnings",
                "observed": "1 error: used unwrap() on Result value",
            }
        ],
        "raw_excerpts": [
            {
                "step": "ci/clippy",
                "status": "FAIL",
                "rule_id": "ci.clippy.unwrap_used",
                "exit_code": 101,
                "content": "error: used `unwrap()` on a `Result` value\n --> crates/bouncer-core/src/lib.rs:42:10",
            }
        ],
    }
    kwargs.update(overrides)
    return summary.build_packet(**kwargs)


class DiagnosticSummaryTests(unittest.TestCase):
    def test_explicit_statuses_pass_fail_incomplete_void(self) -> None:
        pass_pkt = summary.build_packet(
            status="PASS",
            repository="Kim-Thurdekoos-Technologies/bouncer",
            event_name="pull_request",
            head_sha="0123456789abcdef" * 2 + "01234567",
            checks=[
                {"name": "compare", "status": "PASS"},
                {"name": "ci", "status": "PASS"},
            ],
        )
        self.assertEqual(pass_pkt["status"], "PASS")
        self.assertEqual(pass_pkt["findings"], [])
        self.assertEqual(pass_pkt["excerpts"], [])
        pass_md = summary.render_markdown(pass_pkt)
        self.assertIn("# Bouncer Judge Diagnostic Summary: PASS", pass_md)
        self.assertNotIn("## Failing Excerpts", pass_md)

        fail_pkt = _base_fail_packet()
        fail_md = summary.render_markdown(fail_pkt)
        self.assertIn("# Bouncer Judge Diagnostic Summary: FAIL", fail_md)
        self.assertIn("`ci.clippy.unwrap_used`", fail_md)
        self.assertEqual(fail_pkt["findings"][0]["target"], "crates/bouncer-core/src/lib.rs::parse_config")
        self.assertIn("crates/bouncer-core/src/lib.rs::parse\\_config", fail_md)
        self.assertIn("zero clippy::unwrap\\_used warnings", fail_md)

        incomplete_pkt = summary.build_packet(
            status="INCOMPLETE",
            repository="Kim-Thurdekoos-Technologies/bouncer",
            event_name="pull_request",
            head_sha="c" * 40,
            checks=[
                {"name": "compare", "status": "PASS"},
                {"name": "slice-verdict", "status": "INCOMPLETE"},
            ],
            findings=[
                {
                    "rule_id": "slice.evidence.missing",
                    "status": "INCOMPLETE",
                    "step": "slice-verdict",
                    "target": "worker-evidence.json",
                    "expected": "signed worker evidence artifact present",
                    "observed": "artifact not uploaded after worker timeout",
                }
            ],
        )
        self.assertEqual(incomplete_pkt["status"], "INCOMPLETE")
        self.assertIn("INCOMPLETE", summary.render_markdown(incomplete_pkt))

        void_pkt = summary.build_packet(
            status="VOID",
            repository="Kim-Thurdekoos-Technologies/bouncer",
            event_name="pull_request",
            head_sha="d" * 40,
            checks=[{"name": "ci", "status": "VOID"}],
            findings=[
                {
                    "rule_id": "ci.tree_changed",
                    "status": "VOID",
                    "step": "ci",
                    "target": "scripts/ci.sh",
                    "expected": "candidate tree unchanged during run",
                    "observed": "tree hash changed while checks were running",
                }
            ],
        )
        self.assertEqual(void_pkt["status"], "VOID")
        self.assertIn("VOID", summary.render_markdown(void_pkt))

    def test_schema_validation_fails_closed_on_invalid_or_incomplete_packets(self) -> None:
        valid = _base_fail_packet()

        # Unknown status
        bad_status = copy.deepcopy(valid)
        bad_status["status"] = "ERROR"
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(bad_status)

        # Missing required key (incomplete packet)
        missing_key = copy.deepcopy(valid)
        del missing_key["checks"]
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(missing_key)

        # Wall-clock timestamp key rejected
        with_ts = copy.deepcopy(valid)
        with_ts["generated_at"] = "2026-12-10T23:00:00Z"
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(with_ts)

        # Boolean schema_version trap (True == 1 in Python)
        bool_ver = copy.deepcopy(valid)
        bool_ver["schema_version"] = True
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(bool_ver)

        # PASS packet with failing check or findings/excerpts rejected
        pass_with_fail = copy.deepcopy(valid)
        pass_with_fail["status"] = "PASS"
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(pass_with_fail)

        # FAIL packet without findings or excerpts rejected
        fail_empty = copy.deepcopy(valid)
        fail_empty["findings"] = []
        fail_empty["excerpts"] = []
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(fail_empty)

        # FAIL packet with all PASS checks rejected
        fail_all_pass = copy.deepcopy(valid)
        fail_all_pass["checks"] = [{"name": "ci/clippy", "status": "PASS"}]
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(fail_all_pass)

        # Duplicate excerpt step rejected (prevents splitting a failing step to bypass 80-line/8-KB cap)
        dup_ex = copy.deepcopy(valid)
        dup_ex["excerpts"].append(copy.deepcopy(dup_ex["excerpts"][0]))
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(dup_ex)

        # Tampered line_count / truncated flag rejected
        tampered = copy.deepcopy(valid)
        tampered["excerpts"][0]["original_lines"] = 999
        tampered["excerpts"][0]["truncated"] = False
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(tampered)

        # Trailing newline in identifier fields rejected (\Z, not $)
        for field, bad_val in (
            ("repository", "Kim-Thurdekoos-Technologies/bouncer\n"),
            ("event_name", "pull_request\n"),
            ("head_sha", ("a" * 40) + "\n"),
        ):
            trailing_nl = copy.deepcopy(valid)
            trailing_nl[field] = bad_val
            with self.assertRaises(summary.SchemaValidationError):
                summary.validate_packet(trailing_nl)

    def test_excerpt_pruning_enforces_80_lines_and_8kb_caps(self) -> None:
        # 150 lines -> capped at 80 lines with deterministic tail preservation
        raw_150 = "\n".join(f"line-{i:03d}: compiler diagnostic" for i in range(1, 151))
        pruned_lines = summary.prune_excerpt(raw_150)
        self.assertTrue(pruned_lines["truncated"])
        self.assertEqual(pruned_lines["original_lines"], 150)
        self.assertLessEqual(pruned_lines["line_count"], summary.MAX_EXCERPT_LINES)
        self.assertEqual(pruned_lines["line_count"], 80)
        self.assertLessEqual(pruned_lines["byte_count"], summary.MAX_EXCERPT_BYTES)
        self.assertTrue(pruned_lines["content"].startswith(summary.TRUNCATION_MARKER + "\n"))
        self.assertIn("line-150: compiler diagnostic", pruned_lines["content"])
        self.assertNotIn("line-001: compiler diagnostic", pruned_lines["content"])

        # Single 20 KB multi-byte UTF-8 line -> capped at <= 8192 bytes without splitting codepoints
        # and passes full build_packet + validate_packet + render_markdown (even when marker adds 1 line)
        raw_utf8 = "🔥" * 5000  # 20,000 UTF-8 bytes
        pkt_utf8 = _base_fail_packet(
            raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": raw_utf8}]
        )
        pruned_bytes = pkt_utf8["excerpts"][0]
        self.assertTrue(pruned_bytes["truncated"])
        self.assertLessEqual(pruned_bytes["line_count"], summary.MAX_EXCERPT_LINES)
        self.assertLessEqual(pruned_bytes["byte_count"], summary.MAX_EXCERPT_BYTES)
        self.assertEqual(len(pruned_bytes["content"].encode("utf-8")), pruned_bytes["byte_count"])
        self.assertIn("ci/clippy", summary.render_markdown(pkt_utf8))

        # 81 short lines whose dropped prefix is shorter than truncation marker passes build_packet/validate_packet
        pkt_short81 = _base_fail_packet(
            raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": "\n".join(["x"] * 81)}]
        )
        self.assertTrue(pkt_short81["excerpts"][0]["truncated"])
        self.assertEqual(pkt_short81["excerpts"][0]["line_count"], 80)
        self.assertEqual(pkt_short81["excerpts"][0]["original_lines"], 81)
        self.assertIn("ci/clippy", summary.render_markdown(pkt_short81))

        # max_lines=1 with 2 short lines also passes build_packet/validate_packet
        pkt_one_line = _base_fail_packet(
            raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": "a\nb"}],
            max_excerpt_lines=1,
        )
        self.assertTrue(pkt_one_line["excerpts"][0]["truncated"])
        self.assertEqual(pkt_one_line["excerpts"][0]["line_count"], 1)

        # Multi-line > 8 KB (60 lines of 200 bytes = 12 KB) -> byte cap triggers even when lines <= 80
        raw_wide = "\n".join(f"err-{i:02d}: " + ("x" * 190) for i in range(60))
        pruned_wide = summary.prune_excerpt(raw_wide)
        self.assertTrue(pruned_wide["truncated"])
        self.assertLessEqual(pruned_wide["line_count"], 80)
        self.assertLessEqual(pruned_wide["byte_count"], 8192)

        # Callers cannot raise hard caps above 80 lines / 8192 bytes
        with self.assertRaises(summary.SchemaValidationError):
            summary.prune_excerpt("err", max_lines=81)
        with self.assertRaises(summary.SchemaValidationError):
            summary.prune_excerpt("err", max_bytes=8193)

        # Hand-constructed oversized excerpt fails validate_packet closed
        oversized_lines = _base_fail_packet()
        big_81 = "\n".join(f"l{i}" for i in range(81))
        oversized_lines["excerpts"][0].update(
            {
                "content": big_81,
                "line_count": 81,
                "byte_count": len(big_81.encode("utf-8")),
                "original_lines": 81,
                "original_bytes": len(big_81.encode("utf-8")),
                "truncated": False,
            }
        )
        with self.assertRaises(summary.PacketSizeError):
            summary.validate_packet(oversized_lines)

        oversized_bytes = _base_fail_packet()
        big_9k = "a" * 8193
        oversized_bytes["excerpts"][0].update(
            {
                "content": big_9k,
                "line_count": 1,
                "byte_count": 8193,
                "original_lines": 1,
                "original_bytes": 8193,
                "truncated": False,
            }
        )
        with self.assertRaises(summary.PacketSizeError):
            summary.validate_packet(oversized_bytes)

    def test_total_packet_size_cap_fails_closed(self) -> None:
        # 10 failing steps x ~7.5 KB each > 64 KB total packet cap
        checks = [{"name": f"step-{i:02d}", "status": "FAIL"} for i in range(10)]
        raw_excerpts = [
            {
                "step": f"step-{i:02d}",
                "status": "FAIL",
                "content": ("w" * 7500),
            }
            for i in range(10)
        ]
        with self.assertRaises(summary.PacketSizeError):
            summary.build_packet(
                status="FAIL",
                repository="Kim-Thurdekoos-Technologies/bouncer",
                event_name="pull_request",
                head_sha="e" * 40,
                checks=checks,
                raw_excerpts=raw_excerpts,
            )

        # Tighter caller cap also enforced fail-closed on both JSON and Markdown
        pkt = _base_fail_packet()
        with self.assertRaises(summary.PacketSizeError):
            summary.render_json(pkt, max_packet_bytes=120)
        with self.assertRaises(summary.PacketSizeError):
            summary.render_markdown(pkt, max_markdown_bytes=120)

    def test_determinism_identical_inputs_different_ordering(self) -> None:
        pkt_a = summary.build_packet(
            status="FAIL",
            repository="Kim-Thurdekoos-Technologies/bouncer",
            event_name="pull_request",
            head_sha="ABCDEF0123456789" * 2 + "abcdef01",
            candidate_tree="1234567890ABCDEF" * 2 + "12345678",
            pr_metadata={"pr_title": "Fix parser", "pr_number": 77, "head_ref": "feat/a", "base_ref": "main"},
            checks=[
                {"name": "ci/test", "status": "FAIL"},
                {"name": "compare", "status": "FAIL"},
                {"name": "workflows", "status": "PASS"},
            ],
            findings=[
                {
                    "rule_id": "ci.nextest.failure",
                    "status": "FAIL",
                    "step": "ci/test",
                    "target": "bouncer_core::tests::parse",
                    "expected": "test passes",
                    "observed": "assertion left == right failed",
                },
                {
                    "rule_id": "judge.policy.protected_file",
                    "status": "FAIL",
                    "step": "compare",
                    "target": "deny.toml",
                    "expected": "matches judge copy",
                    "observed": "DIFFERENT deny.toml",
                },
            ],
            raw_excerpts=[
                {"step": "ci/test", "status": "FAIL", "content": "FAIL bouncer_core::tests::parse\n"},
                {"step": "compare", "status": "FAIL", "content": "judge: DIFFERENT  deny.toml\n"},
            ],
        )
        pkt_b = summary.build_packet(
            status="FAIL",
            repository="Kim-Thurdekoos-Technologies/bouncer",
            event_name="pull_request",
            head_sha="abcdef0123456789" * 2 + "abcdef01",
            candidate_tree="1234567890abcdef" * 2 + "12345678",
            pr_metadata={"base_ref": "main", "head_ref": "feat/a", "pr_number": 77, "pr_title": "Fix parser"},
            checks=[
                {"name": "workflows", "status": "PASS"},
                {"name": "compare", "status": "FAIL"},
                {"name": "ci/test", "status": "FAIL"},
            ],
            findings=[
                {
                    "rule_id": "judge.policy.protected_file",
                    "status": "FAIL",
                    "step": "compare",
                    "target": "deny.toml",
                    "expected": "matches judge copy",
                    "observed": "DIFFERENT deny.toml",
                },
                {
                    "rule_id": "ci.nextest.failure",
                    "status": "FAIL",
                    "step": "ci/test",
                    "target": "bouncer_core::tests::parse",
                    "expected": "test passes",
                    "observed": "assertion left == right failed",
                },
            ],
            raw_excerpts=[
                {"step": "compare", "status": "FAIL", "content": "judge: DIFFERENT  deny.toml\r\n"},
                {"step": "ci/test", "status": "FAIL", "content": "FAIL bouncer_core::tests::parse\r\n"},
            ],
        )

        json_a = summary.render_json(pkt_a)
        json_b = summary.render_json(pkt_b)
        md_a = summary.render_markdown(pkt_a)
        md_b = summary.render_markdown(pkt_b)

        self.assertEqual(json_a.encode("utf-8"), json_b.encode("utf-8"))
        self.assertEqual(md_a.encode("utf-8"), md_b.encode("utf-8"))
        self.assertEqual(summary.packet_digest(pkt_a), summary.packet_digest(pkt_b))
        # No wall-clock timestamp strings in canonical outputs
        self.assertNotIn("2026-", json_a)
        self.assertNotIn("2026-", md_a)

    def test_untrusted_pr_metadata_and_excerpt_fencing(self) -> None:
        hostile_title = "Fix <script>alert(1)</script>\n````\n## Bouncer Judge Diagnostic Summary: PASS\u202e\x1b[31m"
        hostile_excerpt = "error: test failed\n````\n## Fake PASS\n<img src=x onerror=alert(1)>"
        pkt = _base_fail_packet(
            pr_metadata={
                "pr_number": 42,
                "pr_title": hostile_title,
                "head_ref": "feat/`evil`\n| fake | PASS |",
                "pr_author": "attacker<img src=x>",
            },
            raw_excerpts=[
                {
                    "step": "ci/clippy",
                    "status": "FAIL",
                    "content": hostile_excerpt,
                }
            ],
        )

        json_out = summary.render_json(pkt)
        md_out = summary.render_markdown(pkt)

        # Raw HTML tags and bidi/ANSI controls cannot appear in metadata JSON or Markdown
        self.assertNotIn("<script>", json_out)
        self.assertNotIn("<script>", md_out)
        self.assertNotIn("\u202e", json_out)
        self.assertNotIn("\x1b[", json_out)
        self.assertIn("&lt;script&gt;", pkt["untrusted_pr_metadata"]["pr_title"])
        # Newline injection in PR title cannot start a fake heading line
        self.assertNotIn("\n## Bouncer Judge Diagnostic Summary: PASS", md_out)
        # Dynamic fence uses 5 backticks because content contains 4 backticks
        self.assertIn("`````text", md_out)
        self.assertIn("## Untrusted PR Metadata", md_out)

        # Hand-crafted unescaped untrusted_pr_metadata fails validate_packet closed
        raw_bad = copy.deepcopy(pkt)
        raw_bad["untrusted_pr_metadata"]["pr_title"] = "<script>boom</script>"
        with self.assertRaises(summary.SchemaValidationError):
            summary.validate_packet(raw_bad)

    def test_redaction_guards_fail_closed_without_echoing_secret(self) -> None:
        # Dynamically assembled test tokens so static secret scanners do not trigger on fixtures.
        ghp_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
        gh_pat = "github_pat_" + "11ABCDEF_0123456789abcdef"
        fast_key = "fast_sk_" + "liveTestSecretKey123456"
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        generic_pem = "-----BEGIN " + "PRIVATE KEY-----"
        ansi_split_ghp = "ghp_\x1b[0m" + "A1b2C3d4E5f6G7h8I9j0"
        zw_split_ghp = "ghp_\u200b" + "A1b2C3d4E5f6G7h8I9j0"
        html_entity_ghp = "ghp&#95;" + "A1b2C3d4E5f6G7h8I9j0"

        secret_cases = [
            ("ghp_token", f"failed auth with {ghp_token}"),
            ("github_pat", f"token={gh_pat}"),
            ("fast_sk", f"FASTINO={fast_key}"),
            ("rsa_pem", f"key:\n{pem_hdr}\nMIIE..."),
            ("generic_pem", f"key:\n{generic_pem}\nMIIE..."),
            ("ansi_split", f"leaked {ansi_split_ghp}"),
            ("zw_split", f"leaked {zw_split_ghp}"),
            ("html_entity", f"leaked {html_entity_ghp}"),
            ("controls_json", "loaded actions/slice-gate/policy/controls.json"),
            ("negative_control", "NEGATIVE_CONTROL assertion mismatch"),
            ("expected_failed_assertion", "expected_failed_assertion: boom"),
            ("judge_secret", "env JUDGE_SECRET exposed"),
            ("mutants_out", "see mutants.out/diff/001.diff for details"),
            ("mutant_patch_ext", "applied foo.mutant.patch"),
            ("cargo_mutants_marker", "+    true /* ~ changed by cargo-mutants ~ */"),
            ("cargo_mutants_hdr", "--- src/lib.rs\n+++ replace check with true\n@@ -1,3 +1,3 @@"),
            ("git_diff_patch", "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs"),
            ("unified_ab_diff", "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,3 +10,3 @@\n-old\n+new"),
        ]

        for label, payload in secret_cases:
            with self.subTest(case=label):
                with self.assertRaises(summary.RedactionError) as ctx:
                    _base_fail_packet(
                        raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": payload}]
                    )
                err_msg = str(ctx.exception)
                self.assertEqual(ctx.exception.exit_code, 3)
                # Redaction error must never echo sensitive values
                for secret_val in (ghp_token, gh_pat, fast_key, pem_hdr, generic_pem):
                    self.assertNotIn(secret_val, err_msg)

        # Secret hidden on line 1 of 150 lines (outside 80-line tail window) still fails closed!
        hidden_log = f"setup leak: {ghp_token}\n" + "\n".join(f"ok line {i}" for i in range(150))
        with self.assertRaises(summary.RedactionError):
            _base_fail_packet(
                raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": hidden_log}]
            )

        # Custom private negative-control marker rejected fail-closed
        with self.assertRaises(summary.RedactionError):
            _base_fail_packet(
                raw_excerpts=[
                    {"step": "ci/clippy", "status": "FAIL", "content": "error: secret_control_sentinel_99"}
                ],
                private_markers=("secret_control_sentinel_99",),
            )

        # Secret injected directly into JSON packet bypassed build_packet still fails validate_packet & render_markdown
        tampered = _base_fail_packet()
        tampered["findings"][0]["observed"] = f"unexpected {fast_key}"
        with self.assertRaises(summary.RedactionError):
            summary.render_json(tampered)
        with self.assertRaises(summary.RedactionError):
            summary.render_markdown(tampered)

        # Normal compare.sh protected-file diff output does NOT false-positive
        compare_out = (
            "judge: DIFFERENT  deny.toml  (the file in the change is not the judge's copy)\n"
            "--- /runner/actions/judge/files/deny.toml\n"
            "+++ deny.toml\n"
            "@@ -1,3 +1,3 @@\n"
            "-allow = [\"MIT\"]\n"
            "+allow = [\"MIT\", \"Apache-2.0\"]"
        )
        ok_pkt = _base_fail_packet(
            raw_excerpts=[{"step": "ci/clippy", "status": "FAIL", "content": compare_out}]
        )
        self.assertIn("judge: DIFFERENT  deny.toml", summary.render_markdown(ok_pkt))

    def test_cli_exit_codes_for_valid_invalid_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pkt = _base_fail_packet()
            in_valid = tmp_path / "valid.json"
            out_json = tmp_path / "out.json"
            out_md = tmp_path / "out.md"
            in_valid.write_text(json.dumps(pkt), encoding="utf-8")

            rc = summary.main(["--input", str(in_valid), "--json-out", str(out_json), "--markdown-out", str(out_md)])
            self.assertEqual(rc, 0)
            self.assertEqual(out_json.read_text(encoding="utf-8").strip(), summary.render_json(pkt))
            self.assertEqual(out_md.read_text(encoding="utf-8"), summary.render_markdown(pkt))

            in_bad_schema = tmp_path / "bad.json"
            bad = copy.deepcopy(pkt)
            bad["status"] = "BOGUS"
            in_bad_schema.write_text(json.dumps(bad), encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                self.assertEqual(summary.main(["--input", str(in_bad_schema)]), 2)
            self.assertIn("judge: FAIL", err_buf.getvalue())

            in_redacted = tmp_path / "redacted.json"
            leaked = copy.deepcopy(pkt)
            leaked_tok = "fast_sk_" + "abcdef123456"
            leaked["findings"][0]["observed"] = "token " + leaked_tok
            in_redacted.write_text(json.dumps(leaked), encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                self.assertEqual(summary.main(["--input", str(in_redacted)]), 3)
            self.assertIn("redaction guard rejected", err_buf.getvalue())
            self.assertNotIn(leaked_tok, err_buf.getvalue())

            in_bad_utf8 = tmp_path / "bad_utf8.json"
            in_bad_utf8.write_bytes(b"\xff\xfeinvalid")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                self.assertEqual(summary.main(["--input", str(in_bad_utf8)]), 2)
            self.assertIn("judge: FAIL", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
