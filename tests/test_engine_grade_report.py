#!/usr/bin/env python3
"""Offline unit, security, determinism, and eval.sh fixture tests for Slice #57."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_GRADE_DIR = REPO_ROOT / "actions" / "engine-grade"
REPORT_PY = ENGINE_GRADE_DIR / "report.py"
EVAL_SH = REPO_ROOT / "scripts" / "eval.sh"
sys.path.insert(0, str(ENGINE_GRADE_DIR))

from assertions import AssertionCheckResult  # noqa: E402
from mapper import (  # noqa: E402
    ClaimExecution,
    MappingResult,
    RequirementGrade,
    TestClaim,
    extract_claims,
    join_claims_with_nextest,
    parse_nextest_list_bytes,
    parse_nextest_run_bytes,
)
from register import (  # noqa: E402
    DEFAULT_LOCK_PATH,
    DEFAULT_REGISTER_PATH,
    RequirementsRegister,
    load_register,
    parse_register_bytes,
)
from report import (  # noqa: E402
    DEFAULT_BASELINE_PATH,
    RatchetBaseline,
    ReportError,
    evaluate_report,
    grade_checkout,
    load_baseline,
    main as report_main,
    parse_baseline_bytes,
    validate_baseline_against_register,
)


def _sample_reqs() -> list[dict[str, Any]]:
    return [
        {"id": "REQ-AUTO-PASS", "title": "Passing req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-FAIL", "title": "Failing req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-WEAK", "title": "Weak assertion req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-SKIP", "title": "Skipped req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-NONE", "title": "Unbuilt req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-HUMAN-SIGNED", "title": "Signed gate", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
        {"id": "REQ-HUMAN-OPEN", "title": "Open gate", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
        {"id": "REQ-HUMAN-NO-REV", "title": "Unassigned gate", "kind": "human_signoff", "milestone": "Stage 5"},
        {"id": "REQ-DEFER-001", "title": "Deferred gate", "kind": "deferred", "milestone": "Stage 6", "notes": "Stage 6 only"},
    ]


def _make_register(reqs: list[dict[str, Any]] | None = None, version: str = "test-v1") -> RequirementsRegister:
    items = _sample_reqs() if reqs is None else reqs
    raw = (json.dumps({"schema_version": 1, "register_version": version, "requirements": items}, indent=2) + "\n").encode("utf-8")
    return parse_register_bytes(raw)


def _write_locked_register(directory: Path, reqs: list[dict[str, Any]], version: str = "test-v1") -> tuple[Path, Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    reg_path = directory / "requirements.json"
    raw = (json.dumps({"schema_version": 1, "register_version": version, "requirements": reqs}, indent=2) + "\n").encode("utf-8")
    reg_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    lock_path = directory / "requirements.sha256"
    lock_path.write_text(f"{digest}  requirements.json\n", encoding="utf-8")
    return reg_path, lock_path, digest


def _write_baseline(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
    return path


def _make_baseline(payload: dict[str, Any]) -> RatchetBaseline:
    return parse_baseline_bytes((json.dumps(payload) + "\n").encode("utf-8"))


def _run_bytes(pairs: list[tuple[str, str]]) -> bytes:
    events: list[dict[str, Any]] = [{"type": "suite", "event": "started", "test_count": len(pairs)}]
    events.extend({"type": "test", "event": ev, "name": name} for ev, name in pairs)
    return ("\n".join(json.dumps(e) for e in events) + "\n").encode("utf-8")


def _write_crate(root: Path, rel_dir: str, pkg_name: str, files: dict[str, str]) -> Path:
    crate_dir = root / rel_dir
    crate_dir.mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        f'[package]\nname = "{pkg_name}"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
    )
    for rel, content in files.items():
        target = crate_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return crate_dir


def _make_bouncer_fixture(fixture_dir: Path, lib_rs: str) -> Path:
    """Create a policy-compliant offline Bouncer fixture accepted by actions/judge/compare.sh."""
    files_src = REPO_ROOT / "actions" / "judge" / "files"
    ci_tpl = REPO_ROOT / "actions" / "judge" / "templates" / "ci.yml.template"
    shutil.copytree(files_src, fixture_dir)
    (fixture_dir / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (fixture_dir / ".github" / "workflows" / "ci.yml").write_text(
        ci_tpl.read_text(encoding="utf-8").replace("__JUDGE_SHA__", "a88a41453b9bfe68d7cabeb87c5a826f0362e792"),
        encoding="utf-8",
    )
    (fixture_dir / "Cargo.toml").write_text(
        """[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
version = "0.0.0"
edition = "2024"
rust-version = "1.100"
publish = false

[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"
unreachable_pub = "warn"

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "warn"
print_stderr = "warn"
module_name_repetitions = "allow"
missing_errors_doc = "allow"

[profile.dev]
debug = "line-tables-only"

[profile.dev.package."*"]
debug = false

[profile.release]
overflow-checks = true
lto = "thin"
codegen-units = 1
strip = "debuginfo"
""",
        encoding="utf-8",
    )
    crate = fixture_dir / "crates" / "bouncer-core"
    (crate / "src").mkdir(parents=True, exist_ok=True)
    (crate / "Cargo.toml").write_text(
        """[package]
name = "bouncer-core"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish.workspace = true

[lints]
workspace = true
""",
        encoding="utf-8",
    )
    (crate / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")
    return fixture_dir


def _run_cli(args: list[str], *, hash_seed: str = "1") -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = hash_seed
    return subprocess.run(
        [sys.executable, "-B", str(REPORT_PY), *args],
        capture_output=True,
        check=False,
        env=env,
    )


def _has_rustc_1_100() -> bool:
    if not (shutil.which("cargo") and shutil.which("cargo-nextest") and shutil.which("rustc")):
        return False
    proc = subprocess.run(["rustc", "--version"], capture_output=True, text=True, check=False)
    m = re.search(r"\b(\d+)\.(\d+)\.", proc.stdout)
    return bool(m and (int(m.group(1)), int(m.group(2))) >= (1, 100))


class EngineGradeReportTests(unittest.TestCase):
    def test_starter_baseline_loads_and_matches_starter_register(self) -> None:
        reg = load_register(DEFAULT_REGISTER_PATH, lock_path=DEFAULT_LOCK_PATH)
        base = load_baseline(DEFAULT_BASELINE_PATH)
        validate_baseline_against_register(base, reg)
        self.assertEqual(base.schema_version, 1)
        self.assertEqual(base.mode, "ratchet")
        self.assertEqual(base.milestone, "Stage 5")
        self.assertEqual(base.register_version, "0.1.0-starter")
        self.assertEqual(base.register_sha256, reg.sha256)
        self.assertEqual(base.passed, ())
        self.assertEqual(dict(base.human_signoffs), {})
        with self.assertRaises(TypeError):
            base.human_signoffs["REQ-HUMAN-001"] = None  # type: ignore[index,assignment]

    def test_byte_identical_across_runs_dirs_hash_seeds_and_nextest_order(self) -> None:
        reqs = [
            {"id": "REQ-B", "title": "Second", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-A", "title": "First", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-C", "title": "Unbuilt", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-H", "title": "Human", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
            {"id": "REQ-D", "title": "Deferred", "kind": "deferred", "milestone": "Stage 6"},
        ]
        lib_rs = (
            "pub fn f(x: i32) -> i32 { x + 1 }\n"
            "// requirement: REQ-B\n#[test]\nfn t_b() { assert_eq!(f(1), 2); }\n"
            "// requirement: REQ-A\n#[test]\nfn t_a1() { assert_eq!(f(2), 3); }\n"
            "// requirement: REQ-A\n#[test]\nfn t_a2() { assert_ne!(f(2), 9); }\n"
        )
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            d1, d2 = Path(tmp1).resolve(), Path(tmp2).resolve()
            outputs: list[tuple[bytes, bytes, bytes]] = []
            orders = [
                [("ok", "core::core$t_b"), ("ok", "core::core$t_a2"), ("ok", "core::core$t_a1"), ("ok", "core::core$z"), ("ok", "core::core$a")],
                [("ok", "core::core$a"), ("ok", "core::core$t_a1"), ("ok", "core::core$t_b"), ("ok", "core::core$t_a2"), ("ok", "core::core$z")],
            ]
            for idx, (base_dir, events, seed) in enumerate(((d1, orders[0], "1"), (d2, orders[1], "999"))):
                repo = base_dir / f"checkout-{idx}"
                _write_crate(repo, "crates/core", "core", {"src/lib.rs": lib_rs})
                reg_p, _, digest = _write_locked_register(base_dir / "policy", reqs)
                base_p = _write_baseline(
                    base_dir / "policy" / "baseline.json",
                    {"schema_version": 1, "register_sha256": digest, "passed": ["REQ-A"]},
                )
                nx_p = base_dir / "nextest.jsonl"
                nx_p.write_bytes(_run_bytes(events))
                txt_p = base_dir / "out" / "report.txt"
                json_p = base_dir / "out" / "report.json"
                proc = _run_cli(
                    [
                        "--candidate-dir", str(repo),
                        "--nextest-json", str(nx_p),
                        "--register", str(reg_p),
                        "--baseline", str(base_p),
                        "--text-out", str(txt_p),
                        "--json-out", str(json_p),
                    ],
                    hash_seed=seed,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr.decode())
                txt_bytes = txt_p.read_bytes()
                json_bytes = json_p.read_bytes()
                self.assertEqual(proc.stdout, txt_bytes)
                self.assertNotIn(str(base_dir).encode(), txt_bytes)
                self.assertNotIn(str(base_dir).encode(), json_bytes)
                outputs.append((proc.stdout, txt_bytes, json_bytes))

            self.assertEqual(outputs[0], outputs[1])
            parsed = json.loads(outputs[0][2])
            self.assertEqual(parsed["gate"]["new_passed_ids"], ["REQ-B"])
            self.assertEqual(parsed["unrelated_executed_tests"], ["core::core$a", "core::core$z"])
            self.assertIn("REQ-B [Stage 5] [NEW]", outputs[0][1].decode())

    def test_separates_all_buckets_counts_and_reviewer_names(self) -> None:
        reg = _make_register()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/eng",
                "eng",
                {
                    "src/lib.rs": (
                        "pub fn run(x: i32) -> i32 { x }\n"
                        "// requirement: REQ-AUTO-PASS\n#[test]\nfn p() { assert_eq!(run(1), 1); }\n"
                        "// requirement: REQ-AUTO-FAIL\n#[test]\nfn f() { assert_eq!(run(1), 2); }\n"
                        "// requirement: REQ-AUTO-WEAK\n#[test]\nfn w() { assert!(true); }\n"
                        "// requirement: REQ-AUTO-SKIP\n#[test]\n#[ignore]\nfn s() { assert_eq!(run(1), 1); }\n"
                        "// requirement: REQ-HUMAN-OPEN, REQ-DEFER-001\n#[test]\nfn h() { assert_eq!(run(1), 1); }\n"
                    )
                },
            )
            run = parse_nextest_run_bytes(
                _run_bytes([
                    ("ok", "eng::eng$p"),
                    ("failed", "eng::eng$f"),
                    ("ok", "eng::eng$w"),
                    ("ignored", "eng::eng$s"),
                    ("ok", "eng::eng$h"),
                ])
            )
            mapping = join_claims_with_nextest(reg, extract_claims(repo), run)
            baseline = _make_baseline(
                {
                    "schema_version": 1,
                    "mode": "ratchet",
                    "milestone": "Stage 5",
                    "passed": ["REQ-AUTO-PASS", "REQ-AUTO-NONE"],
                    "human_signoffs": {
                        "REQ-HUMAN-SIGNED": {"reviewer": "@athurdekoos", "evidence": "PR #101", "notes": "Reviewed"},
                    },
                }
            )
            rep = evaluate_report(reg, mapping, baseline)
            self.assertEqual(rep.verdict, "FAIL")
            self.assertEqual(
                dict(rep.counts),
                {
                    "active_total": 8,
                    "automatic_total": 5,
                    "baseline_passed": 2,
                    "deferred": 1,
                    "failed": 2,
                    "human_signoff": 3,
                    "human_signoff_signed": 1,
                    "human_signoff_unsigned": 2,
                    "no_test": 1,
                    "passed": 1,
                    "regressed": 1,
                    "skipped": 1,
                    "total": 9,
                    "weak_assertion": 1,
                },
            )
            self.assertEqual(rep.gate.weak_assertion_ids, ("REQ-AUTO-WEAK",))
            self.assertEqual(rep.gate.regressed_ids, ("REQ-AUTO-NONE",))
            self.assertEqual(rep.gate.blocking_ids, ("REQ-AUTO-FAIL", "REQ-AUTO-NONE", "REQ-AUTO-SKIP", "REQ-AUTO-WEAK"))

            text = rep.to_text()
            for needle in (
                "Engine Grade Report: FAIL (mode=ratchet)",
                "passed (1):",
                "failed (2):",
                "REQ-AUTO-WEAK [Stage 5] [WEAK_ASSERTION]",
                "skipped (1):",
                "no_test (1):",
                "REQ-AUTO-NONE [Stage 5] [REGRESSED]",
                "human_signoff (3; signed=1, unsigned=2):",
                "REQ-HUMAN-SIGNED [Stage 5] SIGNED (reviewer: @athurdekoos, evidence: PR #101, notes: Reviewed)",
                "REQ-HUMAN-OPEN [Stage 5] UNSIGNED (required reviewer: @athurdekoos)",
                "REQ-HUMAN-NO-REV [Stage 5] UNSIGNED (required reviewer: unassigned)",
                "ignored automated claim(s): crates/eng/src/lib.rs:17:h",
                "deferred (1):",
            ):
                self.assertIn(needle, text)

            # Verify JSON contract and that unsigned human_signoff is never credited by automated test.
            data = json.loads(rep.to_json())
            h_rows = {r["requirement_id"]: r for r in data["rows"]["human_signoff"]}
            self.assertTrue(h_rows["REQ-HUMAN-SIGNED"]["signed"])
            self.assertFalse(h_rows["REQ-HUMAN-OPEN"]["signed"])
            self.assertEqual(h_rows["REQ-HUMAN-OPEN"]["reviewer"], "@athurdekoos")
            self.assertIsNone(h_rows["REQ-HUMAN-NO-REV"]["reviewer"])
            self.assertEqual(data["rows"]["deferred"][0]["notes"], "Stage 6 only")

    def test_ratchet_and_strict_mode_gates(self) -> None:
        reqs = [
            {"id": "REQ-1", "title": "One", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-2", "title": "Two", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-H", "title": "Human", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
            {"id": "REQ-D", "title": "Deferred", "kind": "deferred", "milestone": "Stage 6"},
        ]
        reg = _make_register(reqs)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/a",
                "a",
                {
                    "src/lib.rs": (
                        "pub fn v() -> i32 { 7 }\n"
                        "// requirement: REQ-1\n#[test]\nfn t1() { assert_eq!(v(), 7); }\n"
                    )
                },
            )
            run_ok = parse_nextest_run_bytes(_run_bytes([("ok", "a::a$t1")]))
            mapping = join_claims_with_nextest(reg, extract_claims(repo), run_ok)

            # Ratchet: REQ-2 is no_test outside baseline, REQ-H is unsigned -> PASS.
            base = _make_baseline({"schema_version": 1, "passed": ["REQ-1"]})
            r_pass = evaluate_report(reg, mapping, base)
            self.assertEqual((r_pass.mode, r_pass.verdict, r_pass.gate.passed), ("ratchet", "PASS", True))

            # Ratchet: REQ-2 in baseline -> regressed no_test -> FAIL.
            base_reg = _make_baseline({"schema_version": 1, "passed": ["REQ-1", "REQ-2"]})
            r_reg = evaluate_report(reg, mapping, base_reg)
            self.assertEqual((r_reg.verdict, r_reg.gate.regressed_ids), ("FAIL", ("REQ-2",)))

            # Ratchet: deselected via nextest list -> skipped -> FAIL.
            nlist = parse_nextest_list_bytes(
                json.dumps(
                    {
                        "rust-suites": {
                            "a": {
                                "package-name": "a",
                                "binary-name": "a",
                                "status": "listed",
                                "testcases": {"t1": {"ignored": False, "filter-match": {"status": "mismatch", "reason": "expression"}}},
                            }
                        }
                    }
                ).encode("utf-8")
            )
            m_desel = join_claims_with_nextest(reg, extract_claims(repo), run_ok, nextest_list=nlist)
            r_desel = evaluate_report(reg, m_desel, _make_baseline({"schema_version": 1, "passed": []}))
            self.assertEqual((r_desel.verdict, r_desel.gate.skipped_ids), ("FAIL", ("REQ-1",)))

            # Ratchet: assertion-free (empty body) -> weak_assertion -> FAIL even when nextest reports ok.
            empty_repo = Path(tmp).resolve() / "empty"
            _write_crate(empty_repo, "crates/a", "a", {"src/lib.rs": "// requirement: REQ-1\n#[test]\nfn t1() {}\n"})
            m_empty = join_claims_with_nextest(reg, extract_claims(empty_repo), run_ok)
            r_empty = evaluate_report(reg, m_empty, _make_baseline({"schema_version": 1, "passed": []}))
            self.assertEqual((r_empty.verdict, r_empty.gate.weak_assertion_ids), ("FAIL", ("REQ-1",)))

            # Strict via CLI/arg override: blocked by no_test (REQ-2) and unsigned human_signoff (REQ-H).
            r_strict_fail = evaluate_report(reg, mapping, base, mode="strict")
            self.assertEqual(r_strict_fail.verdict, "FAIL")
            self.assertEqual(r_strict_fail.gate.blocking_ids, ("REQ-2", "REQ-H"))
            self.assertTrue(any("@athurdekoos" in reason for reason in r_strict_fail.gate.blocking_reasons))

            # Add REQ-2 test; still blocked in strict until REQ-H is signed (even if automated test claims REQ-H).
            (repo / "crates" / "a" / "src" / "lib.rs").write_text(
                "pub fn v() -> i32 { 7 }\n"
                "// requirement: REQ-1\n#[test]\nfn t1() { assert_eq!(v(), 7); }\n"
                "// requirement: REQ-2\n#[test]\nfn t2() { assert_eq!(v(), 7); }\n"
                "// requirement: REQ-H\n#[test]\nfn th() { assert_eq!(v(), 7); }\n",
                encoding="utf-8",
            )
            run_all = parse_nextest_run_bytes(_run_bytes([("ok", "a::a$t1"), ("ok", "a::a$t2"), ("ok", "a::a$th")]))
            m_all = join_claims_with_nextest(reg, extract_claims(repo), run_all)
            r_need_human = evaluate_report(reg, m_all, base, mode="strict")
            self.assertEqual((r_need_human.verdict, r_need_human.gate.blocking_ids), ("FAIL", ("REQ-H",)))

            # Strict via baseline.mode == "strict" with signed REQ-H -> PASS (REQ-D deferred does not block).
            base_strict_ok = _make_baseline(
                {
                    "schema_version": 1,
                    "mode": "strict",
                    "passed": ["REQ-1", "REQ-2"],
                    "human_signoffs": {"REQ-H": {"reviewer": "@athurdekoos", "evidence": "signed-commit-abc123"}},
                }
            )
            r_strict_ok = evaluate_report(reg, m_all, base_strict_ok)
            self.assertEqual((r_strict_ok.mode, r_strict_ok.verdict, r_strict_ok.gate.passed), ("strict", "PASS", True))

    def test_fail_closed_baseline_parsing_and_register_cross_checks(self) -> None:
        reg = _make_register(
            [
                {"id": "REQ-A", "title": "Auto", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-H", "title": "Human", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
                {"id": "REQ-H-NONE", "title": "Human no rev", "kind": "human_signoff", "milestone": "Stage 5"},
                {"id": "REQ-D", "title": "Deferred", "kind": "deferred", "milestone": "Stage 6"},
            ]
        )
        bad_raw: list[bytes] = [
            b"\xff\xfe",
            b"{not json",
            b"[]",
            b'{"schema_version": 1, "passed": [], "passed": []}',
            b'{"schema_version": 1, "passed": [], "x": NaN}',
            b'{"schema_version": true, "passed": []}',
            b'{"schema_version": 2, "passed": []}',
            b'{"schema_version": 1}',
            b'{"passed": []}',
            b'{"schema_version": 1, "passed": [], "extra": 1}',
            b'{"schema_version": 1, "passed": "REQ-A"}',
            b'{"schema_version": 1, "passed": ["REQ-A", "REQ-A"]}',
            b'{"schema_version": 1, "passed": ["../escape"]}',
            b'{"schema_version": 1, "passed": [], "mode": "relaxed"}',
            b'{"schema_version": 1, "passed": [], "mode": null}',
            b'{"schema_version": 1, "passed": [], "milestone": null}',
            b'{"schema_version": 1, "passed": [], "register_version": null}',
            b'{"schema_version": 1, "passed": [], "register_sha256": null}',
            b'{"schema_version": 1, "passed": [], "register_sha256": "ABCDEF"}',
            b'{"schema_version": 1, "passed": [], "description": "bad\\u202ebidi"}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": []}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": true}}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@athurdekoos"}}}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@athurdekoos", "evidence": "ok", "extra": 1}}}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@athurdekoos", "evidence": "  "}}}',
            b'{"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@athurdekoos", "evidence": "ok", "notes": null}}}',
        ]
        for raw in bad_raw:
            with self.subTest(raw=raw):
                with self.assertRaises(ReportError):
                    parse_baseline_bytes(raw)
        with self.assertRaises(ReportError):
            parse_baseline_bytes("not-bytes")  # type: ignore[arg-type]

        bad_cross: list[dict[str, Any]] = [
            {"schema_version": 1, "passed": [], "register_sha256": "0" * 64},
            {"schema_version": 1, "passed": [], "register_version": "other-v2"},
            {"schema_version": 1, "passed": ["REQ-UNKNOWN"]},
            {"schema_version": 1, "passed": ["REQ-D"]},
            {"schema_version": 1, "passed": ["REQ-H"]},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-UNKNOWN": {"reviewer": "@athurdekoos", "evidence": "PR #1"}}},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-A": {"reviewer": "@athurdekoos", "evidence": "PR #1"}}},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-D": {"reviewer": "@athurdekoos", "evidence": "PR #1"}}},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H-NONE": {"reviewer": "@athurdekoos", "evidence": "PR #1"}}},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@someone-else", "evidence": "PR #1"}}},
            {"schema_version": 1, "passed": [], "human_signoffs": {"REQ-H": {"reviewer": "@ATHURDEKOOS", "evidence": "PR #1"}}},
        ]
        for payload in bad_cross:
            with self.subTest(payload=payload):
                with self.assertRaises(ReportError):
                    validate_baseline_against_register(_make_baseline(payload), reg)

        # Direct dataclass tamper checks (including non-ASCII sha256 and bool schema_version).
        with self.assertRaises(ReportError):
            validate_baseline_against_register(
                RatchetBaseline(True, "ratchet", "0" * 64, (), MappingProxyType({})), reg  # type: ignore[arg-type]
            )
        with self.assertRaises(ReportError):
            validate_baseline_against_register(
                RatchetBaseline(1, "ratchet", "0" * 64, ("REQ-A", "REQ-A"), MappingProxyType({})), reg
            )
        with self.assertRaises(ReportError):
            validate_baseline_against_register(
                RatchetBaseline(1, "ratchet", "0" * 64, (), MappingProxyType({}), register_sha256="é" * 64), reg
            )

    def test_fail_closed_inconsistent_mapping_result(self) -> None:
        reg = _make_register(
            [
                {"id": "REQ-A", "title": "Auto", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-H", "title": "Human", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
            ]
        )
        base = _make_baseline({"schema_version": 1, "passed": []})
        ok_claim = TestClaim("crates/a/src/lib.rs", 2, "t", "t", "a", "lib", ("a::a$t",), ("REQ-A",), False, AssertionCheckResult(True, "passed", "ok"))
        ok_exec = ClaimExecution(ok_claim, ("a::a$t",), "passed", "ok")
        g_a = RequirementGrade("REQ-A", "Auto", "automatic", "Stage 5", "passed", True, (ok_exec,))
        g_h = RequirementGrade("REQ-H", "Human", "human_signoff", "Stage 5", "human_signoff", False, (), "@athurdekoos")
        good = MappingResult(1, reg.register_version, reg.sha256, (g_a, g_h), MappingProxyType({"REQ-A": g_a, "REQ-H": g_h}), (ok_claim,), ())

        weak_claim = replace(ok_claim, assertion_check=AssertionCheckResult(False, "no_assertion", "none"))
        wrong_id_claim = replace(ok_claim, requirement_ids=("REQ-OTHER",))
        str_id_claim = replace(ok_claim, requirement_ids="REQ-A-SUB")  # type: ignore[arg-type]
        ign_claim = replace(ok_claim, ignored_in_source=True)
        bad_mappings = [
            replace(good, schema_version=True),  # type: ignore[arg-type]
            replace(good, register_sha256="f" * 64),
            replace(good, register_sha256="é" * 64),
            replace(good, register_version="wrong"),
            replace(good, grades=(g_a,)),
            replace(good, grades=(g_a, g_a)),
            replace(good, grades=(replace(g_a, title="Tampered"), g_h), by_id=MappingProxyType({"REQ-A": g_a, "REQ-H": g_h})),
            replace(good, grades=(replace(g_a, title="Tampered"), g_h), by_id=MappingProxyType({"REQ-A": replace(g_a, title="Tampered"), "REQ-H": g_h})),
            replace(good, grades=(replace(g_a, credited=False), g_h), by_id=MappingProxyType({"REQ-A": replace(g_a, credited=False), "REQ-H": g_h})),
            replace(good, grades=(replace(g_a, claiming_tests=()), g_h), by_id=MappingProxyType({"REQ-A": replace(g_a, claiming_tests=()), "REQ-H": g_h})),
            replace(
                good,
                grades=(replace(g_a, claiming_tests=(ClaimExecution(weak_claim, ("a::a$t",), "passed", "ok"),)), g_h),
                by_id=MappingProxyType({"REQ-A": replace(g_a, claiming_tests=(ClaimExecution(weak_claim, ("a::a$t",), "passed", "ok"),)), "REQ-H": g_h}),
            ),
            replace(
                good,
                grades=(replace(g_a, claiming_tests=(ClaimExecution(wrong_id_claim, ("a::a$t",), "passed", "ok"),)), g_h),
                by_id=MappingProxyType({"REQ-A": replace(g_a, claiming_tests=(ClaimExecution(wrong_id_claim, ("a::a$t",), "passed", "ok"),)), "REQ-H": g_h}),
            ),
            replace(
                good,
                grades=(replace(g_a, claiming_tests=(ClaimExecution(str_id_claim, ("a::a$t",), "passed", "ok"),)), g_h),
                by_id=MappingProxyType({"REQ-A": replace(g_a, claiming_tests=(ClaimExecution(str_id_claim, ("a::a$t",), "passed", "ok"),)), "REQ-H": g_h}),
            ),
            replace(
                good,
                grades=(replace(g_a, claiming_tests=(ClaimExecution(ign_claim, ("a::a$t",), "passed", "ok"),)), g_h),
                by_id=MappingProxyType({"REQ-A": replace(g_a, claiming_tests=(ClaimExecution(ign_claim, ("a::a$t",), "passed", "ok"),)), "REQ-H": g_h}),
            ),
            replace(good, grades=(g_a, replace(g_h, credited=True)), by_id=MappingProxyType({"REQ-A": g_a, "REQ-H": replace(g_h, credited=True)})),
        ]
        for bad in bad_mappings:
            with self.assertRaises(ReportError):
                evaluate_report(reg, bad, base)
        with self.assertRaises(ReportError):
            evaluate_report(reg, good, base, mode="invalid")

    def test_sanitizes_control_and_bidi_chars_in_text_output(self) -> None:
        reg = _make_register([{"id": "REQ-A", "title": "Auto", "kind": "automatic", "milestone": "Stage 5"}])
        base = _make_baseline({"schema_version": 1, "passed": []})
        claim = TestClaim(
            "crates/a/src/bad\nname\x1b[31m\u202e.rs", 1, "t", "t", "a", "lib",
            ("a::a$t",), ("REQ-A",), False, AssertionCheckResult(False, "no_assertion", "line1\r\n  - REQ-FAKE: passed"),
        )
        ex = ClaimExecution(claim, ("a::a$t",), "weak_assertion", "line1\r\n  - REQ-FAKE: passed\x1b[0m")
        grade = RequirementGrade("REQ-A", "Auto", "automatic", "Stage 5", "failed", False, (ex,))
        mapping = MappingResult(1, reg.register_version, reg.sha256, (grade,), MappingProxyType({"REQ-A": grade}), (claim,), ())
        text = evaluate_report(reg, mapping, base).to_text()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\r", text)
        self.assertNotIn("\u202e", text)
        self.assertFalse(any(line.startswith("  - REQ-FAKE") for line in text.splitlines()))
        self.assertIn("\\x1b[31m", text)
        self.assertIn("\\u202e", text)

    def test_symlinks_traversal_fifo_and_output_safety(self) -> None:
        reqs = [{"id": "REQ-A", "title": "Auto", "kind": "automatic", "milestone": "Stage 5"}]
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp).resolve()
            repo = base_dir / "repo"
            _write_crate(repo, "crates/a", "a", {"src/lib.rs": ""})
            reg_p, _, digest = _write_locked_register(base_dir / "policy", reqs)
            real_base = _write_baseline(base_dir / "policy" / "baseline.json", {"schema_version": 1, "register_sha256": digest, "passed": []})
            nx_p = base_dir / "nextest.jsonl"
            nx_p.write_bytes(_run_bytes([]))

            # Symlinked baseline file & symlinked ancestor dir & FIFO & root escape & traversal.
            sym_base = base_dir / "policy" / "sym.json"
            sym_base.symlink_to(real_base)
            sym_dir = base_dir / "symdir"
            sym_dir.symlink_to(base_dir / "policy")
            fifo_base = base_dir / "policy" / "base.fifo"
            os.mkfifo(fifo_base)
            for bad_path in (sym_base, sym_dir / "baseline.json", fifo_base, base_dir / "policy", base_dir / "missing.json", str(base_dir / "policy" / ".." / "policy" / "baseline.json")):
                with self.assertRaises(ReportError):
                    load_baseline(bad_path)
            with self.assertRaises(ReportError):
                load_baseline(real_base, root_dir=repo)

            # Direct Python API grade_checkout also succeeds cleanly and rejects invalid mode.
            direct = grade_checkout(repo, nx_p, register_path=reg_p, register_root=base_dir, baseline_path=real_base, baseline_root=base_dir)
            self.assertEqual(direct.verdict, "PASS")
            with self.assertRaises(ReportError):
                grade_checkout(repo, nx_p, register_path=reg_p, baseline_path=real_base, mode="bogus")

            # Custom register without matching default baseline fails closed with exit 2 and writes no output file.
            unwritten = base_dir / "should-not-exist.txt"
            proc_mismatch = _run_cli(["--candidate-dir", str(repo), "--nextest-json", str(nx_p), "--register", str(reg_p), "--text-out", str(unwritten)])
            self.assertEqual(proc_mismatch.returncode, 2)
            self.assertFalse(unwritten.exists())

            # Same --text-out and --json-out rejected.
            same_out = base_dir / "same.out"
            rc_same = report_main(["--candidate-dir", str(repo), "--nextest-json", str(nx_p), "--register", str(reg_p), "--baseline", str(real_base), "--text-out", str(same_out), "--json-out", str(same_out)])
            self.assertEqual(rc_same, 2)
            self.assertFalse(same_out.exists())

            # Output symlink, symlinked parent dir, directory target, and '..' rejected without clobbering target.
            victim = base_dir / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            sym_out = base_dir / "out.sym"
            sym_out.symlink_to(victim)
            for bad_out in (str(sym_out), str(sym_dir / "new.txt"), str(base_dir), str(base_dir / ".." / "escape.txt")):
                proc = _run_cli(["--candidate-dir", str(repo), "--nextest-json", str(nx_p), "--register", str(reg_p), "--baseline", str(real_base), "--text-out", bad_out])
                self.assertEqual(proc.returncode, 2)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            # Gate failure (exit 1) STILL writes both --text-out and --json-out atomically.
            fail_txt = base_dir / "nested" / "fail.txt"
            fail_json = base_dir / "nested" / "fail.json"
            proc_fail = _run_cli(
                ["--candidate-dir", str(repo), "--nextest-json", str(nx_p), "--register", str(reg_p), "--baseline", str(real_base), "--mode", "strict", "--json", "--text-out", str(fail_txt), "--json-out", str(fail_json)]
            )
            self.assertEqual(proc_fail.returncode, 1)
            self.assertEqual(proc_fail.stdout, fail_json.read_bytes())
            self.assertEqual(json.loads(fail_json.read_text(encoding="utf-8"))["verdict"], "FAIL")
            self.assertIn("Engine Grade Report: FAIL (mode=strict)", fail_txt.read_text(encoding="utf-8"))

            # Tampered register lockfile exits 2.
            (base_dir / "policy" / "requirements.sha256").write_text(("0" * 64) + "  requirements.json\n", encoding="utf-8")
            proc_tamper = _run_cli(["--candidate-dir", str(repo), "--nextest-json", str(nx_p), "--register", str(reg_p), "--baseline", str(real_base)])
            self.assertEqual(proc_tamper.returncode, 2)

    def test_eval_sh_fixture_integration(self) -> None:
        lib_rs = (
            "//! Fixture crate.\n"
            "/// Helper.\n"
            "#[must_use]\n"
            "pub fn holds(missing: bool) -> bool { missing }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    use super::holds;\n"
            "    // requirement: REQ-AUTO-001\n"
            "    #[test]\n"
            "    fn missing_measurement_holds() { assert!(holds(true)); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp).resolve()
            fixture = _make_bouncer_fixture(base_dir / "bouncer-fixture", lib_rs)
            nx_ok = base_dir / "nx-ok.jsonl"
            nx_ok.write_bytes(_run_bytes([("ok", "bouncer-core::bouncer_core$tests::missing_measurement_holds")]))
            txt1, json1 = base_dir / "r1.txt", base_dir / "r1.json"
            txt2, json2 = base_dir / "r2.txt", base_dir / "r2.json"

            # Ratchet PASS against default judge-owned starter register & baseline.
            for t_out, j_out in ((txt1, json1), (txt2, json2)):
                proc = subprocess.run(
                    ["bash", str(EVAL_SH), "--fixture", str(fixture), "--nextest-json", str(nx_ok), "--text-out", str(t_out), "--json-out", str(j_out)],
                    cwd=REPO_ROOT, capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("eval: PASS (fixture)", proc.stdout)
            self.assertEqual(txt1.read_bytes(), txt2.read_bytes())
            self.assertEqual(json1.read_bytes(), json2.read_bytes())
            data = json.loads(json1.read_text(encoding="utf-8"))
            self.assertEqual(data["gate"]["passed_ids"], ["REQ-AUTO-001"])
            self.assertEqual(data["gate"]["no_test_ids"], ["REQ-AUTO-002"])

            # Strict FAIL on same fixture (REQ-AUTO-002 no_test + REQ-HUMAN-001 unsigned).
            proc_strict = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture), "--nextest-json", str(nx_ok), "--mode", "strict"],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_strict.returncode, 1, proc_strict.stdout + proc_strict.stderr)
            self.assertIn("REQ-HUMAN-001", proc_strict.stdout)

            # Custom baseline requiring REQ-AUTO-002 -> regressed FAIL in ratchet mode.
            starter_sha = hashlib.sha256(DEFAULT_REGISTER_PATH.read_bytes()).hexdigest()
            reg_base = _write_baseline(
                base_dir / "reg-base.json",
                {"schema_version": 1, "register_sha256": starter_sha, "passed": ["REQ-AUTO-001", "REQ-AUTO-002"]},
            )
            proc_reg = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture), "--nextest-json", str(nx_ok), "--baseline", str(reg_base)],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_reg.returncode, 1)
            self.assertIn("regressed: REQ-AUTO-002", proc_reg.stdout)

            # Invalid baseline -> exit 2.
            bad_base = base_dir / "bad-base.json"
            bad_base.write_text('{"schema_version": 99}', encoding="utf-8")
            proc_bad_base = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture), "--nextest-json", str(nx_ok), "--baseline", str(bad_base)],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_bad_base.returncode, 2)

            # Symlinked fixture (including trailing slash) and '..' fail closed.
            sym_fix = base_dir / "sym-fix"
            sym_fix.symlink_to(fixture)
            for bad_fix in (str(sym_fix), f"{sym_fix}/", str(base_dir / "bouncer-fixture" / ".." / "bouncer-fixture")):
                proc_sym = subprocess.run(
                    ["bash", str(EVAL_SH), "--fixture", bad_fix, "--nextest-json", str(nx_ok)],
                    cwd=REPO_ROOT, capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc_sym.returncode, 1)

            # Invalid flag combinations exit 64.
            for bad_args in (
                ["--fixture", str(fixture), "--nextest-list-json", str(nx_ok)],
                ["--fixture", str(fixture), "--nextest-json", str(nx_ok), "--mode", "bogus"],
                ["--offline", "--mode", "strict"],
                ["--fixture", str(fixture), "--offline"],
                ["--live", "--fixture", str(fixture)],
            ):
                proc_usage = subprocess.run(["bash", str(EVAL_SH), *bad_args], cwd=REPO_ROOT, capture_output=True, text=True, check=False)
                self.assertEqual(proc_usage.returncode, 64, bad_args)

            # Stub cargo: missing Cargo.lock fails closed; unclaimed failing test (exit 100) still fails closed.
            stub_bin = base_dir / "bin"
            stub_bin.mkdir()
            (stub_bin / "cargo-nextest").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            (stub_bin / "cargo").write_text(
                "#!/usr/bin/env bash\n"
                'if [ "${2:-}" = "list" ]; then echo \'{"rust-suites":{}}\'; exit 0; fi\n'
                'echo \'{"type":"suite","event":"started","test_count":2}\'\n'
                'echo \'{"type":"test","event":"ok","name":"bouncer-core::bouncer_core$tests::missing_measurement_holds"}\'\n'
                'echo \'{"type":"test","event":"failed","name":"bouncer-core::bouncer_core$tests::unclaimed_fail"}\'\n'
                "exit 100\n",
                encoding="utf-8",
            )
            os.chmod(stub_bin / "cargo", stat.S_IRWXU)
            os.chmod(stub_bin / "cargo-nextest", stat.S_IRWXU)
            stub_env = dict(os.environ, PATH=f"{stub_bin}:{os.environ['PATH']}")

            proc_nolock = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture)],
                cwd=REPO_ROOT, env=stub_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_nolock.returncode, 1)
            self.assertIn("Cargo.lock", proc_nolock.stderr)

            (fixture / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
            proc_unclaimed = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture)],
                cwd=REPO_ROOT, env=stub_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_unclaimed.returncode, 1)
            self.assertIn("exit 100", proc_unclaimed.stderr)

    @unittest.skipUnless(_has_rustc_1_100(), "requires rustc >= 1.100 and cargo-nextest")
    def test_eval_sh_fixture_real_cargo_nextest(self) -> None:
        lib_rs = (
            "//! Live fixture crate.\n"
            "/// Helper.\n"
            "#[must_use]\n"
            "pub fn holds(missing: bool) -> bool { missing }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    use super::holds;\n"
            "    // requirement: REQ-AUTO-001\n"
            "    #[test]\n"
            "    fn missing_measurement_holds() { assert!(holds(true)); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            base_dir = Path(tmp).resolve()
            fixture = _make_bouncer_fixture(base_dir / "live-fixture", lib_rs)
            env = dict(os.environ, CARGO_TARGET_DIR=str(base_dir / "target"))
            gen = subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=fixture, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(gen.returncode, 0, gen.stdout + gen.stderr)
            json_out = base_dir / "live.json"
            proc = subprocess.run(
                ["bash", str(EVAL_SH), "--fixture", str(fixture), "--json-out", str(json_out)],
                cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("eval: PASS (fixture)", proc.stdout)
            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["gate"]["passed_ids"], ["REQ-AUTO-001"])
            self.assertEqual(data["counts"]["no_test"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
