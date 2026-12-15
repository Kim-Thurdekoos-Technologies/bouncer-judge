#!/usr/bin/env python3
"""Offline unit and fixture-repo tests for Slice #55: Rust test claim mapping with nextest."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_GRADE_DIR = REPO_ROOT / "actions" / "engine-grade"
sys.path.insert(0, str(ENGINE_GRADE_DIR))

from mapper import (  # noqa: E402
    MapperError,
    extract_claims,
    join_claims_with_nextest,
    main as mapper_main,
    parse_nextest_list_bytes,
    parse_nextest_run_bytes,
)
from register import RequirementsRegister, parse_register_bytes  # noqa: E402


def _make_register(reqs: list[dict[str, Any]] | None = None) -> RequirementsRegister:
    items = reqs if reqs is not None else [
        {"id": "REQ-AUTO-PASS", "title": "Passing req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-FAIL", "title": "Failing req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-IGN", "title": "Ignored req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-DESEL", "title": "Deselected req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-AUTO-NONE", "title": "Unclaimed req", "kind": "automatic", "milestone": "Stage 5"},
        {"id": "REQ-HUMAN-001", "title": "Human gate", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
        {"id": "REQ-DEFER-001", "title": "Deferred gate", "kind": "deferred", "milestone": "Stage 6"},
    ]
    return parse_register_bytes(
        (json.dumps({"schema_version": 1, "register_version": "mapper-test-v1", "requirements": items}) + "\n").encode("utf-8")
    )


def _write_locked_register(directory: Path, reqs: list[dict[str, Any]]) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    reg_path = directory / "requirements.json"
    raw = (json.dumps({"schema_version": 1, "register_version": "fixture-v1", "requirements": reqs}, indent=2) + "\n").encode("utf-8")
    reg_path.write_bytes(raw)
    lock_path = directory / "requirements.sha256"
    lock_path.write_text(f"{hashlib.sha256(raw).hexdigest()}  requirements.json\n", encoding="utf-8")
    return reg_path, lock_path


def _run_bytes(pairs: list[tuple[str, str]]) -> bytes:
    events = [{"type": "suite", "event": "started", "test_count": len(pairs)}]
    events.extend({"type": "test", "event": ev, "name": name} for ev, name in pairs)
    return ("\n".join(json.dumps(e) for e in events) + "\n").encode("utf-8")


def _write_crate(root: Path, rel_dir: str, pkg_name: str, files: dict[str, str], extra_toml: str = "") -> Path:
    crate_dir = root / rel_dir
    crate_dir.mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        f'[package]\nname = "{pkg_name}"\nversion = "0.1.0"\nedition = "2021"\n{extra_toml}', encoding="utf-8"
    )
    for rel, content in files.items():
        path = crate_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return crate_dir


class EngineGradeMapperTests(unittest.TestCase):
    def test_full_fixture_workspace_maps_all_requirement_states(self) -> None:
        """Covers unclaimed, passing, failing, ignored/skipped, deselected, unrelated, human_signoff, deferred."""
        reg = _make_register()
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/engine-core", "crates/other"]\n', encoding="utf-8")
            _write_crate(
                repo,
                "crates/engine-core",
                "engine-core",
                {
                    "src/lib.rs": '''pub mod nested;
const DOC_NOISE: &str = "\n// requirement: REQ-UNKNOWN-IN-STRING\n#[test]\nfn fake() {}\n";
/* /* nested */ // requirement: REQ-UNKNOWN-IN-COMMENT #[test] fn commented() {} */
#[cfg(test)]
mod tests {
    // requirement: REQ-AUTO-PASS
    #[test]
    fn unit_passes() { assert_eq!(add(2, 2), 4); }
    // requirement: REQ-AUTO-FAIL
    #[test]
    fn unit_fails() { assert_eq!(add(1, 1), 3); }
    // requirement: REQ-AUTO-IGN
    #[test]
    #[ignore = "not enabled yet"]
    fn unit_ignored() { assert_eq!(add(1, 0), 1); }
    // requirement: REQ-AUTO-DESEL
    #[test]
    fn unit_deselected() { assert_eq!(add(1, 0), 1); }
    /// requirement: REQ-HUMAN-001, REQ-DEFER-001
    #[tokio::test(flavor = "current_thread")]
    pub async fn tries_to_claim_non_automatic() { assert_eq!(add(1, 0), 1); }
    #[test]
    fn unrelated_passing_test() { assert_eq!(add(3, 0), 3); }
}
''',
                    "src/nested/mod.rs": '''#[cfg(test)]
mod sub {
    // requirement: REQ-AUTO-PASS
    #[test]
    #[should_panic(expected = r#"bad [bracket]"#)]
    fn nested_passes<'a>(_x: &'a str) { super::trigger_bad_bracket(_x); }
}
''',
                    "tests/end-to-end.rs": "// requirement: REQ-AUTO-PASS\n#[test]\nfn integ_passes() { assert_eq!(engine_core::score(), 10); }\n",
                },
            )
            _write_crate(
                repo,
                "crates/other",
                "other",
                {"src/lib.rs": "#[cfg(test)]\nmod tests { #[test] fn unit_deselected() { assert_eq!(1, 1); } }\n"},
            )
            run = parse_nextest_run_bytes(
                _run_bytes(
                    [
                        ("ok", "engine-core::engine_core$tests::unit_passes"),
                        ("ok", "engine-core::engine_core$nested::sub::nested_passes"),
                        ("ok", "engine-core::end-to-end$integ_passes"),
                        ("failed", "engine-core::engine_core$tests::unit_fails"),
                        ("ignored", "engine-core::engine_core$tests::unit_ignored"),
                        ("ok", "engine-core::engine_core$tests::tries_to_claim_non_automatic"),
                        ("ok", "engine-core::engine_core$tests::unrelated_passing_test"),
                        ("ok", "other::other$tests::unit_deselected"),
                    ]
                )
            )
            res = join_claims_with_nextest(reg, extract_claims(repo), run)

            self.assertEqual((res.by_id["REQ-AUTO-PASS"].status, res.by_id["REQ-AUTO-PASS"].credited), ("passed", True))
            self.assertEqual(len(res.by_id["REQ-AUTO-PASS"].claiming_tests), 3)
            self.assertEqual((res.by_id["REQ-AUTO-FAIL"].status, res.by_id["REQ-AUTO-FAIL"].credited), ("failed", False))
            self.assertEqual((res.by_id["REQ-AUTO-IGN"].status, res.by_id["REQ-AUTO-IGN"].credited), ("skipped", False))
            self.assertEqual((res.by_id["REQ-AUTO-DESEL"].status, res.by_id["REQ-AUTO-DESEL"].credited), ("skipped", False))
            self.assertEqual(res.by_id["REQ-AUTO-DESEL"].claiming_tests[0].status, "deselected")
            self.assertEqual((res.by_id["REQ-AUTO-NONE"].status, res.by_id["REQ-AUTO-NONE"].credited), ("no_test", False))
            self.assertEqual((res.by_id["REQ-HUMAN-001"].status, res.by_id["REQ-HUMAN-001"].credited), ("human_signoff", False))
            self.assertEqual(res.by_id["REQ-HUMAN-001"].reviewer, "@athurdekoos")
            self.assertEqual(len(res.by_id["REQ-HUMAN-001"].ignored_automated_claims), 1)
            self.assertEqual((res.by_id["REQ-DEFER-001"].status, res.by_id["REQ-DEFER-001"].credited), ("deferred", False))
            self.assertEqual(res.passed_automatic_ids(), ("REQ-AUTO-PASS",))
            self.assertIn("other::other$tests::unit_deselected", res.unrelated_executed_tests)
            self.assertEqual(
                res.counts(),
                {"passed": 1, "failed": 1, "skipped": 2, "no_test": 1, "human_signoff": 1, "deferred": 1, "automatic_total": 5, "total": 7},
            )

    def test_partial_credit_denied_when_any_claiming_test_fails_ignores_skips_or_deselects(self) -> None:
        reg = _make_register([{"id": "REQ-A", "title": "A", "kind": "automatic", "milestone": "Stage 5"}])
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/alpha",
                "alpha",
                {"src/lib.rs": "// requirement: REQ-A\n#[test]\nfn t1() { assert!(check_a1()); }\n// requirement: REQ-A\n#[test]\nfn t2() { assert!(check_a2()); }\n"},
            )
            claims = extract_claims(repo)
            cases = [
                ([("ok", "alpha::alpha$t1"), ("failed", "alpha::alpha$t2")], "failed", False),
                ([("ok", "alpha::alpha$t1")], "skipped", False),
                ([("ok", "alpha::alpha$t1"), ("skipped", "alpha::alpha$t2")], "skipped", False),
                ([("ok", "alpha::alpha$t1"), ("started", "alpha::alpha$t2")], "failed", False),
                ([("ok", "alpha::alpha$t1"), ("failed", "alpha::alpha$t2"), ("ok", "alpha::alpha$t2")], "failed", False),
                ([("ok", "alpha::alpha$t1"), ("ok", "alpha::alpha$t2")], "passed", True),
            ]
            for evs, expected_status, expected_credit in cases:
                res = join_claims_with_nextest(reg, claims, parse_nextest_run_bytes(_run_bytes(evs)))
                self.assertEqual((res.by_id["REQ-A"].status, res.by_id["REQ-A"].credited), (expected_status, expected_credit))

    def test_source_ignore_and_nextest_list_crosscheck_block_credit(self) -> None:
        reg = _make_register(
            [
                {"id": "REQ-IGN", "title": "Ignored", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-FILT", "title": "Filtered", "kind": "automatic", "milestone": "Stage 5"},
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/alpha",
                "alpha",
                {
                    "src/lib.rs": (
                        "// requirement: REQ-IGN\n#[test]\n#[ignore]\nfn ignored_src() { assert!(check_ign()); }\n"
                        "// requirement: REQ-FILT\n#[test]\nfn filtered_list() { assert!(check_filt()); }\n"
                    )
                },
            )
            run = parse_nextest_run_bytes(_run_bytes([("ok", "alpha::alpha$ignored_src"), ("ok", "alpha::alpha$filtered_list")]))
            nlist = parse_nextest_list_bytes(
                json.dumps(
                    {
                        "rust-suites": {
                            "alpha": {
                                "package-name": "alpha",
                                "binary-name": "alpha",
                                "status": "listed",
                                "testcases": {
                                    "ignored_src": {"ignored": True, "filter-match": {"status": "mismatch", "reason": "ignored"}},
                                    "filtered_list": {"ignored": False, "filter-match": {"status": "mismatch", "reason": "expression"}},
                                },
                            }
                        }
                    }
                ).encode("utf-8")
            )
            res = join_claims_with_nextest(reg, extract_claims(repo), run, nextest_list=nlist)
            self.assertEqual((res.by_id["REQ-IGN"].status, res.by_id["REQ-IGN"].credited), ("skipped", False))
            self.assertEqual((res.by_id["REQ-FILT"].status, res.by_id["REQ-FILT"].credited), ("skipped", False))

    def test_root_tests_bin_targets_and_dual_lib_main_resolution(self) -> None:
        reg = _make_register(
            [
                {"id": "REQ-ROOT", "title": "Root", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-MAIN", "title": "Main", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-BIN", "title": "Bin", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-DIR", "title": "Dir", "kind": "automatic", "milestone": "Stage 5"},
                {"id": "REQ-DUAL", "title": "Dual", "kind": "automatic", "milestone": "Stage 5"},
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / "Cargo.toml").write_text('[package]\nname = "root-pkg"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests/top_e2e.rs").write_text("// requirement: REQ-ROOT\n#[test]\nfn root_ok() { assert!(check_root()); }\n", encoding="utf-8")
            _write_crate(
                repo,
                "crates/my-app",
                "my-app",
                {
                    "src/lib.rs": "pub mod shared;\n",
                    "src/main.rs": "mod shared;\nfn main() {}\n// requirement: REQ-MAIN\n#[test]\nfn main_ok() { assert!(check_main()); }\n",
                    "src/shared.rs": "// requirement: REQ-DUAL\n#[test]\nfn shared_ok() { assert!(check_shared()); }\n",
                    "src/bin/helper.rs": "fn main() {}\n// requirement: REQ-BIN\n#[test]\nfn helper_ok() { assert!(check_helper()); }\n",
                    "tests/dirsuite/main.rs": "mod sub;\n",
                    "tests/dirsuite/sub.rs": "// requirement: REQ-DIR\n#[test]\nfn dir_ok() { assert!(check_dir()); }\n",
                },
            )
            claims = extract_claims(repo)
            run = parse_nextest_run_bytes(
                _run_bytes(
                    [
                        ("ok", "root-pkg::top_e2e$root_ok"),
                        ("ok", "my-app::my-app$main_ok"),
                        ("ok", "my-app::helper$helper_ok"),
                        ("ok", "my-app::dirsuite$sub::dir_ok"),
                        ("ok", "my-app::my_app$shared::shared_ok"),
                        ("ok", "my-app::my-app$shared::shared_ok"),
                    ]
                )
            )
            self.assertEqual(
                join_claims_with_nextest(reg, claims, run).passed_automatic_ids(),
                ("REQ-BIN", "REQ-DIR", "REQ-DUAL", "REQ-MAIN", "REQ-ROOT"),
            )
            half_fail = parse_nextest_run_bytes(
                _run_bytes([("ok", "my-app::my_app$shared::shared_ok"), ("failed", "my-app::my-app$shared::shared_ok")])
            )
            self.assertEqual(join_claims_with_nextest(reg, claims, half_fail).by_id["REQ-DUAL"].status, "failed")

    def test_rejects_unknown_ids_malformed_claims_symlinks_and_corrupt_nextest_json(self) -> None:
        reg = _make_register([{"id": "REQ-KNOWN", "title": "Known", "kind": "automatic", "milestone": "Stage 5"}])
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            _write_crate(base / "unk", "crates/a", "a", {"src/lib.rs": "// requirement: REQ-UNKNOWN\n#[test]\nfn t() {}\n"})
            with self.assertRaisesRegex(MapperError, "unknown requirement ID"):
                join_claims_with_nextest(reg, extract_claims(base / "unk"), parse_nextest_run_bytes(b""))

            bad_sources = [
                ("empty", "// requirement:\n#[test]\nfn t() {}\n", "empty requirement claim"),
                ("trailing", "// requirement: REQ-KNOWN,\n#[test]\nfn t() {}\n", "malformed requirement ID"),
                ("chars", "// requirement: REQ/BAD\n#[test]\nfn t() {}\n", "malformed requirement ID"),
                ("inner", "//! requirement: REQ-KNOWN\n#[test]\nfn t() {}\n", "inner doc comment"),
                ("gap", "// requirement: REQ-KNOWN\n\n#[test]\nfn t() {}\n", "detached"),
                ("nontest", "// requirement: REQ-KNOWN\nfn helper() {}\n", "non-test function"),
                ("on_mod", "// requirement: REQ-KNOWN\nmod tests { #[test] fn t() {} }\n", "not a module"),
                ("on_struct", "// requirement: REQ-KNOWN\nstruct S;\n", "must be attached"),
                ("eof", "// requirement: REQ-KNOWN\n", "unattached at end of file"),
                ("dup_direct", "// requirement: REQ-KNOWN\n#[test]\nfn d() {}\n#[cfg(feature = \"alt\")]\n#[test]\nfn d() {}\n", "duplicate claiming test ID"),
                ("dup_cfg_claim", "// requirement: REQ-KNOWN\n#[cfg(unix)]\n#[test]\nfn d() {}\n// requirement: REQ-KNOWN\n#[cfg(windows)]\n#[test]\nfn d() {}\n", "conditional attribute"),
                (
                    "shadow_unclaimed",
                    "#[cfg(test)]\nmod tests {\n// requirement: REQ-KNOWN\n#[cfg(feature = \"off\")]\n#[test]\nfn v() { panic!(); }\n"
                    "#[cfg(not(feature = \"off\"))]\n#[test]\nfn v() {}\n}\n",
                    "conditional attribute",
                ),
                (
                    "shadow_cfg_attr",
                    "// requirement: REQ-KNOWN\n#[cfg(feature = \"off\")]\n#[test]\nfn v() {}\n"
                    "#[cfg_attr(not(feature = \"off\"), test)]\nfn v() {}\n",
                    "conditional attribute",
                ),
                (
                    "shadow_mod",
                    "#[cfg(feature = \"off\")]\nmod m { // requirement: REQ-KNOWN\n#[test]\nfn v() {} }\n"
                    "#[cfg(not(feature = \"off\"))]\nmod m { #[test]\nfn v() {} }\n",
                    "conditional attribute",
                ),
            ]
            for name, src, pat in bad_sources:
                _write_crate(base / name, "crates/a", "a", {"src/lib.rs": src})
                with self.assertRaisesRegex(MapperError, pat, msg=name):
                    extract_claims(base / name)

            # Non-claiming #[cfg] helper pairs must not trigger false positives.
            _write_crate(
                base / "ok_cfg_helpers",
                "crates/a",
                "a",
                {
                    "src/lib.rs": (
                        "#[cfg(unix)]\nfn helper() {}\n#[cfg(windows)]\nfn helper() {}\n"
                        "// requirement: REQ-KNOWN\n#[test]\nfn real() { helper(); }\n"
                    )
                },
            )
            self.assertEqual(len(extract_claims(base / "ok_cfg_helpers")), 1)

            outside = base / "outside.rs"
            outside.write_text("// requirement: REQ-KNOWN\n#[test]\nfn ext() {}\n", encoding="utf-8")
            _write_crate(base / "sym", "crates/a", "a", {"src/lib.rs": ""})
            (base / "sym/crates/a/src/linked.rs").symlink_to(outside)
            with self.assertRaisesRegex(MapperError, "symlink"):
                extract_claims(base / "sym")

            _write_crate(base / "trav", "crates/a", "a", {"src/lib.rs": ""}, extra_toml='[lib]\npath = "../../outside.rs"\n')
            with self.assertRaisesRegex(MapperError, "traverse"):
                extract_claims(base / "trav")

            _write_crate(base / "bad_bin", "crates/a", "a", {"src/lib.rs": ""})
            (base / "bad_bin/crates/a/Cargo.toml").write_text(
                'bin = 123\n[package]\nname = "a"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
            )
            with self.assertRaisesRegex(MapperError, r"invalid Cargo\.toml"):
                extract_claims(base / "bad_bin")

            for bad_json, pat in (
                (b'{"rust-suites":{}}\n', "nextest list JSON"),
                (b"not-json\n", "not valid JSON"),
                (b'{"type":"test","type":"suite","event":"ok","name":"a::a$t"}\n', "duplicate JSON key"),
                (b'{"type":"test","event":"ok","name":"a::a$t","exec_time":NaN}\n', "non-standard JSON"),
            ):
                with self.assertRaisesRegex(MapperError, pat):
                    parse_nextest_run_bytes(bad_json)

    def test_cli_is_byte_deterministic_and_fails_closed_on_unknown_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            reg_path, lock_path = _write_locked_register(
                base / "policy",
                [
                    {"id": "REQ-AUTO-001", "title": "First", "kind": "automatic", "milestone": "Stage 5"},
                    {"id": "REQ-AUTO-002", "title": "Second", "kind": "automatic", "milestone": "Stage 5"},
                    {"id": "REQ-HUMAN-001", "title": "Human", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
                ],
            )
            repo = base / "candidate"
            _write_crate(repo, "crates/core", "core", {"src/lib.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn ok_one() { assert!(core_check()); }\n"})
            nextest_file = base / "nextest.jsonl"
            nextest_file.write_bytes(_run_bytes([("ok", "core::core$ok_one")]))
            args = [
                "--candidate-dir", str(repo), "--nextest-json", str(nextest_file),
                "--register", str(reg_path), "--lock", str(lock_path), "--register-root", str(base), "--json",
            ]
            cmd = [sys.executable, "-B", str(ENGINE_GRADE_DIR / "mapper.py"), *args]
            p1 = subprocess.run(cmd, check=False, capture_output=True, text=True)
            p2 = subprocess.run(cmd, check=False, capture_output=True, text=True)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual(p1.stdout, p2.stdout)
            parsed = json.loads(p1.stdout)
            self.assertEqual(parsed["passed_automatic_ids"], ["REQ-AUTO-001"])
            self.assertEqual((parsed["counts"]["no_test"], parsed["counts"]["human_signoff"]), (1, 1))

            (repo / "crates/core/src/lib.rs").write_text("// requirement: REQ-UNKNOWN-999\n#[test]\nfn bad() {}\n", encoding="utf-8")
            self.assertEqual(mapper_main(args[:-1]), 1)

    def test_rejects_path_attr_and_include_macro_exploits(self) -> None:
        """Reproduces Round 2 Finding 1 (#[path] and include! module-path spoofing) and non-false-positives."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            dead_claim = "// requirement: REQ-AUTO-001\n#[test]\nfn t() { panic!(); }\n"
            real_pass = "#[test]\nfn t() {}\n"

            bad_crates = [
                (
                    "path_attr_exploit",
                    {"src/lib.rs": '#[path = "real_pass.rs"]\npub mod shadow;\n', "src/real_pass.rs": real_pass, "src/shadow.rs": dead_claim},
                    r"#\[path\]",
                ),
                (
                    "inner_path_attr",
                    {"src/lib.rs": '#![path = "real_pass.rs"]\npub mod shadow;\n', "src/shadow.rs": dead_claim},
                    r"#!\[path\]",
                ),
                (
                    "cfg_attr_path",
                    {"src/lib.rs": '#[cfg_attr(all(), path = "real_pass.rs")]\npub mod shadow;\n', "src/real_pass.rs": real_pass, "src/shadow.rs": dead_claim},
                    r"#\[path\]",
                ),
                (
                    "nested_cfg_attr_path",
                    {
                        "src/lib.rs": '#[cfg_attr(test, allow(unused), cfg_attr(all(), path = "real_pass.rs"))]\npub mod shadow;\n',
                        "src/real_pass.rs": real_pass,
                        "src/shadow.rs": dead_claim,
                    },
                    r"#\[path\]",
                ),
                (
                    "include_macro_exploit",
                    {"src/lib.rs": 'pub mod shadow { include!("real_pass.rs"); }\n', "src/real_pass.rs": real_pass, "src/shadow.rs": dead_claim},
                    r"include!\(\.\.\.\)",
                ),
                (
                    "std_include_exploit",
                    {"src/lib.rs": 'pub mod shadow { std::include!("real_pass.rs"); }\n', "src/real_pass.rs": real_pass, "src/shadow.rs": dead_claim},
                    r"include!\(\.\.\.\)",
                ),
                (
                    "core_include_brackets",
                    {"src/lib.rs": 'pub mod shadow { ::core::include!["real_pass.rs"]; }\n', "src/real_pass.rs": real_pass, "src/shadow.rs": dead_claim},
                    r"include!\(\.\.\.\)",
                ),
            ]
            for name, files, pat in bad_crates:
                _write_crate(base / name, "crates/a", "a", files)
                with self.assertRaisesRegex(MapperError, pat, msg=name):
                    extract_claims(base / name)

            # Comments, strings, include_str!/include_bytes!, `include !=`, #[serde(path = ...)],
            # and unrelated packages without claiming tests must not false-positive.
            ok_repo = base / "ok_non_false_positives"
            _write_crate(
                ok_repo,
                "crates/a",
                "a",
                {
                    "src/lib.rs": (
                        '// #[path = "real_pass.rs"] include!("real_pass.rs")\n'
                        '/* #[path = "real_pass.rs"] std::include!("real_pass.rs") */\n'
                        'const S: &str = "include!(\\"real_pass.rs\\") #[path = \\"real_pass.rs\\"]";\n'
                        'const R: &str = r#"core::include!("real_pass.rs") #[cfg_attr(all(), path = "a.rs")]"#;\n'
                        'const TXT: &str = include_str!("Cargo.toml");\n'
                        'const BIN: &[u8] = include_bytes!("Cargo.toml");\n'
                        "fn check_var(include: i32) -> bool { include != 0 }\n"
                        '#[allow(dead_code)]\n#[serde(path = "foo")]\nstruct Dummy;\n'
                        "#[cfg(test)]\nmod tests {\n"
                        "    // requirement: REQ-AUTO-001\n"
                        "    #[test]\n"
                        "    fn ok() { assert!(super::check_var(1)); }\n"
                        "}\n"
                    )
                },
            )
            _write_crate(
                ok_repo,
                "crates/generated",
                "generated",
                {"src/lib.rs": '#[path = "alt.rs"]\nmod alt;\ninclude!("out.rs");\n'},
            )
            claims = extract_claims(ok_repo)
            self.assertEqual([c.fn_name for c in claims], ["ok"])

    def test_rejects_non_test_cfg_and_allows_exact_cfg_test(self) -> None:
        """Reproduces Round 2 Finding 2 (#[cfg] + macro_rules! shadow, enclosing/out-of-line mod cfg) and verifies #[cfg(test)]."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            bad_cases = [
                (
                    "cfg_fn_macro_shadow",
                    {
                        "src/lib.rs": (
                            "macro_rules! shadow_pass { () => { #[test] fn v() {} }; }\n"
                            "// requirement: REQ-AUTO-001\n"
                            '#[cfg(feature = "off")]\n'
                            "#[test]\n"
                            "fn v() { panic!(); }\n"
                            '#[cfg(not(feature = "off"))]\n'
                            "shadow_pass!();\n"
                        )
                    },
                ),
                (
                    "cfg_fn_blank_line",
                    {
                        "src/lib.rs": (
                            '#[cfg(feature = "off")]\n\n'
                            "// requirement: REQ-AUTO-001\n"
                            "#[test]\n"
                            "fn v() {}\n"
                        )
                    },
                ),
                (
                    "cfg_attr_on_fn",
                    {
                        "src/lib.rs": (
                            "// requirement: REQ-AUTO-001\n"
                            '#[cfg_attr(feature = "off", ignore)]\n'
                            "#[test]\n"
                            "fn v() {}\n"
                        )
                    },
                ),
                (
                    "cfg_all_test_unix_on_fn",
                    {
                        "src/lib.rs": (
                            "// requirement: REQ-AUTO-001\n"
                            "#[cfg(all(test, unix))]\n"
                            "#[test]\n"
                            "fn v() {}\n"
                        )
                    },
                ),
                (
                    "file_inner_cfg",
                    {
                        "src/lib.rs": '#![cfg(feature = "off")]\n// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n'
                    },
                ),
                (
                    "file_inner_cfg_attr",
                    {
                        "src/lib.rs": (
                            "#![cfg_attr(test, allow(dead_code))]\n"
                            "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n"
                        )
                    },
                ),
                (
                    "inline_mod_inner_cfg",
                    {
                        "src/lib.rs": (
                            "mod tests {\n"
                            '    #![cfg(feature = "off")]\n'
                            "    // requirement: REQ-AUTO-001\n"
                            "    #[test]\n"
                            "    fn v() {}\n"
                            "}\n"
                        )
                    },
                ),
                (
                    "enclosing_inline_mod_cfg",
                    {
                        "src/lib.rs": (
                            '#[cfg(feature = "off")]\n'
                            "mod tests {\n"
                            "    // requirement: REQ-AUTO-001\n"
                            "    #[test]\n"
                            "    fn v() {}\n"
                            "}\n"
                        )
                    },
                ),
                (
                    "nested_enclosing_inline_mod_cfg",
                    {
                        "src/lib.rs": (
                            '#[cfg(feature = "off")]\n'
                            "mod outer {\n"
                            "    #[cfg(test)]\n"
                            "    mod inner {\n"
                            "        // requirement: REQ-AUTO-001\n"
                            "        #[test]\n"
                            "        fn v() {}\n"
                            "    }\n"
                            "}\n"
                        )
                    },
                ),
                (
                    "out_of_line_mod_cfg",
                    {
                        "src/lib.rs": '#[cfg(feature = "off")]\npub mod sub;\n',
                        "src/sub.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n",
                    },
                ),
                (
                    "out_of_line_mod_cfg_attr",
                    {
                        "src/lib.rs": "#[cfg_attr(test, allow(unused))]\npub mod sub;\n",
                        "src/sub.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n",
                    },
                ),
                (
                    "out_of_line_mod_ancestor_cfg",
                    {
                        "src/lib.rs": '#[cfg(feature = "off")]\npub mod outer;\n',
                        "src/outer/mod.rs": "pub mod leaf;\n",
                        "src/outer/leaf.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n",
                    },
                ),
                (
                    "out_of_line_mod_inside_cfg_inline_mod",
                    {
                        "src/lib.rs": '#[cfg(feature = "off")]\nmod outer { pub mod inner; }\n',
                        "src/outer/inner.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n",
                    },
                ),
                (
                    "parent_file_inner_cfg_reaches_child",
                    {
                        "src/lib.rs": '#![cfg(feature = "off")]\npub mod sub;\n',
                        "src/sub.rs": "// requirement: REQ-AUTO-001\n#[test]\nfn v() {}\n",
                    },
                ),
            ]
            for name, files in bad_cases:
                _write_crate(base / name, "crates/a", "a", files)
                with self.assertRaisesRegex(MapperError, r"conditional attribute", msg=name):
                    extract_claims(base / name)

            # Exact #[cfg(test)] / #![cfg(test)] on inline mod, out-of-line mod, inner attr, and test fn still passes.
            ok_repo = base / "exact_cfg_test_ok"
            _write_crate(
                ok_repo,
                "crates/a",
                "a",
                {
                    "src/lib.rs": (
                        "#[cfg(unix)]\nmod unix_only { pub fn h() {} }\n"
                        "#[cfg(unix)]\nmod plat_file;\n"
                        "#[cfg(test)]\nmod sub;\n"
                        "#[cfg(test)]\nmod tests {\n"
                        "    #![cfg(test)]\n"
                        "    // requirement: REQ-AUTO-001\n"
                        "    #[cfg(test)]\n"
                        "    #[test]\n"
                        "    fn inline_ok() {}\n"
                        "}\n"
                    ),
                    "src/plat_file.rs": "#![cfg(unix)]\npub fn only_unix() {}\n",
                    "src/sub.rs": "#![cfg(test)]\n// requirement: REQ-AUTO-001\n#[test]\nfn sub_ok() {}\n",
                },
            )
            claims = extract_claims(ok_repo)
            self.assertEqual([c.fn_name for c in claims], ["inline_ok", "sub_ok"])

    def test_locate_fn_body_handles_const_generic_comparisons_and_param_attrs(self) -> None:
        """Reproduces Round 2 Finding 4: const-generic `{ 1 < 2 }` in `where` must not desync `_locate_fn_body`."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/a",
                "a",
                {
                    "src/lib.rs": (
                        "// requirement: REQ-EMPTY-SPOOF\n"
                        "#[test]\n"
                        "fn empty_spoof() where Guard<{ 1 < 2 }>: Sized {}\n"
                        "fn decoy() where Guard<{ 1 > 0 }>: Sized { assert!(real_check()); }\n"
                        "\n"
                        "// requirement: REQ-CONST-OK\n"
                        "#[test]\n"
                        "fn real_const_generic() where Guard<{ 1 < 2 }>: Sized {\n"
                        "    assert!(real_check());\n"
                        "}\n"
                        "\n"
                        "macro_rules! Unit { ($($t:tt)*) => { () }; }\n"
                        "// requirement: REQ-MACRO-SPOOF\n"
                        "#[test]\n"
                        "fn macro_ret_spoof() -> Unit! { assert!(real_check()); } {}\n"
                        "\n"
                        "// requirement: REQ-NEVER-OK\n"
                        "#[test]\n"
                        "fn never_ret_ok() -> ! {\n"
                        "    assert!(real_check());\n"
                        "    loop {}\n"
                        "}\n"
                    )
                },
            )
            claims = {c.fn_name: c for c in extract_claims(repo)}
            self.assertEqual(set(claims), {"empty_spoof", "real_const_generic", "macro_ret_spoof", "never_ret_ok"})
            for bad_fn in ("empty_spoof", "macro_ret_spoof"):
                self.assertIsNotNone(claims[bad_fn].assertion_check, msg=bad_fn)
                self.assertFalse(claims[bad_fn].assertion_check.passed, msg=bad_fn)
                self.assertEqual(claims[bad_fn].assertion_check.status, "empty_body", msg=bad_fn)
            for ok_fn in ("real_const_generic", "never_ret_ok"):
                self.assertIsNotNone(claims[ok_fn].assertion_check, msg=ok_fn)
                self.assertTrue(claims[ok_fn].assertion_check.passed, msg=ok_fn)


if __name__ == "__main__":
    unittest.main(verbosity=2)
