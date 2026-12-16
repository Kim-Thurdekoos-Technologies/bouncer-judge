#!/usr/bin/env python3
"""Offline end-to-end fixture, security, redaction, and workflow contract tests for issue #46."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
EG_DIR = REPO_ROOT / "actions" / "engine-grade"
POLICY_DIR = EG_DIR / "policy"
WORKER_PY = EG_DIR / "worker.py"
VERDICT_PY = EG_DIR / "verdict.py"
ACTION_YML = EG_DIR / "action.yml"
JUDGE_YML = REPO_ROOT / ".github" / "workflows" / "judge.yml"
JUDGE_DIR = REPO_ROOT / "actions" / "judge"

for d in (EG_DIR, JUDGE_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import publish_summary  # noqa: E402
import summary as diag_summary  # noqa: E402
import verdict as verdict_mod  # noqa: E402
from worker import ARTIFACT_FILENAME, EngineGradeCIError, compute_artifact_binding, verify_clean_candidate_tree  # noqa: E402

POISON_ENV = {
    "GITHUB_TOKEN": "ghs_secret_worker_token_1234",
    "GH_TOKEN": "ghp_secret_worker_token_5678",
    "FASTINO_API_KEY": "fast_sk_secret_9999",
    "JUDGE_SECRET_KEY": "judge-secret",
    "VERDICT_STORE_TOKEN": "verdict-secret",
    "NEGATIVE_CONTROL_DATA": "private-control",
    "ACTIONS_RUNTIME_TOKEN": "actions-runtime-secret",
    "ACTIONS_CACHE_URL": "https://cache.example",
    "GITHUB_ENV": "/tmp/should-not-exist-env",
    "GITHUB_PATH": "/tmp/should-not-exist-path",
    "GITHUB_STEP_SUMMARY": "/tmp/should-not-exist-summary",
    "AWS_SECRET_ACCESS_KEY": "aws-secret",
    "OPENAI_API_KEY": "sk-secret-openai-1234567890",
    "LD_PRELOAD": "/nonexistent/preload.so",
    "RUSTC_WRAPPER": "/nonexistent/wrapper",
    "RANDOM_CUSTOM_VAR": "should-be-stripped",
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "commit.gpgsign=false",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            *args,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_candidate_repo(root: Path, lib_rs: str, *, include_lock: bool = True) -> tuple[Path, str, str]:
    repo = root / "cand"
    (repo / "crates" / "core" / "src").mkdir(parents=True)
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/core"]\nresolver = "2"\n', encoding="utf-8")
    if include_lock:
        (repo / "Cargo.lock").write_text("# lockfile\nversion = 3\n", encoding="utf-8")
    (repo / "crates" / "core" / "Cargo.toml").write_text(
        '[package]\nname = "core"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
    )
    (repo / "crates" / "core" / "src" / "lib.rs").write_text(lib_rs, encoding="utf-8")
    _git(repo, "init", "-b", "main")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init fixture")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    head = _git(repo, "rev-parse", "HEAD")
    return repo, tree, head


def _write_policy(
    root: Path,
    *,
    passed: list[str] | None = None,
    mode: str = "ratchet",
    register_version: str | None = None,
    extra_title: str | None = None,
) -> tuple[Path, Path, Path, str]:
    pdir = root / "policy"
    pdir.mkdir(parents=True, exist_ok=True)
    reg_obj = json.loads((POLICY_DIR / "requirements.json").read_text(encoding="utf-8"))
    if register_version is not None:
        reg_obj["register_version"] = register_version
    if extra_title is not None:
        reg_obj["requirements"][0]["title"] = extra_title
    reg_bytes = (json.dumps(reg_obj, indent=2) + "\n").encode("utf-8")
    reg_sha = _sha256(reg_bytes)
    reg_path = pdir / "requirements.json"
    lock_path = pdir / "requirements.sha256"
    base_path = pdir / "baseline.json"
    reg_path.write_bytes(reg_bytes)
    lock_path.write_text(f"{reg_sha}  requirements.json\n", encoding="utf-8")
    base_obj = {
        "schema_version": 1,
        "milestone": "Stage 5",
        "mode": mode,
        "register_version": reg_obj["register_version"],
        "register_sha256": reg_sha,
        "passed": list(passed or []),
        "human_signoffs": {},
    }
    base_path.write_text(json.dumps(base_obj, indent=2) + "\n", encoding="utf-8")
    return reg_path, lock_path, base_path, reg_sha


def _write_fake_cargo(
    bin_dir: Path,
    *,
    list_cases: dict[str, dict[str, Any]],
    run_events: list[dict[str, Any]],
    run_rc: int = 0,
    list_rc: int = 0,
    env_dump: Path | None = None,
    mutate_file: Path | None = None,
) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    list_payload = {
        "rust-suites": {
            "core::core": {
                "package-name": "core",
                "binary-name": "core",
                "status": "listed",
                "testcases": list_cases,
            }
        }
    }
    run_text = "".join(json.dumps(ev) + "\n" for ev in run_events)
    data_dir = bin_dir / ".fake-data"
    data_dir.mkdir(exist_ok=True)
    (data_dir / "list.json").write_text(json.dumps(list_payload), encoding="utf-8")
    (data_dir / "run.jsonl").write_text(run_text, encoding="utf-8")
    cfg = {
        "list_rc": list_rc,
        "run_rc": run_rc,
        "env_dump": str(env_dump) if env_dump else "",
        "mutate_file": str(mutate_file) if mutate_file else "",
        "list_file": str(data_dir / "list.json"),
        "run_file": str(data_dir / "run.jsonl"),
    }
    (data_dir / "cfg.json").write_text(json.dumps(cfg), encoding="utf-8")
    script = bin_dir / "cargo"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"cfg = json.load(open({str(data_dir / 'cfg.json')!r}, encoding='utf-8'))\n"
        "if cfg['env_dump']:\n"
        "    entry = {'argv': sys.argv[1:], 'env': dict(os.environ)}\n"
        "    with open(cfg['env_dump'], 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(entry) + '\\n')\n"
        "if cfg['mutate_file'] and 'run' in sys.argv:\n"
        "    with open(cfg['mutate_file'], 'a', encoding='utf-8') as fh:\n"
        "        fh.write('\\n// mutated during test run\\n')\n"
        "if 'list' in sys.argv:\n"
        "    sys.stdout.write(open(cfg['list_file'], encoding='utf-8').read())\n"
        "    sys.exit(cfg['list_rc'])\n"
        "if 'run' in sys.argv:\n"
        "    sys.stdout.write(open(cfg['run_file'], encoding='utf-8').read())\n"
        "    sys.exit(cfg['run_rc'])\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    script.chmod(0o755)


def _run_py(script: Path, args: list[str], *, env_extra: dict[str, str] | None = None, path_prefix: Path | None = None) -> subprocess.CompletedProcess[str]:
    base_path = os.environ.get("PATH", "/usr/bin:/bin")
    env = {"PATH": f"{path_prefix}:{base_path}" if path_prefix else base_path, "HOME": os.environ.get("HOME", "/tmp")}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-B", "-I", str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _parse_kv_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        k, v = line.split("=", 1)
        out[k] = v
    return out


def _rebind_artifact(obj: dict[str, Any]) -> tuple[bytes, str]:
    payload = {k: v for k, v in obj.items() if k != "binding_sha256"}
    obj["binding_sha256"] = compute_artifact_binding(payload)
    raw = (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    return raw, _sha256(raw)


def _extract_job_block(text: str, name: str) -> str:
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if re.match(rf"^  {re.escape(name)}:\s*$", ln)), None)
    if start is None:
        return ""
    out = [lines[start]]
    for ln in lines[start + 1 :]:
        if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", ln) or re.match(r"^[a-zA-Z0-9_-]+:", ln):
            break
        out.append(ln)
    while out and (not out[-1].strip() or re.match(r"^  #", out[-1])):
        out.pop()
    return "\n".join(out)


def _parse_needs(block: str) -> list[str]:
    m = re.search(r"^\s+needs:\s*\[([^\]]+)\]", block, re.MULTILINE)
    if m:
        return [p.strip().strip("'\"") for p in m.group(1).split(",") if p.strip()]
    m = re.search(r"^\s+needs:\s*([A-Za-z0-9_-]+)\s*$", block, re.MULTILINE)
    return [m.group(1).strip()] if m else []


def _stage_pass_fragments(frags_dir: Path) -> None:
    publish_summary.collect_job_fragment(
        job="outer-gate",
        output_file=frags_dir / "diag-outer-gate" / "fragment.json",
        outcomes={"compare": "success", "pr_guards": "success", "candidate_tree": "success"},
        logs={},
    )
    for job, extra in (
        ("checks-lint", {}),
        ("checks-rust", {"test_ledger": "success"}),
        ("checks-shell", {"bats_junit": "success"}),
    ):
        publish_summary.collect_job_fragment(
            job=job,
            output_file=frags_dir / f"diag-{job}" / "fragment.json",
            outcomes={"pre_verify": "success", "lane": "success", "post_verify": "success", **extra},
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


class EngineGradeCITests(unittest.TestCase):
    def test_clean_non_regressing_pass_and_env_stripping(self) -> None:
        lib_rs = (
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
            "#[cfg(test)]\nmod tests {\n    use super::add;\n"
            "    // requirement: REQ-AUTO-001\n"
            "    #[test]\n"
            "    fn req_one_passes() { assert_eq!(add(1, 2), 3); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, tree, head = _make_candidate_repo(root, lib_rs)
            reg, lock, base, reg_sha = _write_policy(root, passed=["REQ-AUTO-001"], mode="ratchet")
            env_dump = root / "cargo-env.jsonl"
            bin_dir = root / "bin"
            _write_fake_cargo(
                bin_dir,
                list_cases={"tests::req_one_passes": {"ignored": False, "filter-match": {"status": "matches"}}},
                run_events=[
                    {"type": "suite", "event": "started", "test_count": 1},
                    {"type": "test", "event": "started", "name": "core::core$tests::req_one_passes"},
                    {"type": "test", "event": "ok", "name": "core::core$tests::req_one_passes"},
                    {"type": "suite", "event": "ok", "passed": 1, "failed": 0},
                ],
                env_dump=env_dump,
            )

            out1, out2 = root / "out1", root / "out2"
            gh_out = root / "gh-out.txt"
            poison = {**POISON_ENV, "GITHUB_OUTPUT": str(gh_out)}
            common_w = [
                f"--candidate-dir={repo}",
                f"--expected-tree={tree}",
                f"--head-sha={head}",
                "--run-id=46001",
                "--run-attempt=1",
                f"--register={reg}",
                f"--lock={lock}",
                f"--baseline={base}",
            ]
            w1 = _run_py(WORKER_PY, [*common_w, f"--output-dir={out1}", f"--github-output={gh_out}"], env_extra=poison, path_prefix=bin_dir)
            self.assertEqual(w1.returncode, 0, w1.stderr)
            w2 = _run_py(WORKER_PY, [*common_w, f"--output-dir={out2}"], env_extra=poison, path_prefix=bin_dir)
            self.assertEqual(w2.returncode, 0, w2.stderr)

            art1 = (out1 / ARTIFACT_FILENAME).read_bytes()
            art2 = (out2 / ARTIFACT_FILENAME).read_bytes()
            self.assertEqual(art1, art2, "worker artifact must be byte-identical across runs")
            kvs = _parse_kv_file(gh_out)
            self.assertEqual(kvs["candidate-tree"], tree)
            self.assertEqual(kvs["artifact-sha256"], _sha256(art1))
            self.assertRegex(kvs["artifact-sha256"], r"^[0-9a-f]{64}$")

            # Verify fake cargo saw zero forbidden/poisoned env vars.
            calls = [json.loads(ln) for ln in env_dump.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 4)  # list + run across 2 invocations
            for call in calls:
                cenv = call["env"]
                for bad in (*POISON_ENV, "GITHUB_OUTPUT"):
                    self.assertNotIn(bad, cenv, f"leaked env var {bad} into cargo")
                self.assertEqual(cenv.get("BOUNCER_JUDGE_ISOLATED_WORKER"), "1")
                self.assertEqual(cenv.get("CARGO_TERM_COLOR"), "never")
                self.assertNotEqual(cenv.get("TMPDIR"), str(out1))
                if "run" in call["argv"]:
                    self.assertEqual(cenv.get("NEXTEST_EXPERIMENTAL_LIBTEST_JSON"), "1")
                    self.assertIn("--no-fail-fast", call["argv"])
                    self.assertIn("--no-tests=pass", call["argv"])
                    self.assertIn("libtest-json-plus", call["argv"])

            pub1, pub2 = root / "pub1.json", root / "pub2.json"
            sum1, sum2 = root / "sum1.md", root / "sum2.md"
            common_v = [
                f"--artifact-file={out1 / ARTIFACT_FILENAME}",
                f"--artifact-root={out1}",
                f"--expected-artifact-sha256={kvs['artifact-sha256']}",
                f"--expected-tree={tree}",
                f"--worker-candidate-tree={kvs['candidate-tree']}",
                f"--head-sha={head}",
                "--run-id=46001",
                "--run-attempt=1",
                "--require-source=cargo-nextest",
                f"--register={reg}",
                f"--lock={lock}",
                f"--baseline={base}",
            ]
            v1 = _run_py(VERDICT_PY, [*common_v, f"--public-output={pub1}", f"--summary-file={sum1}"])
            v2 = _run_py(VERDICT_PY, [*common_v, f"--public-output={pub2}", f"--summary-file={sum2}"])
            self.assertEqual(v1.returncode, 0, v1.stdout + v1.stderr)
            self.assertEqual(v2.returncode, 0, v2.stdout + v2.stderr)
            self.assertEqual(v1.stdout, v2.stdout)
            self.assertEqual(pub1.read_bytes(), pub2.read_bytes())
            self.assertEqual(sum1.read_bytes(), sum2.read_bytes())

            summary_obj = json.loads(pub1.read_text(encoding="utf-8"))
            self.assertEqual(summary_obj["status"], "PASS")
            self.assertEqual(summary_obj["mode"], "ratchet")
            self.assertEqual(summary_obj["candidate_tree"], tree)
            self.assertEqual(summary_obj["register_sha256"], reg_sha)
            self.assertEqual(summary_obj["counts"]["passed"], 1)
            self.assertEqual(summary_obj["counts"]["no_test"], 1)
            self.assertEqual(summary_obj["counts"]["regressed"], 0)
            self.assertEqual(summary_obj["counts"]["failed"], 0)
            self.assertEqual(summary_obj["blocking_ids"], [])
            self.assertIn("engine-grade-verdict: status=PASS", v1.stdout)
            self.assertIn("passed=1 failed=0 weak_assertion=0 skipped=0 no_test=1", v1.stdout)
            self.assertIn("## Engine Grade Summary: PASS", sum1.read_text(encoding="utf-8"))

            # Worker rejects unsafe output directories and symlinked Cargo.lock / github-output.
            for bad_out in (repo / "inside-out", root / "verdict-store" / "x", root / "private-controls" / "x"):
                bad_res = _run_py(WORKER_PY, [*common_w, f"--output-dir={bad_out}"], path_prefix=bin_dir)
                self.assertEqual(bad_res.returncode, 2)
            sym_out = root / "sym-out"
            sym_out.symlink_to(root / "out1")
            self.assertEqual(_run_py(WORKER_PY, [*common_w, f"--output-dir={sym_out}"], path_prefix=bin_dir).returncode, 2)
            sym_gh = root / "sym-gh.txt"
            sym_gh.symlink_to(root / "target-gh.txt")
            self.assertEqual(
                _run_py(WORKER_PY, [*common_w, f"--output-dir={root / 'out3'}", f"--github-output={sym_gh}"], path_prefix=bin_dir).returncode,
                2,
            )
            self.assertFalse((root / "target-gh.txt").exists())

    def test_grade_regression_fail(self) -> None:
        lib_rs = (
            "pub fn f(x: i32) -> i32 { x + 1 }\n"
            "#[cfg(test)]\nmod tests {\n    use super::f;\n"
            "    // requirement: REQ-AUTO-002\n"
            "    #[test]\n"
            "    fn req_two_passes() { assert_eq!(f(1), 2); }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, tree, head = _make_candidate_repo(root, lib_rs)
            reg, lock, base, _ = _write_policy(root, passed=["REQ-AUTO-001"], mode="ratchet")
            nx = root / "run.jsonl"
            nx.write_text(
                json.dumps({"type": "test", "event": "ok", "name": "core::core$tests::req_two_passes"}) + "\n",
                encoding="utf-8",
            )
            out_dir = root / "out"
            w = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={repo}", f"--output-dir={out_dir}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46002", f"--register={reg}", f"--lock={lock}",
                    f"--baseline={base}", f"--nextest-json={nx}",
                ],
            )
            self.assertEqual(w.returncode, 0, w.stderr)
            art_sha = _sha256((out_dir / ARTIFACT_FILENAME).read_bytes())
            sum_md = root / "summary.md"
            pub = root / "pub.json"
            v = _run_py(
                VERDICT_PY,
                [
                    f"--artifact-file={out_dir / ARTIFACT_FILENAME}", f"--artifact-root={out_dir}",
                    f"--expected-artifact-sha256={art_sha}", f"--expected-tree={tree}",
                    f"--worker-candidate-tree={tree}", f"--head-sha={head}", "--run-id=46002",
                    f"--register={reg}", f"--lock={lock}", f"--baseline={base}",
                    f"--public-output={pub}", f"--summary-file={sum_md}",
                ],
            )
            self.assertEqual(v.returncode, 1, v.stdout + v.stderr)
            self.assertIn("status=FAIL reason=grade_gate_failed", v.stdout)
            self.assertIn("regressed=REQ-AUTO-001", v.stdout)
            self.assertIn("blocking=REQ-AUTO-001", v.stdout)
            pub_obj = json.loads(pub.read_text(encoding="utf-8"))
            self.assertEqual(pub_obj["regressed_ids"], ["REQ-AUTO-001"])
            self.assertEqual(pub_obj["counts"]["regressed"], 1)
            self.assertEqual(pub_obj["counts"]["passed"], 1)
            self.assertIn("- **Regressed:** `REQ-AUTO-001`", sum_md.read_text(encoding="utf-8"))

    def test_assertion_free_tautological_failed_skipped_and_strict_fail(self) -> None:
        cases = [
            (
                "assertion_free",
                "#[test]\nfn empty_claim() { let _x = 1 + 1; }\n",
                "core::core$empty_claim",
                "ok",
                0,
                "ratchet",
                "grade_gate_failed",
                ["weak_assertion=REQ-AUTO-001", "failed=REQ-AUTO-001", "blocking=REQ-AUTO-001"],
            ),
            (
                "tautological",
                "#[test]\nfn taut_claim() { assert_eq!(1, 1); }\n",
                "core::core$taut_claim",
                "ok",
                0,
                "ratchet",
                "grade_gate_failed",
                ["weak_assertion=REQ-AUTO-001", "blocking=REQ-AUTO-001"],
            ),
            (
                "failed_test",
                "pub fn f(x: i32) -> i32 { x }\n#[test]\nfn fail_claim() { assert_eq!(f(1), 2); }\n",
                "core::core$fail_claim",
                "failed",
                100,
                "ratchet",
                "grade_gate_failed",
                ["failed=REQ-AUTO-001", "nextest_rc=100"],
            ),
            (
                "skipped_test",
                "pub fn f(x: i32) -> i32 { x }\n#[test]\n#[ignore]\nfn ign_claim() { assert_eq!(f(1), 1); }\n",
                "core::core$ign_claim",
                "ignored",
                0,
                "ratchet",
                "grade_gate_failed",
                ["skipped=REQ-AUTO-001", "blocking=REQ-AUTO-001"],
            ),
            (
                "unrelated_nextest_failure",
                "pub fn f(x: i32) -> i32 { x }\n#[test]\nfn ok_claim() { assert_eq!(f(1), 1); }\n",
                "core::core$ok_claim",
                "ok",
                100,
                "ratchet",
                "nextest_run_failed",
                ["reason=nextest_run_failed", "nextest_rc=100"],
            ),
            (
                "strict_blocks_no_test_and_unsigned",
                "pub fn f(x: i32) -> i32 { x }\n#[test]\nfn ok_claim() { assert_eq!(f(1), 1); }\n",
                "core::core$ok_claim",
                "ok",
                0,
                "strict",
                "grade_gate_failed",
                ["no_test=REQ-AUTO-002", "unsigned_human_signoff=REQ-HUMAN-001"],
            ),
        ]
        for label, body, test_id, ev, nx_rc, mode, want_reason, want_tokens in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                lib_rs = body.replace("#[test]", "// requirement: REQ-AUTO-001\n#[test]", 1)
                repo, tree, head = _make_candidate_repo(root, lib_rs)
                reg, lock, base, _ = _write_policy(root, passed=[], mode=mode)
                nx = root / "run.jsonl"
                nx.write_text(json.dumps({"type": "test", "event": ev, "name": test_id}) + "\n", encoding="utf-8")
                out_dir = root / "out"
                w = _run_py(
                    WORKER_PY,
                    [
                        f"--candidate-dir={repo}", f"--output-dir={out_dir}", f"--expected-tree={tree}",
                        f"--head-sha={head}", "--run-id=46003", f"--register={reg}", f"--lock={lock}",
                        f"--baseline={base}", f"--nextest-json={nx}", f"--nextest-exit-code={nx_rc}",
                    ],
                )
                self.assertEqual(w.returncode, 0, f"{label}: {w.stderr}")
                art_sha = _sha256((out_dir / ARTIFACT_FILENAME).read_bytes())
                v = _run_py(
                    VERDICT_PY,
                    [
                        f"--artifact-file={out_dir / ARTIFACT_FILENAME}", f"--artifact-root={out_dir}",
                        f"--expected-artifact-sha256={art_sha}", f"--expected-tree={tree}",
                        f"--worker-candidate-tree={tree}", f"--head-sha={head}", "--run-id=46003",
                        f"--register={reg}", f"--lock={lock}", f"--baseline={base}",
                    ],
                )
                self.assertEqual(v.returncode, 1, f"{label}: {v.stdout} {v.stderr}")
                self.assertIn(f"reason={want_reason}", v.stdout)
                for tok in want_tokens:
                    self.assertIn(tok, v.stdout, f"{label}: missing {tok!r}")

    def test_tampered_artifact_tree_mismatch_symlinks_and_integrity_fail(self) -> None:
        lib_rs = (
            "pub fn f(x: i32) -> i32 { x }\n"
            "// requirement: REQ-AUTO-001\n#[test]\nfn weak() { let _ = f(1); }\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, tree, head = _make_candidate_repo(root, lib_rs)
            reg, lock, base, _ = _write_policy(root, passed=[], mode="ratchet")
            nx = root / "run.jsonl"
            nx.write_text(json.dumps({"type": "test", "event": "ok", "name": "core::core$weak"}) + "\n", encoding="utf-8")
            out_dir = root / "out"
            w = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={repo}", f"--output-dir={out_dir}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46004", f"--register={reg}", f"--lock={lock}",
                    f"--baseline={base}", f"--nextest-json={nx}",
                ],
            )
            self.assertEqual(w.returncode, 0, w.stderr)
            art_path = out_dir / ARTIFACT_FILENAME
            orig_bytes = art_path.read_bytes()
            orig_sha = _sha256(orig_bytes)

            def _verdict(
                af: Path = art_path,
                ar: Path | None = out_dir,
                sha: str = orig_sha,
                etree: str = tree,
                wtree: str | None = tree,
                ehead: str = head,
                rid: str = "46004",
                att: str = "1",
                req_src: str = "",
                rpath: Path = reg,
                lpath: Path = lock,
                bpath: Path = base,
            ) -> subprocess.CompletedProcess[str]:
                args = [
                    f"--artifact-file={af}", f"--expected-artifact-sha256={sha}",
                    f"--expected-tree={etree}", f"--head-sha={ehead}",
                    f"--run-id={rid}", f"--run-attempt={att}",
                    f"--register={rpath}", f"--lock={lpath}", f"--baseline={bpath}",
                ]
                if ar is not None:
                    args.append(f"--artifact-root={ar}")
                if wtree is not None:
                    args.append(f"--worker-candidate-tree={wtree}")
                if req_src:
                    args.append(f"--require-source={req_src}")
                return _run_py(VERDICT_PY, args)

            # 1. Raw byte tamper without updating expected digest.
            tampered = root / "t1"
            tampered.mkdir()
            (tampered / ARTIFACT_FILENAME).write_bytes(orig_bytes + b" ")
            r = _verdict(af=tampered / ARTIFACT_FILENAME, ar=tampered, sha=orig_sha)
            self.assertEqual(r.returncode, 2)
            self.assertIn("reason=artifact_digest_mismatch", r.stdout)

            # 2. Provenance & input mismatches.
            other_hex = "0" * 40 if tree != "0" * 40 else "f" * 40
            self.assertIn("reason=provenance_mismatch", _verdict(etree=other_hex, wtree=other_hex).stdout)
            self.assertIn("reason=provenance_mismatch", _verdict(wtree=other_hex).stdout)
            self.assertIn("reason=invalid_input", _verdict(wtree="").stdout)
            self.assertIn("reason=invalid_input", _verdict(sha="").stdout)
            self.assertIn("reason=provenance_mismatch", _verdict(ehead=other_hex).stdout)
            self.assertIn("reason=provenance_mismatch", _verdict(rid="99999").stdout)
            self.assertIn("reason=provenance_mismatch", _verdict(att="2").stdout)
            self.assertIn("reason=provenance_mismatch", _verdict(req_src="cargo-nextest").stdout)

            # 3. Binding mismatch with matching file digest.
            t_dir = root / "t_bind"
            t_dir.mkdir()
            obj = json.loads(orig_bytes)
            obj["binding_sha256"] = "a" * 64
            tb = (json.dumps(obj) + "\n").encode("utf-8")
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=_sha256(tb)).stdout)

            # 4. Forged report.verdict = PASS (even with valid binding + file digest).
            obj = json.loads(orig_bytes)
            obj["report"]["verdict"] = "PASS"
            obj["report"]["gate"]["passed"] = True
            tb, ts = _rebind_artifact(obj)
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=ts).stdout)

            # 5. Forged mapping grade status while assertion_check.passed stays False.
            obj = json.loads(orig_bytes)
            for g in obj["mapping"]["grades"]:
                if g["requirement_id"] == "REQ-AUTO-001":
                    g["status"] = "passed"
                    g["credited"] = True
                    g["claiming_tests"][0]["status"] = "passed"
            tb, ts = _rebind_artifact(obj)
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=ts).stdout)

            # 6. Omitted claiming test in mapping.grades while still in mapping.claims.
            obj = json.loads(orig_bytes)
            for g in obj["mapping"]["grades"]:
                if g["requirement_id"] == "REQ-AUTO-001":
                    g["claiming_tests"] = []
                    g["status"] = "no_test"
            tb, ts = _rebind_artifact(obj)
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=ts).stdout)

            # 7. Boolean-as-int spoofing in mapping.counts and report.counts (Python True == 1).
            obj = json.loads(orig_bytes)
            obj["mapping"]["counts"]["failed"] = True
            tb, ts = _rebind_artifact(obj)
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=ts).stdout)

            obj = json.loads(orig_bytes)
            obj["report"]["counts"]["failed"] = True
            tb, ts = _rebind_artifact(obj)
            (t_dir / ARTIFACT_FILENAME).write_bytes(tb)
            self.assertIn("reason=report_integrity_mismatch", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=ts).stdout)

            # 8. Duplicate JSON key in artifact.
            dup_bytes = b'{"schema_version": 1, "schema_version": 1}\n'
            (t_dir / ARTIFACT_FILENAME).write_bytes(dup_bytes)
            self.assertIn("reason=missing_or_invalid_artifact", _verdict(af=t_dir / ARTIFACT_FILENAME, ar=t_dir, sha=_sha256(dup_bytes)).stdout)

            # 9. Register lock mismatch & baseline register_sha256 mismatch.
            bad_lock = root / "bad.sha256"
            bad_lock.write_text(f"{'b' * 64}  requirements.json\n", encoding="utf-8")
            self.assertIn("reason=register_integrity_error", _verdict(lpath=bad_lock).stdout)
            bad_base = root / "bad-base.json"
            base_obj = json.loads(base.read_text(encoding="utf-8"))
            base_obj["register_sha256"] = "c" * 64
            bad_base.write_text(json.dumps(base_obj), encoding="utf-8")
            self.assertIn("reason=baseline_integrity_error", _verdict(bpath=bad_base).stdout)
            other_pol = root / "other_pol"
            oreg, olock, obase, _ = _write_policy(other_pol, register_version="9.9.9-other")
            self.assertIn("reason=register_integrity_error", _verdict(rpath=oreg, lpath=olock, bpath=obase).stdout)

            # 10. Artifact path traversal, symlink artifact, sibling symlink, oversized artifact, symlink outputs.
            escape_path = out_dir / ".." / "out" / ARTIFACT_FILENAME
            self.assertIn("reason=missing_or_invalid_artifact", _verdict(af=escape_path, ar=out_dir).stdout)
            sym_dir = root / "sym_dir"
            sym_dir.mkdir()
            (sym_dir / ARTIFACT_FILENAME).symlink_to(art_path)
            self.assertIn("reason=missing_or_invalid_artifact", _verdict(af=sym_dir / ARTIFACT_FILENAME, ar=sym_dir).stdout)
            sib_dir = root / "sib_dir"
            sib_dir.mkdir()
            shutil.copy2(art_path, sib_dir / ARTIFACT_FILENAME)
            (sib_dir / "evil-link").symlink_to(art_path)
            self.assertIn("reason=missing_or_invalid_artifact", _verdict(af=sib_dir / ARTIFACT_FILENAME, ar=sib_dir).stdout)

            orig_max = verdict_mod.MAX_ARTIFACT_BYTES
            try:
                verdict_mod.MAX_ARTIFACT_BYTES = 32
                with self.assertRaises(EngineGradeCIError) as ctx:
                    verdict_mod.verify_engine_grade(
                        artifact_file=art_path, artifact_root=out_dir, expected_artifact_sha256=orig_sha,
                        expected_tree=tree, expected_head_sha=head, expected_run_id="46004",
                        register_path=reg, lock_path=lock, baseline_path=base,
                    )
                self.assertEqual(ctx.exception.code, "missing_or_invalid_artifact")
            finally:
                verdict_mod.MAX_ARTIFACT_BYTES = orig_max

            sym_pub = root / "sym-pub.json"
            sym_pub.symlink_to(root / "no-write-pub.json")
            r_sp = _run_py(
                VERDICT_PY,
                [
                    f"--artifact-file={art_path}", f"--artifact-root={out_dir}",
                    f"--expected-artifact-sha256={orig_sha}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46004", f"--register={reg}",
                    f"--lock={lock}", f"--baseline={base}", f"--public-output={sym_pub}",
                ],
            )
            self.assertEqual(r_sp.returncode, 2)
            self.assertFalse((root / "no-write-pub.json").exists())
            sym_sum = root / "sym-sum.md"
            sym_sum.symlink_to(root / "no-write-sum.md")
            r_ss = _run_py(
                VERDICT_PY,
                [
                    f"--artifact-file={art_path}", f"--artifact-root={out_dir}",
                    f"--expected-artifact-sha256={orig_sha}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46004", f"--register={reg}",
                    f"--lock={lock}", f"--baseline={base}", f"--summary-file={sym_sum}",
                ],
            )
            self.assertEqual(r_ss.returncode, 2)
            self.assertFalse((root / "no-write-sum.md").exists())

            # 11. Worker tree mismatch, dirty tree, mutation during cargo run, and bad cargo exit code.
            self.assertEqual(
                _run_py(
                    WORKER_PY,
                    [
                        f"--candidate-dir={repo}", f"--output-dir={root / 'w_bad1'}",
                        f"--expected-tree={other_hex}", f"--head-sha={head}", "--run-id=46005",
                        f"--register={reg}", f"--lock={lock}", f"--baseline={base}", f"--nextest-json={nx}",
                    ],
                ).returncode,
                2,
            )
            mut_bin = root / "mut-bin"
            _write_fake_cargo(
                mut_bin,
                list_cases={},
                run_events=[],
                mutate_file=repo / "crates" / "core" / "src" / "lib.rs",
            )
            w_mut_out = root / "w_mut"
            w_mut_gh = root / "w_mut_gh.txt"
            r_mut = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={repo}", f"--output-dir={w_mut_out}",
                    f"--expected-tree={tree}", f"--head-sha={head}", "--run-id=46006",
                    f"--register={reg}", f"--lock={lock}", f"--baseline={base}", f"--github-output={w_mut_gh}",
                ],
                path_prefix=mut_bin,
            )
            self.assertEqual(r_mut.returncode, 2)
            self.assertFalse((w_mut_out / ARTIFACT_FILENAME).exists())
            self.assertFalse(w_mut_gh.exists())
            with self.assertRaises(EngineGradeCIError):
                verify_clean_candidate_tree(repo, tree, phase="dirty-check")

            _git(repo, "checkout", "--", "crates/core/src/lib.rs")
            # Stealth assume-unchanged edit is caught via live git write-tree.
            _git(repo, "update-index", "--assume-unchanged", "crates/core/src/lib.rs")
            (repo / "crates" / "core" / "src" / "lib.rs").write_text("// stealth\n", encoding="utf-8")
            with self.assertRaises(EngineGradeCIError):
                verify_clean_candidate_tree(repo, tree, phase="assume-unchanged")
            _git(repo, "update-index", "--no-assume-unchanged", "crates/core/src/lib.rs")
            _git(repo, "checkout", "--", "crates/core/src/lib.rs")
            fail_bin = root / "fail-bin"
            _write_fake_cargo(fail_bin, list_cases={}, run_events=[], run_rc=101)
            self.assertEqual(
                _run_py(
                    WORKER_PY,
                    [
                        f"--candidate-dir={repo}", f"--output-dir={root / 'w_101'}",
                        f"--expected-tree={tree}", f"--head-sha={head}", "--run-id=46007",
                        f"--register={reg}", f"--lock={lock}", f"--baseline={base}",
                    ],
                    path_prefix=fail_bin,
                ).returncode,
                2,
            )
            empty100_bin = root / "empty100-bin"
            _write_fake_cargo(empty100_bin, list_cases={}, run_events=[], run_rc=100)
            self.assertEqual(
                _run_py(
                    WORKER_PY,
                    [
                        f"--candidate-dir={repo}", f"--output-dir={root / 'w_100e'}",
                        f"--expected-tree={tree}", f"--head-sha={head}", "--run-id=46007",
                        f"--register={reg}", f"--lock={lock}", f"--baseline={base}",
                    ],
                    path_prefix=empty100_bin,
                ).returncode,
                2,
            )
            sym_lock_root = root / "sym_lock"
            sl_repo, sl_tree, sl_head = _make_candidate_repo(sym_lock_root, "pub fn x() {}\n", include_lock=False)
            ext_lock = sym_lock_root / "ext.lock"
            ext_lock.write_text("# ext\n", encoding="utf-8")
            (sl_repo / "Cargo.lock").symlink_to(ext_lock)
            _git(sl_repo, "add", "Cargo.lock")
            _git(sl_repo, "commit", "-m", "symlink lock")
            sl_tree = _git(sl_repo, "rev-parse", "HEAD^{tree}")
            sl_head = _git(sl_repo, "rev-parse", "HEAD")
            self.assertEqual(
                _run_py(
                    WORKER_PY,
                    [
                        f"--candidate-dir={sl_repo}", f"--output-dir={sym_lock_root / 'out'}",
                        f"--expected-tree={sl_tree}", f"--head-sha={sl_head}", "--run-id=46007",
                        f"--register={reg}", f"--lock={lock}", f"--baseline={base}",
                    ],
                    path_prefix=empty100_bin,
                ).returncode,
                2,
            )

    def test_redaction_untrusted_isolation_and_diagnostic_summary_integration(self) -> None:
        lib_rs = (
            "// requirement: REQ-AUTO-001\n#[test]\nfn secret_test_name_canary() { let _ = 1; }\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, tree, head = _make_candidate_repo(root, lib_rs)
            reg, lock, base, _ = _write_policy(
                root,
                passed=[],
                register_version="1.0|<script>`x`",
                extra_title="TITLE_CANARY_MUST_NOT_APPEAR <img src=x onerror=alert(1)>",
            )
            nx = root / "run.jsonl"
            nx.write_text(
                json.dumps({"type": "test", "event": "ok", "name": "core::core$secret_test_name_canary"}) + "\n",
                encoding="utf-8",
            )
            out_dir = root / "out"
            w = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={repo}", f"--output-dir={out_dir}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46008", f"--register={reg}", f"--lock={lock}",
                    f"--baseline={base}", f"--nextest-json={nx}",
                ],
            )
            self.assertEqual(w.returncode, 0, w.stderr)
            art_sha = _sha256((out_dir / ARTIFACT_FILENAME).read_bytes())
            pub, sum_md = root / "pub.json", root / "sum.md"
            v = _run_py(
                VERDICT_PY,
                [
                    f"--artifact-file={out_dir / ARTIFACT_FILENAME}", f"--artifact-root={out_dir}",
                    f"--expected-artifact-sha256={art_sha}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46008", f"--register={reg}", f"--lock={lock}",
                    f"--baseline={base}", f"--public-output={pub}", f"--summary-file={sum_md}",
                ],
            )
            self.assertEqual(v.returncode, 1)
            combined = v.stdout + pub.read_text(encoding="utf-8") + sum_md.read_text(encoding="utf-8")
            for forbidden in ("secret_test_name_canary", "TITLE_CANARY_MUST_NOT_APPEAR", "<script>", "<img", "crates/core/src/lib.rs"):
                self.assertNotIn(forbidden, combined)

            # Redaction block returns exit 3 and writes neither public-output nor summary-file.
            leak_root = root / "leak"
            leak_root.mkdir()
            lreg, llock, lbase, _ = _write_policy(leak_root, register_version="1.0-controls.json")
            lout = leak_root / "out"
            lw = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={repo}", f"--output-dir={lout}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46009", f"--register={lreg}", f"--lock={llock}",
                    f"--baseline={lbase}", f"--nextest-json={nx}",
                ],
            )
            self.assertEqual(lw.returncode, 0, lw.stderr)
            lsha = _sha256((lout / ARTIFACT_FILENAME).read_bytes())
            lpub, lsum = leak_root / "pub.json", leak_root / "sum.md"
            lv = _run_py(
                VERDICT_PY,
                [
                    f"--artifact-file={lout / ARTIFACT_FILENAME}", f"--artifact-root={lout}",
                    f"--expected-artifact-sha256={lsha}", f"--expected-tree={tree}",
                    f"--head-sha={head}", "--run-id=46009", f"--register={lreg}", f"--lock={llock}",
                    f"--baseline={lbase}", f"--public-output={lpub}", f"--summary-file={lsum}",
                ],
            )
            self.assertEqual(lv.returncode, 3)
            self.assertEqual(lv.stdout.strip(), "engine-grade-verdict: status=FAIL reason=redaction_blocked")
            self.assertFalse(lpub.exists())
            self.assertFalse(lsum.exists())

            # Diagnostic summary pipeline captures engine-grade-verdict failure and blocks private leaks.
            frags = root / "frags"
            _stage_pass_fragments(frags)
            eg_log = root / "eg.log"
            eg_log.write_text(v.stdout, encoding="utf-8")
            publish_summary.collect_job_fragment(
                job="engine-grade-verdict",
                output_file=frags / "diag-engine-grade-verdict" / "fragment.json",
                outcomes={"engine_grade_verdict": "failure"},
                logs={"engine_grade_verdict": eg_log},
            )
            results = {j: "success" for j in publish_summary.UPSTREAM_JOBS}
            results["engine-grade-verdict"] = "failure"
            pkt, md = publish_summary.publish_step_summary(
                fragments_dir=frags,
                summary_file=root / "diag-summary.md",
                repository="Kim-Thurdekoos-Technologies/bouncer",
                event_name="pull_request",
                head_sha=head,
                candidate_tree=tree,
                job_results=results,
            )
            self.assertEqual(pkt["status"], "FAIL")
            self.assertIn("`engine-grade-verdict.failed`", md)
            self.assertIn("REQ-AUTO-001", md)
            cancel_frag = publish_summary.collect_job_fragment(
                job="engine-grade-verdict",
                output_file=root / "cancel-frag.json",
                outcomes={"engine_grade_verdict": "cancelled"},
                logs={},
            )
            self.assertEqual(cancel_frag["checks"], [{"name": "engine-grade-verdict", "status": "INCOMPLETE"}])

            bad_eg_log = root / "bad-eg.log"
            bad_eg_log.write_text("engine-grade-verdict: operation=remove_heading\n", encoding="utf-8")
            with self.assertRaises(diag_summary.RedactionError):
                publish_summary.collect_job_fragment(
                    job="engine-grade-verdict",
                    output_file=root / "bad-frag.json",
                    outcomes={"engine_grade_verdict": "success"},
                    logs={"engine_grade_verdict": bad_eg_log},
                )

            # Worker stderr sanitizes untrusted control characters / workflow command newlines.
            bad_repo_root = root / "inj"
            bad_repo, bad_tree, bad_head = _make_candidate_repo(bad_repo_root, "// requirement: BAD\x1b[31mID\n")
            winj = _run_py(
                WORKER_PY,
                [
                    f"--candidate-dir={bad_repo}", f"--output-dir={bad_repo_root / 'out'}",
                    f"--expected-tree={bad_tree}", f"--head-sha={bad_head}", "--run-id=46010",
                    f"--nextest-json={nx}",
                ],
            )
            self.assertEqual(winj.returncode, 2)
            self.assertNotIn("\x1b", winj.stderr)
            self.assertEqual(len(winj.stderr.strip().splitlines()), 1)

    def test_action_yml_wrapper_and_judge_workflow_contracts(self) -> None:
        action_text = ACTION_YML.read_text(encoding="utf-8")
        run_m = re.search(r"      run: \|\n((?:        .*\n?)+)", action_text)
        self.assertIsNotNone(run_m)
        assert run_m is not None
        wrapper = "\n".join(ln[8:] if ln.startswith("        ") else "" for ln in run_m.group(1).splitlines())
        self.assertNotIn("${{", wrapper, "action.yml run block must not interpolate GitHub expressions")
        self.assertNotIn("PIPESTATUS[1]", action_text)

        # Exercise action.yml wrapper end-to-end with stub cargo and default starter policy.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo, tree, head = _make_candidate_repo(root, "pub fn ok() -> bool { true }\n")
            bin_dir = root / "bin"
            _write_fake_cargo(bin_dir, list_cases={}, run_events=[])
            out_dir = root / "w-out"
            gh_out = root / "gh-out"
            gh_out.write_text("", encoding="utf-8")
            base_path = os.environ.get("PATH", "/usr/bin:/bin")
            w_env = {
                "PATH": f"{bin_dir}:{base_path}",
                "HOME": os.environ.get("HOME", "/tmp"),
                "GITHUB_ACTION_PATH": str(EG_DIR),
                "GITHUB_OUTPUT": str(gh_out),
                **{k: v for k, v in POISON_ENV.items() if k != "GITHUB_OUTPUT"},
                "EG_MODE": "worker",
                "EG_EXPECTED_TREE": tree,
                "EG_HEAD_SHA": head,
                "EG_RUN_ID": "46011",
                "EG_RUN_ATTEMPT": "1",
                "EG_OUTPUT_DIR": str(out_dir),
            }
            wp = subprocess.run(["bash", "-c", wrapper], cwd=repo, env=w_env, capture_output=True, text=True, check=False)
            self.assertEqual(wp.returncode, 0, wp.stderr)
            kvs = _parse_kv_file(gh_out)

            gh_sum = root / "gh-sum.md"
            gh_sum.write_text("", encoding="utf-8")
            pub_out = root / "pub.json"
            log_file = root / "diag" / "eg.log"
            v_env = {
                "PATH": base_path,
                "HOME": os.environ.get("HOME", "/tmp"),
                "GITHUB_ACTION_PATH": str(EG_DIR),
                "GITHUB_STEP_SUMMARY": str(gh_sum),
                "GITHUB_TOKEN": "ghs_must_be_unset",
                "EG_MODE": "verdict",
                "EG_EXPECTED_TREE": tree,
                "EG_HEAD_SHA": head,
                "EG_RUN_ID": "46011",
                "EG_RUN_ATTEMPT": "1",
                "EG_ARTIFACT_FILE": str(out_dir / ARTIFACT_FILENAME),
                "EG_ARTIFACT_ROOT": str(out_dir),
                "EG_EXPECTED_ARTIFACT_SHA256": kvs["artifact-sha256"],
                "EG_WORKER_CANDIDATE_TREE": kvs["candidate-tree"],
                "EG_PUBLIC_OUTPUT": str(pub_out),
                "EG_LOG_FILE": str(log_file),
            }
            vp = subprocess.run(["bash", "-c", wrapper], cwd=root, env=v_env, capture_output=True, text=True, check=False)
            self.assertEqual(vp.returncode, 0, vp.stdout + vp.stderr)
            self.assertIn("status=PASS", log_file.read_text(encoding="utf-8"))
            self.assertIn("## Engine Grade Summary: PASS", gh_sum.read_text(encoding="utf-8"))

            # Symlink and traversal log-file fail closed.
            sym_log = root / "sym.log"
            sym_log.symlink_to(root / "outside.log")
            self.assertEqual(
                subprocess.run(["bash", "-c", wrapper], cwd=root, env={**v_env, "EG_LOG_FILE": str(sym_log)}, capture_output=True, check=False).returncode,
                2,
            )
            self.assertFalse((root / "outside.log").exists())
            self.assertEqual(
                subprocess.run(["bash", "-c", wrapper], cwd=root, env={**v_env, "EG_LOG_FILE": "../escape.log"}, capture_output=True, check=False).returncode,
                2,
            )

        # Verify judge.yml contracts and SHA-pin parity.
        wf = JUDGE_YML.read_text(encoding="utf-8")
        w_blk = _extract_job_block(wf, "engine-grade-worker")
        v_blk = _extract_job_block(wf, "engine-grade-verdict")
        final_blk = _extract_job_block(wf, "verdict")
        dm_blk = _extract_job_block(wf, "decision-model")
        self.assertTrue(w_blk and v_blk and final_blk and dm_blk)

        self.assertEqual(_parse_needs(w_blk), ["outer-gate"])
        perm_m = re.search(r"^    permissions:\n((?:      [^\n]+\n?)+)", w_blk, re.MULTILINE)
        self.assertIsNotNone(perm_m)
        assert perm_m is not None
        self.assertEqual([ln.strip() for ln in perm_m.group(1).splitlines() if ln.strip()], ["contents: read"])
        self.assertIn("persist-credentials: false", w_blk)
        self.assertIn("artifact-sha256: ${{ steps.grade.outputs.artifact-sha256 }}", w_blk)
        self.assertIn("candidate-tree: ${{ steps.grade.outputs.candidate-tree }}", w_blk)
        self.assertIn("if-no-files-found: error", w_blk)
        self.assertIn("engine-grade-artifact.json", w_blk)
        pre_i = w_blk.find("mode: verify-tree")
        rustup_i = w_blk.find("rustup toolchain install")
        grade_i = w_blk.find("mode: worker")
        post_i = w_blk.rfind("mode: verify-tree")
        up_i = w_blk.find("actions/upload-artifact@")
        self.assertTrue(0 < pre_i < rustup_i < grade_i < post_i < up_i)
        for bad in ("secrets.", "FASTINO_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "contents: write", "issues:", "pull-requests:", "checks:", "controls.json"):
            self.assertNotIn(bad, w_blk)

        self.assertEqual(_parse_needs(v_blk), ["outer-gate", "engine-grade-worker"])
        self.assertRegex(v_blk, r"(?m)^    permissions:\s*\{\}\s*$")
        for req in (
            "actions/download-artifact@",
            "name: engine-grade-report",
            "path: ${{ runner.temp }}/engine-grade-in",
            "mode: verdict",
            "artifact-root: ${{ runner.temp }}/engine-grade-in",
            "expected-artifact-sha256: ${{ needs.engine-grade-worker.outputs.artifact-sha256 }}",
            "expected-tree: ${{ needs.outer-gate.outputs.candidate-tree }}",
            "worker-candidate-tree: ${{ needs.engine-grade-worker.outputs.candidate-tree }}",
            "name: engine-grade-public-summary",
            "name: diag-engine-grade-verdict",
        ):
            self.assertIn(req, v_blk)
        for bad in ("actions/checkout@", "cargo ", "rustup ", "scripts/ci.sh", "secrets.", "FASTINO_API_KEY", "GITHUB_TOKEN", "contents: write"):
            self.assertNotIn(bad, v_blk)

        self.assertIn("engine-grade-worker", _parse_needs(final_blk))
        self.assertIn("engine-grade-verdict", _parse_needs(final_blk))
        self.assertIn("engine-grade-verdict", _parse_needs(dm_blk))

        # Check all internal action pins are 40-hex, consistent, ancestors of HEAD, and drift-free.
        is_shallow = (
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "rev-parse", "--is-shallow-repository"],
                capture_output=True, text=True, check=False,
            ).stdout.strip()
            == "true"
        )
        eg_pins = set(re.findall(r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/engine-grade@([0-9a-f]{40})\b", wf))
        self.assertEqual(len(eg_pins), 1, f"expected 1 pin for actions/engine-grade, got {eg_pins}")
        if not is_shallow:
            for action_name in ("engine-grade", "judge", "diagnostic-summary", "ci-lane", "pr-guards", "slice-worker", "slice-verdict", "decision-model"):
                pins = set(
                    re.findall(
                        rf"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/{re.escape(action_name)}@([0-9a-f]{{40}})\b",
                        wf,
                    )
                )
                self.assertEqual(len(pins), 1, f"expected 1 consistent pin for actions/{action_name}, got {pins}")
                pinned = next(iter(pins))
                self.assertEqual(
                    subprocess.run(["git", "-C", str(REPO_ROOT), "merge-base", "--is-ancestor", pinned, "HEAD"], check=False).returncode,
                    0,
                    f"actions/{action_name}@{pinned} is not an ancestor of HEAD",
                )
                self.assertEqual(
                    subprocess.run(["git", "-C", str(REPO_ROOT), "diff", "--quiet", pinned, "HEAD", "--", f"actions/{action_name}"], check=False).returncode,
                    0,
                    f"actions/{action_name} drifted from pinned SHA {pinned}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
