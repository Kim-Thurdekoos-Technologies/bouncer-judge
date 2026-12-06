#!/usr/bin/env python3
"""End-to-end live runner test for worker_collect.py + cargo-nextest + cargo-mutants + verify.py.

Runs on ubuntu-24.04 in qualification-trials.yml where cargo-nextest and cargo-mutants are
installed, verifying both strong Rust tests (PASS) and weak assertion-free Rust tests (FAIL).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
WORKER_DIR = REPO_ROOT / "actions" / "slice-worker"
VERDICT_DIR = REPO_ROOT / "actions" / "slice-verdict"
POLICY_DIR = SLICE_GATE_DIR / "policy"

for d in (SLICE_GATE_DIR, WORKER_DIR, VERDICT_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

from verify import VerdictError, run_privileged_verdict  # noqa: E402
from worker_collect import collect_worker_evidence  # noqa: E402

SLICE_PATH = "issues/required-measurements/01-check-required-results.md"
SLICE_MD = """# Check required results

## Outcome

Rejects missing measurements and clears when all pass.

## Done when

- Missing measurement holds.
  `required_measurements::missing_holds`
- All required passing clears.
  `required_measurements::all_pass`

## Not in this slice

- Other modules.

## Read first

- `PLAN.md`
"""

CARGO_TOML = """[package]
name = "pilot-core"
version = "0.1.0"
edition = "2021"
"""

BASE_LIB_RS = """pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
"""

STRONG_LIB_RS = """pub mod required_measurements;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
"""


def _git(cwd: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=str(cwd), text=True).strip()


def _setup_workspace(ws: Path, mod_rs: str) -> tuple[str, str, str]:
    ws.mkdir(parents=True, exist_ok=True)
    _git(ws, "init", "-q", "-b", "main")
    _git(ws, "config", "user.email", "judge-e2e@example.invalid")
    _git(ws, "config", "user.name", "Judge E2E")
    (ws / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (ws / "src").mkdir()
    (ws / "src" / "lib.rs").write_text(BASE_LIB_RS, encoding="utf-8")
    subprocess.run(["cargo", "generate-lockfile"], cwd=str(ws), check=True)
    _git(ws, "add", "-A")
    _git(ws, "commit", "-q", "--no-gpg-sign", "-m", "base commit")
    base_sha = _git(ws, "rev-parse", "HEAD")

    (ws / "src" / "lib.rs").write_text(STRONG_LIB_RS, encoding="utf-8")
    (ws / "src" / "required_measurements.rs").write_text(mod_rs, encoding="utf-8")
    _git(ws, "add", "-A")
    _git(ws, "commit", "-q", "--no-gpg-sign", "-m", f"Implement pilot\n\nCloses-slice: {SLICE_PATH}")
    head_sha = _git(ws, "rev-parse", "HEAD")
    tree_sha = _git(ws, "rev-parse", "HEAD^{tree}")
    return base_sha, head_sha, tree_sha


def _make_ctx(head_sha: str, tree_sha: str, run_id: str, ev_sha: str) -> dict:
    return {
        "event_name": "pull_request",
        "repository": "Kim-Thurdekoos-Technologies/bouncer",
        "pr_number": 701,
        "head_sha": head_sha,
        "main_sha": "c" * 40,
        "authoritative_tree": tree_sha,
        "run_id": run_id,
        "run_attempt": 1,
        "expected_evidence_sha256": ev_sha,
        "changed_paths": ["src/lib.rs", "src/required_measurements.rs"],
        "deleted_paths": [],
        "commit_messages": [f"Implement pilot\n\nCloses-slice: {SLICE_PATH}"],
        "main_files": {SLICE_PATH: SLICE_MD},
        "issue_metadata": {
            SLICE_PATH: {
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


def main() -> int:
    for tool in ("cargo-nextest", "cargo-mutants"):
        if shutil.which(tool) is None:
            print(f"rust-mutants-e2e: missing required tool {tool}", file=sys.stderr)
            return 1

    selectors = [
        "required_measurements::missing_holds",
        "required_measurements::all_pass",
    ]
    # Note: in Cargo, tests inside `mod required_measurements { mod tests { fn missing_holds } }`
    # have nextest full name `required_measurements::tests::missing_holds`, while tests directly
    # inside `mod required_measurements` have `required_measurements::missing_holds`.
    # Update STRONG_MOD_RS / WEAK_MOD_RS test path to test both exact and suffix matching!
    env = dict(os.environ)
    env["CARGO_BUILD_BUILD_DIR"] = "target"

    with tempfile.TemporaryDirectory(prefix="rust-mutants-e2e-") as tmp_str:
        tmp = Path(tmp_str)

        # Case 1: Strong tests (exact + suffix-matched module path) -> real cargo-mutants catches -> PASS
        strong_src = """pub fn evaluate(required_present: bool, all_ok: bool) -> bool {
    required_present && all_ok
}

#[cfg(test)]
#[test]
fn missing_holds() {
    assert!(!evaluate(false, true));
}

#[cfg(test)]
mod nested {
    pub mod required_measurements {
        use super::super::evaluate;

        #[test]
        fn all_pass() {
            assert!(evaluate(true, true));
            assert!(!evaluate(true, false));
        }
    }
}
"""
        strong_ws = tmp / "strong"
        base_sha, head_sha, tree_sha = _setup_workspace(strong_ws, strong_src)
        strong_out = tmp / "strong-out"
        res_strong = collect_worker_evidence(
            candidate_dir=strong_ws,
            output_dir=strong_out,
            candidate_tree=tree_sha,
            head_sha=head_sha,
            base_sha=base_sha,
            run_id="e2e-strong",
            run_attempt=1,
            selectors=selectors,
            changed_paths=["src/lib.rs", "src/required_measurements.rs"],
            base_env=env,
        )
        try:
            verdict = run_privileged_verdict(
                evidence_path=strong_out / "worker-evidence.json",
                context=_make_ctx(head_sha, tree_sha, "e2e-strong", res_strong["evidence_sha256"]),
                candidate_dir=strong_ws,
            )
        except VerdictError:
            print("strong selectors:", res_strong["evidence"]["selectors"], file=sys.stderr)
            print("strong mutations:", res_strong["evidence"]["rust_mutations_by_selector"], file=sys.stderr)
            raise
        assert verdict["overall_status"] == "PASS", verdict
        print(
            "  ok  rust-mutants-e2e: strong tests (exact + suffix nextest + real cargo-mutants) -> PASS",
            {k: len(v) for k, v in res_strong["evidence"]["rust_mutations_by_selector"].items()},
        )

        # Case 2: Weak assertion-free test (`missing_holds` has no assert) -> FAIL CLOSED
        weak_src = strong_src.replace("assert!(!evaluate(false, true));", "let _ = evaluate(false, true);")
        weak_ws = tmp / "weak"
        w_base, w_head, w_tree = _setup_workspace(weak_ws, weak_src)
        weak_out = tmp / "weak-out"
        res_weak = collect_worker_evidence(
            candidate_dir=weak_ws,
            output_dir=weak_out,
            candidate_tree=w_tree,
            head_sha=w_head,
            base_sha=w_base,
            run_id="e2e-weak",
            run_attempt=1,
            selectors=selectors,
            changed_paths=["src/lib.rs", "src/required_measurements.rs"],
            base_env=env,
        )
        try:
            run_privileged_verdict(
                evidence_path=weak_out / "worker-evidence.json",
                context=_make_ctx(w_head, w_tree, "e2e-weak", res_weak["evidence_sha256"]),
                candidate_dir=weak_ws,
            )
        except VerdictError:
            print("  ok  rust-mutants-e2e: weak assertion-free test caught by real cargo-mutants -> FAIL CLOSED")
        else:
            raise AssertionError("weak assertion-free Rust test unexpectedly passed!")

    print("rust-mutants-e2e: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
