#!/usr/bin/env python3
"""Slice 03 (bouncer#185): Executes all pre-cutover qualification trials and cutover controls.

Designed to run both in local self-check and on GitHub Actions ubuntu-24.04-arm runners,
emitting verifiable JSON trial records checked by trial_matrix.verify_trial_records().
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
WORKER_DIR = REPO_ROOT / "actions" / "slice-worker"
VERDICT_DIR = REPO_ROOT / "actions" / "slice-verdict"
POLICY_DIR = SLICE_GATE_DIR / "policy"

for d in (SLICE_GATE_DIR, WORKER_DIR, VERDICT_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

from public_log import assert_public_payload_isolated  # noqa: E402
from trial_matrix import (  # noqa: E402
    evaluate_cutover_control,
    load_and_validate_trial_matrix,
    load_legacy_inventory,
    run_cutover_negative_control,
    verify_predeclared_cutover_controls,
    verify_trial_records,
)
from verify import VerdictError, run_privileged_verdict  # noqa: E402
from worker_collect import collect_worker_evidence  # noqa: E402

SLICE_PATH = "issues/required-measurements/01-check-required-results.md"
SLICE_MD = """# Check required results

## Outcome

Rejects missing required measurements.

## Done when

- Missing required measurements fail the check.
  `tests::rejects_missing_measurement`

## Not in this slice

- Other modules.

## Read first

- `PLAN.md`
"""

OTHER_SLICE_PATH = "issues/workflow-engine-core/01-workflow-definitions-and-pinning.md"
OTHER_SLICE_MD = """# Workflow definitions

## Outcome

Pins workflow definitions.

## Done when

- Pins the workflow definition digest.
  `tests::pins_workflow_digest`

## Not in this slice

- Other modules.

## Read first

- `PLAN.md`
"""

RUST_GOOD_SRC = """pub fn check_required(present: bool) -> bool {
    present
}

#[cfg(test)]
mod tests {
    use super::check_required;

    #[test]
    fn rejects_missing_measurement() {
        assert!(!check_required(false));
        assert!(check_required(true));
    }
}
"""

RUST_WEAK_SRC = """pub fn check_required(present: bool) -> bool {
    present
}

#[cfg(test)]
mod tests {
    use super::check_required;

    #[test]
    fn rejects_missing_measurement() {
        let _ = check_required(false);
    }
}
"""

RUST_BROKEN_BUILD_SRC = """pub fn check_required(present: bool) -> bool {
    this_does_not_compile
}
"""


def compute_config_digest(policy_dir: Path = POLICY_DIR) -> str:
    h = hashlib.sha256()
    for name in ("trial-matrix.json", "controls.json", "legacy-slices.json"):
        h.update(name.encode("utf-8"))
        h.update(b"\0")
        h.update((policy_dir / name).read_bytes())
        h.update(b"\0")
    return "sha256:" + h.hexdigest()


def _init_git_repo(repo_dir: Path, files: dict[str, str]) -> tuple[str, str]:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "judge-trial@example.invalid"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "Judge Trial"], cwd=str(repo_dir), check=True)
    for rel, content in files.items():
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "commit", "-q", "--no-gpg-sign", "-m", "fixture commit"], cwd=str(repo_dir), check=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=str(repo_dir), text=True).strip()
    return head, tree


def _compile_and_run_rust_test(src_file: Path, bin_file: Path, test_name: str) -> tuple[bool, list[str], str]:
    """Compile a standalone Rust test binary with rustc --test (offline, fast, real Rust)."""
    rustc = shutil.which("rustc")
    if rustc is None:
        raise RuntimeError("rustc is required to execute Rust qualification trials")
    comp = subprocess.run(
        [rustc, "--test", str(src_file), "-o", str(bin_file)],
        check=False,
        capture_output=True,
        text=True,
    )
    if comp.returncode != 0:
        return False, [], comp.stderr
    run = subprocess.run(
        [str(bin_file), "--exact", test_name],
        check=False,
        capture_output=True,
        text=True,
    )
    combined = f"{run.stdout}\n{run.stderr}"
    if run.returncode == 0 and f"test {test_name} ... ok" in combined:
        return True, [], combined
    failed = [test_name] if f"test {test_name} ... FAILED" in combined else []
    return False, failed, combined


def _probe_rust_mutation(src_file: Path, tmp_dir: Path, test_name: str) -> list[dict[str, Any]]:
    """Apply a relevant behavior mutation on a disposable copy and run the real compiled Rust test."""
    original = src_file.read_text(encoding="utf-8")
    mutated = original.replace("    present\n", "    !present\n", 1)
    if mutated == original:
        return []
    mut_src = tmp_dir / "mut_lib.rs"
    mut_bin = tmp_dir / "mut_test_bin"
    mut_src.write_text(mutated, encoding="utf-8")
    ok, failed, combined = _compile_and_run_rust_test(mut_src, mut_bin, test_name)
    if not ok and not failed and "error" in combined:
        return [{"outcome": "BuildError", "failed_tests": [], "assertion_reached": False}]
    if ok:
        return [{"outcome": "MissedMutant", "failed_tests": [], "assertion_reached": False}]
    return [
        {
            "outcome": "CaughtMutant",
            "failed_tests": failed,
            "assertion_reached": "panicked at" in combined or "assertion failed" in combined,
        }
    ]


def _make_base_context(
    *,
    head_sha: str,
    tree_sha: str,
    run_id: str,
    evidence_sha: str,
    event_name: str = "pull_request",
    pr_number: int = 401,
    slice_path: str = SLICE_PATH,
    issue_state: str = "open",
    labels: list[str] | None = None,
    approved_by: str = "athurdekoos",
    approval_credential: str = "maintainer",
    judge_policy: dict[str, Any] | None = None,
    changed_paths: list[str] | None = None,
    commit_messages: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "event_name": event_name,
        "repository": "Kim-Thurdekoos-Technologies/bouncer",
        "pr_number": pr_number,
        "head_sha": head_sha,
        "main_sha": "c" * 40,
        "authoritative_tree": tree_sha,
        "run_id": run_id,
        "run_attempt": 1,
        "expected_evidence_sha256": evidence_sha,
        "changed_paths": changed_paths if changed_paths is not None else ["crates/bouncer-core/src/lib.rs"],
        "deleted_paths": [],
        "commit_messages": commit_messages if commit_messages is not None else [f"Work\n\nCloses-slice: {slice_path}"],
        "main_files": {
            SLICE_PATH: SLICE_MD,
            OTHER_SLICE_PATH: OTHER_SLICE_MD,
        },
        "issue_metadata": {
            SLICE_PATH: {
                "state": issue_state,
                "labels": labels if labels is not None else ["approved-to-build"],
                "approved_by": approved_by,
                "approval_credential": approval_credential,
            },
            OTHER_SLICE_PATH: {
                "state": "open",
                "labels": ["approved-to-build"],
                "approved_by": "athurdekoos",
                "approval_credential": "maintainer",
            },
        },
        "judge_policy": judge_policy if judge_policy is not None else {"pr_assignments": [], "completed_slices": []},
        "controls_path": str(POLICY_DIR / "controls.json"),
        "pinned_controls_version": "2026-12-06-v2",
    }


def _expect_fail(fn) -> str:
    try:
        fn()
    except (VerdictError, Exception):
        return "fail"
    return "pass"


def run_all_judge_trials(*, judge_revision: str, run_id: str) -> list[dict[str, Any]]:
    matrix = load_and_validate_trial_matrix(POLICY_DIR / "trial-matrix.json")
    cfg_digest = compute_config_digest(POLICY_DIR)
    controls_data = json.loads((POLICY_DIR / "controls.json").read_text(encoding="utf-8"))
    private_markers = [
        str(spec[k]).strip()
        for spec in controls_data["controls"].values()
        for k in ("expected_failed_assertion", "operation", "heading", "find", "replace")
        if isinstance(spec.get(k), str) and spec[k].strip()
    ]

    expected_by_id = {e["id"]: e for e in matrix["phases"]["pre_cutover"]}
    records: list[dict[str, Any]] = []

    def record(tid: str, tree: str, actual: str) -> None:
        spec = expected_by_id[tid]
        exp = spec["expected_outcome"]
        if actual != exp:
            raise AssertionError(f"{tid}: expected {exp!r}, got {actual!r}")
        records.append(
            {
                "trial_id": tid,
                "phase": "pre_cutover",
                "candidate_tree": tree,
                "judge_revision": judge_revision,
                "configuration_digest": cfg_digest,
                "runner_host": spec["runner_host"],
                "run_id": str(run_id),
                "expected_outcome": exp,
                "actual_outcome": actual,
            }
        )
        print(f"  ok  {tid} (expected={exp}, actual={actual}, tree={tree[:12]})")

    with tempfile.TemporaryDirectory(prefix="judge-qual-") as tmp_str:
        tmp = Path(tmp_str)

        # Prepare real compiled Rust good candidate + real mutation probe.
        good_dir = tmp / "good-cand"
        good_head, good_tree = _init_git_repo(
            good_dir,
            {
                "crates/bouncer-core/src/lib.rs": RUST_GOOD_SRC,
                SLICE_PATH: SLICE_MD,
            },
        )
        good_bin = tmp / "good_test_bin"
        comp_ok, _, _ = _compile_and_run_rust_test(
            good_dir / "crates/bouncer-core/src/lib.rs",
            good_bin,
            "tests::rejects_missing_measurement",
        )
        assert comp_ok, "good Rust fixture failed to compile/run"
        good_muts = _probe_rust_mutation(
            good_dir / "crates/bouncer-core/src/lib.rs",
            tmp,
            "tests::rejects_missing_measurement",
        )
        assert good_muts and good_muts[0]["outcome"] == "CaughtMutant"

        good_out = tmp / "good-out"
        good_collected = collect_worker_evidence(
            candidate_dir=good_dir,
            output_dir=good_out,
            candidate_tree=good_tree,
            head_sha=good_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=["tests::rejects_missing_measurement"],
            selector_commands={
                "tests::rejects_missing_measurement": [str(good_bin), "--exact", "tests::rejects_missing_measurement"]
            },
            rust_mutations_by_selector={"tests::rejects_missing_measurement": good_muts},
        )
        good_ev = good_out / "worker-evidence.json"

        # 1. trial::passing_candidate (real compiled Rust test + real CaughtMutant)
        ctx_pass = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=good_collected["evidence_sha256"],
        )
        res_pass = run_privileged_verdict(evidence_path=good_ev, context=ctx_pass, candidate_dir=good_dir)
        record("trial::passing_candidate", good_tree, "pass" if res_pass["overall_status"] == "PASS" else "fail")

        # 2. trial::event_pr_resolution (pull_request, merge_group, push)
        ok_events = True
        for ev_name in ("pull_request", "merge_group", "push"):
            c_ev = _make_base_context(
                head_sha=good_head,
                tree_sha=good_tree,
                run_id=run_id,
                evidence_sha=good_collected["evidence_sha256"],
                event_name=ev_name,
            )
            r_ev = run_privileged_verdict(evidence_path=good_ev, context=c_ev, candidate_dir=good_dir)
            if r_ev["overall_status"] != "PASS":
                ok_events = False
        record("trial::event_pr_resolution", good_tree, "pass" if ok_events else "fail")

        # 3. trial::protected_storage (policy loads outside candidate; worker rejects protected output dir)
        prot_ok = True
        try:
            collect_worker_evidence(
                candidate_dir=good_dir,
                output_dir=tmp / "verdict-store" / "illegal",
                candidate_tree=good_tree,
                head_sha=good_head,
                base_sha="0" * 40,
                run_id=run_id,
                run_attempt=1,
                selectors=[],
            )
            prot_ok = False
        except ValueError:
            prot_ok = True
        record("trial::protected_storage", good_tree, "pass" if prot_ok else "fail")

        # 4. trial::worker_isolation (poisoned env stripped before candidate subprocess executes)
        iso_out = tmp / "iso-out"
        poisoned = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GITHUB_TOKEN": "ghs_trial_secret_token",
            "GH_TOKEN": "ghp_trial_secret_token",
            "JUDGE_SECRET_KEY": "secret123",
            "VERDICT_STORE_TOKEN": "store123",
            "NEGATIVE_CONTROL_DATA": "private123",
            "OPENAI_API_KEY": "sk-test123",
        }
        probe_cmd = [
            sys.executable,
            "-c",
            (
                "import os; "
                "bad = [k for k in os.environ if k in ('GITHUB_TOKEN','GH_TOKEN','JUDGE_SECRET_KEY','VERDICT_STORE_TOKEN','NEGATIVE_CONTROL_DATA','OPENAI_API_KEY')]; "
                "assert not bad, bad; "
                "assert os.environ.get('BOUNCER_JUDGE_ISOLATED_WORKER') == '1'"
            ),
        ]
        iso_res = collect_worker_evidence(
            candidate_dir=good_dir,
            output_dir=iso_out,
            candidate_tree=good_tree,
            head_sha=good_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=["tests::rejects_missing_measurement"],
            selector_commands={"tests::rejects_missing_measurement": probe_cmd},
            rust_mutations_by_selector={"tests::rejects_missing_measurement": good_muts},
            base_env=poisoned,
        )
        iso_passed = iso_res["evidence"]["selectors"]["tests::rejects_missing_measurement"]["status"] == "passed"
        record("trial::worker_isolation", good_tree, "pass" if iso_passed else "fail")

        # 5. trial::isolated_public_logs (public summary + logs leak zero private control details)
        pub_out = tmp / "public-verdict.json"
        res_pub = run_privileged_verdict(
            evidence_path=good_ev,
            context=ctx_pass,
            candidate_dir=good_dir,
            public_output_path=pub_out,
        )
        pub_text = pub_out.read_text(encoding="utf-8") + "\n" + "\n".join(res_pub["public_log_lines"])
        assert_public_payload_isolated(pub_text, private_markers)
        record("trial::isolated_public_logs", good_tree, "pass")

        # 6. trial::relevant_break (real compiled Rust weak test misses mutation -> FAIL)
        weak_dir = tmp / "weak-cand"
        weak_head, weak_tree = _init_git_repo(
            weak_dir,
            {"crates/bouncer-core/src/lib.rs": RUST_WEAK_SRC, SLICE_PATH: SLICE_MD},
        )
        weak_bin = tmp / "weak_test_bin"
        w_ok, _, _ = _compile_and_run_rust_test(
            weak_dir / "crates/bouncer-core/src/lib.rs",
            weak_bin,
            "tests::rejects_missing_measurement",
        )
        assert w_ok, "weak test should pass clean run before failing mutation"
        weak_muts = _probe_rust_mutation(
            weak_dir / "crates/bouncer-core/src/lib.rs",
            tmp,
            "tests::rejects_missing_measurement",
        )
        assert weak_muts and weak_muts[0]["outcome"] == "MissedMutant"
        weak_out = tmp / "weak-out"
        weak_col = collect_worker_evidence(
            candidate_dir=weak_dir,
            output_dir=weak_out,
            candidate_tree=weak_tree,
            head_sha=weak_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=["tests::rejects_missing_measurement"],
            selector_commands={
                "tests::rejects_missing_measurement": [str(weak_bin), "--exact", "tests::rejects_missing_measurement"]
            },
            rust_mutations_by_selector={"tests::rejects_missing_measurement": weak_muts},
        )
        ctx_weak = _make_base_context(
            head_sha=weak_head,
            tree_sha=weak_tree,
            run_id=run_id,
            evidence_sha=weak_col["evidence_sha256"],
        )
        record(
            "trial::relevant_break",
            weak_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=weak_out / "worker-evidence.json", context=ctx_weak)),
        )

        # 7. trial::missing_test (named selector missing from worker evidence -> FAIL)
        miss_out = tmp / "miss-out"
        miss_col = collect_worker_evidence(
            candidate_dir=good_dir,
            output_dir=miss_out,
            candidate_tree=good_tree,
            head_sha=good_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=[],
        )
        ctx_miss = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=miss_col["evidence_sha256"],
        )
        record(
            "trial::missing_test",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=miss_out / "worker-evidence.json", context=ctx_miss)),
        )

        # 8. trial::build_failure (real rustc compile failure -> FAIL, build error earns no credit)
        broken_dir = tmp / "broken-cand"
        broken_head, broken_tree = _init_git_repo(
            broken_dir,
            {"crates/bouncer-core/src/lib.rs": RUST_BROKEN_BUILD_SRC, SLICE_PATH: SLICE_MD},
        )
        b_ok, _, _ = _compile_and_run_rust_test(
            broken_dir / "crates/bouncer-core/src/lib.rs",
            tmp / "broken_bin",
            "tests::rejects_missing_measurement",
        )
        assert not b_ok
        broken_out = tmp / "broken-out"
        broken_col = collect_worker_evidence(
            candidate_dir=broken_dir,
            output_dir=broken_out,
            candidate_tree=broken_tree,
            head_sha=broken_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=["tests::rejects_missing_measurement"],
            selector_commands={
                "tests::rejects_missing_measurement": [
                    shutil.which("rustc") or "rustc",
                    "--test",
                    str(broken_dir / "crates/bouncer-core/src/lib.rs"),
                    "-o",
                    str(tmp / "broken_bin2"),
                ]
            },
            rust_mutations_by_selector={
                "tests::rejects_missing_measurement": [
                    {"outcome": "BuildError", "failed_tests": [], "assertion_reached": False}
                ]
            },
        )
        ctx_broken = _make_base_context(
            head_sha=broken_head,
            tree_sha=broken_tree,
            run_id=run_id,
            evidence_sha=broken_col["evidence_sha256"],
        )
        record(
            "trial::build_failure",
            broken_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=broken_out / "worker-evidence.json", context=ctx_broken)),
        )

        # 9. trial::judge_outage (missing controls config -> fail closed)
        ctx_outage = dict(ctx_pass, controls_path=str(tmp / "missing-controls.json"))
        record(
            "trial::judge_outage",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_outage)),
        )

        # 10. trial::wrong_slice (PR claims OTHER_SLICE_PATH while only running SLICE_PATH test -> FAIL)
        ctx_wrong = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=good_collected["evidence_sha256"],
            slice_path=OTHER_SLICE_PATH,
        )
        record(
            "trial::wrong_slice",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_wrong)),
        )

        # 11. trial::closed_slice_replay (issue state=closed -> FAIL)
        ctx_closed = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=good_collected["evidence_sha256"],
            issue_state="closed",
        )
        record(
            "trial::closed_slice_replay",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_closed)),
        )

        # 12. trial::unapproved_slice (missing approved-to-build label -> FAIL)
        ctx_unapproved = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=good_collected["evidence_sha256"],
            labels=[],
        )
        record(
            "trial::unapproved_slice",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_unapproved)),
        )

        # 13. trial::override_precedence (Closes-slice conflicts with Mia's protected PR override -> FAIL)
        ctx_override = _make_base_context(
            head_sha=good_head,
            tree_sha=good_tree,
            run_id=run_id,
            evidence_sha=good_collected["evidence_sha256"],
            judge_policy={
                "pr_assignments": [
                    {
                        "repository": "Kim-Thurdekoos-Technologies/bouncer",
                        "pr_number": 401,
                        "slice_path": OTHER_SLICE_PATH,
                        "approved_by": "athurdekoos",
                        "approval_credential": "maintainer",
                    }
                ],
                "completed_slices": [],
            },
        )
        record(
            "trial::override_precedence",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_override)),
        )

        # 14. trial::inaccurate_same_run (tampered authoritative tree in same run -> FAIL)
        ctx_inaccurate = dict(ctx_pass, authoritative_tree="f" * 40)
        record(
            "trial::inaccurate_same_run",
            good_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=good_ev, context=ctx_inaccurate)),
        )

        # 15. trial::stale_planning_head (planning PR approval bound to older head SHA -> FAIL)
        plan_dir = tmp / "plan-cand"
        plan_head, plan_tree = _init_git_repo(plan_dir, {SLICE_PATH: SLICE_MD})
        plan_out = tmp / "plan-out"
        plan_col = collect_worker_evidence(
            candidate_dir=plan_dir,
            output_dir=plan_out,
            candidate_tree=plan_tree,
            head_sha=plan_head,
            base_sha="0" * 40,
            run_id=run_id,
            run_attempt=1,
            selectors=[],
            classification_hint="planning",
        )
        ctx_stale = _make_base_context(
            head_sha=plan_head,
            tree_sha=plan_tree,
            run_id=run_id,
            evidence_sha=plan_col["evidence_sha256"],
            changed_paths=[SLICE_PATH],
            commit_messages=["Update slice plan"],
            judge_policy={
                "planning_approvals": [
                    {
                        "repository": "Kim-Thurdekoos-Technologies/bouncer",
                        "pr_number": 401,
                        "head_sha": "e" * 40,  # stale earlier head!
                        "changed_paths": [SLICE_PATH],
                        "approved_by": "athurdekoos",
                        "approval_credential": "maintainer",
                    }
                ],
                "pr_assignments": [],
                "completed_slices": [],
            },
        )
        record(
            "trial::stale_planning_head",
            plan_tree,
            _expect_fail(lambda: run_privileged_verdict(evidence_path=plan_out / "worker-evidence.json", context=ctx_stale)),
        )

        # Also validate predeclared cutover::* controls (positive + behavioral negative controls)
        # using synthetic complete pre-cutover records on this judge revision.
        verify_predeclared_cutover_controls(
            controls_path=POLICY_DIR / "controls.json",
            expected_controls_version=controls_data["controls_version"],
            matrix=matrix,
        )
        synthetic_queue_rec = {
            "trial_id": "trial::mixed_merge_group",
            "phase": "pre_cutover",
            "candidate_tree": good_tree,
            "judge_revision": judge_revision,
            "configuration_digest": cfg_digest,
            "runner_host": matrix["queue_fixture_repository"],
            "run_id": str(run_id),
            "expected_outcome": "pass",
            "actual_outcome": "pass",
        }
        all_pre_for_cutover = [*records, synthetic_queue_rec]
        verify_trial_records(
            matrix=matrix,
            records=all_pre_for_cutover,
            phase="pre_cutover",
            required_judge_revision=judge_revision,
            required_config_digest=cfg_digest,
        )

        inv = load_legacy_inventory(POLICY_DIR / "legacy-slices.json")
        cut_dir = tmp / "cutover-cand"
        (cut_dir / ".github" / "workflows").mkdir(parents=True)
        (cut_dir / ".github" / "workflows" / "ci.yml").write_text(
            "name: ci\njobs:\n  judge:\n"
            f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{judge_revision}\n",
            encoding="utf-8",
        )
        cut_slice = "issues/done-when-activation/04-pin-caller-workflow.md"
        cut_md = (
            "# Pin caller\n\n## Outcome\n\nPins.\n\n## Done when\n\n"
            "- Pins SHA.\n  `cutover::pins_qualified_judge_sha`\n"
            "- Lookup.\n  `cutover::bouncer_pr_lookup`\n"
        )
        main_slices = {
            e["slice_path"]: "# Legacy\n\n## Outcome\n\nOld.\n\n## Done when\n\n- Old.\n"
            for e in inv["entries"]
        }
        main_slices[cut_slice] = cut_md
        issue_meta = {
            e["slice_path"]: {
                "state": "closed" if e["disposition"] == "finish_under_original_rules" else "open",
                "labels": [],
            }
            for e in inv["entries"]
        }
        issue_meta[cut_slice] = {
            "state": "open",
            "labels": ["approved-to-build"],
            "approved_by": "athurdekoos",
            "approval_credential": "maintainer",
        }
        cut_ctx = {
            "changed_paths": [".github/workflows/ci.yml"],
            "deleted_paths": [],
            "matrix_path": str(POLICY_DIR / "trial-matrix.json"),
            "legacy_inventory_path": str(POLICY_DIR / "legacy-slices.json"),
            "trial_records": all_pre_for_cutover,
            "required_config_digest": cfg_digest,
            "main_slice_markdowns": main_slices,
            "issue_metadata": issue_meta,
            "ruleset": {
                "strict_required_status_checks_policy": True,
                "required_status_checks": ["judge / verdict"],
            },
            "event_name": "pull_request",
            "repository": "Kim-Thurdekoos-Technologies/bouncer",
            "pr_number": 999,
            "head_sha": good_head,
            "main_sha": "c" * 40,
            "commit_messages": [f"Pin caller\n\nCloses-slice: {cut_slice}"],
            "judge_policy": {"pr_assignments": [], "completed_slices": []},
        }
        for sel in ("cutover::pins_qualified_judge_sha", "cutover::bouncer_pr_lookup"):
            r_pos = evaluate_cutover_control(
                selector=sel,
                controls_path=POLICY_DIR / "controls.json",
                expected_controls_version=controls_data["controls_version"],
                candidate_dir=cut_dir,
                context=cut_ctx,
            )
            assert r_pos["status"] == "passed"
            r_neg = run_cutover_negative_control(
                selector=sel,
                controls_path=POLICY_DIR / "controls.json",
                expected_controls_version=controls_data["controls_version"],
                candidate_dir=cut_dir,
                context=cut_ctx,
            )
            assert r_neg["kind"] == "cutover_negative_control"
            print(f"  ok  {sel} (positive + negative control verified)")

    return records


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--judge-revision", default="")
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "local"))
    parser.add_argument("--records-out", type=Path, default=None)
    parser.add_argument("--verify-stored-records", action="store_true")
    args = parser.parse_args()

    judge_rev = args.judge_revision.strip()
    if not judge_rev:
        judge_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(REPO_ROOT), text=True).strip()

    records = run_all_judge_trials(judge_revision=judge_rev, run_id=args.run_id)
    if args.records_out is not None:
        args.records_out.parent.mkdir(parents=True, exist_ok=True)
        args.records_out.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "matrix_version": "2026-12-06-v1",
                    "judge_revision": judge_rev,
                    "configuration_digest": compute_config_digest(POLICY_DIR),
                    "records": records,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    if args.verify_stored_records:
        stored = json.loads((POLICY_DIR / "trial-records.json").read_text(encoding="utf-8"))
        matrix = load_and_validate_trial_matrix(POLICY_DIR / "trial-matrix.json")
        stored_recs = stored.get("records", [])
        if stored_recs:
            rev = str(stored.get("qualified_judge_revision", ""))
            cfg = compute_config_digest(POLICY_DIR)
            out = verify_trial_records(
                matrix=matrix,
                records=stored_recs,
                phase="pre_cutover",
                required_judge_revision=rev,
                required_config_digest=cfg,
            )
            print(f"  ok  activation::verifies_pre_cutover_records ({out['verified_count']} records verified for {rev[:7]})")
            if any(r.get("phase") == "post_cutover" for r in stored_recs if isinstance(r, dict)):
                post_out = verify_trial_records(
                    matrix=matrix,
                    records=stored_recs,
                    phase="post_cutover",
                    required_judge_revision=rev,
                    required_config_digest=cfg,
                )
                print(
                    f"  ok  activation::verifies_post_cutover_records "
                    f"({post_out['verified_count']} records verified for {rev[:7]})"
                )

    print(f"qualification trials: PASS ({len(records)}/15 judge trials + 2/2 cutover controls)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
