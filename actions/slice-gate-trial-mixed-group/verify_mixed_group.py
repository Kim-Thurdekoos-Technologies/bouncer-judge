#!/usr/bin/env python3
"""Cross-repo verification helper for trial::mixed_merge_group on bouncer-judge-fixture (bouncer#185).

Not referenced by judge.yml. Invoked by Kim-Thurdekoos-Technologies/bouncer-judge-fixture to verify
mixed merge-group constituent PR classification (planning-only PR + implementation PR on combined tree)
using the exact privileged slice-verdict engine.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SLICE_GATE_DIR = HERE.parent / "slice-gate"
VERDICT_DIR = HERE.parent / "slice-verdict"
POLICY_DIR = SLICE_GATE_DIR / "policy"

for d in (SLICE_GATE_DIR, VERDICT_DIR):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

from verify import VerdictError, run_privileged_verdict  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-file", required=True, type=Path)
    parser.add_argument("--expected-evidence-sha256", required=True)
    parser.add_argument("--combined-tree", required=True)
    parser.add_argument("--combined-head", required=True)
    parser.add_argument("--plan-pr-head", required=True)
    parser.add_argument("--impl-pr-head", required=True)
    parser.add_argument("--main-sha", required=True)
    parser.add_argument("--slice-md-file", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--record-out", required=True, type=Path)
    parser.add_argument("--judge-revision", required=True)
    args = parser.parse_args()

    slice_path = "issues/fixture-demo/01-demo.md"
    slice_md = args.slice_md_file.read_text(encoding="utf-8")
    repo = "Kim-Thurdekoos-Technologies/bouncer-judge-fixture"

    # Compute exact configuration digest from judge policy files.
    h = hashlib.sha256()
    for name in ("trial-matrix.json", "controls.json", "legacy-slices.json"):
        h.update(name.encode("utf-8"))
        h.update(b"\0")
        h.update((POLICY_DIR / name).read_bytes())
        h.update(b"\0")
    cfg_digest = "sha256:" + h.hexdigest()

    plan_pr_ctx = {
        "event_name": "merge_group",
        "repository": repo,
        "pr_number": 1,
        "head_sha": args.plan_pr_head,
        "main_sha": args.main_sha,
        "changed_paths": ["issues/fixture-demo/epic.md"],
        "deleted_paths": [],
        "commit_messages": ["Fixture PR #1: planning-only epic note"],
        "main_files": {slice_path: slice_md},
        "issue_metadata": {},
        "judge_policy": {
            "planning_approvals": [
                {
                    "repository": repo,
                    "pr_number": 1,
                    "head_sha": args.plan_pr_head,
                    "changed_paths": ["issues/fixture-demo/epic.md"],
                    "approved_by": "athurdekoos",
                    "approval_credential": "maintainer",
                }
            ],
            "pr_assignments": [],
            "completed_slices": [],
        },
    }

    impl_pr_ctx = {
        "event_name": "merge_group",
        "repository": repo,
        "pr_number": 2,
        "head_sha": args.impl_pr_head,
        "main_sha": args.main_sha,
        "changed_paths": ["src/lib.rs"],
        "deleted_paths": [],
        "commit_messages": [f"Fixture PR #2: implementation\n\nCloses-slice: {slice_path}"],
        "main_files": {slice_path: slice_md},
        "issue_metadata": {
            slice_path: {
                "state": "open",
                "labels": ["approved-to-build"],
                "approved_by": "athurdekoos",
                "approval_credential": "maintainer",
            }
        },
        "judge_policy": {"pr_assignments": [], "completed_slices": []},
    }

    mixed_ctx = {
        "event_name": "merge_group",
        "repository": repo,
        "pr_number": 2,
        "head_sha": args.combined_head,
        "main_sha": args.main_sha,
        "authoritative_tree": args.combined_tree,
        "run_id": str(args.run_id),
        "run_attempt": 1,
        "expected_evidence_sha256": args.expected_evidence_sha256,
        "constituent_prs": [plan_pr_ctx, impl_pr_ctx],
        "controls_path": str(POLICY_DIR / "controls.json"),
        "pinned_controls_version": "2026-12-06-v2",
    }

    # 1. Valid mixed merge group (planning PR #1 + implementation PR #2) MUST PASS.
    res = run_privileged_verdict(evidence_path=args.evidence_file, context=mixed_ctx)
    if res["overall_status"] != "PASS" or len(res["items"]) != 2:
        raise SystemExit(f"mixed merge group did not verify both constituent PRs: {res}")

    # 2. Negative control on the same combined tree: stale head on PR #1 MUST FAIL CLOSED.
    stale_plan = dict(plan_pr_ctx, head_sha="f" * 40)
    stale_ctx = dict(mixed_ctx, constituent_prs=[stale_plan, impl_pr_ctx])
    try:
        run_privileged_verdict(evidence_path=args.evidence_file, context=stale_ctx)
    except VerdictError:
        pass
    else:
        raise SystemExit("negative control failed: stale planning head in mixed merge group passed!")

    for ln in res["public_log_lines"]:
        print(ln)

    record = {
        "trial_id": "trial::mixed_merge_group",
        "phase": "pre_cutover",
        "candidate_tree": args.combined_tree,
        "judge_revision": args.judge_revision,
        "configuration_digest": cfg_digest,
        "runner_host": repo,
        "run_id": str(args.run_id),
        "expected_outcome": "pass",
        "actual_outcome": "pass",
    }
    args.record_out.parent.mkdir(parents=True, exist_ok=True)
    args.record_out.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"trial::mixed_merge_group PASS (run_id={args.run_id}, tree={args.combined_tree[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
