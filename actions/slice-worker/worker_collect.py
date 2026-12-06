#!/usr/bin/env python3
"""Isolated candidate worker collector for bouncer-judge (Slice 02, bouncer#184).

Runs candidate tests with stripped environment variables (no GitHub tokens, judge secrets,
private negative controls, or verdict storage access) and writes a bounded, sanitized
evidence bundle outside the repository checkout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEFAULT_MAX_STREAM_BYTES = 32 * 1024
DEFAULT_MAX_ITEM_BYTES = 64 * 1024

FORBIDDEN_ENV_PREFIXES = (
    "JUDGE_SECRET",
    "JUDGE_PRIVATE",
    "VERDICT_STORE",
    "NEGATIVE_CONTROL",
    "MODEL_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)

FORBIDDEN_EXACT_ENV = frozenset({"GITHUB_TOKEN", "GH_TOKEN"})
CLOSES_SLICE_RE = re.compile(r"^Closes-slice:\s*(\S+)\s*$", re.MULTILINE)
SELECTOR_LINE_RE = re.compile(r"^  `[^`]*[^` \t][^`]*`( +`[^`]*[^` \t][^`]*`)*[ \t]*$")
BACKTICK_SPAN_RE = re.compile(r"`([^`]*)`")
PLANNING_RE = re.compile(r"^issues/[a-z0-9][a-z0-9-]*/(epic|[0-9]{2}-[a-z0-9][a-z0-9-]*)\.md$")
DOCS_RE = re.compile(r"^(docs/.*|README\.md)$")


class WorkerError(ValueError):
    """Raised when worker isolation or evidence collection fails."""


def build_stripped_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {}
    for k, v in src.items():
        upper = k.upper()
        if upper in FORBIDDEN_EXACT_ENV or any(upper.startswith(p) for p in FORBIDDEN_ENV_PREFIXES):
            continue
        clean[k] = v
    clean["BOUNCER_JUDGE_ISOLATED_WORKER"] = "1"
    return clean


def assert_isolated(env: dict[str, str], output_dir: Path) -> None:
    leaked = [
        k
        for k in env
        if k.upper() in FORBIDDEN_EXACT_ENV
        or any(k.upper().startswith(p) for p in FORBIDDEN_ENV_PREFIXES)
    ]
    if leaked:
        raise WorkerError(f"worker environment exposes privileged keys: {sorted(leaked)}")
    norm_out = str(output_dir.resolve()).replace("\\", "/")
    for bad in ("verdict-store", "private-controls"):
        if bad in norm_out:
            raise WorkerError(f"worker output directory points to protected path: {norm_out}")


def compute_collector_binding(
    *,
    run_id: str,
    run_attempt: int,
    candidate_tree: str,
    head_sha: str,
    selectors: dict[str, dict[str, Any]],
) -> str:
    payload = json.dumps(
        {
            "run_id": str(run_id),
            "run_attempt": int(run_attempt),
            "candidate_tree": candidate_tree,
            "head_sha": head_sha,
            "selectors": selectors,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def run_bounded(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES,
    timeout_seconds: int = 180,
) -> dict[str, Any]:
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out_raw, err_raw = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        proc.communicate()
        raise WorkerError(f"candidate command timed out after {timeout_seconds}s") from exc

    return {
        "exit_code": proc.returncode,
        "stdout_bytes": len(out_raw),
        "stderr_bytes": len(err_raw),
        "stdout_truncated": len(out_raw) > max_stream_bytes,
        "stderr_truncated": len(err_raw) > max_stream_bytes,
    }


def collect_worker_evidence(
    *,
    candidate_dir: Path,
    output_dir: Path,
    candidate_tree: str,
    head_sha: str,
    base_sha: str,
    run_id: str,
    run_attempt: int,
    selectors: list[str],
    selector_commands: dict[str, list[str]] | None = None,
    rust_mutations_by_selector: dict[str, list[dict[str, Any]]] | None = None,
    changed_paths: list[str] | None = None,
    deleted_paths: list[str] | None = None,
    commit_messages: list[str] | None = None,
    classification_hint: str = "implementation",
    base_env: dict[str, str] | None = None,
    max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES,
) -> dict[str, Any]:
    """Run requested candidate checks in an isolated environment and write sanitized evidence."""
    env = build_stripped_env(base_env)
    output_dir.mkdir(parents=True, exist_ok=True)
    assert_isolated(env, output_dir)

    cmd_map = selector_commands or {}
    selector_results: dict[str, dict[str, Any]] = {}
    public_items: list[dict[str, Any]] = []

    for idx, sel in enumerate(selectors, start=1):
        if sel.startswith("cutover::"):
            # Judge-owned cutover controls are never executed inside the untrusted worker.
            selector_results[sel] = {
                "executed_tests": [],
                "status": "judge_control_required",
                "skipped": False,
                "stdout_bytes": 0,
                "stderr_bytes": 0,
                "stdout_truncated": False,
                "stderr_truncated": False,
            }
            public_items.append(
                {"item": idx, "status": "PASS", "test_names": [sel], "attempt_count": run_attempt}
            )
            continue

        cmd = cmd_map.get(sel)
        if cmd is None:
            # Default Rust nextest execution for workspace tests.
            list_res = subprocess.run(
                ["cargo", "nextest", "list", "--workspace", "--all-targets", "--locked", "--message-format", "json"],
                cwd=str(candidate_dir),
                env=env,
                check=False,
                capture_output=True,
                text=True,
            )
            matched_tests: list[str] = []
            if list_res.returncode == 0:
                try:
                    data = json.loads(list_res.stdout)
                    for suite in data.get("rust-suites", {}).values():
                        for tname, tinfo in suite.get("testcases", {}).items():
                            if tinfo.get("ignored"):
                                continue
                            if tname == sel or tname.endswith(f"::{sel}"):
                                matched_tests.append(sel)
                except json.JSONDecodeError:
                    matched_tests = []
            if len(matched_tests) != 1:
                selector_results[sel] = {
                    "executed_tests": matched_tests,
                    "status": "missing" if not matched_tests else "ambiguous",
                    "skipped": False,
                    "stdout_bytes": 0,
                    "stderr_bytes": 0,
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                }
                public_items.append(
                    {"item": idx, "status": "FAIL", "test_names": [sel], "attempt_count": run_attempt}
                )
                continue
            cmd = ["cargo", "nextest", "run", "--workspace", "--all-targets", "--locked", "-E", f"test(= {sel})"]

        cap = run_bounded(cmd, cwd=candidate_dir, env=env, max_stream_bytes=max_stream_bytes)
        passed = cap["exit_code"] == 0 and not cap["stdout_truncated"] and not cap["stderr_truncated"]
        selector_results[sel] = {
            "executed_tests": [sel],
            "status": "passed" if passed else "failed",
            "skipped": False,
            "stdout_bytes": cap["stdout_bytes"],
            "stderr_bytes": cap["stderr_bytes"],
            "stdout_truncated": cap["stdout_truncated"],
            "stderr_truncated": cap["stderr_truncated"],
        }
        public_items.append(
            {
                "item": idx,
                "status": "PASS" if passed else "FAIL",
                "test_names": [sel],
                "attempt_count": run_attempt,
            }
        )

    binding = compute_collector_binding(
        run_id=run_id,
        run_attempt=run_attempt,
        candidate_tree=candidate_tree,
        head_sha=head_sha,
        selectors=selector_results,
    )

    evidence = {
        "schema_version": 1,
        "run_id": str(run_id),
        "run_attempt": int(run_attempt),
        "candidate_tree": candidate_tree,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "classification_hint": classification_hint,
        "changed_paths": sorted(changed_paths or []),
        "deleted_paths": sorted(deleted_paths or []),
        "commit_messages": list(commit_messages or []),
        "selectors": selector_results,
        "rust_mutations_by_selector": rust_mutations_by_selector or {},
        "trusted_collector_signature": binding,
    }

    overall = "PASS" if all(it["status"] == "PASS" for it in public_items) else "FAIL"
    public_summary = {
        "schema_version": 1,
        "run_id": str(run_id),
        "candidate_tree": candidate_tree,
        "attempt_count": int(run_attempt),
        "overall_status": overall,
        "items": public_items,
    }

    ev_path = output_dir / "worker-evidence.json"
    ev_bytes = (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode("utf-8")
    ev_path.write_bytes(ev_bytes)
    ev_sha = hashlib.sha256(ev_bytes).hexdigest()

    pub_path = output_dir / "public-summary.json"
    pub_path.write_text(json.dumps(public_summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {
        "evidence": evidence,
        "evidence_path": str(ev_path),
        "evidence_sha256": ev_sha,
        "public_summary": public_summary,
    }


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(repo), check=True, text=True, capture_output=True)
    return proc.stdout


def _discover_selectors_from_main(repo: Path, main_ref: str, slice_path: str) -> list[str]:
    proc = subprocess.run(
        ["git", "show", f"{main_ref}:{slice_path}"],
        cwd=str(repo),
        check=False,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        return []
    in_dw = False
    selectors: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("## "):
            if line == "## Done when":
                in_dw = True
                continue
            if in_dw:
                break
        elif in_dw and SELECTOR_LINE_RE.match(line):
            for m in BACKTICK_SPAN_RE.finditer(line):
                selectors.append(m.group(1))
    return selectors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", default=".")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--run-id", default="0")
    parser.add_argument("--run-attempt", type=int, default=1)
    parser.add_argument("--main-ref", default="origin/main")
    parser.add_argument("--github-output", default="")
    args = parser.parse_args()

    repo = Path(args.candidate_dir).resolve()
    out_dir = Path(args.output_dir).resolve()

    candidate_tree = _git(repo, "rev-parse", "HEAD^{tree}").strip()
    head_sha = _git(repo, "rev-parse", "HEAD").strip()
    base_sha = args.base_sha.strip()

    changed_paths: list[str] = []
    deleted_paths: list[str] = []
    commit_messages: list[str] = []

    if base_sha and not re.fullmatch(r"0+", base_sha):
        diff_raw = _git(repo, "diff", "--name-status", "-z", base_sha, "HEAD")
        tokens = [t for t in diff_raw.split("\0") if t]
        i = 0
        while i + 1 < len(tokens):
            status = tokens[i]
            path = tokens[i + 1]
            if status.startswith("R") or status.startswith("C"):
                if i + 2 < len(tokens):
                    changed_paths.append(tokens[i + 2])
                i += 3
            else:
                changed_paths.append(path)
                if status == "D":
                    deleted_paths.append(path)
                i += 2
        msgs_raw = _git(repo, "log", "-z", "--format=%B", f"{base_sha}..HEAD")
        commit_messages = [m.strip() for m in msgs_raw.split("\0") if m.strip()]

    planning_only = bool(changed_paths) and all(
        PLANNING_RE.match(p) or p == "PLAN.md" or DOCS_RE.match(p) for p in changed_paths
    )
    classification_hint = "planning" if planning_only else "implementation"

    selectors: list[str] = []
    if not planning_only:
        slices = sorted({m.group(1) for msg in commit_messages for m in CLOSES_SLICE_RE.finditer(msg)})
        if len(slices) == 1:
            selectors = _discover_selectors_from_main(repo, args.main_ref, slices[0])

    res = collect_worker_evidence(
        candidate_dir=repo,
        output_dir=out_dir,
        candidate_tree=candidate_tree,
        head_sha=head_sha,
        base_sha=base_sha,
        run_id=str(args.run_id),
        run_attempt=args.run_attempt,
        selectors=selectors,
        changed_paths=changed_paths,
        deleted_paths=deleted_paths,
        commit_messages=commit_messages,
        classification_hint=classification_hint,
    )

    if args.github_output:
        with Path(args.github_output).open("a", encoding="utf-8") as fh:
            fh.write(f"evidence-sha256={res['evidence_sha256']}\n")
            fh.write(f"candidate-tree={candidate_tree}\n")

    pub = res["public_summary"]
    print(
        f"slice-worker: status={pub['overall_status']} "
        f"tree={candidate_tree[:12]} run={args.run_id} attempts={args.run_attempt}"
    )
    for it in pub["items"]:
        tests = ",".join(it["test_names"]) or "none"
        print(
            f"slice-worker: item={it['item']} status={it['status']} "
            f"tests={tests} attempts={it['attempt_count']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
