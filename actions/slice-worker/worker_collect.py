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
import shutil
import subprocess
import sys
import tempfile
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
PRODUCT_RE = re.compile(r"^(crates/.*|Cargo\.toml|Cargo\.lock|.*\.rs)$")
CUTOVER_SLICE_PATH = "issues/done-when-activation/04-pin-caller-workflow.md"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
DEFAULT_MUTANTS_TIMEOUT_SECONDS = 300
MUTANT_COUNT_KEYS = ("viable", "caught", "missed", "unviable", "timeout", "build_error")
ALLOWED_MUTANT_OUTCOMES = frozenset({"CaughtMutant", "MissedMutant", "Unviable", "Timeout", "BuildError"})


def _empty_mutant_counts(**overrides: int) -> dict[str, int]:
    counts = {k: 0 for k in MUTANT_COUNT_KEYS}
    counts.update(overrides)
    return counts


def _sanitize_mutant_counts(raw: dict[str, Any] | None) -> dict[str, int]:
    counts = _empty_mutant_counts()
    if raw is None:
        return counts
    if not isinstance(raw, dict):
        raise WorkerError("mutant counts entry must be an object")
    extra = set(raw.keys()) - set(MUTANT_COUNT_KEYS)
    if extra:
        raise WorkerError(f"mutant counts contains unsupported keys: {sorted(extra)}")
    for key in MUTANT_COUNT_KEYS:
        val = raw.get(key, 0)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise WorkerError(f"invalid mutant count for {key!r}: {val!r}")
        counts[key] = val
    return counts


def _sanitize_mutant_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep strictly allowlisted scalar/selector fields so patch diffs never enter evidence."""
    clean: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        outcome = str(rec.get("outcome", ""))
        if outcome == "Failure" or outcome not in ALLOWED_MUTANT_OUTCOMES:
            outcome = "BuildError"
        failed_tests = [str(t) for t in rec.get("failed_tests", []) if str(t)]
        clean.append(
            {
                "outcome": outcome,
                "failed_tests": failed_tests,
                "assertion_reached": bool(rec.get("assertion_reached", False)),
            }
        )
    return clean


def summarize_mutant_records(selector: str, mutant_records: list[dict[str, Any]]) -> dict[str, int]:
    """Derive per-selector mutant counts from sanitized mutation records."""
    counts = _empty_mutant_counts()
    for rec in mutant_records:
        if not isinstance(rec, dict):
            continue
        outcome = str(rec.get("outcome", ""))
        if outcome == "Unviable":
            counts["unviable"] += 1
        elif outcome in ("BuildError", "Failure"):
            counts["build_error"] += 1
        elif outcome == "Timeout":
            counts["timeout"] += 1
            counts["viable"] += 1
        elif outcome == "MissedMutant":
            counts["missed"] += 1
            counts["viable"] += 1
        elif outcome == "CaughtMutant":
            counts["viable"] += 1
            failed_tests = [str(t) for t in rec.get("failed_tests", [])]
            if selector in failed_tests and bool(rec.get("assertion_reached", False)):
                counts["caught"] += 1
            else:
                counts["missed"] += 1
        else:
            counts["build_error"] += 1
    return counts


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


def _list_nextest_tests(candidate_dir: Path, env: dict[str, str]) -> list[str] | None:
    """List all non-ignored Rust tests across workspace targets via cargo-nextest."""
    list_res = subprocess.run(
        ["cargo", "nextest", "list", "--workspace", "--all-targets", "--locked", "--message-format", "json"],
        cwd=str(candidate_dir),
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    if list_res.returncode != 0:
        return None
    try:
        data = json.loads(list_res.stdout)
    except json.JSONDecodeError:
        return None
    names: list[str] = []
    for suite in data.get("rust-suites", {}).values():
        if not isinstance(suite, dict):
            continue
        for tname, tinfo in suite.get("testcases", {}).items():
            if not isinstance(tinfo, dict) or tinfo.get("ignored"):
                continue
            names.append(str(tname))
    return names


def _test_failed_in_log(log_text: str, full_name: str) -> tuple[bool, bool]:
    """Return (failed, assertion_reached) for `full_name` in a nextest/cargo-test mutant log."""
    clean_log = ANSI_ESCAPE_RE.sub("", log_text)
    escaped = re.escape(full_name)
    fail_nextest = re.search(
        rf"(?m)^\s*FAIL\s+\[[^\]]+\]\s+(?:\(\d+/\d+\)\s+)?\S+\s+{escaped}\s*$",
        clean_log,
    )
    fail_libtest = f"test {full_name} ... FAILED" in clean_log
    if not (fail_nextest or fail_libtest):
        return False, False

    if re.search(rf"thread '{escaped}'(?: \(\d+\))? panicked at", clean_log):
        return True, True

    header = f"---- {full_name} stdout ----"
    idx = clean_log.find(header)
    if idx != -1:
        block = clean_log[idx + len(header) :]
        end_m = re.search(r"(?m)^(?:----|--- |failures:\s*$)", block)
        if end_m:
            block = block[: end_m.start()]
        if "panicked at" in block or "assertion " in block or "Error:" in block:
            return True, True

    return True, False


def parse_cargo_mutants_outcomes_with_counts(
    mutants_out_dir: Path,
    selectors_to_full_names: dict[str, str],
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, int]]]:
    """Parse cargo-mutants `outcomes.json` into per-selector records and counts without patch diffs."""
    outcomes_path = mutants_out_dir / "outcomes.json"
    if not outcomes_path.is_file():
        return {}, {}
    try:
        data = json.loads(outcomes_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}, {}

    outcomes = data.get("outcomes")
    if not isinstance(outcomes, list):
        return {}, {}

    resolved_out = mutants_out_dir.resolve()
    caught_by_sel: dict[str, list[dict[str, Any]]] = {sel: [] for sel in selectors_to_full_names}
    counts_by_sel: dict[str, dict[str, int]] = {
        sel: _empty_mutant_counts() for sel in selectors_to_full_names
    }
    non_caught: list[dict[str, Any]] = []

    for entry in outcomes:
        if not isinstance(entry, dict):
            continue
        scenario = entry.get("scenario")
        summary = str(entry.get("summary", ""))
        if scenario == "Baseline":
            if summary and summary != "Success":
                for sel in selectors_to_full_names:
                    counts_by_sel[sel]["build_error"] += 1
                non_caught.append(
                    {"outcome": "BuildError", "failed_tests": [], "assertion_reached": False}
                )
            continue
        if not isinstance(scenario, dict) or "Mutant" not in scenario:
            continue
        if summary == "CaughtMutant":
            for sel in selectors_to_full_names:
                counts_by_sel[sel]["viable"] += 1
            rel_log = str(entry.get("log_path", "")).strip()
            log_text: str | None = None
            if rel_log:
                candidate_log = (mutants_out_dir / rel_log).resolve()
                if candidate_log.is_relative_to(resolved_out) and candidate_log.is_file():
                    try:
                        log_text = candidate_log.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        log_text = None
            if log_text is None:
                for sel in selectors_to_full_names:
                    counts_by_sel[sel]["missed"] += 1
                continue
            for sel, full_name in selectors_to_full_names.items():
                failed, assertion_reached = _test_failed_in_log(log_text, full_name)
                if failed:
                    caught_by_sel[sel].append(
                        {
                            "outcome": "CaughtMutant",
                            "failed_tests": [sel],
                            "assertion_reached": assertion_reached,
                        }
                    )
                    if assertion_reached:
                        counts_by_sel[sel]["caught"] += 1
                    else:
                        counts_by_sel[sel]["missed"] += 1
                else:
                    counts_by_sel[sel]["missed"] += 1
        elif summary in ("MissedMutant", "Unviable", "Timeout"):
            inc_keys = {
                "MissedMutant": ("viable", "missed"),
                "Unviable": ("unviable",),
                "Timeout": ("viable", "timeout"),
            }[summary]
            for sel in selectors_to_full_names:
                for k in inc_keys:
                    counts_by_sel[sel][k] += 1
            non_caught.append({"outcome": summary, "failed_tests": [], "assertion_reached": False})
        else:
            for sel in selectors_to_full_names:
                counts_by_sel[sel]["build_error"] += 1
            non_caught.append({"outcome": "BuildError", "failed_tests": [], "assertion_reached": False})

    results: dict[str, list[dict[str, Any]]] = {}
    for sel in selectors_to_full_names:
        if caught_by_sel[sel]:
            results[sel] = caught_by_sel[sel]
        elif non_caught:
            results[sel] = non_caught[:5]
        else:
            results[sel] = []
    return results, counts_by_sel


def parse_cargo_mutants_outcomes(
    mutants_out_dir: Path,
    selectors_to_full_names: dict[str, str],
) -> dict[str, list[dict[str, Any]]]:
    """Parse cargo-mutants `outcomes.json` and mutant logs into per-selector mutation records."""
    results, _ = parse_cargo_mutants_outcomes_with_counts(mutants_out_dir, selectors_to_full_names)
    return results


def _collect_rust_mutations(
    *,
    candidate_dir: Path,
    base_sha: str,
    selectors_to_full_names: dict[str, str],
    env: dict[str, str],
    timeout_seconds: int = DEFAULT_MUTANTS_TIMEOUT_SECONDS,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, int]]]:
    """Run cargo-mutants against changed Rust lines using nextest without fail-fast."""
    if not selectors_to_full_names:
        return {}, {}
    if shutil.which("cargo-mutants", path=env.get("PATH")) is None:
        return {}, {}

    with tempfile.TemporaryDirectory(prefix="slice-mutants-") as tmp_str:
        tmp = Path(tmp_str)
        diff_path: Path | None = None
        if base_sha and HEX40_RE.match(base_sha) and not re.fullmatch(r"0+", base_sha):
            diff_proc = subprocess.run(
                ["git", "diff", base_sha, "HEAD", "--", "*.rs"],
                cwd=str(candidate_dir),
                env=env,
                check=False,
                capture_output=True,
                text=True,
            )
            if diff_proc.returncode != 0 or not diff_proc.stdout.strip():
                return (
                    {sel: [] for sel in selectors_to_full_names},
                    {sel: _empty_mutant_counts() for sel in selectors_to_full_names},
                )
            diff_path = tmp / "pr.diff"
            diff_path.write_text(diff_proc.stdout, encoding="utf-8")

        filter_expr = " | ".join(
            f"test(={full_name})" for full_name in sorted(set(selectors_to_full_names.values()))
        )
        out_parent = tmp / "out"
        out_parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "cargo",
            "mutants",
            "--output",
            str(out_parent),
            "--test-tool",
            "nextest",
            "--no-times",
            "--cargo-arg=--locked",
            "--cargo-test-arg=--no-fail-fast",
            "--cargo-test-arg=--status-level=all",
            "--cargo-test-arg=--failure-output=immediate",
            "--cargo-test-arg=-E",
            f"--cargo-test-arg={filter_expr}",
        ]
        if diff_path is not None:
            cmd.extend(["--in-diff", str(diff_path)])

        mut_env = dict(env)
        mut_env["CARGO_TERM_COLOR"] = "never"
        mut_env["NEXTEST_COLOR"] = "never"
        proc = subprocess.Popen(
            cmd,
            cwd=str(candidate_dir),
            env=mut_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            rec = [{"outcome": "Timeout", "failed_tests": [], "assertion_reached": False}]
            return (
                {sel: list(rec) for sel in selectors_to_full_names},
                {sel: _empty_mutant_counts(viable=1, timeout=1) for sel in selectors_to_full_names},
            )

        results, counts = parse_cargo_mutants_outcomes_with_counts(
            out_parent / "mutants.out", selectors_to_full_names
        )
        if not results and not counts:
            if proc.returncode != 0:
                rec = [{"outcome": "BuildError", "failed_tests": [], "assertion_reached": False}]
                return (
                    {sel: list(rec) for sel in selectors_to_full_names},
                    {sel: _empty_mutant_counts(build_error=1) for sel in selectors_to_full_names},
                )
            return (
                {sel: [] for sel in selectors_to_full_names},
                {sel: _empty_mutant_counts() for sel in selectors_to_full_names},
            )
        return results, counts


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
    rust_mutant_counts_by_selector: dict[str, dict[str, int]] | None = None,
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
    nextest_tests: list[str] | None = None
    nextest_listed = False
    passed_rust_selectors: dict[str, str] = {}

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
        matched_full_name: str | None = None
        if cmd is None:
            # Default Rust nextest execution for workspace tests.
            if not nextest_listed:
                nextest_tests = _list_nextest_tests(candidate_dir, env)
                nextest_listed = True
            matched_tests = (
                [tname for tname in nextest_tests if tname == sel or tname.endswith(f"::{sel}")]
                if nextest_tests is not None
                else []
            )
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
            matched_full_name = matched_tests[0]
            cmd = [
                "cargo",
                "nextest",
                "run",
                "--workspace",
                "--all-targets",
                "--locked",
                "-E",
                f"test(={matched_full_name})",
            ]

        cap = run_bounded(cmd, cwd=candidate_dir, env=env, max_stream_bytes=max_stream_bytes)
        passed = cap["exit_code"] == 0 and not cap["stdout_truncated"] and not cap["stderr_truncated"]
        if passed and matched_full_name is not None:
            passed_rust_selectors[sel] = matched_full_name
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

    if rust_mutations_by_selector is not None:
        final_mutations = {
            sel: _sanitize_mutant_records(list(recs))
            for sel, recs in rust_mutations_by_selector.items()
        }
        if rust_mutant_counts_by_selector is not None:
            final_mutant_counts = {
                sel: _sanitize_mutant_counts(cnts)
                for sel, cnts in rust_mutant_counts_by_selector.items()
            }
        else:
            final_mutant_counts = {
                sel: summarize_mutant_records(sel, recs)
                for sel, recs in final_mutations.items()
            }
    elif passed_rust_selectors:
        raw_mutations, raw_counts = _collect_rust_mutations(
            candidate_dir=candidate_dir,
            base_sha=base_sha,
            selectors_to_full_names=passed_rust_selectors,
            env=env,
        )
        final_mutations = {
            sel: _sanitize_mutant_records(recs) for sel, recs in raw_mutations.items()
        }
        final_mutant_counts = {
            sel: _sanitize_mutant_counts(cnts) for sel, cnts in raw_counts.items()
        }
    else:
        final_mutations = {}
        final_mutant_counts = (
            {
                sel: _sanitize_mutant_counts(cnts)
                for sel, cnts in rust_mutant_counts_by_selector.items()
            }
            if rust_mutant_counts_by_selector is not None
            else {}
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
        "rust_mutations_by_selector": final_mutations,
        "rust_mutant_counts_by_selector": final_mutant_counts,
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


def resolve_effective_base(repo: Path, base_sha: str, pr_head_sha: str) -> tuple[str, str]:
    """On pull_request synthetic merge commits, resolve (HEAD^1, HEAD^2); else (base_sha, HEAD)."""
    if not base_sha or re.fullmatch(r"0+", base_sha) or not pr_head_sha:
        return base_sha, "HEAD"
    p1_proc = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^1^{commit}"],
        cwd=str(repo),
        check=False,
        text=True,
        capture_output=True,
    )
    p2_proc = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^2^{commit}"],
        cwd=str(repo),
        check=False,
        text=True,
        capture_output=True,
    )
    p3_proc = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^3^{commit}"],
        cwd=str(repo),
        check=False,
        capture_output=True,
    )
    if p1_proc.returncode != 0 or p2_proc.returncode != 0 or p3_proc.returncode == 0:
        return base_sha, "HEAD"
    p1 = p1_proc.stdout.strip()
    p2 = p2_proc.stdout.strip()
    if p2 != pr_head_sha:
        return base_sha, "HEAD"
    anc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", base_sha, p1],
        cwd=str(repo),
        check=False,
        capture_output=True,
    )
    return (p1, p2) if anc.returncode == 0 else (base_sha, "HEAD")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", default=".")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--pr-head-sha", default="")
    parser.add_argument("--run-id", default="0")
    parser.add_argument("--run-attempt", type=int, default=1)
    parser.add_argument("--main-ref", default="origin/main")
    parser.add_argument("--github-output", default="")
    args = parser.parse_args()

    repo = Path(args.candidate_dir).resolve()
    out_dir = Path(args.output_dir).resolve()

    candidate_tree = _git(repo, "rev-parse", "HEAD^{tree}").strip()
    head_sha = _git(repo, "rev-parse", "HEAD").strip()
    base_sha, log_tip = resolve_effective_base(repo, args.base_sha.strip(), args.pr_head_sha.strip())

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
                    if status.startswith("R"):
                        changed_paths.append(path)
                    changed_paths.append(tokens[i + 2])
                i += 3
            else:
                changed_paths.append(path)
                if status == "D":
                    deleted_paths.append(path)
                i += 2
        msgs_raw = _git(repo, "log", "-z", "--format=%B", f"{base_sha}..{log_tip}")
        commit_messages = [m.strip() for m in msgs_raw.split("\0") if m.strip()]

    planning_only = bool(changed_paths) and all(
        PLANNING_RE.match(p) or p == "PLAN.md" or DOCS_RE.match(p) for p in changed_paths
    )
    touches_product = any(PRODUCT_RE.match(p) for p in changed_paths)
    if planning_only:
        classification_hint = "planning"
    elif touches_product:
        classification_hint = "implementation"
    else:
        classification_hint = "governance"

    selectors: list[str] = []
    if not planning_only:
        slices = sorted({m.group(1) for msg in commit_messages for m in CLOSES_SLICE_RE.finditer(msg)})
        if len(slices) == 1 and (touches_product or slices[0] == CUTOVER_SLICE_PATH):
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
    for sel, counts in sorted(res["evidence"].get("rust_mutant_counts_by_selector", {}).items()):
        print(
            f"slice-worker: mutants selector={sel} "
            f"viable={counts['viable']} caught={counts['caught']} missed={counts['missed']} "
            f"unviable={counts['unviable']} timeout={counts['timeout']} build_error={counts['build_error']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
