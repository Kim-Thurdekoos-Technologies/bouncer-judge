#!/usr/bin/env python3
"""Privileged deterministic slice-gate verdict verifier (Slice 02, bouncer#184).

Never executes candidate PR code. Binds worker evidence provenance, resolves constituent PRs
and frozen main slice contracts, verifies test execution and strength/cutover controls, and
emits strictly isolated public logs (item, status, test names, attempt counts only).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SLICE_GATE_DIR = HERE.parent / "slice-gate"
POLICY_DIR = SLICE_GATE_DIR / "policy"
if str(SLICE_GATE_DIR) not in sys.path:
    sys.path.insert(0, str(SLICE_GATE_DIR))

from assignment import AssignmentError, allowed_maintainers, resolve_pr_assignment  # noqa: E402
from collector import (  # noqa: E402
    DEFAULT_MAX_ITEM_BYTES,
    DEFAULT_MAX_STREAM_BYTES,
    CollectorError,
    compute_assignment_digest,
)
from public_log import (  # noqa: E402
    PublicLogError,
    assert_public_payload_isolated,
    build_public_summary,
    format_public_log_lines,
)
from strength import (  # noqa: E402
    StrengthError,
    load_control_mapping,
    verify_rust_mutation_records,
)
from trial_matrix import (  # noqa: E402
    TrialMatrixError,
    evaluate_cutover_control,
    run_cutover_negative_control,
)


ISSUE_SYNC_PRE = "_This text is kept in `"
ISSUE_SYNC_POST = "` on `main`. An edit made here is overwritten._"
SLICE_PATH_RE = re.compile(r"^issues/[a-z0-9][a-z0-9-]*/[0-9]{2}-[a-z0-9][a-z0-9-]*\.md$")
MAIN_CLOSES_SLICE_RE = re.compile(r"^[ \t]*Closes-slice:[ \t]*(\S+)[ \t]*\r?$", re.MULTILINE)
MAIN_HISTORY_MAX_PAGES = 10
VERDICTS_ALLOWED_KEYS = frozenset({"schema_version", "verdicts", "completed_slices"})


def _extract_issue_source_path(body: str) -> str:
    """Extract the repository-relative issues/ path stamped by scripts/issue-sync.sh."""
    for line in reversed(body.splitlines()):
        s = line.strip()
        if s.startswith(ISSUE_SYNC_PRE) and s.endswith(ISSUE_SYNC_POST):
            return s[len(ISSUE_SYNC_PRE) : -len(ISSUE_SYNC_POST)]
        if s.startswith("Source: `") and s.endswith("`"):
            return s[len("Source: `") : -1]
    return ""


class VerdictError(ValueError):
    """Raised when provenance, authorization, evidence, or test strength fails closed."""

    def __init__(self, message: str, *, public_diagnostic: str | None = None) -> None:
        super().__init__(message)
        self.public_diagnostic = public_diagnostic


def _compute_expected_binding(ev: dict[str, Any]) -> str:
    payload = json.dumps(
        {
            "run_id": str(ev.get("run_id", "")),
            "run_attempt": int(ev.get("run_attempt", 0)),
            "candidate_tree": str(ev.get("candidate_tree", "")),
            "head_sha": str(ev.get("head_sha", "")),
            "selectors": ev.get("selectors", {}),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _extract_private_markers(controls: dict[str, dict[str, Any]]) -> list[str]:
    markers: list[str] = []
    for spec in controls.values():
        if not isinstance(spec, dict):
            continue
        for key in ("expected_failed_assertion", "operation", "heading", "find", "replace"):
            val = spec.get(key)
            if isinstance(val, str) and val.strip():
                markers.append(val.strip())
    return markers


def _verify_one_pr(
    *,
    pr_ctx: dict[str, Any],
    ev: dict[str, Any],
    controls: dict[str, dict[str, Any]],
    controls_path: Path,
    pinned_controls_version: str,
    candidate_dir: Path | None,
    attempt_count: int,
) -> list[dict[str, Any]]:
    try:
        resolved = resolve_pr_assignment(
            event_name=str(pr_ctx["event_name"]),
            repository=str(pr_ctx["repository"]),
            pr_number=int(pr_ctx["pr_number"]),
            head_sha=str(pr_ctx["head_sha"]),
            changed_paths=list(pr_ctx["changed_paths"]),
            deleted_paths=list(pr_ctx.get("deleted_paths", [])),
            commit_messages=list(pr_ctx["commit_messages"]),
            main_sha=str(pr_ctx["main_sha"]),
            main_files=dict(pr_ctx["main_files"]),
            issue_metadata=dict(pr_ctx["issue_metadata"]),
            judge_policy=dict(pr_ctx["judge_policy"]),
            pr_author=str(pr_ctx.get("pr_author", "")),
            pr_reviews=pr_ctx.get("pr_reviews"),
            pr_commits_all_maintainer_verified=bool(pr_ctx.get("pr_commits_all_maintainer_verified", False)),
        )
    except (AssignmentError, KeyError, TypeError, ValueError) as exc:
        raise VerdictError(f"assignment failed for PR #{pr_ctx.get('pr_number')}: {exc}") from exc

    if resolved.classification in ("planning", "retirement", "pr_override", "governance"):
        return [
            {
                "item": 0,
                "status": "PASS",
                "test_names": [f"{resolved.classification}::approved"],
                "attempt_count": attempt_count,
            }
        ]

    contract = resolved.contract
    if contract is None:
        raise VerdictError("implementation PR resolved without a parsed slice contract")

    # Compute authoritative assignment digest from frozen main contract (never from worker claims).
    _ = compute_assignment_digest(contract)

    worker_selectors = ev.get("selectors")
    if not isinstance(worker_selectors, dict):
        raise VerdictError("worker evidence missing 'selectors' map")
    rust_muts = ev.get("rust_mutations_by_selector", {})
    if not isinstance(rust_muts, dict):
        raise VerdictError("worker evidence has malformed 'rust_mutations_by_selector'")
    rust_counts = ev.get("rust_mutant_counts_by_selector")
    if rust_counts is not None and not isinstance(rust_counts, dict):
        raise VerdictError("worker evidence has malformed 'rust_mutant_counts_by_selector'")

    max_stream = int(pr_ctx.get("max_stream_bytes", DEFAULT_MAX_STREAM_BYTES))
    max_item = int(pr_ctx.get("max_item_bytes", DEFAULT_MAX_ITEM_BYTES))

    public_items: list[dict[str, Any]] = []
    for item in contract.items:
        item_bytes = 0
        for sel in item.selectors:
            ctrl = controls.get(sel)
            if isinstance(ctrl, dict) and ctrl.get("kind") == "cutover_control":
                if candidate_dir is None:
                    raise VerdictError(f"cutover control {sel!r} requires candidate_dir")
                try:
                    evaluate_cutover_control(
                        selector=sel,
                        controls_path=controls_path,
                        expected_controls_version=pinned_controls_version,
                        candidate_dir=candidate_dir,
                        context=pr_ctx,
                    )
                    run_cutover_negative_control(
                        selector=sel,
                        controls_path=controls_path,
                        expected_controls_version=pinned_controls_version,
                        candidate_dir=candidate_dir,
                        context=pr_ctx,
                    )
                except TrialMatrixError as exc:
                    raise VerdictError(f"item {item.position} failed cutover control {sel!r}") from exc
                continue

            rec = worker_selectors.get(sel)
            if not isinstance(rec, dict):
                raise VerdictError(f"item {item.position}: missing worker execution record for {sel!r}")
            if rec.get("executed_tests") != [sel]:
                raise VerdictError(
                    f"item {item.position}: selector {sel!r} executed {rec.get('executed_tests')!r}"
                )
            if rec.get("skipped") is True:
                raise VerdictError(f"item {item.position}: selector {sel!r} was skipped")
            if rec.get("status") != "passed":
                raise VerdictError(
                    f"item {item.position}: selector {sel!r} status is {rec.get('status')!r}"
                )
            if rec.get("stdout_truncated") or rec.get("stderr_truncated"):
                raise VerdictError(f"item {item.position}: selector {sel!r} output truncated")
            out_b = int(rec.get("stdout_bytes", 0))
            err_b = int(rec.get("stderr_bytes", 0))
            if out_b > max_stream or err_b > max_stream:
                raise VerdictError(f"item {item.position}: selector {sel!r} exceeded stream byte cap")
            item_bytes += out_b + err_b
            if item_bytes > max_item:
                raise VerdictError(f"item {item.position}: exceeded total evidence byte cap")

            if sel in controls:
                # Non-cutover judge-owned control: verified via predeclared control mapping.
                continue

            sel_counts = rust_counts.get(sel) if isinstance(rust_counts, dict) else None
            if sel not in rust_muts and sel_counts is None:
                diag = (
                    f"item {item.position}: Rust test {sel!r} has no relevant-break mutation "
                    "evidence (viable=0, unviable=0)"
                )
                raise VerdictError(diag, public_diagnostic=diag)
            sel_records = rust_muts.get(sel, [])
            if not isinstance(sel_records, list):
                raise VerdictError(
                    f"item {item.position}: selector {sel!r} has malformed mutation records"
                )
            try:
                verify_rust_mutation_records(
                    selector=sel,
                    mutant_records=list(sel_records),
                    mutant_counts=sel_counts,
                )
            except StrengthError as exc:
                pub_diag = (
                    f"item {item.position}: {exc.public_diagnostic}"
                    if exc.public_diagnostic
                    else None
                )
                raise VerdictError(f"item {item.position}: {exc}", public_diagnostic=pub_diag) from exc

        public_items.append(
            {
                "item": item.position,
                "status": "PASS",
                "test_names": list(item.selectors),
                "attempt_count": attempt_count,
            }
        )
    return public_items


def run_privileged_verdict(
    *,
    evidence_path: Path,
    context: dict[str, Any],
    candidate_dir: Path | None = None,
    public_output_path: Path | None = None,
) -> dict[str, Any]:
    """Verify worker provenance, authorization, and test strength without running PR code."""
    if not evidence_path.is_file():
        raise VerdictError(f"missing worker evidence file: {evidence_path}")

    raw_bytes = evidence_path.read_bytes()
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    expected_sha = str(context.get("expected_evidence_sha256", "")).strip()
    if not expected_sha or actual_sha != expected_sha:
        raise VerdictError("provenance mismatch: worker evidence digest does not match job output")

    try:
        ev = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerdictError(f"corrupt worker evidence JSON: {exc}") from exc
    if not isinstance(ev, dict):
        raise VerdictError("worker evidence must be a JSON object")

    authoritative_tree = str(context.get("authoritative_tree", "")).strip()
    expected_run_id = str(context.get("run_id", "")).strip()
    expected_head = str(context.get("head_sha", "")).strip()
    attempt_count = int(context.get("run_attempt", ev.get("run_attempt", 1)))

    if not authoritative_tree or ev.get("candidate_tree") != authoritative_tree:
        raise VerdictError("provenance mismatch: worker candidate_tree != authoritative git tree")
    if not expected_run_id or str(ev.get("run_id", "")) != expected_run_id:
        raise VerdictError("provenance mismatch: worker run_id != authoritative workflow run_id")
    if expected_head and ev.get("head_sha") != expected_head:
        raise VerdictError("provenance mismatch: worker head_sha != authoritative head_sha")
    if ev.get("trusted_collector_signature") != _compute_expected_binding(ev):
        raise VerdictError("provenance mismatch: invalid collector binding signature")

    controls_path = Path(str(context.get("controls_path", POLICY_DIR / "controls.json")))
    pinned_version = str(context.get("pinned_controls_version", "2026-12-06-v2"))
    try:
        controls = load_control_mapping(controls_path, expected_version=pinned_version)
    except StrengthError as exc:
        raise VerdictError(f"judge control configuration unavailable: {exc}") from exc
    private_markers = _extract_private_markers(controls)

    constituent_prs = context.get("constituent_prs")
    if isinstance(constituent_prs, list) and constituent_prs:
        pr_list = constituent_prs
    else:
        pr_list = [context]

    all_public_items: list[dict[str, Any]] = []
    try:
        for pr_ctx in pr_list:
            all_public_items.extend(
                _verify_one_pr(
                    pr_ctx=pr_ctx,
                    ev=ev,
                    controls=controls,
                    controls_path=controls_path,
                    pinned_controls_version=pinned_version,
                    candidate_dir=candidate_dir,
                    attempt_count=attempt_count,
                )
            )
    except VerdictError as exc:
        if exc.public_diagnostic:
            try:
                assert_public_payload_isolated(exc.public_diagnostic, private_markers)
            except PublicLogError as leak_exc:
                raise VerdictError("public output isolation failed") from leak_exc
        raise

    try:
        summary = build_public_summary(
            run_id=expected_run_id,
            candidate_tree=authoritative_tree,
            attempt_count=attempt_count,
            overall_status="PASS",
            items=all_public_items,
        )
        log_lines = format_public_log_lines(summary)
        combined = json.dumps(summary, sort_keys=True) + "\n" + "\n".join(log_lines)
        assert_public_payload_isolated(combined, private_markers)
    except PublicLogError as exc:
        raise VerdictError(f"public output isolation failed: {exc}") from exc

    if public_output_path is not None:
        public_output_path.parent.mkdir(parents=True, exist_ok=True)
        public_output_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {
        **summary,
        "public_log_lines": log_lines,
    }


def _gh_api_json(path: str, token: str) -> Any:
    url = f"https://api.github.com{path}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "bouncer-judge-slice-verdict",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
    ) as exc:
        raise VerdictError(f"GitHub API outage or error on {path}: {exc}") from exc


def _gh_api_paginated(path: str, token: str, max_pages: int = 10) -> list[Any]:
    if max_pages < 1:
        raise VerdictError(f"max_pages must be >= 1, got {max_pages}")
    sep = "&" if "?" in path else "?"
    out: list[Any] = []
    for page in range(1, max_pages + 1):
        chunk = _gh_api_json(f"{path}{sep}per_page=100&page={page}", token)
        if not isinstance(chunk, list):
            raise VerdictError(f"GitHub API returned non-list payload on {path}")
        if not chunk:
            break
        out.extend(chunk)
        if len(chunk) < 100:
            break
    return out


def load_verdicts_completed_slices(verdicts_path: Path) -> list[str]:
    """Load and strictly validate completed_slices from policy/verdicts.json (fail closed)."""
    try:
        raw = json.loads(verdicts_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VerdictError(f"unreadable or invalid verdicts policy: {exc}") from exc

    if not isinstance(raw, dict):
        raise VerdictError("verdicts policy must be a JSON object")

    unknown_keys = sorted(set(raw.keys()) - VERDICTS_ALLOWED_KEYS)
    if unknown_keys:
        raise VerdictError(f"verdicts policy contains unexpected keys: {unknown_keys}")

    schema_version = raw.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise VerdictError(f"verdicts policy has unsupported schema_version: {schema_version!r}")

    if "verdicts" in raw:
        verdicts_list = raw["verdicts"]
        if not isinstance(verdicts_list, list):
            raise VerdictError("verdicts policy field 'verdicts' must be a list")
        for idx, entry in enumerate(verdicts_list):
            if not isinstance(entry, dict):
                raise VerdictError(f"verdicts policy entry at index {idx} must be an object")
            if "slice_path" in entry:
                sp = entry["slice_path"]
                if not isinstance(sp, str) or not SLICE_PATH_RE.fullmatch(sp):
                    raise VerdictError(f"verdicts policy entry {idx} has invalid slice_path: {sp!r}")

    if "completed_slices" not in raw:
        return []

    raw_completed = raw["completed_slices"]
    if not isinstance(raw_completed, list):
        raise VerdictError("verdicts policy field 'completed_slices' must be a list")

    completed: set[str] = set()
    for idx, item in enumerate(raw_completed):
        if not isinstance(item, str) or not SLICE_PATH_RE.fullmatch(item):
            raise VerdictError(
                f"verdicts policy completed_slices[{idx}] is not a valid slice path: {item!r}"
            )
        completed.add(item)
    return sorted(completed)


def collect_main_completed_slices(
    *,
    repo: str,
    main_sha: str,
    token: str,
    exclude_shas: set[str] | None = None,
    max_pages: int = MAIN_HISTORY_MAX_PAGES,
) -> list[str]:
    """Collect valid Closes-slice paths landed on main via paginated, bounded GitHub API calls."""
    if not isinstance(main_sha, str) or not main_sha.strip():
        raise VerdictError("main_sha must be a non-empty commit SHA")

    commits = _gh_api_paginated(f"/repos/{repo}/commits?sha={main_sha}", token, max_pages=max_pages)
    if not commits:
        raise VerdictError(f"GitHub API returned no commits for main ref {main_sha}")

    excluded = {s.strip() for s in (exclude_shas or set()) if s and s.strip()}
    completed: set[str] = set()
    for idx, commit_obj in enumerate(commits):
        if not isinstance(commit_obj, dict):
            raise VerdictError(f"GitHub API returned malformed commit at index {idx}")
        sha = commit_obj.get("sha")
        if not isinstance(sha, str) or not sha.strip():
            raise VerdictError(f"GitHub API commit at index {idx} missing valid sha")
        commit_meta = commit_obj.get("commit")
        if not isinstance(commit_meta, dict):
            raise VerdictError(f"GitHub API commit {sha} missing commit metadata")
        message = commit_meta.get("message")
        if not isinstance(message, str):
            raise VerdictError(f"GitHub API commit {sha} missing string message")
        if sha.strip() in excluded:
            continue
        for match in MAIN_CLOSES_SLICE_RE.finditer(message):
            candidate = match.group(1)
            if SLICE_PATH_RE.fullmatch(candidate):
                completed.add(candidate)
    return sorted(completed)


def _load_live_context(args: argparse.Namespace, ev_path: Path) -> dict[str, Any]:
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        raise VerdictError("missing GITHUB_TOKEN in privileged verdict job (fail closed)")

    repo = args.repository
    head_sha = args.head_sha
    event_name = args.event_name

    commit_obj = _gh_api_json(f"/repos/{repo}/git/commits/{head_sha}", token)
    tree_obj = commit_obj.get("tree") if isinstance(commit_obj, dict) else None
    authoritative_tree = str(tree_obj.get("sha", "")).strip() if isinstance(tree_obj, dict) else ""
    if not authoritative_tree:
        raise VerdictError("GitHub API returned no tree SHA for head commit")

    main_ref = _gh_api_json(f"/repos/{repo}/git/ref/heads/main", token)
    ref_obj = main_ref.get("object") if isinstance(main_ref, dict) else None
    main_sha = str(ref_obj.get("sha", "")).strip() if isinstance(ref_obj, dict) else ""
    if not main_sha:
        raise VerdictError("GitHub API returned no SHA for refs/heads/main")

    policy_assign = json.loads((POLICY_DIR / "assignments.json").read_text(encoding="utf-8"))
    verdicts_completed = load_verdicts_completed_slices(POLICY_DIR / "verdicts.json")
    policy_records = json.loads((POLICY_DIR / "trial-records.json").read_text(encoding="utf-8"))

    completed_slices: set[str] = set(verdicts_completed)
    if event_name in ("pull_request", "merge_group"):
        completed_slices.update(
            collect_main_completed_slices(
                repo=repo,
                main_sha=main_sha,
                token=token,
            )
        )

    judge_policy = {
        **policy_assign,
        "completed_slices": sorted(completed_slices),
        "qualified_judge_revision": str(policy_records.get("qualified_judge_revision", "")),
    }

    pr_numbers: list[int] = []
    if args.pr_number and args.pr_number.isdigit():
        pr_numbers = [int(args.pr_number)]
    else:
        assoc = _gh_api_json(f"/repos/{repo}/commits/{head_sha}/pulls", token)
        if isinstance(assoc, list):
            pr_numbers = sorted({int(p["number"]) for p in assoc if isinstance(p, dict) and p.get("number")})
        if not pr_numbers and args.base_sha:
            comp = _gh_api_json(f"/repos/{repo}/compare/{args.base_sha}...{head_sha}", token)
            seen_prs: set[int] = set()
            for c in comp.get("commits", []) if isinstance(comp, dict) else []:
                csha = str(c.get("sha", ""))
                if not csha:
                    continue
                cprs = _gh_api_json(f"/repos/{repo}/commits/{csha}/pulls", token)
                for p in cprs if isinstance(cprs, list) else []:
                    if isinstance(p, dict) and p.get("number"):
                        seen_prs.add(int(p["number"]))
            pr_numbers = sorted(seen_prs)
    if not pr_numbers:
        raise VerdictError(f"cannot resolve constituent PR(s) for {event_name} commit {head_sha}")

    # Load all slice issue metadata authoritatively from GitHub API (paginated).
    issue_metadata: dict[str, dict[str, Any]] = {}
    issues = _gh_api_paginated(f"/repos/{repo}/issues?state=all", token)
    for iss in issues:
        if not isinstance(iss, dict) or "pull_request" in iss:
            continue
        sp = _extract_issue_source_path(str(iss.get("body") or ""))
        if not sp:
            continue
        labels = [str(lbl.get("name", "")) for lbl in iss.get("labels", [])]
        approved_by = ""
        cred = ""
        if "approved-to-build" in labels:
            events = _gh_api_paginated(f"/repos/{repo}/issues/{iss['number']}/events", token)
            for e in reversed(events):
                if e.get("event") == "labeled" and (e.get("label") or {}).get("name") == "approved-to-build":
                    approved_by = str((e.get("actor") or {}).get("login", ""))
                    cred = "maintainer" if approved_by else ""
                    break
        issue_metadata[sp] = {
            "state": str(iss.get("state", "")),
            "labels": labels,
            "approved_by": approved_by,
            "approval_credential": cred,
        }

    # Fetch frozen main slice files authoritatively from main_sha.
    main_files: dict[str, str] = {}
    for sp in sorted(issue_metadata.keys()):
        try:
            content_obj = _gh_api_json(f"/repos/{repo}/contents/{sp}?ref={main_sha}", token)
            if isinstance(content_obj, dict) and content_obj.get("content"):
                main_files[sp] = base64.b64decode(content_obj["content"]).decode("utf-8")
        except VerdictError:
            continue

    # Fetch authoritative branch rules for main (readable with contents:read).
    rules = _gh_api_json(f"/repos/{repo}/rules/branches/main", token)
    strict_policy = False
    req_contexts: list[str] = []
    for rule in rules if isinstance(rules, list) else []:
        if isinstance(rule, dict) and rule.get("type") == "required_status_checks":
            params = rule.get("parameters") or {}
            if params.get("strict_required_status_checks_policy") is True:
                strict_policy = True
            for chk in params.get("required_status_checks", []):
                if isinstance(chk, dict) and chk.get("context"):
                    req_contexts.append(str(chk["context"]))
    ruleset_info = {
        "strict_required_status_checks_policy": strict_policy,
        "required_status_checks": sorted(set(req_contexts)),
    }

    # Fetch read-only .github/workflows/ci.yml at head_sha for cutover control evaluation (never executed).
    ci_yml_text = ""
    try:
        ci_obj = _gh_api_json(f"/repos/{repo}/contents/.github/workflows/ci.yml?ref={head_sha}", token)
        if isinstance(ci_obj, dict) and ci_obj.get("content"):
            ci_yml_text = base64.b64decode(ci_obj["content"]).decode("utf-8")
    except VerdictError:
        ci_yml_text = ""

    called_workflow_sha = ""
    ci_m = re.findall(
        r"^\s*uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/\.github/workflows/judge\.yml@([0-9a-f]{40})\s*$",
        ci_yml_text,
        re.MULTILINE,
    )
    if len(ci_m) == 1:
        called_workflow_sha = ci_m[0]

    # Fetch authoritative changed_paths, deleted_paths, reviews, and commit_messages per constituent PR
    # directly from GitHub API (never trusting worker-authored path or commit lists).
    maintainers = allowed_maintainers(judge_policy)
    constituent_prs: list[dict[str, Any]] = []
    for pr_num in pr_numbers:
        pr_files = _gh_api_paginated(f"/repos/{repo}/pulls/{pr_num}/files", token)
        changed_set: set[str] = set()
        for f in pr_files:
            if not isinstance(f, dict):
                continue
            if f.get("filename"):
                changed_set.add(str(f["filename"]))
            if f.get("previous_filename"):
                changed_set.add(str(f["previous_filename"]))
        changed = sorted(changed_set)
        deleted = sorted(
            {
                str(f["filename"])
                for f in pr_files
                if isinstance(f, dict) and f.get("status") == "removed" and f.get("filename")
            }
        )
        pr_commits = _gh_api_paginated(f"/repos/{repo}/pulls/{pr_num}/commits", token)
        msgs = [
            str((c.get("commit") or {}).get("message", "")).strip()
            for c in pr_commits
            if isinstance(c, dict)
        ]
        pr_obj = _gh_api_json(f"/repos/{repo}/pulls/{pr_num}", token)
        pr_head = str((pr_obj.get("head") or {}).get("sha", head_sha)) if isinstance(pr_obj, dict) else head_sha
        pr_author = str((pr_obj.get("user") or {}).get("login", "")) if isinstance(pr_obj, dict) else ""
        pr_reviews_raw = _gh_api_paginated(f"/repos/{repo}/pulls/{pr_num}/reviews", token)
        pr_reviews = [
            {
                "user_login": str((r.get("user") or {}).get("login", "")),
                "state": str(r.get("state", "")),
                "commit_id": str(r.get("commit_id", "")),
                "body": str(r.get("body") or ""),
            }
            for r in pr_reviews_raw
            if isinstance(r, dict)
        ]
        all_maintainer_verified = bool(pr_commits) and all(
            isinstance(c, dict)
            and bool(((c.get("commit") or {}).get("verification") or {}).get("verified"))
            and str((c.get("author") or {}).get("login", "")).strip().lower() in maintainers
            and (
                str((c.get("committer") or {}).get("login", "")).strip().lower() in maintainers
                or str((c.get("committer") or {}).get("login", "")).strip().lower() == "web-flow"
            )
            for c in pr_commits
        )
        constituent_prs.append(
            {
                "event_name": event_name,
                "repository": repo,
                "pr_number": pr_num,
                "head_sha": pr_head,
                "main_sha": main_sha,
                "changed_paths": changed,
                "deleted_paths": deleted,
                "commit_messages": [m for m in msgs if m],
                "pr_author": pr_author,
                "pr_reviews": pr_reviews,
                "pr_commits_all_maintainer_verified": all_maintainer_verified,
                "main_files": main_files,
                "main_slice_markdowns": {k: v for k, v in main_files.items() if SLICE_PATH_RE.match(k)},
                "issue_metadata": issue_metadata,
                "judge_policy": judge_policy,
                "matrix_path": str(POLICY_DIR / "trial-matrix.json"),
                "legacy_inventory_path": str(POLICY_DIR / "legacy-slices.json"),
                "trial_records": list(policy_records.get("records", [])),
                "required_config_digest": str(policy_records.get("configuration_digest", "")),
                "qualified_judge_revision": str(policy_records.get("qualified_judge_revision", "")),
                "called_judge_workflow_sha": called_workflow_sha,
                "ruleset": ruleset_info,
            }
        )

    return {
        "event_name": event_name,
        "repository": repo,
        "pr_number": pr_numbers[0],
        "head_sha": head_sha,
        "main_sha": main_sha,
        "authoritative_tree": authoritative_tree,
        "run_id": str(args.run_id),
        "run_attempt": int(args.run_attempt),
        "expected_evidence_sha256": str(args.expected_evidence_sha256),
        "constituent_prs": constituent_prs,
        "live_ci_yml_text": ci_yml_text,
        "controls_path": str(POLICY_DIR / "controls.json"),
        "pinned_controls_version": "2026-12-06-v2",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-file", required=True, type=Path)
    parser.add_argument("--context-json", type=Path, default=None)
    parser.add_argument("--candidate-dir", type=Path, default=None)
    parser.add_argument("--public-output", type=Path, default=None)
    parser.add_argument("--event-name", default="")
    parser.add_argument("--repository", default="")
    parser.add_argument("--head-sha", default="")
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--pr-number", default="")
    parser.add_argument("--run-id", default="0")
    parser.add_argument("--run-attempt", type=int, default=1)
    parser.add_argument("--expected-evidence-sha256", default="")
    args = parser.parse_args()

    try:
        if args.context_json is not None:
            ctx = json.loads(args.context_json.read_text(encoding="utf-8"))
        else:
            ctx = _load_live_context(args, args.evidence_file)
        cand_dir = args.candidate_dir
        tmp_ctx_mgr = None
        if cand_dir is None and ctx.get("live_ci_yml_text"):
            tmp_ctx_mgr = tempfile.TemporaryDirectory(prefix="slice-verdict-ci-")
            cand_dir = Path(tmp_ctx_mgr.name)
            ci_path = cand_dir / ".github" / "workflows" / "ci.yml"
            ci_path.parent.mkdir(parents=True, exist_ok=True)
            ci_path.write_text(str(ctx["live_ci_yml_text"]), encoding="utf-8")
        try:
            result = run_privileged_verdict(
                evidence_path=args.evidence_file,
                context=ctx,
                candidate_dir=cand_dir,
                public_output_path=args.public_output,
            )
        finally:
            if tmp_ctx_mgr is not None:
                tmp_ctx_mgr.cleanup()
    except (VerdictError, OSError, json.JSONDecodeError) as exc:
        # Public error line intentionally omits private negative-control internals and patch diffs.
        print(f"slice-gate: status=FAIL run={args.run_id} attempts={args.run_attempt}")
        if isinstance(exc, VerdictError) and exc.public_diagnostic:
            try:
                assert_public_payload_isolated(exc.public_diagnostic)
            except PublicLogError:
                pass
            else:
                print(f"slice-gate: diagnostic={exc.public_diagnostic}")
        print(f"slice-gate: fail-closed verdict ({type(exc).__name__})")
        return 1

    for line in result["public_log_lines"]:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
