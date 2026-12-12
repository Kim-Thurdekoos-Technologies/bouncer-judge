#!/usr/bin/env python3
"""Deterministic live ASCII workflow monitor for bouncer-judge agent worktrees and PRs.

Zero AI calls. Inspects local git state, `.judge-dev/review/<tree>/` markers (with legacy
fallback), GitHub PR/CI status via `gh`, optional `sbx` tmux liveness, and Tab-to-Merge.
"""
from __future__ import annotations

import argparse, datetime, json, math, os, pathlib, re, select, signal, socket, subprocess, sys, termios, threading, time, tty
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
AGENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
ISSUE_BRANCH_RE = re.compile(r"^s([0-9]+)(?:-|$)")
ISSUE_TITLE_RE = re.compile(r"(?:\(#([0-9]+)\)|#([0-9]+))")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
VERDICT_LINE_RE = re.compile(r"^\s*(?:#+\s*Merge\s+Review\s+Verdict\b|(?:[-*]\s*)?\*\*Verdict:?\*\*|Verdict\s*:)", re.IGNORECASE)
VERDICT_TOKEN_RE = re.compile(r"\b(MERGE AFTER FIXES|DO NOT MERGE|CANNOT ASSESS|SPLIT|MERGE)\b")
VALID_VERDICTS = frozenset({"MERGE", "MERGE AFTER FIXES", "DO NOT MERGE", "SPLIT", "CANNOT ASSESS"})
GREEN_CONCLUSIONS = frozenset({"SUCCESS", "NEUTRAL", "SKIPPED"})
REQUIRED_CHECK_NAME, REVIEW_ROUND_CAP, RUNNING_STALE_SECONDS, SPINNER = "self-check", 2, 900, "|/-\\"
LEGACY_CHECK_FILES = ("check.out", "check.log", "check.txt", "checks.out", "checks.log", "checks.txt")
LEGACY_FAIL_PREFIXES = ("check: FAIL", "check: STALE", "eval: FAIL")
MERGE_ALL_KEY: tuple[str, int | None] = ("__merge_all__", None)
TOKEN_COLORS = {"[x]": "32;1", "[*]": "33;1", "[!]": "31;1", "[ ]": "2", " - ": "2"}
NAV_KEYS = {"TAB": (1, True), "SHIFT_TAB": (-1, True), "DOWN": (1, False), "j": (1, False), "J": (1, False), "UP": (-1, False), "k": (-1, False), "K": (-1, False)}
JSON_ROW_KEYS = (
    "name", "branch", "issue", "has_worktree", "code", "check", "review", "passed", "pr",
    "cycles", "merge_green", "pr_number", "base_ref", "head_oid", "tmux_live", "dirty", "commits_ahead", "verdict", "now",
)

@dataclass
class AgentRow:
    name: str
    branch: str
    issue: str
    has_worktree: bool
    code: str
    check: str
    review: str
    passed: str
    pr: str
    cycles: int | None
    merge_green: str
    now: str
    pr_number: int | None = None
    tmux_live: bool | None = None
    dirty: int = 0
    commits_ahead: int = 0
    verdict: str | None = None
    base_ref: str = ""
    head_oid: str = ""

@dataclass(frozen=True)
class PendingMerge:
    pr_number: int
    branch: str
    base_ref: str
    head_oid: str

@dataclass(frozen=True)
class PendingMergeAll:
    items: tuple[PendingMerge, ...]

@dataclass(frozen=True)
class PendingGc:
    sbx_enabled: bool = False

PendingAction = PendingMerge | PendingMergeAll | PendingGc

def is_int_not_bool(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)
def safe_dir(base: pathlib.Path, *parts: str) -> pathlib.Path | None:
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink() or not cur.exists() or not cur.is_dir():
            return None
    return cur
def run_cmd(args: list[str], cwd: pathlib.Path | None = None, timeout: float = 10.0) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            args, cwd=str(cwd) if cwd else None, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, errors="replace", timeout=timeout, check=False,
        )
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
def read_json_safe(path: pathlib.Path) -> dict[str, Any] | None:
    if not path.is_symlink() and path.exists() and path.is_file():
        with suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
            if isinstance(data := json.loads(path.read_text(encoding="utf-8")), dict):
                return data
    return None
def is_pid_alive_local(pid: Any, hostname: Any) -> bool | None:
    """Return True/False on same host, or None if PID belongs to another container/host."""
    if not is_int_not_bool(pid) or pid <= 0 or not isinstance(hostname, str) or hostname != socket.gethostname():
        return None
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
def is_check_running(marker: dict[str, Any] | None, path: pathlib.Path, now_ts: float) -> bool:
    if not marker or marker.get("schema") != "bouncer-judge.check.v1" or marker.get("status") != "RUNNING":
        return False
    ts: float | None = None
    with suppress(ValueError, TypeError):
        if isinstance(raw := marker.get("timestamp"), str) and raw:
            ts = datetime.datetime.fromisoformat(raw[:-1] + "+00:00" if raw.endswith("Z") else raw).timestamp()
    if ts is None:
        with suppress(OSError):
            ts = path.stat().st_mtime
    return ts is not None and -300 <= (now_ts - ts) <= RUNNING_STALE_SECONDS and is_pid_alive_local(marker.get("pid"), marker.get("hostname")) is not False

def parse_legacy_check_pass(tree_dir: pathlib.Path) -> bool:
    for fname in LEGACY_CHECK_FILES:
        p = tree_dir / fname
        if not p.is_symlink() and p.exists() and p.is_file():
            with suppress(OSError):
                lines = [s for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if (s := ln.strip())]
                pass_idx = next((i for i in range(len(lines) - 1, -1, -1) if lines[i] == "check: PASS"), None)
                if pass_idx is None:
                    continue
                if pass_idx == len(lines) - 1:
                    return True
                if (lines[-1] == "eval: PASS" or lines[-1].startswith("eval: PASS ")) and not any(ln.startswith(LEGACY_FAIL_PREFIXES) for ln in lines[pass_idx + 1 :]):
                    return True
    return False

def parse_verdict_from_dir(tree_dir: pathlib.Path, expected_tree: str) -> tuple[str | None, int | None]:
    """Read verdict.json (authoritative when present/symlinked) or fall back to legacy verdict.md."""
    if (vjson_path := tree_dir / "verdict.json").is_symlink() or vjson_path.exists():
        vj = read_json_safe(vjson_path)
        if vj and vj.get("schema") == "bouncer-judge.verdict.v1" and vj.get("tree") == expected_tree and isinstance(v := vj.get("verdict"), str) and v in VALID_VERDICTS:
            return v, (rnd if (is_int_not_bool(rnd := vj.get("round")) and rnd > 0) else None)
        return None, None
    if not (vmd := tree_dir / "verdict.md").is_symlink() and vmd.exists() and vmd.is_file():
        with suppress(OSError):
            for line in vmd.read_text(encoding="utf-8", errors="replace").splitlines()[:25]:
                if VERDICT_LINE_RE.search(line) and (m := VERDICT_TOKEN_RE.search(line)):
                    return m.group(1), None
    return None, None

def extract_issue(name: str, branch: str, pr: dict[str, Any] | None) -> str:
    for cand in (name, branch):
        if m := ISSUE_BRANCH_RE.match(cand):
            return f"#{m.group(1)}"
    return f"#{m.group(1) or m.group(2)}" if (pr and isinstance(pr.get("title"), str) and (m := ISSUE_TITLE_RE.search(pr["title"]))) else ""
def extract_gh_error(out: str, err: str, rc: int) -> str:
    if out.strip():
        with suppress(json.JSONDecodeError):
            if isinstance(data := json.loads(out), dict) and isinstance(msg := data.get("message"), str):
                if clean := CTRL_RE.sub(" ", msg).strip():
                    return clean
    for stream in (err, out):
        for ln in stream.splitlines():
            if (clean := CTRL_RE.sub(" ", ln).strip()) and clean.lower() != "working...":
                return clean
    return f"exit {rc}"

def merge_succeeded(rc: int, out: str, err: str) -> tuple[bool, str]:
    if rc == 0 and out.strip():
        with suppress(json.JSONDecodeError):
            if isinstance(data := json.loads(out), dict) and data.get("merged") is True:
                return True, ""
    reason = extract_gh_error(out, err, rc)
    if rc == 0 and reason == "exit 0":
        reason = "missing merged=true in response"
    return False, reason

def build_merge_command(pr_number: int, head_oid: str) -> list[str]:
    if not is_int_not_bool(pr_number) or pr_number <= 0:
        raise ValueError(f"invalid PR number: {pr_number!r}")
    if not isinstance(head_oid, str) or not HEX40_RE.match(head_oid):
        raise ValueError(f"invalid head commit SHA: {head_oid!r}")
    return [
        "gh", "api", "-X", "PUT",
        f"repos/{{owner}}/{{repo}}/pulls/{pr_number}/merge",
        "-f", "merge_method=merge",
        "-f", f"sha={head_oid}",
    ]
def can_merge_row(row: AgentRow, merging_prs: set[int], merged_prs: set[int]) -> bool:
    return row.merge_green == "YES" and is_int_not_bool(row.pr_number) and row.pr_number > 0 and bool(HEX40_RE.match(row.head_oid)) and row.pr_number not in merging_prs and row.pr_number not in merged_prs

def plan_merge_order(
    rows: list[AgentRow], merging_prs: set[int], merged_prs: set[int], default_branch: str = "main"
) -> list[AgentRow]:
    """Return merge-ready rows in deterministic bottom-to-top topological stack order."""
    ready = sorted(
        (r for r in rows if can_merge_row(r, merging_prs, merged_prs)),
        key=lambda r: r.pr_number if is_int_not_bool(r.pr_number) else 0,
    )
    deduped, seen_branches = [], set()
    for r in ready:
        if r.branch and r.branch != default_branch and r.branch not in seen_branches:
            deduped.append(r)
            seen_branches.add(r.branch)
    ordered: list[AgentRow] = []
    frontier = [r for r in deduped if r.base_ref == default_branch]
    remaining = [r for r in deduped if r.base_ref != default_branch]
    while frontier:
        ordered.extend(frontier)
        level_branches = {r.branch for r in frontier}
        frontier = [r for r in remaining if r.base_ref in level_branches]
        remaining = [r for r in remaining if r.base_ref not in level_branches]
    return ordered

def row_key(row: AgentRow) -> tuple[str, int | None]:
    return (row.branch, row.pr_number)
def resolve_selected_index(rows: list[AgentRow], selected_key: tuple[str, int | None] | None) -> int | None:
    return next((i for i, r in enumerate(rows) if row_key(r) == selected_key), None) if selected_key is not None else None
def move_selection(
    rows: list[AgentRow], selected_key: tuple[str, int | None] | None, *,
    direction: int, merge_only: bool, merging_prs: set[int], merged_prs: set[int],
    merge_all_available: bool = False,
) -> tuple[str, int | None] | None:
    if not rows and not merge_all_available:
        return None
    if merge_only:
        targets = [row_key(r) for r in rows if can_merge_row(r, merging_prs, merged_prs)]
        if merge_all_available:
            targets.append(MERGE_ALL_KEY)
        if not targets:
            targets = [row_key(r) for r in rows]
        if not targets:
            return None
        if selected_key in targets:
            return targets[(targets.index(selected_key) + direction) % len(targets)]
        cur = resolve_selected_index(rows, selected_key)
        if cur is None:
            return targets[0] if direction > 0 else targets[-1]
        green_idx = [i for i, r in enumerate(rows) if can_merge_row(r, merging_prs, merged_prs)]
        if direction > 0:
            nxt = next((i for i in green_idx if i > cur), None)
            return row_key(rows[nxt]) if nxt is not None else (MERGE_ALL_KEY if merge_all_available else targets[0])
        prev = next((i for i in reversed(green_idx) if i < cur), None)
        return row_key(rows[prev]) if prev is not None else targets[-1]
    all_targets = [row_key(r) for r in rows] + ([MERGE_ALL_KEY] if merge_all_available else [])
    if not all_targets:
        return None
    if selected_key in all_targets:
        return all_targets[(all_targets.index(selected_key) + direction) % len(all_targets)]
    return all_targets[0 if direction > 0 else -1]

def format_confirm_prompt(pending: PendingMerge) -> str:
    b, base = CTRL_RE.sub(" ", pending.branch), CTRL_RE.sub(" ", pending.base_ref) or "main"
    b, base = (b if len(b) <= 22 else b[:21] + "~"), (base if len(base) <= 15 else base[:14] + "~")
    kind = "CONFIRM STACKED MERGE" if (pending.base_ref and pending.base_ref != "main") else "CONFIRM MERGE"
    return f"{kind} #{pending.pr_number} ({b} -> {base} @ {pending.head_oid[:7]})? [y] Merge  [n/Esc] Cancel"

def format_confirm_all_prompt(items: tuple[PendingMerge, ...], max_width: int = 112) -> str:
    prefix, suffix = f"CONFIRM MERGE ALL ({len(items)}): ", "  [y] Run  [n/Esc] Cancel"
    budget = max(max_width - len(prefix) - len(suffix), 0)
    full = " -> ".join(f"#{it.pr_number}" for it in items)
    if len(full) <= budget:
        return f"{prefix}{full}{suffix}"
    compact = "->".join(f"#{it.pr_number}" for it in items)
    if len(compact) <= budget:
        return f"{prefix}{compact}{suffix}"
    if len(items) >= 2:
        tail = f"->..->#{items[-1].pr_number}"
        parts: list[str] = []
        for it in items[:-1]:
            cand = "->".join(parts + [f"#{it.pr_number}"])
            if len(cand) + len(tail) <= budget:
                parts.append(f"#{it.pr_number}")
            else:
                break
        if parts:
            return f"{prefix}{'->'.join(parts)}{tail}{suffix}"
    trimmed = compact[: max(budget - 1, 0)] + "~" if budget > 1 else compact[:budget]
    return f"{prefix}{trimmed}{suffix}"

def format_confirm_gc_prompt(pending: PendingGc) -> str:
    scope = "agent.sh gc (sbx + local)" if pending.sbx_enabled else "agent.sh gc (local)"
    return f"CONFIRM GC: run {scope}? [y] Run  [n/Esc] Cancel"

def _gc_block_reason(offline: bool, gc_active: bool, merge_all_active: bool, merging_prs: set[int], *, prefix: str) -> str | None:
    if offline:
        return f"{prefix}: offline mode"
    if gc_active:
        return "GC already running"
    if merge_all_active or merging_prs:
        return f"{prefix}: merge in progress"
    return None

def handle_key_event(
    key: str, rows: list[AgentRow], selected_key: tuple[str, int | None] | None,
    pending: PendingAction | None, merging_prs: set[int], merged_prs: set[int], *,
    offline: bool = False, merge_all_active: bool = False, default_branch: str = "main",
    gc_active: bool = False, sbx_enabled: bool = False,
) -> tuple[tuple[str, int | None] | None, PendingAction | None, str | None, tuple[str, Any] | None]:
    if isinstance(pending, PendingGc):
        if key not in ("y", "Y"):
            return selected_key, None, "GC cancelled", None
        if reason := _gc_block_reason(offline, gc_active, merge_all_active, merging_prs, prefix="GC aborted"):
            return selected_key, None, reason, None
        return selected_key, None, "Running agent.sh gc...", ("gc", pending)
    if isinstance(pending, PendingMerge):
        if key not in ("y", "Y"):
            return selected_key, None, "Merge cancelled", None
        if gc_active:
            return selected_key, None, f"Merge #{pending.pr_number} aborted: GC is running", None
        match = next((r for r in rows if r.pr_number == pending.pr_number and r.branch == pending.branch), None)
        if match is not None and can_merge_row(match, merging_prs, merged_prs) and match.head_oid == pending.head_oid and match.base_ref == pending.base_ref:
            return selected_key, None, f"Merging PR #{pending.pr_number} ({pending.branch})...", ("merge", pending)
        return selected_key, None, f"Merge #{pending.pr_number} aborted: PR state, base, or HEAD changed", None
    if isinstance(pending, PendingMergeAll):
        if key not in ("y", "Y"):
            return selected_key, None, "Merge All cancelled", None
        if merge_all_active:
            return selected_key, None, "Merge All already running", None
        if gc_active:
            return selected_key, None, "Merge All aborted: GC is running", None
        cur_plan = plan_merge_order(rows, merging_prs, merged_prs, default_branch)
        cur_by_pr = {r.pr_number: r for r in cur_plan}
        valid = bool(pending.items) and all(
            (r := cur_by_pr.get(it.pr_number)) is not None and r.branch == it.branch and r.head_oid == it.head_oid and r.base_ref == it.base_ref
            for it in pending.items
        )
        if valid:
            return selected_key, None, f"Merge All starting ({len(pending.items)} PRs)...", ("merge_all", pending)
        return selected_key, None, "Merge All aborted: PR state, base, or HEAD changed", None
    if key in ("x", "X", "ESC") and merge_all_active:
        return selected_key, None, "Stopping Merge All after current PR...", ("stop_merge_all", None)
    if key in ("q", "Q", "CTRL_C"):
        return selected_key, None, None, ("quit", None)
    if key in ("r", "R"):
        return selected_key, None, "Refreshing...", ("refresh", None)
    if key in ("t", "T") and not offline:
        return selected_key, None, None, ("toggle_sbx", None)
    if key in ("g", "G"):
        if reason := _gc_block_reason(offline, gc_active, merge_all_active, merging_prs, prefix="GC unavailable"):
            return selected_key, None, reason, None
        return selected_key, PendingGc(sbx_enabled=sbx_enabled), "", None
    plan = plan_merge_order(rows, merging_prs, merged_prs, default_branch)
    merge_all_avail = bool(plan) and not merge_all_active
    if key in ("a", "A") or (key in ("ENTER", " ", "m", "M") and selected_key == MERGE_ALL_KEY):
        if gc_active:
            return selected_key, None, "GC is running — wait before merging", None
        if merge_all_active:
            return MERGE_ALL_KEY, None, "Merge All already running", None
        if not plan:
            return selected_key, None, "No merge-ready PRs for Merge All", None
        items = tuple(PendingMerge(r.pr_number, r.branch, r.base_ref, r.head_oid) for r in plan if is_int_not_bool(r.pr_number))
        return MERGE_ALL_KEY, PendingMergeAll(items), "", None
    if nav := NAV_KEYS.get(key):
        return move_selection(rows, selected_key, direction=nav[0], merge_only=nav[1], merging_prs=merging_prs, merged_prs=merged_prs, merge_all_available=merge_all_avail), None, "", None
    if key not in ("ENTER", " ", "m", "M"):
        return selected_key, None, None, None
    if gc_active:
        return selected_key, None, "GC is running — wait before merging", None
    if merge_all_active:
        return selected_key, None, "Merge All is running — wait or press x/Esc to stop", None
    if (idx := resolve_selected_index(rows, selected_key)) is None:
        return selected_key, None, "No merge-ready PR selected (press Tab)", None
    row, pn = rows[idx], rows[idx].pr_number
    if can_merge_row(row, merging_prs, merged_prs) and is_int_not_bool(pn):
        return selected_key, PendingMerge(pn, row.branch, row.base_ref, row.head_oid), "", None
    reason = (
        f"PR #{pn} is already merging" if (is_int_not_bool(pn) and pn in merging_prs) else
        f"PR #{pn} already merged" if (is_int_not_bool(pn) and (pn in merged_prs or row.merge_green == "DONE")) else
        f"PR #{pn} is closed (not merged)" if (is_int_not_bool(pn) and row.merge_green == "CLSD") else
        (f"Cannot merge #{pn}: not MERGE GREEN" if row.merge_green != "YES" else f"Cannot merge #{pn}: invalid head SHA") if is_int_not_bool(pn) else
        f"Cannot merge {row.name}: no open PR"
    )
    return selected_key, None, reason, None

def read_key(fd: int) -> str:
    raw = os.read(fd, 1)
    if not raw:
        return ""
    if raw == b"\x1b":
        if not select.select([fd], [], [], 0.03)[0]:
            return "ESC"
        if os.read(fd, 1) == b"[" and select.select([fd], [], [], 0.03)[0]:
            b3 = os.read(fd, 1)
            if b3 in (b"A", b"B", b"Z"):
                return {b"A": "UP", b"B": "DOWN", b"Z": "SHIFT_TAB"}[b3]
            while b3 and not (0x40 <= b3[0] <= 0x7E) and select.select([fd], [], [], 0.01)[0]:
                b3 = os.read(fd, 1)
        return "ESC"
    if raw in (b"\t", b"\r", b"\n", b"\x03"):
        return {b"\t": "TAB", b"\r": "ENTER", b"\n": "ENTER", b"\x03": "CTRL_C"}[raw]
    ch = raw.decode("utf-8", errors="ignore")
    return ch if ch else "OTHER"

def evaluate_pr_merge_green(
    pr: dict[str, Any] | None, *, has_worktree: bool, dirty: int, head_sha: str, gh_status: str
) -> tuple[str, str, str]:
    """Return (merge_green, ci_summary, reason)."""
    if gh_status in ("offline", "pending", "error"):
        return {"offline": ("OFF", "", "offline"), "pending": ("...", "", "loading gh"), "error": ("ERR", "", "gh error")}[gh_status]
    if not pr or pr.get("isDraft") or (pr.get("state") is not None and str(pr.get("state")).upper() != "OPEN"):
        return "NO", "", ("" if not pr else ("DRAFT" if pr.get("isDraft") else str(pr.get("state")).upper()))
    rollup, passed, failed, pending, has_required = pr.get("statusCheckRollup"), 0, 0, 0, False
    if not isinstance(rollup, list) or not rollup:
        ci_summary, pending = "CI 0/0", 1
    else:
        for item in rollup:
            if not isinstance(item, dict):
                failed += 1
            elif "status" in item or item.get("__typename") == "CheckRun":
                st, concl = str(item.get("status") or "").upper(), str(item.get("conclusion") or "").upper()
                pending, passed, failed = pending + (st != "COMPLETED"), passed + (st == "COMPLETED" and concl in GREEN_CONCLUSIONS), failed + (st == "COMPLETED" and concl not in GREEN_CONCLUSIONS)
                has_required = has_required or (st == "COMPLETED" and concl == "SUCCESS" and str(item.get("name") or "") == REQUIRED_CHECK_NAME)
            elif "state" in item or item.get("__typename") == "StatusContext":
                st = str(item.get("state") or "").upper()
                passed, pending, failed = passed + (st == "SUCCESS"), pending + (st in ("PENDING", "EXPECTED")), failed + (st not in ("SUCCESS", "PENDING", "EXPECTED"))
            else:
                failed += 1
        ci_summary = f"CI {passed}/{len(rollup)}"
    mergeable = str(pr.get("mergeable") or "").upper()
    synced = (not has_worktree) or (dirty == 0 and bool(head_sha) and head_sha == str(pr.get("headRefOid") or ""))
    fail_reason = next((r for cond, r in ((not synced, "unpushed"), (mergeable == "CONFLICTING", "CONFLICT"), (failed > 0, f"{ci_summary} FAIL"), (pending > 0, f"{ci_summary} run"), (not has_required, "no self-check"), (mergeable != "MERGEABLE", mergeable.lower() or "checking")) if cond), None)
    return ("NO", ci_summary, fail_reason) if fail_reason is not None else (("YES", ci_summary, ci_summary) if passed == len(rollup) else ("NO", ci_summary, ci_summary))

def inspect_worktree(
    wt_path: pathlib.Path, prs_by_branch: dict[str, dict[str, Any]], tmux_sessions: set[str] | None,
    gh_status: str, now_ts: float, base_sha: str | None = None,
    merged_by_branch_oid: dict[tuple[str, str], tuple[int, str, str]] | None = None,
    closed_by_branch_oid: dict[tuple[str, str], tuple[int, str, str]] | None = None,
) -> AgentRow | None:
    if wt_path.is_symlink() or not wt_path.is_dir():
        return None
    rc_st, st_out, _ = run_cmd(["git", "-C", str(wt_path), "status", "--porcelain=v2", "--branch"])
    if rc_st != 0:
        return None
    head_sha, branch, dirty = "", "(detached)", 0
    for ln in st_out.splitlines():
        if ln.startswith("# branch.oid "):
            head_sha = "" if (oid := ln[13:].strip()) == "(initial)" else oid
        elif ln.startswith("# branch.head "):
            branch = ln[14:].strip() or "(detached)"
        elif ln and not ln.startswith("# "):
            dirty += 1
    rc_rp, rp_out, _ = run_cmd(["git", "-C", str(wt_path), "rev-parse", "--show-toplevel"] + (["HEAD^{tree}"] if head_sha else []))
    rp_lines = [ln.strip() for ln in rp_out.splitlines() if ln.strip()]
    if rc_rp != 0 or not rp_lines or pathlib.Path(rp_lines[0]).resolve() != wt_path.resolve():
        return None
    head_tree = rp_lines[1] if (head_sha and len(rp_lines) >= 2) else ""
    commits_ahead = 0
    if head_sha and (not base_sha or head_sha != base_sha):
        rc_cnt, cnt_out, _ = run_cmd(["git", "-C", str(wt_path), "rev-list", "--count", f"{base_sha}..HEAD" if base_sha else "HEAD"])
        commits_ahead = int(cnt_out.strip()) if (rc_cnt == 0 and cnt_out.strip().isdigit()) else 0

    name, pr = wt_path.name, prs_by_branch.get(branch)
    tmux_live = None if tmux_sessions is None else (f"judge-{name}" in tmux_sessions)
    dev_dir = safe_dir(wt_path, ".judge-dev")
    review_root, latest_path = (safe_dir(dev_dir, "review"), dev_dir / "check-latest.json") if dev_dir else (None, None)
    check_latest = read_json_safe(latest_path) if latest_path else None
    round_count, max_round, prior_review = 0, 0, False
    for ch in sorted(review_root.iterdir(), key=lambda p: p.name) if review_root else ():
        if ch.is_symlink() or not ch.is_dir() or not HEX40_RE.match(ch.name) or not any(not (p := ch / f).is_symlink() and p.exists() and p.is_file() for f in ("review.json", "verdict.json", "verdict.md", "diff.patch")):
            continue
        round_count, prior_review = round_count + 1, prior_review or (ch.name != head_tree)
        for fname, schema in (("verdict.json", "bouncer-judge.verdict.v1"), ("review.json", "bouncer-judge.review.v1")):
            m = read_json_safe(ch / fname)
            if m and m.get("schema") == schema and m.get("tree") == ch.name and is_int_not_bool(m.get("round")) and m["round"] > 0:
                max_round = max(max_round, m["round"])
    cycles = max(round_count, max_round)
    cur_dir = safe_dir(review_root, head_tree) if (review_root and HEX40_RE.match(head_tree)) else None

    pr_num = raw_num if (pr and is_int_not_bool(raw_num := pr.get("number"))) else None
    valid_clean_head = pr_num is None and dirty == 0 and bool(head_sha) and bool(HEX40_RE.match(head_sha))
    m_entry = merged_by_branch_oid.get((branch, head_sha)) if (valid_clean_head and merged_by_branch_oid) else None
    is_merged_wt = m_entry is not None and is_int_not_bool(m_entry[0]) and m_entry[0] > 0
    c_entry = closed_by_branch_oid.get((branch, head_sha)) if (valid_clean_head and not is_merged_wt and closed_by_branch_oid) else None
    is_closed_wt = c_entry is not None and is_int_not_bool(c_entry[0]) and c_entry[0] > 0
    has_branch_commits = commits_ahead > 0 or is_merged_wt

    check_state = "[*]" if (latest_path and is_check_running(check_latest, latest_path, now_ts)) else "[ ]"
    if check_state == "[ ]" and dirty == 0 and has_branch_commits and cur_dir:
        cpath = cur_dir / "check.json"
        if cpath.is_symlink() or cpath.exists():
            cj = read_json_safe(cpath)
            if cj and cj.get("schema") == "bouncer-judge.check.v1" and cj.get("tree") == head_tree and cj.get("dirty") is False and cj.get("run_tests") is True:
                st, ec = str(cj.get("status") or "").upper(), cj.get("exit_code")
                check_state = "[x]" if (st == "PASS" and is_int_not_bool(ec) and ec == 0) else ("[!]" if st == "FAIL" else ("[*]" if (st == "RUNNING" and is_check_running(cj, cpath, now_ts)) else "[ ]"))
        elif parse_legacy_check_pass(cur_dir):
            check_state = "[x]"
    elif check_state == "[ ]" and dirty > 0 and check_latest and check_latest.get("schema") == "bouncer-judge.check.v1" and check_latest.get("status") == "FAIL" and (not head_tree or check_latest.get("tree") == head_tree):
        check_state = "[!]"

    verdict, review_active = None, False
    if dirty == 0 and has_branch_commits and cur_dir:
        verdict, _ = parse_verdict_from_dir(cur_dir, head_tree)
        if verdict is None:
            rj, diff_p = read_json_safe(cur_dir / "review.json"), cur_dir / "diff.patch"
            review_active = bool((rj and rj.get("schema") == "bouncer-judge.review.v1" and rj.get("tree") == head_tree and str(rj.get("state") or "").upper() == "REVIEWING") or (check_state == "[x]" and not diff_p.is_symlink() and diff_p.exists() and diff_p.is_file()))
    review_state = "[x]" if verdict == "MERGE" else ("[!]" if verdict in VALID_VERDICTS else ("[*]" if review_active else "[ ]"))
    passed_state = "[x]" if (check_state == "[x]" and review_state == "[x]") else ("[!]" if review_state == "[!]" else "[ ]")
    code_state = "[x]" if is_merged_wt else (
        "[!]" if (review_state == "[!]" or (cycles > 0 and dirty > 0) or (prior_review and check_state != "[x]")) else
        ("[*]" if (dirty > 0 or (commits_ahead == 0 and tmux_live is True)) else ("[x]" if (commits_ahead > 0 and dirty == 0) else "[ ]"))
    )
    raw_pr_oid = str(pr.get("headRefOid") or "") if pr_num is not None else ""
    pr_state = "[ ]" if pr_num is None else ("[x]" if (dirty == 0 and head_sha and head_sha == raw_pr_oid) else "[!]")
    merge_green, ci_summary, merge_reason = evaluate_pr_merge_green(pr if pr_num is not None else None, has_worktree=True, dirty=dirty, head_sha=head_sha, gh_status=gh_status)
    detail = ci_summary if merge_green == "YES" else merge_reason
    issue_str = extract_issue(name, branch, pr)
    now_text = next(txt for cond, txt in (
        (pr_num is not None, f"PR #{pr_num} ({detail})" if detail else f"PR #{pr_num}"), (passed_state == "[x]", "Ready to open PR"),
        (review_state == "[*]", f"Reviewing (R{max(cycles, 1)})"), (review_state == "[!]", f"{verdict}"),
        (check_state == "[*]", "Running just check"), (check_state == "[!]", "just check FAILED"),
        (check_state == "[x]", "Checked, need review"), (code_state == "[!]", f"Fixing R{cycles} ({dirty} chg)" if dirty else f"Fixing R{cycles} (unck)"),
        (dirty > 0, f"Coding ({dirty} file{'s' if dirty != 1 else ''})"), (commits_ahead > 0, f"Committed ({commits_ahead}c, unck)"),
        (tmux_live is True, "Exploring / starting"), (True, "Idle (no tmux)"),
    ) if cond)
    base_ref = str(pr.get("baseRefName") or "") if pr is not None and pr_num is not None else ""
    if is_merged_wt and m_entry is not None:
        m_num, m_base, m_issue = m_entry
        pr_state, pr_num, merge_green, raw_pr_oid = "[x]", m_num, "DONE", head_sha
        base_ref = m_base if isinstance(m_base, str) else ""
        now_text, issue_str = f"MERGED #{m_num} (rm wt)", (issue_str or (m_issue if isinstance(m_issue, str) else ""))
    elif is_closed_wt and c_entry is not None:
        c_num, c_base, c_issue = c_entry
        pr_state, pr_num, merge_green, raw_pr_oid = "[!]", c_num, "CLSD", head_sha
        base_ref = c_base if isinstance(c_base, str) else ""
        now_text, issue_str = f"CLOSED #{c_num} (rm wt)", (issue_str or (c_issue if isinstance(c_issue, str) else ""))
    return AgentRow(
        name, branch, issue_str, True, code_state, check_state, review_state, passed_state, pr_state,
        cycles, merge_green, now_text, pr_num, tmux_live, dirty, commits_ahead, verdict,
        base_ref, raw_pr_oid if HEX40_RE.match(raw_pr_oid) else "",
    )

def classify_closed_pr(pr: dict[str, Any]) -> str | None:
    if not isinstance(pr, dict):
        return None
    st = str(pr.get("state") or "").upper()
    if st == "OPEN":
        return None
    if st == "MERGED" or (isinstance(merged_at := pr.get("mergedAt"), str) and bool(merged_at.strip())):
        return "MERGED"
    if st == "CLOSED":
        return "CLOSED"
    return None

def fetch_open_prs(repo_root: pathlib.Path) -> tuple[str, list[dict[str, Any]], str]:
    fields = "number,title,headRefName,headRefOid,baseRefName,isDraft,mergeable,author,statusCheckRollup,url"
    rc, out, err = run_cmd(["gh", "pr", "list", "--state", "open", "--limit", "100", "--json", fields], cwd=repo_root, timeout=15.0)
    if rc != 0:
        return "error", [], extract_gh_error(out, err, rc)
    with suppress(json.JSONDecodeError):
        if isinstance(data := json.loads(out), list):
            return "ok", [i for i in data if isinstance(i, dict)], ""
    return "error", [], "invalid gh JSON"

def fetch_closed_prs(repo_root: pathlib.Path) -> tuple[str, list[dict[str, Any]], str]:
    fields = "number,title,state,headRefName,headRefOid,baseRefName,mergedAt,author"
    rc, out, err = run_cmd(["gh", "pr", "list", "--state", "closed", "--limit", "100", "--json", fields], cwd=repo_root, timeout=15.0)
    if rc != 0:
        return "error", [], extract_gh_error(out, err, rc)
    with suppress(json.JSONDecodeError):
        if isinstance(data := json.loads(out), list):
            return "ok", [i for i in data if isinstance(i, dict)], ""
    return "error", [], "invalid gh JSON"

def fetch_all_prs(repo_root: pathlib.Path) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]] | None, str]:
    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_open = pool.submit(fetch_open_prs, repo_root)
        fut_closed = pool.submit(fetch_closed_prs, repo_root)
        open_st, open_prs, open_err = fut_open.result()
        try:
            closed_st, closed_prs, _ = fut_closed.result()
        except Exception:
            closed_st, closed_prs = "error", []
    if open_st != "ok":
        return open_st, [], None, open_err
    return "ok", open_prs, (closed_prs if closed_st == "ok" else None), ""

def fetch_single_pr(repo_root: pathlib.Path, pr_number: int) -> tuple[str, dict[str, Any] | None, str]:
    if not is_int_not_bool(pr_number) or pr_number <= 0:
        return "error", None, "invalid PR number"
    fields = "number,state,isDraft,mergeable,headRefName,headRefOid,baseRefName,mergedAt,statusCheckRollup"
    rc, out, err = run_cmd(["gh", "pr", "view", str(pr_number), "--json", fields], cwd=repo_root, timeout=15.0)
    if rc != 0:
        return "error", None, extract_gh_error(out, err, rc)
    with suppress(json.JSONDecodeError):
        if isinstance(data := json.loads(out), dict):
            return "ok", data, ""
    return "error", None, "invalid gh JSON"

def check_local_branch_sync(repo_root: pathlib.Path, branch: str) -> tuple[bool, int, str]:
    """Return (has_worktree, dirty, head_sha) if a local worktree under .claude/worktrees is on branch."""
    if not (wt_root := safe_dir(repo_root, ".claude", "worktrees")):
        return False, 0, ""
    for ch in sorted(wt_root.iterdir(), key=lambda p: p.name):
        if ch.is_symlink() or not ch.is_dir() or (ch / ".git").is_symlink() or not (ch / ".git").exists():
            continue
        rc, st_out, _ = run_cmd(["git", "-C", str(ch), "status", "--porcelain=v2", "--branch"], timeout=5.0)
        if rc != 0:
            continue
        head_sha, wt_branch, dirty = "", "", 0
        for ln in st_out.splitlines():
            if ln.startswith("# branch.oid "):
                head_sha = "" if (oid := ln[13:].strip()) == "(initial)" else oid
            elif ln.startswith("# branch.head "):
                wt_branch = ln[14:].strip()
            elif ln and not ln.startswith("# "):
                dirty += 1
        if wt_branch == branch:
            return True, dirty, head_sha
    return False, 0, ""

def fetch_tmux_sessions(sandbox: str) -> tuple[str, set[str] | None, str]:
    rc, out, err = run_cmd(["sbx", "exec", sandbox, "--", "tmux", "list-sessions", "-F", "#{session_name}"], timeout=6.0)
    return ("ok", {ln.strip() for ln in out.splitlines() if ln.strip()}, "") if rc == 0 else (("ok", set(), "") if "no server running" in err.lower() else ("unavailable", None, err.strip().splitlines()[0] if err.strip() else f"exit {rc}"))

def detect_orphan_worktrees(repo_root: pathlib.Path) -> list[str]:
    """Return linked worktree paths outside .claude/worktrees/ (excluding the main checkout)."""
    rc, out, _ = run_cmd(["git", "-C", str(repo_root), "worktree", "list", "--porcelain"], timeout=5.0)
    if rc != 0:
        return []
    main_res = repo_root.resolve()
    wt_dir_res = main_res / ".claude" / "worktrees"
    orphans: list[str] = []
    for ln in out.splitlines():
        if not ln.startswith("worktree ") or not (raw := ln[9:].rstrip("\r\n")):
            continue
        p_res = pathlib.Path(raw).resolve()
        if p_res != main_res and not (p_res != wt_dir_res and p_res.is_relative_to(wt_dir_res)):
            orphans.append(raw)
    return orphans

def _first_err_line(out: str, err: str, rc: int) -> str:
    for stream in (err, out):
        for ln in stream.splitlines():
            if clean := CTRL_RE.sub(" ", ln).strip():
                return clean
    return f"exit {rc}"

def _remove_clean_worktree(repo_root: pathlib.Path, branch: str, sbx_enabled: bool, sbx_sandbox: str) -> tuple[str, str]:
    """Check and remove .claude/worktrees/<branch> if clean & pushed. Returns (status, msg): 'none'|'removed'|'warn'."""
    if "/" in branch or "\\" in branch or branch in (".", "..") or not (wt_root := safe_dir(repo_root, ".claude", "worktrees")):
        return "none", ""
    cand = wt_root / branch
    if cand.is_symlink():
        return "warn", f"kept {branch} (symlink)"
    if not cand.exists() or not cand.is_dir():
        return "none", ""
    rc_cm, cm_out, _ = run_cmd(["git", "-C", str(repo_root), "rev-parse", "--path-format=absolute", "--git-common-dir"], timeout=5.0)
    rc_rp, rp_out, _ = run_cmd(["git", "-C", str(cand), "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir", "--git-dir"], timeout=5.0)
    rp_lines = [ln.strip() for ln in rp_out.splitlines() if ln.strip()]
    if not (rc_cm == 0 and cm_out.strip() and rc_rp == 0 and len(rp_lines) >= 3
            and pathlib.Path(rp_lines[0]).resolve() == cand.resolve()
            and pathlib.Path(rp_lines[1]).resolve() == pathlib.Path(cm_out.strip()).resolve()
            and pathlib.Path(rp_lines[2]).resolve() != pathlib.Path(cm_out.strip()).resolve()):
        return "warn", f"kept {branch} (not a worktree)"
    rc_st, st_out, err_st = run_cmd(["git", "-C", str(cand), "status", "--porcelain=v2", "--branch"], timeout=5.0)
    if rc_st != 0:
        return "warn", f"kept {branch} ({_first_err_line(st_out, err_st, rc_st)[:32]})"
    wt_branch, dirty = "", 0
    for ln in st_out.splitlines():
        if ln.startswith("# branch.head "):
            wt_branch = ln[14:].strip()
        elif ln and not ln.startswith("# "):
            dirty += 1
    if wt_branch != branch:
        return "warn", f"kept {branch} (on {CTRL_RE.sub(' ', wt_branch) or 'detached'})"
    if dirty > 0:
        return "warn", f"kept {branch} (dirty)"
    rc_up, up_out, _ = run_cmd(["git", "-C", str(cand), "rev-list", "--count", "HEAD", "--not", "--remotes"], timeout=5.0)
    if rc_up != 0 or not up_out.strip().isdigit() or int(up_out.strip()) > 0:
        return "warn", f"kept {branch} (unpushed)"
    agent_sh = repo_root / "scripts" / "agent.sh"
    use_agent = not agent_sh.is_symlink() and agent_sh.is_file() and bool(AGENT_NAME_RE.match(branch))
    if sbx_enabled:
        if not sbx_sandbox or sbx_sandbox.startswith("-"):
            return "warn", f"rm {branch}: invalid sandbox"
        if use_agent:
            rc_rm, out_rm, err_rm = run_cmd(["sbx", "exec", sbx_sandbox, "--", "sh", "-c", 'cd "$1" && scripts/agent.sh rm "$2"', "_", str(repo_root), branch], cwd=repo_root, timeout=30.0)
        else:
            run_cmd(["sbx", "exec", sbx_sandbox, "--", "tmux", "kill-session", "-t", f"=judge-{branch}"], timeout=6.0)
            rc_rm, out_rm, err_rm = run_cmd(["git", "-C", str(repo_root), "worktree", "remove", str(cand)], timeout=20.0)
    elif use_agent:
        rc_rm, out_rm, err_rm = run_cmd([str(agent_sh), "rm", branch], cwd=repo_root, timeout=30.0)
    else:
        rc_rm, out_rm, err_rm = run_cmd(["git", "-C", str(repo_root), "worktree", "remove", str(cand)], timeout=20.0)
    return ("removed", "rm wt") if rc_rm == 0 else ("warn", f"rm {branch}: {_first_err_line(out_rm, err_rm, rc_rm)[:36]}")

def cleanup_after_merge(
    repo_root: pathlib.Path, branch: str, *, default_branch: str = "main",
    sbx_enabled: bool = False, sbx_sandbox: str = "shell-bouncer-judge",
) -> tuple[bool, str]:
    """Safely fetch, remove clean/pushed .claude/worktrees/<branch>, delete merged branch, and ff clean main."""
    if not branch or branch == default_branch or branch.startswith("-") or not default_branch or default_branch.startswith("-"):
        return False, "invalid branch name"
    git_r = lambda *a, t=5.0: run_cmd(["git", "-C", str(repo_root), *a], timeout=t)  # noqa: E731
    warnings, actions = [], []
    rc_f, out_f, err_f = git_r("fetch", "--prune", "--quiet", "origin", default_branch, t=20.0)
    if rc_f != 0:
        warnings.append(f"fetch: {_first_err_line(out_f, err_f, rc_f)[:40]}")
    wt_st, wt_msg = _remove_clean_worktree(repo_root, branch, sbx_enabled, sbx_sandbox)
    (actions if wt_st == "removed" else warnings).append(wt_msg) if wt_st != "none" else None
    origin_ref = f"refs/remotes/origin/{default_branch}"
    if git_r("rev-parse", "-q", "--verify", origin_ref)[0] == 0:
        branch_ref = f"refs/heads/{branch}"
        if wt_st != "warn" and git_r("rev-parse", "-q", "--verify", branch_ref)[0] == 0 and git_r("merge-base", "--is-ancestor", branch_ref, origin_ref)[0] == 0:
            rc_d, out_d, err_d = git_r("branch", "-D", "--", branch, t=10.0)
            actions.append("del br") if rc_d == 0 else warnings.append(f"del {branch}: {_first_err_line(out_d, err_d, rc_d)[:32]}")
        rc_h, head_out, _ = git_r("symbolic-ref", "-q", "--short", "HEAD")
        rc_ms, ms_out, _ = git_r("status", "--porcelain")
        if rc_h == 0 and head_out.strip() == default_branch and rc_ms == 0 and not ms_out.strip():
            rc_ff, out_ff, err_ff = git_r("merge", "--ff-only", "--quiet", origin_ref, t=15.0)
            actions.append(f"ff {default_branch}") if rc_ff == 0 else warnings.append(f"ff {default_branch}: {_first_err_line(out_ff, err_ff, rc_ff)[:32]}")
    return (False, "; ".join(warnings)) if warnings else (True, ", ".join(actions))

def run_agent_gc(
    repo_root: pathlib.Path, *, sbx_enabled: bool = False, sbx_sandbox: str = "shell-bouncer-judge",
) -> tuple[bool, str]:
    """Run scripts/agent.sh gc via sbx when enabled, else locally; fail softly if gc is unavailable."""
    agent_sh = repo_root / "scripts" / "agent.sh"
    if agent_sh.is_symlink() or not agent_sh.is_file():
        return False, "scripts/agent.sh not found"
    if sbx_enabled:
        if not sbx_sandbox or sbx_sandbox.startswith("-"):
            return False, "invalid sandbox name"
        cmd = ["sbx", "exec", sbx_sandbox, "--", "sh", "-c", 'cd "$1" && scripts/agent.sh gc', "_", str(repo_root)]
    else:
        cmd = [str(agent_sh), "gc"]
    rc, out, err = run_cmd(cmd, cwd=repo_root, timeout=60.0)
    clean_err = CTRL_RE.sub(" ", err or "").strip()
    if rc == 64 and "usage:" in clean_err.lower() and "gc" not in clean_err.lower():
        return False, "scripts/agent.sh gc not available yet (pending #143)"
    if rc != 0:
        return False, _first_err_line(out, err, rc)
    lines = [clean for ln in out.splitlines() if (clean := CTRL_RE.sub(" ", ln).strip())]
    return True, (lines[-1] if lines else "clean")

def _record_branch_oid(
    mapping: dict[tuple[str, str], tuple[int, str, str]], branch: str, oid: str, pr_num: Any, base_ref: str, issue: str
) -> None:
    if not is_int_not_bool(pr_num) or pr_num <= 0 or not isinstance(branch, str) or not branch or not isinstance(oid, str) or not HEX40_RE.match(oid):
        return
    key = (branch, oid)
    prev = mapping.get(key)
    if prev is None or pr_num > prev[0]:
        mapping[key] = (pr_num, base_ref, issue)
    elif pr_num == prev[0]:
        mapping[key] = (pr_num, base_ref or prev[1], issue or prev[2])

def collect_rows(
    repo_root: pathlib.Path, prs: list[dict[str, Any]], gh_status: str, tmux_sessions: set[str] | None,
    now_ts: float | None = None, session_merged: dict[int, tuple[str, str, str]] | None = None,
    closed_prs: list[dict[str, Any]] | None = None, session_closed: dict[int, tuple[str, str, str]] | None = None,
) -> list[AgentRow]:
    now_ts, valid_prs = (time.time() if now_ts is None else now_ts), [p for p in prs if isinstance(p, dict)]
    prs_by_branch = {b: p for p in reversed(valid_prs) if isinstance(b := p.get("headRefName"), str)}
    merged_by_branch_oid: dict[tuple[str, str], tuple[int, str, str]] = {}
    closed_by_branch_oid: dict[tuple[str, str], tuple[int, str, str]] = {}
    for m_n, (m_b, m_oid, m_iss) in sorted((session_merged or {}).items()):
        _record_branch_oid(merged_by_branch_oid, m_b, m_oid, m_n, "", m_iss if isinstance(m_iss, str) else "")
    for c_n, (c_b, c_oid, c_iss) in sorted((session_closed or {}).items()):
        _record_branch_oid(closed_by_branch_oid, c_b, c_oid, c_n, "", c_iss if isinstance(c_iss, str) else "")
    if gh_status == "ok":
        for cpr in closed_prs or ():
            if not isinstance(cpr, dict) or (cls := classify_closed_pr(cpr)) is None:
                continue
            c_br, c_oid, c_base = str(cpr.get("headRefName") or ""), str(cpr.get("headRefOid") or ""), str(cpr.get("baseRefName") or "")
            target_map = merged_by_branch_oid if cls == "MERGED" else closed_by_branch_oid
            _record_branch_oid(target_map, c_br, c_oid, cpr.get("number"), c_base, extract_issue(c_br, c_br, cpr))
    rows, seen = [], set()
    if wt_root := safe_dir(repo_root, ".claude", "worktrees"):
        children = sorted(wt_root.iterdir(), key=lambda p: p.name)
        base_sha = next((o.strip() for ref in ("origin/main", "main") for rc, o, _ in [run_cmd(["git", "-C", str(repo_root), "rev-parse", "-q", "--verify", ref], timeout=5.0)] if rc == 0 and HEX40_RE.match(o.strip())), None)
        inspect_one = lambda ch: inspect_worktree(ch, prs_by_branch, tmux_sessions, gh_status, now_ts, base_sha, merged_by_branch_oid, closed_by_branch_oid)  # noqa: E731
        with ThreadPoolExecutor(max_workers=min(8, max(len(children), 1))) as pool:
            inspected = list(pool.map(inspect_one, children)) if len(children) > 1 else [inspect_one(ch) for ch in children]
        rows = [row for row in inspected if row is not None]
        seen = {row.branch for row in rows}
    open_pr_nums = {p["number"] for p in valid_prs if is_int_not_bool(p.get("number"))}
    open_branches: set[str] = set()
    for pr in sorted(valid_prs, key=lambda p: p["number"] if is_int_not_bool(p.get("number")) else 0):
        author, pr_num, branch = pr.get("author"), pr.get("number"), str(pr.get("headRefName") or "")
        if (isinstance(author, dict) and author.get("is_bot") is True) or not branch or branch in seen or not is_int_not_bool(pr_num):
            continue
        mg, ci, reason = evaluate_pr_merge_green(pr, has_worktree=False, dirty=0, head_sha="", gh_status=gh_status)
        detail, raw_oid = (ci if mg == "YES" else reason), str(pr.get("headRefOid") or "")
        rows.append(AgentRow(branch, branch, extract_issue(branch, branch, pr), False, " - ", " - ", " - ", " - ", "[x]", None, mg, f"PR #{pr_num} ({detail}, no wt)" if detail else f"PR #{pr_num} (no wt)", pr_num, base_ref=str(pr.get("baseRefName") or ""), head_oid=raw_oid if HEX40_RE.match(raw_oid) else ""))
        open_branches.add(branch)
    merged_pr_branches: set[str] = set()
    for m_num, (m_branch, m_oid, m_issue) in sorted((session_merged or {}).items()):
        if not is_int_not_bool(m_num) or m_num <= 0 or not isinstance(m_branch, str) or not m_branch or m_branch in seen or m_branch in open_branches or m_num in open_pr_nums:
            continue
        iss = m_issue if (isinstance(m_issue, str) and m_issue) else extract_issue(m_branch, m_branch, None)
        oid = m_oid if (isinstance(m_oid, str) and HEX40_RE.match(m_oid)) else ""
        rows.append(AgentRow(m_branch, m_branch, iss, False, " - ", " - ", " - ", " - ", "[x]", None, "DONE", f"MERGED #{m_num}", m_num, head_oid=oid))
        merged_pr_branches.add(m_branch)
    merged_nums = set((session_merged or {}).keys())
    for c_num, (c_branch, c_oid, c_issue) in sorted((session_closed or {}).items()):
        if (
            not is_int_not_bool(c_num) or c_num <= 0 or not isinstance(c_branch, str) or not c_branch
            or c_branch in seen or c_branch in open_branches or c_branch in merged_pr_branches
            or c_num in open_pr_nums or c_num in merged_nums
        ):
            continue
        iss = c_issue if (isinstance(c_issue, str) and c_issue) else extract_issue(c_branch, c_branch, None)
        oid = c_oid if (isinstance(c_oid, str) and HEX40_RE.match(c_oid)) else ""
        rows.append(AgentRow(c_branch, c_branch, iss, False, " - ", " - ", " - ", " - ", "[!]", None, "CLSD", f"CLOSED #{c_num}", c_num, head_oid=oid))
    return rows

def fit_text(text: str, width: int) -> str:
    clean = CTRL_RE.sub(" ", text)
    return clean.ljust(width) if len(clean) <= width else (clean[:width] if width <= 1 else clean[: width - 1] + "~")
def style_cycles(cycles: int | None, use_color: bool) -> str:
    col = lambda s, c: f"\x1b[{c}m{s}\x1b[0m" if (use_color and c) else s  # noqa: E731
    if cycles is None:
        return col("  -  ", "2")
    raw = "99+!" if cycles > 99 else (f"{cycles}/{REVIEW_ROUND_CAP}!" if cycles > REVIEW_ROUND_CAP else f"{cycles}/{REVIEW_ROUND_CAP}")
    return col(f"{raw:^5}", "31;1" if cycles > REVIEW_ROUND_CAP else ("33" if cycles == REVIEW_ROUND_CAP else ""))

def render_dashboard(
    rows: list[AgentRow], *, now_label: str, local_interval: float = 2.0, gh_interval: float = 15.0,
    gh_age: float | None = None, gh_status: str = "offline", gh_error: str = "", gh_fetching: bool = False,
    sbx_enabled: bool = False, sbx_status: str = "off", sbx_sandbox: str = "shell-bouncer-judge",
    tmux_sessions: set[str] | None = None, interactive: bool = False, use_color: bool = False,
    selected_key: tuple[str, int | None] | None = None, pending_merge: PendingAction | None = None,
    merging_prs: set[int] | None = None, merged_prs: set[int] | None = None, toast: str = "", spinner_idx: int = 0,
    merge_all_active: bool = False, merge_all_progress: str = "",
    gc_active: bool = False, orphan_worktrees: list[str] | None = None,
) -> str:
    inner, col = 114, (lambda s, c: f"\x1b[{c}m{s}\x1b[0m" if (use_color and c) else s)
    merging, merged = merging_prs or set(), merged_prs or set()
    orphans = list(orphan_worktrees or ())
    eq, dash = "+" + "=" * inner + "+", "+" + "-" * inner + "+"
    total = len(rows)
    pr_open = sum(r.pr_number is not None and r.merge_green not in ("DONE", "CLSD") for r in rows)
    merge_yes, merged_done = sum(r.merge_green == "YES" for r in rows), sum(r.merge_green == "DONE" for r in rows)
    active = sum(r.merge_green not in ("DONE", "CLSD") and any(t in ("[*]", "[!]") for t in (r.code, r.check, r.review)) for r in rows)
    tr_parts = [CTRL_RE.sub(" ", now_label), f"{pr_open}/{total} PR OPEN", f"{merge_yes}/{total} MERGE GREEN"]
    if merged_done:
        tr_parts.append(f"{merged_done} MERGED")
    if active:
        tr_parts.append(f"{active} ACTIVE")
    if orphans:
        tr_parts.append(f"[!] {len(orphans)} ORPHAN WT")
    tl, tr = "  BOUNCER-JUDGE WORKFLOW MONITOR", "  |  ".join(tr_parts) + "  "
    hdr = f"{tl}{' ' * (inner - len(tl) - len(tr))}{tr}" if inner - len(tl) - len(tr) >= 1 else fit_text(f"{tl}  {tr.strip()}", inner)
    keys, leg_l = ("[Tab] next [Enter/Spc] merge [a] all [g] gc [r] ref [q] quit" if interactive else "Mode: --once (deterministic)"), "  [x] done [*] active [!] fail [ ] pending"
    lines = [
        eq, f"|{hdr}|", eq,
        f"|{fit_text('  Pipeline:  CODE --> CHK --> REV --> PASS --> PR  |  CYC: review rounds (cap 2)  |  MERGE: YES/NO  |  ACTION', inner)}|",
        f"|{fit_text(leg_l + ' ' * max(inner - len(leg_l) - len(keys) - 2, 2) + keys, inner)}|", dash,
        f"|  {'AGENT':<23}  {'CODE':<8}{'CHK':<8}{'REV':<8}{'PASS':<8}{'PR':<5}{'CYC':^5}  {'MERGE':^5}  {'ACTION':^9}  {'NOW':<23}  |",
        f"|  {'-' * 23}  {'-----':<8}{'-----':<8}{'-----':<8}{'-----':<8}{'---':<5}{'-----'}  {'-----'}  {'---------'}  {'-' * 23}  |",
    ]
    if not rows:
        lines.append(f"|{fit_text('  (no agent worktrees under .claude/worktrees/ and no open non-bot PRs)', inner)}|")
    sel_idx = resolve_selected_index(rows, selected_key) if interactive else None
    for idx, r in enumerate(rows):
        is_sel, issue = (sel_idx == idx), CTRL_RE.sub(" ", r.issue)
        np = fit_text(r.name, 22 - len(issue)).rstrip() if (issue and len(issue) < 21) else ""
        label = f"{np}{' ' * max(23 - len(np) - len(issue), 1)}{issue}" if np else fit_text(f"{r.name} {issue}".strip(), 23)
        conn = lambda t: col(" --> ", "32") if t == "[x]" else col("     " if t == " - " else " ... ", "2")  # noqa: E731
        is_merged = r.merge_green == "DONE" or (is_int_not_bool(r.pr_number) and r.pr_number in merged)
        is_closed = not is_merged and r.merge_green == "CLSD"
        mcode = "32;1" if r.merge_green in ("YES", "DONE") else ("31;1" if (r.merge_green == "ERR" or (r.merge_green == "NO" and r.pr_number is not None and not is_merged)) else "2")
        valid_pr = r.merge_green == "YES" and is_int_not_bool(r.pr_number) and r.pr_number > 0 and bool(HEX40_RE.match(r.head_oid))
        action_s = col("[MERGED ]", "32;1") if is_merged else (col("[CLOSED ]", "2") if is_closed else (col("[MERGING]", "33;1") if (valid_pr and r.pr_number in merging) else (col("[ MERGE ]", "30;42;1" if is_sel else "32;1") if valid_pr else col("[  ---  ]", "2"))))
        stages = "".join(f"{col(t, TOKEN_COLORS.get(t, ''))}{conn(t)}" for t in (r.code, r.check, r.review, r.passed))
        lines.append(f"|{col('> ', '36;1') if is_sel else '  '}{label}  {stages}{col(r.pr, TOKEN_COLORS.get(r.pr, ''))}  {style_cycles(r.cycles, use_color)}  {col(f'{r.merge_green:^5}', mcode)}  {action_s}  {fit_text(r.now, 23)}  |")
    lines.append(eq)
    if interactive:
        plan = plan_merge_order(rows, merging, merged)
        is_all_sel = selected_key == MERGE_ALL_KEY
        if merge_all_active:
            step_m = re.search(r"(\d+/\d+)", merge_all_progress)
            btn_raw = f"[ MERGING {step_m.group(1)}... ]" if step_m else "[ MERGING... ]"
            prog_detail = merge_all_progress.split(": ", 1)[1] if ": " in merge_all_progress else merge_all_progress
            btn_col, rest_raw = "33;1", f"  {prog_detail}  [x/Esc] Stop queue"
        elif plan:
            btn_raw = f">[ MERGE ALL ({len(plan)}) ]<" if is_all_sel else f" [ MERGE ALL ({len(plan)}) ] "
            btn_col = "30;42;1" if is_all_sel else "32;1"
            rest_raw = "  Order: " + " -> ".join(f"#{r.pr_number}" for r in plan)
        else:
            btn_raw, btn_col, rest_raw = " [ MERGE ALL (0) ] ", "2", "  (no merge-ready PRs on main)"
        lines.append(f"|  {col(btn_raw, btn_col)}{fit_text(rest_raw, max(inner - 2 - len(btn_raw), 0))}|")
    spin = f" {SPINNER[spinner_idx % len(SPINNER)]}" if (gh_fetching or merging or merge_all_active or gc_active) else ""
    gh_part = "gh: offline" if gh_status == "offline" else f"gh: refreshing...{spin}" if gh_fetching else f"gh: ERR ({CTRL_RE.sub(' ', gh_error)[:24]})" if gh_status == "error" else (f"gh: {int(gh_interval)}s ({int(gh_age)}s ago)" if gh_age is not None else f"gh: {int(gh_interval)}s")
    sbx_part = "tmux: off" if not sbx_enabled else (f"tmux: {sum(s.startswith('judge-') for s in tmux_sessions)} live ({sbx_sandbox})" if (sbx_status == "ok" and tmux_sessions is not None) else f"tmux: n/a ({sbx_sandbox})")
    status_line = f"  Refresh: local {local_interval:g}s  |  {gh_part}" + (f"  |  merging {len(merging)}{spin}" if merging else "") + (f"  |  gc{spin}" if gc_active else "") + f"  |  {sbx_part}"
    lines.append(f"|{fit_text(status_line, inner)}|")
    if orphans:
        sample = ", ".join(CTRL_RE.sub(" ", p) for p in orphans[:2])
        extra = f" (+{len(orphans) - 2} more)" if len(orphans) > 2 else ""
        warn_txt = f"  [!] ORPHAN WT ({len(orphans)}): outside .claude/worktrees/ — {sample}{extra}"
        lines.append(f"|{col(fit_text(warn_txt, inner), '33;1')}|")
    if interactive and (pending_merge is not None or toast):
        if isinstance(pending_merge, PendingGc):
            lines.append(f"|{col(fit_text('  ' + format_confirm_gc_prompt(pending_merge), inner), '33;1')}|")
        elif isinstance(pending_merge, PendingMergeAll):
            lines.append(f"|{col(fit_text('  ' + format_confirm_all_prompt(pending_merge.items, inner - 2), inner), '33;1')}|")
        elif isinstance(pending_merge, PendingMerge):
            lines.append(f"|{col(fit_text('  ' + format_confirm_prompt(pending_merge), inner), '33;1')}|")
        else:
            lines.append(f"|{fit_text('  ' + toast, inner)}|")
    lines.append(eq)
    return "\n".join(lines)

def rows_to_json(rows: list[AgentRow], gh_status: str, gh_error: str, orphan_worktrees: list[str] | None = None) -> str:
    return json.dumps({
        "schema": "bouncer-judge.watch.v1", "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gh_status": gh_status, "gh_error": gh_error,
        "summary": {
            "total": len(rows),
            "pr_open": sum(r.pr_number is not None and r.merge_green not in ("DONE", "CLSD") for r in rows),
            "merge_green": sum(r.merge_green == "YES" for r in rows),
            "merged": sum(r.merge_green == "DONE" for r in rows),
            "closed": sum(r.merge_green == "CLSD" for r in rows),
        },
        "orphan_worktrees": list(orphan_worktrees or ()),
        "agents": [{k: getattr(r, k) for k in JSON_ROW_KEYS} for r in rows],
    }, indent=2)

class LiveState:
    def __init__(self, offline: bool, sbx_enabled: bool, sbx_sandbox: str = "shell-bouncer-judge") -> None:
        self.lock, self.redraw_event, self.prs, self.closed_prs, self.rows = threading.Lock(), threading.Event(), [], [], []
        self.gh_status, self.gh_error, self.gh_updated_at, self.gh_fetching = ("offline" if offline else "pending"), "", None, False
        self.sbx_enabled, self.sbx_sandbox, self.tmux_sessions, self.sbx_updated_at, self.sbx_fetching = sbx_enabled and not offline, sbx_sandbox, None, None, False
        self.sbx_status, self.local_updated_at, self.local_fetching, self.local_dirty, self.gh_dirty = ("pending" if self.sbx_enabled else "off"), None, False, True, False
        self.merging_prs, self.merged_prs, self.session_merged, self.toast = set(), set(), {}, ""
        self.seen_open_prs: dict[int, tuple[str, str, str]] = {}
        self.session_closed: dict[int, tuple[str, str, str]] = {}
        self.merge_all_active, self.merge_all_cancel, self.merge_all_progress = False, threading.Event(), ""
        self.gc_active = False
        self.orphan_worktrees: list[str] = []

    def start_fetch(self, kind: str, target: Any) -> None:
        with self.lock:
            if (kind == "gh" and (self.gh_fetching or self.gh_status == "offline")) or (kind == "sbx" and (self.sbx_fetching or not self.sbx_enabled)) or (kind == "local" and self.local_fetching):
                return
            setattr(self, f"{kind}_fetching", True)
            if kind in ("gh", "local"):
                setattr(self, f"{kind}_dirty", False)
            snap = (
                list(self.prs), self.gh_status,
                set(self.tmux_sessions) if self.tmux_sessions is not None else None,
                dict(self.session_merged), list(self.closed_prs), dict(self.session_closed),
            ) if kind == "local" else None
        def worker() -> None:
            try:
                if kind == "local" and snap is not None:
                    rows = collect_rows(target, snap[0], snap[1], snap[2], session_merged=snap[3], closed_prs=snap[4], session_closed=snap[5])
                    orphans = detect_orphan_worktrees(target)
                    with self.lock:
                        self.rows = rows
                        self.orphan_worktrees = orphans
                else:
                    res = fetch_all_prs(target) if kind == "gh" else fetch_tmux_sessions(target)
                    with self.lock:
                        if kind == "gh":
                            self.gh_status, prs, closed_opt, self.gh_error = res
                            if self.gh_status == "ok":
                                self.prs = prs
                                if closed_opt is not None:
                                    self.closed_prs = closed_opt
                                open_nums: set[int] = set()
                                for p in prs:
                                    author, pn, br = p.get("author"), p.get("number"), str(p.get("headRefName") or "")
                                    if (isinstance(author, dict) and author.get("is_bot") is True) or not br or not is_int_not_bool(pn) or pn <= 0:
                                        continue
                                    open_nums.add(pn)
                                    raw_oid = str(p.get("headRefOid") or "")
                                    self.seen_open_prs[pn] = (br, raw_oid if HEX40_RE.match(raw_oid) else "", extract_issue(br, br, p))
                                    self.session_closed.pop(pn, None)
                                closed_by_num = {
                                    cn: cpr for cpr in self.closed_prs
                                    if isinstance(cpr, dict) and is_int_not_bool(cn := cpr.get("number")) and cn > 0
                                }
                                for pn, (s_br, s_oid, s_iss) in list(self.seen_open_prs.items()):
                                    if pn in open_nums or (cpr := closed_by_num.get(pn)) is None:
                                        continue
                                    cls = classify_closed_pr(cpr)
                                    c_br = str(cpr.get("headRefName") or "") or s_br
                                    raw_c_oid = str(cpr.get("headRefOid") or "")
                                    c_oid = raw_c_oid if HEX40_RE.match(raw_c_oid) else s_oid
                                    c_iss = extract_issue(c_br, c_br, cpr) or s_iss
                                    if cls == "MERGED":
                                        self.merged_prs.add(pn)
                                        self.session_merged[pn] = (c_br, c_oid, c_iss)
                                        self.session_closed.pop(pn, None)
                                    elif cls == "CLOSED" and pn not in self.session_merged:
                                        self.session_closed[pn] = (c_br, c_oid, c_iss)
                        elif self.sbx_enabled:
                            self.sbx_status, self.tmux_sessions, _ = res
                        self.local_dirty = True
            except Exception as exc:
                with self.lock:
                    if kind == "gh":
                        self.gh_status, self.gh_error = "error", str(exc)
            finally:
                with self.lock:
                    setattr(self, f"{kind}_updated_at", time.monotonic())
                    setattr(self, f"{kind}_fetching", False)
                    self.redraw_event.set()
        threading.Thread(target=worker, daemon=True).start()

    def start_local_fetch(self, repo_root: pathlib.Path) -> None:
        self.start_fetch("local", repo_root)

    def _record_merged_locked(self, pr_number: int, branch: str, head_oid: str) -> None:
        self.merged_prs.add(pr_number)
        issue = next((r.issue for r in self.rows if r.pr_number == pr_number), "") or extract_issue(branch, branch, None)
        self.session_merged[pr_number] = (branch, head_oid, issue)
        self.session_closed.pop(pr_number, None)
        self.prs = [p for p in self.prs if p.get("number") != pr_number]
        self.gh_dirty = True
        self.local_dirty = True

    def _run_cleanup_safe(self, repo_root: pathlib.Path, branch: str, default_branch: str, sbx_en: bool, sbx_name: str) -> tuple[bool, str]:
        try:
            c_ok, c_msg = cleanup_after_merge(repo_root, branch, default_branch=default_branch, sbx_enabled=sbx_en, sbx_sandbox=sbx_name)
        except Exception as exc:
            c_ok, c_msg = False, CTRL_RE.sub(" ", str(exc))[:48]
        with self.lock:
            self.local_dirty = True
            if sbx_en:
                self.sbx_updated_at = None
            self.redraw_event.set()
        return c_ok, c_msg

    def start_merge(self, pending: PendingMerge, repo_root: pathlib.Path, *, default_branch: str = "main") -> None:
        with self.lock:
            if self.merge_all_active or self.gc_active or pending.pr_number in self.merging_prs or pending.pr_number in self.merged_prs:
                return
            self.merging_prs.add(pending.pr_number)
            self.toast = f"Merging PR #{pending.pr_number} ({pending.branch})..."
            self.redraw_event.set()
        def worker() -> None:
            merged_ok, sbx_en, sbx_name = False, False, self.sbx_sandbox
            try:
                rc, out, err = run_cmd(build_merge_command(pending.pr_number, pending.head_oid), cwd=repo_root, timeout=30.0)
                ok, reason = merge_succeeded(rc, out, err)
                with self.lock:
                    if ok:
                        merged_ok = True
                        self._record_merged_locked(pending.pr_number, pending.branch, pending.head_oid)
                        sbx_en, sbx_name = self.sbx_enabled, self.sbx_sandbox
                        self.toast = f"Merged PR #{pending.pr_number} ({pending.branch}) — cleaning up..."
                        self.redraw_event.set()
                    else:
                        self.toast = f"Merge #{pending.pr_number} failed: {reason[:64]}"
                if merged_ok:
                    c_ok, c_msg = self._run_cleanup_safe(repo_root, pending.branch, default_branch, sbx_en, sbx_name)
                    with self.lock:
                        self.toast = (
                            f"Merged PR #{pending.pr_number} ({pending.branch})" + (f" ({c_msg})" if c_msg else "")
                            if c_ok else f"Merged PR #{pending.pr_number} — cleanup warning: {CTRL_RE.sub(' ', c_msg)[:48]}"
                        )
            except Exception as exc:
                with self.lock:
                    if not merged_ok:
                        self.toast = f"Merge #{pending.pr_number} failed: {CTRL_RE.sub(' ', str(exc))[:64]}"
            finally:
                with self.lock:
                    self.merging_prs.discard(pending.pr_number)
                    self.gh_dirty, self.local_dirty, self.gh_updated_at = True, True, None
                    self.redraw_event.set()
                self.start_fetch("gh", repo_root)
                if merged_ok:
                    self.start_fetch("local", repo_root)
                    if sbx_en:
                        self.start_fetch("sbx", sbx_name)
        threading.Thread(target=worker, daemon=True).start()

    def stop_merge_all(self) -> None:
        self.merge_all_cancel.set()
        self.redraw_event.set()

    def start_merge_all(
        self, items: tuple[PendingMerge, ...], repo_root: pathlib.Path, *,
        default_branch: str = "main", wait_timeout: float = 20.0, poll_interval: float = 2.0,
    ) -> None:
        with self.lock:
            if self.merge_all_active or self.gc_active or not items:
                return
            self.merge_all_active = True
            self.merge_all_cancel.clear()
            self.merge_all_progress = f"Merge All 0/{len(items)}: starting..."
            self.toast = f"Merge All starting ({len(items)} PRs)..."
            self.redraw_event.set()

        def worker() -> None:
            merged_count, cancelled_count, total = 0, 0, len(items)
            skipped: list[str] = []
            cleanup_warns: list[str] = []
            failed_branches: set[str] = set()
            added_prs: set[int] = set()
            ran_sbx = False
            try:
                for idx, item in enumerate(items):
                    if self.merge_all_cancel.is_set():
                        cancelled_count = total - idx
                        break
                    if item.base_ref in failed_branches:
                        skipped.append(f"#{item.pr_number} parent")
                        failed_branches.add(item.branch)
                        continue
                    with self.lock:
                        if item.pr_number in self.merging_prs or item.pr_number in self.merged_prs:
                            skipped.append(f"#{item.pr_number} busy")
                            continue
                        self.merging_prs.add(item.pr_number)
                        added_prs.add(item.pr_number)
                        self.merge_all_progress = f"Merge All {idx + 1}/{total}: checking #{item.pr_number}..."
                        self.redraw_event.set()
                    try:
                        deadline = time.monotonic() + (wait_timeout if idx > 0 else 0.0)
                        st, pr, err = "error", None, ""
                        while True:
                            st, pr, err = fetch_single_pr(repo_root, item.pr_number)
                            if st != "ok" or pr is None or classify_closed_pr(pr) is not None:
                                break
                            cur_base = str(pr.get("baseRefName") or "")
                            cur_mergeable = str(pr.get("mergeable") or "").upper()
                            need_wait = (item.base_ref != default_branch and cur_base != default_branch) or cur_mergeable == "UNKNOWN"
                            if idx > 0 and need_wait and time.monotonic() < deadline and not self.merge_all_cancel.is_set():
                                with self.lock:
                                    self.merge_all_progress = f"Merge All {idx + 1}/{total}: waiting #{item.pr_number}..."
                                    self.redraw_event.set()
                                self.merge_all_cancel.wait(min(poll_interval, max(0.0, deadline - time.monotonic())))
                                continue
                            break
                        if self.merge_all_cancel.is_set():
                            cancelled_count = total - idx
                            break
                        if st == "ok" and pr is not None and classify_closed_pr(pr) == "MERGED":
                            raw_c_oid = str(pr.get("headRefOid") or "")
                            rec_oid = raw_c_oid if HEX40_RE.match(raw_c_oid) else item.head_oid
                            with self.lock:
                                self._record_merged_locked(item.pr_number, item.branch, rec_oid)
                                self.redraw_event.set()
                            self.start_fetch("gh", repo_root)
                            skipped.append(f"#{item.pr_number} already merged")
                            continue
                        skip_reason = ""
                        if st != "ok" or pr is None:
                            skip_reason = "gh err"
                        elif str(pr.get("baseRefName") or "") != default_branch:
                            skip_reason = f"base!={default_branch}"
                        elif str(pr.get("headRefName") or "") != item.branch:
                            skip_reason = "branch mismatch"
                        elif str(pr.get("headRefOid") or "") != item.head_oid:
                            skip_reason = "HEAD drifted"
                        else:
                            has_wt, wt_dirty, wt_head = check_local_branch_sync(repo_root, item.branch)
                            mg, _, reason = evaluate_pr_merge_green(pr, has_worktree=has_wt, dirty=wt_dirty, head_sha=wt_head, gh_status="ok")
                            if mg != "YES":
                                skip_reason = reason or "not green"
                        if skip_reason:
                            skipped.append(f"#{item.pr_number} {skip_reason}")
                            failed_branches.add(item.branch)
                            continue
                        with self.lock:
                            self.merge_all_progress = f"Merge All {idx + 1}/{total}: merging #{item.pr_number}..."
                            self.redraw_event.set()
                        rc, out, merr = run_cmd(build_merge_command(item.pr_number, item.head_oid), cwd=repo_root, timeout=30.0)
                        ok, reason = merge_succeeded(rc, out, merr)
                        if ok:
                            merged_count += 1
                            with self.lock:
                                self._record_merged_locked(item.pr_number, item.branch, item.head_oid)
                                self.merge_all_progress = f"Merge All {idx + 1}/{total}: cleaning #{item.pr_number}..."
                                sbx_en, sbx_name = self.sbx_enabled, self.sbx_sandbox
                                self.redraw_event.set()
                            ran_sbx = ran_sbx or sbx_en
                            c_ok, c_msg = self._run_cleanup_safe(repo_root, item.branch, default_branch, sbx_en, sbx_name)
                            if not c_ok:
                                cleanup_warns.append(f"#{item.pr_number} {CTRL_RE.sub(' ', c_msg)[:28]}")
                            self.start_fetch("gh", repo_root)
                        else:
                            skipped.append(f"#{item.pr_number} {reason[:24]}")
                            failed_branches.add(item.branch)
                    finally:
                        with self.lock:
                            self.merging_prs.discard(item.pr_number)
                            added_prs.discard(item.pr_number)
                            self.redraw_event.set()
            except Exception as exc:
                skipped.append(f"err: {CTRL_RE.sub(' ', str(exc))[:32]}")
            finally:
                if cancelled_count > 0:
                    summary = f"Merge All stopped: {merged_count} merged, {len(skipped)} skipped, {cancelled_count} cancelled"
                elif skipped:
                    details = ", ".join(skipped[:3]) + (", ..." if len(skipped) > 3 else "")
                    summary = f"Merge All: {merged_count} merged, {len(skipped)} skipped ({details})"
                else:
                    summary = f"Merge All done: {merged_count} merged"
                if cleanup_warns:
                    w_txt = ", ".join(cleanup_warns[:2]) + (", ..." if len(cleanup_warns) > 2 else "")
                    summary += f" (cleanup warn: {w_txt})"
                with self.lock:
                    self.merge_all_active, self.merge_all_progress = False, ""
                    self.merging_prs.difference_update(added_prs)
                    self.gh_dirty, self.local_dirty, self.gh_updated_at, self.toast = True, True, None, summary
                    sbx_name = self.sbx_sandbox
                    self.redraw_event.set()
                self.start_fetch("gh", repo_root)
                if merged_count > 0:
                    self.start_fetch("local", repo_root)
                    if ran_sbx:
                        self.start_fetch("sbx", sbx_name)

        threading.Thread(target=worker, daemon=True).start()

    def start_gc(self, repo_root: pathlib.Path) -> None:
        with self.lock:
            if self.gc_active or self.gh_status == "offline" or self.merge_all_active or self.merging_prs:
                return
            self.gc_active = True
            sbx_en, sbx_name = self.sbx_enabled, self.sbx_sandbox
            self.toast = "Running agent.sh gc..."
            self.redraw_event.set()
        def worker() -> None:
            try:
                ok, msg = run_agent_gc(repo_root, sbx_enabled=sbx_en, sbx_sandbox=sbx_name)
                with self.lock:
                    self.toast = f"GC done: {msg[:72]}" if ok else f"GC: {msg[:76]}"
            except Exception as exc:
                with self.lock:
                    self.toast = f"GC failed: {CTRL_RE.sub(' ', str(exc))[:68]}"
            finally:
                with self.lock:
                    self.gc_active = False
                    self.local_dirty, self.gh_dirty = True, True
                    if sbx_en:
                        self.sbx_updated_at = None
                    self.redraw_event.set()
                self.start_fetch("local", repo_root)
                self.start_fetch("gh", repo_root)
                if sbx_en:
                    self.start_fetch("sbx", sbx_name)
        threading.Thread(target=worker, daemon=True).start()

    def toggle_sbx(self) -> None:
        with self.lock:
            self.sbx_enabled = not self.sbx_enabled
            self.sbx_status, self.tmux_sessions, self.sbx_updated_at, self.local_dirty = ("off", None, self.sbx_updated_at, True) if not self.sbx_enabled else ("pending", self.tmux_sessions, None, True)

    def poll_due(self, mono: float, repo_root: pathlib.Path, args: argparse.Namespace) -> bool:
        with self.lock:
            has_unknown = any(
                isinstance(p, dict)
                and not (isinstance(a := p.get("author"), dict) and a.get("is_bot") is True)
                and str(p.get("mergeable") or "").upper() == "UNKNOWN"
                for p in self.prs
            )
            eff_gh_interval = min(args.gh_interval, 5.0) if has_unknown else args.gh_interval
            due = [(k, tgt) for k, tgt, ok in (
                ("gh", repo_root, self.gh_status != "offline" and not self.gh_fetching and (self.gh_dirty or self.gh_updated_at is None or mono - self.gh_updated_at >= eff_gh_interval)),
                ("sbx", args.sandbox, self.sbx_enabled and not self.sbx_fetching and (self.sbx_updated_at is None or mono - self.sbx_updated_at >= args.sbx_interval)),
                ("local", repo_root, not self.local_fetching and (self.local_dirty or self.local_updated_at is None or mono - self.local_updated_at >= args.interval)),
            ) if ok]
            spinning = self.gh_fetching or bool(self.merging_prs) or self.merge_all_active or self.gc_active
        for k, tgt in due:
            self.start_fetch(k, tgt)
        return spinning

    def render_snapshot(self, mono: float) -> tuple[list[AgentRow], dict[str, Any]]:
        with self.lock:
            return list(self.rows), {
                "gh_age": (mono - self.gh_updated_at) if self.gh_updated_at is not None else None,
                "gh_status": self.gh_status, "gh_error": self.gh_error, "gh_fetching": self.gh_fetching,
                "sbx_enabled": self.sbx_enabled, "sbx_status": self.sbx_status,
                "tmux_sessions": set(self.tmux_sessions) if self.tmux_sessions is not None else None,
                "merging_prs": set(self.merging_prs), "merged_prs": set(self.merged_prs), "toast": self.toast,
                "merge_all_active": self.merge_all_active, "merge_all_progress": self.merge_all_progress,
                "gc_active": self.gc_active, "orphan_worktrees": list(self.orphan_worktrees),
            }

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Live deterministic ASCII workflow monitor for bouncer-judge agents and PRs.")
    for f, h in (("--once", "Render once and exit."), ("--json", "Emit JSON snapshot once and exit."), ("--no-sbx", "Skip sbx tmux checks."), ("--offline", "Skip gh and sbx calls."), ("--no-color", "Disable ANSI colors.")):
        p.add_argument(f, action="store_true", help=h)
    for f, d in (("--interval", 2.0), ("--gh-interval", 15.0), ("--sbx-interval", 15.0)):
        p.add_argument(f, type=float, default=d)
    p.add_argument("--sandbox", default=os.environ.get("SBX_SANDBOX", "shell-bouncer-judge"))
    p.add_argument("--root", default=None)
    args = p.parse_args(argv)
    if any(not math.isfinite(v) or v <= 0 for v in (args.interval, args.gh_interval, args.sbx_interval)) or not args.sandbox or args.sandbox.startswith("-"):
        sys.stderr.write("watch-agents: invalid refresh interval or --sandbox name.\n")
        return 64
    start = pathlib.Path(args.root).resolve() if args.root else pathlib.Path.cwd()
    rc, out, _ = run_cmd(["git", "-C", str(start), "rev-parse", "--path-format=absolute", "--git-common-dir"], timeout=5.0)
    repo_root = pathlib.Path(out.strip()).resolve().parent if (rc == 0 and out.strip()) else start
    use_color = not args.no_color and not args.json and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
    if args.once or args.json:
        gh_s, prs, closed_prs, gh_e = ("offline", [], [], "") if args.offline else fetch_all_prs(repo_root)
        sbx_s, tmux = ("off", None) if (args.offline or args.no_sbx) else fetch_tmux_sessions(args.sandbox)[:2]
        rows = collect_rows(repo_root, prs, gh_s, tmux, closed_prs=closed_prs or [])
        orphans = detect_orphan_worktrees(repo_root)
        print(rows_to_json(rows, gh_s, gh_e, orphan_worktrees=orphans) if args.json else render_dashboard(rows, now_label=datetime.datetime.now().astimezone().strftime("%H:%M %Z"), local_interval=args.interval, gh_interval=args.gh_interval, gh_age=0.0 if gh_s == "ok" else None, gh_status=gh_s, gh_error=gh_e, sbx_enabled=not args.no_sbx and not args.offline, sbx_status=sbx_s, sbx_sandbox=args.sandbox, tmux_sessions=tmux, use_color=use_color, orphan_worktrees=orphans))
        return 0

    state, stop_event = LiveState(offline=args.offline, sbx_enabled=not args.no_sbx, sbx_sandbox=args.sandbox), threading.Event()
    prev_int, prev_term = signal.signal(signal.SIGINT, lambda *_: stop_event.set()), signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    stdin_tty, alt_screen, old_termios, entered_alt = sys.stdin.isatty(), sys.stdout.isatty(), None, False
    selected_key, pending_merge, spinner_idx, last_draw = None, None, 0, 0.0
    try:
        if stdin_tty:
            old_termios = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
        if alt_screen:
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()
            entered_alt = True
        while not stop_event.is_set():
            mono = time.monotonic()
            spinning = state.poll_due(mono, repo_root, args)
            if state.redraw_event.is_set() or mono - last_draw >= (0.2 if spinning else 1.0):
                state.redraw_event.clear()
                spinner_idx = (spinner_idx + 1) % len(SPINNER)
                rows_snap, snap = state.render_snapshot(mono)
                frame = render_dashboard(rows_snap, now_label=datetime.datetime.now().astimezone().strftime("%H:%M:%S %Z"), local_interval=args.interval, gh_interval=args.gh_interval, sbx_sandbox=args.sandbox, interactive=True, use_color=use_color, selected_key=selected_key, pending_merge=pending_merge, spinner_idx=spinner_idx, **snap)
                cleared = "\n".join(ln + "\x1b[K" for ln in frame.splitlines())
                sys.stdout.write(f"\x1b[H{cleared}\n\x1b[J" if alt_screen else frame + "\n\n")
                sys.stdout.flush()
                last_draw = mono
            wait_s = 0.15 if spinning else 0.25
            if not stdin_tty:
                stop_event.wait(wait_s)
                continue
            try:
                readable, _, _ = select.select([sys.stdin], [], [], wait_s)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            if not (key := read_key(sys.stdin.fileno())):
                stop_event.set()
                continue
            with state.lock:
                rows_snap, merging, merged, ma_active, gc_act, sbx_en = list(state.rows), set(state.merging_prs), set(state.merged_prs), state.merge_all_active, state.gc_active, state.sbx_enabled
            selected_key, pending_merge, new_toast, action = handle_key_event(
                key, rows_snap, selected_key, pending_merge, merging, merged, offline=args.offline, merge_all_active=ma_active, gc_active=gc_act, sbx_enabled=sbx_en,
            )
            if new_toast is not None:
                with state.lock:
                    state.toast = new_toast
            if action:
                kind, payload = action
                if kind == "quit":
                    stop_event.set()
                elif kind == "refresh":
                    for k, tgt in (("gh", repo_root), ("sbx", args.sandbox), ("local", repo_root)):
                        state.start_fetch(k, tgt)
                elif kind == "toggle_sbx":
                    state.toggle_sbx()
                elif kind == "merge":
                    state.start_merge(payload, repo_root)
                elif kind == "merge_all":
                    state.start_merge_all(payload.items, repo_root)
                elif kind == "stop_merge_all":
                    state.stop_merge_all()
                elif kind == "gc":
                    state.start_gc(repo_root)
            state.redraw_event.set()
    finally:
        with suppress(OSError):
            if entered_alt:
                sys.stdout.write("\x1b[?25h\x1b[?1049l")
                sys.stdout.flush()
        with suppress(OSError, termios.error):
            if old_termios is not None:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_termios)
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
