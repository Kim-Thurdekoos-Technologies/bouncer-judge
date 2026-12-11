#!/usr/bin/env python3
"""Deterministic live ASCII workflow monitor for bouncer-judge agent worktrees and PRs.

Zero AI calls. Inspects local git state, `.judge-dev/review/<tree>/` markers (with legacy
fallback), GitHub PR/CI status via `gh`, and optional `sbx` tmux session liveness.
"""
from __future__ import annotations

import argparse, datetime, json, os, pathlib, re, select, signal, socket, subprocess, sys, termios, threading, time, tty
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
ISSUE_BRANCH_RE = re.compile(r"^s([0-9]+)(?:-|$)")
ISSUE_TITLE_RE = re.compile(r"(?:\(#([0-9]+)\)|#([0-9]+))")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
VERDICT_LINE_RE = re.compile(r"^\s*(?:#+\s*Merge\s+Review\s+Verdict\b|(?:[-*]\s*)?\*\*Verdict:?\*\*|Verdict\s*:)", re.IGNORECASE)
VERDICT_TOKEN_RE = re.compile(r"\b(MERGE AFTER FIXES|DO NOT MERGE|CANNOT ASSESS|SPLIT|MERGE)\b")
VALID_VERDICTS = frozenset({"MERGE", "MERGE AFTER FIXES", "DO NOT MERGE", "SPLIT", "CANNOT ASSESS"})
GREEN_CONCLUSIONS = frozenset({"SUCCESS", "NEUTRAL", "SKIPPED"})
REQUIRED_CHECK_NAME, REVIEW_ROUND_CAP, RUNNING_STALE_SECONDS = "self-check", 2, 900
TOKEN_COLORS = {"[x]": "32;1", "[*]": "33;1", "[!]": "31;1", "[ ]": "2", " - ": "2"}
JSON_ROW_KEYS = (
    "name", "branch", "issue", "has_worktree", "code", "check", "review", "passed",
    "pr", "cycles", "merge_green", "pr_number", "tmux_live", "dirty", "commits_ahead", "verdict", "now",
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
        p = subprocess.run(args, cwd=str(cwd) if cwd else None, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)

def read_json_safe(path: pathlib.Path) -> dict[str, Any] | None:
    if not path.is_symlink() and path.exists() and path.is_file():
        with suppress(OSError, UnicodeDecodeError, json.JSONDecodeError):
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    return None

def is_pid_alive_local(pid: Any, hostname: Any) -> bool | None:
    """Return True/False on same host, or None if PID belongs to another container/host."""
    if not is_int_not_bool(pid) or pid <= 0 or not isinstance(hostname, str) or hostname != socket.gethostname():
        return None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
    return True

def is_check_running(marker: dict[str, Any] | None, path: pathlib.Path, now_ts: float) -> bool:
    if not marker or marker.get("schema") != "bouncer-judge.check.v1" or marker.get("status") != "RUNNING":
        return False
    ts: float | None = None
    with suppress(ValueError, TypeError):
        raw = marker.get("timestamp")
        if isinstance(raw, str) and raw:
            ts = datetime.datetime.fromisoformat(raw[:-1] + "+00:00" if raw.endswith("Z") else raw).timestamp()
    if ts is None:
        with suppress(OSError):
            ts = path.stat().st_mtime
    return ts is not None and -300 <= (now_ts - ts) <= RUNNING_STALE_SECONDS and is_pid_alive_local(marker.get("pid"), marker.get("hostname")) is not False

def parse_legacy_check_pass(tree_dir: pathlib.Path) -> bool:
    for fname in ("check.out", "check.log", "check.txt"):
        p = tree_dir / fname
        if not p.is_symlink() and p.exists() and p.is_file():
            with suppress(OSError):
                lines = [s for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if (s := ln.strip())]
                if lines and lines[-1] == "check: PASS":
                    return True
    return False

def parse_verdict_from_dir(tree_dir: pathlib.Path, expected_tree: str) -> tuple[str | None, int | None]:
    """Read verdict.json (authoritative when present/symlinked) or fall back to legacy verdict.md."""
    vjson_path = tree_dir / "verdict.json"
    if vjson_path.is_symlink() or vjson_path.exists():
        vj = read_json_safe(vjson_path)
        if vj and vj.get("schema") == "bouncer-judge.verdict.v1" and vj.get("tree") == expected_tree:
            verdict, rnd = vj.get("verdict"), vj.get("round")
            if isinstance(verdict, str) and verdict in VALID_VERDICTS:
                return verdict, rnd if (is_int_not_bool(rnd) and rnd > 0) else None
        return None, None
    vmd = tree_dir / "verdict.md"
    if not vmd.is_symlink() and vmd.exists() and vmd.is_file():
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

def evaluate_pr_merge_green(
    pr: dict[str, Any] | None, *, has_worktree: bool, dirty: int, head_sha: str, gh_status: str
) -> tuple[str, str, str]:
    """Return (merge_green, ci_summary, reason)."""
    if gh_status in ("offline", "pending", "error"):
        return {"offline": ("OFF", "", "offline"), "pending": ("...", "", "loading gh"), "error": ("ERR", "", "gh error")}[gh_status]
    if not pr or pr.get("isDraft") or (pr.get("state") is not None and str(pr.get("state")).upper() != "OPEN"):
        return "NO", "", ("" if not pr else ("DRAFT" if pr.get("isDraft") else str(pr.get("state")).upper()))
    rollup = pr.get("statusCheckRollup")
    passed = failed = pending = 0
    has_required = False
    if not isinstance(rollup, list) or not rollup:
        ci_summary, pending = "CI 0/0", 1
    else:
        for item in rollup:
            if not isinstance(item, dict):
                failed += 1
            elif "status" in item or item.get("__typename") == "CheckRun":
                st, concl = str(item.get("status") or "").upper(), str(item.get("conclusion") or "").upper()
                pending += st != "COMPLETED"
                passed += st == "COMPLETED" and concl in GREEN_CONCLUSIONS
                failed += st == "COMPLETED" and concl not in GREEN_CONCLUSIONS
                has_required = has_required or (st == "COMPLETED" and concl == "SUCCESS" and str(item.get("name") or "") == REQUIRED_CHECK_NAME)
            elif "state" in item or item.get("__typename") == "StatusContext":
                st = str(item.get("state") or "").upper()
                passed, pending, failed = passed + (st == "SUCCESS"), pending + (st in ("PENDING", "EXPECTED")), failed + (st not in ("SUCCESS", "PENDING", "EXPECTED"))
            else:
                failed += 1
        ci_summary = f"CI {passed}/{len(rollup)}"
    mergeable = str(pr.get("mergeable") or "").upper()
    synced = (not has_worktree) or (dirty == 0 and bool(head_sha) and head_sha == str(pr.get("headRefOid") or ""))
    for cond, reason in (
        (not synced, "unpushed"), (mergeable == "CONFLICTING", "CONFLICT"), (failed > 0, f"{ci_summary} FAIL"),
        (pending > 0, f"{ci_summary} run"), (not has_required, "no self-check"), (mergeable != "MERGEABLE", mergeable.lower() or "checking"),
    ):
        if cond:
            return "NO", ci_summary, reason
    return ("YES", ci_summary, ci_summary) if passed == len(rollup) else ("NO", ci_summary, ci_summary)

def inspect_worktree(
    wt_path: pathlib.Path, prs_by_branch: dict[str, dict[str, Any]], tmux_sessions: set[str] | None,
    gh_status: str, now_ts: float, base_sha: str | None = None,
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

    check_state = "[*]" if (latest_path and is_check_running(check_latest, latest_path, now_ts)) else "[ ]"
    if check_state == "[ ]" and dirty == 0 and commits_ahead > 0 and cur_dir:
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
    if dirty == 0 and commits_ahead > 0 and cur_dir:
        verdict, _ = parse_verdict_from_dir(cur_dir, head_tree)
        if verdict is None:
            rj, diff_p = read_json_safe(cur_dir / "review.json"), cur_dir / "diff.patch"
            review_active = bool((rj and rj.get("schema") == "bouncer-judge.review.v1" and rj.get("tree") == head_tree and str(rj.get("state") or "").upper() == "REVIEWING") or (check_state == "[x]" and not diff_p.is_symlink() and diff_p.exists() and diff_p.is_file()))
    review_state = "[x]" if verdict == "MERGE" else ("[!]" if verdict in VALID_VERDICTS else ("[*]" if review_active else "[ ]"))
    passed_state = "[x]" if (check_state == "[x]" and review_state == "[x]") else ("[!]" if review_state == "[!]" else "[ ]")
    code_state = "[!]" if (review_state == "[!]" or (cycles > 0 and dirty > 0) or (prior_review and check_state != "[x]")) else ("[*]" if (dirty > 0 or (commits_ahead == 0 and tmux_live is True)) else ("[x]" if (commits_ahead > 0 and dirty == 0) else "[ ]"))
    pr_num = raw_num if (pr and is_int_not_bool(raw_num := pr.get("number"))) else None
    pr_state = "[ ]" if pr_num is None else ("[x]" if (dirty == 0 and head_sha and head_sha == str(pr.get("headRefOid") or "")) else "[!]")
    merge_green, ci_summary, merge_reason = evaluate_pr_merge_green(pr if pr_num is not None else None, has_worktree=True, dirty=dirty, head_sha=head_sha, gh_status=gh_status)
    detail = ci_summary if merge_green == "YES" else merge_reason
    now_text = next(txt for cond, txt in (
        (pr_num is not None, f"PR #{pr_num} ({detail})" if detail else f"PR #{pr_num}"), (passed_state == "[x]", "Ready to open PR"),
        (review_state == "[*]", f"Reviewing (R{max(cycles, 1)})"), (review_state == "[!]", f"{verdict}"),
        (check_state == "[*]", "Running just check"), (check_state == "[!]", "just check FAILED"),
        (check_state == "[x]", "Checked, awaiting review"), (code_state == "[!]", f"Fixing R{cycles} ({dirty} chg)" if dirty else f"Fixing R{cycles} (unck)"),
        (dirty > 0, f"Coding ({dirty} file{'s' if dirty != 1 else ''})"), (commits_ahead > 0, f"Committed ({commits_ahead}c, unck)"),
        (tmux_live is True, "Exploring / starting"), (True, "Idle (no tmux)"),
    ) if cond)
    return AgentRow(
        name, branch, extract_issue(name, branch, pr), True, code_state, check_state, review_state,
        passed_state, pr_state, cycles, merge_green, now_text, pr_num, tmux_live, dirty, commits_ahead, verdict,
    )

def fetch_open_prs(repo_root: pathlib.Path) -> tuple[str, list[dict[str, Any]], str]:
    fields = "number,title,headRefName,headRefOid,baseRefName,isDraft,mergeable,author,statusCheckRollup,url"
    rc, out, err = run_cmd(["gh", "pr", "list", "--state", "open", "--limit", "100", "--json", fields], cwd=repo_root, timeout=15.0)
    if rc != 0:
        return "error", [], (err.strip().splitlines()[0] if err.strip() else f"exit {rc}")
    with suppress(json.JSONDecodeError):
        if isinstance(data := json.loads(out), list):
            return "ok", [i for i in data if isinstance(i, dict)], ""
    return "error", [], "invalid gh JSON"

def fetch_tmux_sessions(sandbox: str) -> tuple[str, set[str] | None, str]:
    rc, out, err = run_cmd(["sbx", "exec", sandbox, "--", "tmux", "list-sessions", "-F", "#{session_name}"], timeout=6.0)
    return ("ok", {ln.strip() for ln in out.splitlines() if ln.strip()}, "") if rc == 0 else (("ok", set(), "") if "no server running" in err.lower() else ("unavailable", None, err.strip().splitlines()[0] if err.strip() else f"exit {rc}"))

def collect_rows(
    repo_root: pathlib.Path, prs: list[dict[str, Any]], gh_status: str, tmux_sessions: set[str] | None, now_ts: float | None = None
) -> list[AgentRow]:
    now_ts, valid_prs = (time.time() if now_ts is None else now_ts), [p for p in prs if isinstance(p, dict)]
    prs_by_branch = {b: p for p in reversed(valid_prs) if isinstance(b := p.get("headRefName"), str)}
    rows, seen = [], set()
    if wt_root := safe_dir(repo_root, ".claude", "worktrees"):
        children = sorted(wt_root.iterdir(), key=lambda p: p.name)
        base_sha = next((o.strip() for ref in ("origin/main", "main") for rc, o, _ in [run_cmd(["git", "-C", str(repo_root), "rev-parse", "-q", "--verify", ref], timeout=5.0)] if rc == 0 and HEX40_RE.match(o.strip())), None)
        inspect_one = lambda ch: inspect_worktree(ch, prs_by_branch, tmux_sessions, gh_status, now_ts, base_sha)  # noqa: E731
        with ThreadPoolExecutor(max_workers=min(8, max(len(children), 1))) as pool:
            inspected = list(pool.map(inspect_one, children)) if len(children) > 1 else [inspect_one(ch) for ch in children]
        rows = [row for row in inspected if row is not None]
        seen = {row.branch for row in rows}
    for pr in sorted(valid_prs, key=lambda p: p["number"] if is_int_not_bool(p.get("number")) else 0):
        author, pr_num, branch = pr.get("author"), pr.get("number"), str(pr.get("headRefName") or "")
        if (isinstance(author, dict) and author.get("is_bot") is True) or not branch or branch in seen or not is_int_not_bool(pr_num):
            continue
        mg, ci, reason = evaluate_pr_merge_green(pr, has_worktree=False, dirty=0, head_sha="", gh_status=gh_status)
        detail = ci if mg == "YES" else reason
        rows.append(AgentRow(
            branch, branch, extract_issue(branch, branch, pr), False, " - ", " - ", " - ", " - ", "[x]",
            None, mg, f"PR #{pr_num} ({detail}, no wt)" if detail else f"PR #{pr_num} (no wt)", pr_num,
        ))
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
    rows: list[AgentRow], *, now_label: str, local_interval: float = 3.0, gh_interval: float = 20.0,
    gh_age: float | None = None, gh_status: str = "offline", gh_error: str = "", gh_fetching: bool = False,
    sbx_enabled: bool = False, sbx_status: str = "off", sbx_sandbox: str = "shell-bouncer-judge",
    tmux_sessions: set[str] | None = None, interactive: bool = False, use_color: bool = False,
) -> str:
    inner, col = 104, (lambda s, c: f"\x1b[{c}m{s}\x1b[0m" if (use_color and c) else s)
    eq, dash = "+" + "=" * inner + "+", "+" + "-" * inner + "+"
    total, pr_open, merge_yes = len(rows), sum(r.pr_number is not None for r in rows), sum(r.merge_green == "YES" for r in rows)
    active = sum(any(t in ("[*]", "[!]") for t in (r.code, r.check, r.review)) for r in rows)
    tl, tr = "  BOUNCER-JUDGE WORKFLOW MONITOR", "  |  ".join([CTRL_RE.sub(" ", now_label), f"{pr_open}/{total} PR OPEN", f"{merge_yes}/{total} MERGE GREEN"] + ([f"{active} ACTIVE"] if active else [])) + "  "
    hdr = f"{tl}{' ' * (inner - len(tl) - len(tr))}{tr}" if inner - len(tl) - len(tr) >= 1 else fit_text(f"{tl}  {tr.strip()}", inner)
    keys, leg_l = ("Keys: [r] refresh  [t] tmux  [q] quit" if interactive else "Mode: --once (deterministic)"), "  Legend:    [x] done   [*] active   [!] fix/fail   [ ] pending"
    leg_gap = " " * max(inner - len(leg_l) - len(keys) - 2, 2)
    lines = [
        eq, f"|{hdr}|", eq,
        f"|{fit_text('  Pipeline:  CODE --> CHK --> REV --> PASS --> PR   |   CYC: review rounds (cap 2)   |   MERGE: YES/NO', inner)}|",
        f"|{fit_text(f'{leg_l}{leg_gap}{keys}', inner)}|", dash,
        f"|  {'AGENT':<23}  {'CODE':<8}{'CHK':<8}{'REV':<8}{'PASS':<8}{'PR':<5}{'CYC':^5}   {'MERGE':^5}  {'NOW':<23}  |",
        f"|  {'-' * 23}  {'-----':<8}{'-----':<8}{'-----':<8}{'-----':<8}{'---':<5}{'-----'}   {'-----'}  {'-' * 23}  |",
    ]
    if not rows:
        lines.append(f"|{fit_text('  (no agent worktrees under .claude/worktrees/ and no open non-bot PRs)', inner)}|")
    for r in rows:
        issue = CTRL_RE.sub(" ", r.issue)
        np = fit_text(r.name, 22 - len(issue)).rstrip() if (issue and len(issue) < 21) else ""
        label = f"{np}{' ' * max(23 - len(np) - len(issue), 1)}{issue}" if np else fit_text(f"{r.name} {issue}".strip(), 23)
        conn = lambda t: col(" --> ", "32") if t == "[x]" else col("     " if t == " - " else " ... ", "2")  # noqa: E731
        mcode = "32;1" if r.merge_green == "YES" else ("31;1" if (r.merge_green == "ERR" or (r.merge_green == "NO" and r.pr_number is not None)) else "2")
        stages = "".join(f"{col(t, TOKEN_COLORS.get(t, ''))}{conn(t)}" for t in (r.code, r.check, r.review, r.passed))
        lines.append(f"|  {label}  {stages}{col(r.pr, TOKEN_COLORS.get(r.pr, ''))}  {style_cycles(r.cycles, use_color)}   {col(f'{r.merge_green:^5}', mcode)}  {fit_text(r.now, 23)}  |")
    gh_part = "gh: offline" if gh_status == "offline" else "gh: refreshing..." if gh_fetching else f"gh: ERR ({CTRL_RE.sub(' ', gh_error)[:24]})" if gh_status == "error" else (f"gh: {int(gh_interval)}s ({int(gh_age)}s ago)" if gh_age is not None else f"gh: {int(gh_interval)}s")
    sbx_part = "tmux: off" if not sbx_enabled else (f"tmux: {sum(s.startswith('judge-') for s in tmux_sessions)} live ({sbx_sandbox})" if (sbx_status == "ok" and tmux_sessions is not None) else f"tmux: n/a ({sbx_sandbox})")
    lines.extend([eq, f"|{fit_text(f'  Refresh: local {local_interval:g}s  |  {gh_part}  |  {sbx_part}', inner)}|", eq])
    return "\n".join(lines)

def rows_to_json(rows: list[AgentRow], gh_status: str, gh_error: str) -> str:
    return json.dumps({
        "schema": "bouncer-judge.watch.v1", "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "gh_status": gh_status, "gh_error": gh_error,
        "summary": {"total": len(rows), "pr_open": sum(r.pr_number is not None for r in rows), "merge_green": sum(r.merge_green == "YES" for r in rows)},
        "agents": [{k: getattr(r, k) for k in JSON_ROW_KEYS} for r in rows],
    }, indent=2)

class LiveState:
    def __init__(self, offline: bool, sbx_enabled: bool) -> None:
        self.lock, self.redraw_event, self.prs = threading.Lock(), threading.Event(), []
        self.gh_status, self.gh_error, self.gh_updated_at, self.gh_fetching = ("offline" if offline else "pending"), "", None, False
        self.sbx_enabled, self.tmux_sessions, self.sbx_updated_at, self.sbx_fetching = sbx_enabled and not offline, None, None, False
        self.sbx_status = "pending" if self.sbx_enabled else "off"

    def start_fetch(self, kind: str, target: Any) -> None:
        with self.lock:
            if (kind == "gh" and (self.gh_fetching or self.gh_status == "offline")) or (kind == "sbx" and (self.sbx_fetching or not self.sbx_enabled)):
                return
            setattr(self, f"{kind}_fetching", True)
        def worker() -> None:
            res = fetch_open_prs(target) if kind == "gh" else fetch_tmux_sessions(target)
            with self.lock:
                if kind == "gh":
                    self.gh_status, prs, self.gh_error = res
                    if self.gh_status == "ok":
                        self.prs = prs
                else:
                    self.sbx_status, self.tmux_sessions, _ = res
                setattr(self, f"{kind}_updated_at", time.monotonic())
                setattr(self, f"{kind}_fetching", False)
                self.redraw_event.set()
        threading.Thread(target=worker, daemon=True).start()

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Live deterministic ASCII workflow monitor for bouncer-judge agents and PRs.")
    for f, h in (("--once", "Render once and exit."), ("--json", "Emit JSON snapshot once and exit."), ("--no-sbx", "Skip sbx tmux checks."), ("--offline", "Skip gh and sbx calls."), ("--no-color", "Disable ANSI colors.")):
        p.add_argument(f, action="store_true", help=h)
    for f, d in (("--interval", 3.0), ("--gh-interval", 20.0), ("--sbx-interval", 15.0)):
        p.add_argument(f, type=float, default=d)
    p.add_argument("--sandbox", default=os.environ.get("SBX_SANDBOX", "shell-bouncer-judge"))
    p.add_argument("--root", default=None)
    args = p.parse_args(argv)
    if min(args.interval, args.gh_interval, args.sbx_interval) <= 0:
        sys.stderr.write("watch-agents: refresh intervals must be > 0.\n")
        return 64
    start = pathlib.Path(args.root).resolve() if args.root else pathlib.Path.cwd()
    rc, out, _ = run_cmd(["git", "-C", str(start), "rev-parse", "--path-format=absolute", "--git-common-dir"], timeout=5.0)
    repo_root = pathlib.Path(out.strip()).resolve().parent if (rc == 0 and out.strip()) else start
    use_color = not args.no_color and not args.json and not os.environ.get("NO_COLOR") and sys.stdout.isatty()
    if args.once or args.json:
        gh_s, prs, gh_e = ("offline", [], "") if args.offline else fetch_open_prs(repo_root)
        sbx_s, tmux = ("off", None) if (args.offline or args.no_sbx) else fetch_tmux_sessions(args.sandbox)[:2]
        rows = collect_rows(repo_root, prs, gh_s, tmux)
        print(rows_to_json(rows, gh_s, gh_e) if args.json else render_dashboard(
            rows, now_label=datetime.datetime.now().astimezone().strftime("%H:%M %Z"), local_interval=args.interval,
            gh_interval=args.gh_interval, gh_age=0.0 if gh_s == "ok" else None, gh_status=gh_s, gh_error=gh_e,
            sbx_enabled=not args.no_sbx and not args.offline, sbx_status=sbx_s, sbx_sandbox=args.sandbox, tmux_sessions=tmux, use_color=use_color,
        ))
        return 0

    state, stop_event = LiveState(offline=args.offline, sbx_enabled=not args.no_sbx), threading.Event()
    prev_int, prev_term = signal.signal(signal.SIGINT, lambda *_: stop_event.set()), signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    stdin_tty, alt_screen, old_termios, entered_alt = sys.stdin.isatty(), sys.stdout.isatty(), None, False
    try:
        if stdin_tty:
            old_termios = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
        if alt_screen:
            sys.stdout.write("\x1b[?1049h\x1b[?25l")
            sys.stdout.flush()
            entered_alt = True
        next_local = 0.0
        while not stop_event.is_set():
            mono = time.monotonic()
            with state.lock:
                due = [k for k, en, iv, f, t in (("gh", state.gh_status != "offline", args.gh_interval, state.gh_fetching, state.gh_updated_at), ("sbx", state.sbx_enabled, args.sbx_interval, state.sbx_fetching, state.sbx_updated_at)) if en and not f and (t is None or mono - t >= iv)]
            for k in due:
                state.start_fetch(k, repo_root if k == "gh" else args.sandbox)
            if mono >= next_local or state.redraw_event.is_set():
                state.redraw_event.clear()
                with state.lock:
                    prs_snap, gh_s, gh_e, gh_f = list(state.prs), state.gh_status, state.gh_error, state.gh_fetching
                    gh_age = (mono - state.gh_updated_at) if state.gh_updated_at is not None else None
                    sbx_en, sbx_s, tmux = state.sbx_enabled, state.sbx_status, (set(state.tmux_sessions) if state.tmux_sessions is not None else None)
                frame = render_dashboard(
                    collect_rows(repo_root, prs_snap, gh_s, tmux), now_label=datetime.datetime.now().astimezone().strftime("%H:%M:%S %Z"),
                    local_interval=args.interval, gh_interval=args.gh_interval, gh_age=gh_age, gh_status=gh_s, gh_error=gh_e,
                    gh_fetching=gh_f, sbx_enabled=sbx_en, sbx_status=sbx_s, sbx_sandbox=args.sandbox, tmux_sessions=tmux, interactive=True, use_color=use_color,
                )
                cleared = "\n".join(ln + "\x1b[K" for ln in frame.splitlines())
                sys.stdout.write(f"\x1b[H{cleared}\n\x1b[J" if alt_screen else frame + "\n\n")
                sys.stdout.flush()
                next_local = mono + args.interval
            wait_s = min(0.25, max(0.05, next_local - time.monotonic()))
            if not stdin_tty:
                stop_event.wait(wait_s)
                continue
            try:
                readable, _, _ = select.select([sys.stdin], [], [], wait_s)
            except (OSError, ValueError):
                break
            if not readable:
                continue
            raw = os.read(sys.stdin.fileno(), 1)
            ch = raw.decode("utf-8", errors="ignore").lower()
            if not raw or ch in ("q", "\x03"):
                stop_event.set()
            elif ch == "r":
                state.start_fetch("gh", repo_root)
                state.start_fetch("sbx", args.sandbox)
                next_local = 0.0
            elif ch == "t" and not args.offline:
                with state.lock:
                    state.sbx_enabled = not state.sbx_enabled
                    state.sbx_status, state.tmux_sessions, state.sbx_updated_at = ("off", None, state.sbx_updated_at) if not state.sbx_enabled else (state.sbx_status, state.tmux_sessions, None)
                next_local = 0.0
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
