#!/usr/bin/env python3
"""Offline tests for scripts/watch-agents.py deterministic gates and TUI rendering."""
from __future__ import annotations

import datetime
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
WATCH_PY = REPO_ROOT / "scripts" / "watch-agents.py"


def load_watch_module():
    mod_name = "bouncer_judge_watch_agents"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, str(WATCH_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    # Python 3.14 + `from __future__ import annotations` + `@dataclass` requires
    # registering the module in sys.modules before exec_module.
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


watch = load_watch_module()


def clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    if extra:
        env.update(extra)
    return env


def git(cwd: pathlib.Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        env=clean_git_env(),
        check=True,
    )
    return proc.stdout.strip()


def init_repo(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q", "-b", "main")
    git(path, "config", "user.name", "Test User")
    git(path, "config", "user.email", "test@example.com")
    git(path, "config", "commit.gpgsign", "false")
    git(path, "config", "core.hooksPath", "/dev/null")
    (path / ".gitignore").write_text(".claude/worktrees/\n.judge-dev/\n", encoding="utf-8")
    (path / "README.md").write_text("seed\n", encoding="utf-8")
    git(path, "add", "-A")
    git(path, "commit", "-q", "-m", "initial")


def write_json(path: pathlib.Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def iso_utc(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_pr(
    number: int = 42,
    *,
    branch: str = "s30-replay-guard",
    title: str = "Add replay guard (#30)",
    head_oid: str = "",
    is_draft: bool = False,
    mergeable: str = "MERGEABLE",
    rollup: list | None = None,
    is_bot: bool = False,
    state: str | None = None,
) -> dict:
    if rollup is None:
        rollup = [
            {
                "__typename": "CheckRun",
                "name": "self-check",
                "status": "COMPLETED",
                "conclusion": "SUCCESS",
            }
        ]
    pr = {
        "number": number,
        "title": title,
        "headRefName": branch,
        "headRefOid": head_oid,
        "baseRefName": "main",
        "isDraft": is_draft,
        "mergeable": mergeable,
        "author": {"login": "bot" if is_bot else "athurdekoos-bot", "is_bot": is_bot},
        "statusCheckRollup": rollup,
        "url": f"https://github.com/org/bouncer-judge/pull/{number}",
    }
    if state is not None:
        pr["state"] = state
    return pr


def make_closed_pr(
    number: int = 100,
    *,
    branch: str = "s30-replay-guard",
    title: str = "Replay guard (#30)",
    head_oid: str = "",
    base_ref: str = "main",
    state: str = "MERGED",
    merged_at: str | None = "2026-12-11T20:00:00Z",
    is_bot: bool = False,
) -> dict:
    return {
        "number": number,
        "title": title,
        "state": state,
        "headRefName": branch,
        "headRefOid": head_oid,
        "baseRefName": base_ref,
        "mergedAt": merged_at,
        "author": {"login": "bot" if is_bot else "athurdekoos-bot", "is_bot": is_bot},
    }


class WatchAgentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="watch-agents-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = self.tmp / "repo"
        init_repo(self.repo)
        self.base_sha = git(self.repo, "rev-parse", "HEAD")

    def _add_worktree(self, name: str, branch: str | None = None) -> pathlib.Path:
        branch = branch or name
        wt = self.repo / ".claude" / "worktrees" / name
        wt.parent.mkdir(parents=True, exist_ok=True)
        git(self.repo, "worktree", "add", "-q", "-b", branch, str(wt), "main")
        return wt

    def _commit_file(self, wt: pathlib.Path, rel: str, content: str, msg: str) -> tuple[str, str]:
        p = wt / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        git(wt, "add", rel)
        git(wt, "commit", "-q", "-m", msg)
        return git(wt, "rev-parse", "HEAD"), git(wt, "rev-parse", "HEAD^{tree}")

    def _check_marker(
        self,
        *,
        tree: str,
        head: str,
        status: str,
        dirty: bool = False,
        run_tests: bool = True,
        exit_code: int | None = 0,
        pid: int | bool = 12345,
        hostname: str | None = None,
        ts: float | None = None,
    ) -> dict:
        return {
            "schema": "bouncer-judge.check.v1",
            "tree": tree,
            "head": head,
            "dirty": dirty,
            "run_tests": run_tests,
            "status": status,
            "exit_code": exit_code,
            "pid": pid,
            "hostname": socket.gethostname() if hostname is None else hostname,
            "timestamp": iso_utc(time.time() if ts is None else ts),
        }

    def _get_dead_pid(self) -> int:
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait(timeout=5)
        return proc.pid

    def test_full_lifecycle_transitions(self) -> None:
        wt = self._add_worktree("s30-replay-guard")
        now_ts = time.time()

        # 1. Idle (no tmux, no edits, no commits)
        row = watch.inspect_worktree(wt, {}, set(), "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed, row.pr), ("[ ]", "[ ]", "[ ]", "[ ]", "[ ]"))
        self.assertEqual(row.issue, "#30")
        self.assertEqual(row.now, "Idle (no tmux)")
        self.assertEqual(row.cycles, 0)

        # 2. Exploring (tmux session live)
        row = watch.inspect_worktree(wt, {}, {"judge-s30-replay-guard"}, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.code, "[*]")
        self.assertEqual(row.now, "Exploring / starting")

        # 3. Coding (dirty file)
        (wt / "feature.txt").write_text("draft\n", encoding="utf-8")
        row = watch.inspect_worktree(wt, {}, {"judge-s30-replay-guard"}, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.code, "[*]")
        self.assertEqual(row.dirty, 1)
        self.assertEqual(row.now, "Coding (1 file)")

        # 4. Running check: live local PID -> [*]
        latest_path = wt / ".judge-dev" / "check-latest.json"
        write_json(
            latest_path,
            self._check_marker(
                tree=git(wt, "rev-parse", "HEAD^{tree}"),
                head=git(wt, "rev-parse", "HEAD"),
                status="RUNNING",
                dirty=True,
                exit_code=None,
                pid=os.getpid(),
                ts=now_ts,
            ),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[*]")
        self.assertEqual(row.now, "Running just check")

        # 4b. Running check: dead local PID -> ignored ([ ])
        dead_pid = self._get_dead_pid()
        write_json(
            latest_path,
            self._check_marker(
                tree=git(wt, "rev-parse", "HEAD^{tree}"),
                head=git(wt, "rev-parse", "HEAD"),
                status="RUNNING",
                dirty=True,
                exit_code=None,
                pid=dead_pid,
                ts=now_ts,
            ),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[ ]")

        # 4c. Running check: boolean pid=True must not spoof PID 1
        self.assertIsNone(watch.is_pid_alive_local(True, socket.gethostname()))

        # 4d. Running check: cross-container hostname fresh (<15m) -> [*]
        write_json(
            latest_path,
            self._check_marker(
                tree=git(wt, "rev-parse", "HEAD^{tree}"),
                head=git(wt, "rev-parse", "HEAD"),
                status="RUNNING",
                dirty=True,
                exit_code=None,
                pid=424242,
                hostname="other-sandbox-container",
                ts=now_ts - 120,
            ),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[*]")

        # 4e. Running check: cross-container hostname stale (>15m) -> [ ]
        write_json(
            latest_path,
            self._check_marker(
                tree=git(wt, "rev-parse", "HEAD^{tree}"),
                head=git(wt, "rev-parse", "HEAD"),
                status="RUNNING",
                dirty=True,
                exit_code=None,
                pid=424242,
                hostname="other-sandbox-container",
                ts=now_ts - (watch.RUNNING_STALE_SECONDS + 30),
            ),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[ ]")

        # 5. Check FAIL (dirty)
        write_json(
            latest_path,
            self._check_marker(
                tree=git(wt, "rev-parse", "HEAD^{tree}"),
                head=git(wt, "rev-parse", "HEAD"),
                status="FAIL",
                dirty=True,
                exit_code=1,
                ts=now_ts,
            ),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[!]")
        self.assertEqual(row.now, "just check FAILED")

        # 6. Clean commit + check PASS
        head1, tree1 = self._commit_file(wt, "feature.txt", "v1\n", "commit v1")
        r1_dir = wt / ".judge-dev" / "review" / tree1
        write_json(
            latest_path,
            self._check_marker(tree=tree1, head=head1, status="PASS", dirty=False, exit_code=0, ts=now_ts),
        )
        write_json(
            r1_dir / "check.json",
            self._check_marker(tree=tree1, head=head1, status="PASS", dirty=False, exit_code=0, ts=now_ts),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[x]", "[x]", "[ ]", "[ ]"))
        self.assertEqual(row.now, "Checked, need review")
        self.assertLessEqual(len(row.now), 23)
        self.assertEqual(row.cycles, 0)

        # 7. R1 review active (review.json)
        write_json(
            r1_dir / "review.json",
            {
                "schema": "bouncer-judge.review.v1",
                "tree": tree1,
                "round": 1,
                "state": "REVIEWING",
                "started_at": iso_utc(now_ts),
            },
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[x]", "[x]", "[*]", "[ ]"))
        self.assertEqual(row.cycles, 1)
        self.assertEqual(row.now, "Reviewing (R1)")

        # 8. R1 MERGE AFTER FIXES
        write_json(
            r1_dir / "verdict.json",
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": tree1,
                "round": 1,
                "verdict": "MERGE AFTER FIXES",
                "updated_at": iso_utc(now_ts),
            },
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[!]", "[x]", "[!]", "[!]"))
        self.assertEqual(row.verdict, "MERGE AFTER FIXES")
        self.assertEqual(row.cycles, 1)
        self.assertEqual(row.now, "MERGE AFTER FIXES")

        # 9. Fixing dirty on same tree -> CODE == [!]
        (wt / "feature.txt").write_text("v2-wip\n", encoding="utf-8")
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[!]", "[ ]", "[ ]", "[ ]"))
        self.assertEqual(row.now, "Fixing R1 (1 chg)")

        # 10. Fixing committed on new tree -> CODE == [!] until new tree checked
        head2, tree2 = self._commit_file(wt, "feature.txt", "v2\n", "fix r1 findings")
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[!]", "[ ]", "[ ]", "[ ]"))
        self.assertEqual(row.now, "Fixing R1 (unck)")

        # 11. R2 check PASS on new tree
        r2_dir = wt / ".judge-dev" / "review" / tree2
        write_json(
            latest_path,
            self._check_marker(tree=tree2, head=head2, status="PASS", dirty=False, exit_code=0, ts=now_ts),
        )
        write_json(
            r2_dir / "check.json",
            self._check_marker(tree=tree2, head=head2, status="PASS", dirty=False, exit_code=0, ts=now_ts),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual((row.code, row.check, row.review, row.passed), ("[x]", "[x]", "[ ]", "[ ]"))
        self.assertEqual(row.cycles, 1)

        # 12. R2 MERGE -> Ready to open PR
        write_json(
            r2_dir / "verdict.json",
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": tree2,
                "round": 2,
                "verdict": "MERGE",
                "updated_at": iso_utc(now_ts),
            },
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(
            (row.code, row.check, row.review, row.passed, row.pr),
            ("[x]", "[x]", "[x]", "[x]", "[ ]"),
        )
        self.assertEqual(row.cycles, 2)
        self.assertEqual(row.now, "Ready to open PR")
        self.assertEqual(row.merge_green, "NO")

        # 13. PR open synced -> PR == [x], MERGE == YES, base_ref & head_oid populated
        pr = make_pr(number=99, branch="s30-replay-guard", head_oid=head2)
        row = watch.inspect_worktree(wt, {"s30-replay-guard": pr}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.pr, "[x]")
        self.assertEqual(row.merge_green, "YES")
        self.assertEqual(row.base_ref, "main")
        self.assertEqual(row.head_oid, head2)
        self.assertEqual(row.now, "PR #99 (CI 1/1)")

        # 14a. PR open with local dirty -> PR == [!], MERGE == NO
        (wt / "feature.txt").write_text("v3-dirty\n", encoding="utf-8")
        row = watch.inspect_worktree(wt, {"s30-replay-guard": pr}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.pr, "[!]")
        self.assertEqual(row.merge_green, "NO")
        self.assertEqual(row.now, "PR #99 (unpushed)")

        # 14b. PR open with local unpushed commit -> PR == [!], MERGE == NO
        self._commit_file(wt, "feature.txt", "v3\n", "unpushed commit")
        row = watch.inspect_worktree(wt, {"s30-replay-guard": pr}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.pr, "[!]")
        self.assertEqual(row.merge_green, "NO")
        self.assertEqual(row.now, "PR #99 (unpushed)")

    def test_cycle_counter_and_cap_warning(self) -> None:
        self.assertEqual(watch.style_cycles(None, False), "  -  ")
        self.assertEqual(watch.style_cycles(0, False).strip(), "0/2")
        self.assertEqual(watch.style_cycles(1, False).strip(), "1/2")
        self.assertEqual(watch.style_cycles(2, False).strip(), "2/2")
        self.assertEqual(watch.style_cycles(3, False).strip(), "3/2!")
        self.assertEqual(len(watch.style_cycles(3, False)), 5)
        self.assertEqual(len(watch.style_cycles(105, False)), 5)

        wt = self._add_worktree("s35-diag-packet")
        now_ts = time.time()
        for idx in range(1, 4):
            _, t = self._commit_file(wt, "f.txt", f"v{idx}\n", f"c{idx}")
            write_json(
                wt / ".judge-dev" / "review" / t / "verdict.json",
                {
                    "schema": "bouncer-judge.verdict.v1",
                    "tree": t,
                    "round": idx,
                    "verdict": "MERGE AFTER FIXES" if idx < 3 else "MERGE",
                    "updated_at": iso_utc(now_ts),
                },
            )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.cycles, 3)

    def test_legacy_fallbacks_and_negative_verdict_prose(self) -> None:
        wt = self._add_worktree("s51-workflow-lock")
        now_ts = time.time()
        _, tree = self._commit_file(wt, "a.txt", "a\n", "a")
        tdir = wt / ".judge-dev" / "review" / tree
        tdir.mkdir(parents=True)

        # Legacy check.out / check.log / check.txt ending in "check: PASS"
        for fname in ("check.out", "check.log", "check.txt"):
            for old in ("check.out", "check.log", "check.txt"):
                (tdir / old).unlink(missing_ok=True)
            (tdir / fname).write_text("==> bash -n\ncheck: PASS\n\n", encoding="utf-8")
            row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
            assert row is not None
            self.assertEqual(row.check, "[x]", fname)

        # Legacy diff.patch triggers active review when checked
        (tdir / "diff.patch").write_text("diff --git a/a.txt b/a.txt\n", encoding="utf-8")
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.review, "[*]")

        # Legacy verdict.md header cases
        for text, expected in (
            ("# Merge Review Verdict: MERGE\n\nAll clear.\n", "MERGE"),
            ("- **Verdict:** MERGE AFTER FIXES\n\nOnce fixed, ready to MERGE.\n", "MERGE AFTER FIXES"),
            ("Verdict: DO NOT MERGE\n\nWould MERGE after fixing blocker.\n", "DO NOT MERGE"),
            ("**Verdict:** SPLIT\n\nToo large to MERGE as one PR.\n", "SPLIT"),
        ):
            (tdir / "verdict.md").write_text(text, encoding="utf-8")
            v, rnd = watch.parse_verdict_from_dir(tdir, tree)
            self.assertEqual(v, expected, text)
            self.assertIsNone(rnd)

        # Negative test: body prose mentioning MERGE without header must NOT parse as MERGE
        (tdir / "verdict.md").write_text(
            "# Notes\n\nLooks great, ready to MERGE soon.\n", encoding="utf-8"
        )
        v, _ = watch.parse_verdict_from_dir(tdir, tree)
        self.assertIsNone(v)

        # Negative test: STALE check.json must NOT fall back to legacy check.out PASS
        write_json(
            tdir / "check.json",
            self._check_marker(tree=tree, head=git(wt, "rev-parse", "HEAD"), status="STALE", dirty=True),
        )
        row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[ ]")

        # Negative test: invalid verdict.json must NOT fall back to legacy verdict.md MERGE
        (tdir / "verdict.md").write_text("# Merge Review Verdict: MERGE\n", encoding="utf-8")
        write_json(
            tdir / "verdict.json",
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": "0" * 40,
                "round": 1,
                "verdict": "MERGE",
            },
        )
        v, _ = watch.parse_verdict_from_dir(tdir, tree)
        self.assertIsNone(v)

        # Negative test: boolean exit_code=False must NOT pass as 0, and boolean round=True ignored
        write_json(
            tdir / "check.json",
            {
                **self._check_marker(tree=tree, head=git(wt, "rev-parse", "HEAD"), status="PASS", dirty=False),
                "exit_code": False,
            },
        )
        write_json(
            tdir / "verdict.json",
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": tree,
                "round": True,
                "verdict": "MERGE",
            },
        )
        row_bool = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row_bool is not None
        self.assertEqual(row_bool.check, "[ ]")
        v_bool, rnd_bool = watch.parse_verdict_from_dir(tdir, tree)
        self.assertEqual(v_bool, "MERGE")
        self.assertIsNone(rnd_bool)

        # Clean check FAIL in review/<tree>/check.json sets CHK=[!]
        write_json(
            tdir / "check.json",
            self._check_marker(
                tree=tree, head=git(wt, "rev-parse", "HEAD"), status="FAIL", dirty=False, exit_code=1
            ),
        )
        (tdir / "verdict.json").unlink()
        (tdir / "verdict.md").unlink()
        (tdir / "diff.patch").unlink()
        row_fail = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row_fail is not None
        self.assertEqual(row_fail.check, "[!]")
        self.assertEqual(row_fail.now, "just check FAILED")

    def test_merge_green_fail_closed_matrix(self) -> None:
        head = "a" * 40
        green_self = {
            "__typename": "CheckRun",
            "name": "self-check",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
        }
        green_other = {
            "__typename": "CheckRun",
            "name": "extra-lint",
            "status": "COMPLETED",
            "conclusion": "NEUTRAL",
        }
        green_status_ctx = {
            "__typename": "StatusContext",
            "context": "external",
            "state": "SUCCESS",
        }

        mg, ci, _ = watch.evaluate_pr_merge_green(
            make_pr(head_oid=head, rollup=[green_self, green_other, green_status_ctx]),
            has_worktree=True,
            dirty=0,
            head_sha=head,
            gh_status="ok",
        )
        self.assertEqual(mg, "YES")
        self.assertEqual(ci, "CI 3/3")

        cases = [
            ("draft", make_pr(head_oid=head, is_draft=True), 0, head),
            ("conflicting", make_pr(head_oid=head, mergeable="CONFLICTING"), 0, head),
            ("unknown_mergeable", make_pr(head_oid=head, mergeable="UNKNOWN"), 0, head),
            ("empty_rollup", make_pr(head_oid=head, rollup=[]), 0, head),
            (
                "pending_check",
                make_pr(
                    head_oid=head,
                    rollup=[
                        green_self,
                        {"__typename": "CheckRun", "name": "other", "status": "IN_PROGRESS", "conclusion": ""},
                    ],
                ),
                0,
                head,
            ),
            (
                "failing_check",
                make_pr(
                    head_oid=head,
                    rollup=[
                        green_self,
                        {"__typename": "CheckRun", "name": "other", "status": "COMPLETED", "conclusion": "FAILURE"},
                    ],
                ),
                0,
                head,
            ),
            ("missing_self_check", make_pr(head_oid=head, rollup=[green_other]), 0, head),
            (
                "self_check_skipped",
                make_pr(
                    head_oid=head,
                    rollup=[
                        {
                            "__typename": "CheckRun",
                            "name": "self-check",
                            "status": "COMPLETED",
                            "conclusion": "SKIPPED",
                        }
                    ],
                ),
                0,
                head,
            ),
            ("unpushed_head", make_pr(head_oid="b" * 40, rollup=[green_self]), 0, head),
            ("dirty_wt", make_pr(head_oid=head, rollup=[green_self]), 1, head),
            ("closed_pr", make_pr(head_oid=head, rollup=[green_self], state="CLOSED"), 0, head),
        ]
        for label, pr_obj, dirty, sha in cases:
            mg, _, _ = watch.evaluate_pr_merge_green(
                pr_obj, has_worktree=True, dirty=dirty, head_sha=sha, gh_status="ok"
            )
            self.assertEqual(mg, "NO", label)

        self.assertEqual(
            watch.evaluate_pr_merge_green(make_pr(head_oid=head), has_worktree=True, dirty=0, head_sha=head, gh_status="error")[0],
            "ERR",
        )
        self.assertEqual(
            watch.evaluate_pr_merge_green(make_pr(head_oid=head), has_worktree=True, dirty=0, head_sha=head, gh_status="offline")[0],
            "OFF",
        )
        self.assertEqual(
            watch.evaluate_pr_merge_green(make_pr(head_oid=head), has_worktree=True, dirty=0, head_sha=head, gh_status="pending")[0],
            "...",
        )

    def test_pr_only_row_and_bot_exclusion(self) -> None:
        human_pr = make_pr(number=101, branch="docs-polish", title="Polish docs (#54)", head_oid="c" * 40)
        bot_pr = make_pr(number=102, branch="dependabot/actions", title="Bump actions", head_oid="d" * 40, is_bot=True)

        rows = watch.collect_rows(self.repo, [human_pr, bot_pr], "ok", None)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.name, "docs-polish")
        self.assertEqual(row.issue, "#54")
        self.assertFalse(row.has_worktree)
        self.assertEqual((row.code, row.check, row.review, row.passed, row.pr), (" - ", " - ", " - ", " - ", "[x]"))
        self.assertIsNone(row.cycles)
        self.assertEqual(row.merge_green, "YES")
        self.assertEqual(row.base_ref, "main")
        self.assertEqual(row.head_oid, "c" * 40)

    def test_symlinks_rejected_fail_closed(self) -> None:
        now_ts = time.time()
        wt_real = self._add_worktree("s40-real")
        wt_link = self.repo / ".claude" / "worktrees" / "s41-symlink"
        wt_link.symlink_to(wt_real)
        rows = watch.collect_rows(self.repo, [], "offline", None, now_ts=now_ts)
        self.assertEqual([r.name for r in rows], ["s40-real"])

        head, tree = self._commit_file(wt_real, "x.txt", "x\n", "x")
        tdir = wt_real / ".judge-dev" / "review" / tree
        tdir.mkdir(parents=True)
        outside_check = self.tmp / "outside-check.json"
        outside_verdict = self.tmp / "outside-verdict.json"
        write_json(outside_check, self._check_marker(tree=tree, head=head, status="PASS", dirty=False, exit_code=0))
        write_json(
            outside_verdict,
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": tree,
                "round": 1,
                "verdict": "MERGE",
                "updated_at": iso_utc(now_ts),
            },
        )
        (tdir / "check.out").write_text("check: PASS\n", encoding="utf-8")
        (tdir / "verdict.md").write_text("# Merge Review Verdict: MERGE\n", encoding="utf-8")
        (tdir / "check.json").symlink_to(outside_check)
        (tdir / "verdict.json").symlink_to(outside_verdict)

        row = watch.inspect_worktree(wt_real, {}, None, "offline", now_ts, self.base_sha)
        assert row is not None
        self.assertEqual(row.check, "[ ]")
        self.assertEqual(row.review, "[ ]")
        self.assertEqual(row.passed, "[ ]")

        wt_devlink = self._add_worktree("s42-devlink")
        head2, tree2 = self._commit_file(wt_devlink, "y.txt", "y\n", "y")
        outside_dev = self.tmp / "outside-dev"
        write_json(
            outside_dev / "review" / tree2 / "check.json",
            self._check_marker(tree=tree2, head=head2, status="PASS", dirty=False, exit_code=0),
        )
        (wt_devlink / ".judge-dev").symlink_to(outside_dev)
        row2 = watch.inspect_worktree(wt_devlink, {}, None, "offline", now_ts, self.base_sha)
        assert row2 is not None
        self.assertEqual(row2.check, "[ ]")

    def test_cli_once_uniform_box_widths_c1_sanitization_and_json_schema(self) -> None:
        wt = self._add_worktree("s99-very-long-worktree-name-exceeding-col")
        head, tree = self._commit_file(wt, "a.txt", "a\n", "a")
        write_json(
            wt / ".judge-dev" / "review" / tree / "check.json",
            self._check_marker(tree=tree, head=head, status="PASS", dirty=False, exit_code=0),
        )
        write_json(
            wt / ".judge-dev" / "review" / tree / "verdict.json",
            {
                "schema": "bouncer-judge.verdict.v1",
                "tree": tree,
                "round": 1,
                "verdict": "MERGE",
                "updated_at": iso_utc(time.time()),
            },
        )

        res_once = subprocess.run(
            [sys.executable, "-B", str(WATCH_PY), "--once", "--offline", "--no-color", "--root", str(self.repo)],
            capture_output=True,
            text=True,
            env=clean_git_env(),
            timeout=10,
            check=True,
        )
        lines = res_once.stdout.splitlines()
        self.assertGreaterEqual(len(lines), 10)
        self.assertEqual({len(ln) for ln in lines}, {116}, res_once.stdout)
        self.assertIn("Ready to open PR", res_once.stdout)
        self.assertIn("[  ---  ]", res_once.stdout)

        # Verify both 7-bit C0 (\x1b) and 8-bit C1 (\x9b CSI) controls are sanitized and width stays 116
        rendered = watch.render_dashboard(
            watch.collect_rows(self.repo, [], "error", None),
            now_label="12:34:56\x1b[31m\x9b2JUTC",
            local_interval=2.0,
            gh_interval=15.0,
            gh_age=None,
            gh_status="error",
            gh_error="boom\x1b[2J\x9b31m\nnext",
            gh_fetching=False,
            sbx_enabled=False,
            sbx_status="off",
            sbx_sandbox="shell-bouncer-judge",
            tmux_sessions=None,
            interactive=False,
            use_color=False,
        )
        self.assertNotIn("\x1b", rendered)
        self.assertNotIn("\x9b", rendered)
        self.assertEqual({len(ln) for ln in rendered.splitlines()}, {116})

        res_json = subprocess.run(
            [sys.executable, "-B", str(WATCH_PY), "--json", "--offline", "--root", str(self.repo)],
            capture_output=True,
            text=True,
            env=clean_git_env(),
            timeout=10,
            check=True,
        )
        payload = json.loads(res_json.stdout)
        self.assertEqual(payload["schema"], "bouncer-judge.watch.v1")
        self.assertEqual(payload["gh_status"], "offline")
        self.assertEqual(payload["summary"]["total"], 1)
        self.assertEqual(len(payload["agents"]), 1)
        agent = payload["agents"][0]
        self.assertEqual(agent["code"], "[x]")
        self.assertEqual(agent["check"], "[x]")
        self.assertEqual(agent["review"], "[x]")
        self.assertEqual(agent["passed"], "[x]")
        self.assertEqual(agent["merge_green"], "OFF")
        self.assertEqual(agent["base_ref"], "")
        self.assertEqual(agent["head_oid"], "")

    def test_build_merge_command_strict_validation(self) -> None:
        sha = "a" * 40
        cmd = watch.build_merge_command(120, sha)
        self.assertEqual(
            cmd,
            [
                "gh", "api", "-X", "PUT",
                "repos/{owner}/{repo}/pulls/120/merge",
                "-f", "merge_method=merge",
                "-f", f"sha={sha}",
            ],
        )
        joined = " ".join(cmd).lower()
        for forbidden in ("bypass_rules", "--admin", "--auto", "--delete-branch", " -d", "squash", "rebase"):
            self.assertNotIn(forbidden, joined)

        for bad_num, bad_sha in (
            (0, sha),
            (-5, sha),
            (True, sha),
            ("120", sha),
            (None, sha),
            (120, ""),
            (120, "abc1234"),
            (120, "A" * 40),
            (120, "g" * 40),
            (120, "a" * 39),
            (120, "a" * 41),
            (120, None),
        ):
            with self.assertRaises(ValueError, msg=f"num={bad_num!r} sha={bad_sha!r}"):
                watch.build_merge_command(bad_num, bad_sha)  # type: ignore[arg-type]

    def test_can_merge_row_fail_closed_matrix(self) -> None:
        sha = "b" * 40
        base_row = lambda **kw: watch.AgentRow(
            name=kw.get("name", "s51"),
            branch=kw.get("branch", "s51-workflow-lock"),
            issue="#51",
            has_worktree=True,
            code="[x]",
            check="[x]",
            review="[x]",
            passed="[x]",
            pr="[x]",
            cycles=1,
            merge_green=kw.get("merge_green", "YES"),
            now="PR #120 (CI 1/1)",
            pr_number=kw.get("pr_number", 120),
            base_ref=kw.get("base_ref", "main"),
            head_oid=kw.get("head_oid", sha),
        )
        self.assertTrue(watch.can_merge_row(base_row(), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(merge_green="NO"), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(merge_green="ERR"), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(merge_green="OFF"), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(merge_green="..."), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(merge_green="DONE"), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(pr_number=None), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(pr_number=0), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(pr_number=True), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(head_oid=""), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(head_oid="short"), set(), set()))
        self.assertFalse(watch.can_merge_row(base_row(), {120}, set()))
        self.assertFalse(watch.can_merge_row(base_row(), set(), {120}))

    def test_navigation_tab_shift_tab_arrows_and_stable_key_persistence(self) -> None:
        sha1, sha2 = "1" * 40, "2" * 40
        mk = lambda name, branch, pr_num, mg, oid="": watch.AgentRow(
            name, branch, "", True, "[x]", "[x]", "[x]", "[x]", "[x]" if pr_num else "[ ]",
            1, mg, "", pr_num, base_ref="main", head_oid=oid,
        )
        rows = [
            mk("a", "b-a", 101, "NO", sha1),
            mk("b", "b-b", 102, "YES", sha1),
            mk("c", "b-c", None, "NO", ""),
            mk("d", "b-d", 104, "YES", sha2),
        ]

        # Tab jumps merge-ready rows only and wraps
        sel = watch.move_selection(rows, None, direction=1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-b", 102))
        sel = watch.move_selection(rows, sel, direction=1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-d", 104))
        sel = watch.move_selection(rows, sel, direction=1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-b", 102))

        # Shift-Tab wraps backwards across merge-ready rows
        sel = watch.move_selection(rows, sel, direction=-1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-d", 104))
        self.assertEqual(
            watch.move_selection(rows, None, direction=-1, merge_only=True, merging_prs=set(), merged_prs=set()),
            ("b-d", 104),
        )

        # Up/Down cycle all rows
        sel = watch.move_selection(rows, ("b-b", 102), direction=1, merge_only=False, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-c", None))
        sel = watch.move_selection(rows, ("b-a", 101), direction=-1, merge_only=False, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel, ("b-d", 104))

        # No merge-ready rows -> Tab falls back to cycling all rows
        no_green = [mk("a", "b-a", 101, "NO", sha1), mk("c", "b-c", None, "NO", "")]
        sel_ng = watch.move_selection(no_green, None, direction=1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel_ng, ("b-a", 101))
        sel_ng = watch.move_selection(no_green, sel_ng, direction=1, merge_only=True, merging_prs=set(), merged_prs=set())
        self.assertEqual(sel_ng, ("b-c", None))

        # Stable key persistence: inserting a row above keeps selection on ("b-b", 102)
        shifted = [mk("x", "b-x", 100, "YES", sha2)] + rows
        self.assertEqual(watch.resolve_selected_index(shifted, ("b-b", 102)), 2)
        # Removing selected row returns None (never silently shifts onto a different PR)
        removed = [r for r in rows if r.pr_number != 102]
        self.assertIsNone(watch.resolve_selected_index(removed, ("b-b", 102)))

    def test_inline_confirm_state_machine_and_head_drift_guard(self) -> None:
        sha1, sha2 = "c" * 40, "d" * 40
        r_no = watch.AgentRow("s31", "s31-enum", "#31", True, "[x]", "[ ]", "[ ]", "[ ]", "[x]", 1, "NO", "", 126, base_ref="main", head_oid=sha1)
        r_main = watch.AgentRow("s51", "s51-workflow-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "", 120, base_ref="main", head_oid=sha1)
        r_stack = watch.AgentRow("tui", "watch-agents-tui", "", True, "[x]", "[x]", "[x]", "[x]", "[x]", 2, "YES", "", 129, base_ref="watch-markers", head_oid=sha2)
        rows = [r_no, r_main, r_stack]

        # Enter with no selection -> refused with toast
        _, pm, toast, act = watch.handle_key_event("ENTER", rows, None, None, set(), set())
        self.assertIsNone(pm)
        self.assertIsNone(act)
        self.assertIn("No merge-ready PR selected", toast or "")

        # Enter on non-YES row -> refused with toast
        _, pm, toast, act = watch.handle_key_event("ENTER", rows, ("s31-enum", 126), None, set(), set())
        self.assertIsNone(pm)
        self.assertIsNone(act)
        self.assertIn("Cannot merge #126: not MERGE GREEN", toast or "")

        # Enter / m / Space on mergeable row -> opens PendingMerge
        _, pm, _, act = watch.handle_key_event("m", rows, ("s51-workflow-lock", 120), None, set(), set())
        assert pm is not None
        self.assertIsNone(act)
        self.assertEqual(pm, watch.PendingMerge(120, "s51-workflow-lock", "main", sha1))
        self.assertIn("CONFIRM MERGE #120 (s51-workflow-lock -> main @ ccccccc)? [y] Merge  [n/Esc] Cancel", watch.format_confirm_prompt(pm))
        _, pm_spc, _, act_spc = watch.handle_key_event(" ", rows, ("s51-workflow-lock", 120), None, set(), set())
        self.assertEqual(pm_spc, pm)
        self.assertIsNone(act_spc)

        # Space on a DONE row explains it is already merged
        r_done = watch.AgentRow("s51", "s51-workflow-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "DONE", "MERGED #120 (rm wt)", 120, head_oid=sha1)
        _, pm_done, toast_done, act_done = watch.handle_key_event(" ", [r_done], ("s51-workflow-lock", 120), None, set(), set())
        self.assertIsNone(pm_done)
        self.assertIsNone(act_done)
        self.assertEqual(toast_done, "PR #120 already merged")

        # Stacked PR confirm prompt shows stacked warning and keeps [y]/[n/Esc] visible even on long branch names
        pm_stack = watch.PendingMerge(129, "very-long-stacked-branch-name-exceeding-limit", "watch-markers-long-base", sha2)
        prompt_stack = watch.format_confirm_prompt(pm_stack)
        self.assertTrue(prompt_stack.startswith("CONFIRM STACKED MERGE #129 "))
        self.assertTrue(prompt_stack.endswith("? [y] Merge  [n/Esc] Cancel"))
        self.assertLessEqual(len(prompt_stack) + 2, 114)

        # Any key other than y/Y (including Space) cancels immediately
        for cancel_key in ("n", "ESC", "q", "TAB", "DOWN", " "):
            _, pm2, toast2, act2 = watch.handle_key_event(cancel_key, rows, ("s51-workflow-lock", 120), pm, set(), set())
            self.assertIsNone(pm2, cancel_key)
            self.assertIsNone(act2, cancel_key)
            self.assertEqual(toast2, "Merge cancelled")

        # Confirm 'y' fails closed if head_oid drifted while confirm bar was open
        r_drifted = watch.AgentRow("s51", "s51-workflow-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "", 120, base_ref="main", head_oid="e" * 40)
        _, pm3, toast3, act3 = watch.handle_key_event("y", [r_no, r_drifted], ("s51-workflow-lock", 120), pm, set(), set())
        self.assertIsNone(pm3)
        self.assertIsNone(act3)
        self.assertIn("aborted", toast3 or "")

        # Confirm 'y' fails closed if merge_green flipped to NO while confirm bar was open
        r_flipped = watch.AgentRow("s51", "s51-workflow-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "NO", "", 120, base_ref="main", head_oid=sha1)
        _, pm4, toast4, act4 = watch.handle_key_event("y", [r_no, r_flipped], ("s51-workflow-lock", 120), pm, set(), set())
        self.assertIsNone(pm4)
        self.assertIsNone(act4)
        self.assertIn("aborted", toast4 or "")

        # Confirm 'y' fails closed if base_ref drifted while confirm bar was open
        r_retargeted = watch.AgentRow("s51", "s51-workflow-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "", 120, base_ref="other-base", head_oid=sha1)
        _, pm4b, toast4b, act4b = watch.handle_key_event("y", [r_no, r_retargeted], ("s51-workflow-lock", 120), pm, set(), set())
        self.assertIsNone(pm4b)
        self.assertIsNone(act4b)
        self.assertIn("aborted", toast4b or "")

        # Confirm 'y' succeeds when PR is still YES with exact matching head_oid and base_ref
        _, pm5, toast5, act5 = watch.handle_key_event("y", rows, ("s51-workflow-lock", 120), pm, set(), set())
        self.assertIsNone(pm5)
        self.assertEqual(act5, ("merge", pm))
        self.assertIn("Merging PR #120", toast5 or "")

    def test_read_key_escape_sequences_and_render_interactive_widths(self) -> None:
        # Test multi-byte ANSI escape parsing via pipe
        for raw_bytes, expected in (
            (b"\t", "TAB"),
            (b"\x1b[Z", "SHIFT_TAB"),
            (b"\x1b[A", "UP"),
            (b"\x1b[B", "DOWN"),
            (b"\x1b", "ESC"),
            (b"\x1b[1~", "ESC"),
            (b"\r", "ENTER"),
            (b" ", " "),
            (b"\x03", "CTRL_C"),
            (b"y", "y"),
            (b"\xff", "OTHER"),
        ):
            r_fd, w_fd = os.pipe()
            try:
                os.write(w_fd, raw_bytes)
                os.close(w_fd)
                w_fd = -1
                self.assertEqual(watch.read_key(r_fd), expected, repr(raw_bytes))
                # Ensure no leftover trailing bytes (e.g. '~' after '\x1b[1~')
                self.assertEqual(watch.read_key(r_fd), "", repr(raw_bytes))
            finally:
                os.close(r_fd)
                if w_fd >= 0:
                    os.close(w_fd)

        # Render interactive dashboard with all button states, spinner, confirm bar, and toast
        sha = "f" * 40
        rows = [
            watch.AgentRow("s51", "s51-lock", "#51", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "PR #120 (CI 1/1)", 120, base_ref="main", head_oid=sha),
            watch.AgentRow("s30", "s30-guard", "#30", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "PR #123 (CI 1/1)", 123, base_ref="main", head_oid=sha),
            watch.AgentRow("s35", "s35-diag", "#35", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "PR #124 (CI 1/1)", 124, base_ref="main", head_oid=sha),
            watch.AgentRow("s31", "s31-enum", "#31", True, "[x]", "[ ]", "[ ]", "[ ]", "[x]", 1, "NO", "PR #126 (CI 0/1 FAIL)", 126, base_ref="main", head_oid=sha),
        ]
        pm = watch.PendingMerge(120, "s51-lock", "main", sha)
        out_confirm = watch.render_dashboard(
            rows, now_label="16:50:00 PST", gh_status="ok", gh_age=2.0, gh_fetching=True,
            interactive=True, use_color=False, selected_key=("s51-lock", 120),
            pending_merge=pm, merging_prs={123}, merged_prs={124}, spinner_idx=1,
        )
        self.assertEqual({len(ln) for ln in out_confirm.splitlines()}, {116}, out_confirm)
        self.assertIn("|> s51", out_confirm)
        self.assertIn("[ MERGE ]", out_confirm)
        self.assertIn("[MERGING]", out_confirm)
        self.assertIn("[MERGED ]", out_confirm)
        self.assertIn("[  ---  ]", out_confirm)
        self.assertIn("CONFIRM MERGE #120", out_confirm)
        self.assertIn("gh: refreshing... /", out_confirm)

        out_toast = watch.render_dashboard(
            rows, now_label="16:50:01 PST", gh_status="ok", gh_age=0.0,
            interactive=True, use_color=False, selected_key=("s51-lock", 120),
            toast="Merged PR #124 (s35-diag) — refreshing GitHub...",
        )
        self.assertEqual({len(ln) for ln in out_toast.splitlines()}, {116}, out_toast)
        self.assertIn("Merged PR #124", out_toast)

        # --once mode renders no cursor '>' and no confirm prompt
        out_once = watch.render_dashboard(
            rows, now_label="16:50 PST", gh_status="ok", gh_age=0.0,
            interactive=False, use_color=False, selected_key=("s51-lock", 120), pending_merge=pm,
        )
        self.assertEqual({len(ln) for ln in out_once.splitlines()}, {116}, out_once)
        self.assertNotIn("|> ", out_once)
        self.assertNotIn("CONFIRM MERGE", out_once)

    def test_cli_validation_non_utf8_run_cmd_and_live_state_guards(self) -> None:
        # Reject nan/inf/non-positive intervals and leading-dash / empty sandbox names
        for bad_args in (
            ["--once", "--offline", "--interval", "nan"],
            ["--once", "--offline", "--interval", "inf"],
            ["--once", "--offline", "--gh-interval", "-1"],
            ["--once", "--offline", "--sbx-interval", "nan"],
            ["--once", "--offline", "--sandbox=-bad"],
            ["--once", "--offline", "--sandbox", ""],
        ):
            res = subprocess.run(
                [sys.executable, "-B", str(WATCH_PY), *bad_args],
                capture_output=True, text=True, env=clean_git_env(), timeout=10, check=False,
            )
            self.assertEqual(res.returncode, 64, bad_args)
        # Env-var SBX_SANDBOX starting with '-' is also rejected with exit 64
        res_env_sbx = subprocess.run(
            [sys.executable, "-B", str(WATCH_PY), "--once", "--offline"],
            capture_output=True, text=True, env=clean_git_env({"SBX_SANDBOX": "-bad"}), timeout=10, check=False,
        )
        self.assertEqual(res_env_sbx.returncode, 64)

        # run_cmd passes stdin=DEVNULL (subprocess sees immediate EOF) and handles non-UTF-8 stdout with errors="replace"
        rc_eof, out_eof, _ = watch.run_cmd([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"])
        self.assertEqual(rc_eof, 0)
        self.assertEqual(out_eof.strip(), "''")
        orig_sp_run = watch.subprocess.run
        seen_stdin: list[object] = []
        try:
            def spy_run(*a, **kw):
                seen_stdin.append(kw.get("stdin"))
                return orig_sp_run(*a, **kw)
            watch.subprocess.run = spy_run
            watch.run_cmd([sys.executable, "-c", "pass"])
            self.assertEqual(seen_stdin, [subprocess.DEVNULL])
        finally:
            watch.subprocess.run = orig_sp_run

        rc, out, _ = watch.run_cmd([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfe\\n')"])
        self.assertEqual(rc, 0)
        self.assertIn("ok", out)
        self.assertIn("\ufffd", out)

        # Off-thread start_local_fetch populates state.rows and resets local_fetching
        self._add_worktree("s90-async-test")
        st = watch.LiveState(offline=True, sbx_enabled=False)
        st.start_local_fetch(self.repo)
        self.assertTrue(st.redraw_event.wait(timeout=5.0))
        with st.lock:
            self.assertFalse(st.local_fetching)
            self.assertEqual([r.name for r in st.rows], ["s90-async-test"])

        # sbx worker must not overwrite off/None if user toggled sbx_enabled=False mid-flight
        gate = watch.threading.Event()
        orig_fetch_tmux = watch.fetch_tmux_sessions
        try:
            def slow_tmux(_sandbox: str):
                gate.wait(timeout=5.0)
                return "ok", {"judge-s90-async-test"}, ""
            watch.fetch_tmux_sessions = slow_tmux
            st2 = watch.LiveState(offline=False, sbx_enabled=True)
            st2.start_fetch("sbx", "shell-bouncer-judge")
            st2.toggle_sbx()  # disables sbx while worker is in flight
            gate.set()
            self.assertTrue(st2.redraw_event.wait(timeout=5.0))
            deadline = time.monotonic() + 5.0
            while st2.sbx_fetching and time.monotonic() < deadline:
                time.sleep(0.02)
            with st2.lock:
                self.assertFalse(st2.sbx_fetching)
                self.assertEqual(st2.sbx_status, "off")
                self.assertIsNone(st2.tmux_sessions)
        finally:
            watch.fetch_tmux_sessions = orig_fetch_tmux

        # Exception inside gh worker resets gh_fetching via try/finally
        orig_fetch_prs = watch.fetch_open_prs
        orig_fetch_closed = watch.fetch_closed_prs
        try:
            def boom_prs(_root):
                raise RuntimeError("boom")
            watch.fetch_open_prs = boom_prs
            watch.fetch_closed_prs = lambda _root: ("ok", [], "")
            st3 = watch.LiveState(offline=False, sbx_enabled=False)
            st3.start_fetch("gh", self.repo)
            self.assertTrue(st3.redraw_event.wait(timeout=5.0))
            deadline = time.monotonic() + 5.0
            while st3.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.02)
            with st3.lock:
                self.assertFalse(st3.gh_fetching)
                self.assertEqual(st3.gh_status, "error")
                self.assertIn("boom", st3.gh_error)
        finally:
            watch.fetch_open_prs = orig_fetch_prs
            watch.fetch_closed_prs = orig_fetch_closed

        # Mocked LiveState.start_merge: verifies exact REST API build_merge_command args, JSON merged=false fail-closed, error extraction, and finally cleanup
        orig_run_cmd = watch.run_cmd
        orig_fetch_prs2 = watch.fetch_open_prs
        orig_fetch_closed2 = watch.fetch_closed_prs
        recorded_cmds: list[list[str]] = []
        try:
            sha = "a" * 40
            def fake_run_ok(cmd, cwd=None, timeout=10.0):
                recorded_cmds.append(list(cmd))
                return 0, json.dumps({"sha": sha, "merged": True, "message": "Pull Request successfully merged"}), ""
            watch.run_cmd = fake_run_ok
            watch.fetch_open_prs = lambda _root: ("ok", [], "")
            watch.fetch_closed_prs = lambda _root: ("ok", [], "")
            st4 = watch.LiveState(offline=False, sbx_enabled=False)
            st4.start_merge(watch.PendingMerge(120, "s51-lock", "main", sha), self.repo)
            deadline = time.monotonic() + 5.0
            while (120 in st4.merging_prs or not st4.toast.startswith("Merged PR #120")) and time.monotonic() < deadline:
                time.sleep(0.02)
            # Wait for background gh refresh to finish and verify merged_prs/session_merged stay sticky!
            while st4.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(
                recorded_cmds,
                [["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/120/merge", "-f", "merge_method=merge", "-f", f"sha={sha}"]],
            )
            with st4.lock:
                self.assertNotIn(120, st4.merging_prs)
                self.assertIn(120, st4.merged_prs)
                self.assertEqual(st4.session_merged.get(120), ("s51-lock", sha, "#51"))
                self.assertIn("Merged PR #120", st4.toast)

            def fake_run_fail(cmd, cwd=None, timeout=10.0):
                return 1, '{"message": "Head commit mismatch\\u001b[31m"}', "Working...\ngh: Head commit mismatch (HTTP 409)\n"
            watch.run_cmd = fake_run_fail
            st5 = watch.LiveState(offline=True, sbx_enabled=False)
            st5.start_merge(watch.PendingMerge(121, "s117-glide", "main", sha), self.repo)
            deadline = time.monotonic() + 5.0
            while (121 in st5.merging_prs or "failed:" not in st5.toast) and time.monotonic() < deadline:
                time.sleep(0.02)
            with st5.lock:
                self.assertNotIn(121, st5.merging_prs)
                self.assertNotIn(121, st5.merged_prs)
                self.assertNotIn(121, st5.session_merged)
                self.assertIn("Merge #121 failed: Head commit mismatch", st5.toast)
                self.assertNotIn("\x1b", st5.toast)

            # Fail-closed when gh api exits 0 with {"merged": false, "message": ...}
            def fake_run_merged_false(cmd, cwd=None, timeout=10.0):
                return 0, '{"merged": false, "message": "Pull Request is not mergeable"}', ""
            watch.run_cmd = fake_run_merged_false
            st6 = watch.LiveState(offline=True, sbx_enabled=False)
            st6.start_merge(watch.PendingMerge(122, "s118-test", "main", sha), self.repo)
            deadline = time.monotonic() + 5.0
            while (122 in st6.merging_prs or "failed:" not in st6.toast) and time.monotonic() < deadline:
                time.sleep(0.02)
            with st6.lock:
                self.assertNotIn(122, st6.merging_prs)
                self.assertNotIn(122, st6.merged_prs)
                self.assertNotIn(122, st6.session_merged)
                self.assertIn("Merge #122 failed: Pull Request is not mergeable", st6.toast)
        finally:
            watch.run_cmd = orig_run_cmd
            watch.fetch_open_prs = orig_fetch_prs2
            watch.fetch_closed_prs = orig_fetch_closed2

    def test_plan_merge_order_topological_and_fail_closed(self) -> None:
        sha = "a" * 40
        mk = lambda num, branch, base, mg="YES": watch.AgentRow(
            branch, branch, "", False, " - ", " - ", " - ", " - ", "[x]",
            None, mg, "", num, base_ref=base, head_oid=sha,
        )
        rows = [
            mk(130, "watch-polish", "watch-agents-tui"),
            mk(123, "s30-guard", "main"),
            mk(129, "watch-agents-tui", "watch-markers"),
            mk(120, "s51-lock", "main"),
            mk(128, "watch-markers", "main"),
            # Orphan stacked PR whose parent isn't green (plus its descendant)
            mk(131, "parent-ungreen", "main", mg="NO"),
            mk(132, "orphan-child", "parent-ungreen"),
            mk(133, "orphan-grandchild", "orphan-child"),
            # Cycle (neither targets main)
            mk(140, "cyc-a", "cyc-b"),
            mk(141, "cyc-b", "cyc-a"),
            # Empty base_ref (fail-closed)
            mk(142, "no-base", ""),
            # Duplicate branch (lowest PR# wins deterministically)
            mk(150, "s51-lock", "main"),
        ]
        plan = watch.plan_merge_order(rows, set(), set())
        self.assertEqual([r.pr_number for r in plan], [120, 123, 128, 129, 130])

        # Excluding parent #128 (e.g. already merging) also excludes stacked #129 and #130
        plan_no_128 = watch.plan_merge_order(rows, {128}, set())
        self.assertEqual([r.pr_number for r in plan_no_128], [120, 123])

    def test_merge_all_navigation_confirm_and_format(self) -> None:
        sha1, sha2, sha3 = "1" * 40, "2" * 40, "3" * 40
        mk = lambda num, branch, base, oid, mg="YES": watch.AgentRow(
            branch, branch, "", False, " - ", " - ", " - ", " - ", "[x]",
            None, mg, "", num, base_ref=base, head_oid=oid,
        )
        rows = [
            mk(120, "s51-lock", "main", sha1, "YES"),
            mk(126, "s31-enum", "main", sha1, "NO"),
            mk(128, "watch-markers", "main", sha2, "YES"),
            mk(129, "watch-agents-tui", "watch-markers", sha3, "YES"),
        ]

        # Tab cycles green rows AND MERGE_ALL_KEY, wrapping cleanly; Shift-Tab goes backwards
        sel = None
        visited = []
        for _ in range(5):
            sel, _, _, _ = watch.handle_key_event("TAB", rows, sel, None, set(), set())
            visited.append(sel)
        self.assertEqual(
            visited,
            [("s51-lock", 120), ("watch-markers", 128), ("watch-agents-tui", 129), watch.MERGE_ALL_KEY, ("s51-lock", 120)],
        )
        sel_back, _, _, _ = watch.handle_key_event("SHIFT_TAB", rows, ("s51-lock", 120), None, set(), set())
        self.assertEqual(sel_back, watch.MERGE_ALL_KEY)

        # Hotkey 'a' focuses MERGE_ALL_KEY and opens PendingMergeAll in topological order
        sel_a, pm_all, _, act = watch.handle_key_event("a", rows, None, None, set(), set())
        self.assertEqual(sel_a, watch.MERGE_ALL_KEY)
        self.assertIsInstance(pm_all, watch.PendingMergeAll)
        assert isinstance(pm_all, watch.PendingMergeAll)
        self.assertIsNone(act)
        self.assertEqual([it.pr_number for it in pm_all.items], [120, 128, 129])

        # Enter and Space while MERGE_ALL_KEY is focused both open PendingMergeAll
        _, pm_enter, _, _ = watch.handle_key_event("ENTER", rows, watch.MERGE_ALL_KEY, None, set(), set())
        self.assertEqual(pm_enter, pm_all)
        _, pm_space, _, _ = watch.handle_key_event(" ", rows, watch.MERGE_ALL_KEY, None, set(), set())
        self.assertEqual(pm_space, pm_all)

        # Format short & long (15 PRs) confirmation prompts within max_width=112
        short_p = watch.format_confirm_all_prompt(pm_all.items, 112)
        self.assertEqual(short_p, "CONFIRM MERGE ALL (3): #120 -> #128 -> #129  [y] Run  [n/Esc] Cancel")
        many_items = tuple(watch.PendingMerge(100 + i, f"b-{i}", "main", sha1) for i in range(15))
        long_p = watch.format_confirm_all_prompt(many_items, 112)
        self.assertLessEqual(len(long_p), 112, long_p)
        self.assertTrue(long_p.startswith("CONFIRM MERGE ALL (15): "))
        self.assertTrue(long_p.endswith("  [y] Run  [n/Esc] Cancel"))
        self.assertIn("#114", long_p)

        # Cancel on n/Esc/q/Space (Space must never confirm!)
        for ck in ("n", "ESC", "q", " "):
            _, pm_c, toast_c, act_c = watch.handle_key_event(ck, rows, watch.MERGE_ALL_KEY, pm_all, set(), set())
            self.assertIsNone(pm_c)
            self.assertIsNone(act_c)
            self.assertEqual(toast_c, "Merge All cancelled")

        # Drift check: 'y' aborts if any queued PR's head_oid changed
        drifted_rows = [rows[0], rows[1], rows[2], mk(129, "watch-agents-tui", "watch-markers", "9" * 40, "YES")]
        _, pm_d, toast_d, act_d = watch.handle_key_event("y", drifted_rows, watch.MERGE_ALL_KEY, pm_all, set(), set())
        self.assertIsNone(pm_d)
        self.assertIsNone(act_d)
        self.assertIn("aborted", toast_d or "")

        # Confirm 'y' succeeds when unchanged
        _, pm_ok, _, act_ok = watch.handle_key_event("y", rows, watch.MERGE_ALL_KEY, pm_all, set(), set())
        self.assertIsNone(pm_ok)
        self.assertEqual(act_ok, ("merge_all", pm_all))

        # Stop hotkey while active, and no merge-ready PRs toast
        _, _, toast_stop, act_stop = watch.handle_key_event("x", rows, None, None, set(), set(), merge_all_active=True)
        self.assertEqual(act_stop, ("stop_merge_all", None))
        self.assertIn("Stopping Merge All", toast_stop or "")
        _, pm_none, toast_none, _ = watch.handle_key_event("a", [rows[1]], None, None, set(), set())
        self.assertIsNone(pm_none)
        self.assertIn("No merge-ready PRs", toast_none or "")

        # Render all new interactive footer/toolbar states at exact width 116
        for label, extra in (
            ("focused_btn", {"selected_key": watch.MERGE_ALL_KEY}),
            ("disabled_btn", {"rows_override": [rows[1]]}),
            ("confirm_all", {"selected_key": watch.MERGE_ALL_KEY, "pending_merge": watch.PendingMergeAll(many_items)}),
            ("running_queue", {"merge_all_active": True, "merge_all_progress": "Merge All 2/10: merging #121...", "merging_prs": {121}}),
        ):
            r_list = extra.pop("rows_override", rows)
            out = watch.render_dashboard(r_list, now_label="17:15:00 PST", gh_status="ok", gh_age=1.0, interactive=True, use_color=False, **extra)
            self.assertEqual({len(ln) for ln in out.splitlines()}, {116}, f"{label}\n{out}")
            if label == "focused_btn":
                self.assertIn(">[ MERGE ALL (3) ]<", out)
                self.assertIn("Order: #120 -> #128 -> #129", out)
            elif label == "disabled_btn":
                self.assertIn("[ MERGE ALL (0) ]", out)
            elif label == "confirm_all":
                self.assertIn("CONFIRM MERGE ALL (15):", out)
            elif label == "running_queue":
                self.assertIn("[ MERGING 2/10... ]", out)
                self.assertIn("[x/Esc] Stop queue", out)

    def test_start_merge_all_stacked_wave_conflict_and_cancel(self) -> None:
        sha1, sha2, sha3 = "1" * 40, "2" * 40, "3" * 40
        orig_fetch_single = watch.fetch_single_pr
        orig_run_cmd = watch.run_cmd
        orig_fetch_prs = watch.fetch_open_prs
        orig_fetch_closed = watch.fetch_closed_prs
        try:
            # 1. Stacked wave: #120 (main) -> #128 (main) -> #129 (retargets watch-markers -> main, UNKNOWN -> MERGEABLE)
            merged_cmds: list[list[str]] = []
            pr129_polls = iter([
                ("ok", make_pr(129, branch="watch-agents-tui", head_oid=sha3, mergeable="MERGEABLE") | {"baseRefName": "watch-markers"}, ""),
                ("ok", make_pr(129, branch="watch-agents-tui", head_oid=sha3, mergeable="UNKNOWN") | {"baseRefName": "main"}, ""),
                ("ok", make_pr(129, branch="watch-agents-tui", head_oid=sha3, mergeable="MERGEABLE") | {"baseRefName": "main"}, ""),
            ])
            def fake_single_1(_root, num):
                if num == 120:
                    return "ok", make_pr(120, branch="s51-lock", head_oid=sha1), ""
                if num == 128:
                    return "ok", make_pr(128, branch="watch-markers", head_oid=sha2), ""
                if num == 129:
                    return next(pr129_polls)
                return "error", None, "unexpected"
            def fake_run_1(cmd, cwd=None, timeout=10.0):
                merged_cmds.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = fake_single_1
            watch.run_cmd = fake_run_1
            watch.fetch_open_prs = lambda _root: ("ok", [], "")
            watch.fetch_closed_prs = lambda _root: ("ok", [], "")

            st = watch.LiveState(offline=False, sbx_enabled=False)
            items = (
                watch.PendingMerge(120, "s51-lock", "main", sha1),
                watch.PendingMerge(128, "watch-markers", "main", sha2),
                watch.PendingMerge(129, "watch-agents-tui", "watch-markers", sha3),
            )
            st.start_merge_all(items, self.repo, wait_timeout=1.0, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertFalse(st.merge_all_active)
            self.assertEqual(
                merged_cmds,
                [
                    ["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/120/merge", "-f", "merge_method=merge", "-f", f"sha={sha1}"],
                    ["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/128/merge", "-f", "merge_method=merge", "-f", f"sha={sha2}"],
                    ["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/129/merge", "-f", "merge_method=merge", "-f", f"sha={sha3}"],
                ],
            )
            with st.lock:
                self.assertEqual(st.merging_prs, set())
                self.assertEqual(st.merged_prs, {120, 128, 129})
                self.assertEqual(set(st.session_merged.keys()), {120, 128, 129})
                self.assertEqual(st.toast, "Merge All done: 3 merged")

            # 2. Mid-batch conflict on #121 skips #121 AND its stacked child #130, while merging independent #122
            merged_cmds2: list[list[str]] = []
            checked_nums: list[int] = []
            def fake_single_2(_root, num):
                checked_nums.append(num)
                if num == 121:
                    return "ok", make_pr(121, branch="feat-parent", head_oid=sha1, mergeable="CONFLICTING"), ""
                if num == 122:
                    return "ok", make_pr(122, branch="feat-indep", head_oid=sha2, mergeable="MERGEABLE"), ""
                raise AssertionError(f"should not check child PR #{num}")
            def fake_run_2(cmd, cwd=None, timeout=10.0):
                merged_cmds2.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = fake_single_2
            watch.run_cmd = fake_run_2

            st2 = watch.LiveState(offline=True, sbx_enabled=False)
            items2 = (
                watch.PendingMerge(121, "feat-parent", "main", sha1),
                watch.PendingMerge(122, "feat-indep", "main", sha2),
                watch.PendingMerge(130, "feat-child", "feat-parent", sha3),
            )
            st2.start_merge_all(items2, self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st2.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(checked_nums, [121, 122])
            self.assertEqual(
                merged_cmds2,
                [["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/122/merge", "-f", "merge_method=merge", "-f", f"sha={sha2}"]],
            )
            with st2.lock:
                self.assertIn("1 merged, 2 skipped", st2.toast)
                self.assertIn("#121 CI 1/1 CONFL", st2.toast)
                self.assertIn("#130 parent", st2.toast)

            # 3. Cancel mid-batch stops cleanly after current PR
            merged_cmds3: list[list[str]] = []
            st3 = watch.LiveState(offline=True, sbx_enabled=False)
            def fake_single_3(_root, num):
                return "ok", make_pr(num, branch=f"b-{num}", head_oid=sha1, mergeable="MERGEABLE"), ""
            def fake_run_3(cmd, cwd=None, timeout=10.0):
                merged_cmds3.append(list(cmd))
                st3.stop_merge_all()
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = fake_single_3
            watch.run_cmd = fake_run_3

            items3 = (
                watch.PendingMerge(120, "b-120", "main", sha1),
                watch.PendingMerge(121, "b-121", "main", sha1),
                watch.PendingMerge(122, "b-122", "main", sha1),
            )
            st3.start_merge_all(items3, self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st3.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(merged_cmds3), 1)
            with st3.lock:
                self.assertEqual(st3.toast, "Merge All stopped: 1 merged, 0 skipped, 2 cancelled")

            # 4. Dirty local worktree on PR branch fails closed (skips with unpushed, never merges)
            wt_dirty = self._add_worktree("feat-dirty")
            dirty_head, _ = self._commit_file(wt_dirty, "d.txt", "v1\n", "v1")
            (wt_dirty / "d.txt").write_text("v2-dirty\n", encoding="utf-8")
            merged_cmds4: list[list[str]] = []
            def fake_run_4(cmd, cwd=None, timeout=10.0):
                if cmd and cmd[0] == "git":
                    return orig_run_cmd(cmd, cwd=cwd, timeout=timeout)
                merged_cmds4.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = lambda _r, num: ("ok", make_pr(num, branch="feat-dirty", head_oid=dirty_head), "")
            watch.run_cmd = fake_run_4
            st4 = watch.LiveState(offline=True, sbx_enabled=False)
            st4.start_merge_all((watch.PendingMerge(125, "feat-dirty", "main", dirty_head),), self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st4.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(merged_cmds4, [])
            with st4.lock:
                self.assertIn("#125 unpushed", st4.toast)

            # 5. Fail-closed in start_merge_all when gh api returns rc=0 with {"merged": false, ...}
            def fake_run_5(cmd, cwd=None, timeout=10.0):
                return 0, '{"merged": false, "message": "Base branch modified"}', ""
            watch.fetch_single_pr = lambda _r, num: ("ok", make_pr(num, branch=f"p-{num}", head_oid=sha1), "")
            watch.run_cmd = fake_run_5
            st5 = watch.LiveState(offline=True, sbx_enabled=False)
            items5 = (
                watch.PendingMerge(140, "p-140", "main", sha1),
                watch.PendingMerge(141, "p-141", "p-140", sha2),
            )
            st5.start_merge_all(items5, self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st5.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            with st5.lock:
                self.assertEqual(st5.merged_prs, set())
                self.assertEqual(st5.session_merged, {})
                self.assertIn("0 merged, 2 skipped", st5.toast)
                self.assertIn("#140 Base branch modified", st5.toast)
                self.assertIn("#141 parent", st5.toast)

            # 6. start_merge_all preserves pre-existing merging_prs skipped as busy (only removes PRs it added)
            st6 = watch.LiveState(offline=True, sbx_enabled=False)
            with st6.lock:
                st6.merging_prs.add(150)
            st6.start_merge_all((watch.PendingMerge(150, "p-150", "main", sha1),), self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st6.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            with st6.lock:
                self.assertIn(150, st6.merging_prs)
                self.assertIn("#150 busy", st6.toast)
        finally:
            watch.fetch_single_pr = orig_fetch_single
            watch.run_cmd = orig_run_cmd
            watch.fetch_open_prs = orig_fetch_prs
            watch.fetch_closed_prs = orig_fetch_closed

    def test_extract_gh_error_and_sticky_merged_state(self) -> None:
        # extract_gh_error: JSON message on stdout (sanitized), skipping Working... on stderr, fallback to out / exit rc
        self.assertEqual(
            watch.extract_gh_error('{"message": "Pull Request is not mergeable\\u001b[31m\\u009b2J"}', "Working...\ngh: HTTP 405\n", 1),
            "Pull Request is not mergeable [31m 2J",
        )
        self.assertEqual(
            watch.extract_gh_error("", "Working...\r\nWorking...\ngh: Pull Request is not mergeable (HTTP 405)\n", 1),
            "gh: Pull Request is not mergeable (HTTP 405)",
        )
        self.assertEqual(
            watch.extract_gh_error("plain stdout err\nsecond line", "Working...\n", 1),
            "plain stdout err",
        )
        self.assertEqual(watch.extract_gh_error("", "Working...\n  \n", 42), "exit 42")
        self.assertEqual(watch.extract_gh_error('{"merged": false}', "", 0), '{"merged": false}')

        # merge_succeeded: strictly requires rc == 0 + JSON dict with merged is True (fails closed otherwise)
        self.assertEqual(watch.merge_succeeded(0, '{"merged": true, "sha": "abc"}', ""), (True, ""))
        self.assertEqual(watch.merge_succeeded(0, "", ""), (False, "missing merged=true in response"))
        self.assertEqual(watch.merge_succeeded(0, "", "Working...\n"), (False, "missing merged=true in response"))
        self.assertEqual(watch.merge_succeeded(0, "<html>502</html>", ""), (False, "<html>502</html>"))
        self.assertEqual(watch.merge_succeeded(0, '{"merged": false', ""), (False, '{"merged": false'))
        self.assertEqual(watch.merge_succeeded(0, "[]", ""), (False, "[]"))
        self.assertEqual(watch.merge_succeeded(0, "null", ""), (False, "null"))
        self.assertEqual(watch.merge_succeeded(0, '{"merged": 1}', ""), (False, '{"merged": 1}'))
        self.assertEqual(watch.merge_succeeded(0, '{"merged": false, "message": "not mergeable"}', ""), (False, "not mergeable"))
        self.assertEqual(watch.merge_succeeded(1, '{"merged": true}', "gh: error"), (False, "gh: error"))

        # Sticky [MERGED ] + DONE for BOTH local worktree row AND PR-only row after gh drops merged PRs
        wt = self._add_worktree("s51-merged-wt")
        head_sha, head_tree = self._commit_file(wt, "f.txt", "done\n", "feat")
        tdir = wt / ".judge-dev" / "review" / head_tree
        tdir.mkdir(parents=True)
        write_json(tdir / "check.json", {"schema": "bouncer-judge.check.v1", "tree": head_tree, "dirty": False, "run_tests": True, "status": "PASS", "exit_code": 0})
        write_json(tdir / "verdict.json", {"schema": "bouncer-judge.verdict.v1", "tree": head_tree, "round": 1, "verdict": "MERGE"})

        pr_only_sha = "b" * 40
        session_merged = {
            120: ("s51-merged-wt", head_sha, "#51"),
            125: ("s99-pr-only", pr_only_sha, "#99"),
        }
        rows = watch.collect_rows(self.repo, [], "ok", None, session_merged=session_merged)
        by_branch = {r.branch: r for r in rows}
        self.assertEqual(set(by_branch.keys()), {"s51-merged-wt", "s99-pr-only"})

        r_wt = by_branch["s51-merged-wt"]
        self.assertEqual((r_wt.pr, r_wt.pr_number, r_wt.merge_green, r_wt.head_oid, r_wt.now), ("[x]", 120, "DONE", head_sha, "MERGED #120 (rm wt)"))
        r_pr = by_branch["s99-pr-only"]
        self.assertEqual((r_pr.pr, r_pr.pr_number, r_pr.merge_green, r_pr.head_oid, r_pr.now, r_pr.issue), ("[x]", 125, "DONE", pr_only_sha, "MERGED #125", "#99"))

        # Render with DONE rows: uniform 116-char width, N MERGED header, bright green DONE + [MERGED ]
        rendered_plain = watch.render_dashboard(
            rows, now_label="19:40:00 PST", gh_status="ok", gh_age=1.0,
            interactive=True, use_color=False, merged_prs={120, 125},
        )
        self.assertEqual({len(ln) for ln in rendered_plain.splitlines()}, {116}, rendered_plain)
        self.assertIn("0/2 PR OPEN  |  0/2 MERGE GREEN  |  2 MERGED", rendered_plain)
        self.assertEqual(rendered_plain.count("[MERGED ]"), 2)
        self.assertIn("DONE", rendered_plain)
        self.assertIn("MERGED #120 (rm wt)", rendered_plain)
        self.assertIn("MERGED #125", rendered_plain)

        rendered_color = watch.render_dashboard(
            rows, now_label="19:40:00 PST", gh_status="ok", gh_age=1.0,
            interactive=True, use_color=True, merged_prs={120, 125},
        )
        self.assertIn("\x1b[32;1mDONE \x1b[0m", rendered_color)
        self.assertIn("\x1b[32;1m[MERGED ]\x1b[0m", rendered_color)

        # Newer open PR on the same branch overrides DONE cleanly
        newer_pr = make_pr(135, branch="s51-merged-wt", head_oid=head_sha, mergeable="MERGEABLE")
        rows_newer = watch.collect_rows(self.repo, [newer_pr], "ok", None, session_merged=session_merged)
        r_newer = next(r for r in rows_newer if r.branch == "s51-merged-wt")
        self.assertEqual((r_newer.pr_number, r_newer.merge_green), (135, "YES"))

        # Local dirty edit on the merged worktree clears sticky DONE state
        (wt / "f.txt").write_text("new-wip\n", encoding="utf-8")
        rows_dirty = watch.collect_rows(self.repo, [], "ok", None, session_merged=session_merged)
        r_dirty = next(r for r in rows_dirty if r.branch == "s51-merged-wt")
        self.assertIsNone(r_dirty.pr_number)
        self.assertEqual(r_dirty.pr, "[ ]")
        self.assertEqual(r_dirty.merge_green, "NO")
        self.assertNotIn("MERGED #120", r_dirty.now)

        # New commit on the merged worktree also clears sticky DONE state (HEAD != merged_oid)
        self._commit_file(wt, "f.txt", "new-commit\n", "follow-up")
        rows_new_commit = watch.collect_rows(self.repo, [], "ok", None, session_merged=session_merged)
        r_newc = next(r for r in rows_new_commit if r.branch == "s51-merged-wt")
        self.assertIsNone(r_newc.pr_number)
        self.assertEqual(r_newc.merge_green, "NO")

        # LiveState end-to-end: after gh refresh returns [], start_local_fetch preserves sticky PR-only DONE row
        st = watch.LiveState(offline=False, sbx_enabled=False)
        with st.lock:
            st.gh_status = "ok"
            st.prs = []
            st._record_merged_locked(125, "s99-pr-only", pr_only_sha)
        st.start_local_fetch(self.repo)
        self.assertTrue(st.redraw_event.wait(timeout=5.0))
        deadline = time.monotonic() + 5.0
        while st.local_fetching and time.monotonic() < deadline:
            time.sleep(0.02)
        with st.lock:
            r_live = next(r for r in st.rows if r.pr_number == 125)
            self.assertEqual((r_live.merge_green, r_live.now), ("DONE", "MERGED #125"))

    def test_external_merged_and_closed_worktrees_cli_once_json_and_precedence(self) -> None:
        # classify_closed_pr fail-closed matrix
        self.assertIsNone(watch.classify_closed_pr({"state": "OPEN", "mergedAt": "2026-12-11T20:00:00Z"}))
        self.assertEqual(watch.classify_closed_pr({"state": "MERGED", "mergedAt": None}), "MERGED")
        self.assertEqual(watch.classify_closed_pr({"state": "CLOSED", "mergedAt": "2026-12-11T20:00:00Z"}), "MERGED")
        self.assertEqual(watch.classify_closed_pr({"state": "CLOSED", "mergedAt": None}), "CLOSED")
        self.assertEqual(watch.classify_closed_pr({"state": "CLOSED", "mergedAt": "   "}), "CLOSED")
        self.assertIsNone(watch.classify_closed_pr({"state": ""}))
        self.assertIsNone(watch.classify_closed_pr("not-a-dict"))  # type: ignore[arg-type]

        wt_merged = self._add_worktree("s122-req-register")
        h_merged, t_merged = self._commit_file(wt_merged, "m.txt", "v1\n", "merged feat")
        write_json(wt_merged / ".judge-dev" / "review" / t_merged / "check.json", self._check_marker(tree=t_merged, head=h_merged, status="PASS", dirty=False, exit_code=0))
        write_json(wt_merged / ".judge-dev" / "review" / t_merged / "verdict.json", {"schema": "bouncer-judge.verdict.v1", "tree": t_merged, "round": 1, "verdict": "MERGE"})

        wt_closed = self._add_worktree("s127-shell-ledger")
        h_closed, _ = self._commit_file(wt_closed, "c.txt", "v1\n", "closed feat")

        wt_prec = self._add_worktree("dm-arena-loop")
        h_prec, _ = self._commit_file(wt_prec, "p.txt", "v1\n", "arena feat")

        closed_prs = [
            make_closed_pr(122, branch="s122-req-register", title="Req register (#54)", head_oid=h_merged, state="MERGED"),
            make_closed_pr(127, branch="s127-shell-ledger", title="Shell ledger (#42)", head_oid=h_closed, state="CLOSED", merged_at=None),
            # Historical PR-only merged PR (no worktree, never seen open -> MUST NOT appear on fresh startup)
            make_closed_pr(50, branch="old-historical", title="Old (#10)", head_oid="e" * 40, state="MERGED"),
            # Same (branch, head_oid): #100 CLOSED + #101 MERGED + #105 CLOSED -> MERGED #101 MUST win over CLOSED!
            make_closed_pr(100, branch="dm-arena-loop", title="Arena (#100)", head_oid=h_prec, state="CLOSED", merged_at=None),
            make_closed_pr(101, branch="dm-arena-loop", title="Arena (#101)", head_oid=h_prec, state="MERGED"),
            make_closed_pr(105, branch="dm-arena-loop", title="Arena (#105)", head_oid=h_prec, state="CLOSED", merged_at=None),
        ]

        rows = watch.collect_rows(self.repo, [], "ok", None, closed_prs=closed_prs)
        by_branch = {r.branch: r for r in rows}
        self.assertEqual(set(by_branch.keys()), {"s122-req-register", "s127-shell-ledger", "dm-arena-loop"})

        r_m = by_branch["s122-req-register"]
        self.assertEqual((r_m.pr, r_m.pr_number, r_m.merge_green, r_m.base_ref, r_m.head_oid, r_m.now), ("[x]", 122, "DONE", "main", h_merged, "MERGED #122 (rm wt)"))
        r_c = by_branch["s127-shell-ledger"]
        self.assertEqual((r_c.pr, r_c.pr_number, r_c.merge_green, r_c.base_ref, r_c.head_oid, r_c.now), ("[!]", 127, "CLSD", "main", h_closed, "CLOSED #127 (rm wt)"))
        r_p = by_branch["dm-arena-loop"]
        self.assertEqual((r_p.pr, r_p.pr_number, r_p.merge_green, r_p.now, r_p.issue), ("[x]", 101, "DONE", "MERGED #101 (rm wt)", "#101"))

        # Duplicate MERGED on same (branch, head_oid): highest PR# wins
        rows_dup = watch.collect_rows(
            self.repo, [], "ok", None,
            closed_prs=closed_prs + [make_closed_pr(108, branch="dm-arena-loop", title="Arena (#108)", head_oid=h_prec, state="MERGED")],
        )
        self.assertEqual(next(r for r in rows_dup if r.branch == "dm-arena-loop").pr_number, 108)

        # OPEN strictly beats MERGED and CLOSED on the same (branch, head_oid)
        open_prec = make_pr(110, branch="dm-arena-loop", title="Arena (#110)", head_oid=h_prec)
        rows_open = watch.collect_rows(self.repo, [open_prec], "ok", None, closed_prs=closed_prs)
        r_p_open = next(r for r in rows_open if r.branch == "dm-arena-loop")
        self.assertEqual((r_p_open.pr_number, r_p_open.merge_green), (110, "YES"))

        # CLSD is not mergeable, excluded from plan_merge_order, gives clear Enter/Space/m toast, and renders cleanly at width 116
        self.assertFalse(watch.can_merge_row(r_c, set(), set()))
        self.assertEqual(watch.plan_merge_order(rows, set(), set()), [])
        for act_key in ("ENTER", " ", "m"):
            _, pm, toast, act = watch.handle_key_event(act_key, rows, ("s127-shell-ledger", 127), None, set(), set())
            self.assertIsNone(pm)
            self.assertIsNone(act)
            self.assertEqual(toast, "PR #127 is closed (not merged)")

        rendered = watch.render_dashboard(rows, now_label="21:30:00 PST", gh_status="ok", gh_age=0.0, interactive=True, use_color=False)
        self.assertEqual({len(ln) for ln in rendered.splitlines()}, {116}, rendered)
        self.assertIn("0/3 PR OPEN  |  0/3 MERGE GREEN  |  2 MERGED", rendered)
        self.assertIn("CLSD", rendered)
        self.assertIn("[CLOSED ]", rendered)
        self.assertIn("CLOSED #127 (rm wt)", rendered)
        self.assertNotIn("old-historical", rendered)

        rendered_col = watch.render_dashboard(rows, now_label="21:30:00 PST", gh_status="ok", gh_age=0.0, interactive=True, use_color=True)
        self.assertIn("\x1b[2mCLSD \x1b[0m", rendered_col)
        self.assertIn("\x1b[2m[CLOSED ]\x1b[0m", rendered_col)

        # CLI --once and --json with stub `gh` returning open + closed PRs
        stub_bin = self.tmp / "bin"
        stub_bin.mkdir()
        open_file = self.tmp / "open.json"
        closed_file = self.tmp / "closed.json"
        open_file.write_text("[]\n", encoding="utf-8")
        closed_file.write_text(json.dumps(closed_prs) + "\n", encoding="utf-8")
        gh_stub = stub_bin / "gh"
        gh_stub.write_text(
            f"#!/bin/sh\n"
            f"case \"$*\" in\n"
            f"  *\"--state open\"*) cat \"{open_file}\" ;;\n"
            f"  *\"--state closed\"*) cat \"{closed_file}\" ;;\n"
            f"  *) exit 1 ;;\n"
            f"esac\n",
            encoding="utf-8",
        )
        gh_stub.chmod(0o755)
        env = clean_git_env({"PATH": f"{stub_bin}:{os.environ.get('PATH', '')}"})

        res_once = subprocess.run(
            [sys.executable, "-B", str(WATCH_PY), "--once", "--no-sbx", "--no-color", "--root", str(self.repo)],
            capture_output=True, text=True, env=env, timeout=10, check=True,
        )
        self.assertEqual({len(ln) for ln in res_once.stdout.splitlines()}, {116}, res_once.stdout)
        self.assertIn("MERGED #122 (rm wt)", res_once.stdout)
        self.assertIn("CLOSED #127 (rm wt)", res_once.stdout)
        self.assertIn("[MERGED ]", res_once.stdout)
        self.assertIn("[CLOSED ]", res_once.stdout)
        self.assertNotIn("old-historical", res_once.stdout)

        res_json = subprocess.run(
            [sys.executable, "-B", str(WATCH_PY), "--json", "--no-sbx", "--root", str(self.repo)],
            capture_output=True, text=True, env=env, timeout=10, check=True,
        )
        payload = json.loads(res_json.stdout)
        self.assertEqual(payload["summary"], {"total": 3, "pr_open": 0, "merge_green": 0, "merged": 2, "closed": 1})
        by_b_json = {a["branch"]: a for a in payload["agents"]}
        self.assertEqual(by_b_json["s122-req-register"]["merge_green"], "DONE")
        self.assertEqual(by_b_json["s127-shell-ledger"]["merge_green"], "CLSD")
        self.assertNotIn("old-historical", by_b_json)

        # Fail-closed on post-merge / post-close edits: dirty OR new commit clears DONE and CLSD
        (wt_merged / "m.txt").write_text("dirty-edit\n", encoding="utf-8")
        (wt_closed / "c.txt").write_text("dirty-edit\n", encoding="utf-8")
        rows_dirty = {r.branch: r for r in watch.collect_rows(self.repo, [], "ok", None, closed_prs=closed_prs)}
        self.assertEqual((rows_dirty["s122-req-register"].pr, rows_dirty["s122-req-register"].pr_number, rows_dirty["s122-req-register"].merge_green), ("[ ]", None, "NO"))
        self.assertEqual((rows_dirty["s127-shell-ledger"].pr, rows_dirty["s127-shell-ledger"].pr_number, rows_dirty["s127-shell-ledger"].merge_green), ("[ ]", None, "NO"))

        self._commit_file(wt_merged, "m.txt", "v2\n", "new commit after merge")
        self._commit_file(wt_closed, "c.txt", "v2\n", "new commit after close")
        rows_newc = {r.branch: r for r in watch.collect_rows(self.repo, [], "ok", None, closed_prs=closed_prs)}
        self.assertEqual((rows_newc["s122-req-register"].pr_number, rows_newc["s122-req-register"].merge_green), (None, "NO"))
        self.assertEqual((rows_newc["s127-shell-ledger"].pr_number, rows_newc["s127-shell-ledger"].merge_green), (None, "NO"))

    def test_live_state_external_merge_wave_reopen_and_unknown_poll_interval(self) -> None:
        wt_m = self._add_worktree("wt-merged")
        h_m, _ = self._commit_file(wt_m, "a.txt", "1\n", "m")
        wt_c = self._add_worktree("wt-closed")
        h_c, _ = self._commit_file(wt_c, "b.txt", "1\n", "c")
        wt_o = self._add_worktree("wt-open")
        h_o, _ = self._commit_file(wt_o, "c.txt", "1\n", "o")
        sha_pm, sha_pc, sha_hist = "a" * 40, "b" * 40, "c" * 40

        hist_closed = make_closed_pr(50, branch="old-hist", title="Old", head_oid=sha_hist, state="MERGED")
        open_state: list[dict] = [
            make_pr(201, branch="wt-merged", title="M (#201)", head_oid=h_m),
            make_pr(202, branch="wt-closed", title="C (#202)", head_oid=h_c),
            make_pr(203, branch="wt-open", title="O (#203)", head_oid=h_o),
            make_pr(204, branch="pr-only-merged", title="PM (#204)", head_oid=sha_pm),
            make_pr(205, branch="pr-only-closed", title="PC (#205)", head_oid=sha_pc),
        ]
        closed_state: list[dict] = [hist_closed]

        orig_open, orig_closed = watch.fetch_open_prs, watch.fetch_closed_prs
        def sync_refresh(state: watch.LiveState) -> dict[str, watch.AgentRow]:
            state.start_fetch("gh", self.repo)
            deadline = time.monotonic() + 5.0
            while state.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            state.start_local_fetch(self.repo)
            while state.local_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            with state.lock:
                return {r.branch: r for r in state.rows}

        try:
            watch.fetch_open_prs = lambda _r: ("ok", list(open_state), "")
            watch.fetch_closed_prs = lambda _r: ("ok", list(closed_state), "")

            st = watch.LiveState(offline=False, sbx_enabled=False)
            # Tick 1: 5 open PRs visible, historical #50 hidden
            rows1 = sync_refresh(st)
            self.assertEqual(set(rows1.keys()), {"wt-merged", "wt-closed", "wt-open", "pr-only-merged", "pr-only-closed"})
            self.assertNotIn("old-hist", rows1)

            # Tick 2: external merge wave (#201, #204 merged; #202, #205 closed; #203 UNKNOWN)
            open_state[:] = [make_pr(203, branch="wt-open", title="O (#203)", head_oid=h_o, mergeable="UNKNOWN")]
            closed_state[:] = [
                hist_closed,
                make_closed_pr(201, branch="wt-merged", title="M (#201)", head_oid=h_m, state="MERGED"),
                make_closed_pr(202, branch="wt-closed", title="C (#202)", head_oid=h_c, state="CLOSED", merged_at=None),
                make_closed_pr(204, branch="pr-only-merged", title="PM (#204)", head_oid=sha_pm, state="MERGED"),
                make_closed_pr(205, branch="pr-only-closed", title="PC (#205)", head_oid=sha_pc, state="CLOSED", merged_at=None),
            ]
            rows2 = sync_refresh(st)
            self.assertNotIn("old-hist", rows2)
            self.assertEqual((rows2["wt-merged"].merge_green, rows2["wt-merged"].now), ("DONE", "MERGED #201 (rm wt)"))
            self.assertEqual((rows2["wt-closed"].merge_green, rows2["wt-closed"].now), ("CLSD", "CLOSED #202 (rm wt)"))
            self.assertEqual((rows2["wt-open"].merge_green, rows2["wt-open"].now), ("NO", "PR #203 (unknown)"))
            self.assertEqual((rows2["pr-only-merged"].merge_green, rows2["pr-only-merged"].now), ("DONE", "MERGED #204"))
            self.assertEqual((rows2["pr-only-closed"].merge_green, rows2["pr-only-closed"].now), ("CLSD", "CLOSED #205"))

            # poll_due uses shortened 5s interval while mergeable == UNKNOWN is present
            ns = watch.argparse.Namespace(interval=2.0, gh_interval=15.0, sbx_interval=15.0, sandbox="sbx")
            started_kinds: list[str] = []
            orig_start = st.start_fetch
            st.start_fetch = lambda kind, _tgt: started_kinds.append(kind)  # type: ignore[method-assign]
            try:
                with st.lock:
                    st.gh_dirty, st.local_dirty = False, False
                    st.gh_updated_at, st.local_updated_at = 100.0, 100.0
                st.poll_due(104.0, self.repo, ns)
                self.assertNotIn("gh", started_kinds)
                st.poll_due(105.5, self.repo, ns)
                self.assertIn("gh", started_kinds)
            finally:
                st.start_fetch = orig_start  # type: ignore[method-assign]

            # Tick 3: #203 resolves to CONFLICTING, #205 reopened, wt-merged removed mid-session -> #201 stays in-session as PR-only DONE!
            git(self.repo, "worktree", "remove", "--force", str(wt_m))
            open_state[:] = [
                make_pr(203, branch="wt-open", title="O (#203)", head_oid=h_o, mergeable="CONFLICTING"),
                make_pr(205, branch="pr-only-closed", title="PC (#205)", head_oid=sha_pc, mergeable="MERGEABLE"),
            ]
            rows3 = sync_refresh(st)
            self.assertEqual((rows3["wt-merged"].has_worktree, rows3["wt-merged"].merge_green, rows3["wt-merged"].now), (False, "DONE", "MERGED #201"))
            self.assertEqual((rows3["pr-only-closed"].merge_green, rows3["pr-only-closed"].pr_number), ("YES", 205))
            self.assertEqual(rows3["wt-open"].now, "PR #203 (CI 1/1 CONFL)")
            with st.lock:
                self.assertNotIn(205, st.session_closed)

            # Once UNKNOWN is resolved, poll_due returns to full 15s gh_interval
            started_kinds2: list[str] = []
            st.start_fetch = lambda kind, _tgt: started_kinds2.append(kind)  # type: ignore[method-assign]
            try:
                with st.lock:
                    st.gh_dirty, st.local_dirty = False, False
                    st.gh_updated_at, st.local_updated_at = 200.0, 200.0
                st.poll_due(206.0, self.repo, ns)
                self.assertNotIn("gh", started_kinds2)
                st.poll_due(215.5, self.repo, ns)
                self.assertIn("gh", started_kinds2)
            finally:
                st.start_fetch = orig_start  # type: ignore[method-assign]

            # Fresh restart: PR-only merged rows (#50, #201, #204) hidden, lingering closed worktree (#202) still shown!
            st_fresh = watch.LiveState(offline=False, sbx_enabled=False)
            rows_fresh = sync_refresh(st_fresh)
            self.assertEqual(set(rows_fresh.keys()), {"wt-closed", "wt-open", "pr-only-closed"})
            self.assertEqual((rows_fresh["wt-closed"].merge_green, rows_fresh["wt-closed"].now), ("CLSD", "CLOSED #202 (rm wt)"))
        finally:
            watch.fetch_open_prs = orig_open
            watch.fetch_closed_prs = orig_closed

    def test_external_merge_confirm_race_and_merge_all_stack_parent_already_merged(self) -> None:
        sha1, sha2 = "1" * 40, "2" * 40
        # 1. Confirm bar race: #128 flips to DONE externally -> both PendingMerge and PendingMergeAll abort fail-closed on 'y'
        r128_done = watch.AgentRow("watch-markers", "watch-markers", "", False, " - ", " - ", " - ", " - ", "[x]", None, "DONE", "MERGED #128", 128, base_ref="main", head_oid=sha1)
        r133_yes = watch.AgentRow("watch-agents-tui", "watch-agents-tui", "", False, " - ", " - ", " - ", " - ", "[x]", None, "YES", "PR #133 (CI 1/1)", 133, base_ref="watch-markers", head_oid=sha2)
        pm1 = watch.PendingMerge(128, "watch-markers", "main", sha1)
        _, p_out, t_out, a_out = watch.handle_key_event("y", [r128_done, r133_yes], ("watch-markers", 128), pm1, set(), set())
        self.assertIsNone(p_out)
        self.assertIsNone(a_out)
        self.assertIn("aborted", t_out or "")

        pm_all = watch.PendingMergeAll((pm1, watch.PendingMerge(133, "watch-agents-tui", "watch-markers", sha2)))
        _, p_out2, t_out2, a_out2 = watch.handle_key_event("y", [r128_done, r133_yes], watch.MERGE_ALL_KEY, pm_all, set(), set())
        self.assertIsNone(p_out2)
        self.assertIsNone(a_out2)
        self.assertIn("aborted", t_out2 or "")

        # 2. start_merge_all on 2-PR stack where parent #128 is ALREADY merged externally -> child #133 proceeds & merges!
        orig_single, orig_run, orig_open, orig_closed = watch.fetch_single_pr, watch.run_cmd, watch.fetch_open_prs, watch.fetch_closed_prs
        try:
            merged_cmds: list[list[str]] = []
            pr133_polls = iter([
                ("ok", make_pr(133, branch="watch-agents-tui", head_oid=sha2, mergeable="UNKNOWN") | {"baseRefName": "watch-markers"}, ""),
                ("ok", make_pr(133, branch="watch-agents-tui", head_oid=sha2, mergeable="MERGEABLE") | {"baseRefName": "main"}, ""),
            ])
            def fake_single(_r, num):
                if num == 128:
                    return "ok", make_closed_pr(128, branch="watch-markers", head_oid=sha1, state="MERGED"), ""
                if num == 133:
                    return next(pr133_polls)
                return "error", None, "unexpected"
            def fake_run(cmd, cwd=None, timeout=10.0):
                merged_cmds.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = fake_single
            watch.run_cmd = fake_run
            watch.fetch_open_prs = lambda _r: ("ok", [], "")
            watch.fetch_closed_prs = lambda _r: ("ok", [], "")

            st = watch.LiveState(offline=False, sbx_enabled=False)
            st.start_merge_all(pm_all.items, self.repo, wait_timeout=1.0, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(
                merged_cmds,
                [["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/133/merge", "-f", "merge_method=merge", "-f", f"sha={sha2}"]],
            )
            with st.lock:
                self.assertEqual(st.merged_prs, {128, 133})
                self.assertIn(128, st.session_merged)
                self.assertIn(133, st.session_merged)
                self.assertIn("1 merged, 1 skipped", st.toast)
                self.assertIn("#128 already merged", st.toast)

            # 3. Negative control: parent #128 CLOSED (not merged) externally -> child #133 IS cascade-skipped!
            merged_cmds_c: list[list[str]] = []
            watch.fetch_single_pr = lambda _r, num: ("ok", make_closed_pr(128, branch="watch-markers", head_oid=sha1, state="CLOSED", merged_at=None), "") if num == 128 else ("error", None, "should not check child")
            watch.run_cmd = lambda cmd, cwd=None, timeout=10.0: (merged_cmds_c.append(list(cmd)), (0, '{"merged": true}', ""))[1]
            st_c = watch.LiveState(offline=True, sbx_enabled=False)
            st_c.start_merge_all(pm_all.items, self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st_c.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(merged_cmds_c, [])
            with st_c.lock:
                self.assertEqual(st_c.merged_prs, set())
                self.assertIn("#128 CLOSED", st_c.toast)
                self.assertIn("#133 parent", st_c.toast)
        finally:
            watch.fetch_single_pr = orig_single
            watch.run_cmd = orig_run
            watch.fetch_open_prs = orig_open
            watch.fetch_closed_prs = orig_closed

    def test_fetch_all_prs_graceful_degradation_on_closed_error(self) -> None:
        orig_open, orig_closed = watch.fetch_open_prs, watch.fetch_closed_prs
        try:
            open_pr = make_pr(301, branch="b-open", head_oid="a" * 40)
            cached_closed = [make_closed_pr(300, branch="b-closed", head_oid="b" * 40, state="MERGED")]

            # closed fails while open succeeds -> returns ("ok", open_prs, None, "")
            watch.fetch_open_prs = lambda _r: ("ok", [open_pr], "")
            watch.fetch_closed_prs = lambda _r: ("error", [], "rate limited")
            self.assertEqual(watch.fetch_all_prs(self.repo), ("ok", [open_pr], None, ""))

            # open fails -> returns ("error", [], None, open_err)
            watch.fetch_open_prs = lambda _r: ("error", [], "auth failed")
            watch.fetch_closed_prs = lambda _r: ("ok", cached_closed, "")
            self.assertEqual(watch.fetch_all_prs(self.repo), ("error", [], None, "auth failed"))

            # LiveState preserves cached closed_prs when closed fetch fails transiently
            st = watch.LiveState(offline=False, sbx_enabled=False)
            watch.fetch_open_prs = lambda _r: ("ok", [open_pr], "")
            watch.fetch_closed_prs = lambda _r: ("ok", cached_closed, "")
            st.start_fetch("gh", self.repo)
            deadline = time.monotonic() + 5.0
            while st.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            with st.lock:
                self.assertEqual(st.gh_status, "ok")
                self.assertEqual(st.closed_prs, cached_closed)

            watch.fetch_closed_prs = lambda _r: ("error", [], "transient error")
            st.start_fetch("gh", self.repo)
            while st.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            with st.lock:
                self.assertEqual(st.gh_status, "ok")
                self.assertEqual(st.closed_prs, cached_closed)
        finally:
            watch.fetch_open_prs = orig_open
            watch.fetch_closed_prs = orig_closed

    def test_legacy_check_log_ghost_filenames_and_eval_pass_fail_closed(self) -> None:
        wt = self._add_worktree("s31-enum-mutants")
        now_ts = time.time()
        head, tree = self._commit_file(wt, "m.txt", "v1\n", "v1")
        tdir = wt / ".judge-dev" / "review" / tree
        tdir.mkdir(parents=True)
        (tdir / "verdict.md").write_text("# Merge Review Verdict: MERGE\n", encoding="utf-8")

        def clear_logs() -> None:
            for f in watch.LEGACY_CHECK_FILES:
                p = tdir / f
                if p.is_symlink() or p.exists():
                    p.unlink()

        # Positive cases: plural checks.* and combined `just check && just eval` logs
        for fname, body in (
            ("checks.txt", "==> bash -n\ncheck: PASS\n"),
            ("checks.out", "==> bash -n\ncheck: PASS\n"),
            ("checks.log", "==> bash -n\ncheck: PASS\n"),
            ("check.txt", "==> bash -n\ncheck: PASS\n==> eval\neval: PASS\n"),
            ("check.txt", "==> bash -n\ncheck: PASS\n==> eval\neval: PASS (offline)\n"),
            ("checks.txt", "==> bash -n\ncheck: PASS\n==> eval\neval: PASS (offline)\n\n"),
        ):
            clear_logs()
            (tdir / fname).write_text(body, encoding="utf-8")
            row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
            assert row is not None
            self.assertEqual((row.check, row.review, row.passed), ("[x]", "[x]", "[x]"), f"{fname}: {body!r}")

        # Negative fail-closed cases: MUST yield CHK [ ] and PASS [ ]
        for label, body in (
            ("eval_fail", "check: PASS\neval: FAIL\n"),
            ("eval_fail_then_pass", "check: PASS\neval: FAIL\neval: PASS (retry)\n"),
            ("check_fail_then_eval_pass", "check: PASS\ncheck: FAIL\neval: PASS (offline)\n"),
            ("check_stale_then_eval_pass", "check: PASS\ncheck: STALE\neval: PASS (offline)\n"),
            ("trailing_error", "check: PASS\nTraceback: boom\n"),
            ("commented_pass", "# check: PASS\n"),
            ("eval_pass_prefix_spoof", "check: PASS\neval: PASS_FOO\n"),
        ):
            clear_logs()
            (tdir / "checks.txt").write_text(body, encoding="utf-8")
            row = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
            assert row is not None
            self.assertEqual((row.check, row.passed), ("[ ]", "[ ]"), label)

        # Symlinked checks.txt rejected fail-closed
        clear_logs()
        outside = self.tmp / "outside-checks.txt"
        outside.write_text("check: PASS\n", encoding="utf-8")
        (tdir / "checks.txt").symlink_to(outside)
        row_sym = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row_sym is not None
        self.assertEqual((row_sym.check, row_sym.passed), ("[ ]", "[ ]"))

        # Authoritative check.json still overrides valid checks.txt
        clear_logs()
        (tdir / "checks.txt").write_text("check: PASS\neval: PASS (offline)\n", encoding="utf-8")
        write_json(tdir / "check.json", self._check_marker(tree=tree, head=head, status="STALE", dirty=True))
        row_auth = watch.inspect_worktree(wt, {}, None, "ok", now_ts, self.base_sha)
        assert row_auth is not None
        self.assertEqual((row_auth.check, row_auth.passed), ("[ ]", "[ ]"))

    def test_post_fetch_merged_worktrees_zero_commits_ahead_and_bot_unknown_poll(self) -> None:
        # Worktree A (s105-style): 1 round, check.txt + eval: PASS (offline), verdict.md = MERGE, tmux live
        wt_a = self._add_worktree("s105-dual-order-exec")
        h_a, t_a = self._commit_file(wt_a, "a.txt", "a1\n", "a1")
        dir_a = wt_a / ".judge-dev" / "review" / t_a
        dir_a.mkdir(parents=True)
        (dir_a / "check.txt").write_text("==> bash -n\ncheck: PASS\neval: PASS (offline)\n", encoding="utf-8")
        (dir_a / "verdict.md").write_text("# Merge Review Verdict: MERGE\n", encoding="utf-8")

        # Worktree B (s30/s54-style): 2 rounds (prior_review=True), check.log, verdict.md = MERGE, tmux dead
        wt_b = self._add_worktree("s30-replay-guard")
        _, t_b1 = self._commit_file(wt_b, "b.txt", "b1\n", "b1")
        dir_b1 = wt_b / ".judge-dev" / "review" / t_b1
        dir_b1.mkdir(parents=True)
        (dir_b1 / "verdict.md").write_text("- **Verdict:** MERGE AFTER FIXES\n", encoding="utf-8")
        h_b, t_b2 = self._commit_file(wt_b, "b.txt", "b2\n", "b2")
        dir_b2 = wt_b / ".judge-dev" / "review" / t_b2
        dir_b2.mkdir(parents=True)
        (dir_b2 / "check.log").write_text("check: PASS\n", encoding="utf-8")
        (dir_b2 / "verdict.md").write_text("# Merge Review Verdict: MERGE\n", encoding="utf-8")

        # Worktree C (s40-style): merged PR with NO local .judge-dev/review/ markers
        wt_c = self._add_worktree("s40-outer-gate")
        h_c, _ = self._commit_file(wt_c, "c.txt", "c1\n", "c1")

        # Merge all 3 branches into main and advance origin/main ref so rev-list --count origin/main..HEAD == 0
        for br in ("s105-dual-order-exec", "s30-replay-guard", "s40-outer-gate"):
            git(self.repo, "merge", "--no-ff", "-q", "-m", f"Merge {br}", br)
        main_tip = git(self.repo, "rev-parse", "main")
        git(self.repo, "update-ref", "refs/remotes/origin/main", main_tip)
        for wt in (wt_a, wt_b, wt_c):
            self.assertEqual(git(wt, "rev-list", "--count", "origin/main..HEAD"), "0")

        closed_prs = [
            make_closed_pr(136, branch="s105-dual-order-exec", title="Dual order (#105)", head_oid=h_a, state="MERGED"),
            make_closed_pr(123, branch="s30-replay-guard", title="Replay guard (#30)", head_oid=h_b, state="MERGED"),
            make_closed_pr(125, branch="s40-outer-gate", title="Outer gate (#40)", head_oid=h_c, state="MERGED"),
        ]
        rows = watch.collect_rows(
            self.repo, [], "ok", {"judge-s105-dual-order-exec"}, closed_prs=closed_prs
        )
        by_branch = {r.branch: r for r in rows}

        r_a = by_branch["s105-dual-order-exec"]
        self.assertEqual(r_a.commits_ahead, 0)
        self.assertEqual(
            (r_a.code, r_a.check, r_a.review, r_a.passed, r_a.pr, r_a.merge_green, r_a.now),
            ("[x]", "[x]", "[x]", "[x]", "[x]", "DONE", "MERGED #136 (rm wt)"),
        )

        r_b = by_branch["s30-replay-guard"]
        self.assertEqual(r_b.commits_ahead, 0)
        self.assertEqual(r_b.cycles, 2)
        self.assertEqual(
            (r_b.code, r_b.check, r_b.review, r_b.passed, r_b.pr, r_b.merge_green, r_b.now),
            ("[x]", "[x]", "[x]", "[x]", "[x]", "DONE", "MERGED #123 (rm wt)"),
        )

        r_c = by_branch["s40-outer-gate"]
        self.assertEqual(r_c.commits_ahead, 0)
        self.assertEqual(
            (r_c.code, r_c.check, r_c.review, r_c.passed, r_c.pr, r_c.merge_green, r_c.now),
            ("[x]", "[ ]", "[ ]", "[ ]", "[x]", "DONE", "MERGED #125 (rm wt)"),
        )

        rendered = watch.render_dashboard(
            rows, now_label="22:30:00 PST", gh_status="ok", gh_age=1.0, interactive=True, use_color=False
        )
        self.assertEqual({len(ln) for ln in rendered.splitlines()}, {116}, rendered)
        self.assertIn("0/3 PR OPEN  |  0/3 MERGE GREEN  |  3 MERGED", rendered)
        self.assertNotIn("ACTIVE", rendered)

        # CLSD row with failure/active stage tokens must also be excluded from header ACTIVE count
        clsd_row = watch.AgentRow("s127", "s127-closed", "#127", True, "[!]", "[!]", "[ ]", "[ ]", "[!]", 1, "CLSD", "CLOSED #127 (rm wt)", 127, head_oid="a" * 40)
        rendered_clsd = watch.render_dashboard(
            rows + [clsd_row], now_label="22:30:00 PST", gh_status="ok", gh_age=1.0, interactive=True, use_color=False
        )
        self.assertNotIn("ACTIVE", rendered_clsd)

        # poll_due ignores bot PR with mergeable == UNKNOWN (does not shorten gh_interval to 5s)
        st = watch.LiveState(offline=False, sbx_enabled=False)
        ns = watch.argparse.Namespace(interval=2.0, gh_interval=15.0, sbx_interval=15.0, sandbox="sbx")
        started: list[str] = []
        st.start_fetch = lambda kind, _tgt: started.append(kind)  # type: ignore[method-assign]
        with st.lock:
            st.gh_status = "ok"
            st.gh_dirty, st.local_dirty = False, False
            st.gh_updated_at, st.local_updated_at = 100.0, 100.0
            st.prs = [make_pr(999, branch="dependabot/bump", head_oid="d" * 40, mergeable="UNKNOWN", is_bot=True)]
        st.poll_due(106.0, self.repo, ns)
        self.assertNotIn("gh", started)
        st.poll_due(115.5, self.repo, ns)
        self.assertIn("gh", started)

    def test_remote_ahead_local_ancestor_stack_merge_and_fail_closed_negatives(self) -> None:
        # Stacked pair: stack-parent -> main, stack-child -> stack-parent; both worktrees sit cleanly at an
        # ancestor commit while remote PR heads point to descendant commits already present in local .git/objects.
        wt_p = self._add_worktree("stack-parent")
        p_local, _ = self._commit_file(wt_p, "p.txt", "p1\n", "p1")
        p_remote, _ = self._commit_file(wt_p, "p.txt", "p2\n", "p2 remote")
        git(wt_p, "branch", "refs-keep-p-remote", p_remote)
        git(wt_p, "reset", "--hard", "-q", p_local)

        wt_c = self.repo / ".claude" / "worktrees" / "stack-child"
        git(self.repo, "worktree", "add", "-q", "-b", "stack-child", str(wt_c), p_remote)
        c_local, _ = self._commit_file(wt_c, "c.txt", "c1\n", "c1")
        c_remote, _ = self._commit_file(wt_c, "c.txt", "c2\n", "c2 remote")
        git(wt_c, "branch", "refs-keep-c-remote", c_remote)
        git(wt_c, "reset", "--hard", "-q", c_local)

        # check_ancestor_local direct checks
        self.assertIs(watch.check_ancestor_local(wt_p, p_local, p_remote), True)
        self.assertIs(watch.check_ancestor_local(wt_p, p_local, p_local), True)
        self.assertIs(watch.check_ancestor_local(wt_p, p_remote, p_local), False)
        self.assertIsNone(watch.check_ancestor_local(wt_p, p_local, "f" * 40))
        self.assertIs(watch.check_ancestor_local(wt_p, "bad", p_remote), False)
        self.assertIs(watch.check_ancestor_local(wt_p, p_local, "bad"), False)

        pr_p = make_pr(210, branch="stack-parent", head_oid=p_remote)
        pr_c = make_pr(211, branch="stack-child", head_oid=c_remote) | {"baseRefName": "stack-parent"}
        rows = watch.collect_rows(self.repo, [pr_p, pr_c], "ok", None)
        by_b = {r.branch: r for r in rows}
        self.assertEqual((by_b["stack-parent"].pr, by_b["stack-parent"].merge_green, by_b["stack-parent"].head_oid, by_b["stack-parent"].now), ("[x]", "YES", p_remote, "PR #210 (CI 1/1, pull)"))
        self.assertEqual((by_b["stack-child"].pr, by_b["stack-child"].merge_green, by_b["stack-child"].head_oid, by_b["stack-child"].now), ("[x]", "YES", c_remote, "PR #211 (CI 1/1, pull)"))

        plan = watch.plan_merge_order(rows, set(), set())
        self.assertEqual([(r.pr_number, r.head_oid) for r in plan], [(210, p_remote), (211, c_remote)])

        # start_merge_all merges both stacked PRs pinned strictly to remote SHAs
        orig_single, orig_run, orig_open, orig_closed = watch.fetch_single_pr, watch.run_cmd, watch.fetch_open_prs, watch.fetch_closed_prs
        try:
            merged_cmds: list[list[str]] = []
            def fake_single(_r, num):
                if num == 210:
                    return "ok", make_pr(210, branch="stack-parent", head_oid=p_remote), ""
                if num == 211:
                    return "ok", make_pr(211, branch="stack-child", head_oid=c_remote) | {"baseRefName": "main"}, ""
                return "error", None, "unexpected"
            def fake_run(cmd, cwd=None, timeout=10.0):
                if cmd and cmd[0] == "git":
                    return orig_run(cmd, cwd=cwd, timeout=timeout)
                merged_cmds.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.fetch_single_pr = fake_single
            watch.run_cmd = fake_run
            watch.fetch_open_prs = lambda _r: ("ok", [], "")
            watch.fetch_closed_prs = lambda _r: ("ok", [], "")

            st = watch.LiveState(offline=False, sbx_enabled=False)
            items = tuple(watch.PendingMerge(r.pr_number, r.branch, r.base_ref, r.head_oid) for r in plan if r.pr_number)
            st.start_merge_all(items, self.repo, wait_timeout=0.5, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(
                merged_cmds,
                [
                    ["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/210/merge", "-f", "merge_method=merge", "-f", f"sha={p_remote}"],
                    ["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/211/merge", "-f", "merge_method=merge", "-f", f"sha={c_remote}"],
                ],
            )
            with st.lock:
                self.assertEqual(st.toast, "Merge All done: 2 merged")

            # Fail-closed negatives: dirty worktree at ancestor, local ahead of remote, diverged, invalid SHAs
            # 1) Dirty worktree at ancestor -> PR [!], MERGE NO, (unpushed), blocked in start_merge_all
            (wt_p / "p.txt").write_text("dirty-edit\n", encoding="utf-8")
            r_dirty = next(r for r in watch.collect_rows(self.repo, [pr_p], "ok", None) if r.branch == "stack-parent")
            self.assertEqual((r_dirty.pr, r_dirty.merge_green, r_dirty.now), ("[!]", "NO", "PR #210 (unpushed)"))
            self.assertEqual(
                watch.evaluate_pr_merge_green(pr_p, has_worktree=True, dirty=1, head_sha=p_local, gh_status="ok", remote_ahead=True)[0::2],
                ("NO", "unpushed"),
            )
            self.assertEqual(
                watch.evaluate_pr_merge_green(pr_p, has_worktree=True, dirty=0, head_sha="short", gh_status="ok", remote_ahead=True)[0::2],
                ("NO", "unpushed"),
            )
            merged_cmds.clear()
            st_dirty = watch.LiveState(offline=True, sbx_enabled=False)
            st_dirty.start_merge_all((watch.PendingMerge(210, "stack-parent", "main", p_remote),), self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st_dirty.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(merged_cmds, [])
            with st_dirty.lock:
                self.assertIn("#210 unpushed", st_dirty.toast)
            git(wt_p, "checkout", "--", "p.txt")

            # 2) Clean worktree strictly ahead of remote (unpushed local commit)
            wt_ahead = self._add_worktree("wt-ahead")
            a_remote, _ = self._commit_file(wt_ahead, "a.txt", "a1\n", "a1")
            self._commit_file(wt_ahead, "a.txt", "a2\n", "a2 unpushed")
            pr_ahead = make_pr(212, branch="wt-ahead", head_oid=a_remote)
            r_ahead = next(r for r in watch.collect_rows(self.repo, [pr_ahead], "ok", None) if r.branch == "wt-ahead")
            self.assertEqual((r_ahead.pr, r_ahead.merge_green, r_ahead.now), ("[!]", "NO", "PR #212 (unpushed)"))

            # 3) Clean worktree diverged from remote
            wt_div = self._add_worktree("wt-div")
            d_base, _ = self._commit_file(wt_div, "d.txt", "d0\n", "d0")
            d_remote, _ = self._commit_file(wt_div, "d.txt", "d-rem\n", "d remote")
            git(wt_div, "branch", "refs-keep-d-remote", d_remote)
            git(wt_div, "reset", "--hard", "-q", d_base)
            self._commit_file(wt_div, "d.txt", "d-loc\n", "d local diverged")
            pr_div = make_pr(213, branch="wt-div", head_oid=d_remote)
            r_div = next(r for r in watch.collect_rows(self.repo, [pr_div], "ok", None) if r.branch == "wt-div")
            self.assertEqual((r_div.pr, r_div.merge_green, r_div.now), ("[!]", "NO", "PR #213 (unpushed)"))

            watch.fetch_single_pr = lambda _r, num: ("ok", pr_ahead if num == 212 else pr_div, "")
            merged_cmds.clear()
            st_bad = watch.LiveState(offline=True, sbx_enabled=False)
            st_bad.start_merge_all(
                (watch.PendingMerge(212, "wt-ahead", "main", a_remote), watch.PendingMerge(213, "wt-div", "main", d_remote)),
                self.repo, wait_timeout=0.1, poll_interval=0.01,
            )
            deadline = time.monotonic() + 5.0
            while st_bad.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(merged_cmds, [])
            with st_bad.lock:
                self.assertIn("#212 unpushed", st_bad.toast)
                self.assertIn("#213 unpushed", st_bad.toast)
        finally:
            watch.fetch_single_pr = orig_single
            watch.run_cmd = orig_run
            watch.fetch_open_prs = orig_open
            watch.fetch_closed_prs = orig_closed

    def test_fetch_remote_behind_cache_live_state_and_merge_all_remote_only(self) -> None:
        # _cache_put FIFO eviction
        c: dict[tuple[str, str], bool] = {}
        watch._cache_put(c, ("a", "1"), True, max_size=2)
        watch._cache_put(c, ("b", "2"), False, max_size=2)
        watch._cache_put(c, ("c", "3"), True, max_size=2)
        self.assertEqual(list(c.keys()), [("b", "2"), ("c", "3")])

        sha_l, sha_r = "a" * 40, "b" * 40
        self.assertIs(watch.fetch_remote_behind(self.repo, "bad", sha_r), False)
        self.assertIs(watch.fetch_remote_behind(self.repo, sha_l, "bad"), False)
        self.assertIs(watch.fetch_remote_behind(self.repo, sha_l, sha_l), True)

        orig_run = watch.run_cmd
        try:
            cases = [
                ((0, '{"status": "ahead"}', ""), True),
                ((0, '{"status": "identical"}', ""), True),
                ((0, '{"status": "behind"}', ""), False),
                ((0, '{"status": "diverged"}', ""), False),
                ((0, '{"status": "weird"}', ""), None),
                ((0, "not-json", ""), None),
                ((1, '{"message": "Not Found", "status": "404"}', "gh: Not Found (HTTP 404)"), False),
                ((1, '{"message": "No common ancestor between a and b"}', "gh: HTTP 404"), False),
                ((1, "", "gh: HTTP 404"), False),
                ((1, '{"message": "Internal Server Error", "status": "500"}', "gh: HTTP 500"), None),
                ((1, '{"message": "API rate limit exceeded"}', "gh: HTTP 403"), None),
                ((127, "", "sh: gh: not found"), None),
            ]
            for resp, expected in cases:
                watch.run_cmd = lambda _cmd, cwd=None, timeout=10.0, r=resp: r
                self.assertIs(watch.fetch_remote_behind(self.repo, sha_l, sha_r), expected, repr(resp))
        finally:
            watch.run_cmd = orig_run

        # LiveState gh worker resolves & caches remote-only SHA (missing from local .git/objects);
        # start_local_fetch then shows MERGE: YES without invoking fetch_remote_behind!
        wt = self._add_worktree("s134-remote-only")
        local_sha, _ = self._commit_file(wt, "r.txt", "v1\n", "v1")
        remote_only_sha = "d" * 40  # absent from local .git/objects -> check_ancestor_local returns None
        self.assertIsNone(watch.check_ancestor_local(wt, local_sha, remote_only_sha))
        pr_rem = make_pr(134, branch="s134-remote-only", head_oid=remote_only_sha)

        orig_open, orig_closed, orig_fetch_rb, orig_single = watch.fetch_open_prs, watch.fetch_closed_prs, watch.fetch_remote_behind, watch.fetch_single_pr
        try:
            # 1) Transient error (None) must NOT poison cache and fails closed to MERGE: NO (unpushed)
            rb_calls: list[tuple[str, str]] = []
            def rb_transient(_root, l_sha, r_sha):
                rb_calls.append((l_sha, r_sha))
                return None
            watch.fetch_open_prs = lambda _r: ("ok", [pr_rem], "")
            watch.fetch_closed_prs = lambda _r: ("ok", [], "")
            watch.fetch_remote_behind = rb_transient

            st = watch.LiveState(offline=False, sbx_enabled=False)
            st.start_fetch("gh", self.repo)
            deadline = time.monotonic() + 5.0
            while st.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(rb_calls, [(local_sha, remote_only_sha)])
            with st.lock:
                self.assertEqual(st.remote_behind_cache, {})
            st.start_local_fetch(self.repo)
            while st.local_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            with st.lock:
                r_fail = next(r for r in st.rows if r.branch == "s134-remote-only")
                self.assertEqual((r_fail.pr, r_fail.merge_green, r_fail.now), ("[!]", "NO", "PR #134 (unpushed)"))

            # 2) Subsequent gh refresh succeeds -> caches True -> local refresh uses cache with 0 fetch_remote_behind calls!
            rb_calls.clear()
            def rb_ok(_root, l_sha, r_sha):
                rb_calls.append((l_sha, r_sha))
                return True
            watch.fetch_remote_behind = rb_ok
            st.start_fetch("gh", self.repo)
            while st.gh_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(rb_calls, [(local_sha, remote_only_sha)])
            with st.lock:
                self.assertEqual(st.remote_behind_cache.get((local_sha, remote_only_sha)), True)

            # Assert local refresh NEVER calls fetch_remote_behind
            watch.fetch_remote_behind = lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("local refresh must not call gh"))
            st.start_local_fetch(self.repo)
            while st.local_fetching and time.monotonic() < deadline:
                time.sleep(0.01)
            with st.lock:
                r_ok = next(r for r in st.rows if r.branch == "s134-remote-only")
                self.assertEqual((r_ok.pr, r_ok.merge_green, r_ok.head_oid, r_ok.now), ("[x]", "YES", remote_only_sha, "PR #134 (CI 1/1, pull)"))

            # 3) start_merge_all with cold cache resolves remote-only SHA via fetch_remote_behind, caches it, and merges!
            merged_cmds: list[list[str]] = []
            watch.fetch_remote_behind = rb_ok
            watch.fetch_single_pr = lambda _r, num: ("ok", pr_rem, "") if num == 134 else ("error", None, "bad")
            def fake_run_merge(cmd, cwd=None, timeout=10.0):
                if cmd and cmd[0] == "git":
                    return orig_run(cmd, cwd=cwd, timeout=timeout)
                merged_cmds.append(list(cmd))
                return 0, '{"merged": true}', ""
            watch.run_cmd = fake_run_merge
            st2 = watch.LiveState(offline=True, sbx_enabled=False)
            st2.start_merge_all((watch.PendingMerge(134, "s134-remote-only", "main", remote_only_sha),), self.repo, wait_timeout=0.1, poll_interval=0.01)
            deadline = time.monotonic() + 5.0
            while st2.merge_all_active and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(
                merged_cmds,
                [["gh", "api", "-X", "PUT", "repos/{owner}/{repo}/pulls/134/merge", "-f", "merge_method=merge", "-f", f"sha={remote_only_sha}"]],
            )
            with st2.lock:
                self.assertEqual(st2.remote_behind_cache.get((local_sha, remote_only_sha)), True)
                self.assertEqual(st2.toast, "Merge All done: 1 merged")
        finally:
            watch.fetch_open_prs = orig_open
            watch.fetch_closed_prs = orig_closed
            watch.fetch_remote_behind = orig_fetch_rb
            watch.fetch_single_pr = orig_single
            watch.run_cmd = orig_run

    def test_post_merge_behind_remote_transition_and_closed_no_ancestor_fallback(self) -> None:
        # 1) Local ancestor path: worktree at local_sha, merged PR headRefOid is local descendant_sha -> DONE!
        wt_loc = self._add_worktree("s140-behind-local")
        loc_sha, _ = self._commit_file(wt_loc, "a.txt", "v1\n", "v1")
        desc_sha, _ = self._commit_file(wt_loc, "a.txt", "v2\n", "v2 remote")
        git(wt_loc, "branch", "refs-keep-140-desc", desc_sha)
        git(wt_loc, "reset", "--hard", "-q", loc_sha)

        # 2) remote_behind_cache path: worktree at loc_sha2, merged PR has remote_only_sha not in local git objects
        wt_rem = self._add_worktree("s141-behind-cached")
        loc_sha2, _ = self._commit_file(wt_rem, "b.txt", "v1\n", "v1")
        rem_only = "e" * 40

        # 3) CLOSED (unmerged) PR MUST NOT ancestor-match (neither via local git nor remote_behind_cache)!
        wt_clsd = self._add_worktree("s142-closed-no-anc")
        loc_sha3, _ = self._commit_file(wt_clsd, "c.txt", "v1\n", "v1")
        desc_sha3, _ = self._commit_file(wt_clsd, "c.txt", "v2\n", "v2")
        git(wt_clsd, "branch", "refs-keep-142-desc", desc_sha3)
        git(wt_clsd, "reset", "--hard", "-q", loc_sha3)

        closed_prs = [
            make_closed_pr(140, branch="s140-behind-local", title="Behind loc (#140)", head_oid=desc_sha, state="MERGED"),
            make_closed_pr(141, branch="s141-behind-cached", title="Behind rem (#141)", head_oid=rem_only, state="MERGED"),
            make_closed_pr(142, branch="s142-closed-no-anc", title="Closed (#142)", head_oid=desc_sha3, state="CLOSED", merged_at=None),
        ]
        cache = {(loc_sha2, rem_only): True, (loc_sha3, desc_sha3): True}
        rows = watch.collect_rows(self.repo, [], "ok", None, closed_prs=closed_prs, remote_behind_cache=cache)
        by_b = {r.branch: r for r in rows}

        self.assertEqual((by_b["s140-behind-local"].code, by_b["s140-behind-local"].pr, by_b["s140-behind-local"].merge_green, by_b["s140-behind-local"].now), ("[x]", "[x]", "DONE", "MERGED #140 (rm wt)"))
        self.assertEqual((by_b["s141-behind-cached"].code, by_b["s141-behind-cached"].pr, by_b["s141-behind-cached"].merge_green, by_b["s141-behind-cached"].now), ("[x]", "[x]", "DONE", "MERGED #141 (rm wt)"))
        # CLOSED unmerged does NOT ancestor-match!
        self.assertEqual((by_b["s142-closed-no-anc"].pr, by_b["s142-closed-no-anc"].pr_number, by_b["s142-closed-no-anc"].merge_green), ("[ ]", None, "NO"))

        # Dirty edit or new commit on behind-remote merged worktrees clears DONE fail-closed
        (wt_loc / "a.txt").write_text("dirty\n", encoding="utf-8")
        self._commit_file(wt_rem, "b.txt", "new-local\n", "new local commit")
        rows_after = {r.branch: r for r in watch.collect_rows(self.repo, [], "ok", None, closed_prs=closed_prs, remote_behind_cache=cache)}
        self.assertEqual((rows_after["s140-behind-local"].pr_number, rows_after["s140-behind-local"].merge_green), (None, "NO"))
        self.assertEqual((rows_after["s141-behind-cached"].pr_number, rows_after["s141-behind-cached"].merge_green), (None, "NO"))

    def test_ci_conflict_labels_row_grouping_merged_header_and_classify_strict(self) -> None:
        # Tightened classify_closed_pr: non-CLOSED/MERGED state with mergedAt returns None
        self.assertIsNone(watch.classify_closed_pr({"state": "UNKNOWN", "mergedAt": "2026-12-11T20:00:00Z"}))
        self.assertEqual(watch.classify_closed_pr({"state": "CLOSED", "mergedAt": "2026-12-11T20:00:00Z"}), "MERGED")
        self.assertEqual(watch.classify_closed_pr({"state": "CLOSED", "mergedAt": None}), "CLOSED")

        # Green-CI conflict vs non-green conflict
        sha = "a" * 40
        g_self = {"__typename": "CheckRun", "name": "self-check", "status": "COMPLETED", "conclusion": "SUCCESS"}
        g_two = {"__typename": "CheckRun", "name": "lint", "status": "COMPLETED", "conclusion": "SUCCESS"}
        g_three = {"__typename": "CheckRun", "name": "unit", "status": "COMPLETED", "conclusion": "NEUTRAL"}
        pr_green_confl = make_pr(120, branch="pr-confl-green", head_oid=sha, mergeable="CONFLICTING", rollup=[g_self, g_two, g_three])
        self.assertEqual(
            watch.evaluate_pr_merge_green(pr_green_confl, has_worktree=False, dirty=0, head_sha="", gh_status="ok"),
            ("NO", "CI 3/3", "CI 3/3 CONFL"),
        )
        for label, bad_rollup in (
            ("failing", [g_self, {"__typename": "CheckRun", "name": "unit", "status": "COMPLETED", "conclusion": "FAILURE"}]),
            ("pending", [g_self, {"__typename": "CheckRun", "name": "unit", "status": "IN_PROGRESS", "conclusion": ""}]),
            ("empty", []),
            ("no_self_check", [g_two, g_three]),
        ):
            pr_bad = make_pr(121, branch="pr-confl-bad", head_oid=sha, mergeable="CONFLICTING", rollup=bad_rollup)
            self.assertEqual(
                watch.evaluate_pr_merge_green(pr_bad, has_worktree=False, dirty=0, head_sha="", gh_status="ok")[2],
                "CONFLICT",
                label,
            )

        # Row grouping: active/open worktrees & PRs -> DONE -> CLSD (preserving relative order within each group)
        wt_done = self._add_worktree("a-done-wt")
        h_done, _ = self._commit_file(wt_done, "a.txt", "1\n", "1")
        wt_clsd = self._add_worktree("b-clsd-wt")
        h_clsd, _ = self._commit_file(wt_clsd, "b.txt", "1\n", "1")
        wt_act = self._add_worktree("z-active-wt")
        self._commit_file(wt_act, "z.txt", "1\n", "1")
        closed_prs = [
            make_closed_pr(10, branch="a-done-wt", head_oid=h_done, state="MERGED"),
            make_closed_pr(11, branch="b-clsd-wt", head_oid=h_clsd, state="CLOSED", merged_at=None),
        ]
        pr_bad_confl = make_pr(121, branch="pr-confl-bad", head_oid=sha, mergeable="CONFLICTING", rollup=[g_two])
        rows = watch.collect_rows(
            self.repo, [pr_green_confl, pr_bad_confl], "ok", None,
            closed_prs=closed_prs,
            session_merged={12: ("m-pr-only", sha, "")},
            session_closed={13: ("c-pr-only", sha, "")},
        )
        self.assertEqual(
            [r.branch for r in rows],
            ["z-active-wt", "pr-confl-green", "pr-confl-bad", "a-done-wt", "m-pr-only", "b-clsd-wt", "c-pr-only"],
        )
        by_b = {r.branch: r for r in rows}
        self.assertEqual(by_b["pr-confl-green"].now, "PR #120 (CI 3/3 CONFL)")
        self.assertEqual(by_b["pr-confl-bad"].now, "PR #121 (CONFLICT)")

        # Header consistency when merged_prs contains an open row in the single tick before local refresh
        single_tick_rows = [
            watch.AgentRow("s1", "b1", "#1", True, "[x]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "PR #120 (CI 3/3, pull)", 120, base_ref="main", head_oid=sha),
            watch.AgentRow("s2", "b2", "#2", True, "[*]", "[x]", "[x]", "[x]", "[x]", 1, "YES", "PR #124 (CI 1/1)", 124, base_ref="main", head_oid=sha),
            by_b["pr-confl-green"],
            by_b["a-done-wt"],
            by_b["b-clsd-wt"],
        ]
        out = watch.render_dashboard(
            single_tick_rows, now_label="03:10:00 UTC", gh_status="ok", gh_age=1.0,
            interactive=True, use_color=False, merged_prs={124},
        )
        self.assertEqual({len(ln) for ln in out.splitlines()}, {116}, out)
        # 5 total: #120 (open+green), #124 (in merged_prs -> counted as MERGED, excluded from PR OPEN/MERGE GREEN/ACTIVE!),
        # #120 confl (open, not green), #10 (DONE), #11 (CLSD) => 2/5 PR OPEN | 1/5 MERGE GREEN | 2 MERGED (no ACTIVE!)
        self.assertIn("2/5 PR OPEN  |  1/5 MERGE GREEN  |  2 MERGED", out)
        self.assertNotIn("ACTIVE", out)
        self.assertIn("PR #120 (CI 3/3, pull)", out)
        self.assertIn("PR #120 (CI 3/3 CONFL)", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
