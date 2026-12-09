#!/usr/bin/env bash
# Unified worktree edit guard for Claude Code and Antigravity.
# Blocks edits to the main checkout, other worktrees, or a worktree's .git entry.
# Allows files outside this repository, .judge-dev/ in the main checkout, and the
# session's own linked worktree.
#
# Usage: worktree-guard.sh [--claude | --antigravity]
#   --claude      : exit 0 allow, exit 2 deny (reason on stderr)
#   --antigravity : exit 0 with JSON {"decision":"allow"|"deny",...} on stdout
set -uo pipefail

mode=""
for arg in "$@"; do
  case "$arg" in
    --claude) mode="claude" ;;
    --antigravity) mode="antigravity" ;;
    *)
      if [ "$mode" = "antigravity" ]; then
        printf '{"decision":"deny","reason":"worktree-guard: unknown argument."}\n'
        exit 0
      fi
      echo "worktree-guard: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if ! command -v python3 > /dev/null 2>&1; then
  if [ "$mode" = "antigravity" ]; then
    printf '{"decision":"deny","reason":"worktree-guard: python3 is required to validate edit paths."}\n'
    exit 0
  fi
  echo "worktree-guard: python3 is required to validate edit paths." >&2
  exit 2
fi

repo_hint=""
if d=$(cd "$(dirname "$0")/../.." 2> /dev/null && pwd); then
  repo_hint=$d
fi

exec python3 -B -c '
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

forced = sys.argv[1]
repo_hint = sys.argv[2]
URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def emit(is_agy: bool, decision: str, reason: str = "") -> None:
    if is_agy:
        out = {"decision": decision}
        if reason:
            out["reason"] = f"worktree-guard: {reason}"
        sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
        sys.exit(0)
    if decision == "deny":
        sys.stderr.write(f"worktree-guard: {reason}\n")
        sys.exit(2)
    sys.exit(0)


def git_path(cwd: str, *args: str) -> str | None:
    if not cwd or "\x00" in cwd or not os.path.isdir(cwd):
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", cwd, "rev-parse", *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip()
    if not out or "\x00" in out:
        return None
    try:
        return os.path.realpath(out)
    except (OSError, ValueError):
        return None


def main() -> None:
    is_agy = forced == "antigravity"
    try:
        raw_bytes = sys.stdin.buffer.read()
        raw = raw_bytes.decode("utf-8")
    except Exception:
        emit(is_agy, "deny", "the hook input could not be decoded as UTF-8.")

    try:
        data = json.loads(raw)
    except Exception:
        is_agy_guess = (
            forced == "antigravity"
            or (forced == "" and ("\"toolCall\"" in raw or "\"hookEventName\"" in raw))
        )
        emit(is_agy_guess, "deny", "the hook input is not JSON.")

    if not isinstance(data, dict):
        emit(forced == "antigravity", "deny", "the hook input must be a JSON object.")

    is_agy = (
        forced == "antigravity"
        or (forced == "" and ("toolCall" in data or "hookEventName" in data))
    )

    if is_agy:
        tc = data.get("toolCall")
        if not isinstance(tc, dict) or not isinstance(tc.get("args"), dict):
            emit(True, "deny", "the hook input names no file.")
        raw_path = tc["args"].get("Path")
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            emit(True, "deny", "the hook input names no valid file.")
        if URI_RE.match(raw_path):
            emit(True, "deny", "URI paths are not allowed; use a plain file path.")

        cwd_val = data.get("cwd")
        if cwd_val is None:
            cwd = ""
        elif isinstance(cwd_val, str) and "\x00" not in cwd_val:
            cwd = cwd_val
        else:
            emit(True, "deny", "cwd must be a valid string.")
        if cwd and not os.path.isabs(cwd):
            emit(True, "deny", "cwd must be an absolute path.")
        if not os.path.isabs(raw_path) and not cwd:
            emit(True, "deny", "relative path requires cwd.")

        ws_raw = data.get("workspacePaths")
        if ws_raw is None:
            ws_list = []
        elif isinstance(ws_raw, list) and all(isinstance(w, str) and "\x00" not in w for w in ws_raw):
            ws_list = ws_raw
        else:
            emit(True, "deny", "workspacePaths must be a list of valid strings.")
        if not ws_list and not cwd:
            emit(True, "deny", "the hook input names no workspace or cwd.")

        common = git_path(repo_hint, "--path-format=absolute", "--git-common-dir")
        if not common:
            emit(True, "deny", "could not locate git common directory.")
        root = os.path.dirname(common)
    else:
        tool_input = data.get("tool_input")
        if not isinstance(tool_input, dict):
            emit(False, "deny", "the hook input names no file.")
        raw_path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path:
            emit(False, "deny", "the hook input names no valid file.")
        cwd_val = data.get("cwd")
        if cwd_val is None:
            cwd = ""
        elif isinstance(cwd_val, str) and "\x00" not in cwd_val:
            cwd = cwd_val
        else:
            emit(False, "deny", "cwd must be a valid string.")
        proj_dir = os.environ.get("CLAUDE_PROJECT_DIR", "")
        if "\x00" in proj_dir or (proj_dir and not os.path.isdir(proj_dir)):
            emit(False, "deny", f"the session folder ({proj_dir}) does not exist.")
        try:
            base_dir = cwd or os.getcwd()
        except OSError:
            emit(False, "deny", "current working directory does not exist.")
        home = proj_dir or base_dir
        common = git_path(home, "--path-format=absolute", "--git-common-dir") or git_path(
            base_dir, "--path-format=absolute", "--git-common-dir"
        )
        if not common:
            emit(False, "deny", "neither the session folder nor its current folder is a git checkout.")
        root = os.path.dirname(common)

    ignore_case = False
    try:
        ic_proc = subprocess.run(
            ["git", "-C", root, "config", "--bool", "core.ignorecase"],
            capture_output=True,
            text=True,
            check=False,
        )
        ignore_case = ic_proc.stdout.strip() == "true"
    except OSError:
        emit(is_agy, "deny", "git is required to validate repository paths.")

    if not ignore_case:
        c_base = os.path.basename(common)
        c_flip = c_base.swapcase()
        if c_flip != c_base:
            flipped = os.path.join(os.path.dirname(common), c_flip)
            if os.path.exists(flipped):
                try:
                    ignore_case = os.path.samefile(common, flipped)
                except OSError:
                    pass

    def norm(p: str) -> str:
        return p.lower() if ignore_case else p

    root_n, common_n = norm(root), norm(common)

    def checkout_of(d: str) -> str | None:
        if not d or "\x00" in d or not os.path.isdir(d):
            return None
        c = git_path(d, "--path-format=absolute", "--git-common-dir")
        if not c or norm(c) != common_n:
            return None
        return git_path(d, "--show-toplevel")

    def target_checkout_of(p: str) -> str | None:
        probe = p
        while not os.path.isdir(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                return None
            probe = parent
        return checkout_of(probe)

    if is_agy:
        linked_ws = ""
        main_seen = False
        for ws in ws_list:
            if not ws or not os.path.isabs(ws):
                emit(True, "deny", "workspacePaths entries must be absolute.")
            if not os.path.isdir(ws):
                emit(True, "deny", f"workspacePaths entry does not exist: {ws}.")
            top = checkout_of(ws)
            if not top:
                continue
            if norm(top) == root_n:
                main_seen = True
            elif not linked_ws:
                linked_ws = top
            elif norm(linked_ws) != norm(top):
                emit(True, "deny", f"workspacePaths mixes two worktrees ({linked_ws} and {top}).")
        if linked_ws and main_seen:
            cwd_top = checkout_of(cwd) if cwd else None
            if not cwd_top or norm(cwd_top) != norm(linked_ws):
                emit(True, "deny", f"workspacePaths mixes main checkout and {linked_ws} while cwd is outside {linked_ws}.")
        home = linked_ws or root
        base_dir = cwd
        full_path = raw_path if os.path.isabs(raw_path) else os.path.join(cwd, raw_path)
    else:
        full_path = raw_path if os.path.isabs(raw_path) else os.path.join(base_dir, raw_path)

    try:
        resolved = os.path.realpath(full_path)
    except (OSError, ValueError):
        emit(is_agy, "deny", "the target file path could not be resolved.")

    path_n = norm(resolved)
    in_repo = path_n == root_n or path_n.startswith(root_n + "/")
    target_wt = None if in_repo else target_checkout_of(resolved)
    if not in_repo and not target_wt:
        emit(is_agy, "allow")

    if path_n.startswith(root_n + "/.judge-dev/"):
        emit(is_agy, "allow")

    own = checkout_of(home)
    if own and norm(own) == root_n and base_dir:
        own = checkout_of(base_dir)

    if own and norm(own) != root_n:
        own_n = norm(own)
        if path_n == own_n + "/.git" or path_n.startswith(own_n + "/.git/"):
            emit(is_agy, "deny", f"{resolved} ties this worktree to the repository. It is not edited.")
        if path_n.startswith(own_n + "/"):
            emit(is_agy, "allow")
        emit(is_agy, "deny", f"{resolved} is outside this session worktree, {own}. Edit only files in that worktree.")

    if path_n.startswith(root_n + "/.claude/worktrees/") or target_wt:
        emit(is_agy, "deny", f"{resolved} is in another session worktree, and this session has none of its own.")

    emit(is_agy, "deny", f"{resolved} is in the main checkout, and this session has no worktree. Work in one under .claude/worktrees/.")


try:
    main()
except SystemExit:
    raise
except Exception as exc:
    emit(forced == "antigravity", "deny", f"unexpected guard error: {type(exc).__name__}.")
' "$mode" "$repo_hint"
