#!/usr/bin/env bash
# Blocks Claude/Antigravity file edits to main checkout, other worktrees, or .git.
# Allows files outside the repo, .judge-dev/ in main checkout, and the session's own linked worktree.
# Exit code: 0 allowed, 2 refused.
set -uo pipefail

deny() {
  echo "worktree-guard: $*" >&2
  exit 2
}

command -v python3 > /dev/null 2>&1 || deny "python3 is required to validate edit paths."

exec python3 -B -c '
import json
import os
import subprocess
import sys


def deny(msg: str) -> None:
    print(f"worktree-guard: {msg}", file=sys.stderr)
    sys.exit(2)


def git_path(cwd: str, *args: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", cwd, "rev-parse", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip()
    return os.path.realpath(out) if out else None


try:
    data = json.loads(sys.stdin.read())
except Exception:
    deny("the hook input is not JSON.")

if not isinstance(data, dict):
    deny("the hook input must be a JSON object.")

tool_input = data.get("tool_input") or {}
raw_path = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
cwd = data.get("cwd") or ""
if not isinstance(raw_path, str) or not raw_path:
    deny("the hook input names no file.")
if not isinstance(cwd, str):
    deny("cwd must be a string.")

base_dir = cwd or os.getcwd()
full_path = raw_path if os.path.isabs(raw_path) else os.path.join(base_dir, raw_path)
try:
    resolved = os.path.realpath(full_path)
except OSError:
    deny("the target file path could not be resolved.")

proj_dir = os.environ.get("CLAUDE_PROJECT_DIR", "")
if proj_dir and not os.path.isdir(proj_dir):
    deny(f"the session folder ({proj_dir}) does not exist.")

home = proj_dir or base_dir
common = git_path(home, "--path-format=absolute", "--git-common-dir") or git_path(
    base_dir, "--path-format=absolute", "--git-common-dir"
)
if not common:
    deny("neither the session folder nor its current folder is a git checkout.")

root = os.path.dirname(common)
ignore_case = (
    subprocess.run(
        ["git", "-C", root, "config", "--bool", "core.ignorecase"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    == "true"
)


def norm(p: str) -> str:
    return p.lower() if ignore_case else p


path_n, root_n, common_n = norm(resolved), norm(root), norm(common)
if path_n != root_n and not path_n.startswith(root_n + "/"):
    sys.exit(0)

if path_n.startswith(root_n + "/.judge-dev/"):
    sys.exit(0)


def checkout_of(d: str) -> str | None:
    if not d or not os.path.isdir(d):
        return None
    c = git_path(d, "--path-format=absolute", "--git-common-dir")
    if not c or norm(c) != common_n:
        return None
    return git_path(d, "--show-toplevel")


own = checkout_of(home)
if own and norm(own) == root_n:
    own = checkout_of(base_dir)

if own and norm(own) != root_n:
    own_n = norm(own)
    if path_n == own_n + "/.git" or path_n.startswith(own_n + "/.git/"):
        deny(f"{resolved} ties this worktree to the repository. It is not edited.")
    if path_n.startswith(own_n + "/"):
        sys.exit(0)
    deny(f"{resolved} is outside this session worktree, {own}. Edit only files in that worktree.")

if path_n.startswith(root_n + "/.claude/worktrees/"):
    deny(f"{resolved} is in another session worktree, and this session has none of its own.")

deny(f"{resolved} is in the main checkout, and this session has no worktree. Work in one under .claude/worktrees/.")
'
