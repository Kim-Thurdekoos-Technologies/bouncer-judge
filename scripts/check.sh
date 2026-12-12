#!/usr/bin/env bash
# Fast deterministic local self-check parity for bouncer-judge (offline; never reads eval.env).
set -euo pipefail

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: scripts/check.sh [--no-tests]"
  exit 0
fi

run_tests=1
case "${1:-}" in
  "") ;;
  --no-tests) run_tests=0 ;;
  *) echo "usage: scripts/check.sh [--no-tests]" >&2; exit 64 ;;
esac

# Clear any inherited Git hook env vars so temp-repo test suites stay isolated.
while IFS= read -r v; do unset "$v"; done < <(git rev-parse --local-env-vars)
root=$(git rev-parse --show-toplevel)
cd "$root"

for cmd in bash python3 shellcheck shfmt bats actionlint zizmor; do
  command -v "$cmd" > /dev/null 2>&1 || { echo "check: missing required command: $cmd" >&2; exit 1; }
done

marker_head=$(git rev-parse -q --verify HEAD 2> /dev/null || true)
marker_tree=$(git rev-parse -q --verify 'HEAD^{tree}' 2> /dev/null || true)
marker_dirty_start=1
if status_out=$(git status --porcelain 2> /dev/null) && [ -z "$status_out" ]; then
  marker_dirty_start=0
fi

marker_tree_valid=0
if [[ "$marker_tree" =~ ^[0-9a-f]{40}$ ]]; then
  marker_tree_valid=1
fi

marker_write_tree=0
if [ "$run_tests" = 1 ] && [ "$marker_dirty_start" = 0 ] && [ "$marker_tree_valid" = 1 ]; then
  marker_write_tree=1
fi

check_completed=0

write_check_marker() {
  local status=$1 dirty=$2 exit_code=$3 write_tree_marker=$4
  git check-ignore -q .judge-dev/x 2> /dev/null || return 0
  [ ! -L .judge-dev ] || return 0
  [ ! -L .judge-dev/review ] || return 0
  if [ -n "$marker_tree" ] && [ -L ".judge-dev/review/$marker_tree" ]; then
    return 0
  fi

  python3 -B - "$root" "$marker_tree" "$marker_head" "$dirty" "$run_tests" "$status" "$exit_code" "$$" "$write_tree_marker" <<'PY' 2> /dev/null || true
import datetime
import json
import os
import re
import socket
import sys
import tempfile

root = sys.argv[1]
tree = sys.argv[2]
head = sys.argv[3]
dirty = sys.argv[4] == "1"
run_tests = sys.argv[5] == "1"
status = sys.argv[6]
exit_code = None if sys.argv[7] == "" else int(sys.argv[7])
pid = int(sys.argv[8])
write_tree_marker = sys.argv[9] == "1"

payload = {
    "schema": "bouncer-judge.check.v1",
    "tree": tree,
    "head": head,
    "dirty": dirty,
    "run_tests": run_tests,
    "status": status,
    "exit_code": exit_code,
    "pid": pid,
    "hostname": socket.gethostname(),
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
body = json.dumps(payload, indent=2) + "\n"
real_root = os.path.realpath(root)


def atomic_write(rel_parts: list[str]) -> None:
    cur = root
    for part in rel_parts[:-1]:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return
        if os.path.exists(cur):
            if not os.path.isdir(cur):
                return
        else:
            try:
                os.mkdir(cur)
            except FileExistsError:
                if os.path.islink(cur) or not os.path.isdir(cur):
                    return
    real_parent = os.path.realpath(cur)
    if os.path.commonpath([real_root, real_parent]) != real_root or real_parent == real_root:
        return
    target = os.path.join(cur, rel_parts[-1])
    if os.path.islink(target) or (os.path.exists(target) and os.path.isdir(target)):
        return
    fd, tmp_path = tempfile.mkstemp(prefix=".check-marker-", dir=cur)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(tmp_path, 0o644)
        if os.path.islink(target):
            os.unlink(tmp_path)
            return
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


atomic_write([".judge-dev", "check-latest.json"])
if write_tree_marker and re.fullmatch(r"[0-9a-f]{40}", tree):
    atomic_write([".judge-dev", "review", tree, "check.json"])
PY
}

finish_check_marker() {
  local rc=$?
  cd "$root" 2> /dev/null || return 0
  local dirty_end=1 tree_end="" final_status="" final_dirty="$marker_dirty_start" status_end_out=""
  local marker_rc=$rc
  if status_end_out=$(git status --porcelain 2> /dev/null) && [ -z "$status_end_out" ]; then
    dirty_end=0
  fi
  tree_end=$(git rev-parse -q --verify 'HEAD^{tree}' 2> /dev/null || true)

  if [ "$rc" -eq 0 ] && [ "$check_completed" != 1 ]; then
    marker_rc=1
  fi

  if [ "$run_tests" = 1 ] && [ "$marker_dirty_start" = 0 ] && { [ "$dirty_end" != 0 ] || [ "$tree_end" != "$marker_tree" ]; }; then
    final_status="STALE"
    final_dirty=1
  else
    if [ "$dirty_end" != 0 ] || [ "$tree_end" != "$marker_tree" ]; then
      final_dirty=1
    fi
    if [ "$rc" -eq 0 ] && [ "$check_completed" = 1 ]; then
      final_status="PASS"
    else
      final_status="FAIL"
    fi
  fi

  write_check_marker "$final_status" "$final_dirty" "$marker_rc" "$marker_write_tree" || true
}

trap finish_check_marker EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
write_check_marker "RUNNING" "$marker_dirty_start" "" "$marker_write_tree" || true

echo "==> bash -n"
while IFS= read -r script; do
  bash -n "$script"
done < <(find actions tests scripts .githooks .claude/hooks -type f \( -name '*.sh' -o -path '.githooks/*' \) 2> /dev/null | LC_ALL=C sort)

echo "==> shellcheck"
while IFS= read -r script; do
  shellcheck "$script"
done < <(find actions tests scripts .githooks .claude/hooks -type f \( -name '*.sh' -o -path '.githooks/*' \) ! -path 'actions/judge/files/*' 2> /dev/null | LC_ALL=C sort)

echo "==> python syntax"
while IFS= read -r py_script; do
  python3 -B -c 'import ast, pathlib, sys; ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"), filename=sys.argv[1])' "$py_script"
done < <(find actions tests scripts -type f -name '*.py' ! -path 'actions/judge/files/*' | LC_ALL=C sort)

echo "==> actionlint"
actionlint

echo "==> zizmor (offline)"
zizmor --offline --format=github .

if command -v gitleaks > /dev/null 2>&1; then
  echo "==> gitleaks"
  gitleaks git --pre-commit --no-banner --redact
  gitleaks git --staged --no-banner --redact
  if git rev-parse -q --verify origin/main > /dev/null 2>&1; then
    if [ "$(git rev-list --count origin/main..HEAD)" -gt 0 ]; then
      gitleaks git --no-banner --redact --log-opts="origin/main..HEAD"
    fi
  fi
fi

if [ "$run_tests" = 1 ]; then
  while IFS= read -r test_script; do
    echo "==> $test_script"
    bash "$test_script"
  done < <(find tests -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
fi

check_completed=1
echo "check: PASS"
