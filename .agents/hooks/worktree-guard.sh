#!/usr/bin/env bash
# Antigravity PreToolUse adapter delegating to .claude/hooks/worktree-guard.sh.
set -uo pipefail

input=$(cat)
if ! command -v jq > /dev/null 2>&1; then
  printf '{"decision":"deny","reason":"worktree-guard: jq is not installed."}\n'
  exit 0
fi

deny() {
  printf '%s' "$*" | jq -cRs '{decision: "deny", reason: .}' \
    || printf '{"decision":"deny","reason":"worktree-guard: refused."}\n'
  exit 0
}

printf '%s' "$input" | jq -e 'type == "object"' > /dev/null 2>&1 \
  || deny "worktree-guard: the hook input is not JSON."
raw_path=$(printf '%s' "$input" | jq -er '.toolCall.args.Path | if type == "string" and length > 0 then . else error("bad") end' 2> /dev/null) \
  || deny "worktree-guard: the hook input names no file."
printf '%s' "$raw_path" | grep -Eq '^[A-Za-z][A-Za-z0-9+.-]*:' \
  && deny "worktree-guard: URI paths are not allowed; use a plain file path."

cwd=$(printf '%s' "$input" | jq -er 'if has("cwd") and .cwd != null then (.cwd | if type == "string" then . else error("bad") end) else "" end' 2> /dev/null) \
  || deny "worktree-guard: cwd must be a string."
case "$cwd" in "" | /*) ;; *) deny "worktree-guard: cwd must be an absolute path." ;; esac
case "$raw_path" in /*) ;; *) [ -n "$cwd" ] || deny "worktree-guard: relative path requires cwd." ;; esac

repo_root=$(cd "$(dirname "$0")/../.." && pwd) \
  || deny "worktree-guard: could not locate repository root."
common=$(git -C "$repo_root" rev-parse --path-format=absolute --git-common-dir 2> /dev/null) \
  || deny "worktree-guard: could not locate git common directory."
real_common=$(realpath -- "$common")
repo_main=$(dirname "$real_common")
delegate="$repo_main/.claude/hooks/worktree-guard.sh"
[ -x "$delegate" ] || deny "worktree-guard: $delegate is missing or not executable."

linked_ws=""
while IFS= read -r -d '' ws; do
  case "$ws" in /*) ;; *) deny "worktree-guard: workspacePaths entries must be absolute." ;; esac
  [ -d "$ws" ] || deny "worktree-guard: workspacePaths entry does not exist: $ws."
  ws_common=$(git -C "$ws" rev-parse --path-format=absolute --git-common-dir 2> /dev/null || true)
  if [ -n "$ws_common" ] && [ "$(realpath -- "$ws_common")" = "$real_common" ]; then
    ws_top=$(realpath -- "$(git -C "$ws" rev-parse --show-toplevel)")
    if [ "$ws_top" != "$repo_main" ]; then
      if [ -z "$linked_ws" ]; then
        linked_ws="$ws_top"
      elif [ "$linked_ws" != "$ws_top" ]; then
        deny "worktree-guard: workspacePaths mixes two worktrees ($linked_ws and $ws_top)."
      fi
    fi
  fi
done < <(printf '%s' "$input" | jq -j '(.workspacePaths // [])[] | . + "\u0000"')

project_dir=${linked_ws:-$repo_main}
payload=$(printf '%s' "$input" | jq -ce '{tool_name: "Edit", cwd: (.cwd // ""), tool_input: {file_path: .toolCall.args.Path}}' 2> /dev/null) \
  || deny "worktree-guard: could not build delegate input."

msg=$(cd / && printf '%s' "$payload" | CLAUDE_PROJECT_DIR="$project_dir" "$delegate" 2>&1)
rc=$?
[ "$rc" = 0 ] && { printf '{"decision":"allow"}\n'; exit 0; }
[ -n "$msg" ] || msg="worktree-guard: refused (exit $rc)."
deny "$msg"
