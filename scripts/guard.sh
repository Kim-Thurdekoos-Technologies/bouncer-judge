#!/usr/bin/env bash
# Refuses git operations that bypass the branch/worktree/PR workflow.
#   scripts/guard.sh commit   called by pre-commit hook
#   scripts/guard.sh push     called by pre-push hook (refs on stdin)
set -euo pipefail

refuse() {
  echo "guard: $*" >&2
  exit 1
}

case "${1:-}" in
  commit)
    git_dir=$(git rev-parse --path-format=absolute --git-dir 2> /dev/null) \
      || refuse "this is not a git repository."
    common=$(git rev-parse --path-format=absolute --git-common-dir 2> /dev/null) \
      || refuse "this is not a git repository."
    if command -v realpath > /dev/null 2>&1; then
      git_dir=$(realpath -- "$git_dir" 2> /dev/null) || refuse "could not resolve git directory."
      common=$(realpath -- "$common" 2> /dev/null) || refuse "could not resolve git common directory."
    fi
    commits=$(git rev-list --all --max-count=1 2> /dev/null) \
      || refuse "could not inspect commits in this repository."
    if [ -z "$commits" ] && ! git rev-parse -q --verify HEAD > /dev/null 2>&1; then
      exit 0
    fi
    branch=""
    if branch=$(git symbolic-ref -q --short HEAD 2> /dev/null); then
      :
    else
      rc=$?
      [ "$rc" -eq 1 ] || refuse "could not inspect HEAD."
      branch=""
    fi
    if [ "$branch" = main ]; then
      refuse "this is the branch main. Work on a branch of your own."
    fi
    if [ "${IS_SANDBOX:-}" = 1 ] && { [ "$git_dir" = "$common" ] || [ "$git_dir" -ef "$common" ]; }; then
      refuse "this is the main checkout. In the sandbox, work in a worktree under .claude/worktrees/."
    fi
    ;;
  push)
    while IFS= read -r line || [ -n "$line" ]; do
      local_ref="" local_sha="" remote_ref="" remote_sha="" extra=""
      IFS=$' \t' read -r local_ref local_sha remote_ref remote_sha extra <<< "$line" || true
      [ -n "$local_ref" ] || continue
      if [ -z "$local_sha" ] || [ -z "$remote_ref" ] || [ -z "$remote_sha" ] || [ -n "$extra" ]; then
        refuse "malformed push ref line: $line"
      fi
      if [ "$remote_ref" = refs/heads/main ] && ! [[ "$remote_sha" =~ ^0+$ ]]; then
        refuse "this push would change main on the remote. Open a pull request. Mia merges it."
      fi
    done
    ;;
  *)
    echo "usage: scripts/guard.sh commit|push" >&2
    exit 64
    ;;
esac
