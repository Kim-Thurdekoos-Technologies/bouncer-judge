#!/usr/bin/env bash
# Starts, lists, removes, and garbage-collects parallel bouncer-judge builder worktrees.
#   scripts/agent.sh new NAME [PROMPT...]  create .claude/worktrees/NAME on branch NAME and launch tmux
#   scripts/agent.sh list                  list checkouts; fail if main checkout is dirty or off main
#   scripts/agent.sh rm NAME               remove a clean, pushed worktree
#   scripts/agent.sh gc [OPTIONS]          sweep merged worktrees, merged branches, and stale review dirs
set -euo pipefail

die() { echo "agent: $*" >&2; exit 1; }
usage() {
  echo "usage: scripts/agent.sh new NAME [PROMPT...] | list | rm NAME | gc [--dry-run] [--include-closed] [--review-days N] [--check]" >&2
  exit 64
}

common=$(git rev-parse --path-format=absolute --git-common-dir 2> /dev/null) \
  || die "this is not a git repository."
root=$(dirname "$common")
wt_dir="$root/.claude/worktrees"
cd "$root"

check_name() {
  [[ "${1:-}" =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]] \
    || die "a name is 1 to 40 characters: lower-case letters, digits and hyphens."
  [ "$1" != main ] || die "main is not a name for an agent."
}

in_lines() {
  [ -n "$2" ] && printf '%s\n' "$2" | grep -Fqx -- "$1"
}

is_managed_wt() {
  local wt=$1 rel
  [[ "$wt" == "$wt_dir/"* ]] || return 1
  rel=${wt#"$wt_dir"/}
  [ -n "$rel" ] && [[ "$rel" != */* ]]
}

each_worktree() {
  local cb=$1 line wt="" head="" branch="" prunable=0 locked=0
  while IFS= read -r line; do
    if [ -z "$line" ]; then
      [ -z "$wt" ] || { "$cb" "$wt" "$head" "$branch" "$prunable" "$locked"; wt="" head="" branch="" prunable=0 locked=0; }
      continue
    fi
    case "$line" in
      "worktree "*) wt=${line#"worktree "} ;;
      "HEAD "*) head=${line#"HEAD "} ;;
      "branch refs/heads/"*) branch=${line#"branch refs/heads/"} ;;
      "branch "*) branch=${line#"branch "} ;;
      detached) branch="(detached)" ;;
      bare) branch="(bare)" ;;
      prunable | "prunable "*) prunable=1 ;;
      locked | "locked "*) locked=1 ;;
    esac
  done < <(git worktree list --porcelain)
  [ -z "$wt" ] || "$cb" "$wt" "$head" "$branch" "$prunable" "$locked"
}

verify_worktree_ok() {
  local p=$1 real_p real_common wt_top wt_common wt_git
  [ ! -L "$wt_dir" ] && [ ! -L "$p" ] && [ -d "$p" ] || return 1
  real_p=$(realpath -- "$p" 2> /dev/null) && real_common=$(realpath -- "$common" 2> /dev/null) || return 1
  wt_top=$(git -C "$p" rev-parse --show-toplevel 2> /dev/null) && wt_top=$(realpath -- "$wt_top" 2> /dev/null) || return 1
  wt_common=$(git -C "$p" rev-parse --path-format=absolute --git-common-dir 2> /dev/null) && wt_common=$(realpath -- "$wt_common" 2> /dev/null) || return 1
  wt_git=$(git -C "$p" rev-parse --path-format=absolute --git-dir 2> /dev/null) && wt_git=$(realpath -- "$wt_git" 2> /dev/null) || return 1
  [ "$wt_top" = "$real_p" ] && [ "$wt_common" = "$real_common" ] && [ "$wt_git" != "$real_common" ]
}

verify_worktree() {
  local p=$1
  [ ! -L "$wt_dir" ] || die "$wt_dir is a symlink."
  [ ! -L "$p" ] || die "$p is a symlink, not a worktree of this repository."
  verify_worktree_ok "$p" || die "$p exists and is not a worktree of this repository."
}

cmd_new() {
  local name=${1:-}
  check_name "$name"
  shift
  local prompt="$*"
  [ "${IS_SANDBOX:-}" = 1 ] \
    || die "this is not the sbx sandbox (IS_SANDBOX is not 1). Agents are started inside it."
  git rev-parse -q --verify HEAD > /dev/null \
    || die "there is no commit yet. A worktree needs one to start from."

  local -a cmd=()
  if [ "${BOUNCER_AGENT_NO_START:-0}" != 1 ]; then
    read -r -a cmd <<< "${BOUNCER_AGENT_CMD:-agy --dangerously-skip-permissions}"
    [ ${#cmd[@]} -gt 0 ] || die "BOUNCER_AGENT_CMD is empty."
  fi

  local path="$wt_dir/$name"
  [ ! -L "$wt_dir" ] || die "$wt_dir is a symlink."
  [ ! -L "$path" ] || die "$path is a symlink, not a worktree of this repository."
  git check-ignore -q .claude/worktrees/x \
    || die ".claude/worktrees/ is not in .gitignore."

  exec 8> "$common/judge-agent.lock"
  flock -w 120 8 || die "another worktree is being made, and it did not finish in 120 s."
  [ ! -L "$wt_dir" ] || die "$wt_dir is a symlink."
  [ ! -L "$path" ] || die "$path is a symlink, not a worktree of this repository."
  if [ ! -e "$path" ]; then
    if git rev-parse -q --verify "refs/heads/$name" > /dev/null; then
      git worktree add --quiet "$path" "$name"
      echo "agent: made $path on the branch $name, which was already there"
    else
      local base=main
      if git remote get-url origin > /dev/null 2>&1; then
        git fetch --quiet origin main || die "could not fetch main from origin."
        base=origin/main
      fi
      git worktree add --quiet --no-track -b "$name" "$path" "$base"
      echo "agent: made $path on the new branch $name, from $base"
    fi
  fi
  flock -u 8
  exec 8>&-
  verify_worktree "$path"

  if [ "${BOUNCER_AGENT_NO_START:-0}" = 1 ]; then
    return 0
  fi

  local session="judge-$name"
  if tmux has-session -t "=$session" 2> /dev/null; then
    echo "agent: $name is already running."
    [ -z "$prompt" ] || echo "agent: the prompt was not given to it. Attach and type it there." >&2
  else
    if [ -n "$prompt" ]; then
      if [ "$(basename -- "${cmd[0]}")" = agy ]; then
        case "${cmd[${#cmd[@]}-1]}" in
          -i | --prompt-interactive | -p | --print | --prompt) cmd+=("$prompt") ;;
          *) cmd+=(-i "$prompt") ;;
        esac
      else
        cmd+=("$prompt")
      fi
    fi
    tmux new-session -d -s "$session" -n agent -c "$path" "${cmd[@]}"
    echo "agent: started $name in tmux session $session."
  fi
  echo "agent: to look at it: tmux attach -t $session"
}

cmd_list() {
  local bad=0 ext_count=0
  printf '%-24s %-24s %7s  %-5s %s\n' CHECKOUT BRANCH CHANGES TMUX "NOT PUSHED"
  _list_row() {
    local wt=$1 _head=$2 wt_branch=$3 prunable=$4 _locked=$5
    local label branch dirty session=no unpushed commits suffix=""
    if [ "$wt" = "$root" ]; then
      label="(main checkout)"
    elif is_managed_wt "$wt"; then
      label=${wt#"$wt_dir"/}
      ! tmux has-session -t "=judge-$label" 2> /dev/null || session=yes
    else
      ext_count=$((ext_count + 1))
      label="(external/orphan)"
      session="n/a"
      suffix=" [$wt]"
    fi
    if [ "$wt" != "$root" ] && { [ ! -d "$wt" ] || [ -L "$wt" ] || [ "$prunable" = 1 ]; }; then
      printf '%-24s %-24s %7s  %-5s %s\n' "$label" "${wt_branch:-(unknown)}" "-" "$session" "missing/prunable${suffix}"
      return 0
    fi
    branch=$(git -C "$wt" symbolic-ref -q --short HEAD 2> /dev/null || echo "${wt_branch:-(detached)}")
    dirty=$(git -C "$wt" status --porcelain 2> /dev/null | wc -l | tr -d ' ')
    unpushed=$(git -C "$wt" rev-list --count HEAD --not --remotes 2> /dev/null || echo "?")
    printf '%-24s %-24s %7s  %-5s %s\n' "$label" "$branch" "$dirty" "$session" "$unpushed commits${suffix}"
    if [ "$wt" = "$root" ]; then
      if ! commits=$(git -C "$root" rev-list --all --max-count=1 2> /dev/null); then
        bad=1
      elif [ -n "$commits" ]; then
        if ! git -C "$wt" rev-parse -q --verify HEAD > /dev/null 2>&1 \
          || [ "$dirty" != 0 ] || [ "$branch" != main ]; then
          bad=1
        fi
      fi
    fi
  }
  each_worktree _list_row
  [ "$ext_count" -eq 0 ] \
    || echo "agent: warning: $ext_count external/orphan worktree(s) outside .claude/worktrees/ (not managed by agent.sh)." >&2
  if [ "$bad" = 1 ]; then
    echo >&2
    echo "agent: the main checkout has changes, or is not on main. Nobody works there." >&2
    return 1
  fi
}

cmd_rm() {
  local name=${1:-}
  check_name "$name"
  local path="$wt_dir/$name"
  [ ! -L "$wt_dir" ] || die "$wt_dir is a symlink."
  [ ! -L "$path" ] || die "$path is a symlink, not a worktree of this repository."
  [ -d "$path" ] || die "there is no worktree $path."
  verify_worktree "$path"
  [ -z "$(git -C "$path" status --porcelain)" ] \
    || die "$name has changes that are not committed. Nothing was removed."
  local unpushed
  unpushed=$(git -C "$path" rev-list --count HEAD --not --remotes)
  [ "$unpushed" = 0 ] \
    || die "$name has $unpushed commits that are on no remote. Push them first. Nothing was removed."
  tmux kill-session -t "=judge-$name" 2> /dev/null || true
  git worktree remove "$path"
  echo "agent: removed the worktree $name."
  local base=main
  ! git rev-parse -q --verify refs/remotes/origin/main > /dev/null || base=origin/main
  if git rev-parse -q --verify "refs/heads/$name" > /dev/null; then
    if git merge-base --is-ancestor "refs/heads/$name" "$base"; then
      git branch -q -D "$name"
      echo "agent: deleted the branch $name: $base holds all of it."
    else
      echo "agent: kept the branch $name: $base does not hold all of it."
    fi
  fi
}

is_real_branch() {
  [ -n "$1" ] && [ "$1" != "(detached)" ] && [ "$1" != "(bare)" ]
}

cmd_gc() {
  local dry_run=0 check_mode=0 include_closed=0 review_days=7 locked_fd=0 pending=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) dry_run=1; shift ;;
      --check) check_mode=1; dry_run=1; shift ;;
      --include-closed) include_closed=1; shift ;;
      --review-days) [ $# -ge 2 ] || die "--review-days requires a non-negative integer."; review_days=$2; shift 2 ;;
      --review-days=*) review_days=${1#--review-days=}; shift ;;
      -h | --help) echo "usage: scripts/agent.sh gc [--dry-run] [--include-closed] [--review-days N] [--check]"; return 0 ;;
      *) usage ;;
    esac
  done
  [[ "$review_days" =~ ^[0-9]+$ ]] || die "--review-days must be a non-negative integer."
  if [ "$include_closed" = 1 ]; then
    command -v gh > /dev/null 2>&1 || die "gh is required for --include-closed."
    command -v jq > /dev/null 2>&1 || die "jq is required for --include-closed."
  fi

  _gc_unlock() {
    [ "$locked_fd" = 1 ] || return 0
    flock -u 8 2> /dev/null || true; exec 8>&- 2> /dev/null || true; locked_fd=0
  }
  if [ "$dry_run" = 0 ]; then
    exec 8> "$common/judge-agent.lock"
    flock -w 120 8 || die "another worktree operation did not finish in 120 s."
    locked_fd=1
    if git remote get-url origin > /dev/null 2>&1; then
      git fetch --prune --quiet origin || { _gc_unlock; die "could not fetch from origin."; }
    fi
  fi

  local base=""
  if git rev-parse -q --verify refs/remotes/origin/main > /dev/null 2>&1; then base=origin/main
  elif git rev-parse -q --verify refs/heads/main > /dev/null 2>&1; then base=main
  else _gc_unlock; die "cannot resolve origin/main or main."; fi

  if git rev-parse -q --verify refs/remotes/origin/main > /dev/null 2>&1 \
    && git rev-parse -q --verify refs/heads/main > /dev/null 2>&1; then
    local main_sha origin_main_sha main_branch main_dirty
    main_sha=$(git -C "$root" rev-parse -q --verify refs/heads/main)
    origin_main_sha=$(git -C "$root" rev-parse -q --verify refs/remotes/origin/main)
    if [ "$main_sha" != "$origin_main_sha" ]; then
      main_branch=$(git -C "$root" symbolic-ref -q --short HEAD 2> /dev/null || true)
      main_dirty=$(git -C "$root" status --porcelain 2> /dev/null || echo "dirty")
      if [ "$main_branch" != main ] || [ -n "$main_dirty" ]; then
        echo "gc: skipping main fast-forward: main checkout is dirty or not on main." >&2
      elif git merge-base --is-ancestor refs/heads/main refs/remotes/origin/main 2> /dev/null; then
        pending=$((pending + 1))
        if [ "$dry_run" = 1 ]; then echo "gc: [dry-run] would fast-forward main to origin/main"
        else git -C "$root" merge --ff-only --quiet origin/main; echo "gc: fast-forwarded main to origin/main"; fi
      else
        echo "gc: skipping main fast-forward: local main has diverged from origin/main." >&2
      fi
    fi
  fi

  local active_branches="" removed_branches="" live_trees=""
  _add_live_tree() {
    local t=""
    [ -n "${1:-}" ] || return 0
    t=$(git rev-parse -q --verify "${1}^{tree}" 2> /dev/null || true)
    if [[ "$t" =~ ^[0-9a-f]{40}$ ]] && ! in_lines "$t" "$live_trees"; then live_trees+="${t}"$'\n'; fi
  }
  _keep_wt() {
    local br=$1 ref=${2:-}
    if is_real_branch "$br" && ! in_lines "$br" "$active_branches"; then active_branches+="${br}"$'\n'; fi
    _add_live_tree "$ref"
  }
  _add_live_tree refs/heads/main
  _add_live_tree refs/remotes/origin/main

  _gc_wt() {
    local wt=$1 head=$2 wt_branch=$3 prunable=$4 wt_locked=$5
    _skip() { echo "gc: $1" >&2; _keep_wt "$wt_branch" "${2:-}"; }
    if [ "$wt" = "$root" ]; then _keep_wt "$wt_branch" "$head"; return 0; fi
    if ! is_managed_wt "$wt"; then
      _skip "warning: external/orphan worktree (not touched): $wt (branch: ${wt_branch:-unknown})" "$head"; return 0
    fi
    local name=${wt#"$wt_dir"/}
    if [ -L "$wt_dir" ] || [ -L "$wt" ]; then _skip "warning: skipping symlink worktree path: $wt"; return 0; fi
    if [ ! -d "$wt" ] || [ "$prunable" = 1 ]; then
      _skip "warning: skipping missing/prunable worktree (no worktree prune): $wt" "$head"; return 0
    fi
    if [ "$wt_locked" = 1 ]; then _skip "skipping $name: worktree is locked." "$head"; return 0; fi
    if ! verify_worktree_ok "$wt"; then _skip "warning: skipping invalid worktree path: $wt"; return 0; fi
    local wt_head wt_dirty unpushed reason=""
    wt_head=$(git -C "$wt" rev-parse -q --verify HEAD 2> /dev/null || true)
    if [ -z "$wt_head" ]; then _skip "skipping $name: unborn or invalid HEAD."; return 0; fi
    wt_dirty=$(git -C "$wt" status --porcelain 2> /dev/null || echo "error")
    if [ -n "$wt_dirty" ]; then _skip "skipping $name: uncommitted changes." "$wt_head"; return 0; fi
    unpushed=$(git -C "$wt" rev-list --count HEAD --not --remotes 2> /dev/null || echo 1)
    if [ "$unpushed" != 0 ]; then _skip "skipping $name: $unpushed unpushed commit(s)." "$wt_head"; return 0; fi
    if git merge-base --is-ancestor "$wt_head" "$base" 2> /dev/null; then
      reason="merged into $base"
    elif [ "$include_closed" = 1 ] && is_real_branch "$wt_branch"; then
      local pr_json=""
      if pr_json=$(gh pr list --head "$wt_branch" --state all --json state,headRefOid 2> /dev/null); then
        if printf '%s\n' "$pr_json" | jq -e --arg head "$wt_head" \
          '(type=="array") and (any(.[]; .state=="OPEN")|not) and any(.[]; .state=="CLOSED" and ((.headRefOid//"")=="" or .headRefOid==$head))' \
          > /dev/null 2>&1; then
          reason="closed PR"
        fi
      else
        echo "gc: warning: gh pr list failed for $name; skipping closed-PR check." >&2
      fi
    fi
    if [ -z "$reason" ]; then _keep_wt "$wt_branch" "$wt_head"; return 0; fi

    pending=$((pending + 1))
    if [ "$dry_run" = 1 ]; then
      echo "gc: [dry-run] would remove worktree $name ($reason)"
      if is_real_branch "$wt_branch" && [ "$wt_branch" != main ]; then
        echo "gc: [dry-run] would delete branch $wt_branch"
        removed_branches+="${wt_branch}"$'\n'
      fi
      return 0
    fi
    tmux kill-session -t "=judge-$name" 2> /dev/null || true
    if git worktree remove "$wt"; then
      echo "gc: removed worktree $name ($reason)"
      if is_real_branch "$wt_branch" && [ "$wt_branch" != main ] \
        && git rev-parse -q --verify "refs/heads/$wt_branch" > /dev/null 2>&1; then
        if git branch -q -D -- "$wt_branch" 2> /dev/null; then
          echo "gc: deleted branch $wt_branch"; removed_branches+="${wt_branch}"$'\n'
        else
          echo "gc: warning: could not delete branch $wt_branch." >&2
        fi
      fi
    else
      _skip "warning: failed to remove worktree $name." "$wt_head"
    fi
  }
  each_worktree _gc_wt

  local br
  while IFS= read -r br; do
    if [ -z "$br" ] || [ "$br" = main ]; then continue; fi
    if in_lines "$br" "$active_branches" || in_lines "$br" "$removed_branches"; then continue; fi
    git merge-base --is-ancestor "refs/heads/$br" "$base" 2> /dev/null || continue
    pending=$((pending + 1))
    if [ "$dry_run" = 1 ]; then echo "gc: [dry-run] would delete merged branch $br"
    elif git branch -q -D -- "$br" 2> /dev/null; then echo "gc: deleted merged branch $br"
    else echo "gc: warning: could not delete branch $br." >&2; fi
  done < <(git for-each-ref --format='%(refname:short)' refs/heads/)

  local review_root="$root/.judge-dev/review" stale_tree
  if [ -L "$root/.judge-dev" ] || [ -L "$review_root" ]; then
    echo "gc: warning: skipping symlink review directory: $review_root" >&2
  elif [ -d "$review_root" ]; then
    while IFS= read -r stale_tree; do
      if [[ ! "$stale_tree" =~ ^[0-9a-f]{40}$ ]] || [ -L "$review_root/$stale_tree" ]; then continue; fi
      pending=$((pending + 1))
      if [ "$dry_run" = 1 ]; then echo "gc: [dry-run] would prune stale review dir .judge-dev/review/$stale_tree"
      else rm -rf -- "${review_root:?}/${stale_tree:?}"; echo "gc: pruned stale review dir .judge-dev/review/$stale_tree"; fi
    done < <(python3 -B - "$review_root" "$review_days" "$live_trees" <<'PY'
import os, re, sys, time
root, days = sys.argv[1], int(sys.argv[2])
live = {x.strip() for x in sys.argv[3].splitlines() if x.strip()}
if os.path.islink(root) or not os.path.isdir(root): sys.exit(0)
real_root, cutoff = os.path.realpath(root), int(time.time()) - days * 86400
for name in sorted(os.listdir(root)):
    if not re.fullmatch(r"[0-9a-f]{40}", name) or name in live: continue
    p = os.path.join(root, name)
    if os.path.islink(p) or not os.path.isdir(p) or os.path.dirname(os.path.realpath(p)) != real_root: continue
    try: max_m = os.lstat(p).st_mtime
    except OSError: continue
    for dp, dns, fns in os.walk(p, followlinks=False):
        for e in dns + fns:
            try: max_m = max(max_m, os.lstat(os.path.join(dp, e)).st_mtime)
            except OSError: pass
    if days == 0 or max_m < cutoff: print(name)
PY
    )
  fi

  _gc_unlock
  if [ "$check_mode" = 1 ]; then
    [ "$pending" -eq 0 ] && { echo "gc: check clean."; return 0; }
    echo "gc: check found $pending item(s) to clean." >&2
    return 1
  fi
  [ "$pending" -gt 0 ] || echo "gc: nothing to clean."
}

case "${1:-}" in
  new) shift; cmd_new "$@" ;;
  list) cmd_list ;;
  rm) shift; cmd_rm "$@" ;;
  gc) shift; cmd_gc "$@" ;;
  *) usage ;;
esac
