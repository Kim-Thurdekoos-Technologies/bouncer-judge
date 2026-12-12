#!/usr/bin/env bash
# Tests for bouncer-judge core parallel builder kit (guard.sh, agent.sh, stack.sh).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
while IFS= read -r v; do unset "$v"; done < <(git rev-parse --local-env-vars)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
check() {
  local want=$1 name=$2 rc=0
  shift 2
  set +e
  out=$("$@" 2>&1)
  rc=$?
  set -e
  if [ "$rc" -eq "$want" ]; then
    printf '  ok    %s\n' "$name"
    pass=$((pass + 1))
  else
    printf '  FAIL  %s (got exit %d, wanted %d)\n' "$name" "$rc" "$want"
    printf '        %s\n' "$out"
    fail=$((fail + 1))
  fi
}

make_fixture() {
  local dir=$1
  mkdir -p "$dir/scripts" "$dir/.githooks"
  cp "$repo_root/scripts/guard.sh" "$repo_root/scripts/agent.sh" "$repo_root/scripts/stack.sh" "$repo_root/scripts/setup.sh" "$dir/scripts/"
  cp "$repo_root/.githooks/pre-commit" "$repo_root/.githooks/pre-push" "$dir/.githooks/"
  chmod +x "$dir/scripts/"*.sh "$dir/.githooks/"*
  git init -q -b main "$dir"
  git -C "$dir" config user.name "Test"
  git -C "$dir" config user.email "test@example.com"
  git -C "$dir" config commit.gpgsign false
  git -C "$dir" config core.hooksPath .githooks
  printf '.claude/worktrees/\n.judge-dev/\n' > "$dir/.gitignore"
  printf 'hello\n' > "$dir/README.md"
  git -C "$dir" add .gitignore README.md scripts .githooks
  git -C "$dir" commit -q --no-verify -m "initial"
}

# Stub tmux & gh so tests run offline and without live tmux/GitHub.
stub_bin="$tmp/bin"
mkdir -p "$stub_bin"
cat > "$stub_bin/tmux" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${TMUX_LOG:-/dev/null}"
case "${1:-}" in
  has-session) exit 1 ;;
  *) exit 0 ;;
esac
EOF
chmod +x "$stub_bin/tmux"

echo "=== guard.sh ==="
g_repo="$tmp/guard-repo"
make_fixture "$g_repo"
check 1 "guard commit refuses main" bash -c "cd '$g_repo' && env -u IS_SANDBOX scripts/guard.sh commit"
git -C "$g_repo" checkout -q -b feat
check 1 "guard commit refuses sandbox main checkout on feature branch" \
  bash -c "cd '$g_repo' && IS_SANDBOX=1 scripts/guard.sh commit"
check 0 "guard commit allows non-sandbox checkout on feature branch" \
  bash -c "cd '$g_repo' && env -u IS_SANDBOX scripts/guard.sh commit"
check 1 "guard push refuses update to refs/heads/main" \
  bash -c "printf 'refs/heads/main 1111 refs/heads/main 2222\n' | '$g_repo/scripts/guard.sh' push"
check 0 "guard push allows feature branch" \
  bash -c "printf 'refs/heads/feat 1111 refs/heads/feat 0000\n' | '$g_repo/scripts/guard.sh' push"

echo "=== agent.sh ==="
a_remote="$tmp/agent-remote.git"
git init -q --bare "$a_remote"
a_repo="$tmp/agent-repo"
make_fixture "$a_repo"
git -C "$a_repo" remote add origin "$a_remote"
git -C "$a_repo" push -q --no-verify -u origin main

check 1 "agent new refuses outside sandbox" \
  bash -c "cd '$a_repo' && env -u IS_SANDBOX scripts/agent.sh new slice-1"
check 1 "agent new refuses main as name" \
  bash -c "cd '$a_repo' && IS_SANDBOX=1 scripts/agent.sh new main"
check 0 "agent new creates worktree and inserts -i for agy prompt" \
  bash -c "cd '$a_repo' && PATH='$stub_bin:$PATH' TMUX_LOG='$tmp/tmux.log' IS_SANDBOX=1 BOUNCER_AGENT_CMD='agy --dangerously-skip-permissions' scripts/agent.sh new slice-1 'Do issue 30'"
check 0 "tmux launch command passed -i before prompt" \
  grep -q -- "agy --dangerously-skip-permissions -i Do issue 30" "$tmp/tmux.log"
check 0 "agent list passes when main checkout is clean" \
  bash -c "cd '$a_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh list"
check 0 "agent commit allowed inside linked worktree" \
  bash -c "cd '$a_repo/.claude/worktrees/slice-1' && IS_SANDBOX=1 scripts/guard.sh commit"
check 0 "agent rm removes clean pushed worktree and deletes merged branch" \
  bash -c "cd '$a_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh rm slice-1"

ln -s /tmp "$a_repo/.claude/worktrees/bad-link"
check 1 "agent new refuses symlink worktree path" \
  bash -c "cd '$a_repo' && IS_SANDBOX=1 BOUNCER_AGENT_NO_START=1 scripts/agent.sh new bad-link"
rm -f "$a_repo/.claude/worktrees/bad-link"

echo "=== stack.sh ==="
s_remote="$tmp/stack-remote.git"
git init -q --bare "$s_remote"
s_repo="$tmp/stack-repo"
make_fixture "$s_repo"
git -C "$s_repo" remote add origin "$s_remote"
git -C "$s_repo" push -q --no-verify -u origin main
cat > "$stub_bin/gh" <<'EOF'
#!/usr/bin/env bash
case "${1:-} ${2:-}" in
  "repo view") echo "main" ;;
  "pr list") echo "" ;;
  "pr create") echo "https://github.com/org/bouncer-judge/pull/99" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$stub_bin/gh"

check 0 "stack base defaults to main" \
  bash -c "cd '$s_repo' && PATH='$stub_bin:$PATH' scripts/stack.sh base"
check 1 "stack open refuses main branch" \
  bash -c "cd '$s_repo' && PATH='$stub_bin:$PATH' scripts/stack.sh open --title t --body-file README.md"
git -C "$s_repo" checkout -q -b feat-pr
printf 'change\n' >> "$s_repo/README.md"
git -C "$s_repo" commit -q --no-verify -am "feat change"
printf 'PR body\n' > "$tmp/body.md"
check 0 "stack open pushes feature branch and prints STACKED" \
  bash -c "cd '$s_repo' && PATH='$stub_bin:$PATH' scripts/stack.sh open --title 'Test PR' --body-file '$tmp/body.md' | grep -q '^STACKED #99 on main$'"

echo "=== setup.sh ==="
setup_stub="$tmp/setup-bin"
mkdir -p "$setup_stub"
for t in bash python3 shellcheck shfmt bats actionlint zizmor gitleaks jq gh git tmux flock just; do
  printf '#!/usr/bin/env bash\nexit 0\n' > "$setup_stub/$t"; chmod +x "$setup_stub/$t"
done
check 0 "setup.sh configures fetch.prune=true and hooksPath" \
  bash -c "cd '$g_repo' && PATH='$PATH:$setup_stub' scripts/setup.sh && [ \"\$(git config --bool fetch.prune)\" = true ]"

echo "=== agent.sh list & gc ==="
gc_remote="$tmp/gc-remote.git"; git init -q --bare -b main "$gc_remote"
gc_repo="$tmp/gc-repo"; make_fixture "$gc_repo"
git -C "$gc_repo" remote add origin "$gc_remote"
git -C "$gc_repo" push -q --no-verify -u origin main
for wt in merged-wt dirty-wt unpushed-wt unmerged-wt closed-wt reopened-wt; do
  (cd "$gc_repo" && IS_SANDBOX=1 BOUNCER_AGENT_NO_START=1 scripts/agent.sh new "$wt" > /dev/null)
done
gc_peer="$tmp/gc-peer"; git clone -q "$gc_remote" "$gc_peer"
git -C "$gc_peer" config user.name "Test"; git -C "$gc_peer" config user.email "test@example.com"; git -C "$gc_peer" config commit.gpgsign false
printf 'm\n' >> "$gc_repo/.claude/worktrees/merged-wt/README.md"
git -C "$gc_repo/.claude/worktrees/merged-wt" commit -q --no-verify -am "merged work"
git -C "$gc_repo/.claude/worktrees/merged-wt" push -q --no-verify -u origin merged-wt
git -C "$gc_peer" fetch -q origin
git -C "$gc_peer" merge -q --no-ff origin/merged-wt -m "merge merged-wt"
git -C "$gc_peer" push -q origin main
git -C "$gc_peer" push -q origin --delete merged-wt
git -C "$gc_repo" update-ref refs/remotes/origin/stale-remote HEAD
printf 'dirty\n' > "$gc_repo/.claude/worktrees/dirty-wt/dirty.txt"
printf 'u\n' > "$gc_repo/.claude/worktrees/unpushed-wt/u.txt"
git -C "$gc_repo/.claude/worktrees/unpushed-wt" add u.txt && git -C "$gc_repo/.claude/worktrees/unpushed-wt" commit -q --no-verify -m "unpushed"
for wt in unmerged-wt closed-wt reopened-wt; do
  printf '%s\n' "$wt" > "$gc_repo/.claude/worktrees/$wt/$wt.txt"
  git -C "$gc_repo/.claude/worktrees/$wt" add "$wt.txt"
  git -C "$gc_repo/.claude/worktrees/$wt" commit -q --no-verify -m "$wt"
  git -C "$gc_repo/.claude/worktrees/$wt" push -q --no-verify -u origin "$wt"
done
git -C "$gc_repo" branch subagent-merged-1 HEAD
git -C "$gc_repo" branch subagent-unmerged unmerged-wt
ext_live="$tmp/ext-live"; ext_gone="$tmp/ext-gone"
git -C "$gc_repo" worktree add -q -b ext-live-br "$ext_live" HEAD
git -C "$gc_repo" worktree add -q -b ext-gone-br "$ext_gone" HEAD
rm -rf "$ext_gone"

list_tmux="$tmp/list-tmux.log"
list_out=$(cd "$gc_repo" && PATH="$stub_bin:$PATH" TMUX_LOG="$list_tmux" scripts/agent.sh list 2>&1)
check 0 "agent list flags external/orphan live worktree with n/a tmux" \
  bash -c "printf '%s\n' \"\$1\" | grep -Fq '(external/orphan)' && printf '%s\n' \"\$1\" | grep -Fq '[$ext_live]'" _ "$list_out"
check 0 "agent list preserves missing/prunable external worktree" \
  bash -c "printf '%s\n' \"\$1\" | grep -Fq 'missing/prunable [$ext_gone]'" _ "$list_out"
check 1 "agent list never runs bogus tmux lookup on external paths" grep -Fq "$ext_live" "$list_tmux"

main_tree=$(git -C "$gc_peer" rev-parse 'main^{tree}')
wt_tree=$(git -C "$gc_repo/.claude/worktrees/unmerged-wt" rev-parse 'HEAD^{tree}')
stale_hex="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
fresh_hex="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
sym_hex="cccccccccccccccccccccccccccccccccccccccc"
rev_dir="$gc_repo/.judge-dev/review"
mkdir -p "$rev_dir/$stale_hex" "$rev_dir/$main_tree" "$rev_dir/$wt_tree" "$rev_dir/$fresh_hex" "$rev_dir/notes" "$tmp/sym-target"
for d in "$stale_hex" "$main_tree" "$wt_tree" "$fresh_hex"; do printf '{}' > "$rev_dir/$d/check.json"; done
printf 'keep' > "$rev_dir/notes/readme.txt"
ln -s "$tmp/sym-target" "$rev_dir/$sym_hex"
python3 -B - "$rev_dir/$stale_hex" "$rev_dir/$main_tree" "$rev_dir/$wt_tree" "$rev_dir/notes" <<'PY'
import os, sys, time
old = time.time() - 10 * 86400
for d in sys.argv[1:]:
    for dp, dns, fns in os.walk(d):
        for e in dns + fns: os.utime(os.path.join(dp, e), (old, old))
    os.utime(d, (old, old))
PY

before_origin=$(git -C "$gc_repo" rev-parse refs/remotes/origin/main)
check 0 "gc --dry-run exits 0 without mutating or fetching" \
  bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc --dry-run > /dev/null && [ \"\$(git rev-parse refs/remotes/origin/main)\" = '$before_origin' ] && [ -d '$rev_dir/$stale_hex' ] && git rev-parse -q --verify refs/heads/subagent-merged-1 > /dev/null"
check 1 "gc --check exits 1 when cleanup items exist" bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc --check"
check 1 "gc rejects invalid --review-days" bash -c "cd '$gc_repo' && scripts/agent.sh gc --review-days nope"

gc_tmux="$tmp/gc-tmux.log"
gc_out=$(cd "$gc_repo" && PATH="$stub_bin:$PATH" TMUX_LOG="$gc_tmux" scripts/agent.sh gc 2>&1)
check 0 "gc fast-forwarded clean main and pruned stale remote ref" \
  bash -c "[ \"\$(git -C '$gc_repo' rev-parse main)\" = \"\$(git -C '$gc_repo' rev-parse origin/main)\" ] && ! git -C '$gc_repo' rev-parse -q --verify refs/remotes/origin/stale-remote > /dev/null"
check 0 "gc removed merged worktree, killed judge-merged-wt tmux, deleted branch" \
  bash -c "[ ! -d '$gc_repo/.claude/worktrees/merged-wt' ] && ! git -C '$gc_repo' rev-parse -q --verify refs/heads/merged-wt > /dev/null && grep -Fq 'kill-session -t =judge-merged-wt' '$gc_tmux'"
check 0 "gc refused dirty and unpushed worktrees and kept unmerged worktrees" \
  bash -c "[ -d '$gc_repo/.claude/worktrees/dirty-wt' ] && [ -d '$gc_repo/.claude/worktrees/unpushed-wt' ] && [ -d '$gc_repo/.claude/worktrees/unmerged-wt' ] && [ -d '$gc_repo/.claude/worktrees/closed-wt' ]"
check 0 "gc deleted unattached merged subagent-* branch and kept unmerged/attached branches" \
  bash -c "! git -C '$gc_repo' rev-parse -q --verify refs/heads/subagent-merged-1 > /dev/null && git -C '$gc_repo' rev-parse -q --verify refs/heads/subagent-unmerged > /dev/null && git -C '$gc_repo' rev-parse -q --verify refs/heads/ext-live-br > /dev/null && git -C '$gc_repo' rev-parse -q --verify refs/heads/ext-gone-br > /dev/null"
check 0 "gc warned on external/orphan worktrees without deleting or running worktree prune" \
  bash -c "printf '%s\n' \"\$1\" | grep -Fq 'external/orphan worktree' && [ -d '$ext_live' ] && git -C '$gc_repo' worktree list --porcelain | grep -Fq '$ext_gone'" _ "$gc_out"
check 0 "gc pruned only stale unreferenced 40-hex review dir" \
  bash -c "[ ! -d '$rev_dir/$stale_hex' ] && [ -d '$rev_dir/$main_tree' ] && [ -d '$rev_dir/$wt_tree' ] && [ -d '$rev_dir/$fresh_hex' ] && [ -d '$rev_dir/notes' ] && [ -L '$rev_dir/$sym_hex' ] && [ -d '$tmp/sym-target' ]"
check 0 "gc --check exits 0 once clean" bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc --check"
check 0 "gc --review-days 0 prunes fresh unreferenced review dir while keeping live trees" \
  bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc --review-days 0 > /dev/null && [ ! -d '$rev_dir/$fresh_hex' ] && [ -d '$rev_dir/$main_tree' ] && [ -d '$rev_dir/$wt_tree' ]"

closed_sha=$(git -C "$gc_repo/.claude/worktrees/closed-wt" rev-parse HEAD)
cat > "$stub_bin/gh" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = pr ] && [ "\${2:-}" = list ]; then
  case "\$*" in
    *"--head closed-wt"*) printf '[{"state":"CLOSED","headRefOid":"%s"}]\n' "$closed_sha" ;;
    *"--head reopened-wt"*) printf '[{"state":"CLOSED"},{"state":"OPEN"}]\n' ;;
    *) printf '[]\n' ;;
  esac
  exit 0
fi
exit 1
EOF
chmod +x "$stub_bin/gh"
check 0 "gc --include-closed removes clean pushed CLOSED PR worktree and keeps reopened/unmerged" \
  bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc --include-closed > /dev/null && [ ! -d '$gc_repo/.claude/worktrees/closed-wt' ] && ! git rev-parse -q --verify refs/heads/closed-wt > /dev/null && [ -d '$gc_repo/.claude/worktrees/reopened-wt' ] && [ -d '$gc_repo/.claude/worktrees/unmerged-wt' ]"

printf 'ahead\n' >> "$gc_peer/README.md"
git -C "$gc_peer" commit -q -am "remote ahead" && git -C "$gc_peer" push -q origin main
printf 'local-dirty\n' > "$gc_repo/dirty-main.txt"
before_main=$(git -C "$gc_repo" rev-parse main)
check 0 "gc skips main fast-forward when main checkout is dirty" \
  bash -c "cd '$gc_repo' && PATH='$stub_bin:$PATH' scripts/agent.sh gc 2>&1 | grep -Fq 'skipping main fast-forward' && [ \"\$(git rev-parse main)\" = '$before_main' ]"
rm -f "$gc_repo/dirty-main.txt"

echo "builder-kit tests: $pass PASS, $fail FAIL"
[ "$fail" -eq 0 ]
