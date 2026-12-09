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
  cp "$repo_root/scripts/guard.sh" "$repo_root/scripts/agent.sh" "$repo_root/scripts/stack.sh" "$dir/scripts/"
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
case "${1:-}" in
  has-session) exit 1 ;;
  new-session) printf '%s\n' "$*" >> "${TMUX_LOG:-/dev/null}"; exit 0 ;;
  kill-session) exit 0 ;;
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

echo "builder-kit tests: $pass PASS, $fail FAIL"
[ "$fail" -eq 0 ]
