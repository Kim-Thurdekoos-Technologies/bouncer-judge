#!/usr/bin/env bash
# Tests worktree guards (.claude/hooks and .agents/hooks), check.sh CLI, and eval.sh hygiene.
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

echo "=== worktree-guard hooks ==="
repo="$tmp/repo"
mkdir -p "$repo/.claude/hooks" "$repo/.agents/hooks"
cp "$repo_root/.claude/hooks/worktree-guard.sh" "$repo/.claude/hooks/"
cp "$repo_root/.agents/hooks/worktree-guard.sh" "$repo/.agents/hooks/"
chmod +x "$repo/.claude/hooks/worktree-guard.sh" "$repo/.agents/hooks/worktree-guard.sh"
git init -q -b main "$repo"
git -C "$repo" config user.name "Test"
git -C "$repo" config user.email "test@example.com"
git -C "$repo" config commit.gpgsign false
printf '.claude/worktrees/\n.judge-dev/\n' > "$repo/.gitignore"
printf 'x\n' > "$repo/README.md"
git -C "$repo" add .
git -C "$repo" commit -q -m "init"
git -C "$repo" worktree add -q -b wt-one "$repo/.claude/worktrees/wt-one"
git -C "$repo" worktree add -q -b wt-two "$repo/.claude/worktrees/wt-two"

# Claude hook tests (assert exact reason on denies, not just exit code)
check 0 "claude guard refuses main checkout edit with clear reason" \
  bash -c "out=\$(printf '{\"cwd\":\"%s\",\"tool_input\":{\"file_path\":\"%s/README.md\"}}' '$repo' '$repo' | CLAUDE_PROJECT_DIR='$repo' '$repo/.claude/hooks/worktree-guard.sh' 2>&1); rc=\$?; [ \$rc -eq 2 ] && printf '%s' \"\$out\" | grep -q 'main checkout'"
check 0 "claude guard allows .judge-dev/ in main checkout" \
  bash -c "printf '{\"cwd\":\"%s\",\"tool_input\":{\"file_path\":\"%s/.judge-dev/note.txt\"}}' '$repo' '$repo' | CLAUDE_PROJECT_DIR='$repo' '$repo/.claude/hooks/worktree-guard.sh'"
check 0 "claude guard allows own worktree edit" \
  bash -c "printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"%s/.claude/worktrees/wt-one/README.md\"}}' '$repo' '$repo' | CLAUDE_PROJECT_DIR='$repo/.claude/worktrees/wt-one' '$repo/.claude/hooks/worktree-guard.sh'"
check 0 "claude guard refuses sibling worktree edit with clear reason" \
  bash -c "out=\$(printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"%s/.claude/worktrees/wt-two/README.md\"}}' '$repo' '$repo' | CLAUDE_PROJECT_DIR='$repo/.claude/worktrees/wt-one' '$repo/.claude/hooks/worktree-guard.sh' 2>&1); rc=\$?; [ \$rc -eq 2 ] && printf '%s' \"\$out\" | grep -q 'outside this session worktree'"
check 0 "claude guard refuses worktree .git edit with clear reason" \
  bash -c "out=\$(printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"%s/.claude/worktrees/wt-one/.git\"}}' '$repo' '$repo' | CLAUDE_PROJECT_DIR='$repo/.claude/worktrees/wt-one' '$repo/.claude/hooks/worktree-guard.sh' 2>&1); rc=\$?; [ \$rc -eq 2 ] && printf '%s' \"\$out\" | grep -q 'ties this worktree'"
check 0 "claude guard allows file outside repo" \
  bash -c "printf '{\"cwd\":\"%s\",\"tool_input\":{\"file_path\":\"/tmp/outside.txt\"}}' '$repo' | CLAUDE_PROJECT_DIR='$repo' '$repo/.claude/hooks/worktree-guard.sh'"

# Antigravity adapter tests
check 0 "agy guard denies main checkout via JSON" \
  bash -c "printf '{\"cwd\":\"%s\",\"workspacePaths\":[\"%s\"],\"toolCall\":{\"args\":{\"Path\":\"%s/README.md\"}}}' '$repo' '$repo' '$repo' | '$repo/.agents/hooks/worktree-guard.sh' | jq -e '.decision == \"deny\" and (.reason | contains(\"main checkout\"))'"
check 0 "agy guard allows own worktree via JSON" \
  bash -c "printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"workspacePaths\":[\"%s/.claude/worktrees/wt-one\"],\"toolCall\":{\"args\":{\"Path\":\"%s/.claude/worktrees/wt-one/README.md\"}}}' '$repo' '$repo' '$repo' | '$repo/.agents/hooks/worktree-guard.sh' | jq -e '.decision == \"allow\"'"
check 0 "agy guard denies URI path via JSON" \
  bash -c "printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"workspacePaths\":[\"%s/.claude/worktrees/wt-one\"],\"toolCall\":{\"args\":{\"Path\":\"file://%s/README.md\"}}}' '$repo' '$repo' '$repo' | '$repo/.agents/hooks/worktree-guard.sh' | jq -e '.decision == \"deny\" and (.reason | contains(\"URI paths\"))'"
check 0 "agy guard denies mixed worktrees via JSON" \
  bash -c "printf '{\"cwd\":\"%s/.claude/worktrees/wt-one\",\"workspacePaths\":[\"%s/.claude/worktrees/wt-one\",\"%s/.claude/worktrees/wt-two\"],\"toolCall\":{\"args\":{\"Path\":\"%s/.claude/worktrees/wt-one/README.md\"}}}' '$repo' '$repo' '$repo' '$repo' | '$repo/.agents/hooks/worktree-guard.sh' | jq -e '.decision == \"deny\" and (.reason | contains(\"mixes two worktrees\"))'"

echo "=== check.sh & eval.sh ==="
check 0 "check.sh --help exits 0" "$repo_root/scripts/check.sh" --help
check 1 "eval.sh --fixture fails on non-bouncer dir" \
  "$repo_root/scripts/eval.sh" --fixture "$tmp"
check 1 "eval.sh --live refuses missing eval.env" \
  "$repo_root/scripts/eval.sh" --live --env-file "$tmp/does-not-exist.env"

loose_env="$tmp/loose.env"
printf 'TEST_EVAL_KEY=dummy-not-secret\n' > "$loose_env"
chmod 644 "$loose_env"
check 1 "eval.sh --live refuses mode 644 eval.env" \
  "$repo_root/scripts/eval.sh" --live --env-file "$loose_env"

in_repo_env="$repo/bad-eval.env"
printf 'TEST_EVAL_KEY=dummy-not-secret\n' > "$in_repo_env"
chmod 600 "$in_repo_env"
check 1 "eval.sh --live refuses env file inside repository" \
  bash -c "cd '$repo' && '$repo_root/scripts/eval.sh' --live --env-file '$in_repo_env'"
rm -f "$in_repo_env"

good_env="$tmp/good.env"
printf 'TEST_EVAL_KEY=sentinel-value-xyz\n' > "$good_env"
chmod 600 "$good_env"

printf 'LEAK=1\n' > "$repo/.env"
check 1 "eval.sh --live refuses stray .env inside repository" \
  bash -c "cd '$repo' && '$repo_root/scripts/eval.sh' --live --env-file '$good_env'"
rm -f "$repo/.env"

empty_cases="$tmp/empty-cases"
mkdir -p "$empty_cases"
check 0 "eval.sh --live with no cases exits 0 by default" \
  bash -c "cd '$repo' && JUDGE_EVAL_DIR='$empty_cases' '$repo_root/scripts/eval.sh' --live --env-file '$good_env'"
check 1 "eval.sh --live --require-cases fails when no cases exist" \
  bash -c "cd '$repo' && JUDGE_EVAL_DIR='$empty_cases' '$repo_root/scripts/eval.sh' --live --require-cases --env-file '$good_env'"

eval_cases="$tmp/eval-cases"
mkdir -p "$eval_cases"
cat > "$eval_cases/01-check-env.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[ "${TEST_EVAL_KEY:-}" = "sentinel-value-xyz" ]
echo "stub-eval-ok"
EOF
chmod +x "$eval_cases/01-check-env.sh"

live_out=$(cd "$repo" && JUDGE_EVAL_DIR="$eval_cases" "$repo_root/scripts/eval.sh" --live --env-file "$good_env" 2>&1)
if printf '%s' "$live_out" | grep -q "stub-eval-ok" && ! printf '%s' "$live_out" | grep -q "sentinel-value-xyz"; then
  printf '  ok    eval.sh --live loads mode-600 external env and runs case without echoing secret\n'
  pass=$((pass + 1))
else
  printf '  FAIL  eval.sh --live unexpected output: %s\n' "$live_out"
  fail=$((fail + 1))
fi

echo "eval-kit tests: $pass PASS, $fail FAIL"
[ "$fail" -eq 0 ]
