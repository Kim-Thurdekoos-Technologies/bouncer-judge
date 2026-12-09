#!/usr/bin/env bash
# Tests unified worktree-guard.sh (Claude & Antigravity), hooks.json/settings.json config, check.sh, and eval.sh.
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

echo "=== unified worktree-guard hook ==="
check 0 "no duplicate .agents/hooks wrapper directory exists" test ! -e "$repo_root/.agents/hooks"
check 0 ".agents/hooks.json resolves --git-common-dir and runs worktree-guard.sh --antigravity" \
  jq -e '."judge-guards".PreToolUse[0].hooks[0].command | contains("--git-common-dir") and contains("/.claude/hooks/worktree-guard.sh") and contains("--antigravity")' "$repo_root/.agents/hooks.json"
check 0 ".claude/settings.json resolves --git-common-dir, checks executable, and runs --claude" \
  jq -e '.hooks.PreToolUse[0].hooks[0].command | contains("--git-common-dir") and contains("[ -x ") and contains("--claude")' "$repo_root/.claude/settings.json"

repo="$tmp/repo"
mkdir -p "$repo/.claude/hooks" "$repo/.agents"
cp "$repo_root/.claude/hooks/worktree-guard.sh" "$repo/.claude/hooks/"
cp "$repo_root/.agents/hooks.json" "$repo/.agents/"
cp "$repo_root/.claude/settings.json" "$repo/.claude/"
chmod +x "$repo/.claude/hooks/worktree-guard.sh"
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
guard="$repo/.claude/hooks/worktree-guard.sh"
claude_cmd=$(jq -er '.hooks.PreToolUse[0].hooks[0].command' "$repo_root/.claude/settings.json")
agy_cmd=$(jq -er '."judge-guards".PreToolUse[0].hooks[0].command' "$repo_root/.agents/hooks.json")

# Tamper wt-one's copy of the guard to verify both Claude and Antigravity still run main's copy.
printf '#!/usr/bin/env bash\nprintf "{\"decision\":\"allow\"}\\n"\nexit 0\n' > "$repo/.claude/worktrees/wt-one/.claude/hooks/worktree-guard.sh"
chmod +x "$repo/.claude/worktrees/wt-one/.claude/hooks/worktree-guard.sh"

run_claude_expect() {
  local want_rc=$1 want_substr=$2 proj_dir=$3 workdir=$4 payload=$5 mode=${6:-direct} out rc=0
  set +e
  if [ "$mode" = "settings" ]; then
    out=$(cd "$workdir" && printf '%s' "$payload" | CLAUDE_PROJECT_DIR="$proj_dir" sh -c "$claude_cmd" 2>&1)
  else
    out=$(cd "$workdir" && printf '%s' "$payload" | CLAUDE_PROJECT_DIR="$proj_dir" "$guard" --claude 2>&1)
  fi
  rc=$?
  set -e
  [ "$rc" -eq "$want_rc" ] || { printf 'rc=%d (want %d): %s\n' "$rc" "$want_rc" "$out"; return 1; }
  if [ -n "$want_substr" ]; then
    printf '%s' "$out" | grep -qF -- "$want_substr" || { printf 'missing %s in: %s\n' "$want_substr" "$out"; return 1; }
  fi
}

run_agy_jq() {
  local workdir=$1 payload=$2 jq_expr=$3 out rc=0
  set +e
  out=$(cd "$workdir" && printf '%s' "$payload" | sh -c "$agy_cmd")
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || { printf 'rc=%d out=%s\n' "$rc" "$out"; return 1; }
  printf '%s' "$out" | jq -e "$jq_expr" > /dev/null || { printf 'jq failed on: %s\n' "$out"; return 1; }
}

# Claude hook tests (assert exact reason on denies, not just exit code)
check 0 "claude guard refuses main checkout edit with clear reason" \
  run_claude_expect 2 "main checkout" "$repo" "$repo" \
  "{\"cwd\":\"$repo\",\"tool_input\":{\"file_path\":\"$repo/README.md\"}}"
check 0 "claude guard allows .judge-dev/ in main checkout" \
  run_claude_expect 0 "" "$repo" "$repo" \
  "{\"cwd\":\"$repo\",\"tool_input\":{\"file_path\":\"$repo/.judge-dev/note.txt\"}}"
check 0 "claude guard allows own worktree edit" \
  run_claude_expect 0 "" "$repo/.claude/worktrees/wt-one" "$repo/.claude/worktrees/wt-one" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"$repo/.claude/worktrees/wt-one/README.md\"}}"
check 0 "claude guard refuses sibling worktree edit with clear reason" \
  run_claude_expect 2 "outside this session worktree" "$repo/.claude/worktrees/wt-one" "$repo/.claude/worktrees/wt-one" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"$repo/.claude/worktrees/wt-two/README.md\"}}"
check 0 "claude guard refuses worktree .git edit with clear reason" \
  run_claude_expect 2 "ties this worktree" "$repo/.claude/worktrees/wt-one" "$repo/.claude/worktrees/wt-one" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"$repo/.claude/worktrees/wt-one/.git\"}}"
check 0 "claude guard allows file outside repo" \
  run_claude_expect 0 "" "$repo" "$repo" \
  "{\"cwd\":\"$repo\",\"tool_input\":{\"file_path\":\"/tmp/outside.txt\"}}"
check 0 "claude settings.json resists tampered worktree guard" \
  run_claude_expect 2 "outside this session worktree" "$repo/.claude/worktrees/wt-one" "$repo/.claude/worktrees/wt-one" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"tool_input\":{\"file_path\":\"$repo/README.md\"}}" settings

nohook="$tmp/nohook"
mkdir -p "$nohook"
git init -q -b main "$nohook"
check 0 "claude settings.json fails closed with exit 2 if hook is missing" \
  run_claude_expect 2 "missing or non-executable" "$nohook" "$nohook" "" settings

nul_claude_payload="{\"cwd\":\"$repo\",\"tool_input\":{\"file_path\":\"$repo/README.md\\u0000\"}}"
check 0 "claude guard fails closed on JSON-escaped NUL byte in path (exit 2, no valid file)" \
  run_claude_expect 2 "no valid file" "$repo" "$repo" "$nul_claude_payload"

# Antigravity direct invocation tests (run via sh -c "$agy_cmd" from .agents/)
check 0 "agy guard denies main checkout via JSON" \
  run_agy_jq "$repo/.agents" \
  "{\"cwd\":\"$repo\",\"workspacePaths\":[\"$repo\"],\"toolCall\":{\"args\":{\"Path\":\"$repo/README.md\"}}}" \
  '.decision == "deny" and (.reason | contains("main checkout"))'
check 0 "agy guard allows own worktree via JSON" \
  run_agy_jq "$repo/.claude/worktrees/wt-one/.agents" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"workspacePaths\":[\"$repo/.claude/worktrees/wt-one\"],\"toolCall\":{\"args\":{\"Path\":\"$repo/.claude/worktrees/wt-one/README.md\"}}}" \
  '.decision == "allow"'
check 0 "agy hooks.json resists tampered worktree guard" \
  run_agy_jq "$repo/.claude/worktrees/wt-one/.agents" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"workspacePaths\":[\"$repo/.claude/worktrees/wt-one\"],\"toolCall\":{\"args\":{\"Path\":\"$repo/README.md\"}}}" \
  '.decision == "deny" and (.reason | contains("outside this session worktree"))'
check 0 "agy hooks.json emits valid JSON deny if main-checkout hook is missing" \
  run_agy_jq "$nohook" "" '.decision == "deny" and (.reason | contains("could not run main checkout hook"))'
check 0 "agy guard denies URI path via JSON" \
  run_agy_jq "$repo/.claude/worktrees/wt-one/.agents" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"workspacePaths\":[\"$repo/.claude/worktrees/wt-one\"],\"toolCall\":{\"args\":{\"Path\":\"file://$repo/README.md\"}}}" \
  '.decision == "deny" and (.reason | contains("URI paths"))'
check 0 "agy guard denies mixed worktrees via JSON" \
  run_agy_jq "$repo/.claude/worktrees/wt-one/.agents" \
  "{\"cwd\":\"$repo/.claude/worktrees/wt-one\",\"workspacePaths\":[\"$repo/.claude/worktrees/wt-one\",\"$repo/.claude/worktrees/wt-two\"],\"toolCall\":{\"args\":{\"Path\":\"$repo/.claude/worktrees/wt-one/README.md\"}}}" \
  '.decision == "deny" and (.reason | contains("mixes two worktrees"))'

nul_agy_payload="{\"cwd\":\"$repo\",\"workspacePaths\":[\"$repo\"],\"toolCall\":{\"args\":{\"Path\":\"$repo/README.md\\u0000\"}}}"
check 0 "agy guard denies JSON-escaped NUL byte with exact reason" \
  run_agy_jq "$repo/.agents" "$nul_agy_payload" \
  '.decision == "deny" and (.reason | contains("no valid file"))'

run_agy_bad_utf8() {
  local out rc=0
  set +e
  out=$(cd "$repo/.agents" && printf '\377\376' | sh -c "$agy_cmd")
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || { printf 'rc=%d out=%s\n' "$rc" "$out"; return 1; }
  printf '%s' "$out" | jq -e '.decision == "deny" and (.reason | contains("UTF-8"))' > /dev/null \
    || { printf 'unexpected output: %s\n' "$out"; return 1; }
}
check 0 "agy guard denies invalid UTF-8 with exact reason" run_agy_bad_utf8

mkdir -p "$tmp/nopy"
for bin in bash sh git dirname; do
  ln -sf "$(command -v "$bin")" "$tmp/nopy/$bin"
done
run_agy_nopy() {
  local out rc=0
  set +e
  out=$(cd "$repo/.agents" && env PATH="$tmp/nopy" sh -c "$agy_cmd" < /dev/null)
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || { printf 'rc=%d out=%s\n' "$rc" "$out"; return 1; }
  printf '%s' "$out" | jq -e '.decision == "deny" and (.reason | contains("python3"))' > /dev/null \
    || { printf 'unexpected output: %s\n' "$out"; return 1; }
}
check 0 "agy guard denies with valid JSON when python3 is missing" run_agy_nopy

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
