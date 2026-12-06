#!/usr/bin/env bash
# Tests scripts/guard.sh, .claude/hooks/worktree-guard.sh, .claude/hooks/issue-guard.sh, the
# change of checkout in .claude/hooks/stop-gate.sh, the Antigravity adapters in .agents/,
# and that the git hooks, .claude/settings.json and .agents/hooks.json call them.
# It works in a repository made for the purpose (scripts/tests/lib.sh).
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

guard="$repo/.claude/hooks/worktree-guard.sh"
# edit FILE CWD [PROJECT_DIR]: what the hook is given when Claude is about to edit FILE.
edit() {
  jq -n --arg f "$1" --arg c "$2" '{tool_name: "Edit", cwd: $c, tool_input: {file_path: $f}}' \
    | CLAUDE_PROJECT_DIR=${3:-$2} "$guard"
}
# stop PROJECT_DIR CWD [ACTIVE]: what the stop hook is given when Claude ends its turn.
stop() {
  jq -n --arg c "$2" --argjson a "${3:-false}" '{cwd: $c, stop_hook_active: $a}' \
    | CLAUDE_PROJECT_DIR=$1 "$repo/.claude/hooks/stop-gate.sh"
}
push() { printf '%s\n' "$@" | scripts/guard.sh push; }
# bash_tool COMMAND: what the issue guard is given when Claude is about to run COMMAND.
bash_tool() {
  jq -n --arg c "$1" '{tool_name: "Bash", tool_input: {command: $c}}' | "$repo/.claude/hooks/issue-guard.sh"
}
zeros=0000000000000000000000000000000000000000

echo "before the first commit"
check 0 "a commit is allowed on main" scripts/guard.sh commit
check 0 "an edit in the main checkout is allowed" edit "$repo/a.txt" "$repo"
git add -A
git commit -q -m "first"
git remote add origin "$remote"
git push -q origin main

echo "guard.sh commit"
check 1 "refused on main, outside the sandbox" env -u IS_SANDBOX scripts/guard.sh commit
says "branch main"
git checkout -q -b side
check 1 "refused in the main checkout on another branch, in the sandbox" scripts/guard.sh commit
says "main checkout"
check 0 "allowed in the main checkout on another branch, outside the sandbox" \
  env -u IS_SANDBOX scripts/guard.sh commit
git checkout -q main
one="$repo/.claude/worktrees/one"
two="$repo/.claude/worktrees/two"
git worktree add -q -b one "$one"
git worktree add -q -b two "$two"
git worktree add -q -b one-b "$one-b"
check 0 "allowed in a worktree on its branch" sh -c "cd '$one' && scripts/guard.sh commit"
check 64 "an unknown word is wrong usage" scripts/guard.sh other

echo "guard.sh push"
check 1 "refused when it changes main" push "refs/heads/one 1111 refs/heads/main 2222"
check 1 "refused when it deletes main" push "(delete) $zeros refs/heads/main 2222"
check 1 "refused when main is the second of two" \
  push "refs/heads/one 1111 refs/heads/one 2222" "refs/heads/main 1111 refs/heads/main 2222"
check 0 "allowed when it creates main" push "refs/heads/main 1111 refs/heads/main $zeros"
check 0 "allowed for another branch" push "refs/heads/one 1111 refs/heads/one 2222"

echo "the git hooks call the guard"
check 1 "git commit on main is refused" git -c core.hooksPath=.githooks commit -q --allow-empty -m x
says "guard: this is the branch main"
git commit -q --allow-empty -m "second"
check 1 "git push of a changed main is refused" git -c core.hooksPath=.githooks push -q origin main
says "guard: this push would change main"
git reset -q --hard HEAD~1

echo "settings.json calls the hooks"
settings=.claude/settings.json
check 0 "the edit guard runs before Edit, Write and NotebookEdit" jq -e \
  '.hooks.PreToolUse | any(.matcher == "Edit|Write|NotebookEdit" and (.hooks | any(.command | endswith("/.claude/hooks/worktree-guard.sh"))))' "$settings"
check 0 "the stop gate runs on Stop" jq -e \
  '.hooks.Stop | any(.hooks | any(.command | endswith("/.claude/hooks/stop-gate.sh")))' "$settings"
check 0 "the issue guard runs before Bash" jq -e \
  '.hooks.PreToolUse | any(.matcher == "Bash" and (.hooks | any(.command | endswith("/.claude/hooks/issue-guard.sh"))))' "$settings"

echo "issue-guard.sh refuses a command that holds gh issue create"
check 2 "the plain command" bash_tool "gh issue create --title x"
says "git commit -F"
# shellcheck disable=SC2016 # the dollar signs are for the guard to read, not to expand
for c in "gh  issue   create" $'gh issue\n create' $'g\\\nh issue create' $'gh iss\\\nue create' \
  $'true\ngh issue create' $'gh i\\\nss\\\nue create' \
  $'true\\\\\ngh issue create' $'echo a\\\\\ngh issue create --title x' \
  $'echo hi # x\\\ngh issue create' "gh -R o/r issue create" "gh --repo o/r issue create" \
  "/usr/bin/gh issue create" "true; gh issue create" "true && gh issue create" \
  "false || gh issue create" "echo x | gh issue create -F -" 'echo $(gh issue create)' \
  'bash -c "gh issue create"' "env A=1 gh issue create" "command gh issue create" "gh issue new" \
  'grep "gh issue create" file' 'git commit -m "Refuse gh issue create"' "'gh' issue create" \
  'echo `gh issue create`' 'g\h issue create' 'gh i"ssue" create' "gh is''sue create" \
  'gh iss\ue create' "true;gh issue create" "true&&gh issue create" "echo x|gh issue create" \
  "(gh issue create)" "{gh issue create;}" 'echo $gh issue create' "x=gh issue create" "(true)gh issue create" "{ true;}gh issue create" \
  "gh issue create;true" "gh issue create&&true" "gh issue create|cat" "{ gh issue create}" \
  "gh issue create>/dev/null" "gh issue create<body.txt" "gh -R o/r --foo bar issue create" \
  "gh issue -R o/r create" "gh issue --repo o/r create"; do
  check 2 "$c" bash_tool "$c"
done

echo "issue-guard.sh allows a command without gh issue create"
for c in "gh issue list" "gh issue view 3" "gh pr create --fill" "just issue-check" \
  "ghx issue create" "gh issues create" "gh issue creates" "gh issue list --search create" \
  "gh issue new-thing" "gh issue create2" "gh issue create_x" "sigh issue create" \
  "echo high issue create" $'echo g\nh issue create' \
  "cargo test"; do
  check 0 "$c" bash_tool "$c"
done

echo "issue-guard.sh, input it cannot judge"
check 2 "input that is not JSON is refused" sh -c "echo 'not json' | '$repo/.claude/hooks/issue-guard.sh'"
check 2 "input that names no command is refused" sh -c "echo '{}' | '$repo/.claude/hooks/issue-guard.sh'"
check 2 "a command that is not a string is refused" \
  sh -c "echo '{\"tool_input\":{\"command\":5}}' | '$repo/.claude/hooks/issue-guard.sh'"
mkdir "$tmp/nojq"
for t in bash cat; do ln -s "$(command -v "$t")" "$tmp/nojq/$t"; done
check 2 "refused when jq is missing" env PATH="$tmp/nojq" "$repo/.claude/hooks/issue-guard.sh" < /dev/null
says "jq is not installed"

echo "worktree-guard.sh, a session started in a worktree"
check 0 "an edit in its own worktree is allowed" edit "$one/a.txt" "$one"
check 0 "a path relative to the worktree is allowed" edit "a.txt" "$one"
check 2 "an edit in another worktree is refused" edit "$two/a.txt" "$one"
check 2 "an edit in a worktree whose name starts the same is refused" edit "$one-b/a.txt" "$one"
check 2 "an edit in the main checkout is refused" edit "$repo/a.txt" "$one"
check 2 "an edit that climbs out with .. is refused" edit "$one/../two/a.txt" "$one"
ln -s "$repo/scripts" "$one/link"
check 2 "an edit through a link into the main checkout is refused" edit "$one/link/ci.sh" "$one"
rm "$one/link"
check 2 "an edit to the worktree's own .git is refused" edit "$one/.git" "$one"
check 2 "it is still held to its worktree when its current folder is another" edit "$two/a.txt" "$two" "$one"
check 0 "an edit outside the repository is allowed" edit "$tmp/elsewhere.txt" "$one"

echo "worktree-guard.sh, a session started in the main checkout"
check 2 "an edit in the main checkout is refused" edit "$repo/a.txt" "$repo"
says "main checkout"
check 2 "an edit in a worktree is refused, and called that" edit "$one/a.txt" "$repo"
says "another session's worktree"
check 0 "an edit in .bouncer-dev/ of the main checkout is allowed" edit "$repo/.bouncer-dev/scratch/x" "$repo"
check 0 "once it is inside a worktree, it may edit that worktree" edit "$one/a.txt" "$one" "$repo"
check 2 "once it is inside a worktree, another worktree is refused" edit "$two/a.txt" "$one" "$repo"
check 2 "once it is inside a worktree, the main checkout is refused" edit "$repo/a.txt" "$one" "$repo"
mkdir -p "$repo/.bouncer-dev/nest"
git init -q "$repo/.bouncer-dev/nest"
check 2 "a repository nested in the main checkout does not count as a worktree" \
  edit "$repo/a.txt" "$repo/.bouncer-dev/nest" "$repo"

echo "worktree-guard.sh, input it cannot judge"
check 2 "input that names no file is refused" sh -c "echo '{}' | '$guard'"
check 2 "input that is not JSON is refused" sh -c "echo 'not json' | '$guard'"
check 2 "a notebook is judged like a file" sh -c \
  "jq -n --arg f '$repo/n.ipynb' --arg c '$one' '{cwd: \$c, tool_input: {notebook_path: \$f}}' | CLAUDE_PROJECT_DIR='$one' '$guard'"
mkdir "$tmp/bin"
printf '#!/bin/sh\necho "realpath: illegal option" >&2\nexit 1\n' > "$tmp/bin/realpath"
chmod +x "$tmp/bin/realpath"
check 2 "refused when realpath fails" env PATH="$tmp/bin:$PATH" bash -c "$(declare -f edit); guard='$guard'; edit '$one/a.txt' '$one'"
check 2 "refused when the session's folder is gone and its current folder is the main checkout" \
  edit "$repo/a.txt" "$repo" "$tmp/gone"

echo "stop-gate.sh"
# A watcher is "running" in worktree one, and its checks have failed on the files there.
tree=$(cd "$one" && scripts/tree-hash.sh)
mkdir -p "$one/.bouncer-dev/ci/$tree" "$one/.bouncer-dev/watch"
echo FAIL > "$one/.bouncer-dev/ci/$tree/result"
printf 'typos\t2\t0\ttypos\n' > "$one/.bouncer-dev/ci/$tree/steps.tsv"
echo "a spelling mistake" > "$one/.bouncer-dev/ci/$tree/typos.log"
: > "$one/.bouncer-dev/watch/lock"
(exec 9> "$one/.bouncer-dev/watch/lock" && flock 9 && exec sleep 60) &
holder=$!
sleep 0.3
check 2 "a session in a failing worktree is sent back" stop "$one" "$one"
says "a spelling mistake"
check 2 "it is sent back when its current folder is the main checkout" stop "$one" "$repo"
check 2 "it is sent back when its current folder is another worktree" stop "$one" "$two"
check 2 "a session started in the main checkout, now in the failing worktree, is sent back" stop "$repo" "$one"
check 0 "a session started in the main checkout and still there is not" stop "$repo" "$repo"
check 0 "a session in a worktree with no watcher is not" stop "$two" "$two"
check 0 "nobody is sent back twice in a row" stop "$one" "$one" true
kill "$holder" 2> /dev/null
wait "$holder" 2> /dev/null
check 0 "when the watcher has stopped, nobody is sent back" stop "$one" "$one"

echo "Antigravity config in .agents/"
agy_hooks=.agents/hooks.json
agy_skills=.agents/skills.json
check 0 "skills.json registers .claude/skills" jq -e '.entries | any(.path == ".claude/skills")' "$agy_skills"
check 0 "the registered skills folder holds merge-review" test -f "$(jq -r '.entries[0].path' "$agy_skills")/merge-review/SKILL.md"
check 0 "hooks.json runs worktree-guard before edit_file and write_file" jq -e \
  '."bouncer-guards".PreToolUse | any(.matcher == "edit_file|write_file" and (.hooks | any(.type == "command" and .command == "./hooks/worktree-guard.sh")))' "$agy_hooks"
check 0 "hooks.json runs issue-guard before run_command" jq -e \
  '."bouncer-guards".PreToolUse | any(.matcher == "run_command" and (.hooks | any(.type == "command" and .command == "./hooks/issue-guard.sh")))' "$agy_hooks"
check 0 "hooks.json runs stop-gate as a flat Stop handler with a 120 s timeout" jq -e \
  '."bouncer-guards".Stop | any(.type == "command" and .command == "./hooks/stop-gate.sh" and .timeout == 120)' "$agy_hooks"

# Helpers run from DIR (default: worktree one's .agents/), matching Antigravity's hook CWD.
agy_decision() {
  local want=$1 what=$2 script=$3 payload=$4 dir=${5:-$one/.agents} out rc
  out=$(cd "$dir" && printf '%s' "$payload" | "$script")
  rc=$?
  printf '%s\n' "$out" > "$tmp/out"
  if [ "$rc" = 0 ] && printf '%s' "$out" | jq -se --arg w "$want" \
    'length == 1 and (.[0] | type == "object" and .decision == $w and (if ($w == "deny" or $w == "continue") then (.reason | type == "string" and length > 0) else true end))' > /dev/null 2>&1; then
    echo "  ok    $what"
  else
    failed=1
    echo "  FAIL  $what: exit $rc, output $out (wanted decision $want)"
  fi
}
agy_nojq() {
  local want=$1 what=$2 script=$3 expr=$4 out rc
  out=$(cd "$one/.agents" && env PATH="$tmp/nojq" "$script" < /dev/null)
  rc=$?
  if [ "$rc" = 0 ] && printf '%s' "$out" | jq -e --arg w "$want" "$expr" > /dev/null 2>&1; then
    echo "  ok    $what"
  else
    failed=1
    echo "  FAIL  $what: exit $rc, output $out"
  fi
}
agy_edit_payload() {
  jq -n --arg t "$1" --arg f "$2" --arg c "$3" --arg w "${4:-$3}" \
    '{hookEventName: "PreToolUse", cwd: $c, workspacePaths: [$w], toolCall: {id: "t1", name: $t, args: {Path: $f}}}'
}
agy_cmd_payload() {
  jq -n --arg c "$1" '{hookEventName: "PreToolUse", cwd: ".", workspacePaths: ["."], toolCall: {id: "t1", name: "run_command", args: {CommandLine: $c}}}'
}
agy_stop_payload() {
  jq -n --arg w "$1" --arg c "$2" --argjson a "${3:-false}" --arg r "${4:-NO_TOOL_CALL}" \
    '{hookEventName: "Stop", workspacePaths: [$w], cwd: $c, continuationActive: $a, terminationReason: $r}'
}

echo "Antigravity issue-guard.sh"
agy_issue="./hooks/issue-guard.sh"
agy_decision deny "refuses plain gh issue create" "$agy_issue" "$(agy_cmd_payload "gh issue create --title x")"
says "git commit -F"
agy_decision deny "refuses backslash-newline split" "$agy_issue" "$(agy_cmd_payload $'g\\\nh issue create')"
agy_decision deny "refuses gh issue new with flags" "$agy_issue" "$(agy_cmd_payload "gh -R o/r issue new")"
agy_decision allow "allows gh issue list" "$agy_issue" "$(agy_cmd_payload "gh issue list")"
agy_decision allow "allows cargo test" "$agy_issue" "$(agy_cmd_payload "cargo test")"
agy_decision allow "allows an empty command string" "$agy_issue" "$(agy_cmd_payload "")"
for bad in "not json" "{}" '{"toolCall":{"name":"run_command","args":{"CommandLine":5}}}'; do
  agy_decision deny "malformed issue-guard input is refused" "$agy_issue" "$bad"
done
agy_nojq deny "issue-guard refuses with valid JSON when jq is missing" "$agy_issue" '.decision == $w and (.reason | contains("jq"))'

echo "Antigravity worktree-guard.sh"
agy_wt="./hooks/worktree-guard.sh"
other_repo="$tmp/other-repo"
nongit="$tmp/nongit"
mkdir -p "$other_repo" "$nongit"
git -C "$other_repo" init -q -b main .
agy_decision allow "edit_file in its own worktree is allowed" "$agy_wt" "$(agy_edit_payload edit_file "$one/a.txt" "$one")"
agy_decision allow "write_file with a relative path in its worktree is allowed" "$agy_wt" "$(agy_edit_payload write_file "a.txt" "$one")"
agy_decision deny "a relative path with no cwd is refused even from one/.agents" "$agy_wt" \
  "$(jq -n --arg w "$one" '{workspacePaths: [$w], toolCall: {name: "edit_file", args: {Path: "a.txt"}}}')"
says "relative path needs cwd"
agy_decision deny "edit in another worktree is refused" "$agy_wt" "$(agy_edit_payload edit_file "$two/a.txt" "$one")"
agy_decision deny "edit in the main checkout is refused" "$agy_wt" "$(agy_edit_payload write_file "$repo/a.txt" "$one")"
agy_decision deny "edit climbing out with .. is refused" "$agy_wt" "$(agy_edit_payload edit_file "$one/../two/a.txt" "$one")"
agy_decision deny "edit to the worktree .git is refused" "$agy_wt" "$(agy_edit_payload edit_file "$one/.git" "$one")"
agy_decision deny "file URI pointing to main checkout is refused" "$agy_wt" "$(agy_edit_payload edit_file "file://$repo/AGENTS.md" "$one")"
agy_decision deny "held to its worktree when cwd moves to another" "$agy_wt" "$(agy_edit_payload edit_file "$two/a.txt" "$two" "$one")"
agy_decision allow "edit outside the repository is allowed" "$agy_wt" "$(agy_edit_payload write_file "$tmp/elsewhere.txt" "$one")"
agy_decision deny "main-checkout session cannot edit main checkout" "$agy_wt" "$(agy_edit_payload edit_file "$repo/a.txt" "$repo")" "$repo/.agents"
says "main checkout"
agy_decision deny "main-checkout session cannot edit another worktree" "$agy_wt" "$(agy_edit_payload edit_file "$one/a.txt" "$repo")" "$repo/.agents"
says "another session's worktree"
agy_decision allow "main-checkout session may edit .bouncer-dev/" "$agy_wt" "$(agy_edit_payload write_file "$repo/.bouncer-dev/scratch/x" "$repo")" "$repo/.agents"
agy_decision allow "main-checkout session inside a worktree may edit it" "$agy_wt" "$(agy_edit_payload edit_file "$one/a.txt" "$one" "$repo")"
agy_decision deny "main-checkout session inside a worktree cannot edit another" "$agy_wt" "$(agy_edit_payload edit_file "$two/a.txt" "$one" "$repo")"
agy_decision allow "empty workspacePaths falls back to cwd worktree" "$agy_wt" "$(jq -n --arg c "$one" --arg f "$one/a.txt" '{workspacePaths: [], cwd: $c, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision allow "null cwd with absolute path in own worktree is allowed" "$agy_wt" "$(jq -n --arg w "$one" --arg f "$one/a.txt" '{workspacePaths: [$w], cwd: null, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "main-checkout session with no cwd cannot leak one/.agents PWD" "$agy_wt" "$(jq -n --arg w "$repo" --arg f "$one/a.txt" '{workspacePaths: [$w], toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "gone workspace with no cwd cannot leak one/.agents PWD" "$agy_wt" "$(jq -n --arg w "$tmp/gone" --arg f "$one/a.txt" '{workspacePaths: [$w], toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "relative cwd is refused" "$agy_wt" "$(jq -n --arg w "$repo" '{workspacePaths: [$w], cwd: ".", toolCall: {name: "edit_file", args: {Path: "a.txt"}}}')"
agy_decision deny "multi-workspace with other git repo first still guards main checkout" "$agy_wt" "$(jq -n --arg o "$other_repo" --arg r "$repo" --arg f "$repo/a.txt" '{workspacePaths: [$o, $r], cwd: $r, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "multi-workspace with nongit first still pins session to worktree one" "$agy_wt" "$(jq -n --arg n "$nongit" --arg o "$one" --arg t "$two" --arg f "$two/a.txt" '{workspacePaths: [$n, $o], cwd: $t, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "other-repo-only workspace cannot edit Bouncer main checkout" "$agy_wt" "$(jq -n --arg o "$other_repo" --arg f "$repo/a.txt" '{workspacePaths: [$o], cwd: $o, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision allow "multi-workspace listing the same worktree and a subdir is allowed" "$agy_wt" "$(jq -n --arg o "$one" --arg s "$one/scripts" --arg f "$one/a.txt" '{workspacePaths: [$o, $s], cwd: $o, toolCall: {name: "edit_file", args: {Path: $f}}}')"
agy_decision deny "multi-workspace mixing two Bouncer checkouts is refused" "$agy_wt" "$(jq -n --arg o "$one" --arg t "$two" --arg f "$one/a.txt" '{workspacePaths: [$o, $t], cwd: $o, toolCall: {name: "edit_file", args: {Path: $f}}}')"
for bad in "not json" '{"cwd":"/tmp","workspacePaths":["/tmp"],"toolCall":{"name":"edit_file","args":{}}}' \
  '{"cwd":"/tmp","workspacePaths":["/tmp"],"toolCall":{"name":"edit_file","args":{"Path":5}}}' \
  '{"cwd":5,"workspacePaths":["/tmp"],"toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}' \
  '{"cwd":"/tmp","workspacePaths":"/tmp","toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}' \
  '{"cwd":"/tmp","workspacePaths":[5],"toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}' \
  '{"cwd":"/tmp","workspacePaths":["."],"toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}' \
  '{"cwd":"/tmp","workspacePaths":[""],"toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}' \
  '{"toolCall":{"name":"edit_file","args":{"Path":"/tmp/x"}}}'; do
  agy_decision deny "malformed worktree-guard input is refused" "$agy_wt" "$bad"
done
agy_decision deny "refuses when workspace is gone and cwd is main checkout" "$agy_wt" "$(agy_edit_payload edit_file "$repo/a.txt" "$repo" "$tmp/gone")"
agy_nojq deny "worktree-guard refuses with valid JSON when jq is missing" "$agy_wt" '.decision == $w and (.reason | contains("jq"))'

echo "Antigravity stop-gate.sh"
agy_stop="./hooks/stop-gate.sh"
(exec 9> "$one/.bouncer-dev/watch/lock" && flock 9 && exec sleep 60) &
holder=$!
sleep 0.3
agy_decision continue "failing worktree sends Antigravity back" "$agy_stop" "$(agy_stop_payload "$one" "$one")"
says "a spelling mistake"
agy_decision continue "omitted terminationReason on failing worktree sends Antigravity back" "$agy_stop" "$(jq -n --arg w "$one" '{workspacePaths: [$w], cwd: $w, continuationActive: false}')"
agy_decision continue "empty workspacePaths falls back to failing cwd worktree subdir" "$agy_stop" "$(jq -n --arg c "$one/scripts" '{workspacePaths: [], cwd: $c, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision continue "multi-workspace with other git repo first catches failing worktree" "$agy_stop" "$(jq -n --arg o "$other_repo" --arg w "$one" '{workspacePaths: [$o, $w], cwd: $o, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision continue "other-repo-only workspace falls back to failing cwd worktree" "$agy_stop" "$(jq -n --arg o "$other_repo" --arg w "$one" '{workspacePaths: [$o], cwd: $w, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision continue "multi-workspace with main checkout first prefers failing worktree" "$agy_stop" "$(jq -n --arg r "$repo" --arg w "$one" '{workspacePaths: [$r, $w], cwd: $r, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision allow "main-checkout plus passing worktree ignores unrelated failing cwd" "$agy_stop" "$(jq -n --arg r "$repo" --arg t "$two" --arg w "$one" '{workspacePaths: [$r, $t], cwd: $w, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision allow "relative workspacePaths entry does not leak one/.agents PWD" "$agy_stop" "$(jq -n --arg r "$repo" '{workspacePaths: ["."], cwd: $r, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision allow "relative cwd does not leak one/.agents PWD" "$agy_stop" "$(jq -n --arg r "$repo" '{workspacePaths: [$r], cwd: ".", continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision continue "multi-workspace with passing worktree first still catches failing one" "$agy_stop" "$(jq -n --arg t "$two" --arg w "$one" '{workspacePaths: [$t, $w], cwd: $w, continuationActive: false, terminationReason: "NO_TOOL_CALL"}')"
agy_decision continue "still sends back when cwd is main checkout" "$agy_stop" "$(agy_stop_payload "$one" "$repo")"
agy_decision continue "main-checkout session now in failing worktree is sent back" "$agy_stop" "$(agy_stop_payload "$repo" "$one")"
agy_decision allow "main-checkout session still there is allowed to stop" "$agy_stop" "$(agy_stop_payload "$repo" "$repo")"
agy_decision allow "worktree with no watcher is allowed to stop" "$agy_stop" "$(agy_stop_payload "$two" "$two")"
agy_decision allow "never sends back twice (continuationActive true)" "$agy_stop" "$(agy_stop_payload "$one" "$one" true)"
agy_decision allow "does not block when user canceled" "$agy_stop" "$(agy_stop_payload "$one" "$one" false USER_CANCELED)"
agy_decision allow "does not block on error termination" "$agy_stop" "$(agy_stop_payload "$one" "$one" false ERROR)"
agy_decision allow "malformed stop input does not trap the loop" "$agy_stop" "not json"
agy_decision allow "empty JSON object stop input is allowed" "$agy_stop" "{}"
agy_nojq allow "stop-gate allows with valid JSON when jq is missing" "$agy_stop" '.decision == $w'
printf '%0540000d\n' 0 > "$one/.bouncer-dev/ci/$tree/typos.log"
agy_decision continue "failing CI log larger than MAX_ARG_STRLEN still returns continue" "$agy_stop" "$(agy_stop_payload "$one" "$one")"
says "typos"
kill "$holder" 2> /dev/null
wait "$holder" 2> /dev/null
agy_decision allow "when the watcher has stopped, stopping is allowed" "$agy_stop" "$(agy_stop_payload "$one" "$one")"

finish guards
