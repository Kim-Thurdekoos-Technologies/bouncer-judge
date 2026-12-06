#!/usr/bin/env bash
# Tests scripts/agent.sh in a repository made for the purpose (scripts/tests/lib.sh). A
# stand-in for tmux is put first on PATH. It writes down how it was called and keeps its
# sessions as files, so no real tmux session is read, started or killed.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

export TMUX_FAKE="$tmp/tmux"
mkdir -p "$tmp/bin" "$TMUX_FAKE/sessions"
cat > "$tmp/bin/tmux" << 'EOF'
#!/usr/bin/env bash
{ printf 'tmux'; printf ' [%s]' "$@"; echo; } >> "$TMUX_FAKE/log"
cmd=$1
name=""
while [ $# -gt 1 ]; do
  case "$1" in
    -s | -t) [ -n "$name" ] || { name=${2#=}; name=${name%%:*}; } ;;
  esac
  shift
done
case "$cmd" in
  has-session) [ -e "$TMUX_FAKE/sessions/$name" ] ;;
  new-session) : > "$TMUX_FAKE/sessions/$name" ;;
  kill-session) [ -e "$TMUX_FAKE/sessions/$name" ] && rm "$TMUX_FAKE/sessions/$name" ;;
esac
EOF
chmod +x "$tmp/bin/tmux"
export PATH="$tmp/bin:$PATH"
called() { grep -qF -- "$1" "$TMUX_FAKE/log"; }
agent() { scripts/agent.sh "$@"; }
head_of() { git -C "$1" rev-parse HEAD; }
wt="$repo/.claude/worktrees"

echo "new, when it must refuse"
check 1 "refused before the first commit" agent new one
git add -A
git commit -q -m "first"
check 1 "refused outside the sandbox" env -u IS_SANDBOX scripts/agent.sh new one
check 1 "refused for capitals and underscores" agent new One_Two
check 1 "refused for a leading hyphen" agent new -x
check 1 "refused for 41 characters" agent new "$(printf 'a%.0s' {1..41})"
check 1 "refused for no name" agent new
check 1 "refused for the name main" agent new main
check 64 "an unknown word is wrong usage" agent other
grep -v worktrees .gitignore > "$tmp/gitignore"
cp .gitignore "$tmp/gitignore.kept"
cp "$tmp/gitignore" .gitignore
check 1 "refused when .claude/worktrees/ is not ignored" agent new one
cp "$tmp/gitignore.kept" .gitignore
mkdir -p "$wt/plain"
check 1 "refused when the folder is there and is not a worktree" agent new plain
rmdir "$wt/plain"
check 1 "refused when BOUNCER_AGENT_JOBS is not a number" env BOUNCER_AGENT_JOBS=abc scripts/agent.sh new one
check 1 "nothing was started by any of these" test -e "$TMUX_FAKE/log"

echo "new, making worktrees"
before=$(scripts/tree-hash.sh)
BOUNCER_AGENT_NO_START=1 scripts/agent.sh new one > "$tmp/one.log" 2>&1 &
BOUNCER_AGENT_NO_START=1 scripts/agent.sh new two > "$tmp/two.log" 2>&1 &
wait
check 0 "two asked for at the same moment: one is on its branch" test "$(git -C "$wt/one" symbolic-ref --short HEAD)" = one
check 0 "two asked for at the same moment: two is on its branch" test "$(git -C "$wt/two" symbolic-ref --short HEAD)" = two
check 0 "the tree hash of the main checkout did not change" test "$(scripts/tree-hash.sh)" = "$before"
check 0 "40 characters is a name" env BOUNCER_AGENT_NO_START=1 scripts/agent.sh new "$(printf 'z%.0s' {1..40})"
check 1 "BOUNCER_AGENT_NO_START started nothing" test -e "$TMUX_FAKE/log"

echo "new, starting the agent"
check 0 "an agent is started" env BOUNCER_AGENT_JOBS=3 BOUNCER_AGENT_CMD="fake-claude --flag" \
  scripts/agent.sh new one "Do issue 12, please"
says "started one with 3 cores"
check 0 "Claude is started in the worktree, with the prompt as one word" called \
  "tmux [new-session] [-d] [-s] [bouncer-one] [-n] [claude] [-c] [$wt/one] [-e] [CARGO_BUILD_JOBS=3] [-e] [NEXTEST_TEST_THREADS=3] [fake-claude] [--flag] [Do issue 12, please]"
check 0 "the watcher is started beside it, with the same limit" called \
  "tmux [new-window] [-d] [-t] [=bouncer-one] [-n] [watch] [-c] [$wt/one] [-e] [CARGO_BUILD_JOBS=3] [-e] [NEXTEST_TEST_THREADS=3] [scripts/watch.sh]"
check 0 "asking again starts nothing new" agent new one "another prompt"
says "already running"
says "the prompt was not given"
check 0 "there was one start only" test "$(grep -c 'new-session' "$TMUX_FAKE/log")" = 1
want=$(($(nproc) / 4))
[ "$want" -ge 1 ] || want=1
check 0 "the default is a quarter of the cores, and the command is claude" \
  env -u BOUNCER_AGENT_CMD scripts/agent.sh new two
says "started two with $want cores"
check 0 "claude is the command" called "[CARGO_BUILD_JOBS=$want] [-e] [NEXTEST_TEST_THREADS=$want] [claude]"
check 0 "Antigravity with a prompt passes -i before the prompt" \
  env BOUNCER_AGENT_JOBS=2 BOUNCER_AGENT_CMD="/usr/local/bin/agy --model auto" scripts/agent.sh new agy-try "Check the hooks"
check 0 "path-qualified agy with flags gets -i before the prompt" grep -qxF -- \
  "tmux [new-session] [-d] [-s] [bouncer-agy-try] [-n] [claude] [-c] [$wt/agy-try] [-e] [CARGO_BUILD_JOBS=2] [-e] [NEXTEST_TEST_THREADS=2] [/usr/local/bin/agy] [--model] [auto] [-i] [Check the hooks]" "$TMUX_FAKE/log"
check 0 "the watcher is started beside agy" called \
  "tmux [new-window] [-d] [-t] [=bouncer-agy-try] [-n] [watch] [-c] [$wt/agy-try] [-e] [CARGO_BUILD_JOBS=2] [-e] [NEXTEST_TEST_THREADS=2] [scripts/watch.sh]"
check 0 "Antigravity bare command with a prompt passes -i before the prompt" \
  env BOUNCER_AGENT_JOBS=2 BOUNCER_AGENT_CMD=agy scripts/agent.sh new agy-prompt "Do slice 01"
check 0 "bare agy gets -i before the prompt" grep -qxF -- \
  "tmux [new-session] [-d] [-s] [bouncer-agy-prompt] [-n] [claude] [-c] [$wt/agy-prompt] [-e] [CARGO_BUILD_JOBS=2] [-e] [NEXTEST_TEST_THREADS=2] [agy] [-i] [Do slice 01]" "$TMUX_FAKE/log"
check 0 "Antigravity without a prompt passes no -i flag" \
  env BOUNCER_AGENT_JOBS=2 BOUNCER_AGENT_CMD=agy scripts/agent.sh new agy-bare
check 0 "agy bare command has no trailing -i flag" grep -qxF -- \
  "tmux [new-session] [-d] [-s] [bouncer-agy-bare] [-n] [claude] [-c] [$wt/agy-bare] [-e] [CARGO_BUILD_JOBS=2] [-e] [NEXTEST_TEST_THREADS=2] [agy]" "$TMUX_FAKE/log"
for flag in -i --prompt-interactive -p --print --prompt; do
  n="agy-flag-${flag##*-}"
  check 0 "Antigravity with trailing $flag after flags does not add -i" \
    env BOUNCER_AGENT_JOBS=2 BOUNCER_AGENT_CMD="agy --model auto $flag" scripts/agent.sh new "$n" "One shot"
  check 0 "agy --model auto $flag keeps $flag without adding -i" grep -qxF -- \
    "tmux [new-session] [-d] [-s] [bouncer-$n] [-n] [claude] [-c] [$wt/$n] [-e] [CARGO_BUILD_JOBS=2] [-e] [NEXTEST_TEST_THREADS=2] [agy] [--model] [auto] [$flag] [One shot]" "$TMUX_FAKE/log"
  git worktree remove "$wt/$n"
  git branch -q -D "$n"
done
check 1 "refused when BOUNCER_AGENT_CMD is whitespace only" \
  env BOUNCER_AGENT_CMD="   " scripts/agent.sh new agy-blank
says "BOUNCER_AGENT_CMD is empty."
check 1 "whitespace-only BOUNCER_AGENT_CMD starts no tmux session" called "[bouncer-agy-blank]"
for n in agy-try agy-prompt agy-bare agy-blank; do
  git worktree remove "$wt/$n"
  git branch -q -D "$n"
done

echo "list"
check 0 "passes when the main checkout is clean and on main" agent list
says "(main checkout)"
cp "$tmp/out" "$tmp/list"
check 0 "it shows a running agent" grep -qE '^one +one +0 +NOT CHECKED +no +yes ' "$tmp/list"
echo stray > stray.txt
check 1 "fails when the main checkout has changes" agent list
rm stray.txt
git checkout -q -b side
check 1 "fails when the main checkout is not on main" agent list
git checkout -q main
git branch -q -D side

echo "rm"
git remote add origin "$remote"
git push -q origin main
check 1 "refused for a name with no worktree" agent rm nobody
echo work > "$wt/one/work.txt"
git -C "$wt/one" add -A
git -C "$wt/one" commit -q -m "work"
check 1 "refused when commits are on no remote" agent rm one
says "on no remote"
check 0 "the refused worktree is still there" test -f "$wt/one/work.txt"
git -C "$wt/one" push -q -u origin one
echo more > "$wt/one/more.txt"
check 1 "refused when there are changes, though all is pushed" agent rm one
says "not committed"
rm "$wt/one/more.txt"
old=$(head_of "$wt/one")
check 0 "allowed when it is clean and pushed" agent rm one
says "kept the branch one"
check 1 "the worktree is gone" test -e "$wt/one"
check 0 "its session was stopped" called "tmux [kill-session] [-t] [=bouncer-one]"
check 0 "the branch that main does not hold is kept, though it has an upstream" test "$(git rev-parse refs/heads/one)" = "$old"
check 0 "a worktree with nothing of its own is removed" agent rm two
says "deleted the branch two"
check 1 "and its branch is deleted" git rev-parse -q --verify refs/heads/two

echo "new, where it starts from"
export BOUNCER_AGENT_NO_START=1
check 0 "a name whose branch is still there gets that branch" agent new one
says "already there"
check 0 "at the commit it had" test "$(head_of "$wt/one")" = "$old"
git clone -q -b main "$remote" "$tmp/other"
git -C "$tmp/other" -c user.name=o -c user.email=o@example.invalid commit -q --allow-empty -m "newer"
git -C "$tmp/other" push -q origin main
check 0 "a new agent is made after main moved on the remote" agent new three
says "from origin/main"
check 0 "it starts from the newest main on the remote, not the local one" \
  test "$(head_of "$wt/three")" = "$(head_of "$tmp/other")"
check 1 "the local main is behind, so the test above means something" \
  test "$(git rev-parse main)" = "$(head_of "$tmp/other")"

finish agent
