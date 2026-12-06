# Shared by the test scripts in this folder. Source it, do not run it.
#
# It makes a git repository in a temporary directory with one commit on main, a copy of
# scripts/, .claude/hooks/, .claude/skills/, .claude/settings.json, .agents/, .githooks/ and
# .gitignore in it, and a bare repository beside it to push to. Nothing a test does touches
# the real repository.
#
#   check WANTED_EXIT_CODE DESCRIPTION COMMAND...   runs the command and compares its exit code
#   says TEXT                                       the last command's output must hold TEXT
#   finish NAME                                     prints PASS or FAIL and exits 0 or 1
src=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR CLAUDE_PROJECT_DIR
export IS_SANDBOX=1 GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

tmp=$(realpath "$(mktemp -d)")
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/repo"
remote="$tmp/remote"
mkdir -p "$repo/.claude"
cp -R "$src/scripts" "$repo/scripts"
cp -R "$src/.claude/hooks" "$repo/.claude/hooks"
cp -R "$src/.claude/skills" "$repo/.claude/skills"
cp "$src/.claude/settings.json" "$repo/.claude/settings.json"
cp -R "$src/.agents" "$repo/.agents"
cp -R "$src/.githooks" "$repo/.githooks"
cp "$src/.gitignore" "$repo/.gitignore"
cd "$repo" || exit 1
git init -q -b main .
git init -q --bare "$remote"
git config user.name test
git config user.email test@example.invalid

failed=0
check() {
  local want=$1 what=$2 got
  shift 2
  "$@" > "$tmp/out" 2>&1
  got=$?
  if [ "$got" = "$want" ]; then
    echo "  ok    $what"
  else
    failed=1
    echo "  FAIL  $what: exit $got, wanted $want"
    sed 's/^/        /' "$tmp/out"
  fi
}
says() {
  if grep -qF -- "$1" "$tmp/out"; then
    echo "  ok      and says: $1"
  else
    failed=1
    echo "  FAIL    it does not say: $1"
    sed 's/^/        /' "$tmp/out"
  fi
}
finish() {
  if [ "$failed" = 0 ]; then echo "$1: PASS"; else echo "$1: FAIL"; fi
  exit "$failed"
}
