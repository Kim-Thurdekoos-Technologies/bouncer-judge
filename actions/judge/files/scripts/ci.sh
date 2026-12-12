#!/usr/bin/env bash
# The one definition of "the checks". The watcher, `just ci`, the pre-push hook and GitHub all
# run this file, so a pass means the same thing everywhere.
#
# A result is filed under the tree hash of the work it judged (.bouncer-dev/ci/<tree>/).
#   PASS  every step ended with exit code 0
#   FAIL  at least one step did not
#   VOID  the files changed while the checks ran, so the result judges nothing
# A PASS for the same tree is used again and nothing is rerun. --force reruns.
#
# Exit code: 0 PASS, 1 FAIL, 3 VOID.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

force=0
for arg in "$@"; do
  case "$arg" in
    --force) force=1 ;;
    *) echo "usage: scripts/ci.sh [--force]" >&2; exit 64 ;;
  esac
done

# name|command. Every step runs even when an earlier one fails, so one run shows every problem.
# Nothing here may depend on the date or the network: the result is filed under the tree alone.
steps=(
  "fmt|cargo fmt --all --check -- --color never"
  "typos|typos"
  "clippy|cargo clippy --workspace --all-targets --locked -- -D warnings"
  "test|cargo nextest run --workspace --locked --profile ci"
  "doctest|cargo test --workspace --doc --locked"
  "deny|cargo deny --offline check bans licenses sources"
  "guards|shell_suite:guards"
  "agent|shell_suite:agent"
  "stack|shell_suite:stack"
  "tree-hash|shell_suite:tree-hash"
  "issue-check|shell_suite:issue-check"
  "issue-sync|shell_suite:issue-sync"
  "project-board-sync|shell_suite:project-board-sync"
  "issues|scripts/issue-check.sh"
)

run_shell_suite() {
  local name=$1 suite stem rc=0
  if [ -f "scripts/tests/$name.bats" ] && [ -f "scripts/tests/$name.sh" ]; then
    echo "ci: ambiguous test suite for $name (both .bats and .sh exist)" >&2
    return 1
  fi
  if [ "$name" = guards ]; then
    local guards_bats=() guards_sh=()
    while IFS= read -r suite; do
      [ -n "$suite" ] && guards_bats+=("$suite")
    done < <(find scripts/tests -maxdepth 1 -type f -name 'guards-*.bats' 2>/dev/null | LC_ALL=C sort)
    while IFS= read -r suite; do
      [ -n "$suite" ] && guards_sh+=("$suite")
    done < <(find scripts/tests -maxdepth 1 -type f -name 'guards-*.sh' 2>/dev/null | LC_ALL=C sort)
    if [ -f "scripts/tests/guards.bats" ] && { [ "${#guards_bats[@]}" -gt 0 ] || [ "${#guards_sh[@]}" -gt 0 ]; }; then
      echo "ci: ambiguous guards suites (guards.bats cannot coexist with guards-*.bats/guards-*.sh)" >&2
      return 1
    fi
    if [ "${#guards_bats[@]}" -gt 0 ]; then
      if [ -f "scripts/tests/guards.sh" ] || [ "${#guards_sh[@]}" -gt 0 ]; then
        echo "ci: ambiguous guards suites (guards-*.bats cannot coexist with guards.sh/guards-*.sh)" >&2
        return 1
      fi
      for suite in "${guards_bats[@]}"; do
        stem=$(basename "$suite" .bats)
        mkdir -p "$junit_dir/$stem"
        if ! env -u BOUNCER_BATS_JUNIT_DIR bats --formatter tap --report-formatter junit --output "$junit_dir/$stem" "$suite"; then
          rc=1
        fi
      done
      return "$rc"
    fi
  fi
  if [ -f "scripts/tests/$name.bats" ]; then
    mkdir -p "$junit_dir/$name"
    env -u BOUNCER_BATS_JUNIT_DIR bats --formatter tap --report-formatter junit --output "$junit_dir/$name" "scripts/tests/$name.bats"
    return $?
  fi
  if [ -f "scripts/tests/$name.sh" ]; then
    "scripts/tests/$name.sh"
    return $?
  fi
  echo "ci: missing test suite for $name" >&2
  return 1
}

export CARGO_TERM_COLOR=never NO_COLOR=1

tree=$(scripts/tree-hash.sh) || exit 70
out=".bouncer-dev/ci/$tree"

if [ "$force" = 0 ] && [ "$(cat "$out/result" 2>/dev/null)" = PASS ]; then
  echo "ci: PASS  tree $tree  (same tree already passed, not rerun)"
  exit 0
fi

# Work in a folder of this run's own and move it into place at the end, so that nobody ever
# reads a result that is half written.
work=".bouncer-dev/ci/.run-$tree-$$"
trap 'rm -rf "$work"' EXIT
rm -rf "$work"
mkdir -p "$work"
if [ -n "${BOUNCER_BATS_JUNIT_DIR:-}" ]; then
  junit_dir="$BOUNCER_BATS_JUNIT_DIR"
else
  junit_dir="$work/junit"
fi
unset BOUNCER_BATS_JUNIT_DIR
: > "$work/steps.tsv"
failed=0
for step in "${steps[@]}"; do
  name=${step%%|*}
  cmd=${step#*|}
  start=$(date +%s)
  if [[ "$cmd" == shell_suite:* ]]; then
    run_shell_suite "${cmd#shell_suite:}" > "$work/$name.log" 2>&1
    code=$?
  else
    bash -c "$cmd" > "$work/$name.log" 2>&1
    code=$?
  fi
  secs=$(( $(date +%s) - start ))
  printf '%s\t%s\t%s\t%s\n' "$name" "$code" "$secs" "$cmd" >> "$work/steps.tsv"
  if [ "$code" = 0 ]; then
    printf '  ok    %-8s %3ss\n' "$name" "$secs"
  else
    failed=1
    printf '  FAIL  %-8s %3ss  exit %s  %s\n' "$name" "$secs" "$code" "$out/$name.log"
  fi
done

if [ "$(scripts/tree-hash.sh)" != "$tree" ]; then
  result=VOID
elif [ "$failed" = 0 ]; then
  result=PASS
else
  result=FAIL
fi
echo "$result" > "$work/result"
rm -rf "$out"
mv "$work" "$out"

# Keep the 30 newest results.
ls -1dt .bouncer-dev/ci/*/ 2>/dev/null | tail -n +31 | xargs -r rm -rf

echo "ci: $result  tree $tree"
case "$result" in
  PASS) exit 0 ;;
  FAIL) exit 1 ;;
  *) echo "ci: the files changed during the run. Run it again." >&2; exit 3 ;;
esac
