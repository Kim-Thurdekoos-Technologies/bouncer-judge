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
  "guards|scripts/tests/guards.sh"
  "agent|scripts/tests/agent.sh"
  "stack|scripts/tests/stack.sh"
  "tree-hash|scripts/tests/tree-hash.sh"
  "redgreen|scripts/tests/redgreen.sh"
  "issue-check|scripts/tests/issue-check.sh"
  "issue-sync|scripts/tests/issue-sync.sh"
  "issues|scripts/issue-check.sh"
)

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
: > "$work/steps.tsv"
failed=0
for step in "${steps[@]}"; do
  name=${step%%|*}
  cmd=${step#*|}
  start=$(date +%s)
  bash -c "$cmd" > "$work/$name.log" 2>&1
  code=$?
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
