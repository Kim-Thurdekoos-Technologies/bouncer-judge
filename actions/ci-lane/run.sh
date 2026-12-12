#!/usr/bin/env bash
# Runs one isolated CI check lane against a candidate checkout bound to outer-gate's exact
# candidate tree hash, verifying tree immutability both before and after execution (#41).
set -euo pipefail

mode=${JUDGE_CI_LANE_MODE:-}
expected_tree=${JUDGE_EXPECTED_TREE:-}
lane=${JUDGE_CI_LANE:-}
junit_dir=${JUDGE_BATS_JUNIT_DIR:-}
unset JUDGE_CI_LANE_MODE JUDGE_EXPECTED_TREE JUDGE_CI_LANE JUDGE_BATS_JUNIT_DIR BOUNCER_BATS_JUNIT_DIR

cd "$(git rev-parse --show-toplevel)"

verify_tree_hash() {
  local phase=$1 expected=$2 head_tree dirty live_tree
  if [[ ! "$expected" =~ ^[0-9a-f]{40}$ ]]; then
    echo "judge: FAIL  [$phase] missing or invalid outer-gate candidate-tree: ${expected:-<empty>}" >&2
    return 1
  fi
  head_tree=$(git rev-parse --verify 'HEAD^{tree}' 2> /dev/null || true)
  if [ "$head_tree" != "$expected" ]; then
    echo "judge: FAIL  [$phase] HEAD^{tree} (${head_tree:-<none>}) does not match outer-gate candidate-tree ($expected)" >&2
    return 1
  fi
  if ! dirty=$(git status --porcelain --untracked-files=all); then
    echo "judge: FAIL  [$phase] git status failed." >&2
    return 1
  fi
  if [ -n "$dirty" ]; then
    echo "judge: FAIL  [$phase] checkout working tree is dirty:" >&2
    printf '%s\n' "$dirty" >&2
    return 1
  fi
  if ! live_tree=$(
    set -euo pipefail
    idx_dir=$(mktemp -d)
    trap 'rm -rf "$idx_dir"' EXIT
    GIT_INDEX_FILE="$idx_dir/index" git add -A > /dev/null
    GIT_INDEX_FILE="$idx_dir/index" git write-tree
  ); then
    echo "judge: FAIL  [$phase] failed to compute working tree hash." >&2
    return 1
  fi
  if [ "$live_tree" != "$expected" ]; then
    echo "judge: FAIL  [$phase] working tree hash ($live_tree) does not match outer-gate candidate-tree ($expected)" >&2
    return 1
  fi
  echo "judge: PASS  [$phase] verified candidate tree $head_tree"
}

run_shell_suite() {
  local name=$1 suite stem rc=0
  if [ -L "scripts/tests/$name.bats" ] || [ -L "scripts/tests/$name.sh" ]; then
    echo "ci: symlinked test suite for $name is not allowed" >&2
    return 1
  fi
  if [ -f "scripts/tests/$name.bats" ] && [ -f "scripts/tests/$name.sh" ]; then
    echo "ci: ambiguous test suite for $name (both .bats and .sh exist)" >&2
    return 1
  fi
  if [ "$name" = guards ]; then
    local guards_bats=() guards_sh=() guards_links=()
    while IFS= read -r suite; do
      [ -n "$suite" ] && guards_links+=("$suite")
    done < <(find scripts/tests -maxdepth 1 -type l \( -name 'guards-*.bats' -o -name 'guards-*.sh' \) 2> /dev/null | LC_ALL=C sort)
    if [ "${#guards_links[@]}" -gt 0 ]; then
      echo "ci: symlinked guards test suite is not allowed: ${guards_links[0]}" >&2
      return 1
    fi
    while IFS= read -r suite; do
      [ -n "$suite" ] && guards_bats+=("$suite")
    done < <(find scripts/tests -maxdepth 1 -type f -name 'guards-*.bats' 2> /dev/null | LC_ALL=C sort)
    while IFS= read -r suite; do
      [ -n "$suite" ] && guards_sh+=("$suite")
    done < <(find scripts/tests -maxdepth 1 -type f -name 'guards-*.sh' 2> /dev/null | LC_ALL=C sort)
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

case "$mode" in
  verify-tree)
    if [ -n "$lane" ]; then
      echo "judge: FAIL  lane input must be empty in verify-tree mode (got: $lane)." >&2
      exit 1
    fi
    verify_tree_hash "verify-tree" "$expected_tree"
    exit 0
    ;;
  run-lane) ;;
  *)
    echo "judge: FAIL  unknown ci-lane mode: ${mode:-<empty>} (expected verify-tree or run-lane)." >&2
    exit 1
    ;;
esac

# Exact partition of actions/judge/files/scripts/ci.sh steps (verified by tests/parallel-ci-lanes.sh).
steps=()
case "$lane" in
  lint)
    steps=(
      "fmt|cargo fmt --all --check -- --color never"
      "typos|typos"
      "deny|cargo deny --offline check bans licenses sources"
      "issues|scripts/issue-check.sh"
    )
    ;;
  rust)
    steps=(
      "clippy|cargo clippy --workspace --all-targets --locked -- -D warnings"
      "test|cargo nextest run --workspace --locked --profile ci"
      "doctest|cargo test --workspace --doc --locked"
    )
    ;;
  shell)
    steps=(
      "guards|shell_suite:guards"
      "agent|shell_suite:agent"
      "stack|shell_suite:stack"
      "tree-hash|shell_suite:tree-hash"
      "issue-check|shell_suite:issue-check"
      "issue-sync|shell_suite:issue-sync"
      "project-board-sync|shell_suite:project-board-sync"
    )
    ;;
  *)
    echo "judge: FAIL  unknown CI lane: ${lane:-<empty>} (expected lint, rust, or shell)." >&2
    exit 1
    ;;
esac

if [ "$lane" = shell ]; then
  if [ -z "$junit_dir" ] || [ -L "$junit_dir" ] || [ ! -d "$junit_dir" ]; then
    echo "judge: FAIL  shell lane requires an existing non-symlink bats-junit-dir." >&2
    exit 1
  fi
  if [ -L scripts ] || [ -L scripts/tests ]; then
    echo "judge: FAIL  scripts or scripts/tests must not be a symlink." >&2
    exit 1
  fi
fi

verify_tree_hash "pre-$lane" "$expected_tree"

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/ci-lane-${lane}-XXXXXX")
trap 'rm -rf "$work"' EXIT

export CARGO_TERM_COLOR=never NO_COLOR=1

failed=0
failed_steps=()
for step in "${steps[@]}"; do
  name=${step%%|*}
  cmd=${step#*|}
  start=$(date +%s)
  set +e
  if [[ "$cmd" == shell_suite:* ]]; then
    run_shell_suite "${cmd#shell_suite:}" > "$work/$name.log" 2>&1
    code=$?
  else
    bash -c "$cmd" > "$work/$name.log" 2>&1
    code=$?
  fi
  set -e
  secs=$(( $(date +%s) - start ))
  if [ "$code" = 0 ]; then
    printf '  ok    %-18s %3ss\n' "$name" "$secs"
  else
    failed=1
    failed_steps+=("$name|$code|$cmd")
    printf '  FAIL  %-18s %3ss  exit %s\n' "$name" "$secs" "$code"
  fi
done

for entry in "${failed_steps[@]}"; do
  name=${entry%%|*}
  rest=${entry#*|}
  code=${rest%%|*}
  cmd=${rest#*|}
  echo
  echo "--- $name: exit $code: $cmd"
  echo "--- last 80 lines of $name.log"
  tail -n 80 "$work/$name.log"
done

post_ok=1
if ! verify_tree_hash "post-$lane" "$expected_tree"; then
  post_ok=0
fi

if [ "$failed" = 0 ] && [ "$post_ok" = 1 ]; then
  echo "judge: PASS  lane $lane tree $expected_tree"
  exit 0
fi

echo "judge: FAIL  lane $lane tree $expected_tree" >&2
exit 1
