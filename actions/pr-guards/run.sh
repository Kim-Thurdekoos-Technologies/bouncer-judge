#!/usr/bin/env bash
# Runs judge PR guards against the candidate checkout:
# - static mode (zero-execution outer-gate): mixed-PR and epic-completeness checks on pull_request.
# - test-ledger mode: base-vs-head Rust, doctest, and shell/Bats test ledger check (#37, #42).
# - bats-junit mode: post-CI Bats JUnit XML verification without executing PR code (#42).
# - all mode (default): runs both static checks and the test ledger.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
mode=${JUDGE_PR_GUARDS_MODE:-all}
event_name=${JUDGE_EVENT_NAME:-}
base_sha=${JUDGE_BASE_SHA:-}
pr_number=${JUDGE_PR_NUMBER:-}
pr_head_sha=${JUDGE_PR_HEAD_SHA:-}
bats_junit_dir=${JUDGE_BATS_JUNIT_DIR:-}

case "$mode" in
  all|static|test-ledger|bats-junit) ;;
  *)
    echo "judge: FAIL  unknown pr-guards mode: $mode (expected all, static, test-ledger, or bats-junit)." >&2
    exit 1
    ;;
esac

case "$event_name" in
  pull_request|merge_group|push) ;;
  *)
    echo "judge: FAIL  unsupported event_name: ${event_name:-<empty>} (expected pull_request, merge_group, or push)." >&2
    exit 1
    ;;
esac

if [ -L scripts ] || [ -L scripts/tests ]; then
  echo "judge: FAIL  scripts or scripts/tests must not be a symlink." >&2
  exit 1
fi

if [ "$mode" = bats-junit ] && [ -z "$bats_junit_dir" ]; then
  echo "judge: FAIL  bats-junit mode requires bats-junit-dir." >&2
  exit 1
fi

if [ -z "$base_sha" ] || [[ "$base_sha" =~ ^0+$ ]]; then
  if [ "$event_name" = push ]; then
    if [ "$mode" = bats-junit ]; then
      exec python3 -I "$here/check-test-ledger.py" \
        --head-shell-tests-dir "scripts/tests" --bats-junit-dir "$bats_junit_dir" \
        --exceptions "$here/policy/test-exceptions.json" --pr "$pr_number"
    fi
    echo "judge: PASS  pr-guards skipped (initial push with no base commit)."
    exit 0
  fi
  echo "judge: FAIL  missing base SHA for $event_name event." >&2
  exit 1
fi

if [[ "$base_sha" == -* ]] || ! git rev-parse --verify "${base_sha}^{commit}" > /dev/null 2>&1; then
  echo "judge: FAIL  base commit $base_sha is not available in checkout history." >&2
  exit 1
fi
effective_base=$("$here/resolve-base.sh" "$event_name" "$base_sha" "$pr_head_sha")

if [ "$mode" = all ] || [ "$mode" = static ]; then
  if [ "$event_name" = pull_request ]; then
    python3 -I "$here/check-mixed-pr.py" --base "$effective_base" --head HEAD
    python3 -I "$here/check-epic-completeness.py" --base "$effective_base" --head HEAD
  elif [ "$mode" = static ]; then
    echo "judge: PASS  pr-guards static checks skipped ($event_name event)."
  fi
fi

if [ "$mode" = static ]; then
  exit 0
fi

tmp=$(mktemp -d)
base_wt="$tmp/base"
cleanup() {
  git worktree remove --force "$base_wt" > /dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
git worktree add --detach --quiet "$base_wt" "$effective_base"

if [ -L "$base_wt/scripts" ] || [ -L "$base_wt/scripts/tests" ]; then
  echo "judge: FAIL  base scripts or scripts/tests must not be a symlink." >&2
  exit 1
fi

if [ "$mode" = bats-junit ]; then
  python3 -I "$here/check-test-ledger.py" \
    --base-shell-tests-dir "$base_wt/scripts/tests" --head-shell-tests-dir "scripts/tests" \
    --bats-junit-dir "$bats_junit_dir" --exceptions "$here/policy/test-exceptions.json" \
    --pr "$pr_number" --base-sha "$effective_base"
  exit 0
fi

cargo nextest list --workspace --all-targets --locked --message-format json > "$tmp/head-nextest.json"
cargo test --workspace --doc --locked -- --list > "$tmp/head-doctests.txt"
cargo test --workspace --doc --locked -- --list --ignored > "$tmp/head-ignored-doctests.txt"
(
  cd "$base_wt"
  cargo fetch --locked > /dev/null
  cargo nextest list --workspace --all-targets --locked --message-format json > "$tmp/base-nextest.json"
  cargo test --workspace --doc --locked -- --list > "$tmp/base-doctests.txt"
  cargo test --workspace --doc --locked -- --list --ignored > "$tmp/base-ignored-doctests.txt"
)

extra_args=()
if [ -n "$bats_junit_dir" ]; then
  extra_args+=(--bats-junit-dir "$bats_junit_dir")
fi
python3 -I "$here/check-test-ledger.py" \
  --base-nextest "$tmp/base-nextest.json" --head-nextest "$tmp/head-nextest.json" \
  --base-doctests "$tmp/base-doctests.txt" --head-doctests "$tmp/head-doctests.txt" \
  --base-ignored-doctests "$tmp/base-ignored-doctests.txt" --head-ignored-doctests "$tmp/head-ignored-doctests.txt" \
  --base-shell-tests-dir "$base_wt/scripts/tests" --head-shell-tests-dir "scripts/tests" \
  --exceptions "$here/policy/test-exceptions.json" --pr "$pr_number" --base-sha "$effective_base" \
  ${extra_args[@]+"${extra_args[@]}"}
