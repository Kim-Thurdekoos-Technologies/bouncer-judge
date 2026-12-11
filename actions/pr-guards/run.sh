#!/usr/bin/env bash
# Runs judge PR guards against the candidate checkout:
# - mode=all (default): mixed-PR, epic-completeness, Rust/doctest/shell/Bats test ledger (#37, #42).
# - mode=bats-junit: post-CI Bats JUnit XML verification without executing PR code (#42).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
event_name=${JUDGE_EVENT_NAME:-}
base_sha=${JUDGE_BASE_SHA:-}
pr_number=${JUDGE_PR_NUMBER:-}
pr_head_sha=${JUDGE_PR_HEAD_SHA:-}
mode=${JUDGE_MODE:-all}
bats_junit_dir=${JUDGE_BATS_JUNIT_DIR:-}

case "$mode" in
  all|bats-junit) ;;
  *) echo "judge: FAIL  unsupported pr-guards mode: $mode" >&2; exit 1 ;;
esac
if [ -L scripts ] || [ -L scripts/tests ]; then
  echo "judge: FAIL  scripts or scripts/tests must not be a symlink." >&2; exit 1
fi
if [ "$mode" = bats-junit ] && [ -z "$bats_junit_dir" ]; then
  echo "judge: FAIL  bats-junit mode requires bats-junit-dir." >&2; exit 1
fi

if [ -z "$base_sha" ] || [[ "$base_sha" =~ ^0+$ ]]; then
  if [ "$event_name" = pull_request ] || [ "$event_name" = merge_group ]; then
    echo "judge: FAIL  missing base SHA for $event_name event." >&2; exit 1
  fi
  if [ "$mode" = bats-junit ]; then
    exec python3 "$here/check-test-ledger.py" \
      --head-shell-tests-dir "scripts/tests" --bats-junit-dir "$bats_junit_dir" \
      --exceptions "$here/policy/test-exceptions.json" --pr "$pr_number"
  fi
  echo "judge: PASS  pr-guards skipped (initial push with no base commit)."
  exit 0
fi

if ! git rev-parse --verify "${base_sha}^{commit}" > /dev/null 2>&1; then
  echo "judge: FAIL  base commit $base_sha is not available in checkout history." >&2; exit 1
fi
effective_base=$("$here/resolve-base.sh" "$event_name" "$base_sha" "$pr_head_sha")

tmp=$(mktemp -d)
base_wt="$tmp/base"
cleanup() {
  git worktree remove --force "$base_wt" > /dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
git worktree add --detach --quiet "$base_wt" "$effective_base"

if [ "$mode" = bats-junit ]; then
  python3 "$here/check-test-ledger.py" \
    --base-shell-tests-dir "$base_wt/scripts/tests" --head-shell-tests-dir "scripts/tests" \
    --bats-junit-dir "$bats_junit_dir" --exceptions "$here/policy/test-exceptions.json" \
    --pr "$pr_number" --base-sha "$effective_base"
  exit 0
fi

if [ "$event_name" = pull_request ]; then
  python3 "$here/check-mixed-pr.py" --base "$effective_base" --head HEAD
  python3 "$here/check-epic-completeness.py" --base "$effective_base" --head HEAD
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
[ -n "$bats_junit_dir" ] && extra_args+=(--bats-junit-dir "$bats_junit_dir")
python3 "$here/check-test-ledger.py" \
  --base-nextest "$tmp/base-nextest.json" --head-nextest "$tmp/head-nextest.json" \
  --base-doctests "$tmp/base-doctests.txt" --head-doctests "$tmp/head-doctests.txt" \
  --base-ignored-doctests "$tmp/base-ignored-doctests.txt" --head-ignored-doctests "$tmp/head-ignored-doctests.txt" \
  --base-shell-tests-dir "$base_wt/scripts/tests" --head-shell-tests-dir "scripts/tests" \
  --exceptions "$here/policy/test-exceptions.json" --pr "$pr_number" --base-sha "$effective_base" \
  "${extra_args[@]}"
