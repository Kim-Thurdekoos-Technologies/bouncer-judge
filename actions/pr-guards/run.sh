#!/usr/bin/env bash
# Runs judge PR guards against the candidate checkout:
# 1. Mixed planning/implementation PR check (on pull_request events).
# 2. Base-vs-head deleted/ignored Rust test and doctest ledger check (#37).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
event_name=${JUDGE_EVENT_NAME:-}
repository=${JUDGE_REPOSITORY:-}
base_sha=${JUDGE_BASE_SHA:-}
pr_number=${JUDGE_PR_NUMBER:-}
pr_head_sha=${JUDGE_PR_HEAD_SHA:-}

if [ -z "$base_sha" ] || [[ "$base_sha" =~ ^0+$ ]]; then
  if [ "$event_name" = pull_request ] || [ "$event_name" = merge_group ]; then
    echo "judge: FAIL  missing base SHA for $event_name event." >&2
    exit 1
  fi
  echo "judge: PASS  pr-guards skipped (initial push with no base commit)."
  exit 0
fi

if ! git rev-parse --verify "${base_sha}^{commit}" > /dev/null 2>&1; then
  echo "judge: FAIL  base commit $base_sha is not available in checkout history." >&2
  exit 1
fi

effective_base=$("$here/resolve-base.sh" "$event_name" "$base_sha" "$pr_head_sha")

if [ "$event_name" = pull_request ]; then
  python3 "$here/check-mixed-pr.py" --base "$effective_base" --head HEAD
  python3 "$here/check-epic-completeness.py" \
    --base "$effective_base" \
    --head HEAD \
    --repository "$repository" \
    --pr "$pr_number" \
    --policy "$here/policy/epic-plans.json"
fi

tmp=$(mktemp -d)
base_wt="$tmp/base"
cleanup() {
  git worktree remove --force "$base_wt" > /dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cargo nextest list --workspace --all-targets --locked --message-format json > "$tmp/head-nextest.json"
cargo test --workspace --doc --locked -- --list > "$tmp/head-doctests.txt"
cargo test --workspace --doc --locked -- --list --ignored > "$tmp/head-ignored-doctests.txt"

git worktree add --detach --quiet "$base_wt" "$effective_base"
(
  cd "$base_wt"
  cargo fetch --locked > /dev/null
  cargo nextest list --workspace --all-targets --locked --message-format json > "$tmp/base-nextest.json"
  cargo test --workspace --doc --locked -- --list > "$tmp/base-doctests.txt"
  cargo test --workspace --doc --locked -- --list --ignored > "$tmp/base-ignored-doctests.txt"
)

python3 "$here/check-test-ledger.py" \
  --base-nextest "$tmp/base-nextest.json" \
  --head-nextest "$tmp/head-nextest.json" \
  --base-doctests "$tmp/base-doctests.txt" \
  --head-doctests "$tmp/head-doctests.txt" \
  --base-ignored-doctests "$tmp/base-ignored-doctests.txt" \
  --head-ignored-doctests "$tmp/head-ignored-doctests.txt" \
  --exceptions "$here/policy/test-exceptions.json" \
  --pr "$pr_number" \
  --base-sha "$effective_base"
