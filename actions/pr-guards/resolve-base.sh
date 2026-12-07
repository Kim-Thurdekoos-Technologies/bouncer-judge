#!/usr/bin/env bash
# Resolves the effective base commit SHA for PR guards.
# On pull_request events GitHub checks out refs/pull/<N>/merge whose first parent (HEAD^1) is the
# exact target branch commit merged with the PR head (HEAD^2), while github.event.pull_request.base.sha
# can lag behind main on reopened or non-strict PRs. When HEAD^2 matches pr_head_sha and base_sha
# is an ancestor of HEAD^1, print HEAD^1; otherwise print base_sha unchanged.
set -euo pipefail

event_name=${1:-}
base_sha=${2:-}
pr_head_sha=${3:-}

if [ "$event_name" = pull_request ] && [ -n "$base_sha" ] && [ -n "$pr_head_sha" ]; then
  head_p1=$(git rev-parse --verify 'HEAD^1^{commit}' 2> /dev/null || true)
  head_p2=$(git rev-parse --verify 'HEAD^2^{commit}' 2> /dev/null || true)
  if [ -n "$head_p1" ] && [ "$head_p2" = "$pr_head_sha" ] \
    && ! git rev-parse --verify 'HEAD^3^{commit}' > /dev/null 2>&1 \
    && git merge-base --is-ancestor "$base_sha" "$head_p1"; then
    printf '%s\n' "$head_p1"
    exit 0
  fi
fi

printf '%s\n' "$base_sha"
