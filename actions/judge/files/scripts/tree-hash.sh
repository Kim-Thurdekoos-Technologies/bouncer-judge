#!/usr/bin/env bash
# Prints the git tree hash of the working directory as it is right now: committed files, changes
# that are not committed, and new files that are not ignored. Two directories with the same
# hash hold the same work, so a check result can be filed under it and trusted later.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tmp=$(mktemp)
trap 'rm -f "$tmp" "$tmp.lock"' EXIT
index=$(git rev-parse --git-path index)
if [ -f "$index" ]; then cp "$index" "$tmp"; else rm -f "$tmp"; fi
GIT_INDEX_FILE="$tmp" git add -A
GIT_INDEX_FILE="$tmp" git write-tree
