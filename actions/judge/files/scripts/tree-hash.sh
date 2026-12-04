#!/usr/bin/env bash
# Prints the git tree hash of the working directory as it is right now: committed files, changes
# that are not committed, and new files that are not ignored. Two directories with the same
# hash hold the same work, so a check result can be filed under it and trusted later.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
tmp=$(mktemp)
trap 'rm -f "$tmp" "$tmp.lock"' EXIT
index=$(git rev-parse --git-path index)
# The copy keeps the time of the index (-p). Git reads the content of a file that is as new as
# its index, and trusts the size and the time of an older one. Beside a copy with a new time
# every file looks older, and an edit of the same size in the same second would be missed.
if [ -f "$index" ]; then cp -p "$index" "$tmp"; else rm -f "$tmp"; fi
GIT_INDEX_FILE="$tmp" git add -A
GIT_INDEX_FILE="$tmp" git write-tree
