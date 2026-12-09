#!/usr/bin/env bash
# Tests actions/pr-guards/check-epic-completeness.py (new epics must include at least one slice).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
checker="$repo_root/actions/pr-guards/check-epic-completeness.py"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

make_repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/issues/existing" "$dir/docs"
  git -C "$dir" init -q -b main
  git -C "$dir" config user.name "Test"
  git -C "$dir" config user.email "test@example.com"
  git -C "$dir" config commit.gpgsign false
  printf '# Existing\n' > "$dir/issues/existing/epic.md"
  printf '# One\n' > "$dir/issues/existing/01-one.md"
  printf '# Doc\n' > "$dir/docs/note.md"
  git -C "$dir" add .
  git -C "$dir" commit -q -m "base"
  printf '%s\n' "$dir"
}

run_case() {
  local name=$1 want_code=$2 want_text=$3 dir=$4 base=$5
  local out code
  set +e
  out=$(cd "$dir" && python3 "$checker" --base "$base" --head HEAD 2>&1)
  code=$?
  set -e
  if [ "$code" != "$want_code" ]; then
    echo "FAIL [$name]: expected exit $want_code, got $code" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if ! printf '%s\n' "$out" | grep -qF -- "$want_text"; then
    echo "FAIL [$name]: expected output containing '$want_text'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ok  $name"
}

# 1. Ordinary PR with no epic changes passes.
d=$(make_repo ordinary)
base=$(git -C "$d" rev-parse HEAD)
printf 'more\n' >> "$d/docs/note.md"
git -C "$d" commit -qam "docs"
run_case "ordinary PR without epic changes passes" 0 "no epic changes" "$d" "$base"

# 2. Brand-new epic with at least one slice passes via owner-review gate.
d=$(make_repo new-with-slices)
base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/beta"
printf '# Beta\n' > "$d/issues/beta/epic.md"
printf '# S1\n' > "$d/issues/beta/01-one.md"
git -C "$d" add issues/beta
git -C "$d" commit -qm "add beta"
run_case "new epic with slices passes via owner-review gate" 0 "owner-review gate" "$d" "$base"

# 3. Brand-new epic with zero slices fails.
d=$(make_repo new-empty)
base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/empty-epic"
printf '# Empty\n' > "$d/issues/empty-epic/epic.md"
git -C "$d" add issues/empty-epic
git -C "$d" commit -qm "add empty epic"
run_case "new epic with zero slices fails" 1 "new epic has no slice files" "$d" "$base"

# 4. Updating/repairing an existing epic passes.
d=$(make_repo repair-existing)
base=$(git -C "$d" rev-parse HEAD)
printf '# Two\n' > "$d/issues/existing/02-two.md"
git -C "$d" add issues/existing/02-two.md
git -C "$d" commit -qm "add slice to existing"
run_case "updating existing epic passes" 0 "existing epic updated/repaired" "$d" "$base"

# 5. Removing an epic passes (retirement validated separately by slice-verdict).
d=$(make_repo remove-epic)
base=$(git -C "$d" rev-parse HEAD)
git -C "$d" rm -rq issues/existing
git -C "$d" commit -qm "retire existing"
run_case "removing an epic passes epic-completeness" 0 "removed" "$d" "$base"

echo "epic-completeness tests: PASS (5/5)"
