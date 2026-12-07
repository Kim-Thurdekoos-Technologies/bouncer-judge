#!/usr/bin/env bash
# Tests actions/judge/check-mixed-pr.py on disposable git repositories.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
checker="$repo_root/actions/pr-guards/check-mixed-pr.py"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

make_repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/crates/bouncer-core/src" "$dir/issues/demo" "$dir/issues/_templates" "$dir/docs" "$dir/scripts"
  git -C "$dir" init -q -b main
  git -C "$dir" config user.name "Test"
  git -C "$dir" config user.email "test@example.com"
  git -C "$dir" config commit.gpgsign false
  printf 'fn main() {}\n' > "$dir/crates/bouncer-core/src/lib.rs"
  printf '# Plan\n' > "$dir/PLAN.md"
  printf '# Epic\n' > "$dir/issues/demo/epic.md"
  printf '# Slice\n' > "$dir/issues/demo/01-one.md"
  printf '# Template\n' > "$dir/issues/_templates/slice.md"
  printf '# Doc\n' > "$dir/docs/note.md"
  printf '#!/usr/bin/env bash\n' > "$dir/scripts/tool.sh"
  printf '[workspace]\n' > "$dir/Cargo.toml"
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

# 1. Planning-only PR (+ docs) passes.
d=$(make_repo planning-only)
base=$(git -C "$d" rev-parse HEAD)
printf 'updated\n' >> "$d/issues/demo/01-one.md"
printf 'adr\n' >> "$d/docs/note.md"
git -C "$d" commit -qam "plan"
run_case "planning + docs passes" 0 "planning-only" "$d" "$base"

# 2. Product-only PR (+ docs) passes.
d=$(make_repo prod-only)
base=$(git -C "$d" rev-parse HEAD)
printf '// code\n' >> "$d/crates/bouncer-core/src/lib.rs"
printf 'doc\n' >> "$d/docs/note.md"
git -C "$d" commit -qam "prod"
run_case "product + docs passes" 0 "product" "$d" "$base"

# 3. Docs-only PR passes.
d=$(make_repo docs-only)
base=$(git -C "$d" rev-parse HEAD)
printf 'doc\n' >> "$d/docs/note.md"
git -C "$d" commit -qam "docs"
run_case "docs-only passes" 0 "docs-only" "$d" "$base"

# 3b. Coherent governance PR (docs + AGENTS.md + scripts) passes.
d=$(make_repo gov-only)
base=$(git -C "$d" rev-parse HEAD)
printf 'doc\n' >> "$d/docs/note.md"
printf 'echo ok\n' >> "$d/scripts/tool.sh"
printf '# Rules\n' > "$d/AGENTS.md"
git -C "$d" add AGENTS.md
git -C "$d" commit -qam "governance"
run_case "governance + docs passes" 0 "governance" "$d" "$base"

# 3c. Mixed product + governance/scripts fails.
d=$(make_repo mixed-prod-gov)
base=$(git -C "$d" rev-parse HEAD)
printf '// code\n' >> "$d/crates/bouncer-core/src/lib.rs"
printf 'echo ok\n' >> "$d/scripts/tool.sh"
git -C "$d" commit -qam "mixed-prod-gov"
run_case "mixed crates + scripts fails" 1 "judge: FAIL" "$d" "$base"

# 4. Mixed issues/ + crates/ fails.
d=$(make_repo mixed-crate)
base=$(git -C "$d" rev-parse HEAD)
printf 'weaken\n' >> "$d/issues/demo/01-one.md"
printf '// code\n' >> "$d/crates/bouncer-core/src/lib.rs"
git -C "$d" commit -qam "mixed"
run_case "mixed issues + crates fails" 1 "judge: FAIL" "$d" "$base"

# 5. Mixed PLAN.md + scripts/ fails.
d=$(make_repo mixed-plan)
base=$(git -C "$d" rev-parse HEAD)
printf 'change\n' >> "$d/PLAN.md"
printf 'echo hi\n' >> "$d/scripts/tool.sh"
git -C "$d" commit -qam "mixed-plan"
run_case "mixed PLAN.md + scripts fails" 1 "judge: FAIL" "$d" "$base"

# 6. Mixed issues/ slice + issues/_templates/ fails (templates are implementation).
d=$(make_repo mixed-template)
base=$(git -C "$d" rev-parse HEAD)
printf 'change\n' >> "$d/issues/demo/epic.md"
printf 'change\n' >> "$d/issues/_templates/slice.md"
git -C "$d" commit -qam "mixed-template"
run_case "mixed issues + templates fails" 1 "judge: FAIL" "$d" "$base"

# 7. Mixed issues/ + Cargo.toml fails.
d=$(make_repo mixed-cargo)
base=$(git -C "$d" rev-parse HEAD)
printf 'change\n' >> "$d/issues/demo/01-one.md"
printf '# dep\n' >> "$d/Cargo.toml"
git -C "$d" commit -qam "mixed-cargo"
run_case "mixed issues + Cargo.toml fails" 1 "judge: FAIL" "$d" "$base"

echo "mixed-pr tests: PASS (9/9)"
