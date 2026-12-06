#!/usr/bin/env bash
# Tests actions/pr-guards/check-test-ledger.py across deleted, ignored, exempted, and doctest cases.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
checker="$repo_root/actions/pr-guards/check-test-ledger.py"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

write_nextest() {
  local file=$1 body=$2
  printf '{"rust-suites": %s}\n' "$body" > "$file"
}

run_case() {
  local name=$1 want_code=$2 want_text=$3 dir=$4 pr=$5 base_sha=$6
  local out code
  set +e
  out=$(python3 "$checker" \
    --base-nextest "$dir/base-nextest.json" \
    --head-nextest "$dir/head-nextest.json" \
    --base-doctests "$dir/base-doc.txt" \
    --head-doctests "$dir/head-doc.txt" \
    --base-ignored-doctests "$dir/base-ign-doc.txt" \
    --head-ignored-doctests "$dir/head-ign-doc.txt" \
    --exceptions "$dir/exceptions.json" \
    --pr "$pr" \
    --base-sha "$base_sha" 2>&1)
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

init_case() {
  local dir="$tmp/$1"
  mkdir -p "$dir"
  write_nextest "$dir/base-nextest.json" \
    '{"bouncer-core":{"testcases":{"t_one":{"ignored":false},"t_two":{"ignored":false}}}}'
  write_nextest "$dir/head-nextest.json" \
    '{"bouncer-core":{"testcases":{"t_one":{"ignored":false},"t_two":{"ignored":false}}}}'
  printf 'crates/bouncer-core/src/lib.rs - version (line 10): test\n' > "$dir/base-doc.txt"
  printf 'crates/bouncer-core/src/lib.rs - version (line 14): test\n' > "$dir/head-doc.txt"
  : > "$dir/base-ign-doc.txt"
  : > "$dir/head-ign-doc.txt"
  printf '{"schema_version":1,"exceptions":[]}\n' > "$dir/exceptions.json"
  printf '%s\n' "$dir"
}

# 1. Identical tests (even with shifted doctest line number) pass.
d=$(init_case clean)
run_case "unchanged tests + shifted doctest line passes" 0 "judge: PASS" "$d" "42" "aaaa"

# 2. Adding a new active test passes.
d=$(init_case add-test)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false},"t_two":{"ignored":false},"t_three":{"ignored":false}}}}'
run_case "adding new active test passes" 0 "added=1" "$d" "42" "aaaa"

# 3. Deleting an existing test fails.
d=$(init_case delete-test)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false}}}}'
run_case "deleting existing test fails" 1 "DELETED  bouncer-core::t_two" "$d" "42" "aaaa"

# 4. Marking an existing test #[ignore] fails.
d=$(init_case ignore-existing)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false},"t_two":{"ignored":true}}}}'
run_case "ignoring existing test fails" 1 "IGNORED  bouncer-core::t_two" "$d" "42" "aaaa"

# 5. Adding a brand-new test marked #[ignore] fails.
d=$(init_case ignore-new)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false},"t_two":{"ignored":false},"t_new":{"ignored":true}}}}'
run_case "adding new ignored test fails" 1 "IGNORED  bouncer-core::t_new" "$d" "42" "aaaa"

# 6. Exempted deletion passes on the matching PR.
d=$(init_case exempt-ok)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false}}}}'
printf '{"schema_version":1,"exceptions":[{"test_id":"bouncer-core::t_two","action":"delete","pr":42,"reason":"replaced","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_case "exempted deletion passes on matching PR" 0 "judge: PASS" "$d" "42" "aaaa"

# 7. Exempted deletion is rejected on a different PR.
d=$(init_case exempt-wrong-pr)
write_nextest "$d/head-nextest.json" \
  '{"bouncer-core":{"testcases":{"t_one":{"ignored":false}}}}'
printf '{"schema_version":1,"exceptions":[{"test_id":"bouncer-core::t_two","action":"delete","pr":42,"reason":"replaced","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_case "exemption fails on different PR" 1 "DELETED  bouncer-core::t_two" "$d" "99" "aaaa"

# 8. Deleting a doctest fails.
d=$(init_case delete-doctest)
: > "$d/head-doc.txt"
run_case "deleting doctest fails" 1 "DELETED  doctest::" "$d" "42" "aaaa"

# 9. Newly ignored doctest fails.
d=$(init_case ignore-doctest)
printf 'crates/bouncer-core/src/lib.rs - version (line 14): test\n' > "$d/head-ign-doc.txt"
run_case "newly ignored doctest fails" 1 "IGNORED  doctest::" "$d" "42" "aaaa"

echo "test-ledger tests: PASS (9/9)"
