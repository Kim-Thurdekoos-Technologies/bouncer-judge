#!/usr/bin/env bash
# Tests actions/judge/compare.sh against disposable copies of actions/judge/files/.
# Covers: clean pass, changed file, missing file, extra .cargo/ file, extra .config/ file.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
compare="$repo_root/actions/judge/compare.sh"
files_src="$repo_root/actions/judge/files"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

run_case() {
  local name=$1 want_code=$2 want_text=$3 dir=$4
  local out code
  set +e
  out=$(cd "$dir" && "$compare" 2>&1)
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

make_copy() {
  local dir="$tmp/$1"
  mkdir -p "$dir"
  cp -R "$files_src/." "$dir/"
  printf '%s\n' "$dir"
}

# 1. Clean copy passes.
d=$(make_copy clean)
run_case "clean copy passes" 0 "judge: PASS" "$d"

# 2. Modified protected file fails with DIFFERENT.
d=$(make_copy modified)
printf '\n# tamper\n' >> "$d/_typos.toml"
run_case "modified file fails" 1 "judge: DIFFERENT  _typos.toml" "$d"

# 3. Missing protected file fails with MISSING.
d=$(make_copy missing)
rm "$d/deny.toml"
run_case "missing file fails" 1 "judge: MISSING    deny.toml" "$d"

# 4. Extra file under .cargo/ fails with UNKNOWN.
d=$(make_copy extra-cargo)
printf '# extra\n' > "$d/.cargo/extra.toml"
run_case "extra .cargo file fails" 1 "judge: UNKNOWN    .cargo/extra.toml" "$d"

# 5. Extra file under .config/ fails with UNKNOWN.
d=$(make_copy extra-config)
printf '# extra\n' > "$d/.config/extra.toml"
run_case "extra .config file fails" 1 "judge: UNKNOWN    .config/extra.toml" "$d"

echo "compare tests: PASS"
