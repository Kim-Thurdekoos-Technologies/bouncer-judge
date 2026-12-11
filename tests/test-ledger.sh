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

# --- Shell test ledger cases (#42) ---

run_shell_case() {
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
    --base-shell-tests-dir "$dir/base-shell" \
    --head-shell-tests-dir "$dir/head-shell" \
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

init_shell_case() {
  local dir
  dir=$(init_case "$1")
  mkdir -p "$dir/base-shell" "$dir/head-shell"
  cat > "$dir/base-shell/lib.sh" << 'EOF'
failed=0
check() {
  local want=$1 what=$2 got
  shift 2
  "$@" > /dev/null 2>&1
  got=$?
  if [ "$got" = "$want" ]; then echo "  ok  $what"; else failed=1; echo "  FAIL  $what"; fi
}
finish() { exit "$failed"; }
EOF
  cat > "$dir/base-shell/guard-helpers.sh" << 'EOF'
agy_decision() {
  local want=$1 what=$2
  if [ "$want" = "allow" ]; then echo "  ok  $what"; else failed=1; echo "  FAIL  $what"; fi
}
EOF
  cat > "$dir/base-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
set -uo pipefail
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/guard-helpers.sh"
check 0 "commit allowed on branch" scripts/guard.sh commit
check 1 "push blocked on main" scripts/guard.sh push
agy_decision allow "worktree edit allowed"
finish guards
EOF
  cat > "$dir/base-shell/unit.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
test_alpha() {
  test -f Cargo.toml
}
test_alpha
EOF
  cp "$dir/base-shell/"*.sh "$dir/head-shell/"
  printf '%s\n' "$dir"
}

# 10. Unchanged shell tests pass and exclude pure helper libraries (lib.sh, guard-helpers.sh).
d=$(init_shell_case shell-clean)
rm "$d/head-shell/guard-helpers.sh"
run_shell_case "unchanged shell tests pass (pure helper lib excluded)" 0 "shell_base=4, shell_head=4, shell_added=0" "$d" "42" "aaaa"

# 11. Static extraction never executes PR shell code (insert new test before finish).
d=$(init_shell_case shell-no-exec)
sed "s|^finish guards|touch \"$d/pwned\"\ncheck 0 \"harmless name\" scripts/guard.sh commit\nfinish guards|" "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "adding shell test passes without executing PR shell code" 0 "shell_added=1" "$d" "42" "aaaa"
if [ -e "$d/pwned" ]; then
  echo "FAIL [shell-no-exec]: PR shell code was executed!" >&2
  exit 1
fi

# 12. Deleting a shell test file fails.
d=$(init_shell_case shell-delete-file)
rm "$d/head-shell/guards.sh"
run_shell_case "deleting shell test file fails" 1 "DELETED  shell::scripts/tests/guards.sh" "$d" "42" "aaaa"

# 13. Deleting an existing shell check test case fails.
d=$(init_shell_case shell-delete-case)
grep -v 'push blocked on main' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "deleting shell check case fails" 1 "DELETED  shell::scripts/tests/guards.sh::push blocked on main" "$d" "42" "aaaa"

# 14. Deleting a named test_* function fails.
d=$(init_shell_case shell-delete-func)
printf '#!/usr/bin/env bash\nset -euo pipefail\n' > "$d/head-shell/unit.sh"
run_shell_case "deleting shell test_* function fails" 1 "DELETED  shell::scripts/tests/unit.sh::test_alpha" "$d" "42" "aaaa"

# 15. Commenting out an existing shell test case fails.
d=$(init_shell_case shell-comment-out)
sed 's/^check 1 "push blocked on main"/# check 1 "push blocked on main"/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "commenting out shell test fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::push blocked on main (commented out)" "$d" "42" "aaaa"

# 16. Short-circuiting with `false &&` fails.
d=$(init_shell_case shell-short-circuit-and)
sed 's/^check 1 "push blocked on main"/false \&\& check 1 "push blocked on main"/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "short-circuiting shell test with false && fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::push blocked on main (short-circuited)" "$d" "42" "aaaa"

# 17. Wrapping an existing shell test in `if false; then ... fi` fails.
d=$(init_shell_case shell-if-false)
sed 's/^check 1 "push blocked on main".*/if false; then check 1 "push blocked on main" scripts\/guard.sh push; fi/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "wrapping shell test in if false fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::push blocked on main (unreachable branch)" "$d" "42" "aaaa"

# 18. Early `exit 0` before existing tests fails.
d=$(init_shell_case shell-early-exit)
sed 's/^check 0 "commit allowed on branch"/exit 0\ncheck 0 "commit allowed on branch"/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "early exit 0 before shell tests fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::commit allowed on branch (unreachable after exit)" "$d" "42" "aaaa"

# 19. Replacing check assertion command with no-op `true` fails.
d=$(init_shell_case shell-noop-cmd)
sed 's/^check 0 "commit allowed on branch".*/check 0 "commit allowed on branch" true/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "replacing check command with no-op true fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::commit allowed on branch (no-op command)" "$d" "42" "aaaa"

# 20. Wrapping check in a subshell `( check ... )` fails.
d=$(init_shell_case shell-subshell)
sed 's/^check 0 "commit allowed on branch".*/( check 0 "commit allowed on branch" scripts\/guard.sh commit )/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "wrapping check in subshell fails" 1 "SKIPPED  shell::scripts/tests/guards.sh::commit allowed on branch (subshell or pipeline hides failure)" "$d" "42" "aaaa"

# 21. Short-circuiting `test_*` function body with `return 0` fails.
d=$(init_shell_case shell-func-return0)
cat > "$d/head-shell/unit.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
test_alpha() {
  return 0
  test -f Cargo.toml
}
test_alpha
EOF
run_shell_case "short-circuiting test_* body with return 0 fails" 1 "SKIPPED  shell::scripts/tests/unit.sh::test_alpha (short-circuited body)" "$d" "42" "aaaa"

# 22. Neutralizing `check()` helper inside lib.sh fails.
d=$(init_shell_case shell-neutralize-helper)
cat > "$d/head-shell/lib.sh" << 'EOF'
check() { return 0; }
finish() { exit "$failed"; }
EOF
run_shell_case "neutralizing check() in lib.sh fails" 1 "SKIPPED  shell::scripts/tests/lib.sh::check (short-circuited test helper)" "$d" "42" "aaaa"

# 23. Helper library that defines a test case is NOT excluded when its test is deleted.
d=$(init_shell_case shell-helper-with-test)
printf 'check 0 "lib self check" test -n "x"\n' >> "$d/base-shell/lib.sh"
run_shell_case "helper lib defining a test case enforces ledger" 1 "DELETED  shell::scripts/tests/lib.sh::lib self check" "$d" "42" "aaaa"

# 24. Scoped exemption passes for deleted shell test case on matching PR + base_sha.
d=$(init_shell_case shell-exempt-delete)
grep -v 'push blocked on main' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
printf '{"schema_version":1,"exceptions":[{"test_id":"shell::scripts/tests/guards.sh::push blocked on main","action":"delete","pr":42,"base_sha":"aaaa","reason":"replaced","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_shell_case "scoped delete exemption passes for shell test" 0 "judge: PASS" "$d" "42" "aaaa"

# 25. Scoped skip exemption passes for bypassed shell test on matching PR, fails on wrong PR.
d=$(init_shell_case shell-exempt-skip)
sed 's/^check 1 "push blocked on main"/false \&\& check 1 "push blocked on main"/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
printf '{"schema_version":1,"exceptions":[{"test_id":"shell::scripts/tests/guards.sh::push blocked on main","action":"skip","pr":42,"base_sha":"aaaa","reason":"temp","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_shell_case "scoped skip exemption passes on matching PR" 0 "judge: PASS" "$d" "42" "aaaa"
run_shell_case "scoped skip exemption fails on different PR" 1 "SKIPPED  shell::scripts/tests/guards.sh::push blocked on main" "$d" "99" "aaaa"

# 26. Scoped file-deletion exemption passes for removed shell test file.
d=$(init_shell_case shell-exempt-file)
rm "$d/head-shell/guards.sh"
printf '{"schema_version":1,"exceptions":[{"test_id":"shell::scripts/tests/guards.sh","action":"delete","pr":42,"base_sha":"aaaa","reason":"retired","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_shell_case "scoped file-delete exemption passes" 0 "judge: PASS" "$d" "42" "aaaa"

# 27. Symlink inside scripts/tests/ fails closed.
d=$(init_shell_case shell-symlink)
ln -s "$d/base-shell/guards.sh" "$d/head-shell/evil.sh"
run_shell_case "symlink in shell tests dir fails closed" 1 "symlink not allowed" "$d" "42" "aaaa"

# 28. Round 1 regressions: legitimate `fail=$((fail+1))` helper & `if` condition `test_*` pass.
d=$(init_shell_case shell-legit-variants)
cat > "$d/head-shell/extra.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
fail=0
check() {
  local want=$1 what=$2 got
  shift 2
  "$@" > /dev/null 2>&1
  got=$?
  if [ "$got" = "$want" ]; then echo "ok $what"; else fail=$((fail + 1)); echo "FAIL $what"; fi
}
check 0 "custom counter check passes" test -f Cargo.toml
test_if_cond() {
  if ! grep -q foo bar; then
    return 1
  fi
}
test_if_cond
EOF
run_shell_case "legitimate fail-counter helper and if-cond test_* pass" 0 "shell_added=2" "$d" "42" "aaaa"

# 29. Round 1 security regressions: wrapper exit, exec, trap, brace desync, dynamic loop, redef, suppression.
d=$(init_shell_case shell-sec-wrappers)
printf 'builtin exit 0\n' | cat - "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "builtin exit 0 bypass fails" 1 "unreachable after exit" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-trap)
printf "trap 'exit 0' EXIT\n" | cat - "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "trap exit 0 EXIT bypass fails" 1 "short-circuited test helper" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-helper-trick)
cat > "$d/head-shell/lib.sh" << 'EOF'
check() { echo failed=1; }
finish() { exit "$failed"; }
EOF
run_shell_case "echo failed=1 helper neutralization fails" 1 "short-circuited test helper" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-brace-desync)
cat > "$d/head-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
unused() { if false; then { :; }; fi; check 0 "commit allowed on branch" scripts/guard.sh commit; check 1 "push blocked on main" scripts/guard.sh push; agy_decision allow "worktree edit allowed"; }
finish guards
EOF
run_shell_case "brace desync hiding tests in uncalled function fails" 1 "inside uncalled function" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-dyn-loop)
cat > "$d/head-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
set -uo pipefail
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/guard-helpers.sh"
check 0 "commit allowed on branch" scripts/guard.sh commit
for x in ${UNSET:-}; do check 1 "push blocked on main" scripts/guard.sh push; done
agy_decision allow "worktree edit allowed"
finish guards
EOF
run_shell_case "dynamic zero-iter for loop bypass fails" 1 "conditionally gated" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-redef-suppress)
cat > "$d/head-shell/unit.sh" << 'EOF'
#!/usr/bin/env bash
test_alpha() { return 0; }
test_alpha
test_alpha() { test -f Cargo.toml; }
EOF
run_shell_case "redefining test_* after no-op call fails" 1 "short-circuited body" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-or-true)
sed 's/^test_alpha$/test_alpha || true/' "$d/base-shell/unit.sh" > "$d/head-shell/unit.sh"
run_shell_case "suppressing test_* failure with || true fails" 1 "failure suppressed" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-subshell-runner)
sed 's/^agy_decision allow "worktree edit allowed"$/( agy_decision allow "worktree edit allowed" )/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "wrapping non-check runner in subshell fails" 1 "subshell or pipeline hides failure" "$d" "42" "aaaa"

# 30. Round 2 security regressions: comment declare -F, implicit/empty-array for, while brace desync, export/00/arith resets, subshell fn body.
d=$(init_shell_case shell-sec-comment-dyn)
cat > "$d/head-shell/unit.sh" << 'EOF'
#!/usr/bin/env bash
# declare -F
test_alpha() {
  test -f Cargo.toml
}
EOF
run_shell_case "commented declare -F cannot bypass uncalled test_*" 1 "not called" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-for-argv)
cat > "$d/head-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
set -uo pipefail
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/guard-helpers.sh"
check 0 "commit allowed on branch" scripts/guard.sh commit
for x in "$@"; do check 1 "push blocked on main" scripts/guard.sh push; done
agy_decision allow "worktree edit allowed"
finish guards
EOF
run_shell_case "for x in argv zero-iter loop bypass fails" 1 "conditionally gated" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-while-brace)
cat > "$d/head-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
unused() {
  while { false; }; do :; done
  check 0 "commit allowed on branch" scripts/guard.sh commit
  check 1 "push blocked on main" scripts/guard.sh push
  agy_decision allow "worktree edit allowed"
}
finish guards
EOF
run_shell_case "while brace desync hiding tests in uncalled function fails" 1 "inside uncalled function" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-export-reset)
sed 's/^finish guards$/export failed=0\nfinish guards/' "$d/base-shell/guards.sh" > "$d/head-shell/guards.sh"
run_shell_case "export failed=0 post-test reset fails" 1 "short-circuited test helper" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-zero00-helper)
cat > "$d/head-shell/lib.sh" << 'EOF'
check() { if [ "$1" = 0 ]; then echo ok; else failed=00; fi; }
finish() { exit "$failed"; }
EOF
run_shell_case "failed=00 helper neutralization fails" 1 "short-circuited test helper" "$d" "42" "aaaa"

d=$(init_shell_case shell-sec-subshell-fn)
cat > "$d/head-shell/guards.sh" << 'EOF'
#!/usr/bin/env bash
set -uo pipefail
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/guard-helpers.sh"
run_sub() (
  check 0 "commit allowed on branch" scripts/guard.sh commit
  check 1 "push blocked on main" scripts/guard.sh push
  agy_decision allow "worktree edit allowed"
)
run_sub
finish guards
EOF
run_shell_case "subshell-bodied function hiding check failure fails" 1 "subshell or pipeline hides failure" "$d" "42" "aaaa"

echo "test-ledger tests: PASS (43/43)"
