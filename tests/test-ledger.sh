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

# --- Shell / Bats AST ledger & JUnit verification tests (#42) ---
run_shell_case() {
  local name=$1 want_code=$2 want_text=$3 out code
  shift 3
  set +e; out=$(python3 "$checker" "$@" 2>&1); code=$?; set -e
  if [ "$code" != "$want_code" ] || ! printf '%s\n' "$out" | grep -qF -- "$want_text"; then
    echo "FAIL [$name]: code=$code (want $want_code), want '$want_text'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ok  $name"
}

init_shell_case() {
  local dir="$tmp/$1"
  mkdir -p "$dir/base" "$dir/head" "$dir/junit"
  printf '{"schema_version":1,"exceptions":[]}\n' > "$dir/exceptions.json"
  printf '%s\n' "$dir"
}

run_bats_junit() {
  mkdir -p "$1"
  bats --formatter tap --report-formatter junit --output "$1" "$2" > /dev/null || true
}

# 10. .sh comment-out / deletion rejected.
d=$(init_shell_case sh-delete)
printf '#!/usr/bin/env bash\ncheck 0 "keeps active" true\ncheck 1 "catches deleted" false\ntest_fn_a() { true; }\n' > "$d/base/agent.sh"
printf '#!/usr/bin/env bash\ncheck 0 "keeps active" true\n# check 1 "catches deleted" false\ntest_fn_a() { true; }\n' > "$d/head/agent.sh"
run_shell_case ".sh commented-out test fails" 1 "DELETED  shell::agent::catches deleted" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json" --pr 42 --base-sha aaaa

# 11. Removing 0-test .sh helpers (and moving to helpers/) allowed.
d=$(init_shell_case sh-helper-remove)
printf '#!/usr/bin/env bash\ncheck() { "$@"; }\n' > "$d/base/lib.sh"
cat > "$d/base/guard-helpers.sh" <<'EOF'
#!/usr/bin/env bash
agy_decision() { check "$1" "$2" true; }
EOF
printf '#!/usr/bin/env bash\nbash scripts/tests/guards-config.sh\n' > "$d/base/guards.sh"
printf '#!/usr/bin/env bash\nagy_decision 0 "denies main edit" true\n' > "$d/base/guards-config.sh"
mkdir -p "$d/head/helpers" && cp "$d/base/lib.sh" "$d/head/helpers/lib.sh"
printf '#!/usr/bin/env bats\n@test "denies main edit" { true; }\n' > "$d/head/guards-config.bats"
run_shell_case "0-test .sh helpers removed + subdir ignored passes" 0 "judge: PASS" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json" --pr 42 --base-sha aaaa

# 12. .sh -> .bats migration with escaped $var / $(...) and duplicate (2)/(3) numbering + JUnit passes.
d=$(init_shell_case sh-to-bats-migrate)
cat > "$d/base/stack.sh" <<'EOF'
#!/usr/bin/env bash
for bad_jobs in 0 -1; do check 1 "refused when BOUNCER_AGENT_JOBS is $bad_jobs" true; done
check 1 "no close for: $(printf '%q' "${line:0:80}")" true
run_case "nothing was pushed" 0; run_case "nothing was pushed" 0; run_case "nothing was pushed" 0
EOF
cat > "$d/head/stack.bats" <<'EOF'
#!/usr/bin/env bats
@test "refused when BOUNCER_AGENT_JOBS is \$bad_jobs" { true; }
@test "no close for: \$(printf '%q' \"\${line:0:80}\")" { true; }
@test "nothing was pushed" { true; }
@test "nothing was pushed (2)" { true; }
@test "nothing was pushed (3)" { true; }
EOF
run_bats_junit "$d/junit/stack" "$d/head/stack.bats"
run_shell_case ".sh -> .bats migration + escaped vars + duplicate (2)/(3) + JUnit passes" 0 "bats_junit_passed=5" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" \
  --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json" --pr 42 --base-sha aaaa

# 13. .bats deletion, .bats -> .sh downgrade, and ambiguous coexistence rejected.
d=$(init_shell_case bats-delete-downgrade)
printf '#!/usr/bin/env bats\n@test "keeps" { true; }\n@test "deleted" { true; }\n' > "$d/base/agent.bats"
printf '#!/usr/bin/env bats\n@test "keeps" { true; }\n' > "$d/head/agent.bats"
run_shell_case ".bats test deletion fails" 1 "DELETED  shell::agent::deleted" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"
printf '#!/usr/bin/env bash\ncheck 0 "keeps" true\ncheck 0 "deleted" true\n' > "$d/head/agent.sh"
run_shell_case "coexisting .sh and .bats fails" 1 "AMBIGUOUS  agent.sh and agent.bats" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"
rm "$d/head/agent.bats"
run_shell_case ".bats -> .sh downgrade fails" 1 "DOWNGRADED  shell::agent" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"

# 14. .bats static skip (@test and setup_file), dynamic $var, duplicate, and 0-test rejected.
d=$(init_shell_case bats-static)
cat > "$d/head/bad.bats" <<'EOF'
#!/usr/bin/env bats
@test "uses dynamic $HOME" { true; }
@test 'single $HOME' { true; }
@test "dup" { true; }
@test "dup" { true; }
@test "static skip" { skip "later"; }
EOF
printf '#!/usr/bin/env bats\nsetup_file() { skip "nope"; }\n@test "from setup" { true; }\n' > "$d/head/sf.bats"
printf '#!/usr/bin/env bats\n# empty\n' > "$d/head/empty.bats"
for pair in \
  "dynamic \$var|DYNAMIC  bad.bats" "duplicate @test|DUPLICATE  shell::bad::dup" \
  "static skip|SKIPPED  shell::bad::static skip" "setup_file skip|SKIPPED  shell::sf::from setup" \
  "0 @test|EMPTY_BATS  empty.bats"; do
  run_shell_case ".bats ${pair%%|*} fails" 1 "${pair#*|}" \
    --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"
done

# 15. JUnit: missing case, empty dir, runtime skip + scoped exemptions, failure/error, no-.bats transition.
d=$(init_shell_case junit-cases)
printf '#!/usr/bin/env bats\n@test "c1" { true; }\n@test "c2" { true; }\n' > "$d/head/s.bats"
printf '<testsuites><testsuite name="s.bats" tests="1" failures="0" errors="0" skipped="0"><testcase classname="s.bats" name="c1" /></testsuite></testsuites>\n' > "$d/junit/p.xml"
run_shell_case "JUnit missing case fails" 1 "NOT_EXECUTED  shell::s::c2" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"
rm -f "$d/junit/p.xml"
run_shell_case "JUnit empty dir fails" 1 "no JUnit XML files found" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"

d=$(init_shell_case junit-rskip)
printf '#!/usr/bin/env bats\n@test "rskip" { eval "sk""ip x"; }\n' > "$d/head/r.bats"
run_bats_junit "$d/junit/r" "$d/head/r.bats"
run_shell_case "JUnit runtime <skipped> fails" 1 "JUNIT_SKIPPED  shell::r::rskip" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json" --pr 42 --base-sha aaaa
printf '{"schema_version":1,"exceptions":[{"test_id":"shell::r::rskip","action":"skip","pr":42,"base_sha":"aaaa","reason":"ok","approved_by":"Mia"}]}\n' > "$d/exceptions.json"
run_shell_case "scoped skip exemption passes on match" 0 "judge: PASS" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json" --pr 42 --base-sha aaaa
run_shell_case "scoped skip exemption fails on base_sha mismatch" 1 "JUNIT_SKIPPED  shell::r::rskip" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json" --pr 42 --base-sha bbbb

d=$(init_shell_case junit-fe)
printf '#!/usr/bin/env bats\n@test "f" { false; }\n@test "e" { true; }\n' > "$d/head/fe.bats"
run_bats_junit "$d/junit/fe" "$d/head/fe.bats"
run_shell_case "JUnit catches <failure>" 1 "JUNIT_FAILURE  shell::fe::f" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"
printf '<testsuites><testsuite name="fe.bats" tests="2" failures="0" errors="1" skipped="0"><testcase classname="fe.bats" name="f" /><testcase classname="fe.bats" name="e"><error message="boom" /></testcase></testsuite></testsuites>\n' > "$d/junit/fe/report.xml"
run_shell_case "JUnit catches <error>" 1 "JUNIT_ERROR  shell::fe::e" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"

d=$(init_shell_case junit-no-bats)
printf '#!/usr/bin/env bash\ncheck 0 "legacy" true\n' > "$d/base/l.sh"
cp "$d/base/l.sh" "$d/head/l.sh"
run_shell_case "JUnit passes with no .bats files" 0 "bats_junit_passed=0" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"

# 16. Symlinks and broken syntax fail closed.
d=$(init_shell_case symlinks-syntax)
printf '#!/usr/bin/env bats\n@test "real" { true; }\n' > "$d/real.bats"
ln -s "$d/real.bats" "$d/head/link.bats"
run_shell_case "symlinked .bats rejected" 1 "symlink not allowed" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"
rm "$d/head/link.bats" && cp "$d/real.bats" "$d/head/real.bats"
printf '<testsuites><testsuite name="real.bats" tests="1" failures="0" errors="0" skipped="0"><testcase classname="real.bats" name="real" /></testsuite></testsuites>\n' > "$d/r.xml"
ln -s "$d/r.xml" "$d/junit/link.xml"
run_shell_case "symlinked JUnit XML rejected" 1 "symlink file not allowed" \
  --head-shell-tests-dir "$d/head" --bats-junit-dir "$d/junit" --exceptions "$d/exceptions.json"
rm "$d/head/real.bats" && printf '#!/usr/bin/env bash\nif [ 1 = 1 ]; then\n' > "$d/head/bad.sh"
run_shell_case "broken .sh syntax fails closed" 1 "shfmt -ln bash failed" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"
rm "$d/head/bad.sh" && printf '#!/usr/bin/env bats\n@test "unclosed" {\n' > "$d/head/bad.bats"
run_shell_case "broken .bats syntax fails closed" 1 "shfmt -ln bats failed" \
  --base-shell-tests-dir "$d/base" --head-shell-tests-dir "$d/head" --exceptions "$d/exceptions.json"

# 17. actions/pr-guards/run.sh bats-junit mode end-to-end on a git repo (never invokes Cargo/rustup).
d="$tmp/run-sh-e2e"
trap_bin="$d/trap-bin"
mkdir -p "$d/repo/scripts/tests" "$d/junit" "$trap_bin"
for tool in cargo rustup; do
  printf '#!/usr/bin/env bash\necho "TRAP_EXECUTED: %s" >&2\nexit 99\n' "$tool" > "$trap_bin/$tool"
  chmod +x "$trap_bin/$tool"
done
git init -q -b main "$d/repo"
git -C "$d/repo" config user.name Test && git -C "$d/repo" config user.email t@e && git -C "$d/repo" config commit.gpgsign false
printf '#!/usr/bin/env bash\ncheck 0 "e2e case" true\n' > "$d/repo/scripts/tests/demo.sh"
git -C "$d/repo" add . && git -C "$d/repo" commit -q -m base
base_rev=$(git -C "$d/repo" rev-parse HEAD)
git -C "$d/repo" rm -q scripts/tests/demo.sh && mkdir -p "$d/repo/scripts/tests"
printf '#!/usr/bin/env bats\n@test "e2e case" { true; }\n' > "$d/repo/scripts/tests/demo.bats"
git -C "$d/repo" add . && git -C "$d/repo" commit -q -m migrate
head_rev=$(git -C "$d/repo" rev-parse HEAD)
run_bats_junit "$d/junit/demo" "$d/repo/scripts/tests/demo.bats"

run_guards_e2e() {
  local name=$1 dir=$2 want_code=$3 want_text=$4 event=$5 base=$6 pr_num=$7 pr_head=$8 junit_dir=$9
  local out code
  set +e
  out=$(cd "$dir" && PATH="$trap_bin:$PATH" \
    JUDGE_EVENT_NAME="$event" JUDGE_REPOSITORY=o/r JUDGE_BASE_SHA="$base" \
    JUDGE_PR_NUMBER="$pr_num" JUDGE_PR_HEAD_SHA="$pr_head" \
    JUDGE_PR_GUARDS_MODE=bats-junit JUDGE_BATS_JUNIT_DIR="$junit_dir" \
    bash "$repo_root/actions/pr-guards/run.sh" 2>&1)
  code=$?
  set -e
  if [ "$code" != "$want_code" ] || ! grep -qF -- "$want_text" <<< "$out"; then
    echo "FAIL [$name]: code=$code (want $want_code), want '$want_text'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if grep -qF "TRAP_EXECUTED" <<< "$out"; then
    echo "FAIL [$name]: bats-junit mode executed forbidden toolchain command" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ok  $name"
}

run_guards_e2e "pr-guards/run.sh mode=bats-junit passes end-to-end without cargo" \
  "$d/repo" 0 "judge: PASS" pull_request "$base_rev" 42 "$head_rev" "$d/junit"

# 18. bats-junit mode on initial push, empty bats-junit-dir, and symlinked scripts/tests.
run_guards_e2e "bats-junit mode on initial push still checks JUnit" \
  "$d/repo" 0 "bats_junit_passed=1" push "0000000000000000000000000000000000000000" "" "" "$d/junit"
run_guards_e2e "bats-junit mode fails closed on empty bats-junit-dir" \
  "$d/repo" 1 "bats-junit mode requires bats-junit-dir" pull_request "$base_rev" 42 "$head_rev" ""

cp -R "$d/repo" "$d/sym-repo"
rm -rf "$d/sym-repo/scripts/tests"
mkdir -p "$d/sym-target"
ln -s "$d/sym-target" "$d/sym-repo/scripts/tests"
run_guards_e2e "bats-junit mode fails closed on symlinked scripts/tests" \
  "$d/sym-repo" 1 "must not be a symlink" pull_request "$base_rev" 42 "$head_rev" "$d/junit"

echo "test-ledger tests: PASS"
