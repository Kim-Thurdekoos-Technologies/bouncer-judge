#!/usr/bin/env bash
# Offline tests for actions/judge/files/scripts/ci.sh Bats execution, JUnit output, and .sh fallback (#42).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
ci_src="$repo_root/actions/judge/files/scripts/ci.sh"
checker="$repo_root/actions/pr-guards/check-test-ledger.py"
exceptions="$repo_root/actions/pr-guards/policy/test-exceptions.json"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Stub cargo and typos so ci.sh runs offline in milliseconds.
mkdir -p "$tmp/bin"
cat > "$tmp/bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ -z "${BOUNCER_BATS_JUNIT_DIR:-}" ] || exit 9
exit 0
EOF
printf '#!/usr/bin/env bash\nexit 0\n' > "$tmp/bin/typos"
chmod +x "$tmp/bin/cargo" "$tmp/bin/typos"

make_repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/scripts/tests"
  git init -q -b main "$dir"
  git -C "$dir" config user.name Test
  git -C "$dir" config user.email test@example.com
  git -C "$dir" config commit.gpgsign false
  printf '.bouncer-dev/\n' > "$dir/.gitignore"
  cp "$ci_src" "$dir/scripts/ci.sh"
  cp "$repo_root/actions/judge/files/scripts/tree-hash.sh" "$dir/scripts/tree-hash.sh"
  printf '#!/usr/bin/env bash\nexit 0\n' > "$dir/scripts/issue-check.sh"
  chmod +x "$dir/scripts/ci.sh" "$dir/scripts/tree-hash.sh" "$dir/scripts/issue-check.sh"
  printf '%s\n' "$dir"
}

# 1. Bats mode: guards-*.bats + 6 named suites, unsets BOUNCER_BATS_JUNIT_DIR inside bats, verifies JUnit.
repo=$(make_repo bats-mode)
for s in guards-a guards-b agent stack tree-hash issue-check issue-sync project-board-sync; do
  cat > "$repo/scripts/tests/$s.bats" <<EOF
#!/usr/bin/env bats
@test "$s passes and unsets junit env" {
  [ -z "\${BOUNCER_BATS_JUNIT_DIR:-}" ]
}
EOF
done
git -C "$repo" add . && git -C "$repo" commit -q -m init

jdir="$tmp/junit-bats"
mkdir -p "$jdir"
(cd "$repo" && PATH="$tmp/bin:$PATH" BOUNCER_BATS_JUNIT_DIR="$jdir" scripts/ci.sh --force) > "$tmp/bats.out"
for s in guards-a guards-b agent stack tree-hash issue-check issue-sync project-board-sync; do
  [ -f "$jdir/$s/report.xml" ] || { echo "FAIL: missing $jdir/$s/report.xml" >&2; exit 1; }
done
python3 "$checker" --head-shell-tests-dir "$repo/scripts/tests" --bats-junit-dir "$jdir" \
  --exceptions "$exceptions" | grep -qF "bats_junit_passed=8"
echo "  ok  ci.sh runs guards-*.bats + named .bats suites with unset BOUNCER_BATS_JUNIT_DIR and valid JUnit"

# 2. Default junit_dir falls back to $work/junit when BOUNCER_BATS_JUNIT_DIR is unset.
(cd "$repo" && env -u BOUNCER_BATS_JUNIT_DIR PATH="$tmp/bin:$PATH" scripts/ci.sh --force) > /dev/null
tree=$(cd "$repo" && scripts/tree-hash.sh)
[ -f "$repo/.bouncer-dev/ci/$tree/junit/project-board-sync/report.xml" ] \
  || { echo "FAIL: default junit_dir did not write report.xml" >&2; exit 1; }
echo "  ok  ci.sh defaults junit_dir to work/junit when BOUNCER_BATS_JUNIT_DIR is unset"

# 3. Failing guards-a.bats still runs guards-b.bats and returns non-zero.
printf '#!/usr/bin/env bats\n@test "guards-a fails" { false; }\n' > "$repo/scripts/tests/guards-a.bats"
jdir_fail="$tmp/junit-fail"
mkdir -p "$jdir_fail"
set +e
(cd "$repo" && PATH="$tmp/bin:$PATH" BOUNCER_BATS_JUNIT_DIR="$jdir_fail" scripts/ci.sh --force) > /dev/null
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 on failing guards-a.bats, got $rc" >&2; exit 1; }
[ -f "$jdir_fail/guards-b/report.xml" ] || { echo "FAIL: guards-b.bats did not run after guards-a.bats failed" >&2; exit 1; }
echo "  ok  ci.sh runs all guards-*.bats sub-suites and returns non-zero when one fails"

# 4. Transition fallback to legacy .sh suites (and fail closed on missing suite).
repo_sh=$(make_repo sh-fallback)
for s in guards agent stack tree-hash issue-check issue-sync project-board-sync; do
  cat > "$repo_sh/scripts/tests/$s.sh" <<EOF
#!/usr/bin/env bash
[ -z "\${BOUNCER_BATS_JUNIT_DIR:-}" ] || exit 9
echo "ran $s"
EOF
  chmod +x "$repo_sh/scripts/tests/$s.sh"
done
git -C "$repo_sh" add . && git -C "$repo_sh" commit -q -m init

jdir_sh="$tmp/junit-sh"
mkdir -p "$jdir_sh"
(cd "$repo_sh" && PATH="$tmp/bin:$PATH" BOUNCER_BATS_JUNIT_DIR="$jdir_sh" scripts/ci.sh --force) > /dev/null
python3 "$checker" --head-shell-tests-dir "$repo_sh/scripts/tests" --bats-junit-dir "$jdir_sh" \
  --exceptions "$exceptions" | grep -qF "bats_junit_passed=0"
echo "  ok  ci.sh falls back cleanly to legacy .sh suites during transition"

rm "$repo_sh/scripts/tests/project-board-sync.sh"
set +e
(cd "$repo_sh" && PATH="$tmp/bin:$PATH" scripts/ci.sh --force) > /dev/null
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 on missing suite, got $rc" >&2; exit 1; }
tree_miss=$(cd "$repo_sh" && scripts/tree-hash.sh)
grep -qF "ci: missing test suite for project-board-sync" "$repo_sh/.bouncer-dev/ci/$tree_miss/project-board-sync.log"
echo "  ok  ci.sh fails closed when neither .bats nor .sh exists for a suite"

# 5. Coexistence bypass rejected: adding guards-bypass.bats alongside guards.sh fails closed.
printf '#!/usr/bin/env bats\n@test "ok" { true; }\n' > "$repo_sh/scripts/tests/guards-bypass.bats"
set +e
(cd "$repo_sh" && PATH="$tmp/bin:$PATH" BOUNCER_BATS_JUNIT_DIR="$jdir_sh" scripts/ci.sh --force) > /dev/null
rc=$?
set -e
[ "$rc" -eq 1 ] || { echo "FAIL: expected exit 1 on guards.sh + guards-bypass.bats coexistence, got $rc" >&2; exit 1; }
tree_mix=$(cd "$repo_sh" && scripts/tree-hash.sh)
grep -qF "ci: ambiguous guards suites" "$repo_sh/.bouncer-dev/ci/$tree_mix/guards.log"
echo "  ok  ci.sh fails closed when guards-*.bats coexists with guards.sh"

echo "ci-bats tests: PASS (6/6)"
