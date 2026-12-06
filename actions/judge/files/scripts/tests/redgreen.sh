#!/usr/bin/env bash
# Tests scripts/redgreen.sh in a repository made for the purpose (scripts/tests/lib.sh). A
# stand-in for cargo is put first on PATH. It answers `cargo metadata` with a target folder.
# For `cargo nextest run` it writes the JUnit report and ends with the exit code that the test
# chose with cargo_will, and it writes down how it was called. What it prints is always the
# summary of a run in which one test passed and one failed, so a tool that read the printed
# text would decide wrongly here. No real cargo runs.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

export CARGO_FAKE="$tmp/cargo"
mkdir -p "$tmp/bin" "$CARGO_FAKE/target/nextest/ci"
cat > "$tmp/bin/cargo" << 'EOF'
#!/usr/bin/env bash
{ printf 'cargo'; printf ' [%s]' "$@"; echo; } >> "$CARGO_FAKE/log"
if [ "$1" = metadata ]; then
  echo "{\"packages\":[],\"target_directory\":\"$CARGO_FAKE/target\",\"version\":1}"
  exit
fi
read -r code tests failures errors < "$CARGO_FAKE/will"
[ -z "$tests" ] || cat > "$CARGO_FAKE/target/nextest/ci/junit.xml" << XML
<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="nextest-run" tests="$tests" failures="$failures" errors="$errors" time="0.01">
    <testsuite name="crate" tests="$tests" disabled="0" errors="$errors" failures="$failures">
    </testsuite>
</testsuites>
XML
echo "     Summary [   0.01s] 2 tests run: 1 passed, 1 failed, 0 skipped" >&2
exit "$code"
EOF
chmod +x "$tmp/bin/cargo"
export PATH="$tmp/bin:$PATH"

# cargo_will EXIT_CODE [TESTS FAILURES ERRORS]: how each later run ends. Without the three
# counts the run writes no report.
cargo_will() { echo "$*" > "$CARGO_FAKE/will"; }
rg() { scripts/redgreen.sh "$@"; }
sha() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1; }
asked="cargo [nextest] [run] [--workspace] [--locked] [--profile] [ci] [-E]"
t=$(printf '\t')

mkdir tests src
echo 'assert_eq!(add(1, 1), 2);' > tests/adds.rs
echo wrong > src/lib.rs
git add -A
git commit -q -m "first"

echo "red, when it must refuse"
check 64 "no word is wrong usage" rg
check 64 "red without the file is wrong usage" rg red adds
check 0 "help is printed" rg help
says "not a lock"
cargo_will 0 1 0 0
check 1 "refused when the test passes already, whatever the printed summary says" rg red adds tests/adds.rs
says "passes already"
cargo_will 4
check 1 "refused when no test of that name ran" rg red adds tests/adds.rs
says "no test named"
cargo_will 0 0 0 0
check 1 "refused when the run ends with 0 and the report holds no test" rg red adds tests/adds.rs
says "no test named"
cargo_will 100 2 1 0
check 1 "refused when more than one test matched" rg red adds tests/adds.rs
says "2 tests"
cargo_will 101
check 1 "refused when the build failed before any test ran" rg red adds tests/adds.rs
says "A compile error is not a red"
cargo_will 100 1 1 0
cargo nextest run 2> /dev/null
cargo_will 100
check 1 "refused when the run wrote no report, though an older report shows one failure" rg red adds tests/adds.rs
says "report"
cargo_will 100 1 0 1
check 1 "refused when the report counts an error and not a failure" rg red adds tests/adds.rs
says 'errors "1"'
cargo_will 94
check 1 "refused on an exit code that it does not know" rg red adds tests/adds.rs
says "exit code 94"
cargo_will 100 1 1 0
check 1 "refused when the file is not there" rg red adds tests/none.rs
check 1 "refused for a file outside the repository" rg red adds "$tmp/bin/cargo"
check 1 "refused for a name with a line break in it" rg red "a
b" tests/adds.rs
check 0 "none of these left a record" test -z "$(ls .bouncer-dev/redgreen 2> /dev/null)"

echo "red"
tree=$(scripts/tree-hash.sh)
check 0 "a red is recorded when exactly one test ran and it failed" rg red adds tests/adds.rs
says "RED adds"
check 0 "cargo was asked for that one test, with the words that ci.sh uses" \
  grep -qxF -- "$asked [test(=adds)]" "$CARGO_FAKE/log"
check 0 "the record holds the time, the tree hash, the file's SHA-256, its path and the name" grep -qE \
  "^red$t[0-9-]{10}T[0-9:]{8}Z$t$tree$t$(sha tests/adds.rs)${t}tests/adds.rs${t}adds\$" .bouncer-dev/redgreen/*
check 0 "list shows it as red only" test "$(rg list)" = "red only        adds"

echo "green, when it must refuse"
cargo_will 0 1 0 0
check 1 "refused when there is no red on record for the name" rg green other
says "no red on record"
check 1 "refused when the tree is as it was at red" rg green adds
says "Nothing was changed"
old=$(sha tests/adds.rs)
echo 'assert!(true);' > tests/adds.rs
check 1 "refused when the test file changed after the red" rg green adds
says "was $old at red and is $(sha tests/adds.rs) now"
git checkout -q tests/adds.rs
echo right > src/lib.rs
cargo_will 100 1 1 0
check 1 "refused when the test still fails" rg green adds
says "still fails"
cargo_will 4
check 1 "refused when no test ran" rg green adds
says "no test named"
cargo_will 101
check 1 "refused when the build failed" rg green adds
check 0 "none of these added a green" test "$(rg list)" = "red only        adds"

echo "green"
cargo_will 0 1 0 0
check 0 "a green is added when the file is the same, the tree changed and the test passes" rg green adds
says "GREEN adds"
check 0 "the record holds the red and then the green" \
  test "$(cut -f 1 .bouncer-dev/redgreen/* | tr '\n' ' ')" = "red green "
check 0 "list shows it as red then green" test "$(rg list)" = "red then green  adds"

echo "a second test, with a name that is special to the shell and to the filter"
odd="it's \$(touch pwned); \"q\" * \\ ) , <&|>"
cargo_will 100 1 1 0
check 0 "a red is recorded, and the path is taken from where the caller stands" \
  sh -c 'cd src && ../scripts/redgreen.sh red "$1" lib.rs' sh "$odd"
check 0 "the path is kept from the top of the repository" \
  grep -qF -- "${t}src/lib.rs${t}$odd" .bouncer-dev/redgreen/*
check 0 "the name reached cargo as one word, with each backslash, closing bracket and comma escaped" \
  grep -qxF -- "$asked [test(=it's \$(touch pwned\\); \"q\" * \\\\ \\) \\, <&|>)]" "$CARGO_FAKE/log"
check 0 "nothing in the name was run" test ! -e pwned -a ! -e src/pwned
echo other > tests/other.rs
cargo_will 0 1 0 0
check 0 "a green is added for it" rg green "$odd"
check 0 "the first record is still there, and list shows both" test "$(rg list | sort)" = "red then green  adds
red then green  $odd"

echo "red, a second time for the same test"
check 1 "refused when the test passes" rg red adds tests/adds.rs
check 0 "and the record is as it was" test "$(rg list | grep -c '^red then green ')" = 2
cargo_will 100 1 1 0
check 0 "a new red is recorded after the green" rg red adds tests/adds.rs
check 0 "list shows the test as red only again" test "$(rg list | sort | head -n 1)" = "red only        adds"
cargo_will 0 1 0 0
check 1 "a green is held against the newest red" rg green adds
says "Nothing was changed"

finish redgreen
