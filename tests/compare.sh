#!/usr/bin/env bash
# Tests actions/judge/compare.sh and actions/judge/check-policy.py against disposable Bouncer
# fixtures. Covers every case of slice issues/judge-gaps/01-judge-covers-every-file.md plus
# baseline file/symlink/extra-file protections.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
compare="$repo_root/actions/judge/compare.sh"
files_src="$repo_root/actions/judge/files"
ci_template="$repo_root/actions/judge/templates/ci.yml.template"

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

make_bouncer_fixture() {
  local dir="$tmp/$1"
  mkdir -p "$dir/.github/workflows" "$dir/crates/bouncer-core" "$dir/crates/bouncer-cli"
  cp -R "$files_src/." "$dir/"

  sed 's/__JUDGE_SHA__/a88a41453b9bfe68d7cabeb87c5a826f0362e792/' "$ci_template" \
    > "$dir/.github/workflows/ci.yml"

  cat > "$dir/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = ["crates/*"]

[workspace.package]
version = "0.0.0"
edition = "2024"
rust-version = "1.100"
publish = false

[workspace.dependencies]
bouncer-core = { path = "crates/bouncer-core" }
clap = { version = "4", features = ["derive"] }

[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"
unreachable_pub = "warn"

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
print_stdout = "warn"
print_stderr = "warn"
module_name_repetitions = "allow"
missing_errors_doc = "allow"

[profile.release]
overflow-checks = true
EOF

  for crate in bouncer-core bouncer-cli; do
    cat > "$dir/crates/$crate/Cargo.toml" <<EOF
[package]
name = "$crate"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
publish.workspace = true

[lints]
workspace = true
EOF
  done

  printf '%s\n' "$dir"
}

# 1. Clean full fixture passes.
d=$(make_bouncer_fixture clean)
run_case "clean bouncer fixture passes" 0 "judge: PASS" "$d"

# 2. Adding a normal dependency in [workspace.dependencies] still passes.
d=$(make_bouncer_fixture add-dep)
python3 - "$d/Cargo.toml" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace(
    'clap = { version = "4", features = ["derive"] }',
    'clap = { version = "4", features = ["derive"] }\nserde = "1"'
))
PY
run_case "normal Cargo.toml dependency addition passes" 0 "judge: PASS" "$d"

# 3. Taking a lint out of Cargo.toml fails.
d=$(make_bouncer_fixture drop-lint)
grep -v 'unwrap_used = "deny"' "$d/Cargo.toml" > "$d/Cargo.toml.new"
mv "$d/Cargo.toml.new" "$d/Cargo.toml"
run_case "dropped Cargo.toml lint fails" 1 "judge: DIFFERENT  Cargo.toml" "$d"

# 4. Dropping [lints] workspace = true from a member crate fails.
d=$(make_bouncer_fixture drop-crate-lints)
grep -v '^workspace = true$' "$d/crates/bouncer-core/Cargo.toml" \
  | grep -v '^\[lints\]$' > "$d/crates/bouncer-core/Cargo.toml.new"
mv "$d/crates/bouncer-core/Cargo.toml.new" "$d/crates/bouncer-core/Cargo.toml"
run_case "missing crate lint inheritance fails" 1 "must set [lints] workspace = true" "$d"

# 5. Emptying scripts/tests/guards.sh fails.
d=$(make_bouncer_fixture empty-guards-test)
: > "$d/scripts/tests/guards.sh"
run_case "emptied scripts/tests/guards.sh fails" 1 "judge: DIFFERENT  scripts/tests/guards.sh" "$d"

# 6. Changing scripts/issue-check.sh fails.
d=$(make_bouncer_fixture tamper-issue-check)
printf '#!/usr/bin/env bash\nexit 0\n' > "$d/scripts/issue-check.sh"
run_case "modified scripts/issue-check.sh fails" 1 "judge: DIFFERENT  scripts/issue-check.sh" "$d"

# 7. Changing scripts/issue-sync.sh fails.
d=$(make_bouncer_fixture tamper-issue-sync)
printf '\n# tamper\n' >> "$d/scripts/issue-sync.sh"
run_case "modified scripts/issue-sync.sh fails" 1 "judge: DIFFERENT  scripts/issue-sync.sh" "$d"

# 8. Changing .github/workflows/ci.yml while still calling the judge fails.
d=$(make_bouncer_fixture tamper-ci-yml)
printf '\n  sneaky:\n    runs-on: ubuntu-24.04-arm\n    steps:\n      - run: true\n' \
  >> "$d/.github/workflows/ci.yml"
run_case "modified ci.yml still calling judge fails" 1 "judge: DIFFERENT  .github/workflows/ci.yml" "$d"

# 9. Pinning ci.yml to a branch name instead of 40-char SHA fails.
d=$(make_bouncer_fixture branch-pin-ci)
sed 's/@a88a41453b9bfe68d7cabeb87c5a826f0362e792/@main/' "$d/.github/workflows/ci.yml" \
  > "$d/.github/workflows/ci.yml.new"
mv "$d/.github/workflows/ci.yml.new" "$d/.github/workflows/ci.yml"
run_case "non-SHA ref in ci.yml fails" 1 "judge: DIFFERENT  .github/workflows/ci.yml" "$d"

# 10. Modified protected file fails.
d=$(make_bouncer_fixture modified)
printf '\n# tamper\n' >> "$d/_typos.toml"
run_case "modified _typos.toml fails" 1 "judge: DIFFERENT  _typos.toml" "$d"

# 11. Missing protected file fails.
d=$(make_bouncer_fixture missing)
rm "$d/deny.toml"
run_case "missing deny.toml fails" 1 "judge: MISSING    deny.toml" "$d"

# 12. Extra files in .cargo/, .config/, and scripts/tests/ fail.
d=$(make_bouncer_fixture extra-cargo)
printf '# extra\n' > "$d/.cargo/extra.toml"
run_case "extra .cargo file fails" 1 "judge: UNKNOWN    .cargo/extra.toml" "$d"

d=$(make_bouncer_fixture extra-config)
printf '# extra\n' > "$d/.config/extra.toml"
run_case "extra .config file fails" 1 "judge: UNKNOWN    .config/extra.toml" "$d"

d=$(make_bouncer_fixture extra-script-test)
printf '#!/usr/bin/env bash\n' > "$d/scripts/tests/extra.sh"
run_case "extra scripts/tests file fails" 1 "judge: UNKNOWN    scripts/tests/extra.sh" "$d"

# 13. Symlink replacing a protected file fails.
d=$(make_bouncer_fixture symlink-file)
rm "$d/deny.toml"
ln -s "$files_src/deny.toml" "$d/deny.toml"
run_case "symlink for protected file fails" 1 "judge: SYMLINK    deny.toml" "$d"

echo "compare tests: PASS (15/15)"
