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

passed=0

run_case() {
  local name=$1 want_code=$2 want_text=$3 dir=$4 cmp_bin=${5:-$compare}
  local out code
  set +e
  out=$(cd "$dir" && "$cmp_bin" 2>&1)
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
  passed=$((passed + 1))
  echo "  ok  $name"
}

make_bouncer_fixture() {
  local dir="$tmp/$1"
  local src="${2:-$files_src}"
  mkdir -p "$dir/.github/workflows" "$dir/crates/bouncer-core" "$dir/crates/bouncer-cli"
  cp -R "$src/." "$dir/"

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

[profile.dev]
debug = "line-tables-only"

[profile.dev.package."*"]
debug = false

[profile.release]
overflow-checks = true
lto = "thin"
codegen-units = 1
strip = "debuginfo"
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

# 5. Editing unlocked helper scripts and script tests passes (governed by owner review + mixed-PR).
d=$(make_bouncer_fixture unlocked-helpers)
mkdir -p "$d/scripts/tests"
printf '#!/usr/bin/env bash\necho ok\n' > "$d/scripts/tests/guards.sh"
printf '#!/usr/bin/env bash\necho ok\n' > "$d/scripts/tests/extra.sh"
printf '#!/usr/bin/env bash\necho ok\n' > "$d/scripts/issue-sync.sh"
printf '#!/usr/bin/env bash\necho ok\n' > "$d/scripts/project-board-sync.sh"
run_case "unlocked helper scripts and script tests pass" 0 "judge: PASS" "$d"

# 6. Changing scripts/issue-check.sh still fails.
d=$(make_bouncer_fixture tamper-issue-check)
printf '#!/usr/bin/env bash\nexit 0\n' > "$d/scripts/issue-check.sh"
run_case "modified scripts/issue-check.sh fails" 1 "judge: DIFFERENT  scripts/issue-check.sh" "$d"

# 7. Changing scripts/ci.sh still fails.
d=$(make_bouncer_fixture tamper-ci-sh)
printf '\n# tamper\n' >> "$d/scripts/ci.sh"
run_case "modified scripts/ci.sh fails" 1 "judge: DIFFERENT  scripts/ci.sh" "$d"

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

# 12. Extra files in .cargo/ and .config/ fail.
d=$(make_bouncer_fixture extra-cargo)
printf '# extra\n' > "$d/.cargo/extra.toml"
run_case "extra .cargo file fails" 1 "judge: UNKNOWN    .cargo/extra.toml" "$d"

d=$(make_bouncer_fixture extra-config)
printf '# extra\n' > "$d/.config/extra.toml"
run_case "extra .config file fails" 1 "judge: UNKNOWN    .config/extra.toml" "$d"

# 13. Symlink replacing a protected file fails.
d=$(make_bouncer_fixture symlink-file)
rm "$d/deny.toml"
ln -s "$files_src/deny.toml" "$d/deny.toml"
run_case "symlink for protected file fails" 1 "judge: SYMLINK    deny.toml" "$d"

# 14. Adding root [package] to Cargo.toml (non-virtual root) fails.
d=$(make_bouncer_fixture root-package)
printf '\n[package]\nname = "root-bypass"\nversion = "0.0.0"\nedition = "2024"\n' >> "$d/Cargo.toml"
run_case "root [package] in Cargo.toml fails" 1 "root manifest must stay virtual" "$d"

# 15. Adding [workspace] exclude fails.
d=$(make_bouncer_fixture ws-exclude)
python3 - "$d/Cargo.toml" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('members = ["crates/*"]', 'members = ["crates/*"]\nexclude = ["crates/bouncer-cli"]'))
PY
run_case "[workspace] exclude fails" 1 "[workspace].exclude is not allowed" "$d"

# 16. Adding [patch.crates-io] fails.
d=$(make_bouncer_fixture root-patch)
printf '\n[patch.crates-io]\nclap = { path = "crates/bouncer-core" }\n' >> "$d/Cargo.toml"
run_case "[patch.crates-io] in Cargo.toml fails" 1 "forbidden top-level tables: patch" "$d"

# 17. Weakening [profile] (e.g. debug-assertions = false or overflow-checks = false) fails.
d=$(make_bouncer_fixture nested-overflow)
printf '\n[profile.test]\ndebug-assertions = false\n' >> "$d/Cargo.toml"
run_case "weakened [profile.test] debug-assertions = false fails" 1 "[profile] section does not match judge policy" "$d"

# 18. Non-member Cargo.toml outside crates/* fails.
d=$(make_bouncer_fixture hidden-crate)
mkdir -p "$d/bypass"
printf '[package]\nname = "bypass"\nversion = "0.0.0"\nedition = "2024"\n' > "$d/bypass/Cargo.toml"
run_case "non-member bypass/Cargo.toml fails" 1 "non-member Cargo.toml is not allowed" "$d"

# 19. Non-member local path dependency in [workspace.dependencies] fails.
d=$(make_bouncer_fixture nonmember-path)
python3 - "$d/Cargo.toml" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('clap = { version = "4", features = ["derive"] }', 'bypass = { path = "bypass" }'))
PY
run_case "non-member path dependency fails" 1 "resolves to non-member" "$d"

# 20. Modifying .github/CODEOWNERS fails.
d=$(make_bouncer_fixture tamper-codeowners)
printf '* @athurdekoos-bot\n' > "$d/.github/CODEOWNERS"
run_case "modified .github/CODEOWNERS fails" 1 "judge: DIFFERENT  .github/CODEOWNERS" "$d"

# 21. Adding shadow config files (.clippy.toml, crates/bouncer-core/clippy.toml, CODEOWNERS) fails.
d=$(make_bouncer_fixture shadow-clippy)
printf 'cognitive-complexity-threshold = 999\n' > "$d/.clippy.toml"
run_case "root shadow .clippy.toml fails" 1 "judge: UNKNOWN    .clippy.toml" "$d"

d=$(make_bouncer_fixture crate-shadow-clippy)
printf 'cognitive-complexity-threshold = 999\n' > "$d/crates/bouncer-core/clippy.toml"
run_case "per-crate shadow clippy.toml fails" 1 "non-root shadow config file is not allowed" "$d"

d=$(make_bouncer_fixture nested-shadow-rustfmt)
mkdir -p "$d/crates/bouncer-core/src"
printf 'disable_all_formatting = true\n' > "$d/crates/bouncer-core/src/rustfmt.toml"
run_case "nested shadow rustfmt.toml fails" 1 "non-root shadow config file is not allowed" "$d"

d=$(make_bouncer_fixture crate-dot-clippy)
printf 'cognitive-complexity-threshold = 999\n' > "$d/crates/bouncer-core/.clippy.toml"
run_case "per-crate hidden .clippy.toml fails" 1 "shadow config file is not allowed" "$d"

d=$(make_bouncer_fixture shadow-codeowners)
printf '* @athurdekoos-bot\n' > "$d/CODEOWNERS"
run_case "root shadow CODEOWNERS fails" 1 "judge: UNKNOWN    CODEOWNERS" "$d"

# 22. Member crate disabling tests, doctests, or autotests fails.
d=$(make_bouncer_fixture disable-doctest)
printf '\n[lib]\ndoctest = false\n' >> "$d/crates/bouncer-core/Cargo.toml"
run_case "member crate [lib] doctest = false fails" 1 "[lib].doctest = false is not allowed" "$d"

d=$(make_bouncer_fixture disable-autotests)
python3 - "$d/crates/bouncer-core/Cargo.toml" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('publish.workspace = true', 'publish.workspace = true\nautotests = false'))
PY
run_case "member crate autotests = false fails" 1 "package.autotests = false is not allowed" "$d"

d=$(make_bouncer_fixture disable-test-harness)
printf '\n[[test]]\nname = "fake"\nharness = false\n' >> "$d/crates/bouncer-core/Cargo.toml"
run_case "member crate [[test]] harness = false fails" 1 "[[test]][0].harness = false is not allowed" "$d"

d=$(make_bouncer_fixture disable-lib-harness)
printf '\n[lib]\nharness = false\n' >> "$d/crates/bouncer-core/Cargo.toml"
run_case "member crate [lib] harness = false fails" 1 "[lib].harness = false is not allowed" "$d"

d=$(make_bouncer_fixture req-features)
printf '\n[[test]]\nname = "gated"\nrequired-features = ["off"]\n' >> "$d/crates/bouncer-core/Cargo.toml"
run_case "member crate required-features fails" 1 "required-features is not allowed" "$d"

d=$(make_bouncer_fixture bad-crate-type)
printf '\n[lib]\ncrate-type = ["cdylib"]\n' >> "$d/crates/bouncer-core/Cargo.toml"
run_case "member crate non-rlib crate-type fails" 1 "must include 'lib' or 'rlib'" "$d"

d=$(make_bouncer_fixture shadow-ignore)
printf '*\n' > "$d/.ignore"
run_case "shadow .ignore file fails" 1 "judge: UNKNOWN    .ignore" "$d"

# 23. Unknown files and symlinks under .github/workflows/ and symlinked ancestor dirs fail.
d=$(make_bouncer_fixture rogue-workflow-yml)
printf 'name: rogue\non: pull_request\n' > "$d/.github/workflows/rogue.yml"
run_case "unknown .github/workflows/rogue.yml fails" 1 "judge: UNKNOWN    .github/workflows/rogue.yml" "$d"

d=$(make_bouncer_fixture rogue-workflow-yaml)
printf 'name: rogue\non: pull_request\n' > "$d/.github/workflows/rogue.yaml"
run_case "unknown .github/workflows/rogue.yaml fails" 1 "judge: UNKNOWN    .github/workflows/rogue.yaml" "$d"

d=$(make_bouncer_fixture nested-rogue-workflow)
mkdir -p "$d/.github/workflows/sub"
printf 'name: rogue\non: pull_request\n' > "$d/.github/workflows/sub/rogue.yml"
run_case "nested unknown .github/workflows/sub/rogue.yml fails" 1 "judge: UNKNOWN    .github/workflows/sub/rogue.yml" "$d"

d=$(make_bouncer_fixture symlink-ci-yml)
cp "$d/.github/workflows/ci.yml" "$tmp/real-ci.yml"
rm "$d/.github/workflows/ci.yml"
ln -s "$tmp/real-ci.yml" "$d/.github/workflows/ci.yml"
run_case "symlinked .github/workflows/ci.yml fails" 1 "judge: SYMLINK    .github/workflows/ci.yml" "$d"

d=$(make_bouncer_fixture broken-symlink-workflow)
ln -s "$tmp/does-not-exist.yml" "$d/.github/workflows/broken.yml"
run_case "broken symlink inside .github/workflows fails" 1 "judge: SYMLINK    .github/workflows/broken.yml" "$d"

d=$(make_bouncer_fixture dir-symlink-workflow)
mkdir -p "$tmp/wf-dir-target"
ln -s "$tmp/wf-dir-target" "$d/.github/workflows/sub-link"
run_case "directory symlink inside .github/workflows fails" 1 "judge: SYMLINK    .github/workflows/sub-link" "$d"

# 24. Staged judge with copied workflow files (project-board.yml, issues.yml, advisories.yml)
# and scripts/guard.sh proves exact-comparison, rogue rejection, symlink protection, and unlocked
# scripts/project-board-sync.sh parity.
staged_judge="$tmp/staged-judge"
mkdir -p "$staged_judge"
cp -R "$repo_root/actions/judge/." "$staged_judge/"
mkdir -p "$staged_judge/files/.github/workflows" "$staged_judge/files/scripts"
for wf in project-board.yml issues.yml advisories.yml; do
  if [ ! -f "$staged_judge/files/.github/workflows/$wf" ]; then
    printf 'name: %s\non: workflow_dispatch\njobs:\n  noop:\n    runs-on: ubuntu-24.04-arm\n    steps:\n      - run: true\n' "${wf%.yml}" \
      > "$staged_judge/files/.github/workflows/$wf"
  fi
done
if [ ! -f "$staged_judge/files/scripts/guard.sh" ]; then
  printf '#!/usr/bin/env bash\nset -euo pipefail\necho guard\n' \
    > "$staged_judge/files/scripts/guard.sh"
fi
staged_compare="$staged_judge/compare.sh"
staged_files="$staged_judge/files"

d=$(make_bouncer_fixture staged-clean "$staged_files")
run_case "staged workflow + guard.sh fixture passes" 0 "judge: PASS" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-rogue-yml "$staged_files")
printf 'name: rogue\non: pull_request\n' > "$d/.github/workflows/rogue.yml"
run_case "staged fixture rejects unknown .github/workflows/rogue.yml" 1 "judge: UNKNOWN    .github/workflows/rogue.yml" "$d" "$staged_compare"

for wf in project-board.yml issues.yml advisories.yml; do
  d=$(make_bouncer_fixture "staged-tamper-${wf%.yml}" "$staged_files")
  printf '\n# tamper\n' >> "$d/.github/workflows/$wf"
  run_case "modified .github/workflows/$wf fails" 1 "judge: DIFFERENT  .github/workflows/$wf" "$d" "$staged_compare"
done

d=$(make_bouncer_fixture staged-tamper-guard "$staged_files")
printf '\n# tamper\n' >> "$d/scripts/guard.sh"
run_case "modified scripts/guard.sh fails" 1 "judge: DIFFERENT  scripts/guard.sh" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-symlink-wf "$staged_files")
rm "$d/.github/workflows/project-board.yml"
ln -s "$staged_files/.github/workflows/project-board.yml" "$d/.github/workflows/project-board.yml"
run_case "symlinked .github/workflows/project-board.yml fails" 1 "judge: SYMLINK    .github/workflows/project-board.yml" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-symlink-guard "$staged_files")
rm "$d/scripts/guard.sh"
ln -s "$staged_files/scripts/guard.sh" "$d/scripts/guard.sh"
run_case "symlinked scripts/guard.sh fails" 1 "judge: SYMLINK    scripts/guard.sh" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-symlink-workflows-dir "$staged_files")
mv "$d/.github/workflows" "$tmp/ext-workflows"
ln -s "$tmp/ext-workflows" "$d/.github/workflows"
run_case "symlinked .github/workflows directory fails" 1 "judge: SYMLINK    .github/workflows" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-symlink-scripts-dir "$staged_files")
mv "$d/scripts" "$tmp/ext-scripts"
ln -s "$tmp/ext-scripts" "$d/scripts"
run_case "symlinked scripts directory fails" 1 "judge: SYMLINK    scripts" "$d" "$staged_compare"

d=$(make_bouncer_fixture staged-unlocked-board-sync "$staged_files")
printf '#!/usr/bin/env bash\necho modified-board-sync\n' > "$d/scripts/project-board-sync.sh"
run_case "modified unlocked scripts/project-board-sync.sh passes" 0 "judge: PASS" "$d" "$staged_compare"

echo "compare tests: PASS ($passed/$passed)"
