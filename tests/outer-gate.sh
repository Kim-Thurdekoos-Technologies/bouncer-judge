#!/usr/bin/env bash
# Tests zero-execution outer-gate preflight behavior on clean and failing fixtures
# and verifies .github/workflows/judge.yml outer-gate wiring and SHA-pin parity (#40).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
compare="$repo_root/actions/judge/compare.sh"
pr_guards="$repo_root/actions/pr-guards/run.sh"
files_src="$repo_root/actions/judge/files"
ci_template="$repo_root/actions/judge/templates/ci.yml.template"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Poisoned cargo/rustup shims prove outer-gate never invokes Rust toolchain or candidate code.
trap_bin="$tmp/trap-bin"
mkdir -p "$trap_bin"
for tool in cargo rustup; do
  printf '#!/usr/bin/env bash\necho "TRAP_EXECUTED: %s" >&2\nexit 99\n' "$tool" > "$trap_bin/$tool"
  chmod +x "$trap_bin/$tool"
done

# Build one reusable baseline Bouncer repo once, then copy per case.
base_repo="$tmp/_base"
mkdir -p "$base_repo/.github/workflows" "$base_repo/crates/bouncer-core/src" "$base_repo/crates/bouncer-cli/src" "$base_repo/issues/existing"
cp -R "$files_src/." "$base_repo/"
sed 's/__JUDGE_SHA__/a88a41453b9bfe68d7cabeb87c5a826f0362e792/' "$ci_template" > "$base_repo/.github/workflows/ci.yml"
cat > "$base_repo/Cargo.toml" <<'EOF'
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
  printf '[package]\nname = "%s"\nversion.workspace = true\nedition.workspace = true\nrust-version.workspace = true\npublish.workspace = true\n[lints]\nworkspace = true\n' "$crate" > "$base_repo/crates/$crate/Cargo.toml"
  printf 'pub fn ok() -> bool { true }\n' > "$base_repo/crates/$crate/src/lib.rs"
done
printf '# Existing\n' > "$base_repo/issues/existing/epic.md"
printf '# One\n' > "$base_repo/issues/existing/01-one.md"
git -C "$base_repo" init -q -b main
git -C "$base_repo" config user.name "Test"
git -C "$base_repo" config user.email "test@example.com"
git -C "$base_repo" config commit.gpgsign false
git -C "$base_repo" add -A
git -C "$base_repo" commit -qm "base"

make_bouncer_repo() { cp -R "$base_repo" "$tmp/$1"; printf '%s\n' "$tmp/$1"; }

run_outer_gate() {
  local dir=$1 event=$2 base=$3 pr_head=$4 out_file=$5 mode=${6:-static}
  (
    set -euo pipefail
    cd "$dir"
    PATH="$trap_bin:$PATH" "$compare"
    PATH="$trap_bin:$PATH" JUDGE_PR_GUARDS_MODE="$mode" JUDGE_EVENT_NAME="$event" \
      JUDGE_REPOSITORY="example/bouncer" JUDGE_BASE_SHA="$base" JUDGE_PR_NUMBER="40" \
      JUDGE_PR_HEAD_SHA="$pr_head" "$pr_guards"
    if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
      echo "judge: FAIL  working tree is dirty after outer-gate preflight." >&2; exit 1
    fi
    tree=$(git rev-parse --verify 'HEAD^{tree}')
    [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || exit 1
    printf 'candidate-tree=%s\n' "$tree" > "$out_file"
  )
}

expect_gate() {
  local name=$1 want_code=$2 want_text=$3 dir=$4 event=$5 base=$6 pr_head=$7 mode=${8:-static}
  local out_file="$tmp/out-$RANDOM-$RANDOM" out code
  set +e
  out=$(run_outer_gate "$dir" "$event" "$base" "$pr_head" "$out_file" "$mode" 2>&1)
  code=$?
  set -e
  if [ "$code" != "$want_code" ]; then
    echo "FAIL [$name]: expected exit $want_code, got $code" >&2; printf '%s\n' "$out" >&2; exit 1
  fi
  if printf '%s\n' "$out" | grep -qF "TRAP_EXECUTED"; then
    echo "FAIL [$name]: outer-gate executed forbidden toolchain command" >&2; printf '%s\n' "$out" >&2; exit 1
  fi
  if [ -n "$want_text" ] && ! printf '%s\n' "$out" | grep -qF -- "$want_text"; then
    echo "FAIL [$name]: expected output containing '$want_text'" >&2; printf '%s\n' "$out" >&2; exit 1
  fi
  if [ "$want_code" = 0 ]; then
    local want_tree got_tree
    want_tree=$(git -C "$dir" rev-parse 'HEAD^{tree}')
    got_tree=$(sed -n 's/^candidate-tree=//p' "$out_file")
    [ "$got_tree" = "$want_tree" ] || { echo "FAIL [$name]: expected candidate-tree=$want_tree, got '$got_tree'" >&2; exit 1; }
  elif [ -f "$out_file" ]; then
    echo "FAIL [$name]: candidate-tree must not be emitted when outer-gate fails" >&2; exit 1
  fi
  echo "  ok  $name"
}

# 1. Clean product PR passes with zero toolchain execution and outputs exact candidate-tree.
d=$(make_bouncer_repo clean-product); base=$(git -C "$d" rev-parse HEAD)
printf 'pub fn extra() -> bool { true }\n' >> "$d/crates/bouncer-core/src/lib.rs"
git -C "$d" commit -qam "clean product change"; pr_head=$(git -C "$d" rev-parse HEAD)
expect_gate "clean product PR passes outer-gate with zero execution" 0 "mixed-pr guard (product" "$d" pull_request "$base" "$pr_head"

# 2. Clean planning PR on stale base synthetic merge commit passes via HEAD^1 resolution.
d=$(make_bouncer_repo stale-base-plan); m0=$(git -C "$d" rev-parse HEAD)
git -C "$d" checkout -q -b plan-pr; mkdir -p "$d/issues/beta"
printf '# Beta\n' > "$d/issues/beta/epic.md"; printf '# S1\n' > "$d/issues/beta/01-one.md"
git -C "$d" add issues/beta; git -C "$d" commit -qm "plan beta"; pr_head=$(git -C "$d" rev-parse HEAD)
git -C "$d" checkout -q main; printf '# notes\n' > "$d/AGENTS.md"
git -C "$d" add AGENTS.md; git -C "$d" commit -qm "main governance"; m1=$(git -C "$d" rev-parse HEAD)
git -C "$d" checkout -q --detach "$m1"; git -C "$d" merge -q --no-ff -m "Merge $pr_head into $m1" "$pr_head"
expect_gate "clean planning PR on stale-base synthetic merge passes outer-gate" 0 "planning-only" "$d" pull_request "$m0" "$pr_head"

# 3. Tampered protected file fails outer-gate before emitting candidate-tree.
d=$(make_bouncer_repo tamper-ci); base=$(git -C "$d" rev-parse HEAD)
printf '# tampered\n' >> "$d/scripts/ci.sh"; git -C "$d" commit -qam "tamper"; pr_head=$(git -C "$d" rev-parse HEAD)
expect_gate "tampered protected file fails outer-gate" 1 "DIFFERENT  scripts/ci.sh" "$d" pull_request "$base" "$pr_head"

# 4. Forbidden shadow config fails outer-gate policy check.
d=$(make_bouncer_repo shadow-cfg); base=$(git -C "$d" rev-parse HEAD)
printf '# shadow\n' > "$d/.clippy.toml"; git -C "$d" add .clippy.toml; git -C "$d" commit -qm "shadow"; pr_head=$(git -C "$d" rev-parse HEAD)
expect_gate "shadow config fails outer-gate" 1 "UNKNOWN    .clippy.toml" "$d" pull_request "$base" "$pr_head"

# 5. Mixed product + planning PR fails outer-gate.
d=$(make_bouncer_repo mixed-pr); base=$(git -C "$d" rev-parse HEAD)
printf 'pub fn mix() {}\n' >> "$d/crates/bouncer-core/src/lib.rs"; printf 'edit\n' >> "$d/issues/existing/01-one.md"
git -C "$d" commit -qam "mixed"; pr_head=$(git -C "$d" rev-parse HEAD)
expect_gate "mixed planning+product PR fails outer-gate" 1 "PR mixes planning files with product" "$d" pull_request "$base" "$pr_head"

# 6. New epic without slices fails outer-gate.
d=$(make_bouncer_repo empty-epic); base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/empty-epic"; printf '# Empty\n' > "$d/issues/empty-epic/epic.md"
git -C "$d" add issues/empty-epic; git -C "$d" commit -qm "empty epic"; pr_head=$(git -C "$d" rev-parse HEAD)
expect_gate "new epic with zero slices fails outer-gate" 1 "new epic has no slice files" "$d" pull_request "$base" "$pr_head"

# 7. Non-PR events (merge_group, push, initial push) pass static mode with zero execution.
d=$(make_bouncer_repo non-pr-events); base=$(git -C "$d" rev-parse HEAD)
printf 'pub fn mg() {}\n' >> "$d/crates/bouncer-core/src/lib.rs"; git -C "$d" commit -qam "mg"
expect_gate "merge_group passes outer-gate static mode" 0 "static checks skipped (merge_group event)" "$d" merge_group "$base" ""
expect_gate "push passes outer-gate static mode" 0 "static checks skipped (push event)" "$d" push "$base" ""
expect_gate "initial push with zero base_sha passes outer-gate static mode" 0 "initial push with no base commit" "$d" push "0000000000000000000000000000000000000000" ""

# 8. Fail-closed checks on missing/invalid base_sha, event_name, mode, and dirty tree.
expect_gate "missing base_sha on pull_request fails closed" 1 "missing base SHA for pull_request" "$d" pull_request "" ""
expect_gate "zero base_sha on merge_group fails closed" 1 "missing base SHA for merge_group" "$d" merge_group "0000000000000000000000000000000000000000" ""
expect_gate "unknown base_sha fails closed" 1 "is not available in checkout history" "$d" pull_request "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" ""
expect_gate "option-like base_sha fails closed" 1 "is not available in checkout history" "$d" pull_request "--help" ""
expect_gate "unsupported event_name fails closed" 1 "unsupported event_name" "$d" workflow_dispatch "$base" ""
expect_gate "unknown mode fails closed" 1 "unknown pr-guards mode" "$d" pull_request "$base" "" "bogus"
d=$(make_bouncer_repo dirty-tree); base=$(git -C "$d" rev-parse HEAD)
printf 'pub fn ok2() -> bool { true }\n' >> "$d/crates/bouncer-core/src/lib.rs"
git -C "$d" commit -qam "clean"; pr_head=$(git -C "$d" rev-parse HEAD); printf 'u\n' > "$d/untracked.txt"
expect_gate "dirty working tree fails before emitting candidate-tree" 1 "working tree is dirty" "$d" pull_request "$base" "$pr_head"

# 9. test-ledger mode skips static mixed-PR check and proceeds directly to cargo nextest.
d=$(make_bouncer_repo test-ledger-mode); base=$(git -C "$d" rev-parse HEAD)
printf 'pub fn mix2() {}\n' >> "$d/crates/bouncer-core/src/lib.rs"; printf 'edit\n' >> "$d/issues/existing/01-one.md"
git -C "$d" commit -qam "mixed"; pr_head=$(git -C "$d" rev-parse HEAD)
set +e
tl_out=$(cd "$d" && PATH="$trap_bin:$PATH" JUDGE_PR_GUARDS_MODE="test-ledger" JUDGE_EVENT_NAME="pull_request" \
  JUDGE_REPOSITORY="example/bouncer" JUDGE_BASE_SHA="$base" JUDGE_PR_NUMBER="40" JUDGE_PR_HEAD_SHA="$pr_head" "$pr_guards" 2>&1)
tl_code=$?
set -e
if [ "$tl_code" != 99 ] || ! printf '%s\n' "$tl_out" | grep -qF "TRAP_EXECUTED: cargo"; then
  echo "FAIL [test-ledger mode skips static checks and invokes cargo]: code=$tl_code" >&2; printf '%s\n' "$tl_out" >&2; exit 1
fi
echo "  ok  test-ledger mode skips static checks and proceeds to cargo"

# 10. Verify .github/workflows/judge.yml outer-gate wiring, isolation, and SHA-pin parity.
python3 - "$repo_root" <<'PY'
import re, subprocess, sys
from pathlib import Path

repo_root = Path(sys.argv[1])
wf_text = (repo_root / ".github" / "workflows" / "judge.yml").read_text(encoding="utf-8")

def extract_job(text: str, name: str) -> str:
    lines = text.splitlines()
    start = next((i for i, l in enumerate(lines) if re.match(rf"^  {re.escape(name)}:\s*$", l)), None)
    assert start is not None, f"judge.yml missing job {name!r}"
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", line) or re.match(r"^[a-zA-Z0-9_-]+:", line):
            break
        out.append(line)
    while out and (not out[-1].strip() or re.match(r"^  #", out[-1])):
        out.pop()
    return "\n".join(out)

def parse_needs(block: str) -> list[str]:
    m = re.search(r"^\s+needs:\s*\[([^\]]+)\]", block, re.MULTILINE)
    if m:
        return [p.strip().strip("'\"") for p in m.group(1).split(",") if p.strip()]
    m = re.search(r"^\s+needs:\s*([A-Za-z0-9_-]+)\s*$", block, re.MULTILINE)
    return [m.group(1).strip()] if m else []

outer, c_lint, c_rust, c_shell, worker, eg_worker, verdict = (
    extract_job(wf_text, j)
    for j in ("outer-gate", "checks-lint", "checks-rust", "checks-shell", "slice-worker", "engine-grade-worker", "verdict")
)
perm_m = re.search(r"^    permissions:\n((?:      [^\n]+\n?)+)", outer, re.MULTILINE)
assert perm_m and [l.strip() for l in perm_m.group(1).splitlines() if l.strip()] == ["contents: read"]
for req in ("fetch-depth: 0", "persist-credentials: false", "candidate-tree:", "mode: static"):
    assert req in outer, f"outer-gate missing {req!r}"
assert re.search(r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/judge@[0-9a-f]{40}\b", outer)
m_outer_pg = re.search(r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/pr-guards@([0-9a-f]{40})\b", outer)
assert m_outer_pg is not None
for bad in ("cargo ", "rustup ", "scripts/ci.sh", "scripts/status.sh", "secrets.", "FASTINO_API_KEY", "contents: write", "issues:", "pull-requests:", "checks:"):
    assert bad not in outer, f"outer-gate must not contain {bad!r}"

for name, blk in (
    ("checks-lint", c_lint),
    ("checks-rust", c_rust),
    ("checks-shell", c_shell),
    ("slice-worker", worker),
    ("engine-grade-worker", eg_worker),
):
    assert parse_needs(blk) == ["outer-gate"], f"{name} must depend only on outer-gate"
    t_idx = blk.find("needs.outer-gate.outputs.candidate-tree")
    assert t_idx != -1, f"{name} must bind candidate-tree"
    if "rustup toolchain install" in blk:
        assert t_idx < blk.find("rustup toolchain install"), f"{name} must bind candidate-tree before rustup"
assert "mode: test-ledger" in c_rust
assert "mode: bats-junit" in c_shell
for blk in (c_rust, c_shell):
    m_pg = re.search(r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/pr-guards@([0-9a-f]{40})\b", blk)
    assert m_pg is not None and m_outer_pg.group(1) == m_pg.group(1)

assert "if: always()" in verdict and 'RESULTS: ${{ join(needs.*.result, \' \') }}' in verdict
assert parse_needs(verdict) == [
    "outer-gate",
    "checks-lint",
    "checks-rust",
    "checks-shell",
    "workflows",
    "slice-worker",
    "slice-verdict",
    "engine-grade-worker",
    "engine-grade-verdict",
]

pinned = m_outer_pg.group(1)
if subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, check=False).stdout.strip() != "true":
    assert subprocess.run(["git", "-C", str(repo_root), "merge-base", "--is-ancestor", pinned, "HEAD"], check=False).returncode == 0
    assert subprocess.run(["git", "-C", str(repo_root), "diff", "--quiet", pinned, "HEAD", "--", "actions/pr-guards"], check=False).returncode == 0
PY
echo "  ok  judge.yml outer-gate wiring, isolation, and SHA-pin parity"
echo "outer-gate tests: PASS (18/18)"
