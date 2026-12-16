#!/usr/bin/env bash
# Offline tests for isolated parallel CI lanes, tree-hash binding (pre/post), strict AND verdict
# aggregation, and exact step-coverage parity with actions/judge/files/scripts/ci.sh (#41).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
runner="$repo_root/actions/ci-lane/run.sh"
checker="$repo_root/actions/pr-guards/check-test-ledger.py"
exceptions="$repo_root/actions/pr-guards/policy/test-exceptions.json"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Stub cargo and typos to log invocations and verify BOUNCER_BATS_JUNIT_DIR stays unset.
stub_bin="$tmp/bin"
mkdir -p "$stub_bin"
cat > "$stub_bin/cargo" <<'EOF'
#!/usr/bin/env bash
[ -z "${BOUNCER_BATS_JUNIT_DIR:-}" ] || exit 9
[ -z "${JUDGE_BATS_JUNIT_DIR:-}" ] || exit 10
[ -n "${STUB_LOG:-}" ] && printf 'cargo %s\n' "$*" >> "$STUB_LOG"
if [ "${STUB_CREATE_TARGET:-0}" = 1 ]; then
  mkdir -p target/debug
  printf 'artifact\n' > target/debug/out.bin
fi
if [ "${STUB_MUTATE_TRACKED:-0}" = 1 ]; then
  printf '// mutated\n' >> src.txt
fi
if [ "${STUB_MUTATE_COMMIT:-0}" = 1 ]; then
  printf '// committed\n' >> src.txt
  git commit -qam "stealth commit"
fi
if [ -n "${STUB_FAIL_SUBCMD:-}" ] && [ "${1:-}" = "$STUB_FAIL_SUBCMD" ]; then
  echo "simulated failure in cargo $1" >&2
  exit 2
fi
exit 0
EOF
cat > "$stub_bin/typos" <<'EOF'
#!/usr/bin/env bash
[ -n "${STUB_LOG:-}" ] && printf 'typos\n' >> "$STUB_LOG"
exit 0
EOF
chmod +x "$stub_bin/cargo" "$stub_bin/typos"

make_repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/scripts/tests"
  git init -q -b main "$dir"
  git -C "$dir" config user.name Test
  git -C "$dir" config user.email test@example.com
  git -C "$dir" config commit.gpgsign false
  printf 'target/\n.bouncer-dev/\n' > "$dir/.gitignore"
  printf 'hello\n' > "$dir/src.txt"
  cat > "$dir/scripts/issue-check.sh" <<'EOF'
#!/usr/bin/env bash
[ -n "${STUB_LOG:-}" ] && printf 'scripts/issue-check.sh\n' >> "$STUB_LOG"
exit 0
EOF
  chmod +x "$dir/scripts/issue-check.sh"
  for s in guards-a guards-b agent stack tree-hash issue-check issue-sync project-board-sync; do
    cat > "$dir/scripts/tests/$s.bats" <<EOF
#!/usr/bin/env bats
@test "$s passes with clean env" {
  [ -z "\${BOUNCER_BATS_JUNIT_DIR:-}" ]
  [ -z "\${JUDGE_BATS_JUNIT_DIR:-}" ]
}
EOF
  done
  git -C "$dir" add -A
  git -C "$dir" commit -qm "init"
  printf '%s\n' "$dir"
}

run_expect() {
  local name=$1 want_rc=$2 want_msg=$3 dir=$4
  shift 4
  local out rc
  set +e
  out=$(cd "$dir" && PATH="$stub_bin:$PATH" "$@" "$runner" 2>&1)
  rc=$?
  set -e
  if [ "$rc" != "$want_rc" ]; then
    echo "FAIL [$name]: expected exit $want_rc, got $rc" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  if [ -n "$want_msg" ] && ! printf '%s\n' "$out" | grep -qF -- "$want_msg"; then
    echo "FAIL [$name]: expected output containing '$want_msg'" >&2
    printf '%s\n' "$out" >&2
    exit 1
  fi
  echo "  ok  $name"
}

# 1. Pre/post tree-hash binding and fail-closed validation in verify-tree mode.
repo=$(make_repo verify-tree)
tree=$(git -C "$repo" rev-parse 'HEAD^{tree}')
other_tree="0000000000000000000000000000000000000000"

run_expect "verify-tree passes on exact clean tree" 0 "verified candidate tree $tree" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$tree"
run_expect "verify-tree rejects empty candidate-tree" 1 "missing or invalid outer-gate candidate-tree" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE=""
run_expect "verify-tree rejects mismatched candidate-tree" 1 "does not match outer-gate candidate-tree" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$other_tree"
run_expect "verify-tree rejects non-empty lane" 1 "lane input must be empty" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$tree" JUDGE_CI_LANE=lint
run_expect "unknown mode fails closed" 1 "unknown ci-lane mode" "$repo" \
  env JUDGE_CI_LANE_MODE=bogus JUDGE_EXPECTED_TREE="$tree"
run_expect "unknown lane fails closed" 1 "unknown CI lane" "$repo" \
  env JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=bogus JUDGE_EXPECTED_TREE="$tree"

# Dirty tracked file, untracked non-ignored file, and --assume-unchanged stealth edit all fail closed.
printf 'dirty\n' >> "$repo/src.txt"
run_expect "verify-tree rejects dirty tracked file" 1 "working tree is dirty" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$tree"
git -C "$repo" update-index --assume-unchanged src.txt
run_expect "verify-tree rejects assume-unchanged stealth edit" 1 "working tree hash" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$tree"
git -C "$repo" update-index --no-assume-unchanged src.txt
git -C "$repo" checkout -- src.txt
printf 'untracked\n' > "$repo/rogue.txt"
run_expect "verify-tree rejects untracked file" 1 "working tree is dirty" "$repo" \
  env JUDGE_CI_LANE_MODE=verify-tree JUDGE_EXPECTED_TREE="$tree"
rm -f "$repo/rogue.txt"

# 2. lint lane runs all 4 steps, allows gitignored artifacts, and rejects pre/post tree mutation.
repo_lint=$(make_repo lint-lane)
tree_lint=$(git -C "$repo_lint" rev-parse 'HEAD^{tree}')
log_lint="$tmp/lint.log"
run_expect "lint lane passes on clean tree and records all 4 steps" 0 "judge: PASS  lane lint" "$repo_lint" \
  env STUB_LOG="$log_lint" JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=lint JUDGE_EXPECTED_TREE="$tree_lint"
grep -qF "cargo fmt --all --check -- --color never" "$log_lint"
grep -qF "typos" "$log_lint"
grep -qF "cargo deny --offline check bans licenses sources" "$log_lint"
grep -qF "scripts/issue-check.sh" "$log_lint"

log_mismatch="$tmp/mismatch.log"
run_expect "lint lane rejects mismatched pre-tree without executing any step" 1 "does not match outer-gate candidate-tree" "$repo_lint" \
  env STUB_LOG="$log_mismatch" JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=lint JUDGE_EXPECTED_TREE="$other_tree"
[ ! -f "$log_mismatch" ] || { echo "FAIL: mismatched pre-tree executed candidate steps" >&2; exit 1; }

log_fail="$tmp/lint-fail.log"
run_expect "lint lane runs remaining steps when fmt fails and exits 1" 1 "judge: FAIL  lane lint" "$repo_lint" \
  env STUB_LOG="$log_fail" STUB_FAIL_SUBCMD=fmt JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=lint JUDGE_EXPECTED_TREE="$tree_lint"
grep -qF "scripts/issue-check.sh" "$log_fail"

# 3. rust lane passes with gitignored target/, fails if tracked file mutated or HEAD committed.
repo_rust=$(make_repo rust-lane)
tree_rust=$(git -C "$repo_rust" rev-parse 'HEAD^{tree}')
log_rust="$tmp/rust.log"
run_expect "rust lane passes with gitignored target/ output" 0 "judge: PASS  lane rust" "$repo_rust" \
  env STUB_LOG="$log_rust" STUB_CREATE_TARGET=1 JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=rust JUDGE_EXPECTED_TREE="$tree_rust"
grep -qF "cargo clippy --workspace --all-targets --locked -- -D warnings" "$log_rust"
grep -qF "cargo nextest run --workspace --locked --profile ci" "$log_rust"
grep -qF "cargo test --workspace --doc --locked" "$log_rust"

run_expect "rust lane fails post-check when step mutates tracked file" 1 "[post-rust]" "$repo_rust" \
  env STUB_MUTATE_TRACKED=1 JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=rust JUDGE_EXPECTED_TREE="$tree_rust"
git -C "$repo_rust" checkout -- src.txt

repo_commit=$(make_repo rust-commit-mutate)
tree_commit=$(git -C "$repo_commit" rev-parse 'HEAD^{tree}')
run_expect "rust lane fails post-check when step rewrites HEAD commit" 1 "[post-rust]" "$repo_commit" \
  env STUB_MUTATE_COMMIT=1 JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=rust JUDGE_EXPECTED_TREE="$tree_commit"

# 4. shell lane runs all 7 suites, writes verified JUnit XML, and rejects symlinked junit dir or mutated tree.
repo_shell=$(make_repo shell-lane)
tree_shell=$(git -C "$repo_shell" rev-parse 'HEAD^{tree}')
jdir="$tmp/junit-ok"
mkdir -p "$jdir"
run_expect "shell lane passes all 7 suites and emits Bats JUnit XML" 0 "judge: PASS  lane shell" "$repo_shell" \
  env JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=shell JUDGE_EXPECTED_TREE="$tree_shell" JUDGE_BATS_JUNIT_DIR="$jdir"
python3 "$checker" --head-shell-tests-dir "$repo_shell/scripts/tests" --bats-junit-dir "$jdir" \
  --exceptions "$exceptions" | grep -qF "bats_junit_passed=8"

ln -s "$jdir" "$tmp/junit-link"
run_expect "shell lane rejects symlinked bats-junit-dir" 1 "non-symlink bats-junit-dir" "$repo_shell" \
  env JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=shell JUDGE_EXPECTED_TREE="$tree_shell" JUDGE_BATS_JUNIT_DIR="$tmp/junit-link"

printf '#!/usr/bin/env bats\n@test "mutates repo" {\n  echo oops > rogue-from-bats.txt\n}\n' > "$repo_shell/scripts/tests/agent.bats"
git -C "$repo_shell" commit -qam "mutating bats test"
tree_shell_mut=$(git -C "$repo_shell" rev-parse 'HEAD^{tree}')
jdir_mut="$tmp/junit-mut"
mkdir -p "$jdir_mut"
run_expect "shell lane fails post-check when bats test drops untracked file" 1 "[post-shell]" "$repo_shell" \
  env JUDGE_CI_LANE_MODE=run-lane JUDGE_CI_LANE=shell JUDGE_EXPECTED_TREE="$tree_shell_mut" JUDGE_BATS_JUNIT_DIR="$jdir_mut"

# 5. Workflow structure, step-coverage parity with ci.sh, SHA-pin parity, and live strict-AND verdict execution.
python3 - "$repo_root" <<'PY'
import os, re, subprocess, sys
from pathlib import Path

repo_root = Path(sys.argv[1])
ci_text = (repo_root / "actions" / "judge" / "files" / "scripts" / "ci.sh").read_text(encoding="utf-8")
runner_text = (repo_root / "actions" / "ci-lane" / "run.sh").read_text(encoding="utf-8")
wf_text = (repo_root / ".github" / "workflows" / "judge.yml").read_text(encoding="utf-8")

# A. Exact step-coverage parity between actions/judge/files/scripts/ci.sh and actions/ci-lane/run.sh.
ci_steps_m = re.search(r"^steps=\(\n(.*?)\n\)", ci_text, re.MULTILINE | re.DOTALL)
assert ci_steps_m, "failed to parse steps=() in actions/judge/files/scripts/ci.sh"
ci_steps = re.findall(r'^\s*"([^"|]+)\|([^"]+)"\s*$', ci_steps_m.group(1), re.MULTILINE)
assert len(ci_steps) == 14, f"expected 14 ci.sh steps, parsed {len(ci_steps)}"
ci_map = dict(ci_steps)
assert len(ci_map) == len(ci_steps), "duplicate step names in ci.sh"

lane_steps: dict[str, list[tuple[str, str]]] = {}
for lane in ("lint", "rust", "shell"):
    m = re.search(rf"^  {lane}\)\n    steps=\(\n(.*?)\n    \)\n    ;;", runner_text, re.MULTILINE | re.DOTALL)
    assert m, f"missing lane {lane!r} in actions/ci-lane/run.sh"
    parsed = re.findall(r'^\s*"([^"|]+)\|([^"]+)"\s*$', m.group(1), re.MULTILINE)
    assert parsed, f"empty step list for lane {lane!r}"
    lane_steps[lane] = parsed

flat_lane_steps = [item for items in lane_steps.values() for item in items]
lane_map = dict(flat_lane_steps)
assert len(lane_map) == len(flat_lane_steps), "duplicate step across CI lanes"
assert lane_map == ci_map, f"ci-lane steps diverge from ci.sh:\n  missing={set(ci_map) - set(lane_map)}\n  extra={set(lane_map) - set(ci_map)}"

# B. Extract jobs from judge.yml and verify isolation, pre/post tree binding, and SHA-pin parity.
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

lane_jobs = [("checks-lint", "lint"), ("checks-rust", "rust"), ("checks-shell", "shell")]
ci_lane_pins: set[str] = set()
for job_name, lane_id in lane_jobs:
    blk = extract_job(wf_text, job_name)
    assert parse_needs(blk) == ["outer-gate"], f"{job_name} must depend only on outer-gate"
    assert not re.search(r"^    if:", blk, re.MULTILINE), f"{job_name} must run unconditionally (no job-level if:)"
    perm_m = re.search(r"^    permissions:\n((?:      [^\n]+\n?)+)", blk, re.MULTILINE)
    assert perm_m and [l.strip() for l in perm_m.group(1).splitlines() if l.strip()] == ["contents: read"]
    assert "persist-credentials: false" in blk
    for bad in ("secrets.", "FASTINO_API_KEY", "VERDICT_STORE", "JUDGE_SECRET", "contents: write", "issues:", "pull-requests:", "checks:"):
        assert bad not in blk, f"{job_name} must not contain {bad!r}"
    if lane_id in ("rust", "shell"):
        assert "fetch-depth: 0" in blk, f"{job_name} requires fetch-depth: 0 for pr-guards"
    pins = re.findall(r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/ci-lane@([0-9a-f]{40})\b", blk)
    assert len(pins) == 3, f"{job_name} must invoke actions/ci-lane for pre-verify, run-lane, and post-verify"
    ci_lane_pins.update(pins)
    pre_idx = blk.find("mode: verify-tree")
    run_idx = blk.find(f"lane: {lane_id}")
    post_idx = blk.rfind("mode: verify-tree")
    assert 0 < pre_idx < run_idx < post_idx, f"{job_name} must verify tree before and after running lane {lane_id}"

assert len(ci_lane_pins) == 1, f"all ci-lane pins must match, found {ci_lane_pins}"
pinned_ci_lane = next(iter(ci_lane_pins))
if subprocess.run(["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"], capture_output=True, text=True, check=False).stdout.strip() != "true":
    assert subprocess.run(["git", "-C", str(repo_root), "merge-base", "--is-ancestor", pinned_ci_lane, "HEAD"], check=False).returncode == 0
    assert subprocess.run(["git", "-C", str(repo_root), "diff", "--quiet", pinned_ci_lane, "HEAD", "--", "actions/ci-lane"], check=False).returncode == 0

# C. Execute the REAL verdict run: script from judge.yml under strict AND matrix.
verdict_blk = extract_job(wf_text, "verdict")
expected_needs = [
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
assert "if: always()" in verdict_blk
assert re.search(r"^    permissions:\s*\{\}\s*$", verdict_blk, re.MULTILINE)
assert parse_needs(verdict_blk) == expected_needs

run_m = re.search(r"        run: \|\n((?:          .*\n?)+)", verdict_blk)
assert run_m, "could not extract verdict run: script"
verdict_script = "\n".join(line[10:] if line.startswith("          ") else "" for line in run_m.group(1).splitlines())

env_keys = {
    "outer-gate": "RESULT_OUTER_GATE",
    "checks-lint": "RESULT_CHECKS_LINT",
    "checks-rust": "RESULT_CHECKS_RUST",
    "checks-shell": "RESULT_CHECKS_SHELL",
    "workflows": "RESULT_WORKFLOWS",
    "slice-worker": "RESULT_SLICE_WORKER",
    "slice-verdict": "RESULT_SLICE_VERDICT",
    "engine-grade-worker": "RESULT_ENGINE_GRADE_WORKER",
    "engine-grade-verdict": "RESULT_ENGINE_GRADE_VERDICT",
}
for job, key in env_keys.items():
    assert f"{key}: ${{{{ needs.{job}.result }}}}" in verdict_blk, f"verdict missing env binding for {job}"

def run_verdict(overrides: dict[str, str], results_override: str | None = None) -> int:
    env = {"PATH": os.environ["PATH"]}
    vals = []
    for job, key in env_keys.items():
        val = overrides.get(job, "success")
        env[key] = val
        if val:
            vals.append(val)
    env["RESULTS"] = results_override if results_override is not None else " ".join(vals)
    return subprocess.run(["bash", "-c", verdict_script], env=env, capture_output=True, text=True, check=False).returncode

assert run_verdict({}) == 0, "verdict must pass when all 9 required jobs succeed"
for job in expected_needs:
    for bad_state in ("failure", "skipped", "cancelled", ""):
        assert run_verdict({job: bad_state}) != 0, f"verdict must fail when {job}={bad_state!r}"
assert run_verdict({}, results_override="") != 0, "verdict must fail on empty RESULTS"
assert run_verdict({}, results_override=" ".join(["success"] * (len(expected_needs) - 1))) != 0, "verdict must fail when RESULTS has fewer than 9 entries"
assert run_verdict({}, results_override=" ".join(["success"] * len(expected_needs) + ["skipped"])) != 0, "verdict must fail if any extra result in RESULTS is non-success"
PY
echo "  ok  step-coverage parity, workflow isolation, SHA-pin parity, and strict-AND verdict matrix"
echo "parallel-ci-lanes tests: PASS"
