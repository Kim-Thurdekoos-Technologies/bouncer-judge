#!/usr/bin/env bash
# Tests effective-base resolution on GitHub pull_request synthetic merge commits
# (non-strict / reopened PRs where main advanced past pull_request.base.sha).
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
resolve_base="$repo_root/actions/pr-guards/resolve-base.sh"
mixed_pr="$repo_root/actions/pr-guards/check-mixed-pr.py"
epic_check="$repo_root/actions/pr-guards/check-epic-completeness.py"
worker_collect="$repo_root/actions/slice-worker/worker_collect.py"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

repo="$tmp/bouncer"
mkdir -p "$repo/crates/bouncer-core/src" "$repo/.github/workflows" "$repo/issues/existing"
git -C "$repo" init -q -b main
git -C "$repo" config user.name "Test"
git -C "$repo" config user.email "test@example.com"
git -C "$repo" config commit.gpgsign false

printf 'pub fn ok() -> bool { true }\n' > "$repo/crates/bouncer-core/src/lib.rs"
printf 'name: ci\n' > "$repo/.github/workflows/ci.yml"
printf '# Rules\n' > "$repo/AGENTS.md"
printf '# Existing\n' > "$repo/issues/existing/epic.md"
git -C "$repo" add -A
git -C "$repo" commit -qm "base M0"
m0=$(git -C "$repo" rev-parse HEAD)

# Planning PR branch created from stale main M0.
git -C "$repo" checkout -q -b plan-pr
mkdir -p "$repo/issues/new-epic"
printf '# New epic\n' > "$repo/issues/new-epic/epic.md"
printf '# Slice 1\n' > "$repo/issues/new-epic/01-one.md"
git -C "$repo" add issues/new-epic
git -C "$repo" commit -qm "Plan new-epic"
pr_head=$(git -C "$repo" rev-parse HEAD)

# Meanwhile main advances to M1 with governance changes (like bouncer#224).
git -C "$repo" checkout -q main
printf '# updated governance\n' >> "$repo/AGENTS.md"
printf '# pinned\n' >> "$repo/.github/workflows/ci.yml"
git -C "$repo" commit -qam "Pin judge and update governance"
m1=$(git -C "$repo" rev-parse HEAD)

# Simulate GitHub Actions refs/pull/<N>/merge: merge PR head (parent 2) into current main M1 (parent 1).
git -C "$repo" checkout -q --detach "$m1"
git -C "$repo" merge -q --no-ff -m "Merge $pr_head into $m1" "$pr_head"

# 1. resolve-base.sh picks HEAD^1 (M1) when event=pull_request and HEAD^2 == pr_head.
got_base=$(cd "$repo" && "$resolve_base" pull_request "$m0" "$pr_head")
[ "$got_base" = "$m1" ] || { echo "FAIL: expected $m1, got $got_base" >&2; exit 1; }
echo "  ok  resolve-base resolves synthetic merge commit HEAD^1 on stale pull_request.base.sha"

# 2. Mixed-PR and epic-completeness guards pass using effective base M1 (ignoring M1's governance diff).
out=$(cd "$repo" && python3 "$mixed_pr" --base "$got_base" --head HEAD)
printf '%s\n' "$out" | grep -qF "planning-only" || { echo "FAIL: unexpected mixed-pr output: $out" >&2; exit 1; }
cat > "$tmp/epic-plans.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["athurdekoos-bot"],"epics":{},"exceptions":[]}
EOF
ep_out=$(cd "$repo" && python3 "$epic_check" --base "$got_base" --head HEAD --repository "Kim-Thurdekoos-Technologies/bouncer" --pr 213 --policy "$tmp/epic-plans.json")
printf '%s\n' "$ep_out" | grep -qF "owner-review gate" || { echo "FAIL: unexpected epic-check output: $ep_out" >&2; exit 1; }
echo "  ok  mixed-pr and epic-completeness pass on stale-base synthetic merge commit"

# 3. Spoofed / mismatched pr_head_sha falls back to base_sha (cannot spoof HEAD^1).
fake_sha="0000000000000000000000000000000000000001"
fallback_base=$(cd "$repo" && "$resolve_base" pull_request "$m0" "$fake_sha")
[ "$fallback_base" = "$m0" ] || { echo "FAIL: expected fallback $m0, got $fallback_base" >&2; exit 1; }
echo "  ok  mismatched pr_head_sha falls back to base_sha"

# 4. Non-pull_request events keep base_sha unchanged.
push_base=$(cd "$repo" && "$resolve_base" push "$m0" "$pr_head")
[ "$push_base" = "$m0" ] || { echo "FAIL: push expected $m0, got $push_base" >&2; exit 1; }
echo "  ok  push event preserves base_sha"

# 5. worker_collect.py resolves HEAD^1 and isolates PR changed_paths and commit_messages from M1.
worker_out="$tmp/worker-out"
python3 -B "$worker_collect" \
  --candidate-dir "$repo" \
  --output-dir "$worker_out" \
  --base-sha "$m0" \
  --pr-head-sha "$pr_head" \
  --run-id "777" \
  --run-attempt 1 > /dev/null
python3 - "$worker_out/worker-evidence.json" "$m1" <<'PY'
import json, sys
ev = json.loads(open(sys.argv[1], encoding="utf-8").read())
want_base = sys.argv[2]
assert ev["base_sha"] == want_base, f"expected base_sha={want_base}, got {ev['base_sha']}"
assert ev["changed_paths"] == [
    "issues/new-epic/01-one.md",
    "issues/new-epic/epic.md",
], f"unexpected changed_paths: {ev['changed_paths']}"
assert ev["commit_messages"] == ["Plan new-epic"], f"unexpected commit_messages: {ev['commit_messages']}"
assert ev["classification_hint"] == "planning", f"unexpected classification_hint: {ev['classification_hint']}"
PY
echo "  ok  worker_collect isolates changed_paths and commit_messages on stale-base synthetic merge"

# 6. Direct PR head merge commit (HEAD == pr_head) cannot spoof HEAD^1.
git -C "$repo" checkout -q plan-pr
git -C "$repo" merge -q --no-ff -m "Builder merges main" "$m1"
builder_merge=$(git -C "$repo" rev-parse HEAD)
direct_base=$(cd "$repo" && "$resolve_base" pull_request "$m0" "$builder_merge")
[ "$direct_base" = "$m0" ] || { echo "FAIL: direct builder merge expected $m0, got $direct_base" >&2; exit 1; }
echo "  ok  builder-authored merge commit at HEAD cannot spoof HEAD^1"

echo "pr-effective-base tests: PASS (6/6)"
