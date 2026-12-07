#!/usr/bin/env bash
# Tests actions/pr-guards/check-epic-completeness.py covering every Done when item of slice #70.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
checker="$repo_root/actions/pr-guards/check-epic-completeness.py"
repo_name="Kim-Thurdekoos-Technologies/bouncer"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

make_repo() {
  local dir="$tmp/$1"
  mkdir -p "$dir/issues/existing" "$dir/docs"
  git -C "$dir" init -q -b main
  git -C "$dir" config user.name "Test"
  git -C "$dir" config user.email "test@example.com"
  git -C "$dir" config commit.gpgsign false
  printf '# Existing\n' > "$dir/issues/existing/epic.md"
  printf '# One\n' > "$dir/issues/existing/01-one.md"
  printf '# Doc\n' > "$dir/docs/note.md"
  git -C "$dir" add .
  git -C "$dir" commit -q -m "base"
  printf '%s\n' "$dir"
}

run_case() {
  local name=$1 want_code=$2 want_text=$3 dir=$4 base=$5 pr=$6 policy=$7
  local out code
  set +e
  out=$(cd "$dir" && python3 "$checker" \
    --base "$base" \
    --head HEAD \
    --repository "$repo_name" \
    --pr "$pr" \
    --policy "$policy" 2>&1)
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

# 1. Ordinary PR with no epic changes passes.
d=$(make_repo ordinary)
base=$(git -C "$d" rev-parse HEAD)
printf 'more\n' >> "$d/docs/note.md"
git -C "$d" commit -qam "docs"
cat > "$d/policy.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["bouncer-builder"],"epics":{},"exceptions":[]}
EOF
run_case "ordinary PR without epic changes passes" 0 "no epic changes" "$d" "$base" "10" "$d/policy.json"

# 2. Complete new epic matching approved list passes.
d=$(make_repo complete-new)
base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/alpha"
printf '# Alpha\n' > "$d/issues/alpha/epic.md"
printf '# S1\n' > "$d/issues/alpha/01-one.md"
printf '# S2\n' > "$d/issues/alpha/02-two.md"
git -C "$d" add issues/alpha
git -C "$d" commit -qm "add alpha"
cat > "$d/policy.json" <<'EOF'
{
  "schema_version": 1,
  "disallowed_approvers": ["bouncer-builder"],
  "epics": {
    "alpha": {
      "plan_revision": "plan-v1",
      "approved_by": "Mia",
      "slices": ["issues/alpha/01-one.md", "issues/alpha/02-two.md"]
    }
  },
  "exceptions": []
}
EOF
run_case "complete new epic passes" 0 "complete new epic" "$d" "$base" "11" "$d/policy.json"

# 3. Repair completing an existing partial epic passes.
d=$(make_repo repair-existing)
base=$(git -C "$d" rev-parse HEAD)
printf '# Two\n' > "$d/issues/existing/02-two.md"
git -C "$d" add issues/existing/02-two.md
git -C "$d" commit -qm "complete existing"
cat > "$d/policy.json" <<'EOF'
{
  "schema_version": 1,
  "disallowed_approvers": ["bouncer-builder"],
  "epics": {
    "existing": {
      "plan_revision": "plan-v1",
      "approved_by": "Mia",
      "slices": ["issues/existing/01-one.md", "issues/existing/02-two.md"]
    }
  },
  "exceptions": []
}
EOF
run_case "repair completing existing partial epic passes" 0 "repaired existing epic" "$d" "$base" "12" "$d/policy.json"

# 4. Unregistered new epic with at least one slice passes via GitHub owner-review gate.
d=$(make_repo unregistered-new)
base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/beta"
printf '# Beta\n' > "$d/issues/beta/epic.md"
printf '# S1\n' > "$d/issues/beta/01-one.md"
git -C "$d" add issues/beta
git -C "$d" commit -qm "add beta"
cat > "$d/policy.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["bouncer-builder"],"epics":{},"exceptions":[]}
EOF
run_case "unregistered new epic with slices passes via owner-review gate" 0 "owner-review gate" "$d" "$base" "13" "$d/policy.json"

# 4b. Unregistered new epic with zero slices fails.
d_empty=$(make_repo unregistered-empty)
base_empty=$(git -C "$d_empty" rev-parse HEAD)
mkdir -p "$d_empty/issues/empty-epic"
printf '# Empty\n' > "$d_empty/issues/empty-epic/epic.md"
git -C "$d_empty" add issues/empty-epic
git -C "$d_empty" commit -qm "add empty epic"
cat > "$d_empty/policy.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["bouncer-builder"],"epics":{},"exceptions":[]}
EOF
run_case "unregistered new epic with zero slices fails" 1 "new epic has no slice files" "$d_empty" "$base_empty" "14" "$d_empty/policy.json"

# 5. New epic with empty approved list fails.
cat > "$d/policy-empty.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["bouncer-builder"],"epics":{"beta":{"plan_revision":"v1","approved_by":"Mia","slices":[]}},"exceptions":[]}
EOF
run_case "new epic with empty approved list fails" 1 "approved slice list is empty" "$d" "$base" "13" "$d/policy-empty.json"

# 6. New epic with differing/extra slice paths fails and names differing path.
cat > "$d/policy-diff.json" <<'EOF'
{"schema_version":1,"disallowed_approvers":["bouncer-builder"],"epics":{"beta":{"plan_revision":"v1","approved_by":"Mia","slices":["issues/beta/01-other.md"]}},"exceptions":[]}
EOF
run_case "new epic with differing paths fails" 1 "unexpected slice paths" "$d" "$base" "13" "$d/policy-diff.json"

# 7. New epic with missing slice + exact Mia exception bound to repo, PR, epic, tree, plan_revision, omissions passes.
d=$(make_repo bound-exception)
base=$(git -C "$d" rev-parse HEAD)
mkdir -p "$d/issues/gamma"
printf '# Gamma\n' > "$d/issues/gamma/epic.md"
printf '# S1\n' > "$d/issues/gamma/01-one.md"
git -C "$d" add issues/gamma
git -C "$d" commit -qm "add partial gamma"
tree=$(git -C "$d" rev-parse 'HEAD^{tree}')
cat > "$d/policy.json" <<EOF
{
  "schema_version": 1,
  "disallowed_approvers": ["bouncer-builder"],
  "epics": {
    "gamma": {
      "plan_revision": "plan-v2",
      "approved_by": "Mia",
      "slices": ["issues/gamma/01-one.md", "issues/gamma/02-two.md"]
    }
  },
  "exceptions": [
    {
      "repository": "$repo_name",
      "pr": 20,
      "epic": "gamma",
      "tree": "$tree",
      "plan_revision": "plan-v2",
      "omitted_slices": ["issues/gamma/02-two.md"],
      "reason": "slice 02 waits for design signoff",
      "approved_by": "Mia",
      "approval_credential": "maintainer"
    }
  ]
}
EOF
run_case "missing slice with bound Mia exception passes" 0 "accepted exception by Mia" "$d" "$base" "20" "$d/policy.json"

# 8a. Copied exception fails on another PR.
run_case "copied exception fails on another PR" 1 "PR mismatch" "$d" "$base" "21" "$d/policy.json"

# 8b. Copied exception fails when candidate tree changes.
printf 'touch\n' >> "$d/issues/gamma/01-one.md"
git -C "$d" commit -qam "change tree"
run_case "copied exception fails on changed tree" 1 "candidate tree mismatch" "$d" "$base" "20" "$d/policy.json"

# 8c. Extra unapproved omission fails even if PR and tree match.
new_tree=$(git -C "$d" rev-parse 'HEAD^{tree}')
cat > "$d/policy-extra-omit.json" <<EOF
{
  "schema_version": 1,
  "disallowed_approvers": ["bouncer-builder"],
  "epics": {
    "gamma": {
      "plan_revision": "plan-v2",
      "approved_by": "Mia",
      "slices": ["issues/gamma/01-one.md", "issues/gamma/02-two.md", "issues/gamma/03-three.md"]
    }
  },
  "exceptions": [
    {
      "repository": "$repo_name",
      "pr": 20,
      "epic": "gamma",
      "tree": "$new_tree",
      "plan_revision": "plan-v2",
      "omitted_slices": ["issues/gamma/02-two.md"],
      "reason": "only slice 02 omitted",
      "approved_by": "Mia",
      "approval_credential": "maintainer"
    }
  ]
}
EOF
run_case "extra omission beyond exception fails" 1 "omitted_slices" "$d" "$base" "20" "$d/policy-extra-omit.json"

# 9. Exception claiming approval through shared builder credential fails.
cat > "$d/policy-builder-cred.json" <<EOF
{
  "schema_version": 1,
  "disallowed_approvers": ["bouncer-builder", "shared-builder"],
  "epics": {
    "gamma": {
      "plan_revision": "plan-v2",
      "approved_by": "Mia",
      "slices": ["issues/gamma/01-one.md", "issues/gamma/02-two.md"]
    }
  },
  "exceptions": [
    {
      "repository": "$repo_name",
      "pr": 20,
      "epic": "gamma",
      "tree": "$new_tree",
      "plan_revision": "plan-v2",
      "omitted_slices": ["issues/gamma/02-two.md"],
      "reason": "self-approved",
      "approved_by": "bouncer-builder",
      "approval_credential": "builder"
    }
  ]
}
EOF
run_case "exception via builder credential fails" 1 "builder/untrusted credential" "$d" "$base" "20" "$d/policy-builder-cred.json"

echo "epic-completeness tests: PASS (12/12)"
