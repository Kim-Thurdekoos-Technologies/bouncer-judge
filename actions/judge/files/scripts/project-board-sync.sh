#!/usr/bin/env bash
# Reconciles approved slice cards on GitHub Project 11 across all open same-repo non-bot PRs.
#   scripts/project-board-sync.sh [--dry-run]
# Expects a checkout of main (checks slice paths exist under issues/ locally).
# State rules: ready PR -> In Review; draft-only PR -> In Progress (including In Review ->
# In Progress); slices with no open PR are untouched; Done cards never move backward; cards
# already in Ready/In Progress/In Review move without approved-to-build while other columns and
# off-board issues require approved-to-build; no-file, blocked-on-mia, and archived cards skip.
# PRs are fetched via REST pulls/{n} + commits?per_page=100 to avoid GraphQL's commit node limit
# and detect GitHub's 250-commit REST cap via .commits. Required env: GH_REPO (owner/repo),
# GH_TOKEN (repo reads via hub()). Optional env: PROJECT_BOARD_TOKEN (Project 11 GraphQL via
# board_hub(); exits 0 with a notice when unset). Bash 3.2+. Exit: 0 ok/skip, 1 fail, 64 usage.
set -euo pipefail
export LC_ALL=C

PROJECT_NUM=11
MAX_OPEN_PRS=30
MAX_SLICES_PER_PR=5
MAX_ISSUES=1000
# Managed footer matching PRE/POST in scripts/issue-sync.sh.
# shellcheck disable=SC2016 # Backticks are Markdown.
PRE='_This text is kept in `' POST='` on `main`. An edit made here is overwritten._'

die() { echo "project-board-sync: $*" >&2; exit 1; }
usage() { echo "usage: scripts/project-board-sync.sh [--dry-run]" >&2; exit 64; }
hub() { gh "$@" < /dev/null; }
board_hub() { GH_TOKEN="$PROJECT_BOARD_TOKEN" gh "$@" < /dev/null; }

dry=0
case "$#:${1:-}" in
  0:) ;;
  1:--dry-run) dry=1 ;;
  *) usage ;;
esac
if [ -z "${PROJECT_BOARD_TOKEN:-}" ]; then
  echo "::notice::PROJECT_BOARD_TOKEN secret is not set; skipping Project $PROJECT_NUM status sync."
  exit 0
fi
command -v jq > /dev/null || die "jq is not installed."
GH_REPO=${GH_REPO:-}
[[ "$GH_REPO" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] \
  || die "GH_REPO must be owner/repo, got: '$GH_REPO'"
owner=${GH_REPO%%/*} repo_name=${GH_REPO#*/}
if [ "$repo_name" = "." ] || [ "$repo_name" = ".." ]; then
  die "GH_REPO repository name cannot be '.' or '..': '$GH_REPO'"
fi

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Scan all open same-repo non-bot PRs; ready PRs beat draft PRs.
hub pr list --repo "$GH_REPO" --state open --limit "$MAX_OPEN_PRS" \
  --json number,isCrossRepository,author > "$tmp/open-prs.json" \
  || die "failed to list open pull requests."
[ "$(jq 'length' "$tmp/open-prs.json")" -lt "$MAX_OPEN_PRS" ] \
  || die "$MAX_OPEN_PRS open pull requests returned, at the limit; refusing incomplete sync."
jq -r '.[] | select((.isCrossRepository | not) and (.author.is_bot | not)) | .number' \
  "$tmp/open-prs.json" > "$tmp/prs.txt"

: > "$tmp/ready-slices.txt"
: > "$tmp/draft-slices.txt"
while IFS= read -r pr_num; do
  [ -n "$pr_num" ] || continue
  [[ "$pr_num" =~ ^[1-9][0-9]*$ ]] || die "unexpected PR number: '$pr_num'"
  hub api "repos/$GH_REPO/pulls/$pr_num" > "$tmp/pr.json" || die "failed to read PR #$pr_num."
  pstate=$(jq -er '.state | strings' "$tmp/pr.json") || die "malformed PR JSON for #$pr_num."
  if [ "$pstate" = "closed" ]; then continue; fi
  [ "$pstate" = "open" ] || die "unexpected PR #$pr_num state: $pstate"
  pdraft=$(jq -er '.draft | booleans | tostring' "$tmp/pr.json") || die "missing draft flag for PR #$pr_num."
  pcommits=$(jq -er '.commits | numbers' "$tmp/pr.json") || die "missing commit count for PR #$pr_num."
  # Case-insensitive repo check so non-canonical GH_REPO casing works locally.
  # shellcheck disable=SC2016 # Single-quoted jq program uses jq variables.
  same_non_bot=$(jq -r --arg repo "$GH_REPO" '
    (((.head.repo.full_name // "") | ascii_downcase) == ($repo | ascii_downcase))
    and ((.user.type // "") != "Bot") | tostring
  ' "$tmp/pr.json")
  if [ "$same_non_bot" != "true" ]; then continue; fi

  hub api --paginate "repos/$GH_REPO/pulls/$pr_num/commits?per_page=100" > "$tmp/commits.json" \
    || die "failed to read commits of PR #$pr_num."
  got=$(jq -rs '[ .[] | .[] ] | length' "$tmp/commits.json") || die "bad commit JSON for PR #$pr_num."
  [ "$got" -ge "$pcommits" ] \
    || die "PR #$pr_num has $pcommits commits but only $got were returned; refusing truncated list."
  jq -rs '[ .[] | .[] | .commit.message // "" ] | .[]' "$tmp/commits.json" | tr -d '\r' \
    | awk '/^Closes-slice: issues\/[a-z0-9][a-z0-9-]*\/[0-9][0-9]-[a-z0-9][a-z0-9-]*\.md$/ { sub(/^Closes-slice: /, ""); print }' \
    | sort -u > "$tmp/pslices.txt"
  scount=$(awk 'END { print NR }' "$tmp/pslices.txt")
  if [ "$scount" -eq 0 ]; then continue; fi
  if [ "$scount" -gt "$MAX_SLICES_PER_PR" ]; then
    echo "::warning::PR #$pr_num names $scount slices (limit $MAX_SLICES_PER_PR); skipping bulk PR."
    continue
  fi
  if [ "$pdraft" = "false" ]; then cat "$tmp/pslices.txt" >> "$tmp/ready-slices.txt"
  else cat "$tmp/pslices.txt" >> "$tmp/draft-slices.txt"; fi
done < "$tmp/prs.txt"

sort -u "$tmp/ready-slices.txt" "$tmp/draft-slices.txt" > "$tmp/all-slices.txt"
if [ ! -s "$tmp/all-slices.txt" ]; then echo "No open slice pull requests; nothing to update."; exit 0; fi

# Map open issues by managed footer (parity with PRE/POST in scripts/issue-sync.sh).
hub issue list --repo "$GH_REPO" --state open --limit "$MAX_ISSUES" \
  --json number,body,labels > "$tmp/issues.json" || die "failed to list open issues."
[ "$(jq 'length' "$tmp/issues.json")" -lt "$MAX_ISSUES" ] \
  || die "$MAX_ISSUES open issues returned, at the limit; refusing incomplete issue map."
# shellcheck disable=SC2016 # Single-quoted jq program uses jq variables.
jq -r --arg pre "$PRE" --arg post "$POST" '
  .[] | ((.body // "") | gsub("\r"; "") | split("\n") | map(select(test("[^ \t]"))) | last // "" | sub("[ \t]+\\z"; "")) as $l
  | select(($l | startswith($pre) and endswith($post)) and ($l | length) > ($pre + $post | length))
  | [$l[($pre | length):($l | length) - ($post | length)], (.number | numbers | tostring),
     (any(.labels[]?; .name == "approved-to-build") | tostring),
     (any(.labels[]?; .name == "no-file" or .name == "blocked-on-mia") | tostring)] | @tsv
' "$tmp/issues.json" > "$tmp/issue-map.tsv" || die "malformed open-issues JSON."
dup=$(awk -F '\t' '{ n[$1]++; who[$1] = who[$1] " #" $2 } END { for (p in n) if (n[p] > 1) print p ":" who[p] }' \
  "$tmp/issue-map.tsv" | sort | head -n 1)
[ -z "$dup" ] || die "duplicate open issues match ${dup%%:*}:${dup#*:}; refusing ambiguous update."

# Resolve Project 11 ID, Status field ID, and option IDs by name once per run.
# shellcheck disable=SC2016 # GraphQL variables use literal $.
q_proj='query($org:String!,$num:Int!){organization(login:$org){projectV2(number:$num){id field(name:"Status"){... on ProjectV2SingleSelectField{id options{id name}}}}}}'
# shellcheck disable=SC2016 # GraphQL variables use literal $.
q_issue='query($owner:String!,$repo:String!,$num:Int!){repository(owner:$owner,name:$repo){issue(number:$num){id state projectItems(first:100){pageInfo{hasNextPage} nodes{id isArchived project{id} fieldValues(first:20){pageInfo{hasNextPage} nodes{... on ProjectV2ItemFieldSingleSelectValue{optionId name field{... on ProjectV2SingleSelectField{id}}}}}}}}}}'
# shellcheck disable=SC2016 # GraphQL variables use literal $.
m_add='mutation($projectId:ID!,$contentId:ID!){addProjectV2ItemById(input:{projectId:$projectId,contentId:$contentId}){item{id}}}'
# shellcheck disable=SC2016 # GraphQL variables use literal $.
m_upd='mutation($projectId:ID!,$itemId:ID!,$fieldId:ID!,$optionId:String!){updateProjectV2ItemFieldValue(input:{projectId:$projectId,itemId:$itemId,fieldId:$fieldId,value:{singleSelectOptionId:$optionId}}){projectV2Item{id}}}'

board_hub api graphql -f query="$q_proj" -f org="$owner" -F num="$PROJECT_NUM" \
  > "$tmp/proj.json" || die "failed to read Project $PROJECT_NUM metadata."
project_id=$(jq -r '.data.organization.projectV2.id // ""' "$tmp/proj.json")
status_field_id=$(jq -r '.data.organization.projectV2.field.id // ""' "$tmp/proj.json")
opt_id() { jq -r --arg n "$1" '.data.organization.projectV2.field.options[]? | select(.name == $n) | .id' "$tmp/proj.json" | head -n 1; }
ready_id=$(opt_id "Ready") in_progress_id=$(opt_id "In Progress")
in_review_id=$(opt_id "In Review") done_id=$(opt_id "Done")
if [ -z "$project_id" ] || [ -z "$status_field_id" ] || [ -z "$ready_id" ] \
  || [ -z "$in_progress_id" ] || [ -z "$in_review_id" ] || [ -z "$done_id" ]; then
  die "Project $PROJECT_NUM is missing Status field or required options (Ready, In Progress, In Review, Done)."
fi

while IFS= read -r slice_path; do
  [ -n "$slice_path" ] || continue
  if [ ! -f "$slice_path" ]; then echo "::warning::Slice file $slice_path does not exist on main; skipping."; continue; fi
  match=$(awk -F '\t' -v p="$slice_path" '$1 == p { print $2 "\t" $3 "\t" $4 }' "$tmp/issue-map.tsv")
  if [ -z "$match" ]; then echo "::warning::No open issue found for $slice_path; skipping."; continue; fi
  IFS=$'\t' read -r issue_num has_approved is_blocked <<< "$match"
  if [ "$is_blocked" = "true" ]; then echo "::warning::Issue #$issue_num ($slice_path) is labeled no-file or blocked-on-mia; skipping."; continue; fi
  target_id=$in_progress_id target_name="In Progress"
  if grep -qxF -- "$slice_path" "$tmp/ready-slices.txt"; then target_id=$in_review_id target_name="In Review"; fi

  board_hub api graphql -f query="$q_issue" -f owner="$owner" -f repo="$repo_name" -F num="$issue_num" \
    > "$tmp/igql.json" || die "failed to query issue #$issue_num on Project $PROJECT_NUM."
  gql_id=$(jq -r '.data.repository.issue.id // ""' "$tmp/igql.json")
  gql_state=$(jq -r '.data.repository.issue.state // ""' "$tmp/igql.json")
  [ -n "$gql_id" ] || die "PROJECT_BOARD_TOKEN could not read issue #$issue_num ($slice_path)."
  if [ "$gql_state" = "CLOSED" ]; then echo "Issue #$issue_num ($slice_path) is CLOSED; skipping."; continue; fi
  [ "$gql_state" = "OPEN" ] || die "unexpected GraphQL state '$gql_state' for issue #$issue_num."
  pi_more=$(jq -er '.data.repository.issue.projectItems.pageInfo.hasNextPage | booleans | tostring' "$tmp/igql.json") \
    || die "malformed projectItems payload for issue #$issue_num."

  # shellcheck disable=SC2016 # Single-quoted jq program uses jq variables.
  jq -er --arg pid "$project_id" --arg fid "$status_field_id" '
    (.data.repository.issue.projectItems.nodes | arrays) as $nodes
    | ([ $nodes[] | select(. != null and .project.id == $pid) ] | first) as $it
    | if $it == null then ""
      else
        ($it.id | strings | select(length > 0)) as $iid
        | ($it.isArchived | booleans | tostring) as $arch
        | ($it.fieldValues.pageInfo.hasNextPage | booleans | tostring) as $more
        | ($it.fieldValues.nodes | arrays) as $fv
        | ([ $fv[] | select(. != null and (.field.id // "") == $fid) ] | first) as $sv
        | ($iid, $arch, $more, ($sv.optionId // ""), ($sv.name // ""))
      end
  ' "$tmp/igql.json" > "$tmp/item.txt" || die "malformed project item fields for issue #$issue_num."

  item_id="" is_archived="false" fv_more="false" cur_status="" cur_name=""
  { IFS= read -r item_id; IFS= read -r is_archived; IFS= read -r fv_more; IFS= read -r cur_status; IFS= read -r cur_name; } < "$tmp/item.txt" || true
  if [ -n "$item_id" ]; then
    if [ "$is_archived" = "true" ]; then echo "::warning::Issue #$issue_num ($slice_path) is archived on Project $PROJECT_NUM; skipping."; continue; fi
    if [ -z "$cur_status" ] && [ "$fv_more" = "true" ]; then die "issue #$issue_num has >20 field values on Project $PROJECT_NUM; refusing uncertain read."; fi
    if [ "$cur_status" = "$done_id" ] || [ "$cur_name" = "Done" ]; then echo "Issue #$issue_num ($slice_path) is already Done; leaving untouched."; continue; fi
    if [ "$cur_status" != "$ready_id" ] && [ "$cur_status" != "$in_progress_id" ] \
      && [ "$cur_status" != "$in_review_id" ] && [ "$has_approved" != "true" ]; then
      echo "::warning::Issue #$issue_num ($slice_path) is in '${cur_name:-unset}' without approved-to-build; skipping."; continue
    fi
  else
    [ "$pi_more" != "true" ] || die "issue #$issue_num has >100 project memberships; refusing duplicate add."
    if [ "$has_approved" != "true" ]; then echo "::warning::Issue #$issue_num ($slice_path) is not on Project $PROJECT_NUM and lacks approved-to-build; skipping."; continue; fi
    if [ "$dry" = 1 ]; then echo "would add issue #$issue_num ($slice_path) to Project $PROJECT_NUM and set '$target_name'."; continue; fi
    board_hub api graphql -f query="$m_add" -f projectId="$project_id" -f contentId="$gql_id" > "$tmp/add.json" \
      || die "failed to add issue #$issue_num to Project $PROJECT_NUM."
    item_id=$(jq -r '.data.addProjectV2ItemById.item.id // ""' "$tmp/add.json")
    [ -n "$item_id" ] || die "addProjectV2ItemById returned no item id for issue #$issue_num."
  fi
  if [ "$cur_status" = "$target_id" ]; then echo "Issue #$issue_num ($slice_path) is already $target_name; no change."; continue; fi
  if [ "$dry" = 1 ]; then echo "would move issue #$issue_num ($slice_path) from '${cur_name:-unset}' to '$target_name' on Project $PROJECT_NUM."; continue; fi
  board_hub api graphql -f query="$m_upd" -f projectId="$project_id" -f itemId="$item_id" \
    -f fieldId="$status_field_id" -f optionId="$target_id" > "$tmp/upd.json" \
    || die "failed to update Project $PROJECT_NUM status for issue #$issue_num."
  jq -e '.data.updateProjectV2ItemFieldValue.projectV2Item.id | strings | length > 0' "$tmp/upd.json" > /dev/null \
    || die "updateProjectV2ItemFieldValue returned no item id for issue #$issue_num."
  echo "Moved issue #$issue_num ($slice_path) from '${cur_name:-unset}' to '$target_name' on Project $PROJECT_NUM."
done < "$tmp/all-slices.txt"
