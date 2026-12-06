#!/usr/bin/env bash
# Files the issue files in issues/ as issues on GitHub, and keeps their text up to date. The job
# .github/workflows/issues.yml runs it on GitHub, on main. The workflow file says when.
#
#   scripts/issue-sync.sh [--dry-run]   --dry-run prints what it would do and writes nothing
#
# In order, and nothing is written before step 5:
#   1. It runs scripts/issue-check.sh, and refuses when that fails.
#   2. It reads every issue. When 1000 come back, it refuses: it cannot know that it saw all.
#      It also refuses a planned batch that would reach this limit, before making any changes.
#   3. It finds the issue of each file: the issue whose body ends with the line that names that
#      file. Bodies are compared with carriage returns removed and blank space at the end cut.
#      Any issue that ends with that line counts, whoever wrote it. A job runs this since
#      4 December 2026, and it still does not check the writer. Whether it should is not decided.
#      So a file whose issue is open must not be renamed or renumbered.
#   4. It refuses when two issues end with the line of one file, or when a file with no issue
#      has the title of an open issue, as a renamed file does. The message says the way out:
#      put the old name back, or close that issue and the next run files a new one. Each epic may contain
#      up to 10 slices.
#      When it is to create an issue, it reads the issue types, also in --dry-run, and refuses
#      when one it needs is missing: Epic for an epic.md, Task for a slice.
#   5. It creates each missing issue, the epic before its slices, and updates a title or a body
#      that differs.
#   6. It puts the label no-file on each open issue that belongs to no file, unless it has it.
#   7. It closes, as completed, the open issue of a slice when a commit that origin/main reaches
#      has a line that reads exactly "Closes-slice: <path of the slice file>". On GitHub the
#      job checks out main, so origin/main is the newest commit of main. It does not close an
#      issue that a person reopened, also in the run that the reopen starts, nor one this run
#      created. When there is no origin/main, the clone is shallow or git cannot read the
#      commits, it says that closes were not looked at, and goes on.
#   8. It keeps one status comment on the issue of each slice, open or closed: the comment whose
#      first line is MARK. It names the commit that origin/main reaches and that names the slice
#      (step 7), and the open pull requests that name it in a line "Closes-slice: <path>", each
#      with its note from a line "Slice-note: <text>" when the note may be shown. The list:
#        commit    pull requests  comment there  the list
#        yes       some           yes or no      the commit, then the pull requests
#        yes       none           yes or no      the commit
#        no        some           yes or no      the pull requests
#        no        none           yes            "No open pull request names this slice."
#        not read  some           yes or no      the pull requests, then "The commits on main
#                                                were not read in this run."
#        not read  none           yes            "The commits on main were not read in this run."
#        no or not read, none     no             nothing: no comment is made
#      The commit line ends by saying the issue is closed, or why step 7 kept it open. It never
#      says who closed it. It makes the comment, edits it in place when its text differs, and
#      leaves it when it is the same. A comment counts only when it starts with MARK and the
#      account that runs the job wrote it (gh's viewerDidAuthor). One that another account wrote
#      is never edited; the run prints how many there are. When an issue has such a comment and
#      none of the job's own, the job writes no status there until a person removes it. So if the
#      account that runs the job changes, its old status comments count as another account's,
#      and it writes none on those issues until a person deletes them. With more than one of its
#      own, it keeps the oldest up to date. gh reads only the first 100 comments of an issue and the
#      first 100 commits of a pull request. So no status is decided for an issue with 100
#      comments, and none is written when a pull request has 100 commits. Epics, and issues
#      this run created, get none. When the open pull requests cannot be read, it writes no
#      status and says so. --dry-run prints the text it would write. The form of the comment
#      is a proposal of the planning session, and Mia accepts it by merging.
# The type and the parent are set only when an issue is created. When gh creates the issue and
# then fails to set them, a later run does not repair that.
# It closes only in step 7 and comments only in step 8. It never reopens or deletes an issue or a
# comment, and never removes a label. It prints one line for each file, each label, each close
# and each status comment it writes, then a summary. With no issues/ folder it does nothing.
#
# Every call to gh goes through hub(), so that scripts/tests/issue-sync.sh can put a stand-in in
# its place. A gh call that fails stops the run at once, except gh pr list (step 8). Running it
# again is safe. On its first run on GitHub, on 4 December 2026, gh created the epic and then
# failed: there was no type Epic. The next run made the slices, but the epic kept no type. That is
# why it checks the types first.
#
# It needs jq, and refuses when jq is not installed. gh only fetches the list as JSON, and jq
# reads it, so the tests run the same jq program that runs on GitHub.
#
# Exit code: 0 done, 1 refused or failed, 64 wrong usage.
set -euo pipefail
export LC_ALL=C

MAX_ISSUES=1000
# GitHub refuses gh pr list --json commits for 50 pull requests or more: gh asks for 100 commits
# with 100 authors each, and GitHub counts the possible nodes first. The planning session ran it with
# gh 2.106.0 on 4 December 2026: --limit 100 and 50 failed (1,000,000 and 505,050 nodes, over the
# limit of 500,000), and 49 and 30 passed.
MAX_PRS=30
# gh reads the first 100 commits of each pull request and the first 100 comments of each issue.
MAX_COMMITS=100 MAX_COMMENTS=100
# A status comment lists at most this many pull requests, then says how many more there are.
MAX_LISTED=5
LABEL=no-file
# Step 7 reads the commits this ref reaches, so a run on a branch closes nothing for its work.
MAIN_REF=refs/remotes/origin/main
# The first line of the status comment of a slice's issue (step 8).
MARK='<!-- issue-sync: status. The job keeps this comment. An edit made here is overwritten. -->'
# A note is shown only when it is 1 to 120 of these characters and starts and ends with no space.
# It must also hold no web link ("://" or "www.") and no issue reference "GH-<digits>", in any
# letter case. A commit hash is let through, and GitHub may show it as a link.
NOTE="^[A-Za-z0-9.,:;()'/-]([A-Za-z0-9 .,:;()'/-]{0,118}[A-Za-z0-9.,:;()'/-])?$"

die() {
  echo "issue-sync: $*" >&2
  exit 1
}
usage() {
  echo "usage: scripts/issue-sync.sh [--dry-run]" >&2
  exit 64
}
hub() { gh "$@" < /dev/null; }
# named LINE: true when LINE reads exactly "Closes-slice: <path>" and the path has the form of a
# slice file, and then p is the path. Steps 7 and 8 both use it. The pattern follows NAME in
# scripts/issue-check.sh. The real guard is that the path must be one of the slices this run listed.
named() {
  p=${1#Closes-slice: }
  [ "$p" != "$1" ] && [[ "$p" =~ ^issues/[a-z0-9][a-z0-9-]*/[0-9][0-9]-[a-z0-9][a-z0-9-]*\.md$ ]]
}
b64() { printf '%s' "$1" | base64 | tr -d '\n'; }
# The last line of each body is PRE, the path of the file, then POST.
# shellcheck disable=SC2016 # The backticks are Markdown.
PRE='_This text is kept in `' POST='` on `main`. An edit made here is overwritten._'

case "$#:${1:-}" in
  0:) dry="" ;;
  1:--dry-run) dry="would " ;;
  *) usage ;;
esac
command -v jq > /dev/null || die "jq is not installed, and it is needed. Nothing was done."
cd "$(dirname "$0")/.."
if [ ! -d issues ]; then
  echo "no issues/ folder, nothing to file"
  exit 0
fi
out=$(scripts/issue-check.sh) || { printf '%s\n' "$out" >&2; die "the check fails, so nothing is filed."; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# One line for each issue: number, state, has the label, the path its last line names (or
# nothing), the title and the compared body in base64, the state reason, and of the comments
# whose first line is MARK and that this account wrote: how many, and of the oldest its number
# (or "none") and its compared text in base64, then how many with MARK another account wrote, and
# how many comments came back. gh lists the comments oldest first.
# shellcheck disable=SC2016 # This is jq, and each $ in it is jq's.
hub issue list --state all --limit "$MAX_ISSUES" --json number,title,body,state,labels,stateReason,comments \
  > "$tmp/json" || die "the call gh issue list failed. Nothing was written."
jq -r --arg label "$LABEL" --arg pre "$PRE" --arg post "$POST" --arg mark "$MARK" '
  .[] | ((.body // "") | gsub("\r"; "") | sub("\\s+\\z"; "")) as $b
  | [.comments[]? | select((.body // "") | gsub("\r"; "") | split("\n")[0] == $mark)] as $all
  | ($all | map(select(.viewerDidAuthor == true))) as $c
  | ($b | split("\n") | last // "") as $l
  | [.number, .state, any(.labels[]; .name == $label),
     (if ($l | startswith($pre) and endswith($post)) and ($l | length) > ($pre + $post | length)
      then $l[($pre | length):($l | length) - ($post | length)] else "" end),
     (.title | @base64), ($b | @base64), (.stateReason // ""), ($c | length),
     (($c[0].url // "" | capture("#issuecomment-(?<id>[0-9]+)$").id) // "none"),
     ($c[0].body // "" | gsub("\r"; "") | sub("\\s+\\z"; "") | @base64),
     ($all | length) - ($c | length), (.comments // [] | length)] | @tsv' "$tmp/json" > "$tmp/issues" \
  || die "jq could not read the list that gh issue list gave. Nothing was written."
issue_count=$(awk 'END { print NR }' "$tmp/issues")
[ "$issue_count" -lt "$MAX_ISSUES" ] \
  || die "$MAX_ISSUES issues came back, the limit, so some may be missing. Nothing was written."
dup=$(awk -F '\t' '$4 != "" { n[$4]++; who[$4] = who[$4] " #" $1 }
  END { for (p in n) if (n[p] > 1) print p ":" who[p] }' "$tmp/issues" | sort | head -n 1)
[ -z "$dup" ] || die "the issues${dup#*:} all end with the line of ${dup%%:*}. Nothing was written."
# Step 8 reads the open pull requests: one line for each line of each commit message, oldest
# commit first, "number<tab>line". This is the one gh call that may fail and the run goes on,
# because the job's token may not have the right to read pull requests. Then no status is written, since one
# that says no pull request is open could be false. no_status says why.
no_status=""
# shellcheck disable=SC2016 # This is jq, and each $ in it is jq's.
if ! hub pr list --state open --limit "$MAX_PRS" --json number,commits > "$tmp/prs.json"; then
  no_status="the call gh pr list failed"
elif ! prs=$(jq length "$tmp/prs.json" 2> /dev/null) || ! jq -r '.[] | .number as $n | .commits[]
  | (.messageHeadline // "") + "\n" + (.messageBody // "") | split("\n")[] | "\($n)\t\(.)"' \
  "$tmp/prs.json" > "$tmp/prs" 2> /dev/null; then
  no_status="jq could not read the list that gh pr list gave"
elif ! [[ "$prs" =~ ^[0-9]+$ ]]; then
  no_status="gh pr list printed no list"
elif [ "$prs" -ge "$MAX_PRS" ]; then
  no_status="$MAX_PRS pull requests came back, the limit, so some may be missing"
elif ! most=$(jq '[.[].commits | length] | max // 0' "$tmp/prs.json") || ! [[ "$most" =~ ^[0-9]+$ ]]; then
  no_status="jq could not count the commits of the pull requests"
elif [ "$most" -ge "$MAX_COMMITS" ]; then
  no_status="a pull request came back with $MAX_COMMITS commits, the limit, so some may be missing"
fi

# The plan: one line for each file, "what number path", the epic of a folder before its slices.
for d in issues/*/; do
  case "$d" in issues/_*) continue ;; esac
  for f in "$d"epic.md "$d"[0-9][0-9]-*.md; do if [ -f "$f" ]; then echo "$f"; fi; done
done > "$tmp/files"
creates=0 i=0
while read -r f; do
  i=$((i + 1))
  title=$(head -n 1 "$f")
  title=${title#\#}
  title=${title#"${title%%[![:space:]]*}"}
  printf '%s' "${title%"${title##*[![:space:]]}"}" > "$tmp/$i.title"
  rest=$(tail -n +2 "$f" | tr -d '\r' | sed '/[^[:space:]]/,$!d')
  printf '%s\n\n%s%s%s\n' "${rest%"${rest##*[![:space:]]}"}" "$PRE" "$f" "$POST" > "$tmp/$i.body"
  t64=$(b64 "$(cat "$tmp/$i.title")")
  row=$(awk -F '\t' -v p="$f" '$4 == p { print; exit }' "$tmp/issues")
  if [ -z "$row" ]; then
    clash=$(awk -F '\t' -v t="$t64" '$2 == "OPEN" && $5 == t { printf " #%s", $1 }' "$tmp/issues")
    if [ -n "$clash" ]; then
      printf '%s\n' "issue-sync: $f has no issue, and its title is that of open issue$clash. An issue belongs to its file by the file's path." \
        "Do not rename or renumber a file whose issue is open: put the old name back, or close that issue on GitHub and the next run files a new one. If another file gave up this title in the same change, change one title. Nothing was written." >&2
      exit 1
    fi
    creates=$((creates + 1))
    echo "create - $f $i"
  else
    IFS=$'\t' read -r num _ _ _ was_t was_b _ <<< "$row"
    if [ "$was_t $was_b" = "$t64 $(b64 "$(cat "$tmp/$i.body")")" ]; then
      echo "same $num $f $i"
    else
      echo "update $num $f $i"
    fi
  fi
done < "$tmp/files" > "$tmp/plan"
if [ $((issue_count + creates)) -ge "$MAX_ISSUES" ]; then
  die "$issue_count existing issues and $creates creations would reach the read limit of $MAX_ISSUES. Nothing was written."
fi
awk -F '\t' 'NR == FNR { file[$0] = 1; next } $2 == "OPEN" && $3 == "false" && !($4 in file) { print $1 }' \
  "$tmp/files" "$tmp/issues" > "$tmp/label"
need=$(awk '$1 == "create" { print ($3 ~ /\/epic\.md$/ ? "Epic" : "Task") }' "$tmp/plan" | sort -u)
if [ -n "$need" ]; then
  # shellcheck disable=SC2016 # This is GraphQL, and each $ in it is GraphQL's.
  hub api graphql -F owner='{owner}' -F name='{repo}' -f query='query($owner:String!,$name:String!){
    repository(owner:$owner,name:$name){issueTypes(first:50){nodes{name}}}}' > "$tmp/types" \
    || die "the call gh api graphql for the issue types failed. Nothing was written."
  have=$(jq -r '.data.repository.issueTypes.nodes[].name' "$tmp/types") \
    || die "jq could not read the issue types that gh api graphql gave. Nothing was written."
  for t in $need; do
    grep -qxF "$t" <<< "$have" || die "the issue type $t does not exist, and this run needs it." \
      "The types are: ${have//$'\n'/, }. Add one in the organisation's settings, under Planning, Issue types. Nothing was written."
  done
fi

# Step 7 is decided here, from the table read at the start, before anything is written. A
# commit that MAIN_REF reaches closes a slice when a line of its message reads exactly
# "Closes-slice: <path>". The message comes from outside, so a path counts only when it has the
# form of a slice file and is, letter for letter, one of the slices this run listed. Any other
# line is skipped without a word. "close" lines go to the file close, "kept" lines say why not.
# When git cannot tell which commits MAIN_REF reaches, no_close says why, and nothing is closed.
no_close="" so="so the script cannot tell which commits main holds"
if [ "$(git rev-parse --is-inside-work-tree 2> /dev/null)" != true ]; then
  no_close="this folder is not a git work tree, $so"
elif ! git rev-parse -q --verify "$MAIN_REF^{commit}" > /dev/null; then
  no_close="there is no origin/main here, $so"
elif [ "$(git rev-parse --is-shallow-repository 2> /dev/null)" != false ]; then
  no_close="the clone is shallow, $so"
elif ! git -c log.showSignature=false log -z --format='%H%n%B' -F --grep='Closes-slice: ' "$MAIN_REF" \
  > "$tmp/commits" 2> /dev/null; then
  no_close="git log failed, $so"
fi
: > "$tmp/named"
if [ -z "$no_close" ]; then
  while IFS= read -r -d '' commit; do
    hash=${commit%%$'\n'*}
    [[ "$hash" =~ ^[0-9a-f]{40,64}$ ]] || continue
    while IFS= read -r line; do
      if named "$line"; then printf '%s\t%s\n' "$p" "${hash:0:12}"; fi
    done <<< "${commit#*$'\n'}"
  done < "$tmp/commits" > "$tmp/named"
fi
# The newest commit that names a slice comes first, and only it counts. A slice whose issue
# this run creates has no number yet, so the next run closes it.
awk -F '\t' 'FILENAME == ARGV[1] { split($0, w, " "); if (w[1] != "create") num[w[3]] = w[2]; next }
  FILENAME == ARGV[2] { state[$1] = $2; why[$1] = $7; next }
  ($1 in num) && !seen[$1]++ && state[num[$1]] == "OPEN" {
    n = num[$1]
    if (why[n] == "") print "close", n, $1, $2
    else if (tolower(why[n]) == "reopened") print "kept", n, $1, "reopened by a person, and a person closes it"
    else print "kept", n, $1, "its state reason " why[n] " is not understood, and a person closes it"
  }' "$tmp/plan" "$tmp/issues" "$tmp/named" > "$tmp/close"

# Step 8 is decided here, also from what was read at the start, before anything is written.
# "pr" lines say which pull request names which slice. "note" lines hold a pull request's note,
# or the sentence that says it is not shown, and the last one counts.
# Then for each slice whose issue exists, its text in the file s<number> and one line in the file
# status, "what number path id others foreign". "what" is one of these:
#   comment  no status comment is there, and one is made;
#   edit     the status comment (its number is id) holds other text, and it is edited;
#   same     the status comment already holds this text, and nothing is written;
#   blocked  only another account's comments have the marker, and no status is written;
#   skipped  the issue has 100 comments or more, and no status is written.
# id is "-" when no comment is edited. others counts the job's own other comments with the
# marker, and foreign counts those another account wrote. A slice with no status comment and
# nothing to say gets no line.
: > "$tmp/status"
if [ -z "$no_status" ]; then
  while IFS= read -r row; do
    pr=${row%%$'\t'*} line=${row#*$'\t'}
    [[ "$pr" =~ ^[0-9]+$ ]] || continue
    if named "$line"; then printf 'pr\t%s\t%s\n' "$p" "$pr"; fi
    t=${line#Slice-note: }
    if [ "$t" = "$line" ]; then
      :
    elif [[ "$t" =~ $NOTE ]] && [[ "$t" != *://* ]] && [[ "$t" != *[Ww][Ww][Ww].* ]] \
      && [[ "$t" != *[Gg][Hh]-[0-9]* ]]; then
      printf 'note\t%s\t Note from its commits: %s\n' "$pr" "$t"
    else
      printf 'note\t%s\t A note in its commits was not shown. issues/README.md says which notes are shown.\n' "$pr"
    fi
  done < "$tmp/prs" > "$tmp/work"
  while read -r what num f _; do
    if [ "$what" = create ] || [ "${f##*/}" = epic.md ]; then continue; fi
    read -r state count cid foreign total had <<< "$(awk -F '\t' -v n="$num" '$1 == n { print $2, $8, $9, $11, $12, $10 }' "$tmp/issues")"
    if [ "$total" -ge "$MAX_COMMENTS" ]; then
      echo "skipped $num $f - 0 0"
      continue
    fi
    hash=$(awk -F '\t' -v p="$f" '$1 == p { print $2; exit }' "$tmp/named")
    awk -F '\t' -v p="$f" '$1 == "pr" && $2 == p { print $3 }' "$tmp/work" | sort -nu > "$tmp/prs.of"
    k=$(($(wc -l < "$tmp/prs.of")))
    {
      printf '%s\n\n**Status**\n\n' "$MARK"
      if [ -n "$hash" ]; then
        # Step 7 decides close or kept for every open issue whose slice a commit names, so an
        # open issue with no decision cannot happen today. If it did, the line has no ending.
        end=""
        case "$state $(awk -v n="$num" '$2 == n { print $1, $4 }' "$tmp/close")" in
          CLOSED* | "OPEN close"*) end=" This issue is closed." ;;
          "OPEN kept reopened") end=" A person reopened this issue, and a person closes it." ;;
          "OPEN kept its") end=" The job did not close this issue, because it does not understand its state. A person closes it." ;;
        esac
        # shellcheck disable=SC2016 # The backticks are Markdown.
        printf -- '- Commit `%s` on `main` finishes this slice.%s\n' "$hash" "$end"
      fi
      head -n "$MAX_LISTED" "$tmp/prs.of" | while read -r n; do
        printf -- '- Pull request #%s is open.%s\n' "$n" \
          "$(awk -F '\t' -v n="$n" '$1 == "note" && $2 == n { t = $3 } END { printf "%s", t }' "$tmp/work")"
      done
      if [ "$k" -gt "$MAX_LISTED" ]; then echo "- And $((k - MAX_LISTED)) more open pull requests."; fi
      if [ -z "$hash$no_close" ] && [ "$k" = 0 ]; then echo "- No open pull request names this slice."; fi
      # shellcheck disable=SC2016 # The backticks are Markdown.
      if [ -n "$no_close" ]; then echo '- The commits on `main` were not read in this run.'; fi
    } > "$tmp/s$num"
    if [ "$count" = 0 ] && [ "$foreign" != 0 ]; then
      echo "blocked $num $f - 0 $foreign"
    elif [ "$count" = 0 ]; then
      if [ -n "$hash" ] || [ "$k" != 0 ]; then echo "comment $num $f - 0 0"; fi
    elif [ "$(b64 "$(cat "$tmp/s$num")")" = "$had" ]; then
      echo "same $num $f - $((count - 1)) $foreign"
    else
      [[ "$cid" =~ ^[0-9]+$ ]] || die "the url of the status comment of #$num does not end in a comment number, for $f. Nothing was written."
      echo "edit $num $f $cid $((count - 1)) $foreign"
    fi
  done < "$tmp/plan" > "$tmp/status"
fi

updates=0 same=0 labels=0 epic=""
while read -r what num f i; do
  case "$what" in
    same) same=$((same + 1)) ;;
    update)
      updates=$((updates + 1))
      [ -n "$dry" ] || hub issue edit "$num" --title "$(cat "$tmp/$i.title")" --body-file "$tmp/$i.body" \
        || die "the call gh issue edit $num failed, for $f."
      ;;
    create)
      if [ -n "$dry" ]; then
        :
      elif [ "${f##*/}" = epic.md ]; then
        num=$(hub issue create --title "$(cat "$tmp/$i.title")" --body-file "$tmp/$i.body" --type Epic \
          | tail -n 1) || die "the call gh issue create failed, for $f."
      else
        num=$(hub issue create --title "$(cat "$tmp/$i.title")" --body-file "$tmp/$i.body" --type Task \
          --parent "$epic" | tail -n 1) || die "the call gh issue create failed, for $f."
      fi
      if [ -z "$dry" ]; then
        [[ "${num##*/}" =~ ^[0-9]+$ ]] || die "gh issue create printed '$num' and no issue number, for $f."
        num=${num##*/}
      fi
      ;;
  esac
  [ "${f##*/}" != epic.md ] || epic=$num
  if [ "$what" = same ]; then printf '%-7s #%s  %s\n' same "$num" "$f"; fi
  if [ "$what" = update ]; then printf '%s%-7s #%s  %s\n' "$dry" update "$num" "$f"; fi
  if [ "$what" = create ]; then printf '%s%-7s %s\n' "$dry" create "$f"; fi
done < "$tmp/plan"
while read -r num; do
  if [ -z "$dry" ] && [ "$labels" = 0 ]; then
    hub label create "$LABEL" --description "An open issue that no file in issues/ belongs to" \
      --color ededed --force > /dev/null || die "the call gh label create $LABEL failed."
  fi
  labels=$((labels + 1))
  [ -n "$dry" ] || hub issue edit "$num" --add-label "$LABEL" > /dev/null \
    || die "the call gh issue edit $num --add-label $LABEL failed."
  printf '%s%-7s #%s  %s\n' "$dry" label "$num" "$LABEL"
done < "$tmp/label"
closes=0
if [ -n "$no_close" ]; then
  closes="not read"
  echo "closes not looked at: $no_close."
fi
while read -r what num f why; do
  if [ "$what" = kept ]; then
    printf '%-7s #%s  %s  %s\n' kept "$num" "$f" "$why"
    continue
  fi
  closes=$((closes + 1))
  [ -n "$dry" ] || hub issue close "$num" --reason completed > /dev/null \
    || die "the call gh issue close $num failed, for $f."
  printf '%s%-7s #%s  %s  (commit %s)\n' "$dry" close "$num" "$f" "$why"
done < "$tmp/close"
statuses=0
if [ -n "$no_status" ]; then
  statuses="not read"
  echo "statuses not written: $no_status."
fi
while read -r what num f cid others foreign; do
  if [ "$what" = skipped ]; then
    printf '%-7s #%s  %s  %s\n' skipped "$num" "$f" "$MAX_COMMENTS comments came back, the limit, so its status comment may be missing. No status is decided for it in this run."
    continue
  fi
  if [ "$foreign" != 0 ]; then
    msg="$foreign comment(s) with the marker that this account did not write. The job leaves them."
    [ "$what" != blocked ] || msg="$msg It writes no status for this issue until a person removes them."
    printf '%-7s #%s  %s\n' foreign "$num" "$msg"
  fi
  if [ "$others" != 0 ]; then
    printf '%-7s #%s  %s\n' marker "$num" "has $others other comment(s) with the marker. The job keeps the oldest up to date and deletes none."
  fi
  case "$what" in same | blocked) continue ;; esac
  statuses=$((statuses + 1))
  if [ -n "$dry" ]; then
    :
  elif [ "$what" = comment ]; then
    hub issue comment "$num" --body-file "$tmp/s$num" > /dev/null || die "the call gh issue comment $num failed, for $f."
  else
    hub api -X PATCH "repos/{owner}/{repo}/issues/comments/$cid" -F "body=@$tmp/s$num" > /dev/null \
      || die "the call gh api PATCH for comment $cid failed, for $f."
  fi
  printf '%s%-7s #%s  %s\n' "$dry" status "$num" "$f"
  if [ -n "$dry" ]; then sed 's/^/    /' "$tmp/s$num"; fi
done < "$tmp/status"
echo "issue-sync: ${dry}create $creates, update $updates, label $labels, close $closes, status $statuses, same $same"
