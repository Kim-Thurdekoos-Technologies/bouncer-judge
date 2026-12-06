#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2317 # The backticks are Markdown. check runs the functions.
# Tests scripts/issue-sync.sh in a repository made for the purpose (scripts/tests/lib.sh). A
# stand-in for gh is put first on PATH. It keeps a small made-up list of issues in a JSON file,
# prints that file as the list, and writes down how it was called.
# Nothing here uses the network.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"
# The script reads the commits that HEAD reaches, so the repository gets one that names nothing.
git commit -q --allow-empty -m "The first commit"
git update-ref refs/remotes/origin/main HEAD

export GH_FAKE="$tmp/gh"
mkdir -p "$tmp/bin" "$GH_FAKE"
cat > "$tmp/bin/gh" << 'EOF'
#!/usr/bin/env bash
# Every call goes to log, which a section may empty, and to all, which is never emptied.
line=$({ printf 'gh'; printf ' [%s]' "$@" | tr '\n' ' '; echo; })
echo "$line" >> "$GH_FAKE/log"
echo "$line" >> "$GH_FAKE/all"
what="$1 $2" num=${3:-} path=${4:-} j="$GH_FAKE/issues.json" all="" limit=30 force="" json=""
# A call that holds the text in the file fail, when there is one, fails.
[ ! -s "$GH_FAKE/fail" ] || [[ "$*" != *"$(cat "$GH_FAKE/fail")"* ]] || exit 1
put() { jq "$@" "$j" > "$j.new" && mv "$j.new" "$j"; }
# field CHANGE VALUE: change issue $num with jq, where $v is VALUE.
field() { put --argjson n "$num" --arg v "$2" "map(if .number == \$n then $1 else . end)"; }
while [ $# -gt 0 ]; do
  case "$1" in
    --title) title=$2 ;;
    --parent) [ -n "$2" ] || { echo "the stand-in for gh refuses an empty --parent" >&2; exit 1; } ;;
    --body-file) body=$(cat "$2") ;;
    -F) [[ "$2" != body=@* ]] || body=$(cat "${2#body=@}") ;;
    --add-label) label=$2 ;;
    --reason) reason=$2 ;;
    --state) state=$2 && [ "$2" != all ] || all=1 ;;
    --limit) limit=$2 ;;
    --force) force=1 ;;
    --json) json=$2 ;;
  esac
  shift
done
# Like the real gh, it prints only the fields that --json names, and fails on a field it does not
# know. only FIELD...: the fields that the call may name. A stored issue that has no stateReason
# prints "": on the real repository, gh issue list --json stateReason printed "stateReason":""
# for an open issue that was never closed (the orchestrator ran it on 4 December 2026).
only() {
  [ -n "$json" ] || { echo "the stand-in for gh wants --json for $what" >&2; exit 1; }
  for f in ${json//,/ }; do
    [[ " $* " == *" $f "* ]] || { echo "the stand-in for gh does not know the field $f" >&2; exit 1; }
  done
}
PICK='($fields | split(",")) as $f | map(with_entries(select(.key as $k | $f | index($k))))'
case "$what" in
  "issue list")
    only number title body state labels stateReason comments
    jq --argjson n "$limit" --arg all "$all" --arg fields "$json" \
      '(if $all == "" then map(select(.state == "OPEN")) else . end) | .[:$n]
      | map(.stateReason = (.stateReason // "") | .comments = (.comments // []))'" | $PICK" "$j"
    ;;
  "pr list")
    [ -e "$GH_FAKE/prs.json" ] || exit 1
    only number commits
    # Like GitHub, it refuses commits for 50 pull requests or more (see MAX_PRS in the script).
    if [[ ",$json," == *,commits,* ]] && [ "$limit" -ge 50 ]; then
      echo "GraphQL: This query requests up to 505,050 possible nodes which exceeds the maximum limit of 500,000." >&2
      exit 1
    fi
    # Like the real gh, it lists the open ones unless --state says another. A stored one is open
    # unless it has a state.
    jq --argjson n "$limit" --arg fields "$json" --arg s "${state:-open}" '[.[] | select($s == "all"
      or ((.state // "OPEN") | ascii_downcase) == $s)] | .[:$n] | '"$PICK" "$GH_FAKE/prs.json" 2> /dev/null \
      || cat "$GH_FAKE/prs.json"
    ;;
  "issue comment")
    id=$(($(cat "$GH_FAKE/id" 2> /dev/null || echo 100) + 1)) && echo "$id" > "$GH_FAKE/id"
    # When the file foreign exists, a comment it makes comes back as another account's.
    mine=true && [ ! -e "$GH_FAKE/foreign" ] || mine=false
    field ".comments = ((.comments // []) + [{body: \$v, url: \"https://example.invalid/issues/\(.number)#issuecomment-$id\", viewerDidAuthor: $mine}])" "$body"
    ;;
  "api -X")
    id=${path##*/} && grep -qF "#issuecomment-$id\"" "$j" || exit 1
    put --arg id "#issuecomment-$id" --arg v "$body" 'map(.comments |= ((. // []) | map(if (.url | endswith($id)) then .body = $v else . end)))'
    ;;
  "issue create")
    num=$(jq 'map(.number) | (max // 0) + 1' "$j")
    put --argjson n "$num" '. + [{number: $n, title: "", body: "", state: "OPEN", labels: []}]'
    field '.title = ($v | gsub("^\\s+|\\s+$"; ""))' "$title"
    field '.body = $v' "$body"
    if [ -e "$GH_FAKE/print" ]; then cat "$GH_FAKE/print"; else echo "https://example.invalid/issues/$num"; fi
    ;;
  "api graphql")
    if [ -s "$GH_FAKE/types.json" ]; then cat "$GH_FAKE/types.json"; exit; fi
    jq -R . "$GH_FAKE/types" | jq -s '{data: {repository: {issueTypes: {nodes: map({name: .})}}}}'
    ;;
  "issue edit")
    [ -z "${title:-}" ] || field '.title = ($v | gsub("^\\s+|\\s+$"; ""))' "$title"
    [ -z "${body:-}" ] || field '.body = $v' "$body"
    [ -z "${label:-}" ] || field '.labels += [{name: $v}]' "$label"
    ;;
  "issue close")
    field '.state = "CLOSED" | .stateReason = ($v | ascii_upcase)' "$reason"
    ;;
  "label create")
    if [ -z "$force" ] && grep -qxF -- "$num" "$GH_FAKE/labels" 2> /dev/null; then exit 1; fi
    echo "$num" >> "$GH_FAKE/labels"
    ;;
  *) echo "the stand-in for gh does not know: $what" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH"
printf '%s\n' Task Epic Bug > "$GH_FAKE/types"

sync() { scripts/issue-sync.sh "$@"; }
writes() { grep -v -c -e '\[issue\] \[list\]' -e '\[pr\] \[list\]' -e '\[api\] \[graphql\]' "$GH_FAKE/log"; }
calls() { grep -c . "$GH_FAKE/log"; }
# made_with TITLE TEXT: the call that made the issue TITLE holds TEXT.
made_with() { grep -F "[create] [--title] [$1]" "$GH_FAKE/log" | grep -qF -- "$2"; }
foot() { printf '_This text is kept in `issues/parse/%s` on `main`. An edit made here is overwritten._' "$1"; }
issue() { jq -r --argjson n "$1" ".[] | select(.number == \$n) | $2" "$GH_FAKE/issues.json"; }
# made_up: an open issue with no file, a closed one, and an open one that has the label.
made_up() {
  jq -n '[{number: 1, title: "Old work", body: "", state: "OPEN", labels: []},
    {number: 2, title: "Done work", body: "", state: "CLOSED", labels: []},
    {number: 3, title: "Marked", body: "Words", state: "OPEN", labels: [{name: "no-file"}]}]' \
    > "$GH_FAKE/issues.json"
  : > "$GH_FAKE/log"
}
# epic FILE TITLE and slice FILE TITLE [OUTCOME] write an issue file that passes the check.
epic() {
  printf '# %s\n\n## Outcome\n\nThe rules file is read.\n\n## Decision\n\nRules live in one file.\n\n## Done when\n\n- a `1`\n- b `2`\n- c `3`\n\n## Not in this epic\n\n- Writing rules.\n\n## Open questions for Mia\n\n- Which file?\n' \
    "$2" > "$1"
}
slice() {
  printf '# %s\n\n## Outcome\n\n%s\n\n## Done when\n\n- run `x`\n\n## Not in this slice\n\n- Writing rules.\n\n## Read first\n\n- docs/development.md\n' \
    "$2" "${3:-The rule is read.}" > "$1"
}
fresh() {
  rm -rf issues
  mkdir -p issues/parse issues/_templates
  echo "# What this folder is" > issues/README.md
  echo "anything" > issues/_templates/slice.md
  epic issues/parse/epic.md "Read the rules"
  slice issues/parse/01-read.md "Read one rule"
  slice issues/parse/02-write.md "Write one rule"
}

echo "usage, and when it must refuse before it writes"
made_up
check 64 "an unknown word is wrong usage" sync --other
check 64 "a word after --dry-run is wrong usage" sync --dry-run more
check 0 "no issues/ folder: nothing to file, and gh is not called" sync
says "nothing to file"
check 0 "  so the log is empty" test "$(calls)" = 0
fresh
slice issues/parse/02-write.md "Write one rule."
check 1 "a failing check refuses, and gh is not called" sync
says "the check fails"
check 0 "  so the log is empty" test "$(calls)" = 0
fresh
jq -n '[range(1; 1001) | {number: ., title: "t\(.)", body: "", state: "OPEN", labels: []}]' \
  > "$GH_FAKE/issues.json"
check 1 "1000 issues refuse" sync
says "1000 issues"
check 0 "  and nothing was written" test "$(writes)" = 0
jq 'del(.[0])' "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 1 "a batch crossing the issue read limit refuses before writes" sync
says "999 existing issues and 3 creations would reach the read limit of 1000"
check 0 "  and nothing was written" test "$(writes)" = 0
jq '.[:997]' "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 1 "a batch that reaches the limit exactly also refuses in dry run" sync --dry-run
jq '.[:996]' "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a batch ending at 999 issues passes" sync --dry-run
jq -n --arg b "$(foot 01-read.md)" '[{number: 7, title: "A", body: $b, state: "OPEN", labels: []},
  {number: 9, title: "B", body: $b, state: "CLOSED", labels: []}]' > "$GH_FAKE/issues.json"
check 1 "two issues that end with the line of one file refuse" sync
says "#7 #9"
check 0 "  and nothing was written" test "$(writes)" = 0
made_up
slice issues/parse/02-write.md "Old work"
jq '. + [{number: 8, title: "Old work", body: "", state: "OPEN", labels: []}]' "$GH_FAKE/issues.json" \
  > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 1 "a new file with the title of open issues made by hand refuses" sync
says "issues/parse/02-write.md has no issue, and its title is that of open issue #1 #8."
says "close that issue on GitHub and the next run files a new one"
check 0 "  and nothing was written" test "$(writes)" = 0
jq 'map(.state = "CLOSED")' "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "after those issues are closed, the run passes" sync
check 0 "  and makes a new issue for the file" made_with "Old work" "[--type] [Task]"
made_up
slice issues/parse/02-write.md "Done work"
check 0 "the title of a closed issue does not refuse" sync --dry-run

echo "a first run"
made_up
fresh
check 0 "--dry-run passes" sync --dry-run
cp "$tmp/out" "$tmp/dry"
check 0 "  and writes nothing" test "$(writes)" = 0
check 0 "the run passes" sync
says "create  issues/parse/epic.md"
check 0 "  and prints what --dry-run printed, without would" \
  test "$(sed 's/would //' "$tmp/dry")" = "$(cat "$tmp/out")"
check 0 "the epic is made first, then each slice as a task under it" \
  test "$(sed -n 's/.*\[create\] \[--title\] \[\([^]]*\)\].*\[--type\] /\1 /p' "$GH_FAKE/log")" \
  = "Read the rules [Epic]
Read one rule [Task] [--parent] [4]
Write one rule [Task] [--parent] [4]"
check 0 "the last line of a body names its file" test "$(issue 5 .body | tail -n 1)" \
  = '_This text is kept in `issues/parse/01-read.md` on `main`. An edit made here is overwritten._'
check 0 "  after a blank line, and the body starts with the first heading" \
  test "$(issue 5 .body | head -n 1)|$(issue 5 .body | tail -n 2 | head -n 1)" = "## Outcome|"
check 0 "the open issue with no file got the label" test "$(issue 1 '.labels[].name')" = no-file
check 0 "  once, and the closed one and the one that has it did not" \
  test "$(grep -c -F -- '[--add-label]' "$GH_FAKE/log")" = 1
check 0 "the label was made first" grep -qF 'gh [label] [create] [no-file]' "$GH_FAKE/log"

echo "a second run"
before=$(writes)
check 0 "with nothing changed it passes" sync
says "same    #4  issues/parse/epic.md"
check 0 "  and makes no call that writes" test "$(writes)" = "$before"
jq '(.[] | select(.number == 5) | .body) |= (gsub("\n"; "\r\n") + "  \n\n")' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a body that differs only by carriage returns and blank space at the end is same" sync
check 0 "  and makes no call that writes" test "$(writes)" = "$before"
slice issues/parse/02-write.md "Write two rules"
slice issues/parse/01-read.md "Read one rule" "The rule is read twice."
check 0 "--dry-run with two changes passes" sync --dry-run
says "would update  #5  issues/parse/01-read.md"
check 0 "  and makes no call that writes" test "$(writes)" = "$before"
check 0 "a changed title and a changed body pass" sync
says "update  #6  issues/parse/02-write.md"
check 0 "  and the two are updated, and nothing else is written" \
  test "$(writes)" = "$((before + 2))"
check 0 "  with the new title" test "$(issue 6 .title)" = "Write two rules"
check 0 "  and the new body" grep -qF "The rule is read twice." <(issue 5 .body)
check 0 "the epic is not updated" test "$(grep -c -F '[edit] [4]' "$GH_FAKE/log")" = 0
slice issues/parse/02-write.md "Write two rules  "
check 0 "a title with blank space at the end passes" sync
check 0 "  and is same, as GitHub keeps it without the space" test "$(writes)" = "$((before + 2))"
slice issues/parse/03-more.md "One more rule"
check 0 "a slice added under an epic that has an issue passes" sync
check 0 "  and is made under that epic" made_with "One more rule" "[--type] [Task] [--parent] [4]"
before=$(writes)
printf '#   Read one rule\n' > "$tmp/f" && tail -n +2 issues/parse/01-read.md >> "$tmp/f"
mv "$tmp/f" issues/parse/01-read.md
check 0 "a title with spaces after the # passes" sync
check 0 "  and is same" test "$(writes)" = "$before"
jq 'map(if .number == 4 then .state = "CLOSED" else . end)' "$GH_FAKE/issues.json" > "$tmp/j" \
  && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a closed issue still belongs to its file" sync
check 0 "  so nothing is written" test "$(writes)" = "$before"
mv issues/parse/02-write.md issues/parse/04-write.md
check 1 "a renamed file whose issue is open refuses" sync
says "its title is that of open issue #6. An issue belongs to its file by the file's path."
says "Do not rename or renumber a file whose issue is open: put the old name back"
check 0 "  and nothing was written" test "$(writes)" = "$before"

echo "a run when an issue was opened or edited by hand"
echo '[]' > "$GH_FAKE/issues.json"
fresh
check 0 "the files are filed" sync
jq '. + [{number: 9, title: "By hand", body: "Words", state: "OPEN", labels: []}]' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "an issue opened by hand, with no file, passes" sync
says "label   #9  no-file"
check 0 "  and only the label is written: it is made, and put on #9" \
  test "$(writes):$(grep -c -F '[edit] [9] [--add-label] [no-file]' "$GH_FAKE/log")" = "2:1"
was=$(issue 2 .body)
jq --arg b "Changed by hand.

$(foot 01-read.md)" 'map(if .number == 2 then .body = $b else . end)' "$GH_FAKE/issues.json" \
  > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "a body changed by hand passes" sync
says "update  #2  issues/parse/01-read.md"
check 0 "  and the file's text is written back" test "$(issue 2 .body)" = "$was"
jq 'map(if .number == 2 then .body = "Changed by hand." else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 1 "an open issue that lost its last line and kept the file's title refuses" sync
says "issues/parse/01-read.md has no issue, and its title is that of open issue #2."
check 0 "  and nothing was written" test "$(writes)" = 0
jq 'map(if .number == 2 then .body = "Changed by hand." | .title = "New by hand" else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "an open issue that lost its last line and its title passes" sync
says "create  issues/parse/01-read.md"
says "label   #2  no-file"
check 0 "  and #2 keeps the hand-made text" \
  test "$(issue 2 .title)|$(issue 2 .body)" = "New by hand|Changed by hand."
check 0 "  and three calls write: the new issue, the label made and the label put on #2" \
  test "$(writes)" = 3
check 0 "  and the new issue is a task under the epic" \
  made_with "Read one rule" "[--type] [Task] [--parent] [1]"
# The stand-in gave number 10 to the issue that the step before filed for 01-read.md.
jq 'map(if .number == 10 then .body = "Changed by hand." | .state = "CLOSED" else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "a closed issue that lost its last line, with the file's title, passes" sync
says "create  issues/parse/01-read.md"
check 0 "  and the closed one is not edited and gets no label" \
  test "$(grep -c -F '[edit] [10]' "$GH_FAKE/log")|$(issue 10 '.labels | length')" = "0|0"

echo "the label"
fresh
jq -n --arg a "$(foot 09-gone.md)" --arg b "$(foot 01-read.md)" \
  '[{number: 1, title: "Gone", body: $a, state: "OPEN", labels: []},
  {number: 2, title: "After", body: ($b + "\nMore."), state: "OPEN", labels: []},
  {number: 3, title: "Empty", body: ($a | sub("issues/parse/09-gone.md"; "")), state: "OPEN", labels: []}]' \
  > "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "a run with three issues to label, and a label that exists, passes" sync
check 0 "the one whose file is gone, the one with text after the last line and the one with no path get it" \
  test "$(sed -n 's/.*\[edit\] \[\([0-9]*\)\] \[--add-label\].*/\1/p' "$GH_FAKE/log" | tr '\n' ' ')" = "1 2 3 "
check 0 "the label is made once, before the first is labelled" \
  test "$(grep -o -E 'label\] \[create|add-label' "$GH_FAKE/log" | tr '\n' ' ')" = "label] [create add-label add-label add-label "

echo "how many it creates"
echo '[]' > "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
fresh
for n in 03 04 05 06 07 08 09 10; do slice "issues/parse/$n-s.md" "Slice $n"; done
mkdir issues/more
epic issues/more/epic.md "More rules"
slice issues/more/01-more.md "More one"
mkdir issues/third
epic issues/third/epic.md "A third epic"
slice issues/third/01-third.md "A third task"
check 0 "three epics and their slices sync in one run" sync
check 0 "  and 15 issues were made" test "$(jq length "$GH_FAKE/issues.json")" = 15
check 0 "  each slice under its own epic" test "$(sed -n 's/.*\[Task\] \[--parent\] \[\([0-9]*\)\].*/\1/p' \
  "$GH_FAKE/log" | uniq -c | awk '{ printf "%s:%s ", $1, $2 }')" = "1:1 10:3 1:14 "

echo "the issue types"
fresh
creates() { grep -c -F '[create]' "$GH_FAKE/log"; }
for dry in "" --dry-run; do
  echo '[]' > "$GH_FAKE/issues.json"
  : > "$GH_FAKE/log"
  printf '%s\n' Task Bug Feature > "$GH_FAKE/types"
  check 1 "with no type Epic and an epic to create, ${dry:-a run} refuses" sync $dry
  says "the issue type Epic does not exist"
  says "The types are: Task, Bug, Feature. Add one in the organisation's settings, under Planning, Issue types."
  check 0 "  and nothing was created" test "$(creates)" = 0
done
jq -n --arg b "$(foot epic.md)" '[{number: 1, title: "Read the rules", body: $b, state: "OPEN", labels: []}]' \
  > "$GH_FAKE/issues.json"
printf '%s\n' Epic Bug Tasks > "$GH_FAKE/types"
: > "$GH_FAKE/log"
check 1 "with no type Task and only slices to create, it refuses" sync
says "the issue type Task does not exist"
check 0 "  and nothing was created" test "$(creates)" = 0
echo '[]' > "$GH_FAKE/issues.json"
check 1 "with no type Task and an epic and slices to create, it refuses" sync
says "the issue type Task does not exist"
jq -n --arg b "$(foot epic.md)" '[{number: 1, title: "Read the rules", body: $b, state: "OPEN", labels: []}]' \
  > "$GH_FAKE/issues.json"
printf '%s\n' Epic Task > "$GH_FAKE/types"
: > "$GH_FAKE/log"
check 0 "with both types, it creates the slices" sync
check 0 "  two of them" test "$(creates)" = 2
: > "$GH_FAKE/types"
: > "$GH_FAKE/log"
check 0 "with nothing to create, a missing type does not refuse" sync
check 0 "  and the types are not read" test "$(grep -c -F '[graphql]' "$GH_FAKE/log")" = 0
echo '[]' > "$GH_FAKE/issues.json"
printf '%s\n' Task Epic Bug > "$GH_FAKE/types"
echo "issueTypes" > "$GH_FAKE/fail"
check 1 "a failing call for the types refuses" sync
says "the call gh api graphql for the issue types failed"
check 0 "  and nothing was created" test "$(creates)" = 0
rm "$GH_FAKE/fail"
echo '{"data": {"repository": null}}' > "$GH_FAKE/types.json"
check 1 "an answer with no types in it refuses" sync
says "jq could not read the issue types"
check 0 "  and nothing was created" test "$(creates)" = 0
rm "$GH_FAKE/types.json"

echo "when gh fails"
echo '[]' > "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
fresh
echo "Read one rule" > "$GH_FAKE/fail"
check 1 "a failing gh call stops the run" sync
says "the call gh issue create failed, for issues/parse/01-read.md"
check 0 "  at once" test "$(grep -c -F '[create]' "$GH_FAKE/log")" = 2
rm "$GH_FAKE/fail"
check 0 "running it again is safe" sync
check 0 "  and makes each issue once" test "$(jq length "$GH_FAKE/issues.json")" = 3
for printed in "" "Created"; do
  echo '[]' > "$GH_FAKE/issues.json"
  : > "$GH_FAKE/log"
  echo "$printed" > "$GH_FAKE/print"
  check 1 "gh issue create that prints '$printed' and no number stops the run" sync
  says "gh issue create printed '$printed' and no issue number, for issues/parse/epic.md"
  check 0 "  at once" test "$(grep -c -F '[create]' "$GH_FAKE/log")" = 1
done
rm "$GH_FAKE/print"
mkdir "$tmp/nojq"
ln -s "$(command -v bash)" "$(command -v dirname)" "$tmp/nojq/"
check 1 "with no jq it refuses" env PATH="$tmp/nojq" "$(command -v bash)" scripts/issue-sync.sh
says "jq is not installed"

echo "closing a slice"
check 0 "the sections above close nothing" test "$(grep -c -F '[close]' "$GH_FAKE/all")" = 0
echo '[]' > "$GH_FAKE/issues.json"
fresh
scripts/issue-sync.sh > /dev/null
cp "$GH_FAKE/issues.json" "$tmp/base.json"
first=$(git rev-parse HEAD)
# start: main and origin/main hold only the first commit, and the epic #1 and the slices #2 and
# #3 are open.
start() {
  git checkout -q main && git reset -q --soft "$first" && git update-ref refs/remotes/origin/main "$first"
  cp "$tmp/base.json" "$GH_FAKE/issues.json"
  : > "$GH_FAKE/log"
}
# say: a commit on HEAD with the message on stdin, kept as it is written, and origin/main moved
# to it. put does the same and leaves origin/main where it is.
put() { git commit -q --allow-empty --cleanup=verbatim -F -; }
say() { put && git update-ref refs/remotes/origin/main HEAD; }
# ran: run the script quietly, then print the numbers it closed.
ran() { scripts/issue-sync.sh > /dev/null && closed; }
closed() { sed -n 's/.*\[issue\] \[close\] \[\([0-9]*\)\].*/\1/p' "$GH_FAKE/log" | tr '\n' ' '; }
reason() {
  jq --argjson n "$1" --arg v "$2" 'map(if .number == $n then .stateReason = $v else . end)' \
    "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
}
start
printf 'Read one rule\n\nCloses-slice: issues/parse/01-read.md\n' | say
check 0 "--dry-run with a commit that closes a slice passes" sync --dry-run
says "would close   #2  issues/parse/01-read.md  (commit $(git rev-parse --short=12 HEAD))"
says "issue-sync: would create 0, update 0, label 0, close 1, status not read, same 3"
check 0 "  and writes nothing" test "$(writes)" = 0
check 0 "the run passes" sync
says "close   #2  issues/parse/01-read.md  (commit $(git rev-parse --short=12 HEAD))"
says "issue-sync: create 0, update 0, label 0, close 1, status not read, same 3"
check 0 "  and closes the issue with one call, and writes nothing else" \
  test "$(grep -x -F 'gh [issue] [close] [2] [--reason] [completed]' "$GH_FAKE/log")|$(writes)" \
  = "gh [issue] [close] [2] [--reason] [completed]|1"
check 0 "  so the issue is closed" test "$(issue 2 .state)" = CLOSED
: > "$GH_FAKE/log"
check 0 "a second run passes" sync
says "close 0, status not read, same 3"
check 0 "  and makes no call that writes" test "$(writes)" = 0
start
printf 'Read one rule\n\nSome words.\nCloses-slice: issues/parse/01-read.md\nMore words.\n\nCo-Authored-By: x\n' | say
printf 'Again\n\nCloses-slice: issues/parse/01-read.md\n' | say
check 0 "a line in the middle of a message, named by two commits, passes" sync
says "close   #2  issues/parse/01-read.md  (commit $(git rev-parse --short=12 HEAD))"
check 0 "  and closes once" test "$(closed)" = "2 "
start
printf 'Closes-slice: issues/parse/01-read.md\n' | say
check 0 "a message whose only line, the subject, is the line closes the slice" test "$(ran)" = "2 "
start
printf 'Both\n\nCloses-slice: issues/parse/01-read.md\nCloses-slice: issues/parse/02-write.md\n' | say
check 0 "one message that names two slices closes both" sync
check 0 "  each once" test "$(closed)" = "2 3 "
for line in " Closes-slice: issues/parse/01-read.md" "Closes-slice: issues/parse/01-read.md and more" \
  "Closes-slice: issues/parse/01-read.md " "Closes-slice:  issues/parse/01-read.md" \
  "Closes-slice:issues/parse/01-read.md" "Closes-slice: issues/parse/01-read.md"$'\r' \
  "Closes: issues/parse/01-read.md" "closes-slice: issues/parse/01-read.md" \
  "CLOSES-SLICE: issues/parse/01-read.md" "Closes-slice: issues/parse/epic.md" \
  "Closes-slice: issues/parse/09-gone.md" "Closes-slice: issues/_templates/slice.md" \
  "Closes-slice: ./issues/parse/01-read.md" "Closes-slice: issues/parse/../parse/01-read.md" \
  "Closes-slice: issues/parse/01-read.md'; touch '$tmp/ran" "Closes-slice: \"issues/parse/01-read.md\"" \
  "Closes-slice: issues/parse/\$(touch $tmp/ran)01-read.md" "Closes-slice: issues/parse/\`touch $tmp/ran\`.md" \
  "Closes-slice: issues\\parse\\01-read.md" "Closes-slice: issues/parse/01-read.md\\" \
  "Closes-slice: issues/parse/$(printf '%05000d' 1).md" \
  "Closes-slice: nothing"$'\n'"issues/parse/01-read.md" "Closes-slice: issues/parse/01-read.md"$'\t'"junk"; do
  start
  printf 'Words\n\n%s\n' "$line" | say
  check 0 "no close for: $(printf '%q' "${line:0:80}")" test "$(ran)" = ""
  printf '%s\n' "$line" >> "$tmp/bad"
done
start
{ printf 'All\n\n' && cat "$tmp/bad" && echo "Closes-slice: issues/parse/02-write.md"; } | say
check 0 "a message with all those lines and one good line closes only the good one" test "$(ran)" = "3 "
check 1 "  and no line ran anything" test -e "$tmp/ran"
start
git checkout -q -b side
printf 'Side\n\nCloses-slice: issues/parse/01-read.md\n' | say
git checkout -q main
git update-ref refs/remotes/origin/main "$first"
check 0 "a commit on a branch that origin/main does not reach closes nothing" test "$(ran)" = ""
start
git checkout -q -b side2
printf 'Side\n\nCloses-slice: issues/parse/01-read.md\n' | put
check 0 "a run on that branch, with origin/main behind it, closes nothing" test "$(ran)" = ""
git checkout -q main
# A pull request is merged with a merge commit whose own message does not hold the line.
start
git checkout -q -b pr1
printf 'Read\n\nCloses-slice: issues/parse/01-read.md\n' | put
branch=$(git rev-parse --short=12 HEAD)
git checkout -q main
git merge -q --no-ff -m "Merge pull request #1 from x/pr1" pr1
git update-ref refs/remotes/origin/main HEAD
check 0 "a branch commit merged into main with a merge commit closes the slice" sync
says "close   #2  issues/parse/01-read.md  (commit $branch)"
check 0 "  once" test "$(closed)" = "2 "
# A stack, as just pr makes it: B is cut from A, B is merged into A, then A into main.
start
git checkout -q -b stack-a
printf 'A\n\nWords.\n' | put
git checkout -q -b stack-b
printf 'B\n\nCloses-slice: issues/parse/01-read.md\n' | put
git checkout -q stack-a
git merge -q --no-ff -m "Merge pull request #3 from x/stack-b" stack-b
git checkout -q main
git merge -q --no-ff -m "Merge pull request #2 from x/stack-a" stack-a
git update-ref refs/remotes/origin/main HEAD
check 0 "a stack of two branches merged into main closes the slice" test "$(ran)" = "2 "
for type in fixed extended; do
  start
  printf 'Read\n\nCloses-slice: issues/parse/01-read.md\n' | say
  git config grep.patternType "$type"
  check 0 "with grep.patternType $type, the slice is still closed" test "$(ran)" = "2 "
  git config --unset grep.patternType
done
start
printf 'Read\n\nCloses-slice: issues/parse/01-read.md\n' | say
reason 2 REOPENED
check 0 "an issue a person reopened, named by a commit on origin/main, passes" sync
says "kept    #2  issues/parse/01-read.md  reopened by a person, and a person closes it"
says "close 0, status not read, same 3"
check 0 "  and is not closed" test "$(closed)" = ""
reason 2 reopened
check 0 "  also when the reason is written in small letters" sync
says "kept    #2  issues/parse/01-read.md  reopened by a person, and a person closes it"
check 0 "  and is not closed" test "$(closed)" = ""
reason 2 DUPLICATE
check 0 "an open issue with another state reason passes" sync
says "kept    #2  issues/parse/01-read.md  its state reason DUPLICATE is not understood, and a person closes it"
check 0 "  and is not closed" test "$(closed)" = ""
jq 'map(if .number == 2 then .state = "CLOSED" | .stateReason = "COMPLETED" else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a closed issue passes" sync
check 0 "  with no call and no line for it" test "$(writes)|$(grep -c -F '01-read.md  ' "$tmp/out")" = "0|0"
start
echo '[]' > "$GH_FAKE/issues.json"
printf 'Read\n\nCloses-slice: issues/parse/01-read.md\n' | say
check 0 "an issue made in this run passes" sync
check 0 "  and is not closed in it" test "$(closed)" = ""
check 0 "the next run closes it" test "$(ran)" = "2 "
start
printf 'Read\n\nCloses-slice: issues/parse/01-read.md\n' | say
echo "close" > "$GH_FAKE/fail"
check 1 "a failing close call stops the run" sync
says "the call gh issue close 2 failed, for issues/parse/01-read.md"
rm "$GH_FAKE/fail"
# Copies of scripts/ and issues/ where git cannot tell which commits main holds.
g() { git -c user.name=test -c user.email=test@example.invalid "$@"; }
for where in deep plain empty broken; do
  mkdir "$tmp/$where"
  cp -R scripts issues "$tmp/$where/"
done
for where in deep empty broken; do
  g -C "$tmp/$where" init -q -b main
  g -C "$tmp/$where" add -A
  g -C "$tmp/$where" commit -q -m "Files" -m "Closes-slice: issues/parse/01-read.md"
  g -C "$tmp/$where" commit -q --allow-empty -m "More"
done
g -C "$tmp/deep" update-ref refs/remotes/origin/main HEAD
g -C "$tmp/broken" update-ref refs/remotes/origin/main HEAD
gone=$(g -C "$tmp/broken" rev-parse HEAD~1)
rm "$tmp/broken/.git/objects/${gone:0:2}/${gone:2}"
g clone -q --depth 1 "file://$tmp/deep" "$tmp/shallow"
for case in "shallow|the clone is shallow" "plain|this folder is not a git work tree" \
  "empty|there is no origin/main here" "broken|git log failed"; do
  where=${case%%|*}
  start
  check 0 "in a folder where git cannot tell ($where), the run passes" \
    env GIT_CEILING_DIRECTORIES="$tmp" "$tmp/$where/scripts/issue-sync.sh"
  says "closes not looked at: ${case#*|}, so the script cannot tell which commits main holds."
  says "issue-sync: create 0, update 0, label 0, close not read, status not read, same 3"
  check 0 "  and closes nothing" test "$(closed)" = ""
done
start
check 0 "the full clone of the same commits closes the slice" \
  env GIT_CEILING_DIRECTORIES="$tmp" "$tmp/deep/scripts/issue-sync.sh"
check 0 "  once" test "$(closed)" = "2 "

# The close calls above: 1 + 1 + 1 (the subject) + 2 + 1 (all the lines) + 2 (merges) + 2 (grep.patternType) + 1 (the next run) + 1 (the call that failed) + 1 (the full
# clone). Each has exactly this form.
check 0 "the section calls close 13 times, each with --reason completed and nothing else" \
  test "$(grep -c -x -E 'gh \[issue\] \[close\] \[[0-9]+\] \[--reason\] \[completed\]' "$GH_FAKE/all")|$(grep -c -F '[close]' "$GH_FAKE/all")" = "13|13"
echo "the status comment"
check 0 "the sections above make and edit no comment" test "$(grep -c -E '\[comment\]|\[PATCH\]' "$GH_FAKE/all")" = 0
# The status comment, written out here by hand. want LINE...: its text with these list lines.
M='<!-- issue-sync: status. The job keeps this comment. An edit made here is overwritten. -->'
want() { printf '%s\n\n**Status**\n\n' "$M" && printf -- '- %s\n' "$@"; }
R='Closes-slice: issues/parse/01-read.md'
# begin: as start, and no pull request is open. pr N MESSAGE...: an open pull request N with
# one commit for each message, oldest first. The first line of a message is its headline.
begin() { start && echo '[]' > "$GH_FAKE/prs.json"; }
pr() {
  jq --argjson n "$1" '. + [{number: $n, commits: [$ARGS.positional[]
    | {messageHeadline: (split("\n")[0]), messageBody: (split("\n")[1:] | join("\n"))}]}]' \
    --args "${@:2}" < "$GH_FAKE/prs.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/prs.json"
}
text() { issue "$1" '.comments[0].body'; }
# noted LINE...: a quiet run passes, and issue #2's first comment has these list lines.
noted() { sync > /dev/null && test "$(text 2)" = "$(want "$@")"; }
# onmain: a commit on main that names the slice, and fin, the start of the line about it.
onmain() {
  printf 'Read\n\n%s\n' "$R" | say
  fin="Commit \`$(git rev-parse --short=12 HEAD)\` on \`main\` finishes this slice."
}
begin
pr 4 "Work"$'\n\n'"$R"
check 0 "a pull request that names a slice passes" sync
says "status  #2  issues/parse/01-read.md"
says "issue-sync: create 0, update 0, label 0, close 0, status 1, same 3"
check 0 "  and makes one comment, on that slice's issue, with exactly this text, and writes nothing else" \
  test "$(issue 2 '.comments | length')|$(text 2)|$(writes)" = "1|$(want 'Pull request #4 is open.')|1"
: > "$GH_FAKE/log"
check 0 "a second run passes" sync
says "status 0, same 3"
check 0 "  and makes no call that writes" test "$(writes)" = 0
jq '(.[] | select(.number == 2) | .comments[0].body) |= (gsub("\n"; "\r\n") + "  \n")' "$GH_FAKE/issues.json" \
  > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a comment that differs only by carriage returns and blank space at the end is the same" sync
check 0 "  and makes no call that writes" test "$(writes)" = 0
id=$(issue 2 '.comments[0].url') && id=${id##*-}
pr 9 "More"$'\n\n'"$R"
check 0 "a new pull request passes" sync
check 0 "  and edits the same comment with one PATCH call by its id, and makes no second comment" \
  test "$(grep -c -F "[api] [-X] [PATCH] [repos/{owner}/{repo}/issues/comments/$id] [-F] [body=@" "$GH_FAKE/log")|$(writes)|$(issue 2 '.comments | length')" = "1|1|1"
check 0 "  to this text" test "$(text 2)" = "$(want 'Pull request #4 is open.' 'Pull request #9 is open.')"
echo '[]' > "$GH_FAKE/prs.json" && : > "$GH_FAKE/log"
check 0 "with the pull requests gone and no commit, it says so in an edit, and comments nowhere else" \
  test "$(noted 'No open pull request names this slice.' && writes)|$(issue 3 '.comments | length')" = "1|0"

hidden='Pull request #4 is open. A note in its commits was not shown. issues/README.md says which notes are shown.'
x120=$(printf '%0120d' 0)
for note in "" "a" "ab" "(a)" "parts'" "GH-x" "awwwb" "$x120" "${x120}1" "Done: parts (a, b); x/y - z's." "a@b" "a #1" 'a `b`' "a <b>" \
  "a [b](c)" "see https://example.com" "see www.example.com" "see WWW.example.com" "see GH-12" "gh-1" \
  " a" "a " "\$(touch $tmp/ran)"; do
  begin
  pr 4 "Work"$'\n\n'"$R"$'\nSlice-note: '"$note"
  line=$hidden
  case "$note" in "a" | "ab" | "(a)" | "parts'" | "GH-x" | "awwwb" | "$x120" | Done*) line="Pull request #4 is open. Note from its commits: $note" ;; esac
  check 0 "a note of ${#note} characters, $(printf '%q' "${note:0:30}"), gives: ${line:25:20}" noted "$line"
done
begin
pr 4 "Work"$'\n\n'"$R"$'\nSlice-note:'
check 0 "a line that is exactly Slice-note: gives no note and no sentence" noted "Pull request #4 is open."
begin
pr 4 "Work"$'\n\n'"$R"$'\nSee Slice-note: x'
check 0 "a line that only holds Slice-note: further on gives no note" noted "Pull request #4 is open."
begin
pr 4 "One"$'\n\n'"$R"$'\nSlice-note: Old' "Two"$'\n\nSlice-note: New\n' "Three"
pr 5 "One"$'\n\n'"$R"$'\nSlice-note: Old' "Two"$'\n\nSlice-note: New @x'
check 0 "the note of the newest commit that has one wins, also when it is not shown" \
  noted "Pull request #4 is open. Note from its commits: New" "${hidden/\#4/#5}"
begin
pr 12 "W"$'\n\n'"$R" "V"$'\n\n'"$R"
for n in 11 10 9 8; do pr "$n" "W"$'\n\n'"$R"; done
check 0 "five pull requests are listed once each, the lowest number first" \
  noted "Pull request #8 is open." "Pull request #9 is open." "Pull request #10 is open." \
  "Pull request #11 is open." "Pull request #12 is open."
pr 7 "W"$'\n\n'"$R"
check 0 "with six, the five lowest are listed, then one line for the rest" \
  noted "Pull request #7 is open." "Pull request #8 is open." "Pull request #9 is open." \
  "Pull request #10 is open." "Pull request #11 is open." "And 1 more open pull requests."
begin
pr 4 "$R"
pr 5 "W"$'\n\n'"$R"
jq '.[0].state = "MERGED"' "$GH_FAKE/prs.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/prs.json"
check 0 "a merged pull request is not listed as open" noted "Pull request #5 is open."
pr 6 "$R"
check 0 "a commit whose subject line is the line counts" noted "Pull request #5 is open." "Pull request #6 is open."
begin
jq -n --arg r "$R" '[range(1; 30) | {number: ., commits: [{messageHeadline: "W", messageBody: $r}]}]
  | .[1:] |= map(.commits = [])' > "$GH_FAKE/prs.json"
check 0 "29 pull requests are read, and a status is written" noted "Pull request #1 is open."
begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: "A person wrote this.", url: "https://example.invalid/issues/2#issuecomment-5"},
  {body: ($m + "\nold"), url: "https://example.invalid/issues/2#issuecomment-7", viewerDidAuthor: true}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a person's comment before the status comment is never edited" \
  test "$(sync > /dev/null && grep -o 'issues/comments/[0-9]*' "$GH_FAKE/log")|$(text 2)" = "issues/comments/7|A person wrote this."
begin
pr 4 "W"$'\n\n'"$R"
jq 'map(if .number == 2 then .comments = [{body: "A person wrote this.", url: "https://example.invalid/issues/2#issuecomment-5"}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "with only a person's comment there, a new status comment is made" \
  test "$(sync > /dev/null && writes)|$(issue 2 '.comments[1].body')" = "1|$(want 'Pull request #4 is open.')"

begin
onmain
pr 4 "W"$'\n\n'"$R"
check 0 "--dry-run with a commit on main that names the slice passes" sync --dry-run
sed -n 's/^    //p' "$tmp/out" > "$tmp/dry"
says "would status  #2  issues/parse/01-read.md"
says "    - $fin This issue is closed."
says "would create 0, update 0, label 0, close 1, status 1, same 3"
check 0 "  and writes nothing" test "$(writes)" = 0
check 0 "the run closes the issue, and the comment says it is closed" \
  noted "$fin This issue is closed." "Pull request #4 is open."
check 0 "  which is the text that --dry-run printed" test "$(text 2)" = "$(cat "$tmp/dry")"
begin
onmain
jq 'map(if .number == 2 then .state = "CLOSED" | .stateReason = "COMPLETED" else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "an issue that is closed already, maybe by a person, says only that it is closed" noted "$fin This issue is closed."
onmain
check 0 "with two commits on main that name the slice, only the newest is named" noted "$fin This issue is closed."
begin
onmain
reason 2 REOPENED
check 0 "an issue a person reopened says so" noted "$fin A person reopened this issue, and a person closes it."
reason 2 DUPLICATE
check 0 "an open issue whose state reason step 7 does not understand says so" \
  noted "$fin The job did not close this issue, because it does not understand its state. A person closes it."
# In a shallow clone the commits are not read. shallow: run the script there, quietly.
shallow() { env GIT_CEILING_DIRECTORIES="$tmp" "$tmp/shallow/scripts/issue-sync.sh" > /dev/null; }
nr='The commits on `main` were not read in this run.'
begin
check 0 "in a shallow clone, with no pull request and no status comment, nothing is written" \
  test "$(shallow && writes)" = 0
pr 4 "W"$'\n\n'"$R"
check 0 "with a pull request, the comment lists it and says the commits were not read" \
  test "$(shallow && text 2)|$(issue 3 '.comments | length')" = "$(want 'Pull request #4 is open.' "$nr")|0"
echo '[]' > "$GH_FAKE/prs.json"
check 0 "with no pull request and a status comment there, it says only that the commits were not read" \
  test "$(shallow && text 2)|$(issue 2 '.comments | length')" = "$(want "$nr")|1"

keep_path=$PATH
for prs in fail full bad empty count; do
  begin
  printf 'Read\n\n%s\n' "$R" | say
  # Every list that jq can read can also be counted, so for "count" a jq that fails on the count stands in.
  # shellcheck disable=SC2016 # The $ in the stand-in are for the stand-in's shell.
  case "$prs" in
    fail) rm "$GH_FAKE/prs.json" && why="the call gh pr list failed" ;;
    full) jq -n '[range(1; 31) | {number: ., commits: []}]' > "$GH_FAKE/prs.json" \
      && why="30 pull requests came back, the limit, so some may be missing" ;;
    bad) echo 'not json' > "$GH_FAKE/prs.json" && why="jq could not read the list that gh pr list gave" ;;
    empty) : > "$GH_FAKE/prs.json" && why="gh pr list printed no list" ;;
    count) mkdir -p "$tmp/jqbin" && printf '#!/bin/sh\ncase "$*" in *"max // 0"*) exit 5 ;; esac\nexec %s "$@"\n' \
      "$(command -v jq)" > "$tmp/jqbin/jq" && chmod +x "$tmp/jqbin/jq" && PATH="$tmp/jqbin:$PATH" \
      && why="jq could not count the commits of the pull requests" ;;
  esac
  check 0 "when the pull requests cannot be read ($prs), the run passes" sync
  PATH=$keep_path
  says "statuses not written: $why."
  says "close 1, status not read, same 3"
  check 0 "  and it closes, and writes no status" test "$(closed)|$(writes)" = "2 |1"
done

begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: "Hi", url: "https://example.invalid/issues/2#issuecomment-5"},
  {body: ($m + "\nold"), url: "https://example.invalid/issues/2#issuecomment-7", viewerDidAuthor: true},
  {body: ($m + "\r\nolder"), url: "https://example.invalid/issues/2#issuecomment-8", viewerDidAuthor: true}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "with two comments that start with the marker, the run passes" sync
says "marker  #2  has 1 other comment(s) with the marker. The job keeps the oldest up to date and deletes none."
check 0 "  and edits only the oldest of them" \
  test "$(grep -o 'issues/comments/[0-9]*' "$GH_FAKE/log")|$(writes)|$(issue 2 '.comments[1].body')" = "issues/comments/7|1|$(want 'Pull request #4 is open.')"
begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" --arg w "$(want 'Pull request #4 is open.')" 'map(if .number == 2 then .comments = [
  {body: ($m + "\nold"), url: "https://example.invalid/issues/2#issuecomment-7", viewerDidAuthor: true},
  {body: $w, url: "https://example.invalid/issues/2#issuecomment-8", viewerDidAuthor: true}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "when only the newer marker comment holds the text, the oldest is edited" \
  test "$(sync > /dev/null && grep -o 'issues/comments/[0-9]*' "$GH_FAKE/log")" = "issues/comments/7"
: > "$GH_FAKE/log"
check 0 "when the oldest is up to date, the run passes" sync
says "marker  #2  has 1 other comment(s) with the marker. The job keeps the oldest up to date and deletes none."
check 0 "  and writes nothing" test "$(writes)" = 0
begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: ($m + "\nold"), url: "https://example.invalid/issues/2#issuecomment-6"}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
F='1 comment(s) with the marker that this account did not write. The job leaves them.'
check 0 "a marker comment that another account wrote passes" sync
says "foreign #2  $F It writes no status for this issue until a person removes them."
check 0 "  and the job neither edits it nor makes its own" test "$(writes)" = 0
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: ($m + "\nold"), viewerDidAuthor: true,
  url: "https://example.invalid/issues/2#issuecomment-7"}] + .comments else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
: > "$GH_FAKE/log"
check 0 "next to the job's own out-of-date comment, it passes" sync
says "foreign #2  $F"
check 0 "  edits only the job's own, and does not say it writes no status" \
  test "$(grep -o 'issues/comments/[0-9]*' "$GH_FAKE/log")|$(grep -c 'until a person' "$tmp/out")" = "issues/comments/7|0"
: > "$GH_FAKE/log"
check 0 "next to the job's own comment that is the same, it passes" sync
says "foreign #2  $F"
check 0 "  and writes nothing, and does not say it writes no status" test "$(writes)|$(grep -c 'until a person' "$tmp/out")" = "0|0"
begin
pr 4 "W"$'\n\n'"$R"
touch "$GH_FAKE/foreign"
sync > /dev/null
check 0 "when the job's own comments come back as another account's, a second run passes" sync
says "foreign #2  $F It writes no status for this issue until a person removes them."
check 0 "  and the two runs make one comment in total" test "$(grep -c -F '[comment]' "$GH_FAKE/log")" = 1
rm "$GH_FAKE/foreign"
begin
jq -n --arg r "$R" '[{number: 4, commits: [{messageHeadline: "W", messageBody: $r}]},
  {number: 5, commits: [range(0; 100) | {messageHeadline: "W", messageBody: ""}]}]' > "$GH_FAKE/prs.json"
check 0 "a pull request with 100 commits after a short one passes" sync
says "statuses not written: a pull request came back with 100 commits, the limit, so some may be missing."
check 0 "  and nothing is written" test "$(writes)" = 0
begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: ($m + " More.\nold"), viewerDidAuthor: true,
  url: "https://example.invalid/issues/2#issuecomment-7"}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a comment whose first line only starts with the marker is not the status comment" \
  test "$(sync > /dev/null && grep -c -F '[PATCH]' "$GH_FAKE/log")|$(issue 2 '.comments | length')" = "0|2"
for n in 99 100; do
  begin
  jq -n --arg r "$R" --argjson n "$n" '[{number: 4, commits: [range(0; $n) | {messageHeadline: "W", messageBody: $r}]}]' \
    > "$GH_FAKE/prs.json"
  check 0 "a pull request with $n commits passes" sync
  if [ "$n" = 99 ]; then
    check 0 "  and the status is written" test "$(text 2)" = "$(want 'Pull request #4 is open.')"
  else
    says "statuses not written: a pull request came back with 100 commits, the limit, so some may be missing."
    check 0 "  and nothing is written" test "$(writes)" = 0
  fi
  begin
  pr 4 "W"$'\n\n'"$R"$'\nCloses-slice: issues/parse/02-write.md'
  jq --argjson n "$n" 'map(if .number == 2 then .comments = [range(0; $n) | {body: "Hi", url: "u#issuecomment-\(.)"}] else . end)' \
    "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
  check 0 "an issue with $n comments passes" sync
  if [ "$n" = 99 ]; then
    check 0 "  and both issues get a comment" test "$(grep -c -F '[comment]' "$GH_FAKE/log")" = 2
  else
    says "skipped #2  issues/parse/01-read.md  100 comments came back, the limit, so its status comment may be missing. No status is decided for it in this run."
    check 0 "  and only the other issue gets a comment" test "$(grep -F '[comment]' "$GH_FAKE/log" | cut -d ' ' -f 4)" = "[3]"
  fi
done
begin
pr 4 "W"$'\n\n'"$R"
jq --arg m "$M" 'map(if .number == 2 then .comments = [{body: ($m + "\nold"), url: "https://example.invalid/issues/2#issuecomment-12a", viewerDidAuthor: true}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 1 "a status comment whose id is not all digits stops the run" sync
says "the url of the status comment of #2 does not end in a comment number, for issues/parse/01-read.md. Nothing was written."
check 0 "  and nothing was written" test "$(writes)" = 0
begin
pr 4 "W"$'\n\n'"$R"$'\nCloses-slice: issues/parse/02-write.md'
echo "comment 2" > "$GH_FAKE/fail"
check 1 "a failing comment call stops the run" sync
says "the call gh issue comment 2 failed, for issues/parse/01-read.md."
check 0 "  at once" test "$(grep -c -F '[comment]' "$GH_FAKE/log")" = 1
rm "$GH_FAKE/fail" && sync > /dev/null && pr 5 "W"$'\n\n'"$R"
echo "PATCH" > "$GH_FAKE/fail"
check 1 "a failing PATCH call stops the run" sync
says "the call gh api PATCH for comment $(issue 2 '.comments[0].url | sub(".*-"; "")') failed, for issues/parse/01-read.md."
rm "$GH_FAKE/fail"
begin
pr 4 "W"$'\n\nCloses-slice: issues/parse/epic.md'
jq --arg m "$M" 'map(if .number == 1 then .comments = [{body: ($m + "\nold"), url: "https://example.invalid/issues/1#issuecomment-9", viewerDidAuthor: true}] else . end)' \
  "$GH_FAKE/issues.json" > "$tmp/j" && mv "$tmp/j" "$GH_FAKE/issues.json"
check 0 "a pull request that names the epic, which has a stale status comment, writes nothing" \
  test "$(sync > /dev/null && writes)" = 0
begin
echo '[]' > "$GH_FAKE/issues.json"
pr 4 "W"$'\n\n'"$R"
check 0 "an issue made in this run gets no comment in it" test "$(sync > /dev/null && grep -c -F '[comment]' "$GH_FAKE/log")" = 0
check 0 "  and the next run makes it" noted "Pull request #4 is open."
begin
pr 4 "Bad"$'\n\n'"$(cat "$tmp/bad")"
pr 5 "W"$'\n\n'"$R"$'\nSlice-note: "x" $(touch '"$tmp/ran"') `touch '"$tmp/ran"'`'
check 0 "hostile message lines reach no comment" noted "${hidden/\#4/#5}"
check 1 "  and ran nothing" test -e "$tmp/ran"
begin
pr 4 "W"$'\n\n'"$R"
check 0 "--dry-run comments nowhere" test "$(sync --dry-run > /dev/null && writes)|$(issue 2 '.comments | length')" = "0|0"

# Comments made above: 1 + 23 (notes) + 2 (no note) + 1 (newest) + 1 (five) + 1 (merged) + 1 (29) + 1 (person's only) + 3 (main)
# + 1 (shallow) + 1 (failed) + 2 (after it) + 1 (next run) + 1 (hostile) + 1 (foreign twice)
# + 1 (starts with the marker) + 1 (99 commits) + 2 (99 comments) + 1 (100 comments). Edits: 1 (new pull request) + 1 (gone)
# + 1 (six) + 1 (subject) + 1 (person's first) + 1 (two commits) + 1 (state not understood)
# + 1 (shallow) + 1 (foreign) + 2 (oldest) + 1 (failed).
check 0 "the section makes 46 comments, each with --body-file, and 12 edits, each by PATCH" \
  test "$(grep -c -x -E 'gh \[issue\] \[comment\] \[[0-9]+\] \[--body-file\] \[[^]]+\]' "$GH_FAKE/all")|$(grep -c -F '[comment]' "$GH_FAKE/all")|$(grep -c -x -E 'gh \[api\] \[-X\] \[PATCH\] \[repos/\{owner\}/\{repo\}/issues/comments/[0-9]+\] \[-F\] \[body=@[^]]+\]' "$GH_FAKE/all")|$(grep -c -F '[PATCH]' "$GH_FAKE/all")" \
  = "46|46|12|12"
check 1 "the epic never gets a comment" grep -E '\[comment\] \[1\]|comments/9\]' "$GH_FAKE/all"
check 1 "nothing is ever reopened, deleted or unlabelled" \
  grep -i -E '\[(reopen|delete|--remove-label)\]' "$GH_FAKE/all"

finish issue-sync
