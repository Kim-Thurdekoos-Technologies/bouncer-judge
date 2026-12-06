#!/usr/bin/env bash
# Checks the form of the issue files in issues/. Each epic has a folder there, with epic.md and
# its slices, named 01-<slug>.md, 02-<slug>.md and so on. README.md, and any path part that
# starts with "_", is skipped, and so is a file named .DS_Store. Any other name is a problem.
# Two slices of one epic may not have the same number. Gaps in the numbers are allowed.
#
#   scripts/issue-check.sh [DIR]   check DIR, which defaults to issues/ at the top of the repository
#
# It reports every problem in one run, one line each, as "path:line: what is wrong" (a folder
# has no line), then "issue-check: PASS  N files" or "issue-check: FAIL  N problems". A file or
# folder it cannot read, a symbolic link, and a control character in a file are problems. A
# problem line never holds a control character. With no DIR and no issues/ folder it
# says so and passes. A DIR that was named and is not a folder fails. The result depends on the
# files alone, in the C locale. It needs only bash (3.2 will do) and POSIX awk, sed, grep, tr
# and wc.
#
# Exit code: 0 pass, 1 fail, 64 wrong usage.
set -uo pipefail
export LC_ALL=C

MAX_TITLE=70
MAX_SLICE_WORDS=150
MAX_EPIC_WORDS=200
MAX_SLICE_BYTES=1500
MAX_EPIC_BYTES=2000
MAX_SLICES=10
SLICE_HEADINGS="Outcome|Done when|Not in this slice|Read first"
EPIC_HEADINGS="Outcome|Decision|Done when|Not in this epic|Open questions for Mia"
PARAGRAPHS="Outcome:30|Decision:40"
SLICE_LISTS="Done when:1:5|Not in this slice:1:3|Read first:1:5"
EPIC_LISTS="Done when:3:6|Not in this epic:1:5|Open questions for Mia:1:3"
NAME='[a-z0-9][a-z0-9-]*'
SKIPPED=.DS_Store

usage() { echo "usage: scripts/issue-check.sh [DIR]   DIR defaults to issues/ at the top" >&2; exit 64; }
case "$#:${1:-}" in
  0:) dir="$(cd "$(dirname "$0")/.." && pwd)/issues" ;;
  1:[!-]*) dir=$1; while [ "${dir%/}" != "$dir" ]; do dir=${dir%/}; done ;;
  *) usage ;;
esac
fail() { printf '%s\n' "$dir: $1" "issue-check: FAIL  1 problems"; exit 1; }
if [ "$#" = 0 ] && [ -L "$dir" ]; then
  fail "a symbolic link is not allowed here"
elif [ "$#" = 0 ] && [ ! -e "$dir" ]; then
  echo "no issues/ folder, nothing to check"
  exit 0
elif [ ! -d "$dir" ]; then
  fail "there is no folder of that name"
fi

problems=0 files=0 bad="" titles="" numbers=""
say() {
  [ -n "$1" ] || return 0
  printf '%s\n' "$1" | tr '\001-\010\013-\037\177' '?'
  problems=$((problems + $(printf '%s\n' "$1" | wc -l)))
}

# The rules of one file, in awk. Every problem is printed as "file:line: what is wrong".
# shellcheck disable=SC2016 # This is awk, and each $ in it is awk's.
rules='
function problem(l, s) { printf "%s:%d: %s\n", file, l, s }
function end_item() {
  if (cur == ticks && items > 0 && item !~ /`[^`]*[^` \t][^`]*`/)
    problem(il, "a \"" cur "\" item names no test, command or check in backticks")
}
function close_section() {
  if (cur in para) {
    if (pars != 1) problem(hl, "\"" cur "\" has " pars " paragraphs, it must have 1")
    if (words > para[cur]) problem(hl, "\"" cur "\" has " words " words, the limit is " para[cur])
  } else if (cur in lo) {
    end_item()
    if (items < lo[cur] || items > hi[cur])
      problem(hl, "\"" cur "\" has " items " items, it must have " lo[cur] " to " hi[cur])
  }
  pars = 0; words = 0; items = 0; blank = 1
}
BEGIN {
  nh = split(heads, want, "|")
  n = split(paras, a, "|"); for (i = 1; i <= n; i++) { split(a[i], b, ":"); para[b[1]] = b[2] }
  n = split(lists, a, "|"); for (i = 1; i <= n; i++) { split(a[i], b, ":"); lo[b[1]] = b[2]; hi[b[1]] = b[3] }
  p = 1; cur = ""
}
!ctl && /[\001-\010\013-\037\177]/ { ctl = 1; problem(NR, "a control character is not allowed") }
NR == 1 {
  if ($0 !~ /^#( |$)/) { problem(1, "line 1 is not a title of the form \"# Title\""); next }
  t = $0; sub(/^#[ \t]*/, "", t); sub(/[ \t]+$/, "", t)
  c = t; gsub(/[\200-\277]/, "", c)
  if (t == "") problem(1, "the title is empty")
  if (length(c) > maxtitle) problem(1, "the title has " length(c) " characters, the limit is " maxtitle)
  if (t ~ /\.$/) problem(1, "the title ends with a full stop")
  next
}
/```|~~~/ { problem(NR, "a code fence is not allowed") }
/^#+([ \t]|$)/ {
  close_section(); hl = NR
  if (p <= nh && $0 == "## " want[p]) { cur = want[p]; p++; next }
  problem(NR, "the heading \"" $0 "\" is not allowed here, " \
    (p <= nh ? "the next one must be \"## " want[p] "\"" : "the last one is \"## " want[nh] "\""))
  cur = "?"; next
}
NF == 0 { blank = 1; next }
{
  total += NF
  if (cur == "") { problem(NR, "text before the first heading"); cur = "?" }
  else if (cur in para) {
    if (blank) pars++
    words += NF
    if (/^[ \t]*([-*+]|[0-9]+[.)])[ \t]/) problem(NR, "\"" cur "\" holds a list item")
  } else if (cur in lo) {
    if (/^- /) { end_item(); items++; item = $0; il = NR }
    else if (/^  / && items > 0) item = item " " $0
    else problem(NR, "in \"" cur "\" a line must start with \"- \", or with two spaces to go on from the item")
  }
  blank = 0
}
END {
  if (NR == 0) problem(1, "line 1 is not a title of the form \"# Title\"")
  close_section()
  for (; p <= nh; p++) problem(NR ? NR : 1, "the heading \"## " want[p] "\" is missing")
  if (total > maxwords) problem(1, "the file has " total " words, the limit is " maxwords)
}'

# check FILE MAX_BYTES AWK-SETTINGS...: the rules of one file. epic FILE and slice FILE give the
# settings. awk is given each NUL byte as \001, so that its rule for control characters sees it.
check() {
  local f=$1 max=$2 out t b
  shift 2
  files=$((files + 1))
  if ! out=$(tr '\000' '\001' < "$f" | awk -v file="$f" -v maxtitle="$MAX_TITLE" -v paras="$PARAGRAPHS" "$@" \
    "$rules" 2> /dev/null) || ! b=$(wc -c < "$f" 2> /dev/null); then
    say "$f:1: the file cannot be read"
    return
  fi
  say "$out"
  b=$((b + 0))
  [ "$b" -le "$max" ] || say "$f:1: the file has $b bytes, the limit is $max"
  t=$(sed -n '1s/^#[[:space:]]*\(.*[^[:space:]]\)[[:space:]]*$/\1/p' "$f" | tr '[:upper:]' '[:lower:]')
  [ -z "$t" ] || titles="$titles$t	$f
"
}
epic() { check "$1" "$MAX_EPIC_BYTES" -v heads="$EPIC_HEADINGS" -v lists="$EPIC_LISTS" -v maxwords="$MAX_EPIC_WORDS"; }
slice() { check "$1" "$MAX_SLICE_BYTES" -v heads="$SLICE_HEADINGS" -v lists="$SLICE_LISTS" -v maxwords="$MAX_SLICE_WORDS" \
  -v ticks="Done when"; }

list=$(find -H "$dir" -mindepth 1 -maxdepth 2 \( -name '_*' -o -name "$SKIPPED" -type f \) -prune -o -print) \
  || say "$dir: a folder in it cannot be listed"
while IFS= read -r path; do
  rel=${path#"$dir"/}
  top=${rel%%/*} name=${rel#*/}
  case "$bad|" in *"|$top|"*) continue ;; esac
  if [ -L "$path" ]; then
    say "$path: a symbolic link is not allowed here"
  elif [ "$rel" = README.md ] && [ -f "$path" ]; then
    continue
  elif [ "$rel" = "$top" ] && [ -d "$path" ] && [[ $top =~ ^$NAME$ ]]; then
    [ -f "$path/epic.md" ] || say "$path: the epic folder has no epic.md"
    n=$(find "$path" -mindepth 1 -maxdepth 1 -type f -name '[0-9][0-9]-*.md' | wc -l | tr -d ' ') \
      || say "$path: the folder cannot be listed"
    [ "$n" -le "$MAX_SLICES" ] || say "$path: the epic folder holds $n slices, the limit is $MAX_SLICES"
  elif [ "$rel" != "$top" ] && [ "$name" = epic.md ] && [ -f "$path" ]; then
    epic "$path"
  elif [ "$rel" != "$top" ] && [ -f "$path" ] && [[ $name =~ ^[0-9][0-9]-$NAME\.md$ ]]; then
    slice "$path"
    case "$numbers|" in *"|$top/${name%%-*}|"*) say "$path: another slice of this epic has the number ${name%%-*}" ;; esac
    numbers="$numbers|$top/${name%%-*}"
  else
    say "$path: the name is not expected here"
    [ "$rel" != "$top" ] || bad="$bad|$top"
  fi
done < <(printf '%s' "$list" | sort)

say "$(printf '%s' "$titles" | awk -F '\t' '$1 in seen { print $2 ":1: the title is used already in " seen[$1]; next }
  { seen[$1] = $2 }')"

[ "$problems" != 0 ] || { echo "issue-check: PASS  $files files"; exit 0; }
echo "issue-check: FAIL  $problems problems"
exit 1
