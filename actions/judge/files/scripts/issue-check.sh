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
# For a slice's "Done when" section (cur == ticks), items are buffered in dw_* arrays so a two-pass
# check can tell whether any continuation line uses the two-line contract selector form (strict mode)
# or whether the whole section uses the previously approved legacy inline-backtick form.
# shellcheck disable=SC2016 # This is awk, and each $ in it is awk's.
rules='
function problem(l, s) { printf "%s:%d: %s\n", file, l, s }
# Exact valid selector line: two leading spaces, one or more non-blank backtick spans separated by spaces.
function is_selector_line(s) {
  return (s ~ /^  `[^`]*[^` \t][^`]*`( +`[^`]*[^` \t][^`]*`)*[ \t]*$/)
}
# Count backticks in s so odd parity tracks whether an earlier line left a wrapped code span open.
function bt_count(s, t) {
  t = s
  return gsub(/`/, "", t)
}
# True when a continuation line with balanced backticks (outside any open wrapped legacy span)
# contains backticks and no letters or digits outside paired non-blank backtick spans.
# Odd-backtick lines stay out of this trigger; if unclosed across the item, bad_backticks(comb) fails them.
function looks_like_selector(s, open_bt, t) {
  if (open_bt || index(s, "`") == 0 || bt_count(s) % 2 != 0) return 0
  t = s
  gsub(/`[^`]*[^` \t][^`]*`/, " ", t)
  return (t !~ /[A-Za-z0-9]/)
}
# True when a string has unclosed, empty, blank-only, or adjacent backtick spans.
function bad_backticks(s, i, c, in_bt, len, prev_close) {
  in_bt = 0; len = 0; prev_close = 0
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "`") {
      if (!in_bt) {
        if (prev_close) return 1
        in_bt = 1; len = 0
      } else {
        if (len == 0) return 1
        in_bt = 0; prev_close = 1
      }
    } else if (in_bt) {
      if (c != " " && c != "\t") len++
    } else {
      prev_close = 0
    }
  }
  return in_bt
}
# True when a bullet line contains plain sentence words (at least one letter or digit) outside backticks.
function has_sentence(s, t) {
  t = s
  sub(/^- /, "", t)
  gsub(/`[^`]*`/, "", t)
  return (t ~ /[A-Za-z0-9]/)
}
function check_done_when(strict, i, c, open_bt, comb) {
  strict = 0
  for (i = 1; i <= dw_count; i++) {
    open_bt = bt_count(dw_bullet_text[i]) % 2
    for (c = 1; c <= dw_cont_count[i]; c++) {
      if (looks_like_selector(dw_cont_text[i, c], open_bt)) {
        strict = 1
        break
      }
      open_bt = (open_bt + bt_count(dw_cont_text[i, c])) % 2
    }
    if (strict) break
  }
  for (i = 1; i <= dw_count; i++) {
    if (strict) {
      if (bad_backticks(dw_bullet_text[i]))
        problem(dw_bullet_line[i], "a \"" cur "\" item has malformed backticks")
      else if (!has_sentence(dw_bullet_text[i]))
        problem(dw_bullet_line[i], "a \"" cur "\" item has no plain sentence")
      if (dw_cont_count[i] == 0) {
        problem(dw_bullet_line[i], "a \"" cur "\" item has no indented test selector line")
      } else {
        if (dw_cont_after_blank[i, 1])
          problem(dw_cont_line[i, 1], "a \"" cur "\" selector line must follow its sentence with no blank line")
        if (!is_selector_line(dw_cont_text[i, 1]))
          problem(dw_cont_line[i, 1], "a \"" cur "\" selector line must list backtick-quoted selectors indented by two spaces")
        for (c = 2; c <= dw_cont_count[i]; c++)
          problem(dw_cont_line[i, c], "unrecognized extra line in \"" cur "\" item")
      }
    } else {
      comb = dw_bullet_text[i]
      for (c = 1; c <= dw_cont_count[i]; c++) comb = comb " " dw_cont_text[i, c]
      if (comb !~ /`[^`]*[^` \t][^`]*`/)
        problem(dw_bullet_line[i], "a \"" cur "\" item names no test, command or check in backticks")
      else if (bad_backticks(comb))
        problem(dw_bullet_line[i], "a \"" cur "\" item has malformed backticks")
    }
  }
  dw_count = 0
}
function close_section() {
  if (cur in para) {
    if (pars != 1) problem(hl, "\"" cur "\" has " pars " paragraphs, it must have 1")
    if (words > para[cur]) problem(hl, "\"" cur "\" has " words " words, the limit is " para[cur])
  } else if (cur in lo) {
    if (cur == ticks && dw_count > 0) check_done_when()
    if (items < lo[cur] || items > hi[cur])
      problem(hl, "\"" cur "\" has " items " items, it must have " lo[cur] " to " hi[cur])
  }
  pars = 0; words = 0; items = 0; dw_count = 0; blank = 1
}
BEGIN {
  nh = split(heads, want, "|")
  n = split(paras, a, "|"); for (i = 1; i <= n; i++) { split(a[i], b, ":"); para[b[1]] = b[2] }
  n = split(lists, a, "|"); for (i = 1; i <= n; i++) { split(a[i], b, ":"); lo[b[1]] = b[2]; hi[b[1]] = b[3] }
  p = 1; cur = ""; dw_count = 0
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
    if (/^- /) {
      items++
      if (cur == ticks) {
        dw_count++
        dw_bullet_line[dw_count] = NR
        dw_bullet_text[dw_count] = $0
        dw_cont_count[dw_count] = 0
      }
    } else if (/^  / && items > 0) {
      if (cur == ticks) {
        dw_cont_count[dw_count]++
        dw_cont_line[dw_count, dw_cont_count[dw_count]] = NR
        dw_cont_text[dw_count, dw_cont_count[dw_count]] = $0
        dw_cont_after_blank[dw_count, dw_cont_count[dw_count]] = blank
      }
    } else {
      problem(NR, "in \"" cur "\" a line must start with \"- \", or with two spaces to go on from the item")
    }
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
