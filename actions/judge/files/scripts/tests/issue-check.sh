#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2317 # The code given to s and e runs later, by eval.
# Tests scripts/issue-check.sh on issue folders that it builds in a temporary place
# (scripts/tests/lib.sh). Each test starts from one clean epic and one clean slice, changes one
# thing, and looks for the exit code and the line that names the problem.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

d="$tmp/issues"
f="$d/parse/01-read.md"
ic() { scripts/issue-check.sh "$d"; }
# grow FILE BYTES: one more list item at the end of FILE, so that FILE has BYTES bytes.
grow() { local n=$(($2 - $(wc -c < "$1") - 3)); printf -- '- %s\n' "$(printf "%${n}s" | tr ' ' x)" >> "$1"; }
# words N: N words. items N: N list items, each with a backtick span.
words() { local i; for ((i = 1; i < $1; i++)); do printf 'w '; done; printf 'w'; }
items() { local i; for ((i = 1; i <= $1; i++)); do echo "- item \`$i\`"; done; }
# slice FILE TITLE and epic FILE TITLE write an issue file from the variables O C D E N R Q.
slice() {
  printf '# %s\n\n## Outcome\n\n%s\n\n## Done when\n\n%s\n\n## Not in this slice\n\n%s\n\n## Read first\n\n%s\n' \
    "$2" "$O" "$D" "$N" "$R" > "$1"
}
epic() {
  printf '# %s\n\n## Outcome\n\n%s\n\n## Decision\n\n%s\n\n## Done when\n\n%s\n\n## Not in this epic\n\n%s\n\n## Open questions for Mia\n\n%s\n' \
    "$2" "$O" "$C" "$E" "$N" "$Q" > "$1"
}
# fresh: the clean folder, with README.md and a template that the check skips.
fresh() {
  rm -rf "$d"
  mkdir -p "$d/parse" "$d/_templates"
  echo "# What this folder is" > "$d/README.md"
  echo "anything" > "$d/_templates/slice.md"
  O="The rules file is read." C="Rules live in one file." N="- Writing rules."
  D=$(items 1) E=$(items 3) R="- docs/development.md" Q="- Which file?"
  epic "$d/parse/epic.md" "Read the rules"
  slice "$d/parse/01-read.md" "Read one rule"
}
# s CODE [TITLE] and e CODE [TITLE]: the clean folder, with the slice or the epic written
# again after CODE has changed the variables.
s() { fresh; eval "$1"; slice "$d/parse/01-read.md" "${2:-Read one rule}"; }
e() { fresh; eval "$1"; epic "$d/parse/epic.md" "${2:-Read the rules}"; }

echo "usage and the folder"
check 64 "two arguments are wrong usage" scripts/issue-check.sh a b
check 64 "an option is wrong usage" scripts/issue-check.sh --all
check 0 "no issues/ folder at the top of the repository passes" scripts/issue-check.sh
says "no issues/ folder, nothing to check"
echo x > issues
check 1 "with no folder named, an issues/ that is a file fails" scripts/issue-check.sh
says "$repo/issues: there is no folder of that name"
rm issues; ln -s "$tmp" issues
check 1 "with no folder named, an issues/ that is a symbolic link fails" scripts/issue-check.sh
says "$repo/issues: a symbolic link is not allowed here"
rm issues
check 1 "a folder that was named and is not there fails" scripts/issue-check.sh "$tmp/isues"
says "issue-check: FAIL  1 problems"
check 1 "a folder that was named and is a file fails" scripts/issue-check.sh "$tmp/out"
says "$tmp/out: there is no folder of that name"
fresh; ln -s "$d" "$tmp/link"
for named in "$d" "$d//" "$tmp/link"; do
  check 0 "a clean folder passes, named as $named" scripts/issue-check.sh "$named"
  says "issue-check: PASS  2 files"
done
s 'O=$(words 30); D=$(items 5); R=$(printf -- "- one\n  goes on")'
check 0 "a slice at its limits passes: 30 words of outcome, 5 Done when items, a line that goes on" ic
e 'C=$(words 40); E=$(items 6)'
check 0 "an epic at its limits passes: 40 words of decision, 6 Done when items" ic

echo "1 the title"
s : "$(printf 'x%.0s' {1..69})é"
check 0 "a title of 70 characters passes, and a letter of two bytes counts as one" ic
s : "$(printf 'x%.0s' {1..71})"
check 1 "a title of 71 characters fails" ic
says "01-read.md:1: the title has 71 characters, the limit is 70"
s : "Read one rule."
check 1 "a title that ends with a full stop fails" ic
says "01-read.md:1: the title ends with a full stop"
s : " "
check 1 "an empty title fails" ic
says "01-read.md:1: the title is empty"
fresh; echo "Read one rule" > "$d/parse/01-read.md"
check 1 "a first line that is not a title fails" ic
says "01-read.md:1: line 1 is not a title"
fresh; sed '1s/^# /#/' "$f" > "$tmp/x"; mv "$tmp/x" "$f"
check 1 '"#Title" with no space is not a title' ic
says "01-read.md:1: line 1 is not a title"

echo "2 titles are unique"
s : "read THE rules"
check 1 "two titles that differ only in case fail" ic
says "epic.md:1: the title is used already in $d/parse/01-read.md"
s : "Read the rules  "
check 1 "two titles that differ only by spaces at the end fail" ic
says "the title is used already in"
s : "  $(printf '%70s' '' | tr ' ' a)"
check 0 "a title of 70 characters after more than one space passes" ic
s : " Read the rules"
check 1 "two titles that differ only by spaces after the # fail" ic
says "the title is used already in"

echo "3 headings"
s 'R=$(printf -- "- a\n\n## Notes")'
check 1 "a heading that is not one of the list fails" ic
says '01-read.md:19: the heading "## Notes" is not allowed here'
fresh; grep -v '^## Read first' "$d/parse/01-read.md" > "$tmp/x"; mv "$tmp/x" "$d/parse/01-read.md"
check 1 "a missing heading fails" ic
says 'the heading "## Read first" is missing'
fresh; : > "$d/parse/01-read.md"
check 1 "an empty file fails, and its problems are on line 1" ic
says '01-read.md:1: the heading "## Outcome" is missing'
says '01-read.md:1: line 1 is not a title'
fresh; sed "s/^## Read first/##$(printf '\t')Read first/" "$f" > "$tmp/x"; mv "$tmp/x" "$f"
check 1 "a heading with a tab after the # is not one of the list" ic
says 'Read first" is not allowed here'
fresh; sed '2s/^$/Some text./' "$f" > "$tmp/x"; mv "$tmp/x" "$f"
check 1 "text between the title and the first heading fails" ic
says "01-read.md:2: text before the first heading"
fresh; sed '4d' "$f" > "$tmp/x"; mv "$tmp/x" "$f"
check 0 "a heading followed at once by its text passes" ic
s 'N=$(printf -- "- a\n\n## Done when\n\n- \`b\`")'
check 1 "a heading that comes twice fails" ic
says '01-read.md:15: the heading "## Done when" is not allowed here'

echo "4 code fences"
for fence in '```' '~~~' '  ```' "$(printf '\t%s' '```')" '- ~~~' '- a ```'; do
  s "R=\$(printf -- '- a\n%s' '$fence')"
  check 1 "$fence fails" ic
  says "01-read.md:18: a code fence is not allowed"
done

echo "5 and 6 the paragraphs"
s 'O=$(words 31)'
check 1 "an outcome of 31 words fails" ic
says '01-read.md:3: "Outcome" has 31 words, the limit is 30'
s 'O=$(printf "One.\n\nTwo.")'
check 1 "an outcome of two paragraphs fails" ic
says '01-read.md:3: "Outcome" has 2 paragraphs, it must have 1'
s 'O=""'
check 1 "an empty outcome fails" ic
says '01-read.md:3: "Outcome" has 0 paragraphs, it must have 1'
s 'O="- one"'
check 1 "an outcome with a list item fails" ic
says '01-read.md:5: "Outcome" holds a list item'
e 'C=$(words 41)'
check 1 "a decision of 41 words fails" ic
says 'epic.md:7: "Decision" has 41 words, the limit is 40'
e 'C="- one"'
check 1 "a decision with a list item fails" ic
says 'epic.md:9: "Decision" holds a list item'

echo "7 the lists"
s 'R=$(printf -- "- one\ntwo")'
check 1 "a line that is not an item fails" ic
says '01-read.md:18: in "Read first" a line must start with "- "'
s 'R="  two"'
check 1 "a line of two spaces before any item fails" ic
says '01-read.md:17: in "Read first" a line must start with "- "'
s 'D=$(items 6)'
check 1 "a slice with 6 Done when items fails" ic
says '01-read.md:7: "Done when" has 6 items, it must have 1 to 5'
s 'D=""'
check 1 "a slice with no Done when item fails" ic
says '"Done when" has 0 items, it must have 1 to 5'
s 'N=$(items 4)'
check 1 "a slice with 4 Not in this slice items fails" ic
says '"Not in this slice" has 4 items, it must have 1 to 3'
s 'R=$(items 6)'
check 1 "a slice with 6 Read first items fails" ic
says '"Read first" has 6 items, it must have 1 to 5'
e 'E=$(items 2)'
check 1 "an epic with 2 Done when items fails" ic
says '"Done when" has 2 items, it must have 3 to 6'
e 'N=$(items 6)'
check 1 "an epic with 6 Not in this epic items fails" ic
says '"Not in this epic" has 6 items, it must have 1 to 5'
e 'Q=$(items 4)'
check 1 "an epic with 4 questions fails" ic
says '"Open questions for Mia" has 4 items, it must have 1 to 3'

echo "8 Done when names a test"
s 'D="- it works"'
check 1 "a Done when item with no backtick span fails" ic
says '01-read.md:9: a "Done when" item names no test, command or check in backticks'
s 'D=$(printf -- "- it works\n- \`just ci\`")'
check 1 "a first Done when item with no backtick span fails, when the second has one" ic
says '01-read.md:9: a "Done when" item names no test'
e 'E=$(printf -- "- a\n- b\n- c")'
check 0 "an epic's Done when items need no backticks" ic
s 'D=$(printf -- "- it works, see\n  \`just ci\`")'
check 0 "a backtick span on a line that goes on counts" ic
for span in '`' '``' '` `'; do
  s "D='- it works $span'"
  check 1 "$span is not a backtick span" ic
  says 'a "Done when" item names no test'
done

echo "9 words in the file"
s 'R=$(printf -- "- %s\n- %s" "$(words 60)" "$(words 77)")'
check 0 "a slice of 150 words passes" ic
s 'R=$(printf -- "- %s\n- %s" "$(words 60)" "$(words 78)")'
check 1 "a slice of 151 words fails" ic
says "01-read.md:1: the file has 151 words, the limit is 150"
e 'Q=$(printf -- "- %s\n- %s" "$(words 80)" "$(words 96)")'
check 0 "an epic of 200 words passes" ic
e 'Q=$(printf -- "- %s\n- %s" "$(words 80)" "$(words 97)")'
check 1 "an epic of 201 words fails" ic
says "epic.md:1: the file has 201 words, the limit is 200"

echo "bytes in the file"
fresh; grow "$f" 1500; grow "$d/parse/epic.md" 2000
check 0 "a slice of 1500 bytes and an epic of 2000 bytes pass" ic
fresh; grow "$f" 1501; grow "$d/parse/epic.md" 2001
check 1 "a slice of 1501 bytes and an epic of 2001 bytes fail" ic
says "01-read.md:1: the file has 1501 bytes, the limit is 1500"
says "epic.md:1: the file has 2001 bytes, the limit is 2000"
fresh; grow "$f" 1501; printf '%s' "$(cat "$f")" > "$tmp/x"; mv "$tmp/x" "$f"
check 0 "a slice of 1500 bytes with no newline at the end passes" ic

echo "control characters"
for c in '\r 15' '\001 15' '\177 1'; do
  fresh; sed "${c#* }s/\$/$(printf '%b' "${c% *}")/" "$f" > "$tmp/x"; mv "$tmp/x" "$f"
  check 1 "the control character ${c% *} on line ${c#* } fails" ic
  says "01-read.md:${c#* }: a control character is not allowed"
  cp "$tmp/out" "$tmp/seen"
  check 1 "and no problem line holds it" grep -q "$(printf '%b' "${c% *}")" "$tmp/seen"
done
fresh; printf -- '- a\000b\n' >> "$f"
check 1 "a NUL byte fails" ic
says "01-read.md:18: a control character is not allowed"
fresh; printf -- '- a\001\n- b\001\n' >> "$f"
check 1 "control characters on two lines are one problem" ic
says "issue-check: FAIL  1 problems"

echo "10 epic folders"
fresh; rm "$d/parse/epic.md"
check 1 "an epic folder without epic.md fails" ic
says "$d/parse: the epic folder has no epic.md"
fresh; for n in 02 03 04 05 06 07 08 09 10; do slice "$d/parse/$n-s.md" "Slice $n"; done
check 0 "an epic folder with 10 slices passes" ic
slice "$d/parse/11-s.md" "Slice 11"
check 1 "an epic folder with 11 slices fails" ic
says "$d/parse: the epic folder holds 11 slices, the limit is 10"
fresh; cp -R "$d/parse" "$d/two"; epic "$d/two/epic.md" "Two"; slice "$d/two/01-read.md" "Two one"
check 0 "two epic folders pass" ic
cp -R "$d/parse" "$d/three"; epic "$d/three/epic.md" "Three"; slice "$d/three/01-read.md" "Three one"
check 0 "three epic folders pass" ic
says "issue-check: PASS  6 files"
fresh; slice "$d/parse/01-other.md" "Another rule"; slice "$d/parse/03-gap.md" "A third rule"
check 1 "two slices with the number 01 fail, and a gap in the numbers does not" ic
says "$d/parse/01-read.md: another slice of this epic has the number 01"
says "issue-check: FAIL  1 problems"

echo "11 names"
for bad in Parse/ notes.md parse/1-read.md parse/01-Read.md parse/01-read.txt parse/sub/ \
  README.md/ parse/epic.md/ parse/01-x.md/; do
  fresh; rm -f "$d/${bad%/}"
  case "$bad" in */) mkdir "$d/$bad" ;; *) echo x > "$d/$bad" ;; esac
  check 1 "the name $bad fails" ic
  says "$d/${bad%/}: the name is not expected here"
done
fresh; mkdir "$d/Bad"; cp "$d/parse/"* "$d/Bad/"
check 1 "a misnamed folder that holds files is one problem" ic
says "issue-check: FAIL  1 problems"
fresh; echo x > "$d/.DS_Store"; echo x > "$d/parse/.DS_Store"
check 0 "a .DS_Store file is skipped, at the top and in an epic folder" ic
fresh; mkdir "$d/.DS_Store"
check 1 "a folder named .DS_Store is not skipped" ic
says "$d/.DS_Store: the name is not expected here"
fresh; mkdir "$tmp/elsewhere"; ln -s "$tmp/elsewhere" "$d/linked"; ln -s 01-read.md "$d/parse/02-link.md"
check 1 "a symbolic link to a folder or to a file fails" ic
says "$d/linked: a symbolic link is not allowed here"
says "$d/parse/02-link.md: a symbolic link is not allowed here"
fresh; chmod 311 "$d/parse"
check 1 "a folder that cannot be listed fails" ic
says "$d/parse: the folder cannot be listed"
chmod 755 "$d/parse"; chmod 311 "$d"
check 1 "an issues folder that cannot be listed fails" ic
says "$d: a folder in it cannot be listed"
chmod 755 "$d"

echo "every problem in one run, and a file it cannot read"
s 'O=$(words 31); N=$(items 4)'; echo x > "$d/notes.md"
check 1 "two problems in a file and a problem with a name are all counted" ic
says "issue-check: FAIL  3 problems"
fresh; chmod 000 "$d/parse/01-read.md"
check 1 "a file that cannot be read fails" ic
says "01-read.md:1: the file cannot be read"
chmod 644 "$d/parse/01-read.md"


echo "12 Done when contract form (issues/done-when/01-issue-form.md)"
# issue_form::accepts_criterion_with_selectors
s 'D=$(printf -- "- Missing type size holds the verdict.\n  \`req::missing_holds\`\n\n- Empty report names all with \`bouncer\`.\n  \`req::empty_all\` \`req::unavail\` \`req::extra\`")'
check 0 "issue_form::accepts_criterion_with_selectors accepts 1-3 selectors and blank line between items" ic

# issue_form::rejects_incomplete_item
s 'D=$(printf -- "- First sentence.\n  \`req::one\`\n- Second sentence with \`inline\` tick only.")'
check 1 "issue_form::rejects_incomplete_item rejects missing selector line on later item" ic
says '01-read.md:11: a "Done when" item has no indented test selector line'

s 'D=$(printf -- "- First sentence with \`inline\` tick only.\n- Second sentence.\n  \`req::two\`")'
check 1 "issue_form::rejects_incomplete_item rejects missing selector line on earlier item" ic
says '01-read.md:9: a "Done when" item has no indented test selector line'

s 'D=$(printf -- "- First wrapped line\n  second wrapped line\n  \`req::one\`")'
check 1 "issue_form::rejects_incomplete_item rejects wrapped sentence before selector line" ic
says '01-read.md:10: a "Done when" selector line must list backtick-quoted selectors indented by two spaces'
says '01-read.md:11: unrecognized extra line in "Done when" item'

for empty_bullet in '- `only_backtick`' '- `only_backtick`.' '- .' '-   ' '- `a` `b`'; do
  s "D=\$(printf -- '%s\n  \`req::one\`' '$empty_bullet')"
  check 1 "issue_form::rejects_incomplete_item rejects missing plain sentence: $empty_bullet" ic
  says '01-read.md:9: a "Done when" item has no plain sentence'
done

tab=$(printf '\t')
for bad_bullet in '- Check `unclosed' '- Check `` empty' '- Check ` ` blank' "- Check \`$tab\` tab" \
  '- Check `ok` and `` empty' '- Check `ok` and ` ` blank' '- Check `a``b` adj'; do
  s "D=\$(printf -- '%s\n  \`req::one\`' '$bad_bullet')"
  check 1 "issue_form::rejects_incomplete_item rejects malformed bullet backticks: $bad_bullet" ic
  says '01-read.md:9: a "Done when" item has malformed backticks'
done

for bad_sel in '  `req::one`, `req::two`' '   `req::one`' '  - `req::one`' '  (`req::one`)' \
  '  `req::one`.' '  `cargo test --lib`.' '  `just ci`, `cargo test --lib`' '  ``req::one``' \
  '  `req::one` ``req::two``' '  ``' '  ` `' "  \`$tab\`" '  `req::one` ``' '  `req::one` ` `' \
  "  \`req::one\` \`$tab\`" "  \`req::one\`$tab\`req::two\`" '  `req::one``req::two`'; do
  s "D=\$(printf -- '- Sentence.\n%s' '$bad_sel')"
  check 1 "issue_form::rejects_incomplete_item rejects malformed selector line: $bad_sel" ic
  says '01-read.md:10: a "Done when" selector line must list backtick-quoted selectors indented by two spaces'
done

for bad_bt in '  `req::one' '  `req::one` `req::two' '  `req::one` `just ci' '  `req::one `req::two`' \
  '  `req::one `just ci`' '  `req::one` req::two`' '  `req::one` just ci`' '  req::one` `req::two`' \
  '  `req::one` req::two`.' '  ``req::one`' '  `req::one` just ci` `req::three'; do
  s "D=\$(printf -- '- Sentence with \`tick\`.\n%s' '$bad_bt')"
  check 1 "issue_form::rejects_incomplete_item rejects unclosed or misaligned backticks: $bad_bt" ic
  says '01-read.md:9: a "Done when" item has malformed backticks'
done

s 'D=$(printf -- "- Sentence.\n  \`req::one\`\n  extra line one\n  extra line two")'
check 1 "issue_form::rejects_incomplete_item rejects multiple extra lines after selector" ic
says '01-read.md:11: unrecognized extra line in "Done when" item'
says '01-read.md:12: unrecognized extra line in "Done when" item'

s 'D=$(printf -- "- Sentence.\n\n  \`req::one\`")'
check 1 "issue_form::rejects_incomplete_item rejects blank line before selector" ic
says '01-read.md:11: a "Done when" selector line must follow its sentence with no blank line'

# issue_form::preserves_existing_issues
s 'D=$(printf -- "- Legacy item wrapped onto\n  \`gh pr checks\` still shows passing prose.\n- Running \`cargo test --\n  --\` checks everything with \`ci\`\n- Running \`cargo test --\n  --\` checks everything with \`\n  ci\` and passes.\n- The command prints\n  \`bouncer\` when given \`\n  --version\` on stdout.\n- Check \`just ci\`\n  ---")'
check 0 "issue_form::preserves_existing_issues preserves legacy wrapped prose, wrapped code spans, and symbol continuations" ic

finish issue-check
