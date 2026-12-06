#!/usr/bin/env bash
# Offline tests for scripts/project-board-sync.sh using a stand-in gh on PATH.
# Enforces strict token scoping, required flags (--state open, --limit, --json, --paginate,
# per_page=100), GraphQL variables (org/num/owner/repo), and exact full mutation payloads.
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

export GH_FAKE="$tmp/gh"
mkdir -p "$tmp/bin" "$GH_FAKE" issues/alpha
for s in 01-ready 02-needs 03-done 04-blocked 05-offboard 06-archived 07-nofile 08-off-unapproved 09-inprog 10-needs-ok 11-no-issue; do
  echo "# $s" > "issues/alpha/$s.md"
done

cat > "$tmp/bin/gh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail
{ printf 'TOK=%s gh' "${GH_TOKEN:-}"; printf ' [%s]' "$@"; echo; } >> "$GH_FAKE/log"
want_tok() { [ "${GH_TOKEN:-}" = "$1" ] || { echo "wrong token '${GH_TOKEN:-}', wanted '$1'" >&2; exit 99; }; }
case "$1 ${2:-}" in
  "issue list")
    want_tok repo-tok
    [ "$*" = "issue list --repo org/bouncer --state open --limit 1000 --json number,body,labels" ] || { echo "bad issue list flags: $*" >&2; exit 97; }
    cat "$GH_FAKE/issues.json"; exit 0 ;;
  "pr list")
    want_tok repo-tok
    [ "$*" = "pr list --repo org/bouncer --state open --limit 30 --json number,isCrossRepository,author" ] || { echo "bad pr list flags: $*" >&2; exit 97; }
    cat "$GH_FAKE/open-prs.json"; exit 0 ;;
esac
[ "$1" = "api" ] || { echo "unknown gh call: $*" >&2; exit 1; }
shift; pag=0; if [ "${1:-}" = "--paginate" ]; then pag=1; shift; fi
ep=$1; shift
if [ "$ep" = "graphql" ]; then
  want_tok board-tok
  q="" org="" own="" rep="" num="" pid="" cid="" iid="" fid="" oid=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -f) case "$2" in
            query=*) q=${2#query=} ;; org=*) org=${2#org=} ;; owner=*) own=${2#owner=} ;; repo=*) rep=${2#repo=} ;;
            projectId=*) pid=${2#projectId=} ;; contentId=*) cid=${2#contentId=} ;; itemId=*) iid=${2#itemId=} ;;
            fieldId=*) fid=${2#fieldId=} ;; optionId=*) oid=${2#optionId=} ;;
          esac; shift 2 ;;
      -F) case "$2" in num=*) num=${2#num=} ;; esac; shift 2 ;;
      *) shift ;;
    esac
  done
  case "$q" in
    *projectV2\(number:*) [ "$org" = "org" ] && [ "$num" = "11" ] || exit 96; cat "$GH_FAKE/proj.json" ;;
    *projectItems*) [ "$own" = "org" ] && [ "$rep" = "bouncer" ] || exit 96; cat "$GH_FAKE/igql-$num.json" ;;
    *addProjectV2ItemById*) printf 'ADD %s %s\n' "$pid" "$cid" >> "$GH_FAKE/mutations"; echo '{"data":{"addProjectV2ItemById":{"item":{"id":"PVTI_NEW"}}}}' ;;
    *updateProjectV2ItemFieldValue*) printf 'UPD %s %s %s %s\n' "$pid" "$iid" "$fid" "$oid" >> "$GH_FAKE/mutations"; cat "$GH_FAKE/upd-resp.json" ;;
    *) echo "unknown graphql" >&2; exit 1 ;;
  esac; exit 0
fi
want_tok repo-tok
case "$ep" in
  repos/*/pulls/*/commits\?per_page=100) [ "$pag" = 1 ] || exit 98; n=${ep%/commits*}; cat "$GH_FAKE/commits-${n##*/}.json" ;;
  repos/*/pulls/*) cat "$GH_FAKE/pr-${ep##*/}.json" ;;
  *) echo "unknown endpoint: $ep" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" GH_REPO="org/bouncer" GH_TOKEN="repo-tok" PROJECT_BOARD_TOKEN="board-tok"

# shellcheck disable=SC2016 # Backticks are Markdown.
footer() { printf 'Body\n\n_This text is kept in `%s` on `main`. An edit made here is overwritten._' "$1"; }
# shellcheck disable=SC2317 # Invoked via check().
run_sync() { : > "$GH_FAKE/log"; : > "$GH_FAKE/mutations"; scripts/project-board-sync.sh "$@"; }
# shellcheck disable=SC2317 # Invoked via check().
muts_eq() { [ "$(cat "$GH_FAKE/mutations")" = "$1" ]; }
# shellcheck disable=SC2317 # Invoked via check().
log_empty() { [ ! -s "$GH_FAKE/log" ]; }
one_pr() { printf '[{"number":%s,"isCrossRepository":false,"author":{"is_bot":false}}]\n' "$1" > "$GH_FAKE/open-prs.json"; }
mk_c() { printf '%s\n' "$2" > "$GH_FAKE/commits-$1.json"; }
mk_pr() {
  local n=$1 st=$2 dr=$3 cm=$4 rp=${5:-Org/Bouncer} ut=${6:-User}
  printf '{"state":"%s","draft":%s,"commits":%s,"head":{"repo":{"full_name":"%s"}},"user":{"type":"%s"}}\n' \
    "$st" "$dr" "$cm" "$rp" "$ut" > "$GH_FAKE/pr-$n.json"
}
mk_igql() {
  local num=$1 item=$2 arch=$3 opt=$4 name=$5 pi_more=${6:-false} fv_more=${7:-false} state=${8:-OPEN}
  local other='{"id":"PVTI_OTH","isArchived":false,"project":{"id":"PVT_OTHER"},"fieldValues":{"pageInfo":{"hasNextPage":false},"nodes":[]}}'
  if [ -z "$item" ]; then
    printf '{"data":{"repository":{"issue":{"id":"I_%s","state":"%s","projectItems":{"pageInfo":{"hasNextPage":%s},"nodes":[%s]}}}}}\n' "$num" "$state" "$pi_more" "$other"
  else
    local fvn='{"optionId":"X","name":"Other","field":{"id":"FLD_OTHER"}}'
    if [ -n "$opt" ]; then fvn="$fvn,{\"optionId\":\"$opt\",\"name\":\"$name\",\"field\":{\"id\":\"FLD_1\"}}"; fi
    printf '{"data":{"repository":{"issue":{"id":"I_%s","state":"%s","projectItems":{"pageInfo":{"hasNextPage":%s},"nodes":[%s,{"id":"%s","isArchived":%s,"project":{"id":"PVT_1"},"fieldValues":{"pageInfo":{"hasNextPage":%s},"nodes":[{},%s]}}]}}}}}\n' \
      "$num" "$state" "$pi_more" "$other" "$item" "$arch" "$fv_more" "$fvn"
  fi > "$GH_FAKE/igql-$num.json"
}
reset_fixtures() {
  rm -f "$GH_FAKE"/pr-*.json "$GH_FAKE"/commits-*.json
  echo '[]' > "$GH_FAKE/open-prs.json"
  echo '{"data":{"updateProjectV2ItemFieldValue":{"projectV2Item":{"id":"PVTI_X"}}}}' > "$GH_FAKE/upd-resp.json"
  printf '%s\n' '{"data":{"organization":{"projectV2":{"id":"PVT_1","field":{"id":"FLD_1","options":[{"id":"OPT_NR","name":"Needs Review"},{"id":"OPT_RD","name":"Ready"},{"id":"OPT_IP","name":"In Progress"},{"id":"OPT_IR","name":"In Review"},{"id":"OPT_DN","name":"Done"}]}}}}}' > "$GH_FAKE/proj.json"
  # Append real CRLF terminator to every issue body inside jq (matching issue-sync.sh).
  jq -n --arg b1 "$(footer issues/alpha/01-ready.md)" --arg b2 "$(footer issues/alpha/02-needs.md)" \
    --arg b3 "$(footer issues/alpha/03-done.md)" --arg b4 "$(footer issues/alpha/04-blocked.md)" \
    --arg b5 "$(footer issues/alpha/05-offboard.md)" --arg b6 "$(footer issues/alpha/06-archived.md)" \
    --arg b7 "$(footer issues/alpha/07-nofile.md)" --arg b8 "$(footer issues/alpha/08-off-unapproved.md)" \
    --arg b9 "$(footer issues/alpha/09-inprog.md)" --arg b10 "$(footer issues/alpha/10-needs-ok.md)" '[
    {"number":1,"body":($b1+"\r\n"),"labels":[]}, {"number":2,"body":($b2+"\r\n"),"labels":[]},
    {"number":3,"body":($b3+"\r\n"),"labels":[{"name":"approved-to-build"}]},
    {"number":4,"body":($b4+"\r\n"),"labels":[{"name":"approved-to-build"},{"name":"blocked-on-mia"}]},
    {"number":5,"body":($b5+"\r\n"),"labels":[{"name":"approved-to-build"}]},
    {"number":6,"body":($b6+"\r\n"),"labels":[{"name":"approved-to-build"}]},
    {"number":7,"body":($b7+"\r\n"),"labels":[{"name":"approved-to-build"},{"name":"no-file"}]},
    {"number":8,"body":($b8+"\r\n"),"labels":[]}, {"number":9,"body":($b9+"\r\n"),"labels":[]},
    {"number":10,"body":($b10+"\r\n"),"labels":[{"name":"approved-to-build"}]}]' > "$GH_FAKE/issues.json"
  mk_igql 1 PVTI_1 false OPT_RD "Ready"; mk_igql 2 PVTI_2 false OPT_NR "Needs Review"
  mk_igql 3 PVTI_3 false OPT_DN "Done"; mk_igql 4 PVTI_4 false OPT_RD "Ready"
  mk_igql 5 "" false "" ""; mk_igql 6 PVTI_6 true OPT_RD "Ready"
  mk_igql 7 PVTI_7 false OPT_RD "Ready"; mk_igql 8 "" false "" ""
  mk_igql 9 PVTI_9 false OPT_IP "In Progress"; mk_igql 10 PVTI_10 false OPT_NR "Needs Review"
}

# 1. Zero open PRs; multi-page unique CRLF slice + case-insensitive GH_REPO + Ready/In Progress/approved Needs Review -> In Review
reset_fixtures
check 0 "zero open PRs exits 0 with no graphql" run_sync; says "No open slice pull requests"
check 0 "zero-PR no graphql" bash -c "! grep -q graphql \"$GH_FAKE/log\""
one_pr 10; mk_pr 10 open false 6 Org/Bouncer
mk_c 10 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}},{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}},{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}][{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}},{"commit":{"message":"Closes-slice: issues/alpha/09-inprog.md\r\n"}},{"commit":{"message":"Closes-slice: issues/alpha/10-needs-ok.md"}}]'
check 0 "ready PR moves Ready, unique-CRLF In Progress, and approved Needs Review -> In Review" run_sync
check 0 "exact mutations for #1, #9, #10" muts_eq $'UPD PVT_1 PVTI_1 FLD_1 OPT_IR\nUPD PVT_1 PVTI_9 FLD_1 OPT_IR\nUPD PVT_1 PVTI_10 FLD_1 OPT_IR'
check 0 "dry-run on-board makes zero mutations" run_sync --dry-run; says "would move issue #1"; check 0 "dry-run empty" muts_eq ""

# 2. Draft PR skips fork/bot/closed; cross-PR dedup on Ready + no-op In Review + demote
reset_fixtures
printf '%s\n' '[{"number":11,"isCrossRepository":false,"author":{"is_bot":false}},{"number":12,"isCrossRepository":true,"author":{"is_bot":false}},{"number":13,"isCrossRepository":false,"author":{"is_bot":true}},{"number":20,"isCrossRepository":false,"author":{"is_bot":false}},{"number":21,"isCrossRepository":false,"author":{"is_bot":false}},{"number":22,"isCrossRepository":false,"author":{"is_bot":false}}]' > "$GH_FAKE/open-prs.json"
mk_pr 11 open true 1; mk_pr 20 closed false 1; mk_pr 21 open false 1 other/bouncer; mk_pr 22 open false 1 Org/Bouncer Bot
mk_c 11 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}]'
check 0 "draft PR moves Ready -> In Progress while skipping fork/bot/closed PRs" run_sync; check 0 "exact mutation OPT_IP" muts_eq "UPD PVT_1 PVTI_1 FLD_1 OPT_IP"
printf '%s\n' '[{"number":11,"isCrossRepository":false,"author":{"is_bot":false}},{"number":14,"isCrossRepository":false,"author":{"is_bot":false}}]' > "$GH_FAKE/open-prs.json"
mk_pr 14 open false 1; cp "$GH_FAKE/commits-11.json" "$GH_FAKE/commits-14.json"
check 0 "draft + ready overlap on Ready card deduplicates to one In Review mutation" run_sync; check 0 "single deduped OPT_IR" muts_eq "UPD PVT_1 PVTI_1 FLD_1 OPT_IR"
mk_igql 1 PVTI_1 false OPT_IR "In Review"; check 0 "draft + ready overlap on In Review card is no-op" run_sync; check 0 "no-op empty" muts_eq ""
one_pr 11; check 0 "draft-only demotes In Review -> In Progress" run_sync; check 0 "demoted to OPT_IP" muts_eq "UPD PVT_1 PVTI_1 FLD_1 OPT_IP"

# 3. Guarded cards + GraphQL CLOSED race skipped; off-board approved dry-run & add/update
reset_fixtures
printf '%s\n' '[{"number":15,"isCrossRepository":false,"author":{"is_bot":false}},{"number":16,"isCrossRepository":false,"author":{"is_bot":false}}]' > "$GH_FAKE/open-prs.json"
mk_pr 15 open false 1; mk_c 15 '[{"commit":{"message":"Closes-slice: issues/alpha/02-needs.md\nCloses-slice: issues/alpha/03-done.md\nCloses-slice: issues/alpha/04-blocked.md\nCloses-slice: issues/alpha/06-archived.md\nCloses-slice: issues/alpha/07-nofile.md"}}]'
mk_pr 16 open false 1; mk_c 16 '[{"commit":{"message":"Closes-slice: issues/alpha/05-offboard.md\nCloses-slice: issues/alpha/08-off-unapproved.md\nCloses-slice: issues/alpha/99-missing.md\nCloses-slice: issues/alpha/11-no-issue.md\nCloses-slice: issues/alpha/01-ready.md"}}]'
mk_igql 1 PVTI_1 false OPT_RD "Ready" false false CLOSED
check 0 "dry-run off-board approved makes zero mutations" run_sync --dry-run; says "would add issue #5"; check 0 "dry-run off-board empty" muts_eq ""
check 0 "mutates #5 only while skipping guarded, unapproved, missing, and CLOSED-race cards" run_sync
says "in 'Needs Review' without approved-to-build; skipping"; says "already Done; leaving untouched"
says "labeled no-file or blocked-on-mia; skipping"; says "archived on Project 11; skipping"
says "lacks approved-to-build; skipping"; says "does not exist on main; skipping"; says "is CLOSED; skipping"
check 0 "exact ADD + UPD for #5 only" muts_eq $'ADD PVT_1 I_5\nUPD PVT_1 PVTI_NEW FLD_1 OPT_IR'

# 4. Malformed trailers ignored; bulk PR (>5) skipped without blocking peer PR
reset_fixtures; one_pr 17; mk_pr 17 open false 1
mk_c 17 '[{"commit":{"message":" Closes-slice: issues/alpha/01-ready.md\nCloses-slice: issues/alpha/epic.md\nCloses-slice: issues/../01-ready.md\nCloses-slice: issues/alpha/01-ready.md extra"}}]'
check 0 "ignores malformed Closes-slice lines with zero graphql" run_sync; check 0 "no graphql" bash -c "! grep -q graphql \"$GH_FAKE/log\""
printf '%s\n' '[{"number":18,"isCrossRepository":false,"author":{"is_bot":false}},{"number":14,"isCrossRepository":false,"author":{"is_bot":false}}]' > "$GH_FAKE/open-prs.json"
mk_pr 18 open false 1; mk_c 18 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md\nCloses-slice: issues/alpha/02-needs.md\nCloses-slice: issues/alpha/03-done.md\nCloses-slice: issues/alpha/04-blocked.md\nCloses-slice: issues/alpha/05-offboard.md\nCloses-slice: issues/alpha/06-archived.md"}}]'
mk_pr 14 open false 1; mk_c 14 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}]'
check 0 "skips bulk PR (>5 slices) without blocking peer PR" run_sync; says "skipping bulk PR"; check 0 "peer PR updated #1" muts_eq "UPD PVT_1 PVTI_1 FLD_1 OPT_IR"

# 5. Fail-closed checks (each self-contained)
reset_fixtures
jq -n '[range(30) | {number:(.+1),isCrossRepository:false,author:{is_bot:false}}]' > "$GH_FAKE/open-prs.json"
check 1 "refuses MAX_OPEN_PRS limit" run_sync; says "30 open pull requests returned"

reset_fixtures; one_pr 19; mk_pr 19 open false 251; mk_c 19 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}]'
check 1 "refuses truncated commit list" run_sync; says "refusing truncated list"

mk_pr 19 open false 1
printf '%s\n' '{"data":{"repository":{"issue":{"id":"I_1","state":"OPEN","projectItems":null}}}}' > "$GH_FAKE/igql-1.json"
check 1 "fails closed on null projectItems" run_sync; says "malformed projectItems"
printf '%s\n' '{"data":{"repository":{"issue":null}}}' > "$GH_FAKE/igql-1.json"
check 1 "fails closed when issue unreadable" run_sync; says "PROJECT_BOARD_TOKEN could not read issue #1"
mk_igql 1 "" false "" "" true false
check 1 "fails closed on >100 project memberships" run_sync; says "refusing duplicate add"
mk_igql 1 PVTI_1 false "" "" false true
check 1 "fails closed on >20 field values with absent Status node" run_sync; says "refusing uncertain read"
mk_igql 1 PVTI_1 false OPT_RD "Ready"
printf '%s\n' '{"data":{"organization":{"projectV2":{"id":"PVT_1","field":{"id":"FLD_1","options":[{"id":"OPT_RD","name":"Ready"}]}}}}}' > "$GH_FAKE/proj.json"
check 1 "fails closed on missing Status options" run_sync; says "missing Status field or required options"

reset_fixtures; one_pr 19; mk_pr 19 open false 1; mk_c 19 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}]'
echo '{"data":{"updateProjectV2ItemFieldValue":{"projectV2Item":null}}}' > "$GH_FAKE/upd-resp.json"
check 1 "fails closed on empty mutation response" run_sync; says "returned no item id"

reset_fixtures; one_pr 19; mk_pr 19 open false 1; mk_c 19 '[{"commit":{"message":"Closes-slice: issues/alpha/01-ready.md"}}]'
jq '. + [{"number":99,"body":.[0].body,"labels":[]}]' "$GH_FAKE/issues.json" > "$GH_FAKE/i2" && mv "$GH_FAKE/i2" "$GH_FAKE/issues.json"
check 1 "refuses duplicate open issues" run_sync; says "duplicate open issues match"

check 1 "rejects invalid GH_REPO query string" env GH_REPO="org/bouncer?x=1" scripts/project-board-sync.sh; says "GH_REPO must be owner/repo"
check 1 "rejects path-traversal GH_REPO" env GH_REPO="org/.." scripts/project-board-sync.sh; says "cannot be '.' or '..'"
: > "$GH_FAKE/log"; check 0 "skips cleanly with zero gh calls when PROJECT_BOARD_TOKEN unset" env -u PROJECT_BOARD_TOKEN scripts/project-board-sync.sh
says "PROJECT_BOARD_TOKEN secret is not set"; check 0 "zero gh calls" log_empty
check 64 "rejects unexpected argument" scripts/project-board-sync.sh extra
finish "project-board-sync"
