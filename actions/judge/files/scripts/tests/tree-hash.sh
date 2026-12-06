#!/usr/bin/env bash
# Tests scripts/tree-hash.sh in a repository made for the purpose (scripts/tests/lib.sh).
#
# The last part is about time. Git compares a file with its index by size and by time, to the
# second, and reads the content only when the file is as new as the index. So the test makes
# an edit that keeps the size of the file, in the same second as the commit, and takes the
# hash in a later second. It waits one second for that. A round in which the clock moved on
# between the commit and the edit shows nothing, and is made again, five times at most.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

th() { scripts/tree-hash.sh; }
# differs HASH: the hash now is a hash, and it is not HASH.
differs() {
  local now
  now=$(th) && [[ "$now" =~ ^[0-9a-f]{40,}$ ]] && [ -n "$1" ] && [ "$now" != "$1" ]
}

echo first > a.txt
git add -A
git commit -q -m "first"

echo "the hash"
clean=$(th)
check 0 "a checkout with no changes has the hash of the tree of its commit" \
  test "$clean" = "$(git rev-parse 'HEAD^{tree}')"
echo "a longer line" > a.txt
check 0 "a change that is not committed gives another hash" differs "$clean"
check 0 "the change is not staged by taking the hash" git diff --cached --quiet
git checkout -q a.txt
echo new > b.txt
check 0 "a new file that is not ignored gives another hash" differs "$clean"
rm b.txt
mkdir -p .bouncer-dev
echo result > .bouncer-dev/note
check 0 "a file that is ignored does not" test "$(th)" = "$clean"

echo "an edit that keeps the size of the file, in the second of the commit"
round=0 one_second=0 before=""
while [ "$round" -lt 5 ] && [ "$one_second" = 0 ]; do
  round=$((round + 1))
  start=$(date +%s)
  echo "wrong$round" > lib.txt
  git add -A
  git commit -q -m "round $round"
  before=$(th)
  echo "right$round" > lib.txt
  [ "$(date +%s)" != "$start" ] || one_second=1
done
check 0 "the commit and the edit fell in one second, in one of five rounds" test "$one_second" = 1
sleep 1
check 0 "the hash taken in a later second is not the hash from before the edit" differs "$before"

finish tree-hash
