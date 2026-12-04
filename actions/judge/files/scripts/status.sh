#!/usr/bin/env bash
# Says what the checks found for the working directory as it is right now.
#
#   scripts/status.sh             answer at once
#   scripts/status.sh --wait 120  if the watcher is still checking this tree, wait up to 120 s
#
# Exit code: 0 PASS, 1 FAIL, 2 still running, 3 not checked.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

wait_secs=0
if [ "${1:-}" = "--wait" ]; then
  wait_secs=${2:-120}
elif [ $# -gt 0 ]; then
  echo "usage: scripts/status.sh [--wait SECONDS]" >&2
  exit 64
fi

watcher_alive() {
  [ -f .bouncer-dev/watch/lock ] && ! flock -n .bouncer-dev/watch/lock true
}

tree=$(scripts/tree-hash.sh) || exit 70
out=".bouncer-dev/ci/$tree"
deadline=$(( $(date +%s) + wait_secs ))

while :; do
  result=$(cat "$out/result" 2>/dev/null)
  case "$result" in
    PASS)
      echo "PASS  tree $tree"
      exit 0
      ;;
    FAIL)
      echo "FAIL  tree $tree"
      while IFS=$'\t' read -r name code secs cmd; do
        [ "$code" = 0 ] && continue
        echo
        echo "--- $name: exit $code: $cmd"
        echo "--- last 40 lines of $out/$name.log"
        tail -n 40 "$out/$name.log"
      done < "$out/steps.tsv"
      exit 1
      ;;
  esac
  if ! watcher_alive; then
    echo "NOT CHECKED  tree $tree  (no watcher is running. Run: just ci)"
    exit 3
  fi
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "RUNNING  tree $tree  (the watcher has not finished. Ask again: just status --wait 120)"
    exit 2
  fi
  sleep 1
done
