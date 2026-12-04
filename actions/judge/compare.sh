#!/usr/bin/env bash
# Compares the check files of the repository being judged with the judge's own copies.
# It runs in the top folder of that repository. Exit code: 0 all the same, 1 a difference.
#
# The copies are in files/, at the same paths. files-from-commit names the commit of the
# judged repository that they were taken from.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
copies="$here/files"
bad=0

while IFS= read -r path; do
  if [ ! -f "$path" ]; then
    echo "judge: MISSING    $path  (the judge has a copy, and the change does not have the file)"
    bad=1
  elif ! cmp -s "$copies/$path" "$path"; then
    echo "judge: DIFFERENT  $path  (the file in the change is not the judge's copy)"
    diff -u "$copies/$path" "$path" | head -n 40
    bad=1
  else
    echo "judge: same       $path"
  fi
done < <(cd "$copies" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)

# These two folders change how cargo and the test tool behave. A file in them that the judge
# has no copy of is refused.
for dir in .cargo .config; do
  [ -d "$dir" ] || continue
  while IFS= read -r path; do
    if [ ! -f "$copies/$path" ]; then
      echo "judge: UNKNOWN    $path  (the judge has no copy of this file)"
      bad=1
    fi
  done < <(find "$dir" -type f | LC_ALL=C sort)
done

if [ "$bad" != 0 ]; then
  echo "judge: FAIL  the check files are not the judge's copies."
  echo "judge: a change to a check is made in the judge repository first, by a person."
  exit 1
fi
echo "judge: PASS  the check files are the judge's copies (taken from $(cat "$here/files-from-commit"))."
