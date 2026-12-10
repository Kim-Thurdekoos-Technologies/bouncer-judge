#!/usr/bin/env bash
# Compares the protected check files, Cargo.toml lints/safety policy, crate lint inheritance,
# .github/workflows/ allowlist, and caller workflow of the repository being judged against the
# judge's copies.
# Runs in the top folder of the candidate repository. Exit code: 0 all match, 1 any mismatch.
#
# The exact file copies are in files/, at the same paths. files-from-commit names the commit of
# the judged repository that they were taken from.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
copies="$here/files"
bad=0

while IFS= read -r path; do
  if [ -L "$path" ]; then
    echo "judge: SYMLINK    $path  (a symbolic link is not allowed for a protected file)"
    bad=1
  elif [ ! -f "$path" ]; then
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

# These folders govern cargo and test execution. Any extra file or symlink
# that the judge has no copy of is refused.
for dir in .cargo .config; do
  if [ -L "$dir" ]; then
    echo "judge: SYMLINK    $dir  (a protected folder may not be a symbolic link)"
    bad=1
    continue
  fi
  [ -d "$dir" ] || continue
  while IFS= read -r path; do
    if [ -L "$path" ]; then
      echo "judge: SYMLINK    $path  (symbolic link inside protected folder)"
      bad=1
    elif [ ! -f "$copies/$path" ]; then
      echo "judge: UNKNOWN    $path  (the judge has no copy of this file)"
      bad=1
    fi
  done < <(find "$dir" \( -type f -o -type l \) | LC_ALL=C sort)
done

if ! python3 "$here/check-policy.py" "$here"; then
  bad=1
fi

if [ "$bad" != 0 ]; then
  echo "judge: FAIL  the check files or policy do not match the judge."
  echo "judge: a change to a check is made in the judge repository first, by a person."
  exit 1
fi
echo "judge: PASS  the check files and policy match the judge (taken from $(cat "$here/files-from-commit"))."
