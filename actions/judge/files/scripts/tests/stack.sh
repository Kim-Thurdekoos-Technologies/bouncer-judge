#!/usr/bin/env bash
# Tests scripts/stack.sh in a repository made for the purpose (scripts/tests/lib.sh). A
# stand-in for gh is put first on PATH. It keeps the open pull requests in a JSON file, runs
# the --jq text that stack.sh gives it through jq, and writes down how it was called. Pushes
# go to the bare repository beside the test repository, and a stand-in for gpg signs the
# merge commits. Nothing here uses the network.
#
# Exit code: 0 every test passed, 1 at least one did not.
set -uo pipefail
# shellcheck source=scripts/tests/lib.sh
. "$(dirname "$0")/lib.sh"

export GH_FAKE="$tmp/gh"
mkdir -p "$tmp/bin" "$GH_FAKE"
cat > "$tmp/bin/gh" << 'EOF'
#!/usr/bin/env bash
# add NUMBER HEAD BASE IS_BOT: one more open pull request.
add() {
  jq --argjson n "$1" --arg h "$2" --arg b "$3" --argjson bot "$4" \
    '. + [{number: $n, headRefName: $h, baseRefName: $b, author: {is_bot: $bot}}]' \
    "$GH_FAKE/prs.json" > "$GH_FAKE/new" && mv "$GH_FAKE/new" "$GH_FAKE/prs.json"
}
{ printf 'gh'; printf ' [%s]' "$@"; echo; } >> "$GH_FAKE/log"
[ ! -e "$GH_FAKE/broken" ] || exit 1
[ "$1" != test-add ] || { add "$2" "$3" "$4" "${5:-false}"; exit; }
what="$1 ${2:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) jq=$2 ;;
    --base) base=$2 ;;
    --head) head=$2 ;;
  esac
  shift
done
case "$what" in
  "repo view")
    jq -n --arg d "$(cat "$GH_FAKE/default")" '{defaultBranchRef: {name: $d}}' | jq -r "$jq"
    ;;
  "pr list") jq -r "$jq" "$GH_FAKE/prs.json" ;;
  "pr create")
    n=$(jq 'map(.number) | (max // 0) + 1' "$GH_FAKE/prs.json")
    add "$n" "$head" "$base" false
    echo "https://github.com/example/bouncer/pull/$n"
    ;;
  *) echo "the stand-in for gh does not know: $what" >&2; exit 1 ;;
esac
EOF
cat > "$tmp/bin/gpg" << 'EOF'
#!/bin/sh
cat > /dev/null
echo "[GNUPG:] SIG_CREATED " >&2
printf '%s\n' "-----BEGIN PGP SIGNATURE-----" "stand-in" "-----END PGP SIGNATURE-----"
EOF
chmod +x "$tmp/bin/gh" "$tmp/bin/gpg"
export PATH="$tmp/bin:$PATH"

pr() { gh test-add "$@"; }
made() { grep -c -F '[pr] [create]' "$GH_FAKE/log"; }
on_remote() { git ls-remote origin "refs/heads/$1" | cut -f 1; }
commit() { echo "$2" > "$1" && git add -A && git commit -q -m "$1: $2"; }
base() { scripts/stack.sh base "$@"; }
body="$tmp/body.md"
echo "The body." > "$body"
open() { scripts/stack.sh open --title "A title" --body-file "$body" "$@"; }

git add -A
git commit -q -m "first"
git remote add origin "$remote"
git push -q origin main
git checkout -q -b mine

echo "base"
echo trunk > "$GH_FAKE/default"
echo '[]' > "$GH_FAKE/prs.json"
check 0 "no open pull request: the default branch" test "$(base)" = trunk
pr 5 a trunk
pr 6 b a
pr 7 c trunk
pr 3 d trunk
pr 12 p trunk
pr 11 q p
pr 20 dependabot/cargo/serde-1.0.300 trunk true
pr 21 mine q
check 0 "unrelated open stacks do not change the default base" test "$(base)" = trunk
check 0 "--onto names the base by hand" test "$(base --onto a)" = a
check 64 "--onto with no branch is wrong usage" base --onto
check 64 "an unknown word is wrong usage" scripts/stack.sh other
touch "$GH_FAKE/broken"
check 1 "refused when gh fails, and no base is made up" base
says "could not ask GitHub for the default branch"
rm "$GH_FAKE/broken"

echo "list"
check 0 "each stack from the bottom to the top, and no bot's pull request" \
  test "$(scripts/stack.sh list)" = "#3 d on trunk
#5 a on trunk
#6 b on a
#7 c on trunk
#12 p on trunk
#11 q on p
#21 mine on q"
echo '[]' > "$GH_FAKE/prs.json"
pr 5 a b
pr 6 b a
check 0 "the default base is independent of a cycle in other PRs" test "$(base)" = trunk

echo "open, when it must refuse"
echo main > "$GH_FAKE/default"
echo '[]' > "$GH_FAKE/prs.json"
git checkout -q main
check 1 "refused on the default branch" open
says "this is the branch main"
git checkout -q mine
echo stray > stray.txt
check 1 "refused when there are changes that are not committed" open
says "not committed"
rm stray.txt
check 64 "no title is wrong usage" scripts/stack.sh open --body-file "$body"
check 1 "refused when the body file is not there" \
  scripts/stack.sh open --title "A title" --body-file "$tmp/none.md"
check 0 "none of these pushed anything or opened a pull request" \
  test "$(made)$(on_remote mine)" = 0

echo "open, when the base is not in the branch yet"
git checkout -q -b a main
commit a.txt one
git push -q origin a
pr 5 a main
git checkout -q mine
commit mine.txt one
check 0 "a dependent pull request is opened on its named base, and one line says so" \
  test "$(open --onto a 2> /dev/null)" = "STACKED #6 on a"
check 0 "the base was merged in" git merge-base --is-ancestor origin/a HEAD
check 0 "by a merge commit" git rev-parse -q --verify "HEAD^2"
check 0 "that is signed" sh -c "git cat-file commit HEAD | grep -q '^gpgsig '"
check 0 "the branch was pushed" test "$(on_remote mine)" = "$(git rev-parse HEAD)"
check 0 "gh was given the base, the branch, the title and the body" grep -qF -- \
  "gh [pr] [create] [--base] [a] [--head] [mine] [--title] [A title] [--body-file] [$body]" \
  "$GH_FAKE/log"

echo "open, a second time"
old=$(git rev-parse HEAD)
check 0 "asking again opens nothing" open
says "EXISTS #6 on a"
check 0 "there was one pull request made" test "$(made)" = 1
check 0 "the branch did not move" test "$(git rev-parse HEAD)" = "$old"
commit mine.txt two
check 0 "asking again after a commit pushes it" open
check 0 "the new commit is on the remote" test "$(on_remote mine)" = "$(git rev-parse HEAD)"

echo "open, when the base is in the branch already"
git checkout -q -b next main
commit next.txt one
old=$(git rev-parse HEAD)
check 0 "an independent worktree branch opens on main" open
says "STACKED #7 on main"
check 1 "the independent branch excludes the other PR" git merge-base --is-ancestor origin/mine HEAD
check 0 "nothing was merged" test "$(git rev-parse HEAD)" = "$old"

echo "open, on a conflict"
# The other side of the conflict reaches the remote from another clone, so only a fetch finds it.
git clone -q -b next "$remote" "$tmp/other"
echo theirs > "$tmp/other/clash.txt"
git -C "$tmp/other" add -A
git -C "$tmp/other" -c user.name=o -c user.email=o@example.invalid commit -q -m "theirs"
git -C "$tmp/other" push -q origin next
git checkout -q -b clash main
commit clash.txt ours
old=$(git rev-parse HEAD)
check 1 "refused when the base does not merge cleanly" open --onto next
says "conflict in: clash.txt"
check 0 "the branch is where it was" test "$(git rev-parse HEAD)" = "$old"
check 0 "the tree is clean and no merge is under way" \
  test -z "$(git status --porcelain)$(git rev-parse -q --verify MERGE_HEAD)"
check 0 "nothing was pushed and no pull request was made" test "$(made)$(on_remote clash)" = 2
check 0 "--onto opens it on the branch named by hand" open --onto main
says "STACKED #8 on main"
check 0 "and merges nothing when that branch is in it already" test "$(git rev-parse HEAD)" = "$old"

echo "open, with a pre-push hook"
mkdir "$tmp/hooks"
printf '#!/bin/sh\necho "pre-push: the checks do not pass"\nexit 1\n' > "$tmp/hooks/pre-push"
chmod +x "$tmp/hooks/pre-push"
git config core.hooksPath "$tmp/hooks"
git checkout -q -b held main
commit held.txt one
check 1 "refused when the hook refuses the push" open
says "pre-push: the checks do not pass"
check 0 "nothing was pushed and no pull request was made" test "$(made)$(on_remote held)" = 3

finish stack
