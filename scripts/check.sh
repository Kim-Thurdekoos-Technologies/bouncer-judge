#!/usr/bin/env bash
# Fast deterministic local self-check parity for bouncer-judge (offline; never reads eval.env).
set -euo pipefail

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: scripts/check.sh [--no-tests]"
  exit 0
fi

run_tests=1
case "${1:-}" in
  "") ;;
  --no-tests) run_tests=0 ;;
  *) echo "usage: scripts/check.sh [--no-tests]" >&2; exit 64 ;;
esac

# Clear any inherited Git hook env vars so temp-repo test suites stay isolated.
while IFS= read -r v; do unset "$v"; done < <(git rev-parse --local-env-vars)
root=$(git rev-parse --show-toplevel)
cd "$root"

for cmd in bash python3 shellcheck actionlint zizmor; do
  command -v "$cmd" > /dev/null 2>&1 || { echo "check: missing required command: $cmd" >&2; exit 1; }
done

echo "==> bash -n"
while IFS= read -r script; do
  bash -n "$script"
done < <(find actions tests scripts .githooks .claude/hooks .agents/hooks -type f \( -name '*.sh' -o -path '.githooks/*' \) 2> /dev/null | LC_ALL=C sort)

echo "==> shellcheck"
while IFS= read -r script; do
  shellcheck "$script"
done < <(find actions tests scripts .githooks .claude/hooks .agents/hooks -type f \( -name '*.sh' -o -path '.githooks/*' \) ! -path 'actions/judge/files/*' 2> /dev/null | LC_ALL=C sort)

echo "==> python syntax"
while IFS= read -r py_script; do
  python3 -B -c 'import ast, pathlib, sys; ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"), filename=sys.argv[1])' "$py_script"
done < <(find actions tests -type f -name '*.py' ! -path 'actions/judge/files/*' | LC_ALL=C sort)

echo "==> actionlint"
actionlint

echo "==> zizmor (offline)"
zizmor --offline --format=github .

if command -v gitleaks > /dev/null 2>&1; then
  echo "==> gitleaks"
  gitleaks git --pre-commit --no-banner --redact
  gitleaks git --staged --no-banner --redact
  if git rev-parse -q --verify origin/main > /dev/null 2>&1; then
    if [ "$(git rev-list --count origin/main..HEAD)" -gt 0 ]; then
      gitleaks git --no-banner --redact --log-opts="origin/main..HEAD"
    fi
  fi
fi

if [ "$run_tests" = 1 ]; then
  while IFS= read -r test_script; do
    echo "==> $test_script"
    bash "$test_script"
  done < <(find tests -maxdepth 1 -type f -name '*.sh' | LC_ALL=C sort)
fi

echo "check: PASS"
