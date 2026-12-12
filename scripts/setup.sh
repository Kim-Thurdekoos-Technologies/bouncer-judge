#!/usr/bin/env bash
# Configures git hooks and checks that required bouncer-judge tools are present.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

git config core.hooksPath .githooks
git config fetch.prune true

required=(bash python3 shellcheck shfmt bats actionlint zizmor gitleaks jq gh git tmux flock just)
missing=()
for tool in "${required[@]}"; do
  command -v "$tool" > /dev/null 2>&1 || missing+=("$tool")
done

if [ "${#missing[@]}" -gt 0 ]; then
  echo "setup: missing required tools: ${missing[*]}" >&2
  exit 1
fi

optional=(rustc cargo-nextest cargo-mutants)
opt_missing=()
for tool in "${optional[@]}"; do
  command -v "$tool" > /dev/null 2>&1 || opt_missing+=("$tool")
done
if [ "${#opt_missing[@]}" -gt 0 ]; then
  echo "setup: optional Rust qualification tools absent: ${opt_missing[*]}" >&2
fi

if [ "$(git config --type=bool --get commit.gpgsign 2> /dev/null || true)" != true ]; then
  echo "setup: warning: commit.gpgsign is not true. Commits on main must be signed." >&2
fi

echo "setup: ok (hooksPath=.githooks, fetch.prune=true)"
