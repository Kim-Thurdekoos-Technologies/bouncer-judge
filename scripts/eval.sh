#!/usr/bin/env bash
# Local fixture-repo and live decision-model eval runner for bouncer-judge.
#   scripts/eval.sh [--offline]                     run deterministic fixture-repo & mutants checks
#   scripts/eval.sh --fixture DIR                   run actions/judge/compare.sh against a fixture dir
#   scripts/eval.sh --live [--env-file PATH] [--require-cases]
#                                                   load container-only eval.env and run tests/evals/*
set -euo pipefail

usage() {
  echo "usage: scripts/eval.sh [--offline] | --fixture DIR | --live [--env-file PATH] [--require-cases]" >&2
  exit 64
}

mode="offline"
fixture_dir=""
env_file="${JUDGE_EVAL_ENV:-$HOME/.config/bouncer-judge/eval.env}"
require_cases=0

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage ;;
    --offline) mode="offline"; shift ;;
    --fixture)
      [ $# -ge 2 ] || usage
      mode="fixture"
      fixture_dir="$2"
      shift 2
      ;;
    --live) mode="live"; shift ;;
    --env-file)
      [ $# -ge 2 ] || usage
      env_file="$2"
      shift 2
      ;;
    --require-cases) require_cases=1; shift ;;
    *) usage ;;
  esac
done

root=$(git rev-parse --show-toplevel)
eval_dir="${JUDGE_EVAL_DIR:-$root/tests/evals}"

if [ "$mode" = "offline" ]; then
  echo "==> eval (offline): judge comparator fixtures"
  bash "$root/tests/compare.sh"
  echo "==> eval (offline): slice-gate fixtures"
  bash "$root/tests/slice-gate.sh"
  echo "==> eval (offline): qualification trials"
  bash "$root/tests/activation-slice03.sh"
  echo "==> eval (offline): decision-model golden/control calibration"
  python3 -B "$root/actions/decision-model/calibration.py" --offline --controls-dir "$root/evals/controls"
  if command -v cargo-nextest > /dev/null 2>&1 && command -v cargo-mutants > /dev/null 2>&1; then
    echo "==> eval (offline): live rust-mutants E2E"
    python3 -B "$root/tests/run_rust_mutants_e2e.py"
  else
    echo "eval (offline): skipping run_rust_mutants_e2e.py (cargo-nextest or cargo-mutants absent)"
  fi
  echo "eval: PASS (offline)"
  exit 0
fi

if [ "$mode" = "fixture" ]; then
  [ -d "$fixture_dir" ] || { echo "eval: fixture directory not found: $fixture_dir" >&2; exit 1; }
  echo "==> eval (fixture): comparing $fixture_dir against pinned judge policy"
  (cd "$fixture_dir" && "$root/actions/judge/compare.sh")
  echo "eval: PASS (fixture)"
  exit 0
fi

# Live mode: enforce container-only secret hygiene before loading eval.env.
common_dir=$(git rev-parse --path-format=absolute --git-common-dir)
main_root=$(dirname "$(realpath -- "$common_dir")")
real_root=$(realpath -- "$root")
real_main=$(realpath -- "$main_root")

for scan_root in "$real_root" "$real_main"; do
  leaked_envs=$(find "$scan_root" -maxdepth 4 \
    \( -path "$scan_root/.git" -o -path "$scan_root/.claude/worktrees" -o -path "$scan_root/.judge-dev" \) -prune -o \
    \( -type f -o -type l \) \( -name '.env' -o -name 'eval.env' \) -print)
  if [ -n "$leaked_envs" ]; then
    echo "eval: REFUSED — secret env file found inside repository: $leaked_envs" >&2
    exit 1
  fi
done

if [ ! -f "$env_file" ]; then
  echo "eval: REFUSED — missing container-only eval env file: $env_file" >&2
  echo "eval: store API keys outside git (mode 600) in ~/.config/bouncer-judge/eval.env." >&2
  exit 1
fi

real_env=$(realpath -- "$env_file")
for check_root in "$real_root" "$real_main"; do
  case "$real_env" in
    "$check_root"|"$check_root"/*)
      echo "eval: REFUSED — eval env file must live outside the repository: $real_env" >&2
      exit 1
      ;;
  esac
done

if [ ! -s "$real_env" ]; then
  echo "eval: REFUSED — eval env file is empty: $real_env" >&2
  exit 1
fi

file_mode=$(python3 -B -c 'import os, stat, sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode))[2:])' "$real_env")
if [ "$file_mode" != "600" ] && [ "$file_mode" != "400" ]; then
  echo "eval: REFUSED — $real_env has mode $file_mode (must be 600 or 400)." >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
. "$real_env"
set +a

cases=()
if [ -d "$eval_dir" ]; then
  while IFS= read -r f; do
    cases+=("$f")
  done < <(find "$eval_dir" -maxdepth 1 -type f \( -name '*.py' -o -name '*.sh' \) | LC_ALL=C sort)
fi

if [ "${#cases[@]}" -eq 0 ]; then
  if [ "$require_cases" = 1 ]; then
    echo "eval: FAIL — no live eval cases found in $eval_dir" >&2
    exit 1
  fi
  echo "eval: ok — eval.env validated (mode $file_mode, outside git); no live cases in $eval_dir yet."
  exit 0
fi

for case_file in "${cases[@]}"; do
  echo "==> live eval: $(basename -- "$case_file")"
  case "$case_file" in
    *.py) python3 -B "$case_file" ;;
    *.sh) bash "$case_file" ;;
  esac
done

echo "eval: PASS (live, ${#cases[@]} case(s))"
