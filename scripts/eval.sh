#!/usr/bin/env bash
# Local fixture-repo and live decision-model eval runner for bouncer-judge.
#   scripts/eval.sh [--offline]                     run deterministic fixture-repo & mutants checks
#   scripts/eval.sh --fixture DIR [--nextest-json PATH] [--nextest-list-json PATH]
#                                 [--mode ratchet|strict] [--register PATH] [--lock PATH]
#                                 [--baseline PATH] [--text-out PATH] [--json-out PATH]
#                                                   compare pinned judge policy and run engine-grade
#   scripts/eval.sh --live [--env-file PATH] [--require-cases]
#                                                   load container-only eval.env and run tests/evals/*
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: scripts/eval.sh [--offline]
       scripts/eval.sh --fixture DIR [--nextest-json PATH] [--nextest-list-json PATH] [--mode ratchet|strict] [--register PATH] [--lock PATH] [--baseline PATH] [--text-out PATH] [--json-out PATH]
       scripts/eval.sh --live [--env-file PATH] [--require-cases]
EOF
  exit 64
}

mode="offline"
mode_set=0
fixture_dir=""
has_fixture_opts=0
nextest_json=""
nextest_list_json=""
grade_mode=""
register_path=""
lock_path=""
baseline_path=""
text_out=""
json_out=""
env_file="${JUDGE_EVAL_ENV:-$HOME/.config/bouncer-judge/eval.env}"
require_cases=0

require_arg() { [ -n "${2:-}" ] || usage; }
set_mode() {
  [ "$mode_set" = 0 ] || [ "$mode" = "$1" ] || usage
  mode="$1"
  mode_set=1
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage ;;
    --offline) set_mode offline; shift ;;
    --fixture) require_arg "$@"; set_mode fixture; fixture_dir="$2"; shift 2 ;;
    --nextest-json) require_arg "$@"; has_fixture_opts=1; nextest_json="$2"; shift 2 ;;
    --nextest-list-json) require_arg "$@"; has_fixture_opts=1; nextest_list_json="$2"; shift 2 ;;
    --mode) require_arg "$@"; has_fixture_opts=1; grade_mode="$2"; shift 2 ;;
    --register) require_arg "$@"; has_fixture_opts=1; register_path="$2"; shift 2 ;;
    --lock) require_arg "$@"; has_fixture_opts=1; lock_path="$2"; shift 2 ;;
    --baseline) require_arg "$@"; has_fixture_opts=1; baseline_path="$2"; shift 2 ;;
    --text-out) require_arg "$@"; has_fixture_opts=1; text_out="$2"; shift 2 ;;
    --json-out) require_arg "$@"; has_fixture_opts=1; json_out="$2"; shift 2 ;;
    --live) set_mode live; shift ;;
    --env-file) [ $# -ge 2 ] || usage; env_file="$2"; shift 2 ;;
    --require-cases) require_cases=1; shift ;;
    *) usage ;;
  esac
done

if [ "$has_fixture_opts" = 1 ] && [ "$mode" != "fixture" ]; then
  usage
fi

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
  while [ "$fixture_dir" != "/" ] && [ "${fixture_dir%/}" != "$fixture_dir" ]; do
    fixture_dir="${fixture_dir%/}"
  done
  case "$fixture_dir" in
    ..|../*|*/../*|*/..) echo "eval: fixture directory must not contain '..': $fixture_dir" >&2; exit 1 ;;
  esac
  [ ! -L "$fixture_dir" ] || { echo "eval: fixture directory must not be a symlink: $fixture_dir" >&2; exit 1; }
  [ -d "$fixture_dir" ] || { echo "eval: fixture directory not found: $fixture_dir" >&2; exit 1; }
  if [ -z "$nextest_json" ] && [ -n "$nextest_list_json" ]; then
    echo "eval: --nextest-list-json requires --nextest-json" >&2
    exit 64
  fi
  if [ -n "$grade_mode" ] && [ "$grade_mode" != "ratchet" ] && [ "$grade_mode" != "strict" ]; then
    echo "eval: invalid --mode '$grade_mode' (expected ratchet or strict)" >&2
    exit 64
  fi

  echo "==> eval (fixture): comparing $fixture_dir against pinned judge policy"
  (cd -- "$fixture_dir" && "$root/actions/judge/compare.sh")

  run_nextest_json="$nextest_json"
  run_nextest_list="$nextest_list_json"
  nextest_rc=0
  if [ -z "$run_nextest_json" ]; then
    if ! command -v cargo > /dev/null 2>&1 || ! command -v cargo-nextest > /dev/null 2>&1; then
      echo "eval: FAIL (fixture) — cargo and cargo-nextest are required (or pass --nextest-json PATH)" >&2
      exit 1
    fi
    if [ -L "$fixture_dir/Cargo.lock" ] || [ ! -f "$fixture_dir/Cargo.lock" ]; then
      echo "eval: FAIL (fixture) — missing or symlinked Cargo.lock in $fixture_dir (or pass --nextest-json PATH)" >&2
      exit 1
    fi
    eval_tmp=$(mktemp -d)
    eval_tmp="${eval_tmp%/}"
    trap 'rm -rf "$eval_tmp"' EXIT
    run_nextest_list="$eval_tmp/nextest-list.json"
    run_nextest_json="$eval_tmp/nextest-run.jsonl"
    echo "==> eval (fixture): listing tests with cargo nextest"
    (cd -- "$fixture_dir" && cargo nextest list --workspace --locked --message-format json) > "$run_nextest_list"
    echo "==> eval (fixture): running tests with cargo nextest"
    set +e
    (cd -- "$fixture_dir" && NEXTEST_EXPERIMENTAL_LIBTEST_JSON=1 cargo nextest run --workspace --locked --no-fail-fast --no-tests=pass --message-format libtest-json-plus) > "$run_nextest_json"
    nextest_rc=$?
    set -e
    if [ "$nextest_rc" -ne 0 ] && [ "$nextest_rc" -ne 100 ]; then
      echo "eval: FAIL (fixture) — cargo nextest run exited $nextest_rc" >&2
      exit "$nextest_rc"
    fi
    if [ "$nextest_rc" -eq 100 ] && [ ! -s "$run_nextest_json" ]; then
      echo "eval: FAIL (fixture) — cargo nextest run exited 100 without JSON output" >&2
      exit 1
    fi
  fi

  report_args=(
    "$root/actions/engine-grade/report.py"
    "--candidate-dir=$fixture_dir"
    "--nextest-json=$run_nextest_json"
  )
  [ -z "$run_nextest_list" ] || report_args+=("--nextest-list-json=$run_nextest_list")
  [ -z "$grade_mode" ] || report_args+=("--mode=$grade_mode")
  [ -z "$register_path" ] || report_args+=("--register=$register_path")
  [ -z "$lock_path" ] || report_args+=("--lock=$lock_path")
  [ -z "$baseline_path" ] || report_args+=("--baseline=$baseline_path")
  [ -z "$text_out" ] || report_args+=("--text-out=$text_out")
  [ -z "$json_out" ] || report_args+=("--json-out=$json_out")

  echo "==> eval (fixture): grading $fixture_dir against engine-grade baseline"
  report_rc=0
  set +e
  python3 -B "${report_args[@]}"
  report_rc=$?
  set -e
  if [ "$report_rc" -ne 0 ]; then
    echo "eval: FAIL (fixture)" >&2
    exit "$report_rc"
  fi
  if [ "$nextest_rc" -ne 0 ]; then
    echo "eval: FAIL (fixture) — cargo nextest run reported test failure(s) (exit $nextest_rc)" >&2
    exit 1
  fi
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
