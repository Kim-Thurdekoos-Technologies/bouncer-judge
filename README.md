# bouncer-judge

This repository holds Bouncer's required merge check. Bouncer pins the judge workflow to a full
commit SHA. The workflow pins its comparison action to a second full SHA. To find the versions
used by a change, start with that revision of Bouncer's caller and follow both pins.
[Bouncer caller](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/.github/workflows/ci.yml) · [Decision record](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/adr/0002-judge-repository.md)

## How it works

Bouncer calls the judge on pull requests, pushes to `main`, and merge-group events. Every job runs
on GitHub-hosted Linux runners with minimal permissions, starting with a zero-execution preflight
gate:

- **judge / outer-gate** runs first with `contents: read` only and executes zero candidate Rust or
  shell code. It compares the core protected files under `actions/judge/files/` (Rust/CI config,
  `CODEOWNERS`, `scripts/ci.sh`, `scripts/status.sh`, `scripts/tree-hash.sh`, and
  `scripts/issue-check.sh`), verifies `Cargo.toml` workspace lints/package/profile policy and
  member crate `[lints] workspace = true` inheritance, verifies `.github/workflows/ci.yml`
  against the judge caller template, and runs the static PR guards (`actions/pr-guards/` in
  `static` mode — keeping product, planning, and governance lanes separate and checking epic
  completeness). The comparator rejects symlinks and reports `MISSING`, `DIFFERENT`, or `UNKNOWN`
  for extra files under `.cargo/` or `.config/`. Developer helper scripts and `scripts/tests/*`
  stay unlocked so tooling fixes ship with their own tests in one PR. On success, `outer-gate`
  outputs the verified `candidate-tree` git tree hash; on failure, downstream untrusted jobs
  (`checks-lint`, `checks-rust`, `checks-shell`, `slice-worker`) are skipped and `judge / verdict`
  fails immediately.
- **judge / checks-lint**, **judge / checks-rust**, and **judge / checks-shell** run unconditionally
  in parallel after `outer-gate` with `contents: read` only and zero judge secrets or verdict
  storage access. Each lane verifies `HEAD^{tree}` and a clean working tree against `outer-gate`'s
  `candidate-tree` both before and after execution via `actions/ci-lane/`:
  - `checks-lint` runs `fmt`, `typos`, `deny`, and `issues`.
  - `checks-rust` runs the deleted/ignored test ledger (`actions/pr-guards/` in `test-ledger` mode —
    detecting deleted or newly `#[ignore]`d Rust tests, doctests, or shell/Bats tests against base
    unless exempted by Mia in `actions/pr-guards/policy/test-exceptions.json`), plus `clippy`,
    `test`, and `doctest`.
  - `checks-shell` runs the shell/Bats suites (`guards`, `agent`, `stack`, `tree-hash`,
    `issue-check`, `issue-sync`, `project-board-sync`) and verifies Bats JUnit execution
    (`actions/pr-guards/` in `bats-junit` mode).
- **judge / slice-worker** & **judge / slice-verdict** enforce the strict deterministic slice
  contract (`approved-to-build` on `main`, frozen `Done when` selectors, and `cargo-mutants`
  strength verification) on product PRs (`crates/`, `Cargo.toml`, `Cargo.lock`, `*.rs`), while
  planning-only and governance/docs/tooling PRs use GitHub's native owner-review gate
  (`bouncer-require-owner-review`) without requiring per-PR approval commits in `bouncer-judge`.
  `slice-worker` depends on `outer-gate` and verifies its checkout matches `candidate-tree` before
  running candidate tests. Rare product-PR overrides use a native `@athurdekoos` `APPROVED` review
  containing `Override-slice: <reason>` on the exact head commit.
- **judge / engine-grade-worker** & **judge / engine-grade-verdict** run `actions/engine-grade/`
  against the candidate checkout in an isolated worker with a strictly allowlisted environment
  (zero judge secrets or GitHub/Actions tokens), bind the grade artifact to `outer-gate`'s exact
  `candidate-tree` and job-output SHA-256 digest, and verify artifact integrity, register hash
  lock, and the Stage 5 ratchet policy (`actions/engine-grade/policy/baseline.json`) without
  executing PR code.
- **judge / workflows** runs zizmor against the candidate's workflow files. Its findings appear
  in that job's log.
- **judge / verdict** is the check required on Bouncer's `main`. It passes only when `outer-gate`,
  `checks-lint`, `checks-rust`, `checks-shell`, `workflows`, `slice-worker`, `slice-verdict`,
  `engine-grade-worker`, and `engine-grade-verdict` all succeed under strict AND aggregation (any
  failed, skipped, cancelled, or missing lane fails the verdict). The separate issue-sync and
  advisory workflows operate outside this verdict.

[Judge workflow](.github/workflows/judge.yml) · [Comparator](actions/judge/compare.sh) · [Bouncer operations](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/development.md#github)

## Verify locally

From a worktree (or the judge checkout), run local `self-check` parity and offline fixture/mutants
evals:

```sh
just setup
just check
just eval
```

`just check` runs `bash -n`, `shellcheck`, Python syntax (`ast.parse`), `actionlint`, `zizmor`,
`gitleaks`, and all `tests/*.sh` suites deterministically offline. `just eval` runs offline
fixture-repo and mutants verification (`--fixture <dir>` tests a checkout; `--live` runs live
Fastino GLiDE decision-model calibration evals using `~/.config/bouncer-judge/eval.env`).

The CI command below executes code from a trusted Bouncer checkout. For an untrusted PR, inspect
the hosted judge jobs, which run on fresh machines. For a local run, start in the judge checkout
containing the pinned action, set `BOUNCER_ROOT` to the trusted Bouncer checkout and install
Bouncer's development tools. Then run

```sh
judge_compare="$PWD/actions/judge/compare.sh"
(cd "${BOUNCER_ROOT:?Set BOUNCER_ROOT to the Bouncer checkout}" && "$judge_compare" && scripts/ci.sh --force)
```

## Who may change it

`bouncer-judge` is developed as its own independent repository using parallel builders inside the
hardened `shell-bouncer-judge` sandbox (`athurdekoos-bot` with a single-repo PAT scoped strictly to
`bouncer-judge`), while Mia (`@athurdekoos`) merges every pull request by hand. Cross-repo
caller-pin handshakes in `bouncer/.github/workflows/ci.yml` happen separately from `bouncer-parent/`.

1. For a protected file change, update the copy and record its Bouncer provenance in
   `actions/judge/files-from-commit`. Commit the action changes first.
2. In a second commit, pin the action reference in `.github/workflows/judge.yml` to the full
   SHA of the first commit. Submit both commits in the judge PR.
3. After Mia merges the judge PR, the strategic coordinator opens the companion Bouncer PR to
   update matching locked files and pin `bouncer`'s caller workflow to the merged judge commit.

A README-only or test-only change needs only a judge PR. Judge `main` requires a PR, signed merge
commits, passing `self-check` (`bouncer-judge-main`, zero bypass), and Mia's Admin merge
(`bouncer-judge-admin-merge-only` blocks non-admin merges).
[Self-check workflow](.github/workflows/self-check.yml) · [Example judge rollout](https://github.com/Kim-Thurdekoos-Technologies/bouncer-judge/pull/4) · [Companion Bouncer PR](https://github.com/Kim-Thurdekoos-Technologies/bouncer/pull/33)

## Scope of the verdict

The pinned CI script runs Bouncer's tests, including tests of the guards and issue tooling. The
comparator protects the core Cargo/CI config, `CODEOWNERS`, `scripts/ci.sh`, `scripts/status.sh`,
`scripts/tree-hash.sh`, `scripts/issue-check.sh`, `Cargo.toml` lints and profile safety settings,
member crate lint inheritance, and the caller workflow template.

Under [ADR 0005](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/adr/0005-builder-identity-and-judge-enforcement.md)
(Split Rulesets, amended 8 December 2026), deterministic checks (`judge / verdict`,
`deterministic / *`) stay strictly zero-bypass, while planned Fastino GLiDE decision-model checks
(`decision-model / *`, tracked in `#78`–`#82`) run strictly after deterministic checks pass under a
separate Admin-bypassable blocking ruleset.
[Active judge backlog](https://github.com/Kim-Thurdekoos-Technologies/bouncer-judge/issues) · [Deterministic slice contract](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/done-when-contract.md) · [Decision-model epic](https://github.com/Kim-Thurdekoos-Technologies/bouncer-judge/issues/78)
