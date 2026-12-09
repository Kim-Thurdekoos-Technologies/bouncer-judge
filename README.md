# bouncer-judge

This repository holds Bouncer's required merge check. Bouncer pins the judge workflow to a full
commit SHA. The workflow pins its comparison action to a second full SHA. To find the versions
used by a change, start with that revision of Bouncer's caller and follow both pins.
[Bouncer caller](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/.github/workflows/ci.yml) · [Decision record](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/adr/0002-judge-repository.md)

## How it works

Bouncer calls the judge on pull requests, pushes to `main`, and merge-group events. Two jobs
check the candidate checkout on GitHub-hosted ARM64 Linux runners with read-only contents access.

- **judge / checks** compares the core protected files under `actions/judge/files/` (Rust/CI
  config, `CODEOWNERS`, `scripts/ci.sh`, `scripts/status.sh`, `scripts/tree-hash.sh`, and
  `scripts/issue-check.sh`), verifies `Cargo.toml` workspace lints/package/profile policy and
  member crate `[lints] workspace = true` inheritance, and verifies `.github/workflows/ci.yml`
  against the judge caller template. The comparator rejects symlinks and reports `MISSING`,
  `DIFFERENT`, or `UNKNOWN` for extra files under `.cargo/` or `.config/`. Developer helper
  scripts and `scripts/tests/*` stay unlocked so tooling fixes ship with their own tests in one
  PR. Once the comparison passes, the job installs the toolchain, fetches locked dependencies,
  runs the PR guards (`actions/pr-guards/` — keeping product, planning, and governance lanes
  separate, checking epic completeness, and detecting deleted or newly `#[ignore]`d Rust tests
  or doctests against base unless exempted by Mia in `actions/pr-guards/policy/test-exceptions.json`),
  and runs `scripts/ci.sh --force` in Bouncer.
- **judge / slice-worker** & **judge / slice-verdict** enforce the strict deterministic slice
  contract (`approved-to-build` on `main`, frozen `Done when` selectors, and `cargo-mutants`
  strength verification) on product PRs (`crates/`, `Cargo.toml`, `Cargo.lock`, `*.rs`), while
  planning-only and governance/docs/tooling PRs use GitHub's native owner-review gate
  (`bouncer-require-owner-review`) without requiring per-PR approval commits in `bouncer-judge`.
  Rare product-PR overrides use a native `@athurdekoos` `APPROVED` review containing
  `Override-slice: <reason>` on the exact head commit.
- **judge / workflows** runs zizmor against the candidate's workflow files. Its findings appear
  in that job's log.
- **judge / verdict** is the check required on Bouncer's `main`. It passes only when both jobs
  succeed. The separate issue-sync and advisory workflows operate outside this verdict.

[Judge workflow](.github/workflows/judge.yml) · [Comparator](actions/judge/compare.sh) · [Bouncer operations](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/development.md#github)

## Verify locally

From the judge checkout, check shell syntax, compare the protected copies with themselves, and
run the judge test suite.

```sh
for script in actions/judge/compare.sh actions/judge/files/scripts/*.sh tests/*.sh; do
  bash -n "$script" || exit 1
done
python3 -m py_compile actions/judge/check-policy.py
bash tests/compare.sh
```

The CI command below executes code from the Bouncer checkout. Use it for your own trusted
changes. For an untrusted PR, inspect the hosted judge jobs, which run on fresh machines.
For a local run, start in the judge checkout containing the pinned action, set `BOUNCER_ROOT`
to the trusted Bouncer checkout and install Bouncer's development tools. Then run

```sh
judge_compare="$PWD/actions/judge/compare.sh"
(cd "${BOUNCER_ROOT:?Set BOUNCER_ROOT to the Bouncer checkout}" && "$judge_compare" && scripts/ci.sh --force)
```

## Who may change it

A person, or the planning session acting on Mia's instruction, changes the judge. The builder's
Bouncer credential allows it to read workflow runs. Judge changes and changes to the caller's
workflow pin require the authorized maintainer credential.

1. For a protected file change, update the copy and record its Bouncer provenance in
   `actions/judge/files-from-commit`. Commit the action changes first.
2. In a second commit, pin the action reference in `.github/workflows/judge.yml` to the full
   SHA of the first commit. Submit both commits in the judge PR.
3. After that PR merges, the companion Bouncer PR updates the matching files and pins its
   caller to the judge commit containing the updated workflow. Check all three judge jobs
   on the Bouncer PR. Mia merges the PRs.

A README-only or test-only change needs only a judge PR. Judge `main` requires a PR, signed
commits, and the `self-check` workflow passing. The reusable workflow runs in Bouncer.
[Self-check workflow](.github/workflows/self-check.yml) · [Example judge rollout](https://github.com/Kim-Thurdekoos-Technologies/bouncer-judge/pull/4) · [Companion Bouncer PR](https://github.com/Kim-Thurdekoos-Technologies/bouncer/pull/33)

## Scope of the verdict

The pinned CI script runs Bouncer's tests, including tests of the red/green helper and issue
tooling. The comparator protects the core Cargo/CI config, `CODEOWNERS`, `scripts/ci.sh`,
`scripts/status.sh`, `scripts/tree-hash.sh`, `scripts/issue-check.sh`, `Cargo.toml` lints and
profile safety settings, member crate lint inheritance, and the caller workflow template. No AI
model blocks merges; judge checks are strictly deterministic.
[Judge coverage backlog](https://github.com/Kim-Thurdekoos-Technologies/bouncer/issues/34) · [Deterministic slice contract](https://github.com/Kim-Thurdekoos-Technologies/bouncer/blob/main/docs/done-when-contract.md) · [Slice judgment epic](https://github.com/Kim-Thurdekoos-Technologies/bouncer/issues/60)

<!-- Phase 3 merge-lock ruleset trial; will close immediately -->
