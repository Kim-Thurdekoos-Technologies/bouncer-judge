# bouncer-judge

This repository holds the checks that decide whether a change may merge into
[bouncer](https://github.com/Kim-Thurdekoos-Technologies/bouncer). It is kept apart from
`bouncer` so that a change cannot rewrite the checks that judge it. The record of the decision
is `docs/adr/0002-judge-repository.md` in `bouncer`. Mia accepted it on 3 December 2026.

## How it works

1. `bouncer` has one short workflow file. It calls `.github/workflows/judge.yml` here, at one
   exact commit.
2. On each pull request in `bouncer`, GitHub starts a fresh machine and runs that file on the
   files of the change.
3. First it compares ten check files of the change with the copies in `actions/judge/files/`.
   A file that differs, a file that is missing, or an unknown file in `.cargo/` or `.config/`
   fails the check.
4. Then it runs `scripts/ci.sh --force`. Because of step 3, that file is the judge's copy.
5. It reports one result to `bouncer`, named "judge / verdict".

## Who may change it

The builders of Bouncer work with a credential that cannot open this repository. A change here
is made by a person, or by the planning session on Mia's word. A change to a check takes two
pull requests: one here, and one in `bouncer` that takes the same change to the file and moves
the commit that the caller names.

## What it does not do yet

It does not notice a test that was deleted, skipped or loosened. It does not prove that a new
test fails on the old code. It does not break changed lines to see that a test notices. It
writes no receipt. Each of these is planned as a later step with a record of its own.

This repository has no checks of its own yet.
