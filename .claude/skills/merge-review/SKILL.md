---
name: merge-review
description: Lightweight blind merge review for bouncer-judge changes. Runs local self-check parity (`just check`), reviews the diff blind in 1-2 fresh subagents, refutes blockers, and writes a verdict (MERGE, MERGE AFTER FIXES, DO NOT MERGE, SPLIT, or CANNOT ASSESS).
argument-hint: "[base-ref]"
---

# Bouncer Judge Merge Review

One question decides the review: **would you, as the maintainer of `bouncer-judge`, merge this?**

## Rules

1. **Run `just check` first.** Never review an unchecked tree. Record the git tree hash (`git write-tree` / `git rev-parse HEAD^{tree}`) and the raw check summary.
2. **Every blocking finding must be proven.** Name file and line, input/state, failure mode, and a test, command, or exact line trace confirming it. Drop unverified suspicions.
3. **Keep PRs small (~400 lines max, single purpose).** Return `SPLIT` if oversized or mixing unrelated concerns.
4. **Never edit during review.** Reviewers judge; authors fix.
5. **Hard cap: 2 blind review rounds.** If blockers remain after Round 2, stop and escalate to Mia.

## Steps

1. Run `just check` (and `just eval` when policy, fixture, or eval logic changed). If any check fails, verdict is `DO NOT MERGE`.
2. Save `git diff <base>...HEAD` and check output under `.judge-dev/review/<tree>/`.
3. Launch fresh blind `flash` subagent(s) with ONLY the diff and check output (no author summary):
   - **Docs-only or small workflow pin PRs:** 1 combined reviewer.
   - **Scripts, Python verifiers, actions, or workflows:** 2 blind reviewers in parallel:
     1. **Security & fail-closed correctness** (bypass vectors, secret leaks, workflow injection, unpinned actions, fail-open paths).
     2. **Contract, scope & tests** (matches issue requirements, tests actually fail when broken, shellcheck/zizmor/actionlint parity).
4. For any candidate blocking finding, verify/refute it against the code before editing.
5. Write the verdict to `.judge-dev/review/<tree>/verdict.md` (`MERGE`, `MERGE AFTER FIXES`, `DO NOT MERGE`, `SPLIT`, or `CANNOT ASSESS`) listing the tree hash, checks run, confirmed findings, and why the change leaves `bouncer-judge` better.

Never merge or approve on GitHub; Mia merges every pull request by hand.
