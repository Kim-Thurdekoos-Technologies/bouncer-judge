# Bouncer Judge: instructions for agents

This file guides every AI agent working in `bouncer-judge`. `CLAUDE.md` imports it so there is one
set of rules. Keep it concise.

## What this repository owns

`bouncer-judge` holds Bouncer's required GitHub CI checks, reusable workflows, protected-file
comparators, PR guards, deterministic slice-gate policy, and decision-model evaluation harness.
Changes to `bouncer`'s caller pin (`.github/workflows/ci.yml`) happen separately in `bouncer`
after a `bouncer-judge` PR merges; this sandbox cannot access `bouncer`.

For decision-model checks (`decision-model / *`), see `docs/decision-model-design-principles.md`
(PR `#87`) and `docs/RFD-decision-model.md` (PR `#88`); before those PRs merge, local copies sit in
the main checkout's gitignored `.judge-dev/` directory.

## Commands

| Command | What it does |
|---|---|
| `just setup` | Installs `.githooks`, sets `fetch.prune=true`, and checks required local tools. |
| `just check` | Runs local `self-check` parity (`bash -n`, `shellcheck`, `py_compile`, `actionlint`, `zizmor`, `gitleaks`, `tests/*.sh`). |
| `just eval` | Runs offline fixture-repo & mutants eval checks (`--fixture <dir>` tests a checkout; `--live` runs live decision-model evals). |
| `just agent <name> [prompt]` | Creates `.claude/worktrees/<name>` on branch `<name>` and starts an agent in `tmux`. |
| `just agents` | Lists every worktree and fails if the main checkout is dirty or off `main`. |
| `just agent-rm <name>` | Removes a worktree once clean and pushed. |
| `just agent-gc [args]` | Sweeps merged worktrees/branches, fast-forwards clean `main`, prunes stale `.judge-dev/review/` dirs, and warns on external worktrees (`--dry-run`, `--check`, `--include-closed`, `--review-days N`). |
| `just pr --title <t> --body-file <f>` | Pushes the branch and opens a PR against `main` (or `--onto <branch>`). |
| `just stack` | Lists open non-bot PR stacks. |

## Issues and workflow

- Track work with **native GitHub Issues** (`gh issue list --label ready`). Builders have read-only
  issue access and never create or edit issues or labels. Every `slice` labeled `ready` is
  self-contained inside `bouncer-judge` (cross-repo `bouncer` SHA pins stay on parent `epic`
  Coordinator Rollout Checklists). Reference the issue in commits/PRs (for example `Fixes #30`).
- **Work in your own worktree**, created via `just agent <name>` under `.claude/worktrees/`. Never
  edit the `main` checkout or another agent's worktree (`scripts/guard.sh` and the edit hooks
  enforce this). Never use `invoke_subagent` with `Workspace="share"` or `Workspace="branch"` for
  code-writing worktrees on `bouncer-judge` (use `just agent` instead; blind read-only reviews use
  `Workspace="inherit"`). If an isolated subagent is ever spawned, clean it up explicitly with
  `manage_subagents(Action="kill")` before finishing. Run `just agent-gc` after merges to sweep
  merged worktrees, branches, and stale `.judge-dev/review/` entries.
- **Schedule at most one unstacked PR per `actions/<name>/` directory per wave.** Concurrent
  unstacked PRs touching the same `actions/<name>/` domain (especially `actions/judge/` with its
  two-commit SHA-pin order) cause avoidable rebase and pin conflicts; stack them explicitly with
  `just pr --onto <branch>` or run them in separate waves.
- **Keep changes small and tested** (one clear purpose, ~400 lines max). Every new behavior comes
  with an automated test in `tests/`.
- **Quote raw command output** when reporting checks. Do not claim a check passed without running it.

## Git, signing, and merging

- Never commit to `main`, never push to `main`, never force-push, and never skip hooks (`--no-verify`).
- Sandbox builders run as `athurdekoos-bot` with a single-repo PAT scoped strictly to `bouncer-judge`
  (`contents: write`, `pull_requests: write`, `workflows: write`, `actions: read`, `issues: read`)
  and sign every commit with the container's SSH signing key.
- `main` requires a signed merge-commit PR, passing `self-check`, and Mia's manual merge
  (`bouncer-judge-admin-merge-only` blocks non-admin merges). Builders never merge PRs.
- When changing files under `actions/judge/`, follow the two-commit SHA-pin order in [README.md](README.md#who-may-change-it):
  commit the action change first, then pin `.github/workflows/judge.yml` to that commit SHA.

## Secrets and live evals

- Never commit `.env` files, API keys, or tokens. `.githooks/pre-commit` and `just check` run `gitleaks`.
- Live Fastino GLiDE API keys (`FASTINO_API_KEY=fast_sk_...`) stay **container-only** outside git
  in `~/.config/bouncer-judge/eval.env` (mode `0600`). `just check` must always stay deterministic
  and offline; only `just eval --live` reads `eval.env`.

## Merge review

Before calling a change done, run `just check` and follow
[.claude/skills/merge-review/SKILL.md](.claude/skills/merge-review/SKILL.md) (discovered in Antigravity
via `.agents/skills.json`). Keep blind reviews to at most two rounds; escalate unresolved blockers to Mia.
