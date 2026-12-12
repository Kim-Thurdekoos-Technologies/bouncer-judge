# Run `just` to list the commands.

default:
    @just --list --unsorted

# Install git hooks and verify local tools. Safe to run again.
setup:
    scripts/setup.sh

# Run local self-check parity (syntax, shellcheck, actionlint, zizmor, gitleaks, tests).
check *args:
    scripts/check.sh {{args}}

# Run local fixture-repo and decision-model eval harness (`--offline`, `--fixture <dir>`, `--live`).
[positional-arguments]
eval *args:
    scripts/eval.sh "$@"

# Start a parallel builder in .claude/worktrees/<name> on branch <name>.
[positional-arguments]
agent name *prompt:
    scripts/agent.sh new "$@"

# List every worktree. Fails if the main checkout is dirty or not on main.
agents:
    scripts/agent.sh list

# Remove a clean, pushed worktree.
agent-rm name:
    scripts/agent.sh rm {{name}}

# Garbage-collect merged worktrees, merged local branches, and stale review markers.
[positional-arguments]
agent-gc *args:
    scripts/agent.sh gc "$@"

# Open or update the pull request for this branch: `just pr --title "..." --body-file body.md`.
[positional-arguments]
pr *args:
    scripts/stack.sh open "$@"

# List open non-bot pull requests from bottom to top of each stack.
stack:
    scripts/stack.sh list

# Live deterministic ASCII workflow dashboard for agent worktrees and open PRs.
[positional-arguments]
watch *args:
    python3 -B scripts/watch-agents.py "$@"
