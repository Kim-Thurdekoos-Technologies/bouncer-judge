#!/usr/bin/env python3
"""Rejects pull requests that mix planning files (issues/, PLAN.md) with implementation files."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

PLANNING_ISSUE_RE = re.compile(
    r"^issues/[a-z0-9][a-z0-9-]*/(epic|[0-9]{2}-[a-z0-9][a-z0-9-]*)\.md$"
)
DOCS_ONLY_RE = re.compile(r"^(docs/.*|README\.md)$")


def classify_path(path: str) -> str:
    if path == "PLAN.md" or PLANNING_ISSUE_RE.match(path):
        return "planning"
    if DOCS_ONLY_RE.match(path):
        return "docs"
    return "implementation"


def changed_files(base: str, head: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", "-z", base, head],
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff --name-only {base} {head} failed: {err}")
    raw = proc.stdout.decode("utf-8", errors="surrogateescape")
    return sorted(p for p in raw.split("\0") if p)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Base commit SHA")
    parser.add_argument("--head", default="HEAD", help="Candidate commit ref")
    args = parser.parse_args()

    try:
        paths = changed_files(args.base, args.head)
    except RuntimeError as exc:
        print(f"judge: FAIL  mixed-pr guard could not compute diff: {exc}")
        return 1

    if not paths:
        print("judge: PASS  mixed-pr guard (no changed files)")
        return 0

    planning: list[str] = []
    implementation: list[str] = []
    docs: list[str] = []

    for path in paths:
        kind = classify_path(path)
        if kind == "planning":
            planning.append(path)
        elif kind == "docs":
            docs.append(path)
        else:
            implementation.append(path)

    if planning and implementation:
        print("judge: FAIL  PR mixes planning files with implementation/tooling files.")
        print("judge: planning files:")
        for p in planning:
            print(f"  - {p}")
        print("judge: implementation files:")
        for p in implementation:
            print(f"  - {p}")
        print(
            "judge: builders may not edit issues/ or PLAN.md in an implementation PR; "
            "escalate to Mia for a separate planning PR."
        )
        return 1

    if planning:
        label = "planning-only"
    elif implementation:
        label = "implementation"
    else:
        label = "docs-only"
    print(f"judge: PASS  mixed-pr guard ({label}, {len(paths)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
