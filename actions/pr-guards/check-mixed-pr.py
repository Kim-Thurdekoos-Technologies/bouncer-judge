#!/usr/bin/env python3
"""Rejects pull requests that mix product, planning, and governance/tooling lanes."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys

PLANNING_ISSUE_RE = re.compile(
    r"^issues/[a-z0-9][a-z0-9-]*/(epic|[0-9]{2}-[a-z0-9][a-z0-9-]*)\.md$"
)
DOCS_ONLY_RE = re.compile(r"^(docs/.*|README\.md)$")
PRODUCT_RE = re.compile(r"^(crates/.*|Cargo\.toml|Cargo\.lock|.*\.rs)$")


def classify_path(path: str) -> str:
    if path == "PLAN.md" or PLANNING_ISSUE_RE.match(path):
        return "planning"
    if DOCS_ONLY_RE.match(path):
        return "docs"
    if PRODUCT_RE.match(path):
        return "product"
    return "governance"


def changed_files(base: str, head: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", base, head],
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
    product: list[str] = []
    governance: list[str] = []
    docs: list[str] = []

    for path in paths:
        kind = classify_path(path)
        if kind == "planning":
            planning.append(path)
        elif kind == "product":
            product.append(path)
        elif kind == "docs":
            docs.append(path)
        else:
            governance.append(path)

    if planning and product:
        print("judge: FAIL  PR mixes planning files with product (crates/Cargo) files.")
        print("judge: planning files:")
        for p in planning:
            print(f"  - {p}")
        print("judge: product files:")
        for p in product:
            print(f"  - {p}")
        print(
            "judge: builders may not edit issues/ or PLAN.md in a product PR; "
            "open a separate planning PR."
        )
        return 1

    if product and governance:
        print("judge: FAIL  PR mixes product (crates/Cargo) files with governance/tooling files.")
        print("judge: product files:")
        for p in product:
            print(f"  - {p}")
        print("judge: governance/tooling files:")
        for p in governance:
            print(f"  - {p}")
        print(
            "judge: product PRs may not edit scripts, hooks, workflows, or repository rules "
            "in the same PR."
        )
        return 1

    if planning and governance:
        print("judge: FAIL  PR mixes planning files with governance/tooling files.")
        print("judge: planning files:")
        for p in planning:
            print(f"  - {p}")
        print("judge: governance/tooling files:")
        for p in governance:
            print(f"  - {p}")
        print("judge: keep planning PRs separate from scripts, hooks, templates, and workflows.")
        return 1

    if planning:
        label = "planning-only"
    elif product:
        label = "product"
    elif governance:
        label = "governance"
    else:
        label = "docs-only"
    print(f"judge: PASS  mixed-pr guard ({label}, {len(paths)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
