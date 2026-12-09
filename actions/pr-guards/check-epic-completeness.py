#!/usr/bin/env python3
"""Verifies that every brand-new epic filed under issues/ includes at least one slice file."""

from __future__ import annotations

import argparse
import re
import subprocess

EPIC_FILE_RE = re.compile(r"^issues/([a-z0-9][a-z0-9-]*)/epic\.md$")
SLICE_FILE_RE = re.compile(r"^issues/([a-z0-9][a-z0-9-]*)/([0-9]{2}-[a-z0-9][a-z0-9-]*\.md)$")


def git_out(*args: str) -> str:
    proc = subprocess.run(["git", *args], check=False, capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {err}")
    return proc.stdout.decode("utf-8", errors="surrogateescape")


def changed_files(base: str, head: str) -> list[str]:
    raw = git_out("diff", "--name-only", "-z", base, head)
    return sorted(p for p in raw.split("\0") if p)


def file_exists_at(ref: str, path: str) -> bool:
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{ref}:{path}"],
        check=False,
        capture_output=True,
    )
    return proc.returncode == 0


def slices_at(ref: str, epic: str) -> list[str]:
    proc = subprocess.run(
        ["git", "ls-tree", "-r", "--name-only", ref, f"issues/{epic}"],
        check=False,
        capture_output=True,
    )
    if proc.returncode != 0:
        return []
    out = proc.stdout.decode("utf-8", errors="surrogateescape")
    return sorted(p for p in out.splitlines() if SLICE_FILE_RE.match(p))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    args = parser.parse_args()

    try:
        paths = changed_files(args.base, args.head)
    except RuntimeError as exc:
        print(f"judge: FAIL  epic-completeness error: {exc}")
        return 1

    touched_epics: set[str] = set()
    for p in paths:
        m = EPIC_FILE_RE.match(p) or SLICE_FILE_RE.match(p)
        if m:
            touched_epics.add(m.group(1))

    if not touched_epics:
        print("judge: PASS  epic-completeness (no epic changes)")
        return 0

    failures: list[str] = []
    notes: list[str] = []

    for epic in sorted(touched_epics):
        epic_md = f"issues/{epic}/epic.md"
        existed_on_base = file_exists_at(args.base, epic_md)
        exists_on_head = file_exists_at(args.head, epic_md)

        if not exists_on_head:
            notes.append(f"{epic}: removed")
            continue

        actual_slices = slices_at(args.head, epic)
        if existed_on_base:
            notes.append(f"{epic}: existing epic updated/repaired ({len(actual_slices)} slices)")
            continue

        if not actual_slices:
            failures.append(f"epic '{epic}': new epic has no slice files alongside epic.md")
        else:
            notes.append(f"{epic}: new epic ({len(actual_slices)} slices, owner-review gate)")

    if failures:
        print("judge: FAIL  epic-completeness check failed:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print(f"judge: PASS  epic-completeness ({'; '.join(notes)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
