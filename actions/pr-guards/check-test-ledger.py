#!/usr/bin/env python3
"""Detects deleted or newly ignored Rust tests and doctests between base and candidate head."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

DOCTEST_LINE_RE = re.compile(r" \(line \d+\): test$")


def load_nextest(path: Path) -> dict[str, bool]:
    if not path.is_file():
        raise RuntimeError(f"missing nextest JSON file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON in {path}: {exc}") from exc

    suites = data.get("rust-suites")
    if not isinstance(suites, dict):
        raise RuntimeError(f"unexpected nextest schema in {path}: missing 'rust-suites'")

    tests: dict[str, bool] = {}
    for suite_name, suite in suites.items():
        if not isinstance(suite, dict):
            continue
        cases = suite.get("testcases", {})
        if not isinstance(cases, dict):
            continue
        for case_name, meta in cases.items():
            if not isinstance(meta, dict):
                continue
            test_id = f"{suite_name}::{case_name}"
            tests[test_id] = bool(meta.get("ignored", False))
    return tests


def load_doctests(path: Path) -> Counter[str]:
    if not path.is_file():
        raise RuntimeError(f"missing doctest list file: {path}")
    counts: Counter[str] = Counter()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line.endswith(": test"):
            continue
        norm = DOCTEST_LINE_RE.sub(" (line)", line)
        counts[f"doctest::{norm}"] += 1
    return counts


def load_exceptions(path: Path) -> list[dict[str, object]]:
    if not path.is_file():
        raise RuntimeError(f"missing test-exceptions file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("exceptions")
    if not isinstance(items, list):
        raise RuntimeError(f"invalid schema in {path}: 'exceptions' must be a list")
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise RuntimeError(f"invalid exception entry at index {idx}")
        for req in ("test_id", "action", "reason", "approved_by"):
            val = item.get(req)
            if not isinstance(val, str) or not val.strip():
                raise RuntimeError(f"exception entry {idx} missing non-empty '{req}'")
        if item["action"] not in ("delete", "ignore"):
            raise RuntimeError(f"exception entry {idx} action must be 'delete' or 'ignore'")
    return items


def is_exempt(
    exceptions: list[dict[str, object]],
    test_id: str,
    action: str,
    pr_number: str,
    base_sha: str,
) -> bool:
    for item in exceptions:
        if item["test_id"] != test_id or item["action"] != action:
            continue
        ex_pr = item.get("pr")
        if ex_pr is not None and str(ex_pr) != pr_number:
            continue
        ex_base = item.get("base_sha")
        if ex_base is not None and str(ex_base) != base_sha:
            continue
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-nextest", required=True, type=Path)
    parser.add_argument("--head-nextest", required=True, type=Path)
    parser.add_argument("--base-doctests", required=True, type=Path)
    parser.add_argument("--head-doctests", required=True, type=Path)
    parser.add_argument("--base-ignored-doctests", required=True, type=Path)
    parser.add_argument("--head-ignored-doctests", required=True, type=Path)
    parser.add_argument("--exceptions", required=True, type=Path)
    parser.add_argument("--pr", default="")
    parser.add_argument("--base-sha", default="")
    args = parser.parse_args()

    try:
        base_tests = load_nextest(args.base_nextest)
        head_tests = load_nextest(args.head_nextest)
        base_docs = load_doctests(args.base_doctests)
        head_docs = load_doctests(args.head_doctests)
        base_ign_docs = load_doctests(args.base_ignored_doctests)
        head_ign_docs = load_doctests(args.head_ignored_doctests)
        exceptions = load_exceptions(args.exceptions)
    except RuntimeError as exc:
        print(f"judge: FAIL  test-ledger could not load inputs: {exc}")
        return 1

    violations: list[str] = []

    for test_id, was_ignored in sorted(base_tests.items()):
        if test_id not in head_tests:
            if not is_exempt(exceptions, test_id, "delete", args.pr, args.base_sha):
                violations.append(f"DELETED  {test_id}")
        elif not was_ignored and head_tests[test_id]:
            if not is_exempt(exceptions, test_id, "ignore", args.pr, args.base_sha):
                violations.append(f"IGNORED  {test_id} (was active on base)")

    for test_id, is_ignored in sorted(head_tests.items()):
        if test_id not in base_tests and is_ignored:
            if not is_exempt(exceptions, test_id, "ignore", args.pr, args.base_sha):
                violations.append(f"IGNORED  {test_id} (new test marked #[ignore])")

    for doc_id, base_count in sorted(base_docs.items()):
        head_count = head_docs.get(doc_id, 0)
        if head_count < base_count:
            if not is_exempt(exceptions, doc_id, "delete", args.pr, args.base_sha):
                violations.append(f"DELETED  {doc_id} (count {base_count} -> {head_count})")

    for doc_id, head_ign_count in sorted(head_ign_docs.items()):
        base_ign_count = base_ign_docs.get(doc_id, 0)
        if head_ign_count > base_ign_count:
            if not is_exempt(exceptions, doc_id, "ignore", args.pr, args.base_sha):
                violations.append(f"IGNORED  {doc_id} (ignored count {base_ign_count} -> {head_ign_count})")

    if violations:
        print("judge: FAIL  deleted or loosened tests detected:")
        for v in violations:
            print(f"  - {v}")
        print(
            "judge: to remove or ignore a test intentionally, Mia must record an exemption "
            "in bouncer-judge (actions/pr-guards/policy/test-exceptions.json)."
        )
        return 1

    added = sum(1 for t in head_tests if t not in base_tests)
    print(
        f"judge: PASS  test-ledger (base={len(base_tests)}, head={len(head_tests)}, "
        f"added={added}, doctests={sum(head_docs.values())})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
