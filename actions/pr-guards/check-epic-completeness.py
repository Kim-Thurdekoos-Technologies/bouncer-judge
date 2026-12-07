#!/usr/bin/env python3
"""Verifies that new epics file all Mia-approved slices together, with strictly bound exceptions."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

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


def load_policy(path: Path) -> dict[str, object]:
    if not path.is_file():
        raise RuntimeError(f"missing epic-plans policy file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("epic-plans policy must be a JSON object")
    if not isinstance(data.get("epics"), dict) or not isinstance(data.get("exceptions"), list):
        raise RuntimeError("epic-plans policy must contain 'epics' object and 'exceptions' list")
    return data


def match_exception(
    exceptions: list[dict[str, object]],
    disallowed: set[str],
    *,
    repository: str,
    pr: str,
    epic: str,
    tree: str,
    plan_revision: str,
    missing: list[str],
) -> tuple[bool, str]:
    rejections: list[str] = []
    want_missing = sorted(missing)
    for idx, ex in enumerate(exceptions):
        if not isinstance(ex, dict):
            continue
        if ex.get("epic") != epic:
            continue
        cred = str(ex.get("approval_credential", "")).strip().lower()
        approver = str(ex.get("approved_by", "")).strip()
        reason = str(ex.get("reason", "")).strip()
        if cred != "maintainer" or not approver or approver.lower() in disallowed:
            rejections.append(
                f"exception[{idx}] rejected: approval through builder/untrusted credential ({cred!r}, {approver!r})"
            )
            continue
        if not reason:
            rejections.append(f"exception[{idx}] rejected: missing recorded reason")
            continue
        if str(ex.get("repository", "")) != repository:
            rejections.append(f"exception[{idx}] rejected: repository mismatch")
            continue
        if str(ex.get("pr", "")) != pr:
            rejections.append(f"exception[{idx}] rejected: PR mismatch (bound to PR {ex.get('pr')!r}, got {pr!r})")
            continue
        if str(ex.get("tree", "")) != tree:
            rejections.append(f"exception[{idx}] rejected: candidate tree mismatch")
            continue
        if str(ex.get("plan_revision", "")) != plan_revision:
            rejections.append(f"exception[{idx}] rejected: plan_revision mismatch")
            continue
        ex_omitted = ex.get("omitted_slices")
        if not isinstance(ex_omitted, list) or sorted(str(p) for p in ex_omitted) != want_missing:
            rejections.append(
                f"exception[{idx}] rejected: omitted_slices {ex_omitted!r} != actual missing {want_missing!r}"
            )
            continue
        return True, f"accepted exception by {approver} ({reason})"

    detail = "; ".join(rejections) if rejections else "no matching bound exception recorded"
    return False, detail


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--pr", default="")
    parser.add_argument("--policy", required=True, type=Path)
    args = parser.parse_args()

    try:
        policy = load_policy(args.policy)
        paths = changed_files(args.base, args.head)
        tree = git_out("rev-parse", f"{args.head}^{{tree}}").strip()
    except (RuntimeError, json.JSONDecodeError) as exc:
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

    epics_cfg: dict[str, object] = policy["epics"]  # type: ignore[assignment]
    exceptions: list[dict[str, object]] = policy["exceptions"]  # type: ignore[assignment]
    disallowed = {str(x).lower() for x in policy.get("disallowed_approvers", [])}  # type: ignore[arg-type]

    failures: list[str] = []
    notes: list[str] = []

    for epic in sorted(touched_epics):
        epic_md = f"issues/{epic}/epic.md"
        existed_on_base = file_exists_at(args.base, epic_md)
        exists_on_head = file_exists_at(args.head, epic_md)

        if not exists_on_head:
            # Epic retirement is handled under slice #62; nothing to check as a new epic here.
            notes.append(f"{epic}: removed")
            continue

        actual_slices = slices_at(args.head, epic)
        entry = epics_cfg.get(epic)

        if existed_on_base:
            # Repairing or updating an existing epic: if registered, verify it now satisfies the
            # approved list (or bound exception); if unregistered legacy epic, allow repair.
            if entry is None:
                notes.append(f"{epic}: existing epic updated/repaired ({len(actual_slices)} slices)")
                continue
        else:
            # Brand-new epic: if registered in epic-plans.json, enforce the exact slice list;
            # otherwise require at least one slice file and rely on GitHub owner review.
            if entry is None:
                if not actual_slices:
                    failures.append(
                        f"epic '{epic}': new epic has no slice files alongside epic.md"
                    )
                else:
                    notes.append(f"{epic}: new epic ({len(actual_slices)} slices, owner-review gate)")
                continue
            if not isinstance(entry, dict):
                failures.append(f"epic '{epic}': malformed approved list entry")
                continue

        if not isinstance(entry, dict):
            failures.append(f"epic '{epic}': malformed approved list entry")
            continue

        raw_slices = entry.get("slices")
        plan_revision = str(entry.get("plan_revision", "")).strip()
        approver = str(entry.get("approved_by", "")).strip()
        if not approver or approver.lower() in disallowed:
            failures.append(
                f"epic '{epic}': approved list approver {approver!r} is missing or disallowed"
            )
            continue
        if not isinstance(raw_slices, list) or len(raw_slices) == 0:
            failures.append(f"epic '{epic}': approved slice list is empty")
            continue
        if not plan_revision:
            failures.append(f"epic '{epic}': approved list missing plan_revision")
            continue

        expected_slices = sorted(str(s) for s in raw_slices)
        actual_set = set(actual_slices)
        expected_set = set(expected_slices)
        extra = sorted(actual_set - expected_set)
        missing = sorted(expected_set - actual_set)

        if extra:
            failures.append(
                f"epic '{epic}': unexpected slice paths not in approved list: {', '.join(extra)}"
            )
            continue

        if not missing:
            kind = "repaired existing epic" if existed_on_base else "complete new epic"
            notes.append(f"{epic}: {kind} ({len(actual_slices)} slices, plan {plan_revision})")
            continue

        ok_ex, msg = match_exception(
            exceptions,
            disallowed,
            repository=args.repository,
            pr=args.pr,
            epic=epic,
            tree=tree,
            plan_revision=plan_revision,
            missing=missing,
        )
        if ok_ex:
            notes.append(f"{epic}: {msg} (omitted: {', '.join(missing)})")
        else:
            failures.append(
                f"epic '{epic}': missing approved slices [{', '.join(missing)}] ({msg})"
            )

    if failures:
        print("judge: FAIL  epic-completeness check failed:")
        for f in failures:
            print(f"  - {f}")
        return 1

    print(f"judge: PASS  epic-completeness ({'; '.join(notes)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
