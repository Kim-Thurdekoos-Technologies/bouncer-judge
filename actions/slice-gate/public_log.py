"""Slice 02 (bouncer#184): Public log and downloadable artifact isolation sanitizer."""

from __future__ import annotations

import re
from typing import Any

ALWAYS_FORBIDDEN_MARKERS = (
    "controls.json",
    "verdicts.json",
    "assignments.json",
    "JUDGE_SECRET",
    "JUDGE_PRIVATE",
    "VERDICT_STORE",
    "NEGATIVE_CONTROL",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "expected_failed_assertion",
    "changed by cargo-mutants",
    "mutants.out/diff/",
    "diff_path",
)

FORBIDDEN_PATCH_PATTERNS = (
    re.compile(r"(?m)^diff --git "),
    re.compile(r"(?m)^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@"),
    re.compile(r"(?m)^--- \S+.*\n\+\+\+ "),
    re.compile(r"(?i)\breplace\s+\S+(?:\s*->\s*\S+)?\s+with\s+"),
)

ALLOWED_STATUSES = frozenset({"PASS", "FAIL", "INCOMPLETE"})


class PublicLogError(ValueError):
    """Raised when public logs or downloadable artifacts violate isolation rules."""


def build_public_summary(
    *,
    run_id: str,
    candidate_tree: str,
    attempt_count: int,
    overall_status: str,
    items: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a strictly allowlisted public summary containing only item, status, test names, and attempts."""
    status = str(overall_status).strip().upper()
    if status not in ALLOWED_STATUSES:
        raise PublicLogError(f"invalid overall_status: {overall_status!r}")
    if attempt_count < 1:
        raise PublicLogError(f"attempt_count must be >= 1, got {attempt_count}")

    clean_items: list[dict[str, Any]] = []
    for raw in items:
        item_num = int(raw["item"])
        item_status = str(raw["status"]).strip().upper()
        if item_status not in ALLOWED_STATUSES:
            raise PublicLogError(f"invalid item status: {item_status!r}")
        test_names = [str(t).strip() for t in raw.get("test_names", []) if str(t).strip()]
        item_attempts = int(raw.get("attempt_count", attempt_count))
        clean_items.append(
            {
                "item": item_num,
                "status": item_status,
                "test_names": test_names,
                "attempt_count": item_attempts,
            }
        )

    return {
        "schema_version": 1,
        "run_id": str(run_id),
        "candidate_tree": str(candidate_tree),
        "attempt_count": int(attempt_count),
        "overall_status": status,
        "items": clean_items,
    }


def format_public_log_lines(summary: dict[str, Any]) -> list[str]:
    """Render minimal public log lines exposing only item, status, test names, and attempt count."""
    lines = [
        f"slice-gate: status={summary['overall_status']} "
        f"tree={str(summary['candidate_tree'])[:12]} "
        f"run={summary['run_id']} "
        f"attempts={summary['attempt_count']}"
    ]
    for it in summary.get("items", []):
        tests = ",".join(it.get("test_names", [])) or "none"
        lines.append(
            f"slice-gate: item={it['item']} "
            f"status={it['status']} "
            f"tests={tests} "
            f"attempts={it['attempt_count']}"
        )
    return lines


def assert_public_payload_isolated(
    payload: str,
    private_markers: list[str] | tuple[str, ...] = (),
) -> None:
    """Fail closed if any private negative-control detail or secret marker leaks into public output."""
    markers = list(ALWAYS_FORBIDDEN_MARKERS)
    for m in private_markers:
        s = str(m).strip()
        if len(s) >= 4:
            markers.append(s)

    for marker in markers:
        if marker in payload:
            raise PublicLogError(f"public output leaked forbidden internal detail ({marker!r})")

    for pat in FORBIDDEN_PATCH_PATTERNS:
        if pat.search(payload):
            raise PublicLogError("public output leaked mutation patch diff or replacement content")

    if re.search(r"gh[pousr]_[A-Za-z0-9_]{10,}", payload):
        raise PublicLogError("public output leaked a GitHub token pattern")
