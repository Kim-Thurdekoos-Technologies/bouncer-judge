"""Slice #63: Verbatim Done-when criterion parser and amendment tracker."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

SELECTOR_LINE_RE = re.compile(r"^  `[^`]*[^` \t][^`]*`( +`[^`]*[^` \t][^`]*`)*[ \t]*$")
BACKTICK_SPAN_RE = re.compile(r"`([^`]*)`")


class ContractError(ValueError):
    """Raised when a slice Done-when contract is empty, malformed, or violated."""


@dataclass(frozen=True)
class CriterionItem:
    position: int
    sentence: str
    sentence_sha256: str
    selectors: tuple[str, ...]


@dataclass(frozen=True)
class ParsedContract:
    slice_path: str
    planning_sha: str
    file_sha256: str
    items: tuple[CriterionItem, ...]
    supersedes_approval: str | None = None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_done_when_lines(markdown: str) -> list[str]:
    lines = markdown.splitlines()
    in_section = False
    collected: list[str] = []
    for line in lines:
        if line.startswith("## "):
            if line == "## Done when":
                in_section = True
                continue
            if in_section:
                break
        elif in_section:
            collected.append(line)
    if not in_section:
        raise ContractError("missing '## Done when' section")
    return collected


def parse_slice_contract(
    *,
    slice_path: str,
    planning_sha: str,
    markdown: str,
    supersedes_approval: str | None = None,
) -> ParsedContract:
    """Parse Done-when items strictly: verbatim sentence + 2-space indented selector line."""
    raw_lines = _extract_done_when_lines(markdown)
    items: list[CriterionItem] = []

    i = 0
    n = len(raw_lines)
    while i < n:
        line = raw_lines[i]
        if line.strip() == "":
            i += 1
            continue
        if not line.startswith("- "):
            raise ContractError(f"unrecognized line in Done when: {line!r}")

        sentence = line[2:]
        outside_ticks = BACKTICK_SPAN_RE.sub("", sentence).strip()
        if not sentence.strip() or not outside_ticks:
            raise ContractError("Done when bullet is missing a plain sentence")

        i += 1
        if i >= n:
            raise ContractError(
                f"Done when item {len(items) + 1} is missing its indented selector line"
            )
        sel_line = raw_lines[i]
        if sel_line.strip() == "":
            raise ContractError(
                f"Done when item {len(items) + 1} has a blank line before its selector line"
            )
        if not SELECTOR_LINE_RE.match(sel_line):
            raise ContractError(
                f"Done when item {len(items) + 1} has invalid selector line: {sel_line!r}"
            )
        selectors = tuple(m.group(1) for m in BACKTICK_SPAN_RE.finditer(sel_line))
        if not selectors or any(not s.strip() for s in selectors):
            raise ContractError(f"Done when item {len(items) + 1} has an empty selector")

        i += 1
        if i < n and raw_lines[i].strip() != "" and not raw_lines[i].startswith("- "):
            raise ContractError(
                f"unrecognized continuation line after selectors in item {len(items) + 1}: {raw_lines[i]!r}"
            )

        items.append(
            CriterionItem(
                position=len(items) + 1,
                sentence=sentence,
                sentence_sha256=sha256_text(sentence),
                selectors=selectors,
            )
        )

    if not items:
        raise ContractError("Done when section is empty")
    if len(items) > 5:
        raise ContractError(f"Done when has {len(items)} items; maximum is 5")

    return ParsedContract(
        slice_path=slice_path,
        planning_sha=planning_sha,
        file_sha256=sha256_text(markdown),
        items=tuple(items),
        supersedes_approval=supersedes_approval,
    )


def apply_amendment(
    *,
    prior_verdicts: list[dict[str, Any]],
    pr_number: int,
    head_sha: str,
    old_approval_id: str,
    new_approval_id: str,
    supersedes_approval: str | None,
) -> dict[str, Any]:
    """Ensure a linked amendment applies only to a new PR head while keeping old verdicts immutable."""
    if supersedes_approval != old_approval_id:
        raise ContractError(
            f"amendment {new_approval_id!r} must record supersedes={old_approval_id!r}, "
            f"got {supersedes_approval!r}"
        )
    if new_approval_id == old_approval_id:
        raise ContractError("amendment approval ID must differ from the superseded approval ID")

    for rec in prior_verdicts:
        if rec.get("pr_number") == pr_number and rec.get("head_sha") == head_sha:
            existing_approval = rec.get("approval_id")
            if existing_approval != new_approval_id:
                raise ContractError(
                    f"head {head_sha} already has immutable verdict under approval "
                    f"{existing_approval!r}; push a new PR head to evaluate amendment "
                    f"{new_approval_id!r}"
                )

    return {
        "pr_number": pr_number,
        "head_sha": head_sha,
        "approval_id": new_approval_id,
        "supersedes": old_approval_id,
        "fresh_check_required": True,
    }
