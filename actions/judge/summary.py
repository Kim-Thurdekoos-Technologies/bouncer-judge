#!/usr/bin/env python3
"""Bounded deterministic diagnostic summary packet for bouncer-judge (#35).

Defines, prunes, fences, redacts, validates, and renders deterministic JSON and
GitHub Step Summary Markdown diagnostic packets without AI calls or wall-clock
timestamps. Fails closed on schema violations, size-cap overflows, or leaked
private negative-control markers, mutation patch diffs, or secret patterns.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
ALLOWED_STATUSES = frozenset({"PASS", "FAIL", "INCOMPLETE", "VOID"})
NON_PASS_STATUSES = frozenset({"FAIL", "INCOMPLETE", "VOID"})

MAX_EXCERPT_LINES = 80
MAX_EXCERPT_BYTES = 8 * 1024
MAX_PACKET_JSON_BYTES = 64 * 1024
MAX_SUMMARY_MARKDOWN_BYTES = 64 * 1024
MAX_CHECKS, MAX_FINDINGS, MAX_EXCERPTS = 64, 128, 16
TRUNCATION_MARKER = "...[truncated]"

TOP_LEVEL_REQUIRED_KEYS = frozenset(
    {"schema_version", "status", "repository", "event_name", "head_sha", "checks", "findings", "excerpts"}
)
TOP_LEVEL_ALLOWED_KEYS = TOP_LEVEL_REQUIRED_KEYS | frozenset(
    {"candidate_tree", "run_id", "run_attempt", "untrusted_pr_metadata"}
)
CHECK_ALLOWED_KEYS = frozenset({"name", "status"})
FINDING_REQUIRED_KEYS = frozenset({"rule_id", "status", "step", "target", "expected", "observed"})
EXCERPT_REQUIRED_KEYS = frozenset(
    {"step", "status", "line_count", "byte_count", "truncated", "original_lines", "original_bytes", "content"}
)
EXCERPT_ALLOWED_KEYS = EXCERPT_REQUIRED_KEYS | frozenset({"rule_id", "exit_code"})
RAW_EXCERPT_ALLOWED_KEYS = frozenset({"step", "status", "content", "rule_id", "exit_code"})
UNTRUSTED_METADATA_BYTE_CAPS: dict[str, int] = {
    "base_ref": 256,
    "head_ref": 256,
    "pr_author": 128,
    "pr_title": 256,
}
UNTRUSTED_METADATA_ALLOWED_KEYS = frozenset({"pr_number"} | set(UNTRUSTED_METADATA_BYTE_CAPS))

_HEX_SHA_RE = re.compile(r"\A[0-9a-f]{7,64}\Z")
_SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}\Z")
_SAFE_REPO_RE = re.compile(r"\A[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}\Z")
_SAFE_RUN_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_CTRL_AND_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ufffe\uffff]"
)
_INLINE_WS_RE = re.compile(r"[\r\n\t]+")
_DANGLING_ENTITY_RE = re.compile(r"&[A-Za-z0-9#]{0,8}$")
_BACKTICK_RUN_RE = re.compile(r"`+")

PRIVATE_CONTROL_MARKERS: tuple[str, ...] = (
    "controls.json", "verdicts.json", "assignments.json", "JUDGE_SECRET", "JUDGE_PRIVATE",
    "VERDICT_STORE", "NEGATIVE_CONTROL", "negative-controls", "negative_control",
    ".judge-private", ".control.json", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "FASTINO_API_KEY", "expected_failed_assertion", "PRIVATE_MUTATION_PATCH", "BEGIN MUTATION PATCH",
)
MUTATION_DIFF_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mutation_patch_marker", re.compile(r"(?i)(?:mutants\.out[/\\]|\.mutant\.patch\b|changed by cargo-mutants)")),
    ("mutation_patch_header", re.compile(r"(?m)^\+\+\+\s+(?:replace\s+.+\s+with\s+|delete\s+match\s+arm\b)")),
    ("git_patch_diff", re.compile(r"(?m)^diff --git\s+\S+\s+\S+")),
    ("unified_patch_diff", re.compile(r"(?m)^---\s+a/.+\n\+\+\+\s+b/.+\n@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@")),
    ("mutation_diff_hunk", re.compile(r"(?im)(?:mutant|mutation)[^\n]*\n(?:[^\n]*\n){0,4}@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@")),
)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})")),
    ("fastino_api_key", re.compile(r"(?<![A-Za-z0-9])fast_sk_[A-Za-z0-9_\-]{4,}")),
    ("pem_private_key", re.compile(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----")),
    ("aws_access_key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("api_sk_token", re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9])")),
    ("jwt_token", re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}")),
    ("bearer_token", re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{12,}")),
)


class DiagnosticSummaryError(ValueError):
    """Base fail-closed error for diagnostic summary operations."""

    exit_code: int = 2


class SchemaValidationError(DiagnosticSummaryError):
    """Raised when a diagnostic summary packet fails schema or invariant validation."""

    exit_code: int = 2


class PacketSizeError(SchemaValidationError):
    """Raised when an excerpt, JSON packet, or rendered Markdown exceeds hard bounds."""

    exit_code: int = 2


class RedactionError(DiagnosticSummaryError):
    """Raised fail-closed when forbidden markers, mutation diffs, or secrets are detected."""

    exit_code: int = 3

    def __init__(self, violations: Mapping[str, int]) -> None:
        self.violations = {k: int(v) for k, v in sorted(violations.items()) if int(v) > 0}
        summary = ", ".join(f"{k}={v}" for k, v in self.violations.items()) or "unknown"
        super().__init__(f"redaction guard rejected diagnostic summary (exit {self.exit_code}): {summary}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_seq(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _strip_ansi_and_control(text: str) -> str:
    return _CTRL_AND_BIDI_RE.sub("", _ANSI_RE.sub("", text))


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _truncate_utf8(text: str, max_bytes: int, *, from_tail: bool = False) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    if max_bytes <= 0:
        return "", True
    if not from_tail:
        return raw[:max_bytes].decode("utf-8", errors="ignore"), True
    tail = raw[-max_bytes:]
    idx = 0
    while idx < len(tail) and (tail[idx] & 0xC0) == 0x80:
        idx += 1
    return tail[idx:].decode("utf-8", errors="ignore"), True


def _extract_json_strings(node: Any, out: list[str]) -> None:
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                out.append(k)
            _extract_json_strings(v, out)
    elif isinstance(node, list):
        for item in node:
            _extract_json_strings(item, out)


def _scan_text_violations(text: str, extra_markers: tuple[str, ...]) -> dict[str, int]:
    cleaned = _normalize_newlines(_strip_ansi_and_control(text))
    low = cleaned.lower()
    counts: dict[str, int] = {}
    marker_hits = sum(low.count(m.lower()) for m in PRIVATE_CONTROL_MARKERS) + sum(
        low.count(m.lower()) for m in extra_markers
    )
    if marker_hits:
        counts["private_control_marker"] = marker_hits
    for kind, pattern in (*MUTATION_DIFF_PATTERNS, *SECRET_PATTERNS):
        hits = len(pattern.findall(cleaned))
        if hits:
            counts[kind] = hits
    return counts


def assert_redaction_clean(payload: str, *, private_markers: Sequence[str] = ()) -> None:
    """Fail closed if payload contains private control markers, mutation diffs, or secrets."""
    if not isinstance(payload, str):
        raise SchemaValidationError("redaction payload must be a string")
    if not _is_seq(private_markers):
        raise SchemaValidationError("private_markers must be a sequence of strings")
    extra: list[str] = []
    for item in private_markers:
        if not isinstance(item, str):
            raise SchemaValidationError("each private_marker must be a string")
        if len(item.strip()) >= 4:
            extra.append(item.strip())
    extra_tuple = tuple(dict.fromkeys(extra))

    views = [
        _scan_text_violations(payload, extra_tuple),
        _scan_text_violations(html.unescape(payload), extra_tuple),
    ]
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        parsed = None
    if parsed is not None:
        strings: list[str] = []
        _extract_json_strings(parsed, strings)
        json_totals: dict[str, int] = {}
        for s in strings:
            c_raw = _scan_text_violations(s, extra_tuple)
            c_html = _scan_text_violations(html.unescape(s), extra_tuple)
            for kind in set(c_raw) | set(c_html):
                json_totals[kind] = json_totals.get(kind, 0) + max(c_raw.get(kind, 0), c_html.get(kind, 0))
        views.append(json_totals)

    merged: dict[str, int] = {}
    for counts in views:
        for kind, val in counts.items():
            merged[kind] = max(merged.get(kind, 0), val)
    if merged:
        raise RedactionError(merged)


def sanitize_untrusted_text(text: str, *, max_bytes: int) -> str:
    """Deterministically sanitize and HTML-escape untrusted single-line PR metadata."""
    if not isinstance(text, str):
        raise SchemaValidationError("untrusted metadata value must be a string")
    if not _is_int(max_bytes) or max_bytes <= 0:
        raise SchemaValidationError("max_bytes must be a positive integer")
    cleaned = _INLINE_WS_RE.sub(" ", _strip_ansi_and_control(text)).strip()
    clipped, _ = _truncate_utf8(html.escape(cleaned, quote=False), max_bytes)
    return _DANGLING_ENTITY_RE.sub("", clipped).strip()


def sanitize_untrusted_metadata(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate and deterministically escape untrusted PR metadata."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise SchemaValidationError("pr_metadata must be a mapping")
    _check_keys(raw, frozenset(), UNTRUSTED_METADATA_ALLOWED_KEYS, "pr_metadata")
    out: dict[str, Any] = {}
    if raw.get("pr_number") is not None:
        if not _is_int(raw["pr_number"]) or raw["pr_number"] < 1:
            raise SchemaValidationError("pr_metadata.pr_number must be an integer >= 1")
        out["pr_number"] = int(raw["pr_number"])
    for key, cap in sorted(UNTRUSTED_METADATA_BYTE_CAPS.items()):
        if raw.get(key) is not None:
            val = sanitize_untrusted_text(raw[key], max_bytes=cap)
            if val:
                out[key] = val
    return out


def prune_excerpt(
    raw_text: str,
    *,
    max_lines: int = MAX_EXCERPT_LINES,
    max_bytes: int = MAX_EXCERPT_BYTES,
    private_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Prune a failing step excerpt to <=80 lines and <=8 KB UTF-8, failing closed on leaks."""
    if not isinstance(raw_text, str):
        raise SchemaValidationError("excerpt raw_text must be a string")
    if not _is_int(max_lines) or not (1 <= max_lines <= MAX_EXCERPT_LINES):
        raise SchemaValidationError(f"max_lines must be between 1 and {MAX_EXCERPT_LINES}")
    if not _is_int(max_bytes) or not (1 <= max_bytes <= MAX_EXCERPT_BYTES):
        raise SchemaValidationError(f"max_bytes must be between 1 and {MAX_EXCERPT_BYTES}")

    assert_redaction_clean(raw_text, private_markers=private_markers)
    cleaned = _normalize_newlines(_strip_ansi_and_control(raw_text)).strip("\n")
    if not cleaned.strip():
        raise SchemaValidationError("excerpt content must be non-empty")

    lines = cleaned.split("\n")
    orig_lines, orig_bytes = len(lines), len(cleaned.encode("utf-8"))
    if orig_lines <= max_lines and orig_bytes <= max_bytes:
        content, truncated = cleaned, False
    else:
        truncated = True
        marker_prefix = f"{TRUNCATION_MARKER}\n"
        m_bytes, mp_bytes = len(TRUNCATION_MARKER.encode("utf-8")), len(marker_prefix.encode("utf-8"))
        if max_lines == 1 or max_bytes <= mp_bytes:
            if max_bytes <= m_bytes:
                content, _ = _truncate_utf8(lines[-1], max_bytes, from_tail=True)
            else:
                tail_part, _ = _truncate_utf8(lines[-1], max_bytes - m_bytes - 1, from_tail=True)
                content = f"{TRUNCATION_MARKER} {tail_part}".rstrip()
            if not content:
                content, _ = _truncate_utf8(TRUNCATION_MARKER, max_bytes)
        else:
            budget = max_bytes - mp_bytes
            kept: list[str] = []
            used = 0
            for line in reversed(lines[-(max_lines - 1) :]):
                lb = len(line.encode("utf-8"))
                sep = 1 if kept else 0
                if used + sep + lb <= budget:
                    kept.append(line)
                    used += sep + lb
                else:
                    if not kept:
                        clipped, _ = _truncate_utf8(line, budget, from_tail=True)
                        if clipped:
                            kept.append(clipped)
                    break
            kept.reverse()
            content = marker_prefix + "\n".join(kept) if kept else TRUNCATION_MARKER

    final_lines, final_bytes = len(content.split("\n")), len(content.encode("utf-8"))
    if final_lines > max_lines or final_bytes > max_bytes:
        raise PacketSizeError("pruned excerpt exceeded configured line or byte bounds")
    assert_redaction_clean(content, private_markers=private_markers)
    return {
        "content": content,
        "line_count": final_lines,
        "byte_count": final_bytes,
        "truncated": truncated,
        "original_lines": orig_lines,
        "original_bytes": orig_bytes,
    }


def _check_keys(obj: Mapping[str, Any], required: frozenset[str], allowed: frozenset[str], label: str) -> None:
    keys = set(obj.keys())
    if missing := sorted(required - keys):
        raise SchemaValidationError(f"{label} missing required keys: {', '.join(missing)}")
    if unknown := sorted(keys - allowed):
        raise SchemaValidationError(f"{label} unknown keys: {', '.join(unknown)}")


def _require_str(value: Any, field: str, *, max_bytes: int, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"{field} must be a non-empty string")
    if len(value.encode("utf-8")) > max_bytes:
        raise PacketSizeError(f"{field} exceeds maximum length ({max_bytes} bytes)")
    if pattern is not None and not pattern.match(value):
        raise SchemaValidationError(f"{field} has invalid format")
    return value


def _validate_status(value: Any, field: str, *, allowed: frozenset[str] = ALLOWED_STATUSES) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise SchemaValidationError(f"{field} must be one of {sorted(allowed)}, got {value!r}")
    return value


def _validate_single_line(value: str, field: str) -> None:
    if "\n" in value or "\r" in value or _strip_ansi_and_control(value) != value:
        raise SchemaValidationError(f"{field} must be clean single-line text")


def _canonical_json(packet: Mapping[str, Any]) -> str:
    return json.dumps(packet, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _validate_checks(raw_checks: Any) -> tuple[list[dict[str, str]], dict[str, str]]:
    if not _is_seq(raw_checks) or not raw_checks:
        raise SchemaValidationError("checks must be a non-empty sequence")
    if len(raw_checks) > MAX_CHECKS:
        raise PacketSizeError(f"checks exceeds maximum count ({MAX_CHECKS})")
    by_name: dict[str, str] = {}
    out: list[dict[str, str]] = []
    for idx, item in enumerate(raw_checks):
        if not isinstance(item, Mapping):
            raise SchemaValidationError(f"checks[{idx}] must be a mapping")
        _check_keys(item, CHECK_ALLOWED_KEYS, CHECK_ALLOWED_KEYS, f"checks[{idx}]")
        name = _require_str(item["name"], f"checks[{idx}].name", max_bytes=128, pattern=_SAFE_ID_RE)
        if name in by_name:
            raise SchemaValidationError(f"duplicate check name: {name!r}")
        st = _validate_status(item["status"], f"checks[{idx}].status")
        by_name[name] = st
        out.append({"name": name, "status": st})
    out.sort(key=lambda c: c["name"])
    return out, by_name


def _validate_findings(raw_findings: Any, check_map: dict[str, str]) -> list[dict[str, str]]:
    if not _is_seq(raw_findings):
        raise SchemaValidationError("findings must be a sequence")
    if len(raw_findings) > MAX_FINDINGS:
        raise PacketSizeError(f"findings exceeds maximum count ({MAX_FINDINGS})")
    out: list[dict[str, str]] = []
    for idx, item in enumerate(raw_findings):
        if not isinstance(item, Mapping):
            raise SchemaValidationError(f"findings[{idx}] must be a mapping")
        _check_keys(item, FINDING_REQUIRED_KEYS, FINDING_REQUIRED_KEYS, f"findings[{idx}]")
        rule_id = _require_str(item["rule_id"], f"findings[{idx}].rule_id", max_bytes=128, pattern=_SAFE_ID_RE)
        f_status = _validate_status(item["status"], f"findings[{idx}].status", allowed=NON_PASS_STATUSES)
        step = _require_str(item["step"], f"findings[{idx}].step", max_bytes=128)
        if step not in check_map or check_map[step] == "PASS":
            raise SchemaValidationError(f"findings[{idx}].step {step!r} must reference a non-PASS check")
        target = _require_str(item["target"], f"findings[{idx}].target", max_bytes=512)
        expected = _require_str(item["expected"], f"findings[{idx}].expected", max_bytes=1024)
        observed = _require_str(item["observed"], f"findings[{idx}].observed", max_bytes=1024)
        for sub, val in (("target", target), ("expected", expected), ("observed", observed)):
            _validate_single_line(val, f"findings[{idx}].{sub}")
        out.append(
            {"rule_id": rule_id, "status": f_status, "step": step, "target": target, "expected": expected, "observed": observed}
        )
    out.sort(key=lambda f: (f["step"], f["rule_id"], f["target"], f["status"], f["expected"], f["observed"]))
    return out


def _validate_excerpts(raw_excerpts: Any, check_map: dict[str, str]) -> list[dict[str, Any]]:
    if not _is_seq(raw_excerpts):
        raise SchemaValidationError("excerpts must be a sequence")
    if len(raw_excerpts) > MAX_EXCERPTS:
        raise PacketSizeError(f"excerpts exceeds maximum count ({MAX_EXCERPTS})")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_excerpts):
        if not isinstance(item, Mapping):
            raise SchemaValidationError(f"excerpts[{idx}] must be a mapping")
        _check_keys(item, EXCERPT_REQUIRED_KEYS, EXCERPT_ALLOWED_KEYS, f"excerpts[{idx}]")
        step = _require_str(item["step"], f"excerpts[{idx}].step", max_bytes=128)
        if step not in check_map or check_map[step] == "PASS":
            raise SchemaValidationError(f"excerpts[{idx}].step {step!r} must reference a non-PASS check")
        if step in seen:
            raise SchemaValidationError(f"duplicate excerpt for step {step!r}")
        seen.add(step)

        e_status = _validate_status(item["status"], f"excerpts[{idx}].status", allowed=NON_PASS_STATUSES)
        content = item["content"]
        if not isinstance(content, str) or not content.strip():
            raise SchemaValidationError(f"excerpts[{idx}].content must be a non-empty string")
        if "\r" in content or _strip_ansi_and_control(content) != content or content.startswith("\n") or content.endswith("\n"):
            raise SchemaValidationError(f"excerpts[{idx}].content contains uncleaned characters or boundary newlines")

        actual_lines, actual_bytes = len(content.split("\n")), len(content.encode("utf-8"))
        if actual_lines > MAX_EXCERPT_LINES or actual_bytes > MAX_EXCERPT_BYTES:
            raise PacketSizeError(f"excerpts[{idx}] exceeds hard caps ({actual_lines} lines, {actual_bytes} bytes)")
        for field in ("line_count", "byte_count", "original_lines", "original_bytes"):
            if not _is_int(item[field]) or item[field] < 1:
                raise SchemaValidationError(f"excerpts[{idx}].{field} must be an integer >= 1")
        if not isinstance(item["truncated"], bool):
            raise SchemaValidationError(f"excerpts[{idx}].truncated must be a boolean")
        if item["line_count"] != actual_lines or item["byte_count"] != actual_bytes:
            raise SchemaValidationError(f"excerpts[{idx}] line_count/byte_count mismatch")
        if item["truncated"]:
            max_marker_overhead = len(TRUNCATION_MARKER.encode("utf-8")) + 1
            if not (item["original_lines"] > actual_lines or item["original_bytes"] > actual_bytes):
                raise SchemaValidationError(f"excerpts[{idx}].truncated is true but original size did not exceed pruned size")
            if actual_lines > item["original_lines"] + 1 or actual_bytes > item["original_bytes"] + max_marker_overhead:
                raise SchemaValidationError(f"excerpts[{idx}] pruned size exceeds original size plus truncation marker")
        elif item["original_lines"] != actual_lines or item["original_bytes"] != actual_bytes:
            raise SchemaValidationError(f"excerpts[{idx}].truncated must be true when original size differs from pruned size")

        ex: dict[str, Any] = {
            "step": step,
            "status": e_status,
            "line_count": actual_lines,
            "byte_count": actual_bytes,
            "truncated": item["truncated"],
            "original_lines": int(item["original_lines"]),
            "original_bytes": int(item["original_bytes"]),
            "content": content,
        }
        if item.get("rule_id") is not None:
            ex["rule_id"] = _require_str(item["rule_id"], f"excerpts[{idx}].rule_id", max_bytes=128, pattern=_SAFE_ID_RE)
        if item.get("exit_code") is not None:
            if not _is_int(item["exit_code"]):
                raise SchemaValidationError(f"excerpts[{idx}].exit_code must be an integer")
            ex["exit_code"] = int(item["exit_code"])
        out.append(ex)
    out.sort(key=lambda e: e["step"])
    return out


def validate_packet(
    packet: Mapping[str, Any],
    *,
    max_packet_bytes: int = MAX_PACKET_JSON_BYTES,
    private_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate packet schema, status invariants, excerpt/total size bounds, and redaction."""
    if not _is_int(max_packet_bytes) or not (1 <= max_packet_bytes <= MAX_PACKET_JSON_BYTES):
        raise SchemaValidationError(f"max_packet_bytes must be between 1 and {MAX_PACKET_JSON_BYTES}")
    if not isinstance(packet, Mapping):
        raise SchemaValidationError("packet must be a mapping")
    _check_keys(packet, TOP_LEVEL_REQUIRED_KEYS, TOP_LEVEL_ALLOWED_KEYS, "packet")
    if not _is_int(packet["schema_version"]) or packet["schema_version"] != SCHEMA_VERSION:
        raise SchemaValidationError(f"schema_version must be {SCHEMA_VERSION}")

    status = _validate_status(packet["status"], "status")
    canonical: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "repository": _require_str(packet["repository"], "repository", max_bytes=201, pattern=_SAFE_REPO_RE),
        "event_name": _require_str(packet["event_name"], "event_name", max_bytes=64, pattern=_SAFE_ID_RE),
        "head_sha": _require_str(packet["head_sha"], "head_sha", max_bytes=64, pattern=_HEX_SHA_RE),
    }
    if packet.get("candidate_tree") is not None:
        canonical["candidate_tree"] = _require_str(packet["candidate_tree"], "candidate_tree", max_bytes=64, pattern=_HEX_SHA_RE)
    if packet.get("run_id") is not None:
        canonical["run_id"] = _require_str(packet["run_id"], "run_id", max_bytes=64, pattern=_SAFE_RUN_ID_RE)
    if packet.get("run_attempt") is not None:
        if not _is_int(packet["run_attempt"]) or packet["run_attempt"] < 1:
            raise SchemaValidationError("run_attempt must be an integer >= 1")
        canonical["run_attempt"] = int(packet["run_attempt"])
    if packet.get("untrusted_pr_metadata") is not None:
        raw_meta = packet["untrusted_pr_metadata"]
        if not isinstance(raw_meta, Mapping):
            raise SchemaValidationError("untrusted_pr_metadata must be a mapping")
        _check_keys(raw_meta, frozenset(), UNTRUSTED_METADATA_ALLOWED_KEYS, "untrusted_pr_metadata")
        clean_meta: dict[str, Any] = {}
        if "pr_number" in raw_meta:
            if not _is_int(raw_meta["pr_number"]) or raw_meta["pr_number"] < 1:
                raise SchemaValidationError("untrusted_pr_metadata.pr_number must be an integer >= 1")
            clean_meta["pr_number"] = int(raw_meta["pr_number"])
        for field, cap in sorted(UNTRUSTED_METADATA_BYTE_CAPS.items()):
            if field in raw_meta:
                val = _require_str(raw_meta[field], f"untrusted_pr_metadata.{field}", max_bytes=cap)
                _validate_single_line(val, f"untrusted_pr_metadata.{field}")
                if "<" in val or ">" in val:
                    raise SchemaValidationError(f"untrusted_pr_metadata.{field} contains unescaped HTML delimiters")
                clean_meta[field] = val
        if clean_meta:
            canonical["untrusted_pr_metadata"] = clean_meta

    clean_checks, check_map = _validate_checks(packet["checks"])
    clean_findings = _validate_findings(packet["findings"], check_map)
    clean_excerpts = _validate_excerpts(packet["excerpts"], check_map)
    statuses = set(check_map.values())
    if status == "PASS" and (statuses != {"PASS"} or clean_findings or clean_excerpts):
        raise SchemaValidationError("PASS packet must contain only PASS checks and zero findings/excerpts")
    if status == "FAIL" and ("FAIL" not in statuses or (not clean_findings and not clean_excerpts)):
        raise SchemaValidationError("FAIL packet requires a FAIL check and at least one finding or excerpt")
    if status in ("INCOMPLETE", "VOID") and status not in statuses:
        raise SchemaValidationError(f"{status} packet requires at least one {status} check")

    canonical["checks"], canonical["findings"], canonical["excerpts"] = clean_checks, clean_findings, clean_excerpts
    serialized = _canonical_json(canonical)
    if len(serialized.encode("utf-8")) > max_packet_bytes:
        raise PacketSizeError(f"packet JSON ({len(serialized.encode('utf-8'))} bytes) exceeds limit ({max_packet_bytes} bytes)")
    assert_redaction_clean(serialized, private_markers=private_markers)
    return canonical


def build_packet(
    *,
    status: str,
    repository: str,
    event_name: str,
    head_sha: str,
    checks: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]] = (),
    raw_excerpts: Sequence[Mapping[str, Any]] = (),
    pr_metadata: Mapping[str, Any] | None = None,
    candidate_tree: str | None = None,
    run_id: str | None = None,
    run_attempt: int | None = None,
    private_markers: Sequence[str] = (),
    max_packet_bytes: int = MAX_PACKET_JSON_BYTES,
    max_excerpt_lines: int = MAX_EXCERPT_LINES,
    max_excerpt_bytes: int = MAX_EXCERPT_BYTES,
) -> dict[str, Any]:
    """Build, prune, fence, redact, and validate a canonical diagnostic summary packet."""
    if pr_metadata is not None:
        if not isinstance(pr_metadata, Mapping):
            raise SchemaValidationError("pr_metadata must be a mapping")
        for val in pr_metadata.values():
            if isinstance(val, str):
                assert_redaction_clean(val, private_markers=private_markers)
    clean_meta = sanitize_untrusted_metadata(pr_metadata)

    if not _is_seq(findings):
        raise SchemaValidationError("findings must be a sequence")
    clean_findings: list[dict[str, str]] = []
    for idx, item in enumerate(findings):
        if not isinstance(item, Mapping):
            raise SchemaValidationError(f"findings[{idx}] must be a mapping")
        _check_keys(item, FINDING_REQUIRED_KEYS, FINDING_REQUIRED_KEYS, f"findings[{idx}]")
        for k in FINDING_REQUIRED_KEYS:
            if not isinstance(item[k], str):
                raise SchemaValidationError(f"findings[{idx}].{k} must be a string")
            assert_redaction_clean(item[k], private_markers=private_markers)
        clean_findings.append(
            {
                "rule_id": item["rule_id"].strip(),
                "status": item["status"],
                "step": item["step"].strip(),
                "target": _INLINE_WS_RE.sub(" ", _strip_ansi_and_control(item["target"])).strip(),
                "expected": _INLINE_WS_RE.sub(" ", _strip_ansi_and_control(item["expected"])).strip(),
                "observed": _INLINE_WS_RE.sub(" ", _strip_ansi_and_control(item["observed"])).strip(),
            }
        )

    if not _is_seq(raw_excerpts):
        raise SchemaValidationError("raw_excerpts must be a sequence")
    pruned_excerpts: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_excerpts):
        if not isinstance(item, Mapping):
            raise SchemaValidationError(f"raw_excerpts[{idx}] must be a mapping")
        _check_keys(item, frozenset({"step", "status", "content"}), RAW_EXCERPT_ALLOWED_KEYS, f"raw_excerpts[{idx}]")
        pruned = prune_excerpt(
            item["content"],
            max_lines=max_excerpt_lines,
            max_bytes=max_excerpt_bytes,
            private_markers=private_markers,
        )
        ex: dict[str, Any] = {"step": item["step"], "status": item["status"], **pruned}
        if item.get("rule_id") is not None:
            ex["rule_id"] = item["rule_id"]
        if item.get("exit_code") is not None:
            ex["exit_code"] = item["exit_code"]
        pruned_excerpts.append(ex)

    packet: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "repository": repository,
        "event_name": event_name,
        "head_sha": head_sha.lower() if isinstance(head_sha, str) else head_sha,
        "checks": list(checks) if _is_seq(checks) else checks,
        "findings": clean_findings,
        "excerpts": pruned_excerpts,
    }
    if candidate_tree is not None:
        packet["candidate_tree"] = candidate_tree.lower() if isinstance(candidate_tree, str) else candidate_tree
    if run_id is not None:
        packet["run_id"] = run_id
    if run_attempt is not None:
        packet["run_attempt"] = run_attempt
    if clean_meta:
        packet["untrusted_pr_metadata"] = clean_meta
    return validate_packet(packet, max_packet_bytes=max_packet_bytes, private_markers=private_markers)


def _make_code_fence(text: str, *, min_ticks: int = 4) -> str:
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)), default=0)
    return "`" * max(min_ticks, longest + 1)


def _escape_md_cell(text: str) -> str:
    escaped = html.escape(text, quote=False)
    for ch in ("\\", "|", "`", "*", "_", "[", "]", "~"):
        escaped = escaped.replace(ch, f"\\{ch}")
    return escaped


def render_json(
    packet: Mapping[str, Any],
    *,
    max_packet_bytes: int = MAX_PACKET_JSON_BYTES,
    private_markers: Sequence[str] = (),
) -> str:
    """Validate and render canonical deterministic JSON."""
    return _canonical_json(validate_packet(packet, max_packet_bytes=max_packet_bytes, private_markers=private_markers))


def render_markdown(
    packet: Mapping[str, Any],
    *,
    max_packet_bytes: int = MAX_PACKET_JSON_BYTES,
    max_markdown_bytes: int = MAX_SUMMARY_MARKDOWN_BYTES,
    private_markers: Sequence[str] = (),
) -> str:
    """Validate and render a deterministic GitHub Step Summary Markdown document."""
    if not _is_int(max_markdown_bytes) or not (1 <= max_markdown_bytes <= MAX_SUMMARY_MARKDOWN_BYTES):
        raise SchemaValidationError(f"max_markdown_bytes must be between 1 and {MAX_SUMMARY_MARKDOWN_BYTES}")
    canonical = validate_packet(packet, max_packet_bytes=max_packet_bytes, private_markers=private_markers)

    lines = [
        f"# Bouncer Judge Diagnostic Summary: {canonical['status']}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | `{canonical['status']}` |",
        f"| Repository | `{canonical['repository']}` |",
        f"| Event | `{canonical['event_name']}` |",
        f"| Head SHA | `{canonical['head_sha']}` |",
    ]
    for label, key in (("Candidate Tree", "candidate_tree"), ("Run ID", "run_id"), ("Run Attempt", "run_attempt")):
        if key in canonical:
            lines.append(f"| {label} | `{canonical[key]}` |")

    if meta := canonical.get("untrusted_pr_metadata"):
        meta_body = "\n".join(f"{k}: {meta[k]}" for k in sorted(meta))
        fence = _make_code_fence(meta_body)
        lines.extend([
            "", "## Untrusted PR Metadata", "",
            "> Untrusted pull request metadata is fenced below and is never authoritative.", "",
            f"{fence}text", meta_body, fence,
        ])

    lines.extend(["", "## Checks", "", "| Check | Status |", "| --- | --- |"])
    lines.extend(f"| `{c['name']}` | `{c['status']}` |" for c in canonical["checks"])

    if canonical["findings"]:
        lines.extend([
            "", "## Tripped Rules", "",
            "| Rule ID | Status | Step | Target | Expected | Observed |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for f in canonical["findings"]:
            cols = (
                f"`{f['rule_id']}`", f"`{f['status']}`", f"`{f['step']}`",
                _escape_md_cell(f["target"]), _escape_md_cell(f["expected"]), _escape_md_cell(f["observed"]),
            )
            lines.append("| " + " | ".join(cols) + " |")

    if canonical["excerpts"]:
        lines.extend(["", "## Failing Excerpts"])
        for ex in canonical["excerpts"]:
            details = [f"lines: {ex['line_count']}/{ex['original_lines']}", f"bytes: {ex['byte_count']}/{ex['original_bytes']}"]
            if ex.get("rule_id"):
                details.insert(0, f"rule: `{ex['rule_id']}`")
            if "exit_code" in ex:
                details.append(f"exit: `{ex['exit_code']}`")
            if ex["truncated"]:
                details.append("truncated: `true`")
            fence = _make_code_fence(ex["content"])
            lines.extend(["", f"### `{ex['step']}` ({ex['status']})", "", ", ".join(details), "", f"{fence}text", ex["content"], fence])

    markdown = "\n".join(lines) + "\n"
    if len(markdown.encode("utf-8")) > max_markdown_bytes:
        raise PacketSizeError(f"rendered Markdown ({len(markdown.encode('utf-8'))} bytes) exceeds limit ({max_markdown_bytes} bytes)")
    assert_redaction_clean(markdown, private_markers=private_markers)
    return markdown


def packet_digest(packet: Mapping[str, Any], *, private_markers: Sequence[str] = ()) -> str:
    """Return deterministic SHA-256 hex digest of the canonical packet JSON."""
    return hashlib.sha256(render_json(packet, private_markers=private_markers).encode("utf-8")).hexdigest()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="Path to input diagnostic packet JSON")
    parser.add_argument("--json-out", help="Write validated canonical JSON to this path")
    parser.add_argument("--markdown-out", help="Write deterministic Step Summary Markdown to this path")
    args = parser.parse_args(argv)
    try:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        canonical_json = render_json(raw)
        markdown = render_markdown(raw)
        if args.json_out:
            Path(args.json_out).write_text(canonical_json + "\n", encoding="utf-8")
        if args.markdown_out:
            Path(args.markdown_out).write_text(markdown, encoding="utf-8")
        if not args.json_out and not args.markdown_out:
            sys.stdout.write(markdown)
        return 0
    except DiagnosticSummaryError as exc:
        print(f"judge: FAIL  {exc}", file=sys.stderr)
        return exc.exit_code
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"judge: FAIL  could not read diagnostic packet: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
