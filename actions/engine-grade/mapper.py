#!/usr/bin/env python3
"""Slice #55: Map candidate Rust tests to claimed requirement IDs with cargo-nextest results.

Statically extracts Rust test claims from `crates/**/*.rs` and `tests/**/*.rs`, rejects unknown or
malformed claims and symlinks, and joins claims with `cargo nextest run --message-format
libtest-json[-plus]` results so automatic requirements earn credit only when every claiming test
actually ran and passed.

Claim convention (placed directly above a Rust test function with no blank line separation):
    // requirement: REQ-AUTO-001
    #[test]
    fn checks_policy() { ... }
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

try:
    from .assertions import (
        AssertionCheckResult,
        AssertionStrengthError,
        _file_has_non_std_result_or_glob_import,
        _signature_uses_non_std_qualified_result,
        check_test_body,
        find_ctor_aliases,
        find_shadowed_assertion_macros,
        find_shadowed_result_types,
    )
    from .register import (
        DEFAULT_REGISTER_PATH,
        REQ_ID_RE,
        RegisterError,
        RequirementsRegister,
        _read_regular_file_no_symlinks,
        load_register,
    )
except ImportError:
    from assertions import (  # type: ignore[no-redef]
        AssertionCheckResult,
        AssertionStrengthError,
        _file_has_non_std_result_or_glob_import,
        _signature_uses_non_std_qualified_result,
        check_test_body,
        find_ctor_aliases,
        find_shadowed_assertion_macros,
        find_shadowed_result_types,
    )
    from register import (  # type: ignore[no-redef]
        DEFAULT_REGISTER_PATH,
        REQ_ID_RE,
        RegisterError,
        RequirementsRegister,
        _read_regular_file_no_symlinks,
        load_register,
    )

SCHEMA_VERSION = 1
DEFAULT_SCAN_DIRS = ("crates", "tests")
MAX_RUST_FILE_BYTES = 4 * 1024 * 1024
MAX_CARGO_TOML_BYTES = 1 * 1024 * 1024
MAX_NEXTEST_BYTES = 64 * 1024 * 1024

CLAIM_DIRECTIVE_RE = re.compile(r"^/{2,3}[ \t]*requirement[ \t]*:(.*)$")
INNER_CLAIM_RE = re.compile(r"^//![ \t]*requirement[ \t]*:")
IDENT_RE = re.compile(r"^(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
ALLOWED_NEXTEST_TEST_EVENTS = frozenset({"started", "ok", "failed", "ignored", "skipped", "timeout"})
ALLOWED_NEXTEST_TYPES = frozenset({"suite", "test", "bench", "report"})


class MapperError(ValueError):
    """Raised fail-closed when claims, Rust sources, Cargo metadata, or nextest JSON are invalid."""


@dataclass(frozen=True)
class TestClaim:
    file_path: str
    line: int
    fn_name: str
    test_path: str
    package_name: str
    target_kind: str
    candidate_nextest_ids: tuple[str, ...]
    requirement_ids: tuple[str, ...]
    ignored_in_source: bool = False
    assertion_check: AssertionCheckResult | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "assertion_check": self.assertion_check.to_dict() if self.assertion_check is not None else None,
            "candidate_nextest_ids": list(self.candidate_nextest_ids),
            "file_path": self.file_path,
            "fn_name": self.fn_name,
            "ignored_in_source": self.ignored_in_source,
            "line": self.line,
            "package_name": self.package_name,
            "requirement_ids": list(self.requirement_ids),
            "target_kind": self.target_kind,
            "test_path": self.test_path,
        }


@dataclass(frozen=True)
class NextestRun:
    outcomes: Mapping[str, str]
    events_by_test: Mapping[str, tuple[str, ...]]
    total_events: int


@dataclass(frozen=True)
class NextestListCase:
    nextest_id: str
    ignored: bool
    filter_status: str
    mismatch_reason: str | None
    suite_status: str


@dataclass(frozen=True)
class NextestList:
    cases: Mapping[str, NextestListCase]


@dataclass(frozen=True)
class ClaimExecution:
    claim: TestClaim
    matched_nextest_ids: tuple[str, ...]
    status: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        out = self.claim.to_dict()
        out.pop("requirement_ids", None)
        out.pop("target_kind", None)
        out.update({"detail": self.detail, "matched_nextest_ids": list(self.matched_nextest_ids), "status": self.status})
        return out


@dataclass(frozen=True)
class RequirementGrade:
    requirement_id: str
    title: str
    kind: str
    milestone: str
    status: str
    credited: bool
    claiming_tests: tuple[ClaimExecution, ...]
    reviewer: str | None = None
    ignored_automated_claims: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "claiming_tests": [ct.to_dict() for ct in self.claiming_tests],
            "credited": self.credited,
            "kind": self.kind,
            "milestone": self.milestone,
            "requirement_id": self.requirement_id,
            "status": self.status,
            "title": self.title,
        }
        if self.reviewer is not None:
            out["reviewer"] = self.reviewer
        if self.ignored_automated_claims:
            out["ignored_automated_claims"] = list(self.ignored_automated_claims)
        return out


@dataclass(frozen=True)
class MappingResult:
    schema_version: int
    register_version: str
    register_sha256: str
    grades: tuple[RequirementGrade, ...]
    by_id: Mapping[str, RequirementGrade]
    claims: tuple[TestClaim, ...]
    unrelated_executed_tests: tuple[str, ...]

    def passed_automatic_ids(self) -> tuple[str, ...]:
        return tuple(g.requirement_id for g in self.grades if g.kind == "automatic" and g.credited)

    def counts(self) -> dict[str, int]:
        counts = {"passed": 0, "failed": 0, "skipped": 0, "no_test": 0, "human_signoff": 0, "deferred": 0}
        for g in self.grades:
            counts[g.status] = counts.get(g.status, 0) + 1
        counts["automatic_total"] = sum(1 for g in self.grades if g.kind == "automatic")
        counts["total"] = len(self.grades)
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "claims": [c.to_dict() for c in self.claims],
            "counts": self.counts(),
            "grades": [g.to_dict() for g in self.grades],
            "passed_automatic_ids": list(self.passed_automatic_ids()),
            "register_sha256": self.register_sha256,
            "register_version": self.register_version,
            "schema_version": self.schema_version,
            "unrelated_executed_tests": list(self.unrelated_executed_tests),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2) + "\n"


def _read_no_symlinks(path: str | Path, *, root_dir: str | Path | None, label: str, max_bytes: int) -> bytes:
    try:
        return _read_regular_file_no_symlinks(path, root_dir=root_dir, label=label, max_bytes=max_bytes)
    except RegisterError as exc:
        raise MapperError(str(exc)) from exc


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise MapperError(f"duplicate JSON key in nextest input: {key!r}")
        obj[key] = value
    return obj


def _reject_json_const(token: str) -> Any:
    raise MapperError(f"non-standard JSON constant not allowed in nextest input: {token!r}")


# --- Rust lexer & item-level claim parser ---

@dataclass(frozen=True)
class _Tok:
    kind: str  # IDENT, PUNCT, STRING, ATTR_START, INNER_ATTR_START, LINE_COMMENT, BLANK
    text: str
    line: int
    start: int = 0
    end: int = 0


def _tokenize_rust(source: str, rel_path: str) -> list[_Tok]:
    """Lex Rust source across strings, raw strings, char/lifetimes, nested block comments, and attrs."""
    tokens: list[_Tok] = []
    n, i, line, nl_gap = len(source), 0, 1, 0

    def mark_blank() -> None:
        nonlocal nl_gap
        if nl_gap >= 2 and tokens and tokens[-1].kind != "BLANK":
            tokens.append(_Tok("BLANK", "", line, i, i))
        nl_gap = 0

    while i < n:
        ch = source[i]
        if ch == "\n":
            line, nl_gap, i = line + 1, nl_gap + 1, i + 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if source[i : i + 2] == "//":
            mark_blank()
            end = source.find("\n", i)
            end = n if end == -1 else end
            tokens.append(_Tok("LINE_COMMENT", source[i:end], line, i, end))
            i = end
            continue
        if source[i : i + 2] == "/*":
            depth, start_line, i = 1, line, i + 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line, i = line + 1, i + 1
                elif source[i : i + 2] == "/*":
                    depth, i = depth + 1, i + 2
                elif source[i : i + 2] == "*/":
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth != 0:
                raise MapperError(f"{rel_path}:{start_line}: unclosed block comment")
            continue

        mark_blank()
        rp = i + 2 if (ch in ("b", "c") and source[i + 1 : i + 2] == "r") else (i + 1 if ch == "r" else i)
        if rp > i:
            j = rp
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                start_line, closing = line, '"' + ("#" * (j - rp))
                pos = source.find(closing, j + 1)
                if pos == -1:
                    raise MapperError(f"{rel_path}:{start_line}: unclosed raw string literal")
                end = pos + len(closing)
                line += source.count("\n", j + 1, end)
                tokens.append(_Tok("STRING", source[i:end], start_line, i, end))
                i = end
                continue
        sq = i if ch == '"' else (i + 1 if ch in ("b", "c") and source[i + 1 : i + 2] == '"' else -1)
        if sq != -1:
            start_line, j = line, sq + 1
            while j < n:
                if source[j] == "\\":
                    line += int(source[j + 1 : j + 2] == "\n")
                    j += 2
                elif source[j] == "\n":
                    line, j = line + 1, j + 1
                elif source[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            else:
                raise MapperError(f"{rel_path}:{start_line}: unclosed string literal")
            tokens.append(_Tok("STRING", source[i:j], start_line, i, j))
            i = j
            continue
        cq = i if ch == "'" else (i + 1 if ch == "b" and source[i + 1 : i + 2] == "'" else -1)
        if cq != -1:
            start_line, j = line, cq + 1
            if j < n and source[j] == "\\":
                j += 2
                while j < n and source[j] not in ("'", "\n"):
                    j += 1
                if j >= n or source[j] != "'":
                    raise MapperError(f"{rel_path}:{start_line}: unclosed char literal")
                end = j + 1
                tokens.append(_Tok("STRING", source[cq:end], start_line, i, end))
                i = end
                continue
            if j + 1 < n and source[j] not in ("'", "\n") and source[j + 1] == "'":
                end = j + 2
                tokens.append(_Tok("STRING", source[cq:end], start_line, i, end))
                i = end
                continue
            m = IDENT_RE.match(source[j:]) if j < n else None
            end = j + m.end() if m else j
            tokens.append(_Tok("PUNCT", source[cq:end], start_line, i, end))
            i = end
            continue
        if source[i : i + 3] == "#![":
            tokens.append(_Tok("INNER_ATTR_START", "#![", line, i, i + 3))
            i += 3
            continue
        if source[i : i + 2] == "#[":
            tokens.append(_Tok("ATTR_START", "#[", line, i, i + 2))
            i += 2
            continue
        if ch.isalpha() or ch == "_":
            m = IDENT_RE.match(source[i:])
            if m:
                tokens.append(_Tok("IDENT", m.group(0), line, i, i + m.end()))
                i += m.end()
                continue
        tokens.append(_Tok("PUNCT", ch, line, i, i + 1))
        i += 1
    return tokens


def _parse_claim_comment(text: str, rel_path: str, line: int) -> list[str] | None:
    if INNER_CLAIM_RE.match(text):
        raise MapperError(f"{rel_path}:{line}: inner doc comment '//! requirement:' is not allowed")
    m = CLAIM_DIRECTIVE_RE.match(text)
    if not m:
        return None
    raw_ids = m.group(1).strip()
    if not raw_ids:
        raise MapperError(f"{rel_path}:{line}: empty requirement claim directive")
    ids: list[str] = []
    for part in raw_ids.split(","):
        req_id = part.strip()
        if not req_id or not REQ_ID_RE.fullmatch(req_id) or ".." in req_id:
            raise MapperError(f"{rel_path}:{line}: malformed requirement ID in claim directive: {req_id!r}")
        ids.append(req_id)
    return ids


def _strip_raw_ident(text: str) -> str:
    return text[2:] if text.startswith("r#") else text


def _parse_attr_head(body: Sequence[_Tok]) -> tuple[str, int]:
    k = 0
    if (
        k + 1 < len(body)
        and body[k].kind == "PUNCT"
        and body[k].text == ":"
        and body[k + 1].kind == "PUNCT"
        and body[k + 1].text == ":"
    ):
        k += 2
    parts: list[str] = []
    while k < len(body) and body[k].kind == "IDENT":
        parts.append(body[k].text)
        k += 1
        if (
            k + 1 < len(body)
            and body[k].kind == "PUNCT"
            and body[k].text == ":"
            and body[k + 1].kind == "PUNCT"
            and body[k + 1].text == ":"
        ):
            parts.append("::")
            k += 2
        else:
            break
    return "".join(parts), k


def _read_attr(tokens: Sequence[_Tok], idx: int, rel_path: str) -> tuple[str, tuple[_Tok, ...], int]:
    start_line, idx, depth, body = tokens[idx].line, idx + 1, 1, []
    while idx < len(tokens) and depth > 0:
        tok = tokens[idx]
        if tok.kind == "PUNCT" and tok.text == "[":
            depth += 1
        elif tok.kind == "PUNCT" and tok.text == "]":
            depth -= 1
            if depth == 0:
                idx += 1
                break
        if tok.kind not in ("LINE_COMMENT", "BLANK"):
            body.append(tok)
        idx += 1
    if depth != 0:
        raise MapperError(f"{rel_path}:{start_line}: unclosed attribute")
    attr_path, _ = _parse_attr_head(body)
    return attr_path, tuple(body), idx


def _normalize_attr_path(attr_path: str) -> str:
    if not attr_path:
        return ""
    return "::".join(_strip_raw_ident(seg) for seg in attr_path.split("::"))


def _split_top_level_commas(tokens: Sequence[_Tok]) -> list[list[_Tok]]:
    groups: list[list[_Tok]] = []
    cur: list[_Tok] = []
    depth = 0
    for tok in tokens:
        if tok.kind == "PUNCT":
            if tok.text in ("(", "[", "{"):
                depth += 1
            elif tok.text in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif tok.text == "," and depth == 0:
                groups.append(cur)
                cur = []
                continue
        cur.append(tok)
    if cur:
        groups.append(cur)
    return groups


def _attr_contains_path(body: Sequence[_Tok]) -> bool:
    attr_path, k = _parse_attr_head(body)
    norm = _normalize_attr_path(attr_path)
    if norm == "path":
        return True
    if norm == "cfg_attr" or norm.endswith("::cfg_attr"):
        if k < len(body) and body[k].kind == "PUNCT" and body[k].text in ("(", "[", "{"):
            open_ch = body[k].text
            close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
            depth, j = 1, k + 1
            while j < len(body) and depth > 0:
                if body[j].kind == "PUNCT":
                    if body[j].text == open_ch:
                        depth += 1
                    elif body[j].text == close_ch:
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            for sub_attr in _split_top_level_commas(body[k + 1 : j])[1:]:
                if sub_attr and _attr_contains_path(sub_attr):
                    return True
    return False


def _is_exact_cfg_test(body: Sequence[_Tok]) -> bool:
    return (
        len(body) == 4
        and body[0].kind == "IDENT"
        and body[0].text == "cfg"
        and body[1].kind == "PUNCT"
        and body[1].text == "("
        and body[2].kind == "IDENT"
        and body[2].text == "test"
        and body[3].kind == "PUNCT"
        and body[3].text == ")"
    )


def _is_forbidden_cfg_attr(attr_path: str, body: Sequence[_Tok]) -> bool:
    norm = _normalize_attr_path(attr_path)
    if norm in ("cfg", "cfg_attr") or norm.endswith("::cfg") or norm.endswith("::cfg_attr"):
        return not _is_exact_cfg_test(body)
    return False


def _format_attr(is_inner: bool, body: Sequence[_Tok]) -> str:
    prefix = "#![" if is_inner else "#["
    return f"{prefix}{''.join(t.text for t in body)}]"


def _find_forbidden_package_constructs(tokens: Sequence[_Tok], rel_path: str) -> list[tuple[int, str]]:
    """Find #[path]/#![path] (including inside cfg_attr) and include!(...) in tokenized Rust code."""
    violations: list[tuple[int, str]] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind in ("ATTR_START", "INNER_ATTR_START"):
            _, body, _ = _read_attr(tokens, i, rel_path)
            if _attr_contains_path(body):
                prefix = "#![" if tok.kind == "INNER_ATTR_START" else "#["
                violations.append((tok.line, f"forbidden {prefix}path] attribute"))
        elif tok.kind == "IDENT" and _strip_raw_ident(tok.text) == "include":
            j = i + 1
            while j < n and tokens[j].kind in ("LINE_COMMENT", "BLANK"):
                j += 1
            if j < n and tokens[j].kind == "PUNCT" and tokens[j].text == "!":
                k = j + 1
                while k < n and tokens[k].kind in ("LINE_COMMENT", "BLANK"):
                    k += 1
                if k < n and tokens[k].kind == "PUNCT" and tokens[k].text in ("(", "[", "{"):
                    violations.append((tok.line, "forbidden include!(...) macro invocation"))
    return violations


def _skip_trivia_no_claims(tokens: Sequence[_Tok], idx: int, rel_path: str) -> int:
    while idx < len(tokens) and tokens[idx].kind in ("LINE_COMMENT", "BLANK"):
        if tokens[idx].kind == "LINE_COMMENT" and _parse_claim_comment(tokens[idx].text, rel_path, tokens[idx].line) is not None:
            raise MapperError(f"{rel_path}:{tokens[idx].line}: requirement claim is not allowed inside an item header")
        idx += 1
    return idx


def _skip_delimited(tokens: Sequence[_Tok], idx: int, open_ch: str, close_ch: str, rel_path: str) -> int:
    start_line, depth, idx = tokens[idx].line, 1, idx + 1
    while idx < len(tokens) and depth > 0:
        if tokens[idx].kind == "PUNCT":
            depth += 1 if tokens[idx].text == open_ch else (-1 if tokens[idx].text == close_ch else 0)
        idx += 1
    if depth != 0:
        raise MapperError(f"{rel_path}:{start_line}: unclosed '{open_ch}' block")
    return idx


def _skip_item(tokens: Sequence[_Tok], idx: int, rel_path: str, *, semi_only: bool, require_end: bool) -> int:
    paren = bracket = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.kind == "PUNCT":
            if tok.text == "(":
                paren += 1
            elif tok.text == ")":
                paren = max(0, paren - 1)
            elif tok.text == "[":
                bracket += 1
            elif tok.text == "]":
                bracket = max(0, bracket - 1)
            elif tok.text == "{" and paren == 0 and bracket == 0:
                idx = _skip_delimited(tokens, idx, "{", "}", rel_path)
                if not semi_only:
                    if not require_end and idx < len(tokens) and tokens[idx].kind == "PUNCT" and tokens[idx].text == ";":
                        idx += 1
                    return idx
                continue
            elif tok.text == ";" and paren == 0 and bracket == 0:
                return idx + 1
        idx += 1
    if require_end:
        raise MapperError(f"{rel_path}: unexpected EOF while parsing function item")
    return idx


def _locate_fn_body(tokens: Sequence[_Tok], idx: int, rel_path: str) -> tuple[int, int, int]:
    """Locate `(open_brace_idx, close_brace_idx, next_idx)` for a `fn` item."""
    paren = bracket = angle = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.kind in ("ATTR_START", "INNER_ATTR_START"):
            _, _, idx = _read_attr(tokens, idx, rel_path)
            continue
        if tok.kind == "PUNCT":
            if tok.text == "(":
                paren += 1
            elif tok.text == ")":
                paren = max(0, paren - 1)
            elif tok.text == "[":
                bracket += 1
            elif tok.text == "]":
                bracket = max(0, bracket - 1)
            elif tok.text == "<" and paren == 0 and bracket == 0:
                angle += 1
            elif tok.text == ">" and paren == 0 and bracket == 0:
                if not (idx > 0 and tokens[idx - 1].kind == "PUNCT" and tokens[idx - 1].text == "-" and tokens[idx - 1].end == tok.start):
                    angle = max(0, angle - 1)
            elif tok.text == "{":
                end_after = _skip_delimited(tokens, idx, "{", "}", rel_path)
                if paren == 0 and bracket == 0 and angle == 0:
                    # Skip type-position macro arguments `Macro! { ... }` (preceded by `IDENT !`),
                    # while keeping never-return bodies `fn f() -> ! { ... }` (preceded by `-> !`).
                    p1 = idx - 1
                    while p1 >= 0 and tokens[p1].kind in ("LINE_COMMENT", "BLANK"):
                        p1 -= 1
                    if p1 >= 0 and tokens[p1].kind == "PUNCT" and tokens[p1].text == "!":
                        p2 = p1 - 1
                        while p2 >= 0 and tokens[p2].kind in ("LINE_COMMENT", "BLANK"):
                            p2 -= 1
                        if p2 >= 0 and tokens[p2].kind == "IDENT":
                            idx = end_after
                            continue
                    return idx, end_after - 1, end_after
                idx = end_after
                continue
            elif tok.text == ";" and paren == 0 and bracket == 0 and angle == 0:
                return -1, -1, idx + 1
        idx += 1
    raise MapperError(f"{rel_path}: unexpected EOF while parsing function item")


@dataclass(frozen=True)
class _ParsedRustFile:
    claims: list[TestClaim]
    claim_recheck_args: list[tuple[str, str, tuple[str, ...], int, tuple[tuple[int, str], ...], dict[str, str], bool] | None]
    fn_sites: list[tuple[tuple[str, ...], str, int, str]]
    forbidden_constructs: list[tuple[int, str]]
    gated_mod_prefixes: list[tuple[tuple[str, ...], int, str]]
    workspace_shadowed_macros: list[tuple[int, str]]
    pkg_shadowed_macros: list[tuple[int, str]]
    has_shadowed_result: bool = False


def _parse_rust_claims_in_source(
    source: str, *, rel_path: str, package_name: str, target_kind: str, binary_names: tuple[str, ...], file_mod_parts: tuple[str, ...]
) -> _ParsedRustFile:
    tokens = _tokenize_rust(source, rel_path)
    claims: list[TestClaim] = []
    claim_recheck_args: list[tuple[str, str, tuple[str, ...], int, tuple[tuple[int, str], ...], dict[str, str], bool] | None] = []
    fn_sites: list[tuple[tuple[str, ...], str, int, str]] = []
    forbidden_constructs = _find_forbidden_package_constructs(tokens, rel_path)
    gated_mod_prefixes: list[tuple[tuple[str, ...], int, str]] = []
    try:
        file_shadowed_macros = find_shadowed_assertion_macros(source, rel_path)
        file_ctor_aliases = find_ctor_aliases(source, rel_path)
        file_shadowed_results = find_shadowed_result_types(source, rel_path)
        file_imports_non_std_result = _file_has_non_std_result_or_glob_import(source, rel_path)
    except AssertionStrengthError as exc:
        raise MapperError(str(exc)) from exc
    workspace_shadowed_macros = [
        (ln, desc)
        for ln, desc in file_shadowed_macros
        if desc.startswith(("macro_rules!", "#[proc_macro]", "pub use"))
    ]
    pkg_shadowed_macros = [
        (ln, desc)
        for ln, desc in file_shadowed_macros
        if desc.startswith(("mod ", "extern crate", "#[macro_use]", "pub use", "macro_rules!", "#[proc_macro]"))
    ]

    def parse_scope(
        idx: int,
        mod_stack: tuple[str, ...],
        expect_brace_end: bool,
        inherited_forbidden_cfgs: tuple[tuple[int, str], ...] = (),
    ) -> int:
        pending_claims: list[tuple[int, str]] = []
        pending_attrs: list[tuple[int, str, tuple[_Tok, ...]]] = []
        scope_inner_forbidden_cfgs: list[tuple[int, str]] = []
        scope_out_of_line_mods: list[tuple[tuple[str, ...], list[tuple[int, str]]]] = []
        scope_claims_start = len(claims)

        def reject_pending(reason: str) -> None:
            if pending_claims:
                raise MapperError(f"{rel_path}:{pending_claims[0][0]}: requirement claim {pending_claims[0][1]!r} {reason}")

        def finalize_scope() -> None:
            if scope_inner_forbidden_cfgs:
                if len(claims) > scope_claims_start:
                    first_claim = claims[scope_claims_start]
                    cfg_line, cfg_desc = scope_inner_forbidden_cfgs[0]
                    raise MapperError(
                        f"{rel_path}:{first_claim.line}: claiming test {first_claim.fn_name!r} must not be gated by "
                        f"inner conditional attribute {cfg_desc} (line {cfg_line}); only exact #[cfg(test)] / #![cfg(test)] is allowed"
                    )
                cfg_line, cfg_desc = scope_inner_forbidden_cfgs[0]
                gated_mod_prefixes.append(((*file_mod_parts, *(_strip_raw_ident(m) for m in mod_stack)), cfg_line, cfg_desc))
            for decl_mod_parts, decl_cfgs in scope_out_of_line_mods:
                combined_cfgs = decl_cfgs + scope_inner_forbidden_cfgs
                if combined_cfgs:
                    cfg_line, cfg_desc = combined_cfgs[0]
                    gated_mod_prefixes.append((decl_mod_parts, cfg_line, cfg_desc))

        while idx < len(tokens):
            tok = tokens[idx]
            if tok.kind == "BLANK":
                reject_pending("is detached from any #[test] function by a blank line")
                idx += 1
            elif tok.kind == "LINE_COMMENT":
                parsed_ids = _parse_claim_comment(tok.text, rel_path, tok.line)
                if parsed_ids is not None:
                    pending_claims.extend((tok.line, rid) for rid in parsed_ids)
                idx += 1
            elif tok.kind == "ATTR_START":
                attr_line = tok.line
                attr_path, attr_body, idx = _read_attr(tokens, idx, rel_path)
                pending_attrs.append((attr_line, attr_path, attr_body))
            elif tok.kind == "INNER_ATTR_START":
                reject_pending("must not precede an inner attribute #![...]")
                pending_attrs.clear()
                attr_line = tok.line
                attr_path, attr_body, idx = _read_attr(tokens, idx, rel_path)
                if _is_forbidden_cfg_attr(attr_path, attr_body):
                    scope_inner_forbidden_cfgs.append((attr_line, _format_attr(True, attr_body)))
            elif tok.kind == "PUNCT" and tok.text == "}":
                reject_pending("is unattached at end of module block")
                if not expect_brace_end:
                    raise MapperError(f"{rel_path}:{tok.line}: unexpected '}}' at top level")
                finalize_scope()
                return idx + 1
            else:
                scan = idx
                if scan < len(tokens) and tokens[scan].kind == "IDENT" and tokens[scan].text == "pub":
                    scan = _skip_trivia_no_claims(tokens, scan + 1, rel_path)
                    if scan < len(tokens) and tokens[scan].kind == "PUNCT" and tokens[scan].text == "(":
                        scan = _skip_trivia_no_claims(tokens, _skip_delimited(tokens, scan, "(", ")", rel_path), rel_path)
                if scan < len(tokens) and tokens[scan].kind == "IDENT" and tokens[scan].text == "default":
                    scan = _skip_trivia_no_claims(tokens, scan + 1, rel_path)

                if scan < len(tokens) and tokens[scan].kind == "IDENT" and tokens[scan].text == "mod":
                    reject_pending("must be attached to a #[test] function, not a module")
                    mod_forbidden_cfgs = [
                        (aline, _format_attr(False, abody))
                        for aline, apath, abody in pending_attrs
                        if _is_forbidden_cfg_attr(apath, abody)
                    ]
                    pending_attrs.clear()
                    scan = _skip_trivia_no_claims(tokens, scan + 1, rel_path)
                    if scan >= len(tokens) or tokens[scan].kind != "IDENT":
                        raise MapperError(f"{rel_path}:{tok.line}: expected module identifier after 'mod'")
                    mod_name = tokens[scan].text
                    scan = _skip_trivia_no_claims(tokens, scan + 1, rel_path)
                    if scan < len(tokens) and tokens[scan].kind == "PUNCT" and tokens[scan].text == "{":
                        child_inherited = inherited_forbidden_cfgs + tuple(scope_inner_forbidden_cfgs) + tuple(mod_forbidden_cfgs)
                        idx = parse_scope(
                            scan + 1,
                            mod_stack + (mod_name,),
                            expect_brace_end=True,
                            inherited_forbidden_cfgs=child_inherited,
                        )
                    elif scan < len(tokens) and tokens[scan].kind == "PUNCT" and tokens[scan].text == ";":
                        decl_mod_parts = (*file_mod_parts, *(_strip_raw_ident(m) for m in mod_stack), _strip_raw_ident(mod_name))
                        scope_out_of_line_mods.append((decl_mod_parts, list(inherited_forbidden_cfgs) + mod_forbidden_cfgs))
                        idx = scan + 1
                    else:
                        raise MapperError(f"{rel_path}:{tok.line}: expected '{{' or ';' after 'mod {mod_name}'")
                    continue

                fn_scan = scan
                while fn_scan < len(tokens) and tokens[fn_scan].kind == "IDENT":
                    word = tokens[fn_scan].text
                    if word in ("const", "async", "unsafe"):
                        fn_scan = _skip_trivia_no_claims(tokens, fn_scan + 1, rel_path)
                    elif word == "extern":
                        fn_scan = _skip_trivia_no_claims(tokens, fn_scan + 1, rel_path)
                        if fn_scan < len(tokens) and tokens[fn_scan].kind == "STRING":
                            fn_scan = _skip_trivia_no_claims(tokens, fn_scan + 1, rel_path)
                    else:
                        break

                if fn_scan < len(tokens) and tokens[fn_scan].kind == "IDENT" and tokens[fn_scan].text == "fn":
                    fn_line = tokens[fn_scan].line
                    name_idx = _skip_trivia_no_claims(tokens, fn_scan + 1, rel_path)
                    if name_idx >= len(tokens) or tokens[name_idx].kind != "IDENT":
                        raise MapperError(f"{rel_path}:{fn_line}: expected function identifier after 'fn'")
                    fn_name = tokens[name_idx].text
                    test_path = "::".join((*file_mod_parts, *mod_stack, fn_name))
                    cand_ids = tuple(f"{package_name}::{b}${test_path}" for b in binary_names)
                    if cand_ids:
                        fn_sites.append((cand_ids, rel_path, fn_line, fn_name))
                    open_brace_idx, close_brace_idx, next_idx = _locate_fn_body(tokens, name_idx + 1, rel_path)
                    if pending_claims:
                        attr_paths = [apath for _, apath, _ in pending_attrs]
                        if not any(p == "test" or p.endswith("::test") for p in attr_paths):
                            reject_pending(f"is attached to non-test function {fn_name!r} (missing #[test])")
                        fn_forbidden_cfgs = [
                            (aline, _format_attr(False, abody))
                            for aline, apath, abody in pending_attrs
                            if _is_forbidden_cfg_attr(apath, abody)
                        ]
                        active_cfgs = list(inherited_forbidden_cfgs) + scope_inner_forbidden_cfgs + fn_forbidden_cfgs
                        if active_cfgs:
                            cfg_line, cfg_desc = active_cfgs[0]
                            raise MapperError(
                                f"{rel_path}:{fn_line}: claiming test {fn_name!r} must not be gated by "
                                f"conditional attribute {cfg_desc} (line {cfg_line}); only exact #[cfg(test)] / #![cfg(test)] is allowed"
                            )
                        if open_brace_idx == -1:
                            assertion_check = AssertionCheckResult(
                                passed=False,
                                status="malformed_body",
                                reason=f"{rel_path}:{fn_line}: claiming test {fn_name!r} has no body block",
                            )
                            recheck_arg = None
                        else:
                            sig_source = source[tokens[name_idx].end : tokens[open_brace_idx].start]
                            body_source = source[tokens[open_brace_idx].end : tokens[close_brace_idx].start]
                            attr_texts = tuple(_format_attr(False, abody) for _, _, abody in pending_attrs)
                            assertion_check = check_test_body(
                                body_source,
                                sig_source=sig_source,
                                attrs=attr_texts,
                                fn_name=fn_name,
                                rel_path=rel_path,
                                base_line=tokens[open_brace_idx].line,
                                file_shadowed_macros=file_shadowed_macros,
                                file_ctor_aliases=file_ctor_aliases,
                                file_shadowed_result=bool(file_shadowed_results),
                            )
                            can_be_cross_file_shadowed = file_imports_non_std_result or _signature_uses_non_std_qualified_result(
                                sig_source, rel_path
                            )
                            recheck_arg = (
                                body_source,
                                sig_source,
                                attr_texts,
                                tokens[open_brace_idx].line,
                                file_shadowed_macros,
                                file_ctor_aliases,
                                can_be_cross_file_shadowed,
                            )
                        claims.append(
                            TestClaim(
                                file_path=rel_path,
                                line=fn_line,
                                fn_name=fn_name,
                                test_path=test_path,
                                package_name=package_name,
                                target_kind=target_kind,
                                candidate_nextest_ids=cand_ids,
                                requirement_ids=tuple(sorted({rid for _, rid in pending_claims})),
                                ignored_in_source=any(p == "ignore" or p.endswith("::ignore") for p in attr_paths),
                                assertion_check=assertion_check,
                            )
                        )
                        claim_recheck_args.append(recheck_arg)
                    pending_claims.clear()
                    pending_attrs.clear()
                    idx = next_idx
                    continue

                reject_pending(f"must be attached to a #[test] function, not {tok.text!r}")
                pending_attrs.clear()
                item_idx = scan if scan < len(tokens) else idx
                semi_only = tokens[item_idx].kind == "IDENT" and tokens[item_idx].text in ("use", "type", "const", "static")
                idx = _skip_item(tokens, item_idx, rel_path, semi_only=semi_only, require_end=False)

        reject_pending("is unattached at end of file")
        if expect_brace_end:
            raise MapperError(f"{rel_path}: unclosed 'mod' block before EOF")
        finalize_scope()
        return idx

    parse_scope(0, (), expect_brace_end=False)
    return _ParsedRustFile(
        claims=claims,
        claim_recheck_args=claim_recheck_args,
        fn_sites=fn_sites,
        forbidden_constructs=forbidden_constructs,
        gated_mod_prefixes=gated_mod_prefixes,
        workspace_shadowed_macros=workspace_shadowed_macros,
        pkg_shadowed_macros=pkg_shadowed_macros,
        has_shadowed_result=bool(file_shadowed_results),
    )


# --- Cargo target resolution ---

@dataclass(frozen=True)
class _CargoPackage:
    pkg_dir: Path
    name: str
    lib_name: str
    lib_path: str
    explicit_bins: Mapping[str, str]
    explicit_tests: Mapping[str, str]
    has_lib: bool
    has_main: bool
    main_bin_name: str


def _norm_rel_posix(raw: str, *, manifest: Path) -> str:
    if not raw or "\x00" in raw or raw.startswith("/"):
        raise MapperError(f"Cargo.toml target path must be relative: {raw!r} in {manifest}")
    parts = [p for p in Path(raw).parts if p not in ("", ".")]
    if not parts or ".." in parts:
        raise MapperError(f"Cargo.toml target path must not traverse directories: {raw!r} in {manifest}")
    return "/".join(parts)


def _load_cargo_package(pkg_dir: Path, root: Path, cache: dict[Path, _CargoPackage | None]) -> _CargoPackage | None:
    if pkg_dir in cache:
        return cache[pkg_dir]
    manifest = pkg_dir / "Cargo.toml"
    if manifest.is_symlink():
        raise MapperError(f"Cargo.toml is a symlink: {manifest}")
    if not manifest.exists():
        cache[pkg_dir] = None
        return None
    raw = _read_no_symlinks(manifest, root_dir=root, label="Cargo.toml", max_bytes=MAX_CARGO_TOML_BYTES)
    try:
        data = tomllib.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise MapperError(f"invalid Cargo.toml at {manifest}: {exc}") from exc
    pkg = data.get("package")
    if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str) or not pkg["name"].strip():
        cache[pkg_dir] = None
        return None
    pkg_name = pkg["name"].strip()
    raw_lib = data.get("lib")
    if raw_lib is not None and not isinstance(raw_lib, dict):
        raise MapperError(f"invalid Cargo.toml [lib] table at {manifest}")
    lib_tbl = raw_lib or {}
    lib_name = str(lib_tbl.get("name") or pkg_name.replace("-", "_"))
    lib_path = _norm_rel_posix(str(lib_tbl.get("path") or "src/lib.rs"), manifest=manifest)

    explicit_bins, explicit_tests, main_bin = {}, {}, pkg_name
    raw_bins = data.get("bin")
    if raw_bins is not None and not isinstance(raw_bins, list):
        raise MapperError(f"invalid Cargo.toml [[bin]] table at {manifest}")
    for entry in raw_bins or []:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            bpath = _norm_rel_posix(str(entry.get("path") or f"src/bin/{entry['name']}.rs"), manifest=manifest)
            explicit_bins[bpath] = entry["name"]
            if bpath == "src/main.rs":
                main_bin = entry["name"]
    raw_tests = data.get("test")
    if raw_tests is not None and not isinstance(raw_tests, list):
        raise MapperError(f"invalid Cargo.toml [[test]] table at {manifest}")
    for entry in raw_tests or []:
        if isinstance(entry, dict) and isinstance(entry.get("name"), str):
            tpath = _norm_rel_posix(str(entry.get("path") or f"tests/{entry['name']}.rs"), manifest=manifest)
            explicit_tests[tpath] = entry["name"]

    loaded = _CargoPackage(
        pkg_dir=pkg_dir,
        name=pkg_name,
        lib_name=lib_name,
        lib_path=lib_path,
        explicit_bins=MappingProxyType(explicit_bins),
        explicit_tests=MappingProxyType(explicit_tests),
        has_lib=(pkg_dir / lib_path).is_file() and not (pkg_dir / lib_path).is_symlink(),
        has_main=(pkg_dir / "src" / "main.rs").is_file() and not (pkg_dir / "src" / "main.rs").is_symlink(),
        main_bin_name=main_bin,
    )
    cache[pkg_dir] = loaded
    return loaded


def _find_enclosing_package(file_path: Path, root: Path, cache: dict[Path, _CargoPackage | None]) -> _CargoPackage | None:
    cur = file_path.parent
    while True:
        pkg = _load_cargo_package(cur, root, cache)
        if pkg is not None or cur == root:
            return pkg
        cur = cur.parent


def _mod_parts(parts: tuple[str, ...]) -> tuple[str, ...]:
    if not parts:
        return ()
    stem = parts[-1][:-3] if parts[-1].endswith(".rs") else parts[-1]
    return parts[:-1] if stem in ("mod", "main", "lib") else (*parts[:-1], stem)


def _resolve_rust_target(file_path: Path, pkg: _CargoPackage) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    rel = file_path.relative_to(pkg.pkg_dir)
    rel_posix, parts = rel.as_posix(), rel.parts
    if rel_posix == pkg.lib_path:
        return ("lib", (pkg.lib_name,), ())
    if rel_posix in pkg.explicit_bins:
        return ("bin", (pkg.explicit_bins[rel_posix],), ())
    if rel_posix in pkg.explicit_tests:
        return ("test", (pkg.explicit_tests[rel_posix],), ())
    if parts[0] == "src":
        if rel_posix == "src/main.rs":
            return ("bin", (pkg.main_bin_name,), ())
        if len(parts) >= 3 and parts[1] == "bin":
            return ("bin", (parts[2][:-3],), ()) if (len(parts) == 3 and parts[2].endswith(".rs")) else ("bin", (parts[2],), _mod_parts(parts[3:]))
        mods = _mod_parts(parts[1:])
        if pkg.has_lib and pkg.has_main:
            bins = (pkg.lib_name,) if pkg.lib_name == pkg.main_bin_name else (pkg.lib_name, pkg.main_bin_name)
            return ("lib_or_bin", bins, mods)
        return ("bin", (pkg.main_bin_name,), mods) if (pkg.has_main and not pkg.has_lib) else ("lib", (pkg.lib_name,), mods)
    if parts[0] == "tests":
        if len(parts) == 2 and parts[1].endswith(".rs"):
            return ("test", (parts[1][:-3],), ())
        if len(parts) >= 3:
            main_rs = pkg.pkg_dir / "tests" / parts[1] / "main.rs"
            if main_rs.is_file() and not main_rs.is_symlink():
                return ("test", (parts[1],), _mod_parts(parts[2:]))
            return ("unmapped_test_helper", (), _mod_parts(parts[1:]))
    return ("unmapped", (), _mod_parts(parts))


def _walk_rust_files_no_symlinks(root: Path, scan_dirs: Sequence[str]) -> list[Path]:
    if ".." in Path(os.fspath(root)).parts or root.is_symlink() or not root.is_dir():
        raise MapperError(f"invalid or symlinked candidate root directory: {root}")
    found: list[Path] = []

    def walk_dir(directory: Path) -> None:
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                ep = Path(entry.path)
                if entry.is_symlink():
                    raise MapperError(f"symlink not allowed in candidate Rust sources: {ep}")
                if entry.is_dir(follow_symlinks=False):
                    if entry.name != "target":
                        walk_dir(ep)
                elif entry.is_file(follow_symlinks=False) and entry.name.endswith(".rs"):
                    found.append(ep)

    for rel_dir in scan_dirs:
        base = root / rel_dir
        if base.is_symlink():
            raise MapperError(f"symlink not allowed for scan directory: {base}")
        if base.exists():
            if not base.is_dir():
                raise MapperError(f"scan path is not a directory: {base}")
            walk_dir(base)
    return found


def _target_keys(target_kind: str, binary_names: tuple[str, ...], pkg: _CargoPackage) -> frozenset[tuple[str, str]]:
    if target_kind == "lib_or_bin":
        return frozenset({("lib", pkg.lib_name), ("bin", pkg.main_bin_name)})
    if target_kind in ("lib", "bin", "test"):
        return frozenset((target_kind, b) for b in binary_names)
    return frozenset()


def extract_claims(candidate_root: str | Path, *, scan_dirs: Sequence[str] = DEFAULT_SCAN_DIRS) -> tuple[TestClaim, ...]:
    """Statically extract all Rust test requirement claims under `crates/**/*.rs` and `tests/**/*.rs`."""
    root = Path(candidate_root)
    pkg_cache: dict[Path, _CargoPackage | None] = {}
    all_claims: list[TestClaim] = []
    claim_entries: list[
        tuple[
            TestClaim,
            Path,
            frozenset[tuple[str, str]],
            tuple[str, ...],
            tuple[str, str, tuple[str, ...], int, tuple[tuple[int, str], ...], dict[str, str], bool] | None,
        ]
    ] = []
    claiming_pkgs: dict[Path, str] = {}
    pkg_forbidden_constructs: dict[Path, list[tuple[str, int, str]]] = {}
    pkg_shadowed_macro_defs: dict[Path, list[tuple[str, int, str]]] = {}
    workspace_shadowed_macro_defs: list[tuple[str, int, str]] = []
    workspace_has_shadowed_result = False
    pkg_gated_mod_prefixes: dict[Path, list[tuple[frozenset[tuple[str, str]], tuple[str, ...], str, int, str]]] = {}
    fn_sites_by_id: dict[str, list[tuple[str, int, str]]] = {}

    for rs_path in _walk_rust_files_no_symlinks(root, scan_dirs):
        rel_posix = rs_path.relative_to(root).as_posix()
        raw = _read_no_symlinks(rs_path, root_dir=root, label=f"Rust source {rel_posix}", max_bytes=MAX_RUST_FILE_BYTES)
        try:
            source = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise MapperError(f"Rust source {rel_posix} is not valid UTF-8: {exc}") from exc

        pkg = _find_enclosing_package(rs_path, root, pkg_cache)
        if pkg is None:
            parsed_orphan = _parse_rust_claims_in_source(
                source, rel_path=rel_posix, package_name="", target_kind="orphan", binary_names=(), file_mod_parts=()
            )
            if parsed_orphan.claims:
                first = parsed_orphan.claims[0]
                raise MapperError(f"{rel_posix}:{first.line}: claiming test {first.fn_name!r} has no Cargo.toml [package]")
            continue

        target_kind, binary_names, file_mod_parts = _resolve_rust_target(rs_path, pkg)
        tkeys = _target_keys(target_kind, binary_names, pkg)
        parsed = _parse_rust_claims_in_source(
            source, rel_path=rel_posix, package_name=pkg.name, target_kind=target_kind, binary_names=binary_names, file_mod_parts=file_mod_parts
        )
        if parsed.claims and not binary_names:
            raise MapperError(
                f"{rel_posix}:{parsed.claims[0].line}: claiming test {parsed.claims[0].fn_name!r} is not in a compiled Cargo target ({target_kind})"
            )
        if parsed.forbidden_constructs:
            pkg_forbidden_constructs.setdefault(pkg.pkg_dir, []).extend(
                (rel_posix, line, reason) for line, reason in parsed.forbidden_constructs
            )
        if parsed.workspace_shadowed_macros:
            workspace_shadowed_macro_defs.extend(
                (rel_posix, line, desc) for line, desc in parsed.workspace_shadowed_macros
            )
        if parsed.pkg_shadowed_macros:
            pkg_shadowed_macro_defs.setdefault(pkg.pkg_dir, []).extend(
                (rel_posix, line, desc) for line, desc in parsed.pkg_shadowed_macros
            )
        if parsed.has_shadowed_result:
            workspace_has_shadowed_result = True
        if parsed.gated_mod_prefixes and tkeys:
            pkg_gated_mod_prefixes.setdefault(pkg.pkg_dir, []).extend(
                (tkeys, prefix, rel_posix, line, desc) for prefix, line, desc in parsed.gated_mod_prefixes
            )
        for cand_ids, fpath, fline, fname in parsed.fn_sites:
            for nid in cand_ids:
                fn_sites_by_id.setdefault(nid, []).append((fpath, fline, fname))
        if parsed.claims:
            claiming_pkgs[pkg.pkg_dir] = pkg.name
            for claim, recheck_arg in zip(parsed.claims, parsed.claim_recheck_args):
                claim_entries.append((claim, pkg.pkg_dir, tkeys, file_mod_parts, recheck_arg))
            all_claims.extend(parsed.claims)

    for pkg_dir in sorted(claiming_pkgs):
        violations = pkg_forbidden_constructs.get(pkg_dir)
        if violations:
            v_rel, v_line, v_reason = sorted(violations)[0]
            raise MapperError(
                f"{v_rel}:{v_line}: {v_reason} is not allowed in package {claiming_pkgs[pkg_dir]!r} containing claiming tests"
            )

    updated_claims: list[TestClaim] = []
    for claim, pkg_dir, claim_tkeys, claim_file_mods, recheck_arg in sorted(
        claim_entries, key=lambda e: (e[0].file_path, e[0].line, e[0].fn_name)
    ):
        for decl_tkeys, decl_prefix, decl_rel, decl_line, attr_desc in pkg_gated_mod_prefixes.get(pkg_dir, ()):
            if claim_tkeys.intersection(decl_tkeys) and claim_file_mods[: len(decl_prefix)] == decl_prefix:
                raise MapperError(
                    f"{claim.file_path}:{claim.line}: claiming test {claim.fn_name!r} is reached via "
                    f"forbidden conditional attribute {attr_desc} at {decl_rel}:{decl_line}; "
                    "only exact #[cfg(test)] / #![cfg(test)] is allowed"
                )
        if (
            workspace_has_shadowed_result
            and recheck_arg is not None
            and recheck_arg[6]
            and claim.assertion_check is not None
            and claim.assertion_check.passed
        ):
            r_body, r_sig, r_attrs, r_base_line, r_shadows, r_ctors, _ = recheck_arg
            rechecked = check_test_body(
                r_body,
                sig_source=r_sig,
                attrs=r_attrs,
                fn_name=claim.fn_name,
                rel_path=claim.file_path,
                base_line=r_base_line,
                file_shadowed_macros=r_shadows,
                file_ctor_aliases=r_ctors,
                file_shadowed_result=True,
            )
            claim = TestClaim(
                file_path=claim.file_path,
                line=claim.line,
                fn_name=claim.fn_name,
                test_path=claim.test_path,
                package_name=claim.package_name,
                target_kind=claim.target_kind,
                candidate_nextest_ids=claim.candidate_nextest_ids,
                requirement_ids=claim.requirement_ids,
                ignored_in_source=claim.ignored_in_source,
                assertion_check=rechecked,
            )
        shadows = list(pkg_shadowed_macro_defs.get(pkg_dir, ())) + workspace_shadowed_macro_defs
        if shadows and (claim.assertion_check is None or claim.assertion_check.passed):
            s_rel, s_line, s_desc = sorted(shadows)[0]
            claim = TestClaim(
                file_path=claim.file_path,
                line=claim.line,
                fn_name=claim.fn_name,
                test_path=claim.test_path,
                package_name=claim.package_name,
                target_kind=claim.target_kind,
                candidate_nextest_ids=claim.candidate_nextest_ids,
                requirement_ids=claim.requirement_ids,
                ignored_in_source=claim.ignored_in_source,
                assertion_check=AssertionCheckResult(
                    passed=False,
                    status="shadowed_assertion_macro",
                    reason=f"{s_rel}:{s_line}: workspace/package shadows standard assertion macro ({s_desc})",
                ),
            )
        updated_claims.append(claim)

    all_claims = updated_claims
    all_claims.sort(key=lambda c: (c.file_path, c.line, c.fn_name))
    for claim in all_claims:
        for nid in claim.candidate_nextest_ids:
            sites = fn_sites_by_id.get(nid, ())
            if len(sites) > 1:
                locs = ", ".join(f"{fp}:{ln}" for fp, ln, _ in sorted(sites))
                raise MapperError(f"ambiguous duplicate claiming test ID {nid!r} collides across {locs}")
    return tuple(all_claims)


# --- cargo nextest JSON parsing & joining ---

def _classify_test_events(events: Sequence[str]) -> str:
    if any(ev in ("failed", "timeout") for ev in events):
        return "failed"
    for key, status in (("ignored", "ignored"), ("skipped", "skipped"), ("ok", "passed"), ("started", "aborted")):
        if key in events:
            return status
    return "failed"


def parse_nextest_run_bytes(raw_bytes: bytes) -> NextestRun:
    """Parse `cargo nextest run --message-format libtest-json[-plus]` NDJSON strictly."""
    try:
        text = bytes(raw_bytes).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise MapperError(f"nextest JSON output is not valid UTF-8: {exc}") from exc

    events_by_test: dict[str, list[str]] = {}
    total_events = 0
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_json_const)
        except MapperError:
            raise
        except json.JSONDecodeError as exc:
            raise MapperError(f"nextest JSON line {lineno} is not valid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise MapperError(f"nextest JSON line {lineno} must be a JSON object")
        if "rust-suites" in obj and "type" not in obj:
            raise MapperError("nextest list JSON ('rust-suites') cannot be used as nextest execution results")
        msg_type = obj.get("type")
        if not isinstance(msg_type, str) or msg_type not in ALLOWED_NEXTEST_TYPES:
            raise MapperError(f"nextest JSON line {lineno}: unsupported 'type' value {msg_type!r}")
        total_events += 1
        if msg_type != "test":
            continue
        name, event = obj.get("name"), obj.get("event")
        if not isinstance(name, str) or not name.strip():
            raise MapperError(f"nextest JSON line {lineno}: test event missing non-empty 'name'")
        if not isinstance(event, str) or event not in ALLOWED_NEXTEST_TEST_EVENTS:
            raise MapperError(f"nextest JSON line {lineno}: unsupported test 'event' value {event!r}")
        events_by_test.setdefault(name, []).append(event)

    return NextestRun(
        outcomes=MappingProxyType({n: _classify_test_events(evs) for n, evs in sorted(events_by_test.items())}),
        events_by_test=MappingProxyType({n: tuple(evs) for n, evs in sorted(events_by_test.items())}),
        total_events=total_events,
    )


def load_nextest_run(path: str | Path, *, root_dir: str | Path | None = None) -> NextestRun:
    return parse_nextest_run_bytes(_read_no_symlinks(path, root_dir=root_dir, label="nextest run JSON", max_bytes=MAX_NEXTEST_BYTES))


def parse_nextest_list_bytes(raw_bytes: bytes) -> NextestList:
    """Parse `cargo nextest list --message-format json` strictly for optional cross-checks."""
    try:
        data = json.loads(
            bytes(raw_bytes).decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_json_const,
        )
    except MapperError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MapperError(f"invalid nextest list JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("rust-suites"), dict):
        raise MapperError("nextest list JSON missing 'rust-suites' object")

    cases: dict[str, NextestListCase] = {}
    for suite_key, suite in data["rust-suites"].items():
        if not isinstance(suite, dict):
            raise MapperError(f"nextest list suite {suite_key!r} must be an object")
        pkg_name, bin_name = suite.get("package-name"), suite.get("binary-name")
        if not isinstance(pkg_name, str) or not pkg_name or not isinstance(bin_name, str) or not bin_name:
            raise MapperError(f"nextest list suite {suite_key!r} missing package-name or binary-name")
        suite_status, testcases = str(suite.get("status", "listed")), suite.get("testcases", {})
        if not isinstance(testcases, dict):
            raise MapperError(f"nextest list suite {suite_key!r} has non-object testcases")
        for case_name, meta in testcases.items():
            if not isinstance(meta, dict):
                raise MapperError(f"nextest list case {case_name!r} in {suite_key!r} must be an object")
            nid = f"{pkg_name}::{bin_name}${case_name}"
            fm = meta.get("filter-match")
            fstatus = str(fm.get("status", "matches")) if isinstance(fm, dict) else "matches"
            reason = str(fm["reason"]) if isinstance(fm, dict) and fm.get("reason") is not None else None
            cases[nid] = NextestListCase(nid, bool(meta.get("ignored", False)), fstatus, reason, suite_status)
    return NextestList(cases=MappingProxyType(dict(sorted(cases.items()))))


def load_nextest_list(path: str | Path, *, root_dir: str | Path | None = None) -> NextestList:
    return parse_nextest_list_bytes(_read_no_symlinks(path, root_dir=root_dir, label="nextest list JSON", max_bytes=MAX_NEXTEST_BYTES))


def validate_claims_against_register(claims: Iterable[TestClaim], register: RequirementsRegister) -> None:
    unknown = sorted(f"{rid} ({c.file_path}:{c.line} fn {c.fn_name})" for c in claims for rid in c.requirement_ids if rid not in register.by_id)
    if unknown:
        raise MapperError("unknown requirement ID(s) claimed by Rust tests: " + "; ".join(unknown))


def _evaluate_single_claim(claim: TestClaim, run: NextestRun, nlist: NextestList | None) -> ClaimExecution:
    run_matches = tuple(nid for nid in claim.candidate_nextest_ids if nid in run.outcomes)
    list_matches = tuple(nid for nid in claim.candidate_nextest_ids if nlist is not None and nid in nlist.cases)
    matched = run_matches or list_matches or claim.candidate_nextest_ids

    for nid in run_matches:
        if run.outcomes[nid] == "failed":
            return ClaimExecution(claim, matched, "failed", f"nextest reported failure for {nid}")
    if claim.assertion_check is None:
        return ClaimExecution(claim, matched, "weak_assertion", "missing assertion strength verification (fail-closed)")
    if not claim.assertion_check.passed:
        return ClaimExecution(claim, matched, "weak_assertion", claim.assertion_check.reason)
    if claim.ignored_in_source:
        return ClaimExecution(claim, matched, "ignored", "test is marked #[ignore] in Rust source")
    if nlist is not None:
        for nid in list_matches:
            lc = nlist.cases[nid]
            if lc.ignored or (lc.filter_status == "mismatch" and lc.mismatch_reason == "ignored"):
                return ClaimExecution(claim, matched, "ignored", f"nextest list marks {nid} ignored")
            if lc.suite_status != "listed" or lc.filter_status != "matches":
                return ClaimExecution(claim, matched, "deselected", f"nextest list deselected {nid}")
            if nid not in run.outcomes:
                return ClaimExecution(claim, matched, "deselected", f"nextest list included {nid} but it did not execute")
    if not run_matches:
        return ClaimExecution(claim, matched, "deselected", f"test not executed in nextest run ({', '.join(matched)})")

    statuses = [run.outcomes[nid] for nid in run_matches]
    for bad, msg in (
        ("aborted", "test started in nextest without completing ok"),
        ("ignored", "test was ignored in nextest run"),
        ("skipped", "test was skipped in nextest run"),
    ):
        if bad in statuses:
            return ClaimExecution(claim, run_matches, bad, msg)
    if all(s == "passed" for s in statuses):
        return ClaimExecution(claim, run_matches, "passed", "ran and passed in nextest")
    return ClaimExecution(claim, run_matches, "failed", f"unexpected nextest status: {statuses}")


def join_claims_with_nextest(
    register: RequirementsRegister, claims: Sequence[TestClaim], nextest_run: NextestRun, *, nextest_list: NextestList | None = None
) -> MappingResult:
    """Join validated Rust test claims with cargo-nextest execution results against the register."""
    sorted_claims = tuple(sorted(claims, key=lambda c: (c.file_path, c.line, c.fn_name)))
    validate_claims_against_register(sorted_claims, register)

    execs_by_req: dict[str, list[ClaimExecution]] = {req.id: [] for req in register.requirements}
    claimed_ids: set[str] = set()
    for claim in sorted_claims:
        ex = _evaluate_single_claim(claim, nextest_run, nextest_list)
        claimed_ids.update(ex.matched_nextest_ids)
        for req_id in claim.requirement_ids:
            execs_by_req[req_id].append(ex)

    grades: list[RequirementGrade] = []
    for req in register.requirements:
        req_execs = tuple(execs_by_req[req.id])
        if req.kind in ("human_signoff", "deferred"):
            ignored = tuple(f"{ex.claim.file_path}:{ex.claim.line}:{ex.claim.fn_name}" for ex in req_execs)
            grades.append(RequirementGrade(req.id, req.title, req.kind, req.milestone, req.kind, False, (), req.reviewer, ignored))
            continue
        if not req_execs:
            status, credited = "no_test", False
        elif any(ex.status in ("failed", "aborted", "weak_assertion") for ex in req_execs):
            status, credited = "failed", False
        elif any(ex.status in ("ignored", "skipped", "deselected") for ex in req_execs):
            status, credited = "skipped", False
        elif all(ex.status == "passed" for ex in req_execs):
            status, credited = "passed", True
        else:
            status, credited = "failed", False
        grades.append(RequirementGrade(req.id, req.title, req.kind, req.milestone, status, credited, req_execs, req.reviewer))

    sorted_grades = tuple(grades)
    return MappingResult(
        schema_version=SCHEMA_VERSION,
        register_version=register.register_version,
        register_sha256=register.sha256,
        grades=sorted_grades,
        by_id=MappingProxyType({g.requirement_id: g for g in sorted_grades}),
        claims=sorted_claims,
        unrelated_executed_tests=tuple(sorted(nid for nid in nextest_run.outcomes if nid not in claimed_ids)),
    )


def map_candidate_checkout(
    candidate_root: str | Path,
    nextest_run_path: str | Path,
    *,
    register: RequirementsRegister | None = None,
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    lock_path: str | Path | None = None,
    register_root: str | Path | None = None,
    nextest_list_path: str | Path | None = None,
    scan_dirs: Sequence[str] = DEFAULT_SCAN_DIRS,
) -> MappingResult:
    reg = register if register is not None else load_register(register_path, lock_path=lock_path, root_dir=register_root)
    claims = extract_claims(candidate_root, scan_dirs=scan_dirs)
    run = load_nextest_run(nextest_run_path)
    nlist = load_nextest_list(nextest_list_path) if nextest_list_path is not None else None
    return join_claims_with_nextest(reg, claims, run, nextest_list=nlist)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Map candidate Rust tests to claimed requirement IDs with nextest results.")
    parser.add_argument("--candidate-dir", required=True, help="Path to candidate Rust repository checkout.")
    parser.add_argument("--nextest-json", required=True, help="Path to cargo nextest libtest-json[-plus] output.")
    parser.add_argument("--nextest-list-json", default=None, help="Optional path to cargo nextest list JSON.")
    parser.add_argument("--register", default=str(DEFAULT_REGISTER_PATH), help="Path to requirements.json.")
    parser.add_argument("--lock", default=None, help="Path to SHA-256 lockfile (default: sibling .sha256).")
    parser.add_argument("--register-root", default=None, help="Optional root directory boundary for register symlink checks.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical deterministic JSON.")
    args = parser.parse_args(argv)
    try:
        result = map_candidate_checkout(
            args.candidate_dir,
            args.nextest_json,
            register_path=args.register,
            lock_path=args.lock,
            register_root=args.register_root,
            nextest_list_path=args.nextest_list_json,
        )
    except (RegisterError, MapperError) as exc:
        print(f"engine-grade mapper: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        sys.stdout.write(result.to_json())
    else:
        c = result.counts()
        print(
            f"engine-grade mapper: OK (passed={c['passed']}, failed={c['failed']}, skipped={c['skipped']}, "
            f"no_test={c['no_test']}, human_signoff={c['human_signoff']}, deferred={c['deferred']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
