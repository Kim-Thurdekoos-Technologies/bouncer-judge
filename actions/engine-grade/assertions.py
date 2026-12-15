#!/usr/bin/env python3
"""Slice #56: Reject assertion-free and tautological claiming Rust tests in engine grade.

Inspects each claiming Rust test function body (with its signature and attributes) to verify it
contains at least one non-trivial failure-detecting assertion (`assert!`, `assert_eq!`,
`assert_ne!`, `matches!`-backed check, `#[should_panic]` with behavioral code, or explicit
error-propagating `Result` check). Rejects empty, comment-only, assertion-free, shadowed,
dead-code-only, and literal-tautology claiming tests fail-closed.
"""

from __future__ import annotations

import argparse
import json
import operator
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1

_IDENT_RE = re.compile(r"^(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F_]+(?:[iu](?:8|16|32|64|128|size))?")
_BIN_RE = re.compile(r"^0b[01_]+(?:[iu](?:8|16|32|64|128|size))?")
_OCT_RE = re.compile(r"^0o[0-7_]+(?:[iu](?:8|16|32|64|128|size))?")
_DEC_RE = re.compile(
    r"^[0-9][0-9_]*(?:\.(?![A-Za-z_.])[0-9_]*)?(?:[eE][+-]?[0-9_]+)?(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))?"
)

_MULTI_OPS = (
    "<<=", ">>=", "..=", "::", "->", "=>", "==", "!=", "<=", ">=",
    "&&", "||", "..", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>",
)
_ASSERT_MACROS = frozenset({"assert", "assert_eq", "assert_ne"})
_DIVERGING_MACROS = frozenset({"panic", "unreachable", "unimplemented", "todo"})
_SHADOWABLE_MACROS = frozenset({"assert", "assert_eq", "assert_ne", "matches"}) | _DIVERGING_MACROS
_STD_PREFIXES = frozenset({"std", "core"})
_RESULT_LITERAL_CTORS = frozenset({"Some", "None", "Ok", "Err"})
_TRIVIAL_OPT_RES_METHODS = frozenset({"is_some", "is_none", "is_ok", "is_err"})
_ITER_METHODS = frozenset({"iter", "into_iter", "iter_mut", "rev", "copied", "cloned", "enumerate"})
_DIV_NONE = 0
_DIV_LOOP = 1
_DIV_FN = 2
_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="})
_EXPR_CONTINUATION_OPS = frozenset(
    {"?", ".", "+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&&", "||", "&", "|", "^", "<<", ">>"}
)
_COMPOUND_ARITH_OPS: dict[str, Any] = {"+=": operator.add, "-=": operator.sub, "*=": operator.mul}
_CMP_OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
_REFLEXIVE_TRUE_OPS = frozenset({"==", "<=", ">="})
_UNARY_PREFIX_OPS = frozenset({"+", "-", "*", "&"})
_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}"}
_CLOSE_TO_OPEN = {")": "(", "]": "[", "}": "{"}
_CLOSE_DELIMS = frozenset(_CLOSE_TO_OPEN)
_NON_BEHAVIORAL_IDENTS = frozenset(
    {"true", "false", "None", "Some", "Ok", "Err", "mut", "ref", "as", "let", "in", "else"}
)
_INT_OPS: dict[str, Any] = {
    "<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
    "+": operator.add, "-": operator.sub, "*": operator.mul,
}


class AssertionStrengthError(ValueError):
    """Raised fail-closed when Rust test source cannot be tokenized or parsed safely."""


@dataclass(frozen=True)
class AssertionFinding:
    kind: str
    line: int
    tautological: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"detail": self.detail, "kind": self.kind, "line": self.line, "tautological": self.tautological}


@dataclass(frozen=True)
class AssertionCheckResult:
    passed: bool
    status: str
    reason: str
    valid_assertions: tuple[AssertionFinding, ...] = ()
    tautological_assertions: tuple[AssertionFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "reason": self.reason,
            "status": self.status,
            "tautological_assertions": [f.to_dict() for f in self.tautological_assertions],
            "valid_assertions": [f.to_dict() for f in self.valid_assertions],
        }


@dataclass(frozen=True)
class _ATok:
    kind: str  # IDENT, NUMBER, STRING, LIFETIME, ATTR, OP
    text: str
    line: int


@dataclass(frozen=True)
class _LiteralBinding:
    scalar: Any = None
    nonempty_iter: bool = False
    ctor: str | None = None
    ctor_inner: tuple[_ATok, ...] = ()


def _strip_raw(ident: str) -> str:
    return ident[2:] if ident.startswith("r#") else ident


def _is_op(tok: _ATok, text: str) -> bool:
    return tok.kind == "OP" and tok.text == text


def _is_ident(tok: _ATok, text: str) -> bool:
    return tok.kind == "IDENT" and tok.text == text


def _is_open(tok: _ATok) -> bool:
    return tok.kind == "ATTR" or (tok.kind == "OP" and tok.text in _OPEN_TO_CLOSE)


def _lex_rust(source: str, *, rel_path: str = "<source>", base_line: int = 1) -> list[_ATok]:
    """Tokenize Rust source, stripping comments/whitespace and recognizing literals and operators."""
    tokens: list[_ATok] = []
    n, i, line = len(source), 0, base_line

    while i < n:
        ch = source[i]
        if ch == "\n":
            line, i = line + 1, i + 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if source[i : i + 2] == "//":
            end = source.find("\n", i)
            i = n if end == -1 else end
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
                raise AssertionStrengthError(f"{rel_path}:{start_line}: unclosed block comment")
            continue

        rp = i + 2 if (ch in ("b", "c") and source[i + 1 : i + 2] == "r") else (i + 1 if ch == "r" else i)
        if rp > i:
            j = rp
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                start_line, closing = line, '"' + ("#" * (j - rp))
                pos = source.find(closing, j + 1)
                if pos == -1:
                    raise AssertionStrengthError(f"{rel_path}:{start_line}: unclosed raw string literal")
                end = pos + len(closing)
                line += source.count("\n", j + 1, end)
                tokens.append(_ATok("STRING", source[i:end], start_line))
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
                raise AssertionStrengthError(f"{rel_path}:{start_line}: unclosed string literal")
            tokens.append(_ATok("STRING", source[i:j], start_line))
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
                    raise AssertionStrengthError(f"{rel_path}:{start_line}: unclosed char literal")
                tokens.append(_ATok("STRING", source[i : j + 1], start_line))
                i = j + 1
                continue
            if j + 1 < n and source[j] not in ("'", "\n") and source[j + 1] == "'":
                tokens.append(_ATok("STRING", source[i : j + 2], start_line))
                i = j + 2
                continue
            if ch == "'":
                m = _IDENT_RE.match(source[j:]) if j < n else None
                end = j + m.end() if m else j
                tokens.append(_ATok("LIFETIME", source[i:end], start_line))
                i = end
                continue

        if source[i : i + 3] == "#![":
            tokens.append(_ATok("ATTR", "#![", line))
            i += 3
            continue
        if source[i : i + 2] == "#[":
            tokens.append(_ATok("ATTR", "#[", line))
            i += 2
            continue
        if ch.isdigit():
            for regex in (_HEX_RE, _BIN_RE, _OCT_RE, _DEC_RE):
                m = regex.match(source[i:])
                if m:
                    tokens.append(_ATok("NUMBER", m.group(0), line))
                    i += m.end()
                    break
            continue
        if ch.isalpha() or ch == "_":
            m = _IDENT_RE.match(source[i:])
            if m:
                tokens.append(_ATok("IDENT", m.group(0), line))
                i += m.end()
                continue

        for op in _MULTI_OPS:
            if source.startswith(op, i):
                tokens.append(_ATok("OP", op, line))
                i += len(op)
                break
        else:
            tokens.append(_ATok("OP", ch, line))
            i += 1
    return tokens


def _match_delim(tokens: Sequence[_ATok], idx: int, rel_path: str) -> int:
    open_ch = "[" if tokens[idx].kind == "ATTR" else tokens[idx].text
    close_ch = _OPEN_TO_CLOSE[open_ch]
    depth, start_line, j = 1, tokens[idx].line, idx + 1
    while j < len(tokens) and depth > 0:
        tok = tokens[j]
        if tok.kind == "ATTR" and open_ch == "[":
            depth += 1
        elif tok.kind == "OP":
            if tok.text == open_ch:
                depth += 1
            elif tok.text == close_ch:
                depth -= 1
                if depth == 0:
                    return j
        j += 1
    raise AssertionStrengthError(f"{rel_path}:{start_line}: unclosed '{open_ch}'")


def _split_top_level(tokens: Sequence[_ATok], sep: str, rel_path: str, *, skip_closures: bool = False) -> list[list[_ATok]]:
    """Split tokens on OP(sep) outside (), [], {}, turbofish ::<...>, and optionally closures."""
    parts: list[list[_ATok]] = []
    cur: list[_ATok] = []
    i, n, angle = 0, len(tokens), 0
    while i < n:
        tok = tokens[i]
        if _is_open(tok):
            end = _match_delim(tokens, i, rel_path)
            cur.extend(tokens[i : end + 1])
            i = end + 1
            continue
        if skip_closures and angle == 0 and tok.kind == "OP" and tok.text in ("|", "||") and _looks_like_closure_start_toks(tokens, i):
            end = _skip_closure_toks(tokens, i, rel_path)
            cur.extend(tokens[i:end])
            i = end
            continue
        if _is_op(tok, "::") and i + 1 < n and tokens[i + 1].kind == "OP" and tokens[i + 1].text in ("<", "<<"):
            cur.extend((tok, tokens[i + 1]))
            angle += 2 if tokens[i + 1].text == "<<" else 1
            i += 2
            continue
        if angle > 0 and tok.kind == "OP":
            if tok.text == "<":
                angle += 1
            elif tok.text == "<<":
                angle += 2
            elif tok.text == ">":
                angle -= 1
            elif tok.text == ">>":
                angle = max(0, angle - 2)
            cur.append(tok)
            i += 1
            continue
        if angle == 0 and _is_op(tok, sep):
            parts.append(cur)
            cur = []
            i += 1
            continue
        cur.append(tok)
        i += 1
    if cur or parts:
        parts.append(cur)
    return parts


def _parse_use_entries(tokens: Sequence[_ATok], start: int, end: int, rel_path: str) -> list[tuple[int, str, str, bool]]:
    """Return `(line, orig_name, bound_name, is_std_root)` entries from a `use ...;` statement."""
    body = list(tokens[start:end])
    if not body:
        return []
    k = 1 if _is_op(body[0], "::") else 0
    is_std_root = k < len(body) and body[k].kind == "IDENT" and _strip_raw(body[k].text) in _STD_PREFIXES

    entries: list[tuple[int, str, str, bool]] = []

    def walk(seg: Sequence[_ATok]) -> None:
        if not seg:
            return
        for idx, tok in enumerate(seg):
            if _is_op(tok, "{"):
                close = _match_delim(seg, idx, rel_path)
                for item in _split_top_level(seg[idx + 1 : close], ",", rel_path):
                    walk(item)
                return
        for idx, tok in enumerate(seg):
            if _is_ident(tok, "as") and idx + 1 < len(seg) and seg[idx + 1].kind == "IDENT":
                orig = _strip_raw(seg[idx - 1].text) if idx > 0 and seg[idx - 1].kind == "IDENT" else ""
                entries.append((seg[idx + 1].line, orig, _strip_raw(seg[idx + 1].text), is_std_root))
                return
        if seg[-1].kind == "IDENT" and seg[-1].text != "self":
            name = _strip_raw(seg[-1].text)
            entries.append((seg[-1].line, name, name, is_std_root))

    walk(body)
    return entries


def _skip_angle_brackets(tokens: Sequence[_ATok], start: int, rel_path: str) -> int:
    """Skip balanced `<...>` starting at `start` (`<` or `<<`), returning index after closing `>`."""
    n = len(tokens)
    if start >= n or tokens[start].kind != "OP" or tokens[start].text not in ("<", "<<"):
        return start
    k = start + 1
    depth = 2 if tokens[start].text == "<<" else 1
    while k < n and depth > 0:
        if _is_open(tokens[k]):
            k = _match_delim(tokens, k, rel_path) + 1
            continue
        if tokens[k].kind == "OP":
            if tokens[k].text == "<":
                depth += 1
            elif tokens[k].text == "<<":
                depth += 2
            elif tokens[k].text == ">":
                depth -= 1
            elif tokens[k].text == ">>":
                depth = max(0, depth - 2)
        k += 1
    return k


def _scan_use_stmt_end(tokens: Sequence[_ATok], start: int, rel_path: str) -> tuple[int, bool]:
    """Scan from token after `use` to `;`, stopping fail-safe at unmatched closing delimiters."""
    j, n = start, len(tokens)
    while j < n and not _is_op(tokens[j], ";"):
        if tokens[j].kind == "OP" and tokens[j].text in _CLOSE_DELIMS:
            return j, False
        j = (_match_delim(tokens, j, rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
    return j, (j < n and _is_op(tokens[j], ";"))


def _is_result_type_path(tokens: Sequence[_ATok], rel_path: str) -> tuple[tuple[str, ...], bool]:
    """Return `(segs, is_result_type)` if `tokens` is a bare or qualified `Result[...]` type path."""
    cur = _unwrap_parens(tokens, rel_path)
    if not cur:
        return (), False
    segs, after = _parse_leading_path(cur, 0)
    if not segs or segs[-1] != "Result":
        return segs, False
    if after < len(cur) and cur[after].kind == "OP" and cur[after].text in ("<", "<<"):
        after = _skip_angle_brackets(cur, after, rel_path)
    return segs, (after == len(cur))


def find_ctor_aliases(source: str, rel_path: str = "<source>") -> dict[str, str]:
    """Find `use ...::{Ok|Err|Some|None} as <alias>;` constructor aliases in Rust source."""
    tokens = _lex_rust(source, rel_path=rel_path)
    return _find_ctor_aliases_in_tokens(tokens, rel_path)


def _find_ctor_aliases_in_tokens(tokens: Sequence[_ATok], rel_path: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == "ATTR":
            i = _match_delim(tokens, i, rel_path) + 1
            continue
        if _is_ident(tok, "macro_rules") and i + 2 < n and _is_op(tokens[i + 1], "!") and tokens[i + 2].kind == "IDENT":
            i = (_match_delim(tokens, i + 3, rel_path) + 1) if (i + 3 < n and _is_open(tokens[i + 3])) else (i + 3)
            continue
        if tok.kind == "IDENT" and i + 2 < n and _is_op(tokens[i + 1], "!") and _is_open(tokens[i + 2]):
            i = _match_delim(tokens, i + 2, rel_path) + 1
            continue
        if _is_ident(tok, "use"):
            if i + 1 < n and tokens[i + 1].kind == "OP" and tokens[i + 1].text in ("<", "<<"):
                i = _skip_angle_brackets(tokens, i + 1, rel_path)
                continue
            j, has_semi = _scan_use_stmt_end(tokens, i + 1, rel_path)
            if has_semi:
                for _, orig, bound, _ in _parse_use_entries(tokens, i + 1, j, rel_path):
                    if orig in _RESULT_LITERAL_CTORS and bound != orig:
                        aliases[bound] = orig
                i = j + 1
            else:
                i = j
            continue
        i += 1
    return aliases


def find_shadowed_result_types(source: str, rel_path: str = "<source>") -> tuple[tuple[int, str], ...]:
    """Detect file/body-level `struct Result`, `enum Result`, `union Result`, or non-Result `type Result` / `use ... as Result`."""
    tokens = _lex_rust(source, rel_path=rel_path)
    return _find_shadowed_result_types_in_tokens(tokens, rel_path)


def _find_shadowed_result_types_in_tokens(tokens: Sequence[_ATok], rel_path: str) -> tuple[tuple[int, str], ...]:
    violations: list[tuple[int, str]] = []
    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == "ATTR":
            i = _match_delim(tokens, i, rel_path) + 1
            continue
        if _is_ident(tok, "macro_rules") and i + 2 < n and _is_op(tokens[i + 1], "!") and tokens[i + 2].kind == "IDENT":
            i = (_match_delim(tokens, i + 3, rel_path) + 1) if (i + 3 < n and _is_open(tokens[i + 3])) else (i + 3)
            continue
        if tok.kind == "IDENT" and i + 2 < n and _is_op(tokens[i + 1], "!") and _is_open(tokens[i + 2]):
            i = _match_delim(tokens, i + 2, rel_path) + 1
            continue
        # Skip `trait` / `impl` item bodies so associated `type Result = ...;` does not false-positive.
        if tok.kind == "IDENT" and tok.text in ("trait", "impl"):
            prev_is_type_pos = (
                tok.text == "impl"
                and i > 0
                and (
                    (tokens[i - 1].kind == "OP" and tokens[i - 1].text in (":", "->", "+", "<", "<<", ",", "(", "[", "=", "&"))
                    or (tokens[i - 1].kind == "IDENT" and tokens[i - 1].text in ("dyn", "as", "return"))
                )
            )
            if not prev_is_type_pos:
                k = i + 1
                while k < n:
                    if _is_op(tokens[k], "{"):
                        k = _match_delim(tokens, k, rel_path) + 1
                        break
                    if _is_op(tokens[k], ";"):
                        k += 1
                        break
                    if tokens[k].kind == "OP" and tokens[k].text in _CLOSE_DELIMS:
                        break
                    if tokens[k].kind == "OP" and tokens[k].text in ("<", "<<"):
                        k = _skip_angle_brackets(tokens, k, rel_path)
                        continue
                    k = (_match_delim(tokens, k, rel_path) + 1) if _is_open(tokens[k]) else (k + 1)
                i = k
                continue
        if tok.kind == "IDENT" and tok.text in ("struct", "enum", "union") and i + 1 < n and tokens[i + 1].kind == "IDENT":
            if _strip_raw(tokens[i + 1].text) == "Result":
                violations.append((tokens[i + 1].line, f"{tok.text} Result"))
            i += 2
            continue
        if _is_ident(tok, "type") and i + 1 < n and tokens[i + 1].kind == "IDENT" and _strip_raw(tokens[i + 1].text) == "Result":
            k = i + 2
            if k < n and tokens[k].kind == "OP" and tokens[k].text in ("<", "<<"):
                k = _skip_angle_brackets(tokens, k, rel_path)
            eq_idx = -1
            while k < n and not _is_op(tokens[k], ";"):
                if tokens[k].kind == "OP" and tokens[k].text in _CLOSE_DELIMS:
                    break
                if _is_open(tokens[k]):
                    k = _match_delim(tokens, k, rel_path) + 1
                    continue
                if _is_op(tokens[k], "="):
                    eq_idx = k
                    break
                k += 1
            if eq_idx != -1:
                j = eq_idx + 1
                while j < n and not _is_op(tokens[j], ";"):
                    if tokens[j].kind == "OP" and tokens[j].text in _CLOSE_DELIMS:
                        break
                    j = (_match_delim(tokens, j, rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
                rhs = tokens[eq_idx + 1 : j]
                _, is_res = _is_result_type_path(rhs, rel_path)
                if not is_res:
                    violations.append((tokens[i + 1].line, "type Result = <non-Result>"))
                i = j + 1 if (j < n and _is_op(tokens[j], ";")) else j
                continue
        if _is_ident(tok, "use"):
            if i + 1 < n and tokens[i + 1].kind == "OP" and tokens[i + 1].text in ("<", "<<"):
                i = _skip_angle_brackets(tokens, i + 1, rel_path)
                continue
            j, has_semi = _scan_use_stmt_end(tokens, i + 1, rel_path)
            if has_semi:
                for ln, orig, bound, _ in _parse_use_entries(tokens, i + 1, j, rel_path):
                    if bound == "Result" and orig != "Result":
                        violations.append((ln, "use ... as Result"))
                i = j + 1
            else:
                i = j
            continue
        i += 1
    return tuple(violations)


def _file_has_non_std_result_or_glob_import(source: str, rel_path: str = "<source>") -> bool:
    """Return True if Rust source has a non-std `use ...::Result` or `use ...::*` import."""
    tokens = _lex_rust(source, rel_path=rel_path)
    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == "ATTR":
            i = _match_delim(tokens, i, rel_path) + 1
            continue
        if _is_ident(tok, "macro_rules") and i + 2 < n and _is_op(tokens[i + 1], "!") and tokens[i + 2].kind == "IDENT":
            i = (_match_delim(tokens, i + 3, rel_path) + 1) if (i + 3 < n and _is_open(tokens[i + 3])) else (i + 3)
            continue
        if tok.kind == "IDENT" and i + 2 < n and _is_op(tokens[i + 1], "!") and _is_open(tokens[i + 2]):
            i = _match_delim(tokens, i + 2, rel_path) + 1
            continue
        if _is_ident(tok, "use"):
            if i + 1 < n and tokens[i + 1].kind == "OP" and tokens[i + 1].text in ("<", "<<"):
                i = _skip_angle_brackets(tokens, i + 1, rel_path)
                continue
            j, has_semi = _scan_use_stmt_end(tokens, i + 1, rel_path)
            if has_semi:
                body = tokens[i + 1 : j]
                k = 1 if (body and _is_op(body[0], "::")) else 0
                is_std_root = k < len(body) and body[k].kind == "IDENT" and _strip_raw(body[k].text) in _STD_PREFIXES
                if not is_std_root:
                    if any(_is_op(t, "*") for t in body):
                        return True
                    for _, _, bound, _ in _parse_use_entries(tokens, i + 1, j, rel_path):
                        if bound == "Result":
                            return True
                i = j + 1
            else:
                i = j
            continue
        i += 1
    return False


def find_shadowed_assertion_macros(source: str, rel_path: str = "<source>") -> tuple[tuple[int, str], ...]:
    """Detect macro_rules!/proc_macro/use/mod std/core/macro_use constructs that can shadow assertion macros."""
    tokens = _lex_rust(source, rel_path=rel_path)
    violations: list[tuple[int, str]] = []
    i, n = 0, len(tokens)
    pending_macro_use = False
    pending_proc_macro = False
    pending_pub = False

    while i < n:
        tok = tokens[i]
        if tok.kind == "ATTR":
            close = _match_delim(tokens, i, rel_path)
            segs, _ = _parse_leading_path(tokens[i + 1 : close], 0)
            if segs and segs[-1] == "macro_use":
                pending_macro_use = True
            elif segs and segs[-1] == "proc_macro":
                pending_proc_macro = True
            i = close + 1
            continue
        if _is_ident(tok, "pub"):
            pending_pub = True
            i += 1
            if i < n and _is_op(tokens[i], "("):
                i = _match_delim(tokens, i, rel_path) + 1
            continue
        if _is_ident(tok, "macro_rules") and i + 2 < n and _is_op(tokens[i + 1], "!") and tokens[i + 2].kind == "IDENT":
            name = _strip_raw(tokens[i + 2].text)
            if name in _SHADOWABLE_MACROS:
                violations.append((tokens[i + 2].line, f"macro_rules! {name}"))
            pending_macro_use = pending_proc_macro = pending_pub = False
            if i + 3 < n and _is_open(tokens[i + 3]):
                i = _match_delim(tokens, i + 3, rel_path) + 1
                continue
        elif tok.kind == "IDENT" and i + 2 < n and _is_op(tokens[i + 1], "!") and _is_open(tokens[i + 2]):
            pending_macro_use = pending_proc_macro = pending_pub = False
            i = _match_delim(tokens, i + 2, rel_path) + 1
            continue
        elif _is_ident(tok, "fn") and pending_proc_macro and i + 1 < n and tokens[i + 1].kind == "IDENT":
            fname = _strip_raw(tokens[i + 1].text)
            if fname in _SHADOWABLE_MACROS:
                violations.append((tokens[i + 1].line, f"#[proc_macro] fn {fname}"))
            pending_macro_use = pending_proc_macro = pending_pub = False
        elif _is_ident(tok, "mod") and i + 1 < n and tokens[i + 1].kind == "IDENT":
            mname = _strip_raw(tokens[i + 1].text)
            if mname in _STD_PREFIXES:
                violations.append((tokens[i + 1].line, f"mod {mname}"))
            pending_macro_use = pending_proc_macro = pending_pub = False
        elif _is_ident(tok, "extern") and i + 2 < n and _is_ident(tokens[i + 1], "crate") and tokens[i + 2].kind == "IDENT":
            cname = _strip_raw(tokens[i + 2].text)
            if pending_macro_use:
                violations.append((tok.line, f"#[macro_use] extern crate {cname}"))
            if i + 4 < n and _is_ident(tokens[i + 3], "as") and tokens[i + 4].kind == "IDENT":
                alias = _strip_raw(tokens[i + 4].text)
                if alias in _STD_PREFIXES:
                    violations.append((tokens[i + 4].line, f"extern crate ... as {alias}"))
            pending_macro_use = pending_proc_macro = pending_pub = False
        elif _is_ident(tok, "use"):
            if i + 1 < n and tokens[i + 1].kind == "OP" and tokens[i + 1].text in ("<", "<<"):
                pending_macro_use = pending_proc_macro = pending_pub = False
                i = _skip_angle_brackets(tokens, i + 1, rel_path)
                continue
            j, has_semi = _scan_use_stmt_end(tokens, i + 1, rel_path)
            if has_semi:
                for ln, orig, bound, is_std_root in _parse_use_entries(tokens, i + 1, j, rel_path):
                    if bound in _STD_PREFIXES:
                        violations.append((ln, f"use ... {bound}"))
                    elif bound in _SHADOWABLE_MACROS and (not is_std_root or orig != bound):
                        prefix = "pub use" if pending_pub else "use"
                        violations.append((ln, f"{prefix} ... {bound}"))
                pending_macro_use = pending_proc_macro = pending_pub = False
                i = j + 1
            else:
                pending_macro_use = pending_proc_macro = pending_pub = False
                i = j
            continue
        elif tok.kind == "IDENT" and tok.text in ("unsafe", "const", "async", "default"):
            pass
        else:
            pending_macro_use = pending_proc_macro = pending_pub = False
        i += 1
    return tuple(violations)


def _is_forbidden_cfg_attr(attr_tokens: Sequence[_ATok]) -> bool:
    segs, _ = _parse_leading_path(attr_tokens, 0)
    norm = "::".join(segs)
    if norm not in ("cfg", "cfg_attr") and not norm.endswith(("::cfg", "::cfg_attr")):
        return False
    return not (
        len(attr_tokens) == 4
        and _is_ident(attr_tokens[0], "cfg")
        and _is_op(attr_tokens[1], "(")
        and _is_ident(attr_tokens[2], "test")
        and _is_op(attr_tokens[3], ")")
    )


def _has_should_panic_attr(attrs: Sequence[str]) -> bool:
    for raw in attrs:
        text = raw.strip()
        inner = text[2:-1].strip() if text.startswith("#[") and text.endswith("]") else text
        head = re.split(r"[\s(=]", inner, maxsplit=1)[0].lstrip(":")
        segs = [_strip_raw(s) for s in head.split("::") if s]
        if segs and segs[-1] == "should_panic" and (len(segs) == 1 or segs[0] in _STD_PREFIXES):
            return True
    return False


def _parse_sig_return_path(sig_source: str, rel_path: str) -> tuple[tuple[str, ...], bool]:
    """Parse the return type path of a Rust function signature; return `(segs, is_result_type)`."""
    if not sig_source.strip():
        return (), False
    tokens = _lex_rust(sig_source, rel_path=rel_path)
    i, n, arrow_idx = 0, len(tokens), -1
    while i < n:
        if _is_open(tokens[i]):
            i = _match_delim(tokens, i, rel_path) + 1
            continue
        if _is_op(tokens[i], "->"):
            arrow_idx = i
            break
        i += 1
    if arrow_idx == -1:
        return (), False
    ret_toks: list[_ATok] = []
    for tok in tokens[arrow_idx + 1 :]:
        if _is_ident(tok, "where"):
            break
        ret_toks.append(tok)
    return _is_result_type_path(ret_toks, rel_path)


def _signature_returns_result(sig_source: str, rel_path: str, *, shadowed_result: bool = False) -> bool:
    """Return True if a Rust function signature declares a non-shadowed `Result` return type."""
    segs, is_res = _parse_sig_return_path(sig_source, rel_path)
    if not is_res:
        return False
    if shadowed_result and not (len(segs) >= 2 and segs[0] in _STD_PREFIXES):
        return False
    return True


def _signature_uses_non_std_qualified_result(sig_source: str, rel_path: str) -> bool:
    """Return True if a function signature returns a non-std qualified `...::Result` path."""
    segs, is_res = _parse_sig_return_path(sig_source, rel_path)
    return is_res and len(segs) >= 2 and segs[0] not in _STD_PREFIXES


# --- Expression classification & tautology analysis ---


def _top_level_tokens(tokens: Sequence[_ATok], rel_path: str) -> list[_ATok]:
    out: list[_ATok] = []
    i, n = 0, len(tokens)
    while i < n:
        if _is_open(tokens[i]):
            i = _match_delim(tokens, i, rel_path) + 1
        else:
            out.append(tokens[i])
            i += 1
    return out


def _unwrap_parens(expr: Sequence[_ATok], rel_path: str) -> list[_ATok]:
    cur = list(expr)
    while len(cur) >= 2 and cur[0].kind == "OP" and cur[0].text in ("(", "{"):
        if _match_delim(cur, 0, rel_path) != len(cur) - 1:
            break
        inner = cur[1:-1]
        if not inner:
            break
        sep = "," if cur[0].text == "(" else ";"
        if any(_is_op(t, sep) for t in _top_level_tokens(inner, rel_path)):
            break
        cur = inner
    return cur


def _parse_leading_path(tokens: Sequence[_ATok], start: int = 0) -> tuple[tuple[str, ...], int]:
    """Parse an optional leading `::` and `::`-separated identifier path, skipping turbofish `::<...>`."""
    k, n = start, len(tokens)
    if k < n and _is_op(tokens[k], "::"):
        k += 1
    segs: list[str] = []
    while k < n and tokens[k].kind == "IDENT":
        segs.append(_strip_raw(tokens[k].text))
        k += 1
        if k < n and _is_op(tokens[k], "::"):
            if k + 1 < n and tokens[k + 1].kind == "OP" and tokens[k + 1].text in ("<", "<<"):
                k = _skip_angle_brackets(tokens, k + 1, "<path>")
                if k < n and _is_op(tokens[k], "::"):
                    k += 1
                    continue
                break
            k += 1
            continue
        break
    return tuple(segs), k


def _parse_ctor_path(tokens: Sequence[_ATok], start: int = 0, rel_path: str = "<path>") -> tuple[tuple[str, ...], int]:
    """Parse a path or UFCS qualified constructor path `<Type>::Ok`/`Err`/`Some`/`None`."""
    n = len(tokens)
    if start < n and tokens[start].kind == "OP" and tokens[start].text in ("<", "<<"):
        k, depth = start + 1, (2 if tokens[start].text == "<<" else 1)
        while k < n and depth > 0:
            if _is_open(tokens[k]):
                k = _match_delim(tokens, k, rel_path) + 1
                continue
            if tokens[k].kind == "OP":
                if tokens[k].text == "<":
                    depth += 1
                elif tokens[k].text == "<<":
                    depth += 2
                elif tokens[k].text == ">":
                    depth -= 1
                elif tokens[k].text == ">>":
                    depth -= 2
            k += 1
        if depth == 0 and k < n and _is_op(tokens[k], "::"):
            return _parse_leading_path(tokens, k + 1)
        return (), start
    return _parse_leading_path(tokens, start)


def _is_std_or_bare_macro(segs: tuple[str, ...], target: frozenset[str]) -> str | None:
    if segs and segs[-1] in target and (len(segs) == 1 or (len(segs) == 2 and segs[0] in _STD_PREFIXES)):
        return segs[-1]
    return None


def _is_option_result_ctor(segs: tuple[str, ...], ctor_aliases: dict[str, str] | None = None) -> str | None:
    if not segs:
        return None
    if len(segs) == 1 and ctor_aliases and segs[0] in ctor_aliases:
        return ctor_aliases[segs[0]]
    if segs[-1] in _RESULT_LITERAL_CTORS:
        return segs[-1]
    return None


def _looks_like_closure_start_toks(expr: Sequence[_ATok], idx: int) -> bool:
    if idx == 0:
        return True
    prev = expr[idx - 1]
    return (prev.kind == "OP" and prev.text in ("(", "[", "{", ",", "=", ";", ":", "=>", "->", "!", "&")) or (
        prev.kind == "IDENT" and prev.text in ("return", "move", "async")
    )


def _skip_closure_toks(expr: Sequence[_ATok], pipe_idx: int, rel_path: str) -> int:
    n = len(expr)
    j = pipe_idx + 1
    if expr[pipe_idx].text != "||":
        while j < n and not _is_op(expr[j], "|"):
            j = (_match_delim(expr, j, rel_path) + 1) if _is_open(expr[j]) else (j + 1)
        j += 1
    if j < n and _is_op(expr[j], "->"):
        j += 1
        while j < n and not _is_op(expr[j], "{"):
            j = (_match_delim(expr, j, rel_path) + 1) if _is_open(expr[j]) else (j + 1)
    if j < n and _is_op(expr[j], "{"):
        return _match_delim(expr, j, rel_path) + 1
    while j < n and not (expr[j].kind == "OP" and expr[j].text in (",", ";")):
        j = (_match_delim(expr, j, rel_path) + 1) if _is_open(expr[j]) else (j + 1)
    return j


def _find_lowest_prec_binary_op(expr: Sequence[_ATok], ops: frozenset[str], rel_path: str, *, first: bool = False) -> int:
    """Return index of rightmost (or leftmost when `first=True`) top-level operator in `ops`, or -1."""
    found, i, n, angle = -1, 0, len(expr), 0
    while i < n:
        tok = expr[i]
        if _is_open(tok):
            i = _match_delim(expr, i, rel_path) + 1
            continue
        if angle == 0 and tok.kind == "OP" and tok.text in ("|", "||") and _looks_like_closure_start_toks(expr, i):
            i = _skip_closure_toks(expr, i, rel_path)
            continue
        if _is_op(tok, "::") and i + 1 < n and expr[i + 1].kind == "OP" and expr[i + 1].text in ("<", "<<"):
            angle += 2 if expr[i + 1].text == "<<" else 1
            i += 2
            continue
        if angle > 0 and tok.kind == "OP":
            if tok.text == "<":
                angle += 1
            elif tok.text == "<<":
                angle += 2
            elif tok.text == ">":
                angle -= 1
            elif tok.text == ">>":
                angle = max(0, angle - 2)
            i += 1
            continue
        if angle == 0 and tok.kind == "OP" and tok.text in ops and i > 0:
            prev = expr[i - 1]
            if first or tok.text not in _UNARY_PREFIX_OPS or prev.kind != "OP" or prev.text in _CLOSE_DELIMS or prev.text in ("?", ">", ">>"):
                if first:
                    return i
                found = i
        i += 1
    return found


def _find_first_top_level_op(expr: Sequence[_ATok], ops: frozenset[str], rel_path: str) -> int:
    return _find_lowest_prec_binary_op(expr, ops, rel_path, first=True)


def _split_top_level_logical(expr: Sequence[_ATok], op: str, rel_path: str) -> list[list[_ATok]]:
    return _split_top_level(expr, op, rel_path, skip_closures=True)


def _strip_ref_and_parens(expr: Sequence[_ATok], rel_path: str) -> list[_ATok]:
    cur = _unwrap_parens(expr, rel_path)
    while cur:
        if _is_op(cur[0], "&"):
            cur = cur[2:] if (len(cur) > 2 and _is_ident(cur[1], "mut")) else cur[1:]
            cur = _unwrap_parens(cur, rel_path)
            continue
        break
    return cur


def _strip_iter_method(expr: Sequence[_ATok], rel_path: str) -> tuple[list[_ATok], bool]:
    cur = _unwrap_parens(expr, rel_path)
    saw_iter_mut = False
    while (
        len(cur) >= 5
        and _is_op(cur[-4], ".")
        and cur[-3].kind == "IDENT"
        and cur[-3].text in _ITER_METHODS
        and _is_op(cur[-2], "(")
        and _is_op(cur[-1], ")")
    ):
        if cur[-3].text == "iter_mut":
            saw_iter_mut = True
        cur = _unwrap_parens(cur[:-4], rel_path)
    return cur, saw_iter_mut


def _find_block_open_toks(tokens: Sequence[_ATok], start: int, rel_path: str) -> int:
    i, n = start, len(tokens)
    while i < n:
        if _is_op(tokens[i], "{"):
            return i
        i = (_match_delim(tokens, i, rel_path) + 1) if _is_open(tokens[i]) else (i + 1)
    return -1


def _parse_if_expr(
    tokens: Sequence[_ATok], rel_path: str
) -> tuple[list[tuple[list[_ATok], list[_ATok]]], list[_ATok] | None] | None:
    """Parse a standalone `if ... { ... } [else if ... { ... }]* [else { ... }]` expression."""
    if not tokens or not _is_ident(tokens[0], "if"):
        return None
    branches: list[tuple[list[_ATok], list[_ATok]]] = []
    else_body: list[_ATok] | None = None
    i, n = 0, len(tokens)
    while i < n and _is_ident(tokens[i], "if"):
        ob = _find_block_open_toks(tokens, i + 1, rel_path)
        if ob == -1:
            return None
        cb = _match_delim(tokens, ob, rel_path)
        branches.append((list(tokens[i + 1 : ob]), list(tokens[ob : cb + 1])))
        i = cb + 1
        if i < n and _is_ident(tokens[i], "else"):
            nxt = i + 1
            if nxt < n and _is_ident(tokens[nxt], "if"):
                i = nxt
                continue
            if nxt < n and _is_op(tokens[nxt], "{"):
                ecb = _match_delim(tokens, nxt, rel_path)
                else_body = list(tokens[nxt : ecb + 1])
                i = ecb + 1
                break
            return None
        break
    return (branches, else_body) if i == n else None


def _parse_match_arms(arms: Sequence[_ATok], rel_path: str) -> list[tuple[list[_ATok], bool, list[_ATok]]]:
    """Parse match arm tokens into `(pat_tokens, is_block, body_tokens)` triples, dropping forbidden-cfg arms."""
    out: list[tuple[list[_ATok], bool, list[_ATok]]] = []
    j, m = 0, len(arms)
    while j < m:
        skip_cfg = False
        while j < m and arms[j].kind == "ATTR":
            close = _match_delim(arms, j, rel_path)
            if arms[j].text == "#![" and _is_forbidden_cfg_attr(arms[j + 1 : close]):
                return []
            skip_cfg = skip_cfg or _is_forbidden_cfg_attr(arms[j + 1 : close])
            j = close + 1
        if j >= m:
            break
        k = j
        while k < m and not _is_op(arms[k], "=>"):
            k = (_match_delim(arms, k, rel_path) + 1) if _is_open(arms[k]) else (k + 1)
        if k >= m:
            break
        pat, bstart = list(arms[j:k]), k + 1
        if bstart >= m:
            break
        if _is_op(arms[bstart], "{"):
            bend = _match_delim(arms, bstart, rel_path)
            if not skip_cfg:
                out.append((pat, True, list(arms[bstart : bend + 1])))
            j = bend + 2 if (bend + 1 < m and _is_op(arms[bend + 1], ",")) else (bend + 1)
        else:
            e, angle = bstart, 0
            while e < m:
                if _is_open(arms[e]):
                    e = _match_delim(arms, e, rel_path) + 1
                    continue
                if _is_op(arms[e], "::") and e + 1 < m and arms[e + 1].kind == "OP" and arms[e + 1].text in ("<", "<<"):
                    angle += 2 if arms[e + 1].text == "<<" else 1
                    e += 2
                    continue
                if angle > 0 and arms[e].kind == "OP":
                    if arms[e].text == "<":
                        angle += 1
                    elif arms[e].text == "<<":
                        angle += 2
                    elif arms[e].text == ">":
                        angle -= 1
                    elif arms[e].text == ">>":
                        angle = max(0, angle - 2)
                    e += 1
                    continue
                if angle == 0 and _is_op(arms[e], ","):
                    break
                e += 1
            if not skip_cfg:
                out.append((pat, False, list(arms[bstart:e])))
            j = e + 1
    return out


def _parse_match_expr(
    tokens: Sequence[_ATok], rel_path: str
) -> tuple[list[_ATok], list[tuple[list[_ATok], bool, list[_ATok]]]] | None:
    """Parse a standalone `match <scrut> { ... }` expression."""
    if not tokens or not _is_ident(tokens[0], "match"):
        return None
    ob = _find_block_open_toks(tokens, 1, rel_path)
    if ob == -1:
        return None
    cb = _match_delim(tokens, ob, rel_path)
    if cb != len(tokens) - 1:
        return None
    return list(tokens[1:ob]), _parse_match_arms(tokens[ob + 1 : cb], rel_path)


def _split_pat_guard(pat: Sequence[_ATok], rel_path: str) -> tuple[list[_ATok], list[_ATok] | None]:
    i, n = 0, len(pat)
    while i < n:
        if _is_open(pat[i]):
            i = _match_delim(pat, i, rel_path) + 1
            continue
        if _is_ident(pat[i], "if"):
            return list(pat[:i]), list(pat[i + 1 :])
        i += 1
    return list(pat), None


def _strip_pat_type_annot(pat: Sequence[_ATok], rel_path: str) -> list[_ATok]:
    cidx = _find_lowest_prec_binary_op(pat, frozenset({":"}), rel_path)
    return list(pat[:cidx]) if cidx != -1 else list(pat)


def _extract_scrut_ctor(
    scrut: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> tuple[str | None, list[_ATok] | None]:
    cur = _strip_ref_and_parens(scrut, rel_path)
    if not cur:
        return None, None
    if len(cur) == 1 and cur[0].kind == "IDENT":
        b = literal_vars.get(cur[0].text)
        if b is not None and b.ctor is not None:
            return b.ctor, list(b.ctor_inner)
    segs, after = _parse_ctor_path(cur, 0, rel_path)
    ctor = _is_option_result_ctor(segs, ctor_aliases)
    if ctor == "None" and after == len(cur):
        return "None", []
    if ctor in ("Some", "Ok", "Err") and after < len(cur) and _is_op(cur[after], "(") and _match_delim(cur, after, rel_path) == len(cur) - 1:
        return ctor, list(cur[after + 1 : -1])
    return None, None


def _parse_num_literal(text: str) -> int | float | None:
    low = text.lower()
    if low.startswith(("0x", "0b", "0o")):
        cleaned = re.sub(r"[iu](?:8|16|32|64|128|size)$", "", text).replace("_", "")
        try:
            return int(cleaned, 0)
        except ValueError:
            return None
    cleaned = re.sub(r"(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))$", "", text).replace("_", "")
    if "." in cleaned or "e" in cleaned.lower():
        try:
            val = float(cleaned)
        except ValueError:
            return None
        return val if (val == val and val not in (float("inf"), float("-inf"))) else None
    try:
        return int(cleaned, 0)
    except ValueError:
        return None


def _decode_simple_string(text: str) -> str | None:
    if text.startswith(('b"', 'c"', "br", "cr", "b'")):
        return None
    if text.startswith("r"):
        q = text.find('"')
        return text[q + 1 : len(text) - q] if q != -1 else None
    if text.startswith('"') and text.endswith('"') and "\\" not in text:
        return text[1:-1]
    if text.startswith("'") and text.endswith("'") and len(text) == 3 and "\\" not in text:
        return text[1:-1]
    return None


def _is_known_nonempty_literal_iter(
    it: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> bool:
    """Return True only when a pure-literal `for` iterator is demonstrably non-empty."""
    cur = _strip_ref_and_parens(it, rel_path)
    if not cur:
        return False
    if len(cur) == 1 and cur[0].kind == "IDENT":
        b = literal_vars.get(cur[0].text)
        return bool(b.nonempty_iter) if b is not None else False
    if _is_op(cur[0], "[") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        inner = cur[1:-1]
        if not inner:
            return False
        semi = _split_top_level(inner, ";", rel_path)
        if len(semi) == 2:
            cnt = _eval_const_scalar(semi[1], literal_vars, rel_path, ctor_aliases)
            return type(cnt) is int and cnt > 0
        return bool([e for e in _split_top_level(inner, ",", rel_path) if e])
    rng = _find_lowest_prec_binary_op(cur, frozenset({"..", "..="}), rel_path)
    if rng != -1:
        lo = _eval_const_scalar(cur[:rng], literal_vars, rel_path, ctor_aliases)
        hi = _eval_const_scalar(cur[rng + 1 :], literal_vars, rel_path, ctor_aliases)
        if type(lo) is int and type(hi) is int:
            return (lo < hi) if cur[rng].text == ".." else (lo <= hi)
        return False
    ctor, _ = _extract_scrut_ctor(cur, literal_vars, rel_path, ctor_aliases)
    return ctor in ("Some", "Ok")


def _make_literal_binding(
    expr: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> _LiteralBinding:
    scalar = _eval_const_scalar(expr, literal_vars, rel_path, ctor_aliases)
    nonempty = _is_known_nonempty_literal_iter(expr, literal_vars, rel_path, ctor_aliases)
    ctor, ctor_inner = _extract_scrut_ctor(expr, literal_vars, rel_path, ctor_aliases)
    return _LiteralBinding(
        scalar=scalar,
        nonempty_iter=nonempty,
        ctor=ctor,
        ctor_inner=tuple(ctor_inner) if ctor_inner else (),
    )


def _trunc_div(lv: int, rv: int) -> int:
    """Exact integer division truncated toward zero (matching Rust integer `/`)."""
    q = abs(lv) // abs(rv)
    return -q if ((lv < 0) ^ (rv < 0)) else q


def _match_cfg_macro(tokens: Sequence[_ATok], idx: int, rel_path: str) -> tuple[bool, bool, int]:
    """Check for `[::][std|core::]cfg!(...)` at `idx`; return `(is_cfg_macro, is_exact_test, end_idx)`."""
    n = len(tokens)
    if idx >= n or (tokens[idx].kind != "IDENT" and not _is_op(tokens[idx], "::")):
        return False, False, idx
    segs, after = _parse_leading_path(tokens, idx)
    if _is_std_or_bare_macro(segs, frozenset({"cfg"})) is None:
        return False, False, idx
    if after + 1 < n and _is_op(tokens[after], "!") and _is_open(tokens[after + 1]):
        close = _match_delim(tokens, after + 1, rel_path)
        inner = tokens[after + 2 : close]
        is_exact_test = len(inner) == 1 and _is_ident(inner[0], "test")
        return True, is_exact_test, close + 1
    return False, False, idx


def _has_forbidden_cfg_macro(expr: Sequence[_ATok], rel_path: str) -> bool:
    """Return True if `expr` invokes a non-`cfg!(test)` `cfg!(...)` macro outside closures."""
    i, n = 0, len(expr)
    while i < n:
        tok = expr[i]
        if tok.kind == "ATTR":
            i = _match_delim(expr, i, rel_path) + 1
            continue
        if tok.kind == "OP" and tok.text in ("|", "||") and _looks_like_closure_start_toks(expr, i):
            i = _skip_closure_toks(expr, i, rel_path)
            continue
        if tok.kind == "IDENT" or _is_op(tok, "::"):
            is_cfg, is_test, end = _match_cfg_macro(expr, i, rel_path)
            if is_cfg:
                if not is_test:
                    return True
                i = end
                continue
        i += 1
    return False


def _apply_compound_assign(cur_binding: _LiteralBinding, op: str, rhs: Sequence[_ATok], literal_vars: dict[str, _LiteralBinding], rel_path: str, ctor_aliases: dict[str, str] | None = None) -> _LiteralBinding:
    fn = _COMPOUND_ARITH_OPS.get(op)
    lv = cur_binding.scalar
    rv = _eval_const_scalar(rhs, literal_vars, rel_path, ctor_aliases)
    if fn is not None and isinstance(lv, (int, float)) and not isinstance(lv, bool) and isinstance(rv, (int, float)) and not isinstance(rv, bool) and type(lv) is type(rv):
        return _LiteralBinding(scalar=fn(lv, rv))
    if op == "/=" and isinstance(lv, (int, float)) and not isinstance(lv, bool) and isinstance(rv, (int, float)) and not isinstance(rv, bool) and type(lv) is type(rv) and rv != 0:
        return _LiteralBinding(scalar=(_trunc_div(lv, rv) if type(lv) is int else (lv / rv)))
    return _LiteralBinding()


def _bind_literal_pat(
    pat: Sequence[_ATok],
    scrut: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> dict[str, _LiteralBinding]:
    """Extract literal bindings for pattern variables bound against a pure-literal scrutinee."""
    out: dict[str, _LiteralBinding] = {}
    p = _strip_ref_and_parens(_strip_pat_type_annot(pat, rel_path), rel_path)
    s = _strip_ref_and_parens(scrut, rel_path)
    if not p:
        return out
    alts = [a for a in _split_top_level(p, "|", rel_path) if a]
    if len(alts) > 1:
        for nm in _extract_pattern_idents(p, rel_path)[0]:
            out[nm] = _LiteralBinding()
        return out
    # Handle `v @ subpat`
    at_idx = _find_first_top_level_op(p, frozenset({"@"}), rel_path)
    if at_idx != -1:
        for nm in _extract_pattern_idents(p[:at_idx], rel_path)[0]:
            out[nm] = _make_literal_binding(scrut, literal_vars, rel_path, ctor_aliases)
        out.update(_bind_literal_pat(p[at_idx + 1 :], scrut, literal_vars, rel_path, ctor_aliases))
        return out
    # Simple single binding (`x`, `mut x`, `ref x`, `ref mut x`)
    head = list(p)
    while head and head[0].kind == "IDENT" and head[0].text in ("mut", "ref"):
        head = head[1:]
    if len(head) == 1 and head[0].kind == "IDENT":
        name = _strip_raw(head[0].text)
        if name != "_" and name not in ("true", "false", "None") and (not ctor_aliases or name not in ctor_aliases) and (name[0].islower() or name[0] == "_"):
            out[head[0].text] = _make_literal_binding(scrut, literal_vars, rel_path, ctor_aliases)
            return out
    # Ctor pattern `Some(inner)` / `Ok(inner)` / `Err(inner)`
    psegs, pafter = _parse_ctor_path(p, 0, rel_path)
    pctor = _is_option_result_ctor(psegs, ctor_aliases)
    if pctor in ("Some", "Ok", "Err") and pafter < len(p) and _is_op(p[pafter], "(") and _match_delim(p, pafter, rel_path) == len(p) - 1:
        sctor, sinner = _extract_scrut_ctor(scrut, literal_vars, rel_path, ctor_aliases)
        if sctor == pctor and sinner is not None:
            return _bind_literal_pat(p[pafter + 1 : -1], sinner, literal_vars, rel_path, ctor_aliases)
    # Tuple pattern `(p1, p2)` against `(s1, s2)`
    if _is_op(p[0], "(") and _match_delim(p, 0, rel_path) == len(p) - 1 and s and _is_op(s[0], "(") and _match_delim(s, 0, rel_path) == len(s) - 1:
        pelems = [e for e in _split_top_level(p[1:-1], ",", rel_path) if e]
        selems = [e for e in _split_top_level(s[1:-1], ",", rel_path) if e]
        if len(pelems) == len(selems) and not any(len(e) == 1 and _is_op(e[0], "..") for e in pelems):
            for pe, se in zip(pelems, selems):
                out.update(_bind_literal_pat(pe, se, literal_vars, rel_path, ctor_aliases))
            return out
    for nm in _extract_pattern_idents(p, rel_path)[0]:
        out[nm] = _LiteralBinding()
    return out


def _match_pat_no_guard(
    pat: Sequence[_ATok],
    scrut: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> str:
    alts = [a for a in _split_top_level(pat, "|", rel_path) if a]
    if not alts:
        return "unknown"
    if len(alts) > 1:
        results = [_match_pat_no_guard(a, scrut, literal_vars, rel_path, ctor_aliases) for a in alts]
        if "match" in results:
            return "match"
        if all(r == "no_match" for r in results):
            return "no_match"
        return "unknown"

    p = _strip_ref_and_parens(alts[0], rel_path)
    s = _strip_ref_and_parens(scrut, rel_path)
    if not p:
        return "unknown"

    at_idx = _find_first_top_level_op(p, frozenset({"@"}), rel_path)
    if at_idx != -1:
        return _match_pat_no_guard(p[at_idx + 1 :], scrut, literal_vars, rel_path, ctor_aliases)

    if len(p) == 1 and _is_op(p[0], ".."):
        return "match"
    head = list(p)
    while head and head[0].kind == "IDENT" and head[0].text in ("mut", "ref"):
        head = head[1:]
    if len(head) == 1 and head[0].kind == "IDENT":
        name = _strip_raw(head[0].text)
        if name == "_":
            return "match"
        if name not in ("true", "false", "None") and (not ctor_aliases or name not in ctor_aliases) and (name[0].islower() or name[0] == "_"):
            return "match"

    # Range patterns (`lo..=hi`, `lo..hi`, `..=hi`, `..hi`, `lo..`).
    rng_idx = -1
    k, plen = 0, len(p)
    while k < plen:
        if _is_open(p[k]):
            k = _match_delim(p, k, rel_path) + 1
            continue
        if p[k].kind == "OP" and p[k].text in ("..", "..="):
            rng_idx = k
            break
        k += 1
    if rng_idx != -1:
        sv = _eval_const_scalar(scrut, literal_vars, rel_path, ctor_aliases)
        if sv is None or isinstance(sv, bool):
            return "unknown"
        lo_toks, hi_toks = p[:rng_idx], p[rng_idx + 1 :]
        lo = _eval_const_scalar(lo_toks, literal_vars, rel_path, ctor_aliases) if lo_toks else None
        hi = _eval_const_scalar(hi_toks, literal_vars, rel_path, ctor_aliases) if hi_toks else None
        if (lo_toks and (lo is None or type(lo) is not type(sv))) or (hi_toks and (hi is None or type(hi) is not type(sv))):
            return "unknown"
        lo_ok = lo is None or sv >= lo
        hi_ok = hi is None or (sv <= hi if p[rng_idx].text == "..=" else sv < hi)
        return "match" if (lo_ok and hi_ok) else "no_match"

    # Option / Result constructor patterns.
    psegs, pafter = _parse_ctor_path(p, 0, rel_path)
    pctor = _is_option_result_ctor(psegs, ctor_aliases)
    if pctor is not None and (pctor == "None" or (pafter < len(p) and _is_op(p[pafter], "(") and _match_delim(p, pafter, rel_path) == len(p) - 1)):
        sctor, sinner = _extract_scrut_ctor(scrut, literal_vars, rel_path, ctor_aliases)
        if sctor is None:
            return "unknown"
        if pctor != sctor:
            return "no_match"
        if pctor == "None":
            return "match"
        if sinner is None:
            return "unknown"
        return _match_pat_no_guard(p[pafter + 1 : -1], sinner, literal_vars, rel_path, ctor_aliases)

    # Unit `()` and tuple patterns `(p1, p2, ...)`.
    if len(p) == 2 and _is_op(p[0], "(") and _is_op(p[1], ")"):
        return "match" if (len(s) == 2 and _is_op(s[0], "(") and _is_op(s[1], ")")) else "unknown"
    if _is_op(p[0], "(") and _match_delim(p, 0, rel_path) == len(p) - 1:
        pelems = [e for e in _split_top_level(p[1:-1], ",", rel_path) if e]
        if s and _is_op(s[0], "(") and _match_delim(s, 0, rel_path) == len(s) - 1:
            selems = [e for e in _split_top_level(s[1:-1], ",", rel_path) if e]
            dd = next((idx for idx, e in enumerate(pelems) if len(e) == 1 and _is_op(e[0], "..")), -1)
            if dd != -1:
                prefix, suffix = pelems[:dd], pelems[dd + 1 :]
                if len(selems) < len(prefix) + len(suffix):
                    return "no_match"
                pairs = list(zip(prefix, selems[: len(prefix)])) + (list(zip(suffix, selems[-len(suffix) :])) if suffix else [])
            else:
                if len(pelems) != len(selems):
                    return "no_match"
                pairs = list(zip(pelems, selems))
            res_list = [_match_pat_no_guard(pe, se, literal_vars, rel_path, ctor_aliases) for pe, se in pairs]
            if "no_match" in res_list:
                return "no_match"
            return "match" if all(r == "match" for r in res_list) else "unknown"
        return "unknown"

    # Scalar literals (bool, int, float, str/char, or const scalar ident).
    pv = _eval_const_scalar(p, literal_vars, rel_path, ctor_aliases)
    sv = _eval_const_scalar(scrut, literal_vars, rel_path, ctor_aliases)
    if pv is not None and sv is not None and type(pv) is type(sv):
        return "match" if pv == sv else "no_match"
    return "unknown"


def _literal_pattern_match(
    pat: Sequence[_ATok],
    scrut: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> str:
    """Return `'match'`, `'no_match'`, or `'unknown'` for matching `pat` (with optional `if` guard) against `scrut`."""
    pat_only, guard = _split_pat_guard(pat, rel_path)
    base = _match_pat_no_guard(pat_only, scrut, literal_vars, rel_path, ctor_aliases)
    if base != "match" or guard is None:
        return base
    gvars = dict(literal_vars)
    gvars.update(_bind_literal_pat(pat_only, scrut, literal_vars, rel_path, ctor_aliases))
    gval = _eval_const_bool(guard, gvars, rel_path, ctor_aliases)
    if gval is True:
        return "match"
    if gval is False:
        return "no_match"
    return "unknown"


def _eval_if_cond_const(
    cond: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> tuple[bool | None, bool, dict[str, _LiteralBinding]]:
    """Evaluate an `if` condition or `&&` let-chain for constant truthiness.

    Returns `(const_val, has_unknown_literal, extra_then_bindings)`.
    """
    clauses = _split_top_level_logical(cond, "&&", rel_path)
    chain_vars = dict(literal_vars)
    extra_bindings: dict[str, _LiteralBinding] = {}
    all_true = True
    has_unknown_lit = False
    for cl in clauses:
        cl_u = _unwrap_parens(cl, rel_path)
        if not cl_u:
            all_true = False
            continue
        if _is_ident(cl_u[0], "let"):
            eq_idx = _find_first_top_level_op(cl_u, frozenset({"="}), rel_path)
            if eq_idx == -1:
                all_true = False
                continue
            pat, scrut = cl_u[1:eq_idx], cl_u[eq_idx + 1 :]
            if _is_pure_literal_expr(scrut, chain_vars, rel_path, ctor_aliases):
                mres = _literal_pattern_match(_strip_pat_type_annot(pat, rel_path), scrut, chain_vars, rel_path, ctor_aliases)
                if mres == "no_match":
                    return False, False, {}
                if mres == "match":
                    bound = _bind_literal_pat(pat, scrut, chain_vars, rel_path, ctor_aliases)
                    chain_vars.update(bound)
                    extra_bindings.update(bound)
                else:
                    all_true = False
                    has_unknown_lit = True
            else:
                if not _is_irrefutable_pattern(_strip_pat_type_annot(pat, rel_path), rel_path):
                    all_true = False
                for nm in _extract_pattern_idents(pat, rel_path)[0]:
                    chain_vars.pop(nm, None)
        else:
            cv = _eval_const_bool(cl_u, chain_vars, rel_path, ctor_aliases)
            if cv is False:
                return False, False, {}
            if cv is not True:
                all_true = False
                if _is_pure_literal_expr(cl_u, chain_vars, rel_path, ctor_aliases):
                    has_unknown_lit = True
    return (True if all_true else None), has_unknown_lit, extra_bindings


def _step_literal_block_stmts(
    stmts: Sequence[Sequence[_ATok]],
    bvars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None,
    *,
    strict: bool,
) -> bool:
    """Step through non-tail statements of a block expression; return False if `strict` and any stmt is non-literal."""
    for stmt in stmts:
        if not stmt:
            continue
        if _is_ident(stmt[0], "let"):
            eq_idx = _find_first_top_level_op(stmt[1:], frozenset({"="}), rel_path)
            if eq_idx == -1:
                for nm in _extract_pattern_idents(stmt[1:], rel_path)[0]:
                    bvars.pop(nm, None)
                continue
            pat, init = stmt[1 : 1 + eq_idx], stmt[1 + eq_idx + 1 :]
            names, is_simple = _extract_pattern_idents(pat, rel_path)
            if _is_pure_literal_expr(init, bvars, rel_path, ctor_aliases):
                if is_simple:
                    bvars[names[0]] = _make_literal_binding(init, bvars, rel_path, ctor_aliases)
                else:
                    bvars.update(_bind_literal_pat(pat, init, bvars, rel_path, ctor_aliases))
            elif strict:
                return False
            else:
                for nm in names:
                    bvars.pop(nm, None)
        elif _is_ident(stmt[0], "const") and len(stmt) >= 4 and stmt[1].kind == "IDENT":
            eq_idx = _find_first_top_level_op(stmt[1:], frozenset({"="}), rel_path)
            if eq_idx == -1:
                if strict:
                    return False
                continue
            init = stmt[2 + eq_idx :]
            if _is_pure_literal_expr(init, bvars, rel_path, ctor_aliases):
                bvars[stmt[1].text] = _make_literal_binding(init, bvars, rel_path, ctor_aliases)
            elif strict:
                return False
            else:
                bvars.pop(stmt[1].text, None)
        else:
            aidx = _find_first_top_level_op(stmt, _ASSIGN_OPS, rel_path)
            if aidx != -1:
                lhs = _unwrap_parens(stmt[:aidx], rel_path)
                rhs = stmt[aidx + 1 :]
                op = stmt[aidx].text
                if len(lhs) == 1 and lhs[0].kind == "IDENT" and _is_pure_literal_expr(rhs, bvars, rel_path, ctor_aliases):
                    nm = lhs[0].text
                    if op == "=":
                        bvars[nm] = _make_literal_binding(rhs, bvars, rel_path, ctor_aliases)
                        continue
                    if nm in bvars:
                        bvars[nm] = _apply_compound_assign(bvars[nm], op, rhs, bvars, rel_path, ctor_aliases)
                        continue
                if strict:
                    return False
                for t in lhs:
                    if t.kind == "IDENT":
                        bvars.pop(t.text, None)
                continue
            if strict and not _is_pure_literal_expr(stmt, bvars, rel_path, ctor_aliases):
                return False
    return True


def _eval_const_scalar(
    expr: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> Any:
    """Evaluate simple constant bool/int/float/str expressions for tautology and dead-branch detection."""
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return None
    if len(cur) == 1:
        tok = cur[0]
        if tok.kind == "IDENT":
            if tok.text == "true":
                return True
            if tok.text == "false":
                return False
            b = literal_vars.get(tok.text)
            return b.scalar if b is not None else None
        if tok.kind == "NUMBER":
            return _parse_num_literal(tok.text)
        if tok.kind == "STRING":
            return _decode_simple_string(tok.text)
        return None

    # Block `{ let mut x = false; x = true; x }`.
    if _is_op(cur[0], "{") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        stmts = _split_top_level(cur[1:-1], ";", rel_path)
        if not stmts:
            return None
        bvars = dict(literal_vars)
        _step_literal_block_stmts(stmts[:-1], bvars, rel_path, ctor_aliases, strict=False)
        return _eval_const_scalar(stmts[-1], bvars, rel_path, ctor_aliases) if stmts[-1] else None

    # `if <cond> { ... } [else if ... { ... }]* else { ... }` expression.
    if _is_ident(cur[0], "if"):
        parsed_if = _parse_if_expr(cur, rel_path)
        if parsed_if is None:
            return None
        branches, else_body = parsed_if
        if else_body is None:
            return None
        reachable_vals: list[Any] = []
        for cond, body in branches:
            cval, _, extra = _eval_if_cond_const(cond, literal_vars, rel_path, ctor_aliases)
            if cval is True:
                bvars = dict(literal_vars)
                bvars.update(extra)
                val = _eval_const_scalar(body, bvars, rel_path, ctor_aliases)
                if not reachable_vals:
                    return val
                if val is None:
                    return None
                reachable_vals.append(val)
                return reachable_vals[0] if all(type(v) is type(reachable_vals[0]) and v == reachable_vals[0] for v in reachable_vals) else None
            if cval is False:
                continue
            bvars = dict(literal_vars)
            for cl in _split_top_level_logical(cond, "&&", rel_path):
                cl_u = _unwrap_parens(cl, rel_path)
                if cl_u and _is_ident(cl_u[0], "let"):
                    eq = _find_first_top_level_op(cl_u, frozenset({"="}), rel_path)
                    if eq != -1:
                        for nm in _extract_pattern_idents(cl_u[1:eq], rel_path)[0]:
                            bvars.pop(nm, None)
            val = _eval_const_scalar(body, bvars, rel_path, ctor_aliases)
            if val is None:
                return None
            reachable_vals.append(val)
        eval_else = _eval_const_scalar(else_body, literal_vars, rel_path, ctor_aliases)
        if eval_else is None:
            return None
        reachable_vals.append(eval_else)
        first = reachable_vals[0]
        return first if all(type(v) is type(first) and v == first for v in reachable_vals) else None

    # `match <scrut> { ... }` expression.
    if _is_ident(cur[0], "match"):
        parsed_m = _parse_match_expr(cur, rel_path)
        if parsed_m is None:
            return None
        scrut, arms = parsed_m
        if not arms:
            return None
        if _is_pure_literal_expr(scrut, literal_vars, rel_path, ctor_aliases):
            unknown_vals: list[Any] = []
            saw_unknown = False
            for pat, _, body in arms:
                mres = _literal_pattern_match(pat, scrut, literal_vars, rel_path, ctor_aliases)
                if mres == "no_match":
                    continue
                avars = dict(literal_vars)
                pat_only, _ = _split_pat_guard(pat, rel_path)
                avars.update(_bind_literal_pat(pat_only, scrut, literal_vars, rel_path, ctor_aliases))
                val = _eval_const_scalar(body, avars, rel_path, ctor_aliases)
                if mres == "match":
                    if not saw_unknown:
                        return val
                    if val is None:
                        return None
                    unknown_vals.append(val)
                    first = unknown_vals[0]
                    return first if all(type(v) is type(first) and v == first for v in unknown_vals) else None
                saw_unknown = True
                if val is None:
                    return None
                unknown_vals.append(val)
            if unknown_vals:
                first = unknown_vals[0]
                return first if all(type(v) is type(first) and v == first for v in unknown_vals) else None
            return None
        # Behavioral scrutinee: constant only if all reachable arms yield the same constant scalar.
        vals: list[Any] = []
        for pat, _, body in arms:
            pat_only, guard = _split_pat_guard(pat, rel_path)
            avars = dict(literal_vars)
            for nm in _extract_pattern_idents(pat_only, rel_path)[0]:
                avars.pop(nm, None)
            if guard is not None and _eval_const_bool(guard, avars, rel_path, ctor_aliases) is False:
                continue
            val = _eval_const_scalar(body, avars, rel_path, ctor_aliases)
            if val is None:
                return None
            vals.append(val)
            if guard is None and _is_irrefutable_pattern(pat_only, rel_path):
                break
        if vals:
            first = vals[0]
            return first if all(type(v) is type(first) and v == first for v in vals) else None
        return None

    is_cfg, is_test, cfg_end = _match_cfg_macro(cur, 0, rel_path)
    if is_cfg and cfg_end == len(cur):
        return True if is_test else None
    for op_group in (frozenset({"||"}), frozenset({"&&"}), _CMP_OPS, frozenset({"+", "-"}), frozenset({"*", "/"})):
        idx = _find_lowest_prec_binary_op(cur, op_group, rel_path)
        if idx == -1:
            continue
        op = cur[idx].text
        lv = _eval_const_scalar(cur[:idx], literal_vars, rel_path, ctor_aliases)
        rv = _eval_const_scalar(cur[idx + 1 :], literal_vars, rel_path, ctor_aliases)
        if op == "||":
            return True if (lv is True or rv is True) else (False if (lv is False and rv is False) else None)
        if op == "&&":
            return False if (lv is False or rv is False) else (True if (lv is True and rv is True) else None)
        if lv is None or rv is None or type(lv) is not type(rv):
            return None
        if op == "==":
            return lv == rv
        if op == "!=":
            return lv != rv
        if isinstance(lv, (int, float)) and not isinstance(lv, bool):
            if op == "/":
                if rv == 0:
                    return None
                return _trunc_div(lv, rv) if type(lv) is int else (lv / rv)
            fn = _INT_OPS.get(op)
            return fn(lv, rv) if fn is not None else None
        return None
    if _is_op(cur[0], "!"):
        val = _eval_const_scalar(cur[1:], literal_vars, rel_path, ctor_aliases)
        return (not val) if isinstance(val, bool) else None
    if _is_op(cur[0], "-"):
        val = _eval_const_scalar(cur[1:], literal_vars, rel_path, ctor_aliases)
        return (-val) if (isinstance(val, (int, float)) and not isinstance(val, bool)) else None
    return None


def _eval_const_bool(
    expr: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> bool | None:
    val = _eval_const_scalar(expr, literal_vars, rel_path, ctor_aliases)
    return val if isinstance(val, bool) else None


def _extract_pattern_idents(pat: Sequence[_ATok], rel_path: str) -> tuple[list[str], bool]:
    """Extract bound variable names from a `let` pattern; return `(names, is_simple_single_var)`."""
    cidx = _find_lowest_prec_binary_op(pat, frozenset({":"}), rel_path)
    head = pat[:cidx] if cidx != -1 else list(pat)
    if len(head) == 1 and head[0].kind == "IDENT" and head[0].text != "_":
        return [head[0].text], True
    if len(head) == 2 and _is_ident(head[0], "mut") and head[1].kind == "IDENT" and head[1].text != "_":
        return [head[1].text], True

    names: list[str] = []
    i, n = 0, len(head)
    while i < n:
        tok = head[i]
        if tok.kind == "IDENT":
            if tok.text in ("mut", "ref", "_"):
                i += 1
                continue
            # Skip path/variant/struct prefixes like `Foo::Bar(...)` or `Point { x, y }`.
            if i + 1 < n and (_is_op(head[i + 1], "::") or _is_op(head[i + 1], "(") or _is_op(head[i + 1], "{")):
                i += 1
                continue
            if i > 0 and _is_op(head[i - 1], "::"):
                i += 1
                continue
            if i + 1 < n and _is_op(head[i + 1], ":"):
                # Struct field label `field: pat`.
                i += 2
                continue
            names.append(tok.text)
        i += 1
    return names, False


def _is_pure_literal_expr(
    expr: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> bool:
    """Return True if `expr` depends solely on literals, constant ops, literal Option/Result, or local literal vars."""
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return False
    if len(cur) == 2 and _is_op(cur[0], "(") and _is_op(cur[1], ")"):
        return True
    if len(cur) == 1:
        tok = cur[0]
        if tok.kind in ("NUMBER", "STRING"):
            return True
        if tok.kind == "IDENT":
            return (
                tok.text in ("true", "false", "None")
                or tok.text in literal_vars
                or (ctor_aliases is not None and ctor_aliases.get(tok.text) == "None")
            )
        return False

    # Block `{ let mut x = lit; x = lit2; ...; lit_tail }`.
    if _is_op(cur[0], "{") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        stmts = _split_top_level(cur[1:-1], ";", rel_path)
        if not stmts:
            return True
        bvars = dict(literal_vars)
        if not _step_literal_block_stmts(stmts[:-1], bvars, rel_path, ctor_aliases, strict=True):
            return False
        return True if not stmts[-1] else _is_pure_literal_expr(stmts[-1], bvars, rel_path, ctor_aliases)

    # `if <cond> { ... } [else if ... { ... }]* [else { ... }]` with pure-literal conditions.
    if _is_ident(cur[0], "if"):
        parsed_if = _parse_if_expr(cur, rel_path)
        if parsed_if is not None:
            branches, else_body = parsed_if
            saw_unknown = False
            for cond, body in branches:
                cval, has_unk, extra = _eval_if_cond_const(cond, literal_vars, rel_path, ctor_aliases)
                if cval is True:
                    bvars = dict(literal_vars)
                    bvars.update(extra)
                    return _is_pure_literal_expr(body, bvars, rel_path, ctor_aliases)
                if cval is False:
                    continue
                if not has_unk:
                    return False
                saw_unknown = True
                if not _is_pure_literal_expr(body, literal_vars, rel_path, ctor_aliases):
                    return False
            if else_body is None:
                return True
            return _is_pure_literal_expr(else_body, literal_vars, rel_path, ctor_aliases) if (not saw_unknown or _is_pure_literal_expr(else_body, literal_vars, rel_path, ctor_aliases)) else False

    # `match <scrut> { ... }` with pure-literal scrutinee.
    if _is_ident(cur[0], "match"):
        parsed_m = _parse_match_expr(cur, rel_path)
        if parsed_m is not None:
            scrut, arms = parsed_m
            if not _is_pure_literal_expr(scrut, literal_vars, rel_path, ctor_aliases):
                return False
            if not arms:
                return True
            saw_unknown = False
            for pat, _, body in arms:
                mres = _literal_pattern_match(pat, scrut, literal_vars, rel_path, ctor_aliases)
                if mres == "no_match":
                    continue
                avars = dict(literal_vars)
                pat_only, _ = _split_pat_guard(pat, rel_path)
                avars.update(_bind_literal_pat(pat_only, scrut, literal_vars, rel_path, ctor_aliases))
                if not _is_pure_literal_expr(body, avars, rel_path, ctor_aliases):
                    return False
                if mres == "match" and not saw_unknown:
                    return True
                if mres == "unknown":
                    saw_unknown = True
            return True

    # Tuple `(a, b, ...)` or array `[a, b]` / `[v; n]`.
    if _is_op(cur[0], "(") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        elems = [e for e in _split_top_level(cur[1:-1], ",", rel_path) if e]
        return bool(elems) and all(_is_pure_literal_expr(e, literal_vars, rel_path, ctor_aliases) for e in elems)
    if _is_op(cur[0], "[") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        inner = cur[1:-1]
        if not inner:
            return True
        semi = _split_top_level(inner, ";", rel_path)
        parts = semi if len(semi) == 2 else [e for e in _split_top_level(inner, ",", rel_path) if e]
        return all(_is_pure_literal_expr(p, literal_vars, rel_path, ctor_aliases) for p in parts)

    # Unary operators (`!`, `-`, `+`, `&`, `&mut`).
    if cur[0].kind == "OP" and cur[0].text in ("!", "-", "+", "&"):
        rest = cur[2:] if (_is_op(cur[0], "&") and len(cur) > 2 and _is_ident(cur[1], "mut")) else cur[1:]
        return _is_pure_literal_expr(rest, literal_vars, rel_path, ctor_aliases)

    # Binary operators (including ranges `..` / `..=`).
    for op_group in (
        frozenset({"..", "..="}), frozenset({"||"}), frozenset({"&&"}), _CMP_OPS, frozenset({"|"}), frozenset({"^"}),
        frozenset({"&"}), frozenset({"<<", ">>"}), frozenset({"+", "-"}), frozenset({"*", "/", "%"}),
    ):
        idx = _find_lowest_prec_binary_op(cur, op_group, rel_path)
        if idx != -1:
            return _is_pure_literal_expr(cur[:idx], literal_vars, rel_path, ctor_aliases) and _is_pure_literal_expr(
                cur[idx + 1 :], literal_vars, rel_path, ctor_aliases
            )

    # Cast `<expr> as <Type>` (find rightmost top-level `as` by index).
    as_idx, k, clen = -1, 0, len(cur)
    while k < clen:
        if _is_open(cur[k]):
            k = _match_delim(cur, k, rel_path) + 1
            continue
        if _is_ident(cur[k], "as") and k > 0:
            as_idx = k
        k += 1
    if as_idx != -1:
        return _is_pure_literal_expr(cur[:as_idx], literal_vars, rel_path, ctor_aliases)

    # Postfix tuple field access `<pure_lit>.0` (or chained `.0.1`).
    if len(cur) >= 3 and _is_op(cur[-2], ".") and cur[-1].kind == "NUMBER":
        return _is_pure_literal_expr(cur[:-2], literal_vars, rel_path, ctor_aliases)

    # Postfix constant indexing `<pure_lit>[<pure_lit>]`.
    if len(cur) >= 4 and _is_op(cur[-1], "]"):
        depth, open_i = 1, len(cur) - 2
        while open_i >= 0 and depth > 0:
            if _is_op(cur[open_i], "]"):
                depth += 1
            elif _is_op(cur[open_i], "["):
                depth -= 1
                if depth == 0:
                    break
            open_i -= 1
        if depth == 0 and open_i > 0:
            return _is_pure_literal_expr(cur[:open_i], literal_vars, rel_path, ctor_aliases) and _is_pure_literal_expr(
                cur[open_i + 1 : -1], literal_vars, rel_path, ctor_aliases
            )

    # Trivial `.is_some()` / `.is_none()` / `.is_ok()` / `.is_err()` on literal.
    if (
        len(cur) >= 5
        and _is_op(cur[-4], ".")
        and cur[-3].kind == "IDENT"
        and cur[-3].text in _TRIVIAL_OPT_RES_METHODS
        and _is_op(cur[-2], "(")
        and _is_op(cur[-1], ")")
    ):
        return _is_pure_literal_expr(cur[:-4], literal_vars, rel_path, ctor_aliases)

    # Option/Result constructors (`None`, `Some(lit)`, `Ok(lit)`, `Err(lit)`, UFCS `<T>::Ok(lit)`) and `matches!(lit, ...)`.
    segs, after = _parse_ctor_path(cur, 0, rel_path)
    ctor = _is_option_result_ctor(segs, ctor_aliases)
    if ctor == "None" and after == len(cur):
        return True
    if ctor in ("Some", "Ok", "Err") and after < len(cur) and _is_op(cur[after], "(") and _match_delim(cur, after, rel_path) == len(cur) - 1:
        return _is_pure_literal_expr(cur[after + 1 : -1], literal_vars, rel_path, ctor_aliases)
    if _is_std_or_bare_macro(segs, frozenset({"matches"})) and after + 1 < len(cur) and _is_op(cur[after], "!") and _is_open(cur[after + 1]):
        if _match_delim(cur, after + 1, rel_path) == len(cur) - 1:
            args = _split_top_level(cur[after + 2 : -1], ",", rel_path)
            return bool(args) and _is_pure_literal_expr(args[0], literal_vars, rel_path, ctor_aliases)
    is_cfg, _, cfg_end = _match_cfg_macro(cur, 0, rel_path)
    if is_cfg and cfg_end == len(cur):
        return True
    return False


def _expr_diverges(
    expr: Sequence[_ATok],
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> bool:
    """Return True if evaluating `expr` unconditionally diverges (`return`, `break`, `continue`, `panic!`, etc.)."""
    cur = _unwrap_parens(expr, rel_path)
    if not cur or _is_pure_literal_expr(cur, literal_vars, rel_path, ctor_aliases):
        return False

    or_parts = _split_top_level_logical(cur, "||", rel_path)
    if len(or_parts) > 1:
        for part in or_parts:
            if _expr_diverges(part, literal_vars, rel_path, ctor_aliases):
                return True
            if _eval_const_bool(part, literal_vars, rel_path, ctor_aliases) is not False:
                return False
        return False

    and_parts = _split_top_level_logical(cur, "&&", rel_path)
    if len(and_parts) > 1:
        for part in and_parts:
            if _expr_diverges(part, literal_vars, rel_path, ctor_aliases):
                return True
            if _eval_const_bool(part, literal_vars, rel_path, ctor_aliases) is not True:
                return False
        return False

    i, n = 0, len(cur)
    while i < n:
        tok = cur[i]
        if tok.kind == "ATTR":
            close = _match_delim(cur, i, rel_path)
            if _is_forbidden_cfg_attr(cur[i + 1 : close]):
                return False
            i = close + 1
            continue
        if tok.kind == "IDENT" and tok.text in ("move", "async"):
            nxt = i + 2 if (tok.text == "async" and i + 1 < n and _is_ident(cur[i + 1], "move")) else (i + 1)
            if nxt < n and cur[nxt].kind == "OP" and cur[nxt].text in ("|", "||"):
                i = _skip_closure_toks(cur, nxt, rel_path)
                continue
            if tok.text == "async" and nxt < n and _is_op(cur[nxt], "{"):
                close = _match_delim(cur, nxt, rel_path)
                if close + 2 < n and _is_op(cur[close + 1], ".") and _is_ident(cur[close + 2], "await"):
                    if _expr_diverges(cur[nxt : close + 1], literal_vars, rel_path, ctor_aliases):
                        return True
                    i = close + 3
                    continue
                i = close + 1
                continue
        if tok.kind == "OP" and tok.text in ("|", "||") and _looks_like_closure_start_toks(cur, i):
            i = _skip_closure_toks(cur, i, rel_path)
            continue
        if tok.kind == "IDENT" and tok.text in ("return", "break", "continue"):
            return True
        if _is_ident(tok, "if"):
            parsed_if = _parse_if_expr(cur[i:], rel_path)
            if parsed_if is not None:
                branches, else_body = parsed_if
                all_div = True
                for cond, body in branches:
                    if _expr_diverges(cond, literal_vars, rel_path, ctor_aliases):
                        return True
                    cval, _, _ = _eval_if_cond_const(cond, literal_vars, rel_path, ctor_aliases)
                    if cval is True:
                        return _expr_diverges(body, literal_vars, rel_path, ctor_aliases)
                    if cval is False:
                        continue
                    all_div = all_div and _expr_diverges(body, literal_vars, rel_path, ctor_aliases)
                return bool(else_body is not None and all_div and _expr_diverges(else_body, literal_vars, rel_path, ctor_aliases))
            return False
        if _is_ident(tok, "match"):
            parsed_m = _parse_match_expr(cur[i:], rel_path)
            if parsed_m is not None:
                scrut, arms = parsed_m
                if _expr_diverges(scrut, literal_vars, rel_path, ctor_aliases):
                    return True
                if _is_pure_literal_expr(scrut, literal_vars, rel_path, ctor_aliases):
                    for pat, _, body in arms:
                        mres = _literal_pattern_match(pat, scrut, literal_vars, rel_path, ctor_aliases)
                        if mres == "no_match":
                            continue
                        if mres == "match":
                            return _expr_diverges(body, literal_vars, rel_path, ctor_aliases)
                        return False
                    return False
                all_div, saw_irref = True, False
                for pat, _, body in arms:
                    pat_only, guard = _split_pat_guard(pat, rel_path)
                    if guard is not None and _eval_const_bool(guard, literal_vars, rel_path, ctor_aliases) is False:
                        continue
                    all_div = all_div and _expr_diverges(body, literal_vars, rel_path, ctor_aliases)
                    if guard is None and _is_irrefutable_pattern(pat_only, rel_path):
                        saw_irref = True
                        break
                return bool(arms and saw_irref and all_div)
            return False
        if _is_ident(tok, "unsafe") and i + 1 < n and _is_op(cur[i + 1], "{"):
            close = _match_delim(cur, i + 1, rel_path)
            if any(_expr_diverges(s, literal_vars, rel_path, ctor_aliases) for s in _split_top_level(cur[i + 2 : close], ";", rel_path) if s):
                return True
            i = close + 1
            continue
        if _is_op(tok, "{"):
            close = _match_delim(cur, i, rel_path)
            if any(_expr_diverges(s, literal_vars, rel_path, ctor_aliases) for s in _split_top_level(cur[i + 1 : close], ";", rel_path) if s):
                return True
            i = close + 1
            continue
        if tok.kind == "IDENT" or _is_op(tok, "::"):
            segs, after = _parse_leading_path(cur, i)
            if segs and after + 1 < n and _is_op(cur[after], "!") and _is_open(cur[after + 1]):
                close = _match_delim(cur, after + 1, rel_path)
                if _is_std_or_bare_macro(segs, _DIVERGING_MACROS) is not None:
                    return True
                i = close + 1
                continue
        if tok.kind == "OP" and tok.text in ("(", "["):
            close = _match_delim(cur, i, rel_path)
            inner = cur[i + 1 : close]
            parts = _split_top_level(inner, ";", rel_path) if (tok.text == "[" and len(_split_top_level(inner, ";", rel_path)) == 2) else _split_top_level(inner, ",", rel_path)
            if any(_expr_diverges(p, literal_vars, rel_path, ctor_aliases) for p in parts if p):
                return True
            i = close + 1
            continue
        i += 1
    return False


def _expr_has_call(expr: Sequence[_ATok]) -> bool:
    """Return True if `expr` contains any function/method/macro call."""
    n = len(expr)
    for idx, tok in enumerate(expr):
        if _is_op(tok, "!") and idx > 0 and expr[idx - 1].kind == "IDENT" and idx + 1 < n and _is_open(expr[idx + 1]):
            return True
        if _is_op(tok, "(") and idx > 0:
            prev = expr[idx - 1]
            if prev.kind == "IDENT" or (prev.kind == "OP" and prev.text in (">", ">>", ")")):
                return True
    return False


def _normalize_expr_key(expr: Sequence[_ATok], rel_path: str) -> tuple[tuple[str, str], ...]:
    return tuple((t.kind, t.text) for t in _unwrap_parens(expr, rel_path))


def _is_irrefutable_pattern(pat_tokens: Sequence[_ATok], rel_path: str) -> bool:
    """Return True if a Rust match pattern (without `if` guard) is trivially irrefutable."""
    pat_only, guard = _split_pat_guard(pat_tokens, rel_path)
    if guard is not None:
        return False
    for arm in _split_top_level(pat_only, "|", rel_path):
        cur = _strip_ref_and_parens(arm, rel_path)
        if not cur:
            continue
        at_idx = _find_first_top_level_op(cur, frozenset({"@"}), rel_path)
        if at_idx != -1:
            if _is_irrefutable_pattern(cur[at_idx + 1 :], rel_path):
                return True
            continue
        if len(cur) == 1 and _is_op(cur[0], ".."):
            return True
        head = list(cur)
        while head and head[0].kind == "IDENT" and head[0].text in ("mut", "ref"):
            head = head[1:]
        if len(head) == 1 and head[0].kind == "IDENT":
            name = _strip_raw(head[0].text)
            if name == "_" or (name not in ("true", "false", "None") and (name[0].islower() or name[0] == "_")):
                return True
        if _is_op(cur[0], "(") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
            elems = [e for e in _split_top_level(cur[1:-1], ",", rel_path) if e]
            if elems and all(_is_irrefutable_pattern(e, rel_path) for e in elems):
                return True
    return False


def _analyze_matches_call(
    args_tokens: Sequence[_ATok], literal_vars: dict[str, _LiteralBinding], rel_path: str, ctor_aliases: dict[str, str] | None = None
) -> tuple[bool, str]:
    args = _split_top_level(args_tokens, ",", rel_path)
    if len(args) < 2 or not args[0] or not args[1]:
        return True, "malformed matches!(...) invocation"
    pat_guard: list[_ATok] = []
    for idx, part in enumerate(args[1:]):
        if idx > 0:
            pat_guard.append(_ATok("OP", ",", args[0][0].line))
        pat_guard.extend(part)
    while pat_guard and _is_op(pat_guard[-1], ","):
        pat_guard.pop()
    if not pat_guard:
        return True, "malformed matches!(...) pattern"
    if _is_pure_literal_expr(args[0], literal_vars, rel_path, ctor_aliases):
        return True, "matches!(...) on literal/constant scrutinee"
    if _is_irrefutable_pattern(pat_guard, rel_path):
        return True, "matches!(...) with irrefutable pattern"
    return False, "non-trivial matches!(...) check"


def _is_tautological_bool_expr(
    expr: Sequence[_ATok], literal_vars: dict[str, _LiteralBinding], rel_path: str, ctor_aliases: dict[str, str] | None = None
) -> tuple[bool, str]:
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return True, "empty assertion condition"
    if _expr_diverges(cur, literal_vars, rel_path, ctor_aliases):
        return True, "assertion condition unconditionally diverges"
    if _is_pure_literal_expr(cur, literal_vars, rel_path, ctor_aliases):
        return True, "constant/literal assertion condition"
    const_b = _eval_const_bool(cur, literal_vars, rel_path, ctor_aliases)
    if const_b is not None:
        return True, f"constant boolean condition (evaluates to {str(const_b).lower()})"

    if _find_lowest_prec_binary_op(cur, frozenset({"||"}), rel_path) != -1:
        pos_keys: set[tuple[tuple[str, str], ...]] = set()
        neg_keys: set[tuple[tuple[str, str], ...]] = set()
        for d in _split_top_level_logical(cur, "||", rel_path):
            du = _unwrap_parens(d, rel_path)
            taut, why = _is_tautological_bool_expr(du, literal_vars, rel_path, ctor_aliases)
            if taut and _eval_const_bool(du, literal_vars, rel_path, ctor_aliases) is not False:
                return True, f"tautological disjunct in '||': {why}"
            if not _expr_has_call(du):
                if du and _is_op(du[0], "!"):
                    neg_keys.add(_normalize_expr_key(du[1:], rel_path))
                else:
                    pos_keys.add(_normalize_expr_key(du, rel_path))
        if pos_keys & neg_keys:
            return True, "excluded-middle tautology (x || !x)"
        return False, "non-trivial boolean disjunction"

    if _find_lowest_prec_binary_op(cur, frozenset({"&&"}), rel_path) != -1:
        if all(_is_tautological_bool_expr(c, literal_vars, rel_path, ctor_aliases)[0] for c in _split_top_level_logical(cur, "&&", rel_path)):
            return True, "all conjuncts in '&&' are tautological"
        return False, "non-trivial boolean conjunction"

    cmp_idx = _find_lowest_prec_binary_op(cur, _CMP_OPS, rel_path)
    if cmp_idx != -1:
        op = cur[cmp_idx].text
        lhs, rhs = cur[:cmp_idx], cur[cmp_idx + 1 :]
        if op in _REFLEXIVE_TRUE_OPS and not _expr_has_call(lhs) and _normalize_expr_key(lhs, rel_path) == _normalize_expr_key(rhs, rel_path):
            return True, f"reflexive tautology ({op} on identical expression)"
        return False, f"non-trivial comparison ({op})"

    check = _unwrap_parens(cur[1:] if _is_op(cur[0], "!") else cur, rel_path)
    segs, after = _parse_leading_path(check, 0)
    if _is_std_or_bare_macro(segs, frozenset({"matches"})) and after + 1 < len(check) and _is_op(check[after], "!") and _is_open(check[after + 1]):
        if _match_delim(check, after + 1, rel_path) == len(check) - 1:
            return _analyze_matches_call(check[after + 2 : -1], literal_vars, rel_path, ctor_aliases)

    return False, "non-trivial assert!(...) condition"


def _analyze_assert_macro(
    macro_name: str,
    args_tokens: Sequence[_ATok],
    line: int,
    literal_vars: dict[str, _LiteralBinding],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> tuple[AssertionFinding, bool]:
    """Return `(finding, arg_diverges)` for an `assert!`/`assert_eq!`/`assert_ne!` call."""
    args = _split_top_level(args_tokens, ",", rel_path)
    if args and not args[-1]:
        args.pop()
    if macro_name == "assert":
        if not args or not args[0]:
            return AssertionFinding("assert", line, True, "empty assert!() invocation"), False
        if _expr_diverges(args[0], literal_vars, rel_path, ctor_aliases):
            return AssertionFinding("assert", line, True, "assert!() condition unconditionally diverges"), True
        taut, why = _is_tautological_bool_expr(args[0], literal_vars, rel_path, ctor_aliases)
        return AssertionFinding("assert", line, taut, why), False
    if len(args) < 2 or not args[0] or not args[1]:
        return AssertionFinding(macro_name, line, True, f"malformed {macro_name}!() with fewer than 2 arguments"), False
    lhs, rhs = args[0], args[1]
    if _expr_diverges(lhs, literal_vars, rel_path, ctor_aliases) or _expr_diverges(rhs, literal_vars, rel_path, ctor_aliases):
        return AssertionFinding(macro_name, line, True, f"{macro_name}!() argument unconditionally diverges"), True
    lhs_const = _is_pure_literal_expr(lhs, literal_vars, rel_path, ctor_aliases) or (_eval_const_scalar(lhs, literal_vars, rel_path, ctor_aliases) is not None)
    rhs_const = _is_pure_literal_expr(rhs, literal_vars, rel_path, ctor_aliases) or (_eval_const_scalar(rhs, literal_vars, rel_path, ctor_aliases) is not None)
    if lhs_const and rhs_const:
        return AssertionFinding(macro_name, line, True, f"{macro_name}! compares only literal/constant expressions"), False
    if macro_name == "assert_eq" and not _expr_has_call(lhs) and _normalize_expr_key(lhs, rel_path) == _normalize_expr_key(rhs, rel_path):
        return AssertionFinding(macro_name, line, True, "assert_eq! compares identical non-call expression to itself"), False
    return AssertionFinding(macro_name, line, False, f"non-trivial {macro_name}!(...) assertion"), False


def _expr_is_literal_ok_or_err(expr: Sequence[_ATok], rel_path: str, ctor_aliases: dict[str, str] | None = None) -> str | None:
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return None
    segs, after = _parse_ctor_path(cur, 0, rel_path)
    ctor = _is_option_result_ctor(segs, ctor_aliases)
    if ctor in ("Ok", "Err") and after < len(cur) and _is_op(cur[after], "(") and _match_delim(cur, after, rel_path) == len(cur) - 1:
        return ctor
    return None


def _expr_has_matches_call(
    expr: Sequence[_ATok], literal_vars: dict[str, _LiteralBinding], rel_path: str, ctor_aliases: dict[str, str] | None = None
) -> bool:
    i, n = 0, len(expr)
    while i < n:
        if expr[i].kind == "IDENT":
            segs, after = _parse_leading_path(expr, i)
            if _is_std_or_bare_macro(segs, frozenset({"matches"})) and after + 1 < n and _is_op(expr[after], "!") and _is_open(expr[after + 1]):
                close = _match_delim(expr, after + 1, rel_path)
                if not _analyze_matches_call(expr[after + 2 : close], literal_vars, rel_path, ctor_aliases)[0]:
                    return True
                i = close + 1
                continue
        i += 1
    return False


# --- Statement & block walker ---


class _BodyAnalyzer:
    def __init__(self, *, rel_path: str, returns_result: bool, ctor_aliases: dict[str, str] | None = None) -> None:
        self.rel_path = rel_path
        self.returns_result = returns_result
        self.ctor_aliases: dict[str, str] = dict(ctor_aliases or {})
        self.mut_aliases: dict[str, str] = {}
        self.ok_vars: set[str] = set()
        self._loop_frames: list[list[bool]] = []  # stack of [saw_break, saw_continue]
        self.valid: list[AssertionFinding] = []
        self.tautological: list[AssertionFinding] = []
        self.shadowed_macros: list[tuple[int, str]] = []
        self.has_behavioral_code = False

    def _record(self, finding: AssertionFinding) -> None:
        (self.tautological if finding.tautological else self.valid).append(finding)

    @staticmethod
    def _is_expr_continuation(tok: _ATok) -> bool:
        return (tok.kind == "OP" and tok.text in _EXPR_CONTINUATION_OPS) or _is_ident(tok, "as")

    def _skip_stmt(self, tokens: Sequence[_ATok], idx: int, *, semi_only: bool = False) -> int:
        n = len(tokens)
        if idx >= n:
            return n
        if not semi_only and _is_ident(tokens[idx], "if"):
            after = self._skip_if_chain(tokens, idx)
            if after < n and self._is_expr_continuation(tokens[after]):
                return self._skip_stmt(tokens, after, semi_only=True)
            return after + int(after < n and _is_op(tokens[after], ";"))
        if not semi_only and tokens[idx].kind == "IDENT" and tokens[idx].text in ("let", "use", "const", "static", "type", "return", "break", "continue"):
            semi_only = True
        while idx < n:
            tok = tokens[idx]
            if _is_open(tok):
                end = _match_delim(tokens, idx, self.rel_path)
                if not semi_only and _is_op(tok, "{"):
                    nxt = end + 1
                    if nxt < n and (_is_ident(tokens[nxt], "else") or self._is_expr_continuation(tokens[nxt])):
                        idx = nxt
                        continue
                    return nxt + int(nxt < n and _is_op(tokens[nxt], ";"))
                idx = end + 1
                continue
            if _is_op(tok, ";"):
                return idx + 1
            idx += 1
        return n

    @staticmethod
    def _sync_branch(
        parent: dict[str, _LiteralBinding],
        pre_vars: dict[str, _LiteralBinding],
        branch_vars: dict[str, _LiteralBinding],
        shadowed: set[str],
        declared: set[str],
        *,
        unconditional: bool,
    ) -> None:
        skip = shadowed | declared
        for k in list(pre_vars):
            if k in skip:
                continue
            if k not in branch_vars:
                parent.pop(k, None)
            elif unconditional:
                parent[k] = branch_vars[k]
        if unconditional:
            for k, v in branch_vars.items():
                if k not in pre_vars and k not in skip:
                    parent[k] = v

    @staticmethod
    def _sync_ok_vars(
        parent: set[str],
        pre_ok: set[str],
        branch_ok: set[str],
        shadowed: set[str],
        declared: set[str],
        *,
        unconditional: bool,
    ) -> None:
        skip = shadowed | declared
        for k in list(pre_ok):
            if k in skip:
                continue
            if k not in branch_ok:
                parent.discard(k)
        if unconditional:
            for k in branch_ok:
                if k not in skip:
                    parent.add(k)

    def _is_ok_wrapped_expr(self, expr: Sequence[_ATok]) -> bool:
        cur = _unwrap_parens(expr, self.rel_path)
        if not cur:
            return False
        if len(cur) == 1 and cur[0].kind == "IDENT" and cur[0].text in self.ok_vars:
            return True
        return _expr_is_literal_ok_or_err(cur, self.rel_path, self.ctor_aliases) == "Ok"

    def _invalidate_mutated_vars(
        self,
        expr: Sequence[_ATok],
        literal_vars: dict[str, _LiteralBinding],
        *,
        skip_braces: bool = True,
        exclude: set[str] | None = None,
        in_call_arg: bool = False,
    ) -> None:
        i, n = 0, len(expr)
        while i < n:
            tok = expr[i]
            if skip_braces and _is_op(tok, "{"):
                i = _match_delim(expr, i, self.rel_path) + 1
                continue
            if _is_op(tok, "(") and i > 0:
                prev = expr[i - 1]
                is_std_drop = prev.kind == "IDENT" and _strip_raw(prev.text) == "drop" and (i < 2 or not _is_op(expr[i - 2], "."))
                arg_call = False
                if not is_std_drop:
                    if prev.kind == "IDENT":
                        arg_call = _strip_raw(prev.text) not in _RESULT_LITERAL_CTORS and prev.text not in self.ctor_aliases
                    elif prev.kind == "OP" and prev.text in (">", ">>", ")"):
                        arg_call = True
                if arg_call:
                    close = _match_delim(expr, i, self.rel_path)
                    self._invalidate_mutated_vars(
                        expr[i + 1 : close], literal_vars, skip_braces=skip_braces, exclude=exclude, in_call_arg=True
                    )
                    i = close + 1
                    continue
            if tok.kind != "IDENT":
                i += 1
                continue
            if exclude and tok.text in exclude:
                i += 1
                continue
            is_alias = tok.text in self.mut_aliases
            target = self.mut_aliases[tok.text] if is_alias else tok.text
            if target not in literal_vars and target not in self.ok_vars:
                i += 1
                continue

            # Inspect prefix derefs `*`, grouping `(`, and `&mut` reborrows.
            lidx = i - 1
            open_parens = 0
            has_deref = False
            while lidx >= 0:
                if _is_op(expr[lidx], "*"):
                    has_deref = True
                    lidx -= 1
                elif _is_op(expr[lidx], "("):
                    open_parens += 1
                    lidx -= 1
                else:
                    break
            has_mut_ref = lidx >= 1 and _is_op(expr[lidx - 1], "&") and _is_ident(expr[lidx], "mut")
            if has_mut_ref or (is_alias and in_call_arg and not has_deref):
                literal_vars.pop(target, None)
                self.ok_vars.discard(target)
                i += 1
                continue

            # Follow matching closing `)` and postfix projections `.field` / `[idx]` / `.method(...)`.
            k = i + 1
            while open_parens > 0 and k < n and _is_op(expr[k], ")"):
                open_parens -= 1
                k += 1
            has_projection = False
            mutated = False
            while k < n:
                if _is_op(expr[k], "["):
                    has_projection = True
                    k = _match_delim(expr, k, self.rel_path) + 1
                    continue
                if _is_op(expr[k], ".") and k + 1 < n:
                    if expr[k + 1].kind == "IDENT" and k + 2 < n and _is_op(expr[k + 2], "("):
                        if expr[k + 1].text not in _TRIVIAL_OPT_RES_METHODS:
                            mutated = True
                            break
                        k = _match_delim(expr, k + 2, self.rel_path) + 1
                        continue
                    has_projection = True
                    k += 2
                    continue
                break
            if not mutated and k < n and expr[k].kind == "OP" and expr[k].text in _ASSIGN_OPS:
                if (not is_alias) or has_deref or has_projection:
                    mutated = True
            if mutated:
                literal_vars.pop(target, None)
                self.ok_vars.discard(target)
            i += 1

    def _invalidate_closure_mutated_vars(
        self, expr: Sequence[_ATok], pipe_idx: int, end: int, literal_vars: dict[str, _LiteralBinding]
    ) -> None:
        """Invalidate outer literal vars mutated or `&mut`-captured inside a closure passed to a call."""
        params: set[str] = set()
        body_start = pipe_idx + 1
        if expr[pipe_idx].text != "||":
            j = pipe_idx + 1
            while j < end and not _is_op(expr[j], "|"):
                j = (_match_delim(expr, j, self.rel_path) + 1) if _is_open(expr[j]) else (j + 1)
            for part in _split_top_level(expr[pipe_idx + 1 : j], ",", self.rel_path):
                params.update(_extract_pattern_idents(part, self.rel_path)[0])
            body_start = j + 1
        self._invalidate_mutated_vars(expr[body_start:end], literal_vars, skip_braces=False, exclude=params)

    def _postfix_operand_before(self, expr: Sequence[_ATok], q_idx: int) -> list[_ATok]:
        """Extract the postfix expression immediately preceding `?` at `q_idx`."""
        j = q_idx - 1
        while j >= 0:
            tok = expr[j]
            if tok.kind == "OP" and tok.text in _CLOSE_TO_OPEN:
                open_ch, close_ch, depth, j = _CLOSE_TO_OPEN[tok.text], tok.text, 1, j - 1
                while j >= 0 and depth > 0:
                    if expr[j].kind == "OP":
                        depth += 1 if expr[j].text == close_ch else (-1 if expr[j].text == open_ch else 0)
                    j -= 1
                if close_ch == "}":
                    if j >= 0 and _is_ident(expr[j], "unsafe"):
                        return list(expr[j:q_idx])
                    if expr and expr[0].kind == "IDENT" and expr[0].text in ("match", "if"):
                        return list(expr[0:q_idx])
                    return list(expr[j + 1 : q_idx])
                if j >= 0 and (expr[j].kind == "IDENT" or (expr[j].kind == "OP" and expr[j].text in (".", "::", "!", ">", ">>", ")", "]", "?"))):
                    continue
                return list(expr[j + 1 : q_idx])
            if tok.kind == "OP" and tok.text in (">", ">>"):
                depth, k = (2 if tok.text == ">>" else 1), j - 1
                while k >= 0 and depth > 0:
                    if expr[k].kind == "OP" and expr[k].text in _CLOSE_TO_OPEN:
                        open_ch, close_ch, bd, k = _CLOSE_TO_OPEN[expr[k].text], expr[k].text, 1, k - 1
                        while k >= 0 and bd > 0:
                            if expr[k].kind == "OP":
                                bd += 1 if expr[k].text == close_ch else (-1 if expr[k].text == open_ch else 0)
                            k -= 1
                        continue
                    if expr[k].kind == "OP":
                        depth += 2 if expr[k].text == ">>" else (1 if expr[k].text == ">" else (-1 if expr[k].text == "<" else (-2 if expr[k].text == "<<" else 0)))
                    k -= 1
                if k >= 0 and _is_op(expr[k], "::"):
                    j = k - 1
                    continue
                if depth == 0:
                    return list(expr[k + 1 : q_idx])
                return list(expr[j + 1 : q_idx])
            if tok.kind in ("IDENT", "NUMBER", "STRING"):
                if tok.kind == "IDENT" and tok.text in ("return", "let", "if", "else", "match", "while", "for", "in", "as"):
                    return list(expr[j + 1 : q_idx])
                j -= 1
                if j >= 0 and expr[j].kind == "OP" and expr[j].text in (".", "::"):
                    j -= 1
                    continue
                return list(expr[j + 1 : q_idx])
            if tok.kind == "OP" and tok.text in ("?", "!"):
                j -= 1
                continue
            return list(expr[j + 1 : q_idx])
        return list(expr[0:q_idx])

    def _check_result_return_value(
        self, ret_expr: Sequence[_ATok], line: int, literal_vars: dict[str, _LiteralBinding], *, in_conditional: bool, cond_has_matches: bool
    ) -> None:
        cur = _unwrap_parens(ret_expr, self.rel_path)
        if not cur:
            return
        # Unwrap tautological `Ok(<inner>)?` so `Ok(Ok(()))?` cannot gain spurious `result_return` credit.
        if len(cur) >= 2 and _is_op(cur[-1], "?"):
            operand = _unwrap_parens(cur[:-1], self.rel_path)
            segs, after = _parse_ctor_path(operand, 0, self.rel_path)
            if _is_option_result_ctor(segs, self.ctor_aliases) == "Ok" and after < len(operand) and _is_op(operand[after], "(") and _match_delim(operand, after, self.rel_path) == len(operand) - 1:
                self._check_result_return_value(operand[after + 1 : -1], line, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                return
        # Control-flow expressions (`if`, `match`, `{ ... }`, `unsafe { ... }`) are checked per-branch, not credited wholesale.
        if (
            (_is_ident(cur[0], "if") and _parse_if_expr(cur, self.rel_path) is not None)
            or (_is_ident(cur[0], "match") and _parse_match_expr(cur, self.rel_path) is not None)
            or (_is_op(cur[0], "{") and _match_delim(cur, 0, self.rel_path) == len(cur) - 1)
            or (_is_ident(cur[0], "unsafe") and len(cur) >= 2 and _is_op(cur[1], "{") and _match_delim(cur, 1, self.rel_path) == len(cur) - 1)
        ):
            return
        ctor = _expr_is_literal_ok_or_err(cur, self.rel_path, self.ctor_aliases)
        if ctor == "Err":
            if in_conditional:
                kind = "matches_check" if cond_has_matches else "result_err_check"
                self._record(AssertionFinding(kind, line, False, "conditional Result::Err(...) check"))
            return
        if ctor == "Ok" or self._is_ok_wrapped_expr(cur) or _is_pure_literal_expr(cur, literal_vars, self.rel_path, self.ctor_aliases):
            return
        self._record(AssertionFinding("result_return", line, False, "direct Result propagation from non-literal expression"))

    def _scan_expr(
        self,
        expr: Sequence[_ATok],
        literal_vars: dict[str, _LiteralBinding],
        *,
        in_conditional: bool,
        cond_has_matches: bool = False,
        is_tail_return: bool = False,
        in_call_arg: bool = False,
    ) -> int:
        """Scan an expression for assertions, `?`, conditional panics, and behavioral code."""
        if not expr:
            return _DIV_NONE

        # Handle top-level assignments (`x = rhs`, `x += rhs`, ...).
        assign_idx = _find_first_top_level_op(expr, _ASSIGN_OPS, self.rel_path)
        if assign_idx != -1:
            lhs = _unwrap_parens(expr[:assign_idx], self.rel_path)
            op = expr[assign_idx].text
            rhs = expr[assign_idx + 1 :]
            if len(lhs) == 1 and lhs[0].kind == "IDENT":
                var = lhs[0].text
                rhs_pure = _is_pure_literal_expr(rhs, literal_vars, self.rel_path, self.ctor_aliases)
                rhs_has_block_assign = any(_is_op(t, "{") for t in rhs) and any(t.kind == "OP" and t.text in _ASSIGN_OPS for t in rhs)
                if not in_conditional and rhs_pure and not rhs_has_block_assign:
                    if op == "=":
                        self.mut_aliases.pop(var, None)
                        if self._is_ok_wrapped_expr(rhs):
                            self.ok_vars.add(var)
                        else:
                            self.ok_vars.discard(var)
                        literal_vars[var] = _make_literal_binding(rhs, literal_vars, self.rel_path, self.ctor_aliases)
                        return _DIV_NONE
                    if var in literal_vars:
                        self.ok_vars.discard(var)
                        literal_vars[var] = _apply_compound_assign(literal_vars[var], op, rhs, literal_vars, self.rel_path, self.ctor_aliases)
                        return _DIV_NONE
                rdiv = self._scan_expr(rhs, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                if op != "=" and var not in literal_vars:
                    self.has_behavioral_code = True
                self.mut_aliases.pop(var, None)
                literal_vars.pop(var, None)
                if op == "=" and not in_conditional and not rhs_has_block_assign and self._is_ok_wrapped_expr(rhs):
                    self.ok_vars.add(var)
                else:
                    self.ok_vars.discard(var)
                return rdiv

        # Early return for pure-literal expressions (without inner block mutations): avoid setting has_behavioral_code.
        has_block_assign = any(_is_op(t, "{") for t in expr) and any(t.kind == "OP" and t.text in _ASSIGN_OPS for t in expr)
        if not has_block_assign and _is_pure_literal_expr(expr, literal_vars, self.rel_path, self.ctor_aliases):
            if is_tail_return and self.returns_result:
                self._check_result_return_value(expr, expr[0].line, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
            return _DIV_NONE

        # Top-level short-circuiting `||` and `&&` (skipping closures).
        or_parts = _split_top_level_logical(expr, "||", self.rel_path)
        if len(or_parts) > 1:
            part_cond = in_conditional
            for part in or_parts:
                if _has_forbidden_cfg_macro(part, self.rel_path):
                    break
                pdiv = self._scan_expr(part, literal_vars, in_conditional=part_cond, cond_has_matches=cond_has_matches)
                if pdiv:
                    if part_cond == in_conditional:
                        return pdiv
                    continue
                pb = _eval_const_bool(part, literal_vars, self.rel_path, self.ctor_aliases)
                if pb is True or (pb is None and _is_pure_literal_expr(part, literal_vars, self.rel_path, self.ctor_aliases)):
                    break
                if pb is not False:
                    part_cond = True
            return _DIV_NONE

        and_parts = _split_top_level_logical(expr, "&&", self.rel_path)
        if len(and_parts) > 1:
            part_cond = in_conditional
            for part in and_parts:
                if _has_forbidden_cfg_macro(part, self.rel_path):
                    break
                pdiv = self._scan_expr(part, literal_vars, in_conditional=part_cond, cond_has_matches=cond_has_matches)
                if pdiv:
                    if part_cond == in_conditional:
                        return pdiv
                    continue
                pb = _eval_const_bool(part, literal_vars, self.rel_path, self.ctor_aliases)
                if pb is False or (pb is None and _is_pure_literal_expr(part, literal_vars, self.rel_path, self.ctor_aliases)):
                    break
                if pb is not True:
                    part_cond = True
            return _DIV_NONE

        i, n, saw_behavioral = 0, len(expr), False

        def flush_behavioral() -> None:
            if saw_behavioral:
                self.has_behavioral_code = True

        while i < n:
            tok = expr[i]
            if tok.kind == "ATTR":
                close = _match_delim(expr, i, self.rel_path)
                if _is_forbidden_cfg_attr(expr[i + 1 : close]):
                    flush_behavioral()
                    return _DIV_NONE
                i = close + 1
                continue

            if tok.kind == "IDENT" and tok.text in ("move", "async"):
                nxt = i + 2 if (tok.text == "async" and i + 1 < n and _is_ident(expr[i + 1], "move")) else (i + 1)
                if nxt < n and expr[nxt].kind == "OP" and expr[nxt].text in ("|", "||"):
                    end = _skip_closure_toks(expr, nxt, self.rel_path)
                    if in_call_arg:
                        self._invalidate_closure_mutated_vars(expr, nxt, end, literal_vars)
                    i = end
                    continue
                if tok.text == "async" and nxt < n and _is_op(expr[nxt], "{"):
                    close = _match_delim(expr, nxt, self.rel_path)
                    if close + 2 < n and _is_op(expr[close + 1], ".") and _is_ident(expr[close + 2], "await"):
                        pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                        bvars, bdecl = dict(pre_vars), set()
                        adiv = self._walk_block(expr[nxt + 1 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False, declared=bdecl)
                        branch_ok = self.ok_vars
                        self.ok_vars = set(pre_ok)
                        self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                        self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                        saw_behavioral = True
                        if adiv:
                            flush_behavioral()
                            return adiv
                        i = close + 3
                        continue
                    i = close + 1
                    continue

            if tok.kind == "OP" and tok.text in ("|", "||") and _looks_like_closure_start_toks(expr, i):
                end = _skip_closure_toks(expr, i, self.rel_path)
                if in_call_arg:
                    self._invalidate_closure_mutated_vars(expr, i, end, literal_vars)
                i = end
                continue

            if _is_ident(tok, "return"):
                flush_behavioral()
                ret_expr = expr[i + 1 :]
                if ret_expr:
                    self._scan_expr(
                        ret_expr, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_tail_return=self.returns_result
                    )
                return _DIV_FN

            if tok.kind == "IDENT" and tok.text in ("break", "continue"):
                flush_behavioral()
                rest = expr[i + 1 :]
                has_label = bool(rest and rest[0].kind == "LIFETIME")
                if has_label:
                    rest = rest[1:]
                if rest and tok.text == "break":
                    rdiv = self._scan_expr(rest, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                    if rdiv == _DIV_FN:
                        return _DIV_FN
                if self._loop_frames:
                    slot = 0 if tok.text == "break" else 1
                    if has_label:
                        for frame in self._loop_frames:
                            frame[slot] = True
                    else:
                        self._loop_frames[-1][slot] = True
                return _DIV_LOOP

            if _is_ident(tok, "if"):
                tail_root = is_tail_return and i == 0 and (self._skip_if_chain(expr, i) == n)
                i, bdiv = self._walk_if(expr, i, literal_vars, in_conditional=in_conditional, is_fn_root=tail_root)
                if bdiv:
                    flush_behavioral()
                    return bdiv
                continue
            if _is_ident(tok, "match"):
                ob = self._find_block_open(expr, i + 1)
                mend = (_match_delim(expr, ob, self.rel_path) + 1) if ob != -1 else n
                i, mdiv = self._walk_match(expr, i, literal_vars, in_conditional=in_conditional, is_fn_root=(is_tail_return and i == 0 and mend == n))
                if mdiv:
                    flush_behavioral()
                    return mdiv
                continue
            if tok.kind == "IDENT" and tok.text in ("while", "for", "loop"):
                i, ldiv = self._walk_loop(expr, i, literal_vars, in_conditional=in_conditional)
                if ldiv:
                    flush_behavioral()
                    return ldiv
                continue
            if _is_ident(tok, "unsafe") and i + 1 < n and _is_op(expr[i + 1], "{"):
                close = _match_delim(expr, i + 1, self.rel_path)
                pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                bvars, bdecl = dict(pre_vars), set()
                bdiv = self._walk_block(
                    expr[i + 2 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=(is_tail_return and i == 0 and close + 1 == n), declared=bdecl
                )
                branch_ok = self.ok_vars
                self.ok_vars = set(pre_ok)
                self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                if bdiv:
                    flush_behavioral()
                    return bdiv
                i = close + 1
                continue
            if _is_op(tok, "{"):
                close = _match_delim(expr, i, self.rel_path)
                pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                bvars, bdecl = dict(pre_vars), set()
                bdiv = self._walk_block(
                    expr[i + 1 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=(is_tail_return and i == 0 and close + 1 == n), declared=bdecl
                )
                branch_ok = self.ok_vars
                self.ok_vars = set(pre_ok)
                self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                if bdiv:
                    flush_behavioral()
                    return bdiv
                i = close + 1
                continue

            if tok.kind == "IDENT" or _is_op(tok, "::"):
                segs, after = _parse_leading_path(expr, i)
                if segs and after + 1 < n and _is_op(expr[after], "!") and _is_open(expr[after + 1]):
                    close = _match_delim(expr, after + 1, self.rel_path)
                    assert_kind = _is_std_or_bare_macro(segs, _ASSERT_MACROS)
                    if assert_kind is not None:
                        arg_toks = expr[after + 2 : close]
                        finding, arg_div = _analyze_assert_macro(assert_kind, arg_toks, tok.line, literal_vars, self.rel_path, self.ctor_aliases)
                        self._record(finding)
                        if not finding.tautological:
                            saw_behavioral = True
                        if arg_div:
                            flush_behavioral()
                            if any(t.kind == "IDENT" and t.text in ("break", "continue") for t in arg_toks):
                                if self._loop_frames and any(_is_ident(t, "break") for t in arg_toks):
                                    self._loop_frames[-1][0] = True
                                return _DIV_LOOP
                            return _DIV_FN
                    else:
                        div_kind = _is_std_or_bare_macro(segs, _DIVERGING_MACROS)
                        if div_kind is not None:
                            if div_kind == "panic" and in_conditional:
                                kind = "matches_check" if cond_has_matches else "conditional_panic"
                                self._record(AssertionFinding(kind, tok.line, False, f"conditional {div_kind}!() failure check"))
                            flush_behavioral()
                            return _DIV_FN
                    i = close + 1
                    continue

            if _is_op(tok, "?") and self.returns_result:
                operand = self._postfix_operand_before(expr, i)
                if (
                    not operand
                    or _expr_is_literal_ok_or_err(operand, self.rel_path, self.ctor_aliases) == "Ok"
                    or self._is_ok_wrapped_expr(operand)
                    or _is_pure_literal_expr(operand, literal_vars, self.rel_path, self.ctor_aliases)
                ):
                    self._record(AssertionFinding("result_try", tok.line, True, "'?' applied to literal/constant Result"))
                else:
                    self._record(AssertionFinding("result_try", tok.line, False, "error-propagating '?' check on Result"))
                    saw_behavioral = True
                i += 1
                continue

            if tok.kind == "OP" and tok.text in ("(", "["):
                close = _match_delim(expr, i, self.rel_path)
                inner = expr[i + 1 : close]
                arg_call = False
                if tok.text == "(" and i > 0:
                    prev = expr[i - 1]
                    is_std_drop = prev.kind == "IDENT" and _strip_raw(prev.text) == "drop" and (i < 2 or not _is_op(expr[i - 2], "."))
                    if not is_std_drop:
                        if prev.kind == "IDENT":
                            arg_call = _strip_raw(prev.text) not in _RESULT_LITERAL_CTORS and prev.text not in self.ctor_aliases
                        elif prev.kind == "OP" and prev.text in (">", ">>", ")"):
                            arg_call = True
                if tok.text == "[" and len(_split_top_level(inner, ";", self.rel_path)) == 2:
                    parts = _split_top_level(inner, ";", self.rel_path)
                else:
                    parts = _split_top_level(inner, ",", self.rel_path)
                for part in parts:
                    if part:
                        pdiv = self._scan_expr(
                            part, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, in_call_arg=(arg_call or in_call_arg)
                        )
                        if pdiv:
                            flush_behavioral()
                            return pdiv
                i = close + 1
                continue

            if (
                tok.kind == "IDENT"
                and _strip_raw(tok.text) not in _NON_BEHAVIORAL_IDENTS
                and tok.text not in literal_vars
                and tok.text not in self.ctor_aliases
                and tok.text not in self.mut_aliases
            ):
                saw_behavioral = True
            i += 1

        flush_behavioral()
        self._invalidate_mutated_vars(expr, literal_vars, in_call_arg=in_call_arg)
        if is_tail_return and self.returns_result:
            self._check_result_return_value(expr, expr[0].line, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
        return _DIV_NONE

    def _find_block_open(self, tokens: Sequence[_ATok], start: int) -> int:
        return _find_block_open_toks(tokens, start, self.rel_path)

    def _skip_if_chain(self, tokens: Sequence[_ATok], idx: int) -> int:
        n = len(tokens)
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return n
        after = _match_delim(tokens, open_b, self.rel_path) + 1
        if after < n and _is_ident(tokens[after], "else"):
            nxt = after + 1
            if nxt < n and _is_ident(tokens[nxt], "if"):
                return self._skip_if_chain(tokens, nxt)
            if nxt < n and _is_op(tokens[nxt], "{"):
                return _match_delim(tokens, nxt, self.rel_path) + 1
        return after

    def _eval_and_scan_if_cond(
        self, cond: Sequence[_ATok], literal_vars: dict[str, _LiteralBinding], *, in_conditional: bool
    ) -> tuple[bool | None, bool, dict[str, _LiteralBinding], set[str], bool, int]:
        """Scan and evaluate an `if` / `while` condition (including `&&` let-chains).

        Returns `(const_val, skip_both, then_lit_bindings, then_pat_names, cond_matches, cond_diverges)`.
        """
        clauses = _split_top_level_logical(cond, "&&", self.rel_path)
        chain_vars = dict(literal_vars)
        then_lit_bindings: dict[str, _LiteralBinding] = {}
        then_pat_names: set[str] = set()
        all_true = True
        has_unknown_lit = False
        cond_matches = False
        clause_cond = in_conditional

        for cl in clauses:
            cl_u = _unwrap_parens(cl, self.rel_path)
            if not cl_u:
                all_true = False
                continue
            if _is_ident(cl_u[0], "let"):
                eq_idx = _find_first_top_level_op(cl_u, frozenset({"="}), self.rel_path)
                pat = cl_u[1:eq_idx] if eq_idx != -1 else ()
                scrut = cl_u[eq_idx + 1 :] if eq_idx != -1 else ()
                sdiv = self._scan_expr(scrut, chain_vars, in_conditional=clause_cond)
                if sdiv:
                    if clause_cond == in_conditional:
                        return None, True, {}, set(), False, sdiv
                    all_true = False
                    clause_cond = True
                    continue
                for k in list(literal_vars):
                    if k not in then_pat_names and k not in chain_vars:
                        literal_vars.pop(k, None)
                pat_names = _extract_pattern_idents(pat, self.rel_path)[0]
                if _is_pure_literal_expr(scrut, chain_vars, self.rel_path, self.ctor_aliases):
                    mres = _literal_pattern_match(_strip_pat_type_annot(pat, self.rel_path), scrut, chain_vars, self.rel_path, self.ctor_aliases)
                    if mres == "no_match":
                        return False, False, {}, set(), cond_matches, _DIV_NONE
                    if mres == "match":
                        bound = _bind_literal_pat(pat, scrut, chain_vars, self.rel_path, self.ctor_aliases)
                        chain_vars.update(bound)
                        then_lit_bindings.update(bound)
                        then_pat_names.update(pat_names)
                    else:
                        all_true = False
                        has_unknown_lit = True
                        then_pat_names.update(pat_names)
                        clause_cond = True
                else:
                    self.has_behavioral_code = True
                    if not _is_irrefutable_pattern(_strip_pat_type_annot(pat, self.rel_path), self.rel_path):
                        all_true = False
                        clause_cond = True
                    then_pat_names.update(pat_names)
                    for nm in pat_names:
                        chain_vars.pop(nm, None)
                        then_lit_bindings.pop(nm, None)
            else:
                if _has_forbidden_cfg_macro(cl_u, self.rel_path):
                    return None, True, {}, set(), False, _DIV_NONE
                cdiv = self._scan_expr(cl_u, chain_vars, in_conditional=clause_cond)
                if cdiv:
                    if clause_cond == in_conditional:
                        return None, True, {}, set(), False, cdiv
                    all_true = False
                    clause_cond = True
                    continue
                for k in list(literal_vars):
                    if k not in then_pat_names and k not in chain_vars:
                        literal_vars.pop(k, None)
                cv = _eval_const_bool(cl_u, chain_vars, self.rel_path, self.ctor_aliases)
                if cv is False:
                    return False, False, {}, set(), cond_matches, _DIV_NONE
                if _expr_has_matches_call(cl_u, chain_vars, self.rel_path, self.ctor_aliases):
                    cond_matches = True
                if cv is not True:
                    all_true = False
                    clause_cond = True
                    if _is_pure_literal_expr(cl_u, chain_vars, self.rel_path, self.ctor_aliases):
                        has_unknown_lit = True
                    else:
                        self.has_behavioral_code = True

        const_val = True if all_true else None
        skip_both = has_unknown_lit and (const_val is None)
        return const_val, skip_both, then_lit_bindings, then_pat_names, cond_matches, _DIV_NONE

    def _walk_if(
        self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, _LiteralBinding], *, in_conditional: bool, is_fn_root: bool
    ) -> tuple[int, int]:
        n = len(tokens)
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return n, _DIV_NONE
        cond, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)
        then_body = tokens[open_b + 1 : close_b]
        const_val, skip_both, then_lit_bindings, then_pat_names, cond_matches, cond_div = self._eval_and_scan_if_cond(
            cond, literal_vars, in_conditional=in_conditional
        )
        if cond_div:
            return self._skip_if_chain(tokens, idx), cond_div
        if skip_both:
            return self._skip_if_chain(tokens, idx), _DIV_NONE

        pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
        post_ok = set(pre_ok)
        then_div = else_div = _DIV_NONE
        if const_val is not False:
            tvars = dict(pre_vars)
            self.ok_vars = set(pre_ok) - then_pat_names
            for nm in then_pat_names:
                if nm in then_lit_bindings:
                    tvars[nm] = then_lit_bindings[nm]
                else:
                    tvars.pop(nm, None)
            tdecl: set[str] = set()
            then_cond = in_conditional if const_val is True else True
            then_div = self._walk_block(then_body, tvars, in_conditional=then_cond, cond_has_matches=cond_matches, is_fn_root=is_fn_root, declared=tdecl)
            then_ok = self.ok_vars
            self._sync_branch(literal_vars, pre_vars, tvars, then_pat_names, tdecl, unconditional=(const_val is True and not in_conditional))
            self._sync_ok_vars(post_ok, pre_ok, then_ok, then_pat_names, tdecl, unconditional=(const_val is True and not in_conditional))

        after = close_b + 1
        if after < n and _is_ident(tokens[after], "else"):
            nxt = after + 1
            if nxt < n and _is_ident(tokens[nxt], "if"):
                if const_val is True:
                    after = self._skip_if_chain(tokens, nxt)
                else:
                    evars = dict(pre_vars)
                    self.ok_vars = set(pre_ok)
                    after, else_div = self._walk_if(
                        tokens, nxt, evars, in_conditional=(in_conditional if const_val is False else True), is_fn_root=is_fn_root
                    )
                    else_ok = self.ok_vars
                    self._sync_branch(literal_vars, pre_vars, evars, set(), set(), unconditional=(const_val is False and not in_conditional))
                    self._sync_ok_vars(post_ok, pre_ok, else_ok, set(), set(), unconditional=(const_val is False and not in_conditional))
            elif nxt < n and _is_op(tokens[nxt], "{"):
                eclose = _match_delim(tokens, nxt, self.rel_path)
                if const_val is not True:
                    evars = dict(pre_vars)
                    self.ok_vars = set(pre_ok)
                    edecl: set[str] = set()
                    else_cond = in_conditional if const_val is False else True
                    else_div = self._walk_block(
                        tokens[nxt + 1 : eclose], evars, in_conditional=else_cond, cond_has_matches=cond_matches, is_fn_root=is_fn_root, declared=edecl
                    )
                    else_ok = self.ok_vars
                    self._sync_branch(literal_vars, pre_vars, evars, set(), edecl, unconditional=(const_val is False and not in_conditional))
                    self._sync_ok_vars(post_ok, pre_ok, else_ok, set(), edecl, unconditional=(const_val is False and not in_conditional))
                after = eclose + 1

        self.ok_vars = post_ok
        return after, (then_div if const_val is True else (else_div if const_val is False else min(then_div, else_div)))

    def _walk_loop(self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, _LiteralBinding], *, in_conditional: bool) -> tuple[int, int]:
        kw = tokens[idx].text
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return len(tokens), _DIV_NONE
        head, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)
        pat_names: set[str] = set()
        literal_nonempty_for = False
        body_always_runs = False
        body_cond = True
        iter_mut_ident: str | None = None

        if kw == "loop":
            body_always_runs = True
            body_cond = in_conditional
        elif kw == "while":
            if head and _is_ident(head[0], "let"):
                eq_idx = _find_first_top_level_op(head, frozenset({"="}), self.rel_path)
                scrut_head = head[eq_idx + 1 :] if eq_idx != -1 else ()
                was_lit_scrut = (
                    len(_split_top_level_logical(head, "&&", self.rel_path)) == 1
                    and _is_pure_literal_expr(scrut_head, literal_vars, self.rel_path, self.ctor_aliases)
                )
                cval, skip_both, _, wpat_names, _, cdiv = self._eval_and_scan_if_cond(head, literal_vars, in_conditional=in_conditional)
                if cdiv:
                    return close_b + 1, cdiv
                if cval is False or skip_both or was_lit_scrut:
                    return close_b + 1, _DIV_NONE
                if cval is True:
                    body_always_runs = True
                    body_cond = in_conditional
                pat_names = wpat_names
            else:
                if _has_forbidden_cfg_macro(head, self.rel_path):
                    return close_b + 1, _DIV_NONE
                hdiv = self._scan_expr(head, literal_vars, in_conditional=in_conditional)
                if hdiv:
                    return close_b + 1, hdiv
                const_b = _eval_const_bool(head, literal_vars, self.rel_path, self.ctor_aliases)
                if const_b is False or (_is_pure_literal_expr(head, literal_vars, self.rel_path, self.ctor_aliases) and const_b is not True):
                    return close_b + 1, _DIV_NONE
                if const_b is True:
                    body_always_runs = True
                    body_cond = in_conditional
                if not _is_pure_literal_expr(head, literal_vars, self.rel_path, self.ctor_aliases):
                    self.has_behavioral_code = True
        elif kw == "for":
            in_idx = -1
            k = 0
            while k < len(head):
                if _is_open(head[k]):
                    k = _match_delim(head, k, self.rel_path) + 1
                    continue
                if _is_ident(head[k], "in"):
                    in_idx = k
                    break
                k += 1
            if in_idx != -1:
                pat_names = set(_extract_pattern_idents(head[:in_idx], self.rel_path)[0])
                it = _unwrap_parens(head[in_idx + 1 :], self.rel_path)
                if not it:
                    return close_b + 1, _DIV_NONE
                base_it, saw_iter_mut = _strip_iter_method(it, self.rel_path)
                # Reject `std::iter::empty()` / `core::iter::empty()` / `iter::empty()` and empty/literal-none iterators.
                segs, _ = _parse_leading_path(base_it, 0)
                if len(segs) >= 2 and segs[-2:] == ("iter", "empty"):
                    return close_b + 1, _DIV_NONE
                if _is_pure_literal_expr(base_it, literal_vars, self.rel_path, self.ctor_aliases):
                    if not _is_known_nonempty_literal_iter(base_it, literal_vars, self.rel_path, self.ctor_aliases):
                        return close_b + 1, _DIV_NONE
                    literal_nonempty_for = True
                    body_always_runs = True
                    body_cond = in_conditional
                    if saw_iter_mut:
                        stripped = _strip_ref_and_parens(base_it, self.rel_path)
                        if len(stripped) == 1 and stripped[0].kind == "IDENT":
                            iter_mut_ident = stripped[0].text
                else:
                    idiv = self._scan_expr(it, literal_vars, in_conditional=in_conditional)
                    if idiv:
                        return close_b + 1, idiv
                    rng = _find_lowest_prec_binary_op(base_it, frozenset({"..", "..="}), self.rel_path)
                    if rng != -1:
                        lo = _eval_const_scalar(base_it[:rng], literal_vars, self.rel_path, self.ctor_aliases)
                        hi = _eval_const_scalar(base_it[rng + 1 :], literal_vars, self.rel_path, self.ctor_aliases)
                        if type(lo) is int and type(hi) is int and ((base_it[rng].text == ".." and lo >= hi) or (base_it[rng].text == "..=" and lo > hi)):
                            return close_b + 1, _DIV_NONE
                    self.has_behavioral_code = True

        pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
        lvars = dict(pre_vars)
        self.ok_vars = set(pre_ok) - pat_names
        for nm in pat_names:
            if literal_nonempty_for:
                lvars[nm] = _LiteralBinding()
            else:
                lvars.pop(nm, None)
        ldecl: set[str] = set()
        self._loop_frames.append([False, False])
        try:
            body_div = self._walk_block(tokens[open_b + 1 : close_b], lvars, in_conditional=body_cond, is_fn_root=False, declared=ldecl)
        finally:
            saw_break, saw_continue = self._loop_frames.pop()
        loop_ok = self.ok_vars
        self.ok_vars = set(pre_ok)
        self._sync_branch(literal_vars, pre_vars, lvars, pat_names, ldecl, unconditional=(literal_nonempty_for and not in_conditional))
        self._sync_ok_vars(self.ok_vars, pre_ok, loop_ok, pat_names, ldecl, unconditional=(literal_nonempty_for and not in_conditional))
        if iter_mut_ident is not None:
            literal_vars.pop(iter_mut_ident, None)
            self.ok_vars.discard(iter_mut_ident)
        if body_always_runs and body_div == _DIV_FN and not saw_break and (kw != "for" or not saw_continue):
            return close_b + 1, _DIV_FN
        return close_b + 1, _DIV_NONE

    def _walk_match(
        self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, _LiteralBinding], *, in_conditional: bool, is_fn_root: bool = False
    ) -> tuple[int, int]:
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return len(tokens), _DIV_NONE
        scrut, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)
        sdiv = self._scan_expr(scrut, literal_vars, in_conditional=in_conditional)
        if sdiv:
            return close_b + 1, sdiv
        scrut_lit = _is_pure_literal_expr(scrut, literal_vars, self.rel_path, self.ctor_aliases)
        if not scrut_lit:
            self.has_behavioral_code = True

        pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
        parsed_arms = _parse_match_arms(tokens[open_b + 1 : close_b], self.rel_path)

        if scrut_lit:
            for pat, is_block, body in parsed_arms:
                mres = _literal_pattern_match(pat, scrut, pre_vars, self.rel_path, self.ctor_aliases)
                if mres == "no_match":
                    continue
                if mres != "match":
                    # Fail-closed: cannot tell whether this arm matched or fell through.
                    return close_b + 1, _DIV_NONE
                pat_only, _ = _split_pat_guard(pat, self.rel_path)
                pat_names = set(_extract_pattern_idents(pat_only, self.rel_path)[0])
                avars = dict(pre_vars)
                avars.update(_bind_literal_pat(pat_only, scrut, pre_vars, self.rel_path, self.ctor_aliases))
                self.ok_vars = set(pre_ok) - pat_names
                adecl: set[str] = set()
                if is_block:
                    arm_div = self._walk_block(body[1:-1], avars, in_conditional=in_conditional, is_fn_root=is_fn_root, declared=adecl)
                else:
                    arm_div = self._scan_expr(body, avars, in_conditional=in_conditional, is_tail_return=is_fn_root)
                arm_ok = self.ok_vars
                self.ok_vars = set(pre_ok)
                self._sync_branch(literal_vars, pre_vars, avars, pat_names, adecl, unconditional=(not in_conditional))
                self._sync_ok_vars(self.ok_vars, pre_ok, arm_ok, pat_names, adecl, unconditional=(not in_conditional))
                return close_b + 1, arm_div
            return close_b + 1, _DIV_NONE

        arm_idx = 0
        saw_irref = False
        all_div = _DIV_FN
        post_ok = set(pre_ok)
        for pat, is_block, body in parsed_arms:
            pat_only, guard = _split_pat_guard(pat, self.rel_path)
            pat_names = set(_extract_pattern_idents(pat_only, self.rel_path)[0])
            avars = dict(pre_vars)
            self.ok_vars = set(pre_ok) - pat_names
            for nm in pat_names:
                avars.pop(nm, None)
            if guard is not None:
                gval = _eval_const_bool(guard, avars, self.rel_path, self.ctor_aliases)
                if gval is False or (gval is None and _is_pure_literal_expr(guard, avars, self.rel_path, self.ctor_aliases)):
                    continue
                if self._scan_expr(guard, avars, in_conditional=True):
                    arm_ok = self.ok_vars
                    self._sync_branch(literal_vars, pre_vars, avars, pat_names, set(), unconditional=False)
                    self._sync_ok_vars(post_ok, pre_ok, arm_ok, pat_names, set(), unconditional=False)
                    continue
            irref = (guard is None) and _is_irrefutable_pattern(pat_only, self.rel_path)
            arm_cond = in_conditional if (arm_idx == 0 and irref) else True
            adecl: set[str] = set()
            if is_block:
                arm_div = self._walk_block(body[1:-1], avars, in_conditional=arm_cond, is_fn_root=is_fn_root, declared=adecl)
            else:
                arm_div = self._scan_expr(body, avars, in_conditional=arm_cond, is_tail_return=is_fn_root)
            arm_ok = self.ok_vars
            self._sync_branch(literal_vars, pre_vars, avars, pat_names, adecl, unconditional=(arm_idx == 0 and irref and not in_conditional))
            self._sync_ok_vars(post_ok, pre_ok, arm_ok, pat_names, adecl, unconditional=(arm_idx == 0 and irref and not in_conditional))
            all_div = min(all_div, arm_div)
            arm_idx += 1
            if irref:
                saw_irref = True
                break
        self.ok_vars = post_ok
        return close_b + 1, (all_div if (arm_idx > 0 and saw_irref) else _DIV_NONE)

    def _walk_block(
        self,
        tokens: Sequence[_ATok],
        literal_vars: dict[str, _LiteralBinding],
        *,
        in_conditional: bool,
        cond_has_matches: bool = False,
        is_fn_root: bool,
        declared: set[str] | None = None,
    ) -> int:
        """Walk statements in a block; return divergence level (`_DIV_NONE`, `_DIV_LOOP`, or `_DIV_FN`)."""
        i, n = 0, len(tokens)
        while i < n:
            skip_cfg = False
            while i < n and tokens[i].kind == "ATTR":
                close = _match_delim(tokens, i, self.rel_path)
                skip_cfg = skip_cfg or _is_forbidden_cfg_attr(tokens[i + 1 : close])
                i = close + 1
            if i >= n:
                break
            tok = tokens[i]
            if _is_op(tok, ";"):
                i += 1
                continue
            if skip_cfg:
                i = self._skip_stmt(tokens, i)
                continue

            if _is_ident(tok, "macro_rules"):
                if i + 2 < n and _is_op(tokens[i + 1], "!") and tokens[i + 2].kind == "IDENT":
                    mname = _strip_raw(tokens[i + 2].text)
                    if mname in _SHADOWABLE_MACROS:
                        self.shadowed_macros.append((tokens[i + 2].line, f"macro_rules! {mname}"))
                    if i + 3 < n and _is_open(tokens[i + 3]):
                        i = _match_delim(tokens, i + 3, self.rel_path) + 1
                        i += int(i < n and _is_op(tokens[i], ";"))
                        continue
                i = self._skip_stmt(tokens, i)
                continue

            if _is_ident(tok, "use"):
                end = self._skip_stmt(tokens, i + 1, semi_only=True)
                use_end = end - 1 if (end > i + 1 and _is_op(tokens[end - 1], ";")) else end
                for ln, orig, bound, is_std_root in _parse_use_entries(tokens, i + 1, use_end, self.rel_path):
                    if bound in _STD_PREFIXES:
                        self.shadowed_macros.append((ln, f"use ... {bound}"))
                    elif bound in _SHADOWABLE_MACROS and (not is_std_root or orig != bound):
                        self.shadowed_macros.append((ln, f"use ... {bound}"))
                    if orig in _RESULT_LITERAL_CTORS and bound != orig:
                        self.ctor_aliases[bound] = orig
                i = end
                continue

            # Skip nested items (`fn`, `mod`, `struct`, `enum`, `trait`, `impl`, `type`, `union`, `static`, `const`).
            scan = i
            if _is_ident(tokens[scan], "pub"):
                scan += 1
                if scan < n and _is_op(tokens[scan], "("):
                    scan = _match_delim(tokens, scan, self.rel_path) + 1
            while scan < n and tokens[scan].kind == "IDENT" and tokens[scan].text in ("const", "async", "unsafe", "extern", "default"):
                w = tokens[scan].text
                if (w == "const" and scan + 1 < n and not _is_ident(tokens[scan + 1], "fn")) or (
                    w == "unsafe" and scan + 1 < n and _is_op(tokens[scan + 1], "{")
                ) or (w == "async" and scan + 1 < n and tokens[scan + 1].kind == "OP" and tokens[scan + 1].text in ("{", "|", "||")):
                    break
                scan += 2 if (w == "extern" and scan + 1 < n and tokens[scan + 1].kind == "STRING") else 1
            if scan < n and _is_ident(tokens[scan], "mod") and scan + 1 < n and tokens[scan + 1].kind == "IDENT":
                if _strip_raw(tokens[scan + 1].text) in _STD_PREFIXES:
                    self.shadowed_macros.append((tokens[scan + 1].line, f"mod {_strip_raw(tokens[scan + 1].text)}"))
                i = self._skip_stmt(tokens, scan + 1)
                continue
            if scan < n and tokens[scan].kind == "IDENT" and tokens[scan].text in ("fn", "mod", "struct", "enum", "trait", "impl", "type", "union", "static"):
                i = self._skip_stmt(tokens, scan + 1, semi_only=(tokens[scan].text in ("type", "static")))
                continue
            if scan < n and _is_ident(tokens[scan], "const"):
                end = self._skip_stmt(tokens, scan + 1, semi_only=True)
                stmt_end = end - 1 if (end > scan + 1 and _is_op(tokens[end - 1], ";")) else end
                if scan + 1 < stmt_end and tokens[scan + 1].kind == "IDENT":
                    cname = tokens[scan + 1].text
                    if declared is not None:
                        declared.add(cname)
                    eq = _find_first_top_level_op(tokens[scan + 1 : stmt_end], frozenset({"="}), self.rel_path)
                    if eq != -1:
                        init = tokens[scan + 2 + eq : stmt_end]
                        if _is_pure_literal_expr(init, literal_vars, self.rel_path, self.ctor_aliases):
                            literal_vars[cname] = _make_literal_binding(init, literal_vars, self.rel_path, self.ctor_aliases)
                        else:
                            literal_vars.pop(cname, None)
                i = end
                continue

            if _is_ident(tok, "let"):
                end = self._skip_stmt(tokens, i + 1, semi_only=True)
                stmt = tokens[i + 1 : end - 1] if (end > i + 1 and _is_op(tokens[end - 1], ";")) else tokens[i + 1 : end]
                eq = _find_first_top_level_op(stmt, frozenset({"="}), self.rel_path)
                if eq == -1:
                    names, _ = _extract_pattern_idents(stmt, self.rel_path)
                    for nm in names:
                        literal_vars.pop(nm, None)
                        self.ok_vars.discard(nm)
                        if declared is not None:
                            declared.add(nm)
                    i = end
                    continue
                pat, rhs = stmt[:eq], stmt[eq + 1 :]
                else_idx, k = -1, 0
                while k < len(rhs):
                    if _is_open(rhs[k]):
                        k = _match_delim(rhs, k, self.rel_path) + 1
                        continue
                    if _is_ident(rhs[k], "if"):
                        k = self._skip_if_chain(rhs, k)
                        continue
                    if _is_ident(rhs[k], "else"):
                        else_idx = k
                        break
                    k += 1
                init = rhs[:else_idx] if else_idx != -1 else rhs
                idiv = self._scan_expr(init, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                if idiv:
                    return idiv
                init_lit = _is_pure_literal_expr(init, literal_vars, self.rel_path, self.ctor_aliases)
                if else_idx != -1 and else_idx + 1 < len(rhs) and _is_op(rhs[else_idx + 1], "{"):
                    eclose = _match_delim(rhs, else_idx + 1, self.rel_path)
                    else_body = rhs[else_idx + 2 : eclose]
                    if init_lit:
                        mres = _literal_pattern_match(_strip_pat_type_annot(pat, self.rel_path), init, literal_vars, self.rel_path, self.ctor_aliases)
                        if mres == "no_match":
                            pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                            evars, edecl = dict(pre_vars), set()
                            ediv = self._walk_block(else_body, evars, in_conditional=in_conditional, is_fn_root=False, declared=edecl)
                            branch_ok = self.ok_vars
                            self.ok_vars = set(pre_ok)
                            self._sync_branch(literal_vars, pre_vars, evars, set(), edecl, unconditional=(not in_conditional))
                            self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), edecl, unconditional=(not in_conditional))
                            return ediv or _DIV_FN
                    else:
                        if not _is_irrefutable_pattern(_strip_pat_type_annot(pat, self.rel_path), self.rel_path):
                            pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                            evars, edecl = dict(pre_vars), set()
                            self._walk_block(else_body, evars, in_conditional=True, is_fn_root=False, declared=edecl)
                            branch_ok = self.ok_vars
                            self.ok_vars = set(pre_ok)
                            self._sync_branch(literal_vars, pre_vars, evars, set(), edecl, unconditional=False)
                            self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), edecl, unconditional=False)
                names, is_simple = _extract_pattern_idents(pat, self.rel_path)
                if declared is not None:
                    declared.update(names)
                for nm in names:
                    self.mut_aliases.pop(nm, None)
                    self.ok_vars.discard(nm)
                init_u = _unwrap_parens(init, self.rel_path)
                mut_target: str | None = None
                if is_simple:
                    if (
                        len(init_u) == 3
                        and _is_op(init_u[0], "&")
                        and _is_ident(init_u[1], "mut")
                        and init_u[2].kind == "IDENT"
                        and (init_u[2].text in literal_vars or init_u[2].text in self.ok_vars)
                    ):
                        mut_target = init_u[2].text
                    elif len(init_u) == 1 and init_u[0].kind == "IDENT" and init_u[0].text in self.mut_aliases:
                        mut_target = self.mut_aliases[init_u[0].text]
                    elif (
                        len(init_u) == 4
                        and _is_op(init_u[0], "&")
                        and _is_ident(init_u[1], "mut")
                        and _is_op(init_u[2], "*")
                        and init_u[3].kind == "IDENT"
                        and init_u[3].text in self.mut_aliases
                    ):
                        mut_target = self.mut_aliases[init_u[3].text]
                if mut_target is not None:
                    self.mut_aliases[names[0]] = mut_target
                    literal_vars.pop(names[0], None)
                elif init_lit:
                    if is_simple:
                        literal_vars[names[0]] = _make_literal_binding(init, literal_vars, self.rel_path, self.ctor_aliases)
                        if else_idx == -1 and self._is_ok_wrapped_expr(init):
                            self.ok_vars.add(names[0])
                    else:
                        literal_vars.update(_bind_literal_pat(pat, init, literal_vars, self.rel_path, self.ctor_aliases))
                else:
                    for nm in names:
                        literal_vars.pop(nm, None)
                    if is_simple and else_idx == -1 and self._is_ok_wrapped_expr(init):
                        self.ok_vars.add(names[0])
                i = end
                continue

            if _is_ident(tok, "if"):
                after_if = self._skip_if_chain(tokens, i)
                if not (after_if < n and self._is_expr_continuation(tokens[after_if])):
                    tail_root = is_fn_root and (after_if == n)
                    next_i, div = self._walk_if(tokens, i, literal_vars, in_conditional=in_conditional, is_fn_root=tail_root)
                    next_i += int(next_i < n and _is_op(tokens[next_i], ";"))
                    if div:
                        return div
                    i = next_i
                    continue
            if _is_ident(tok, "match"):
                ob = self._find_block_open(tokens, i + 1)
                mend = (_match_delim(tokens, ob, self.rel_path) + 1) if ob != -1 else n
                if not (mend < n and self._is_expr_continuation(tokens[mend])):
                    next_i, mdiv = self._walk_match(tokens, i, literal_vars, in_conditional=in_conditional, is_fn_root=(is_fn_root and mend == n))
                    if mdiv:
                        return mdiv
                    i = next_i + int(next_i < n and _is_op(tokens[next_i], ";"))
                    continue
            if tok.kind == "LIFETIME" and i + 2 < n and _is_op(tokens[i + 1], ":"):
                nxt_tok = tokens[i + 2]
                if nxt_tok.kind == "IDENT" and nxt_tok.text in ("while", "for", "loop"):
                    next_i, ldiv = self._walk_loop(tokens, i + 2, literal_vars, in_conditional=in_conditional)
                    if ldiv:
                        return ldiv
                    i = next_i + int(next_i < n and _is_op(tokens[next_i], ";"))
                    continue
                if _is_op(nxt_tok, "{"):
                    close = _match_delim(tokens, i + 2, self.rel_path)
                    if not (close + 1 < n and self._is_expr_continuation(tokens[close + 1])):
                        pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                        bvars, bdecl = dict(pre_vars), set()
                        bdiv = self._walk_block(
                            tokens[i + 3 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=(is_fn_root and close + 1 == n), declared=bdecl
                        )
                        branch_ok = self.ok_vars
                        self.ok_vars = set(pre_ok)
                        self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                        self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                        if bdiv == _DIV_FN:
                            return _DIV_FN
                        i = close + 1 + int(close + 1 < n and _is_op(tokens[close + 1], ";"))
                        continue
            if tok.kind == "IDENT" and tok.text in ("while", "for", "loop"):
                next_i, ldiv = self._walk_loop(tokens, i, literal_vars, in_conditional=in_conditional)
                if ldiv:
                    return ldiv
                i = next_i + int(next_i < n and _is_op(tokens[next_i], ";"))
                continue
            if _is_ident(tok, "unsafe") and i + 1 < n and _is_op(tokens[i + 1], "{"):
                close = _match_delim(tokens, i + 1, self.rel_path)
                if not (close + 1 < n and self._is_expr_continuation(tokens[close + 1])):
                    pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                    bvars, bdecl = dict(pre_vars), set()
                    bdiv = self._walk_block(
                        tokens[i + 2 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=(is_fn_root and close + 1 == n), declared=bdecl
                    )
                    branch_ok = self.ok_vars
                    self.ok_vars = set(pre_ok)
                    self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                    self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                    if bdiv:
                        return bdiv
                    i = close + 1 + int(close + 1 < n and _is_op(tokens[close + 1], ";"))
                    continue
            if _is_op(tok, "{"):
                close = _match_delim(tokens, i, self.rel_path)
                if not (close + 1 < n and self._is_expr_continuation(tokens[close + 1])):
                    pre_vars, pre_ok = dict(literal_vars), set(self.ok_vars)
                    bvars, bdecl = dict(pre_vars), set()
                    bdiv = self._walk_block(
                        tokens[i + 1 : close], bvars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=(is_fn_root and close + 1 == n), declared=bdecl
                    )
                    branch_ok = self.ok_vars
                    self.ok_vars = set(pre_ok)
                    self._sync_branch(literal_vars, pre_vars, bvars, set(), bdecl, unconditional=(not in_conditional))
                    self._sync_ok_vars(self.ok_vars, pre_ok, branch_ok, set(), bdecl, unconditional=(not in_conditional))
                    if bdiv:
                        return bdiv
                    i = close + 1 + int(close + 1 < n and _is_op(tokens[close + 1], ";"))
                    continue
            if tok.kind == "IDENT" or _is_op(tok, "::"):
                segs, after = _parse_leading_path(tokens, i)
                if segs and after + 1 < n and _is_op(tokens[after], "!") and _is_op(tokens[after + 1], "{"):
                    close = _match_delim(tokens, after + 1, self.rel_path)
                    if not (close + 1 < n and self._is_expr_continuation(tokens[close + 1])):
                        has_semi = close + 1 < n and _is_op(tokens[close + 1], ";")
                        sdiv = self._scan_expr(
                            tokens[i : close + 1],
                            literal_vars,
                            in_conditional=in_conditional,
                            cond_has_matches=cond_has_matches,
                            is_tail_return=(is_fn_root and not has_semi and close + 1 == n),
                        )
                        if sdiv:
                            return sdiv
                        i = close + 2 if has_semi else (close + 1)
                        continue

            j = i
            while j < n and not _is_op(tokens[j], ";"):
                j = (_match_delim(tokens, j, self.rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
            has_semi = j < n and _is_op(tokens[j], ";")
            sdiv = self._scan_expr(tokens[i:j], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_tail_return=(is_fn_root and not has_semi and j == n))
            if sdiv:
                return sdiv
            i = j + 1 if has_semi else j
        return _DIV_NONE


def check_test_body(
    body_source: str,
    *,
    sig_source: str = "",
    attrs: Sequence[str] = (),
    fn_name: str = "<test>",
    rel_path: str = "<source>",
    base_line: int = 1,
    file_shadowed_macros: Sequence[tuple[int, str]] = (),
    file_ctor_aliases: dict[str, str] | None = None,
    file_shadowed_result: bool = False,
) -> AssertionCheckResult:
    """Verify a claiming Rust test body contains at least one non-trivial failure-detecting assertion."""
    if file_shadowed_macros:
        ln, desc = file_shadowed_macros[0]
        return AssertionCheckResult(
            False, "shadowed_assertion_macro",
            f"{rel_path}:{ln}: claiming test {fn_name!r} is in a file/package that shadows assertion macro ({desc})",
        )
    try:
        tokens = _lex_rust(body_source, rel_path=rel_path, base_line=base_line)
        body_shadowed_result = bool(_find_shadowed_result_types_in_tokens(tokens, rel_path))
        returns_result = _signature_returns_result(
            sig_source, rel_path, shadowed_result=(file_shadowed_result or body_shadowed_result)
        )
    except AssertionStrengthError as exc:
        return AssertionCheckResult(False, "malformed_body", str(exc))
    if not tokens:
        return AssertionCheckResult(False, "empty_body", f"{rel_path}:{base_line}: claiming test {fn_name!r} has an empty or comment-only body")

    analyzer = _BodyAnalyzer(rel_path=rel_path, returns_result=returns_result, ctor_aliases=file_ctor_aliases)
    try:
        analyzer._walk_block(tokens, {}, in_conditional=False, is_fn_root=True)
    except AssertionStrengthError as exc:
        return AssertionCheckResult(False, "malformed_body", str(exc))
    if analyzer.shadowed_macros:
        ln, desc = analyzer.shadowed_macros[0]
        return AssertionCheckResult(
            False, "shadowed_assertion_macro",
            f"{rel_path}:{ln}: claiming test {fn_name!r} shadows standard assertion macro ({desc})",
        )

    valid, taut = list(analyzer.valid), list(analyzer.tautological)
    if _has_should_panic_attr(attrs):
        if analyzer.has_behavioral_code:
            valid.append(AssertionFinding("should_panic", base_line, False, "#[should_panic] test exercises behavioral code"))
        else:
            taut.append(AssertionFinding("should_panic", base_line, True, "#[should_panic] test has only unconditional panic/literal code"))

    if valid:
        kinds = ", ".join(sorted({f.kind for f in valid}))
        return AssertionCheckResult(True, "passed", f"verified {len(valid)} non-trivial assertion(s) ({kinds})", tuple(valid), tuple(taut))
    if taut:
        sample = "; ".join(f"line {f.line}: {f.detail}" for f in taut[:3])
        return AssertionCheckResult(
            False, "tautological_assertion",
            f"{rel_path}:{base_line}: claiming test {fn_name!r} contains only tautological assertion(s) ({sample})", (), tuple(taut),
        )
    return AssertionCheckResult(False, "no_assertion", f"{rel_path}:{base_line}: claiming test {fn_name!r} has no failure-detecting assertion")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect claiming Rust test bodies for non-trivial assertions.")
    parser.add_argument("--candidate-dir", required=True, help="Path to candidate Rust repository checkout.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical deterministic JSON.")
    args = parser.parse_args(argv)
    try:
        from .mapper import MapperError, extract_claims
    except ImportError:
        from mapper import MapperError, extract_claims  # type: ignore[no-redef]
    try:
        claims = extract_claims(args.candidate_dir)
    except (MapperError, AssertionStrengthError) as exc:
        print(f"engine-grade assertions: {exc}", file=sys.stderr)
        return 1

    results = []
    failed_count = 0
    for claim in claims:
        chk = claim.assertion_check
        if chk is None or not chk.passed:
            failed_count += 1
        results.append({
            "assertion_check": chk.to_dict() if chk is not None else None,
            "file_path": claim.file_path,
            "fn_name": claim.fn_name,
            "line": claim.line,
            "requirement_ids": list(claim.requirement_ids),
            "test_path": claim.test_path,
        })
    payload = {
        "failed_count": failed_count,
        "passed_count": len(claims) - failed_count,
        "results": results,
        "schema_version": SCHEMA_VERSION,
        "total_claims": len(claims),
    }
    if args.as_json:
        sys.stdout.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
    else:
        status = "OK" if failed_count == 0 else "FAIL"
        print(f"engine-grade assertions: {status} (total={len(claims)}, passed={len(claims) - failed_count}, failed={failed_count})")
    return 0 if failed_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
