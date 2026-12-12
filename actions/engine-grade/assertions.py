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
_SHADOWABLE_MACROS = frozenset({"assert", "assert_eq", "assert_ne", "matches"})
_DIVERGING_MACROS = frozenset({"panic", "unreachable", "unimplemented", "todo"})
_STD_PREFIXES = frozenset({"std", "core"})
_RESULT_LITERAL_CTORS = frozenset({"Some", "None", "Ok", "Err"})
_TRIVIAL_OPT_RES_METHODS = frozenset({"is_some", "is_none", "is_ok", "is_err"})
_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="})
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


def _split_top_level(tokens: Sequence[_ATok], sep: str, rel_path: str) -> list[list[_ATok]]:
    """Split tokens on OP(sep) outside (), [], {}, and turbofish ::<...>."""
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
        if _is_op(tok, "::") and i + 1 < n and _is_op(tokens[i + 1], "<"):
            cur.extend((tok, tokens[i + 1]))
            angle, i = angle + 1, i + 2
            continue
        if angle > 0 and tok.kind == "OP":
            if tok.text == "<":
                angle += 1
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


def find_ctor_aliases(source: str, rel_path: str = "<source>") -> dict[str, str]:
    """Find `use ...::{Ok|Err|Some|None} as <alias>;` constructor aliases in Rust source."""
    tokens = _lex_rust(source, rel_path=rel_path)
    return _find_ctor_aliases_in_tokens(tokens, rel_path)


def _find_ctor_aliases_in_tokens(tokens: Sequence[_ATok], rel_path: str) -> dict[str, str]:
    aliases: dict[str, str] = {}
    i, n = 0, len(tokens)
    while i < n:
        if _is_ident(tokens[i], "use"):
            j = i + 1
            while j < n and not _is_op(tokens[j], ";"):
                j = (_match_delim(tokens, j, rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
            for _, orig, bound, _ in _parse_use_entries(tokens, i + 1, j, rel_path):
                if orig in _RESULT_LITERAL_CTORS and bound != orig:
                    aliases[bound] = orig
            i = j + 1
            continue
        i += 1
    return aliases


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
            j = i + 1
            while j < n and not _is_op(tokens[j], ";"):
                j = (_match_delim(tokens, j, rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
            for ln, _, bound, is_std_root in _parse_use_entries(tokens, i + 1, j, rel_path):
                if bound in _STD_PREFIXES:
                    violations.append((ln, f"use ... {bound}"))
                elif bound in _SHADOWABLE_MACROS and (not is_std_root or pending_pub):
                    prefix = "pub use" if pending_pub else "use"
                    violations.append((ln, f"{prefix} ... {bound}"))
            pending_macro_use = pending_proc_macro = pending_pub = False
            i = j + 1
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


def _signature_returns_result(sig_source: str, rel_path: str) -> bool:
    """Return True if a Rust function signature declares a `Result` return type."""
    if not sig_source.strip():
        return False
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
        return False
    ret_toks: list[_ATok] = []
    for tok in tokens[arrow_idx + 1 :]:
        if _is_ident(tok, "where"):
            break
        ret_toks.append(tok)
    ret_toks = _unwrap_parens(ret_toks, rel_path)
    segs, _ = _parse_leading_path(ret_toks, 0) if ret_toks else ((), 0)
    return bool(segs) and segs[-1] == "Result"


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
            if k + 1 < n and _is_op(tokens[k + 1], "<"):
                k, depth = k + 2, 1
                while k < n and depth > 0:
                    if tokens[k].kind == "OP":
                        if tokens[k].text == "<":
                            depth += 1
                        elif tokens[k].text == ">":
                            depth -= 1
                        elif tokens[k].text == ">>":
                            depth = max(0, depth - 2)
                    k += 1
                if k < n and _is_op(tokens[k], "::"):
                    k += 1
                    continue
                break
            k += 1
            continue
        break
    return tuple(segs), k


def _is_std_or_bare_macro(segs: tuple[str, ...], target: frozenset[str]) -> str | None:
    if segs and segs[-1] in target and (len(segs) == 1 or (len(segs) == 2 and segs[0] in _STD_PREFIXES)):
        return segs[-1]
    return None


def _is_option_result_ctor(segs: tuple[str, ...], ctor_aliases: dict[str, str] | None = None) -> str | None:
    if not segs:
        return None
    if len(segs) == 1 and ctor_aliases and segs[0] in ctor_aliases:
        return ctor_aliases[segs[0]]
    if segs[-1] not in _RESULT_LITERAL_CTORS:
        return None
    if len(segs) == 1 or (segs[-2] in ("Option", "Result") and (len(segs) == 2 or segs[0] in _STD_PREFIXES)):
        return segs[-1]
    return None


def _find_lowest_prec_binary_op(expr: Sequence[_ATok], ops: frozenset[str], rel_path: str) -> int:
    """Return index of rightmost top-level binary operator in `ops`, or -1."""
    found, i, n, angle = -1, 0, len(expr), 0
    while i < n:
        tok = expr[i]
        if _is_open(tok):
            i = _match_delim(expr, i, rel_path) + 1
            continue
        if _is_op(tok, "::") and i + 1 < n and _is_op(expr[i + 1], "<"):
            angle, i = angle + 1, i + 2
            continue
        if angle > 0 and tok.kind == "OP":
            if tok.text == "<":
                angle += 1
            elif tok.text == ">":
                angle -= 1
            elif tok.text == ">>":
                angle = max(0, angle - 2)
            i += 1
            continue
        if angle == 0 and tok.kind == "OP" and tok.text in ops and i > 0:
            prev = expr[i - 1]
            if tok.text not in _UNARY_PREFIX_OPS or prev.kind != "OP" or prev.text in _CLOSE_DELIMS or prev.text in ("?", ">", ">>"):
                found = i
        i += 1
    return found


def _parse_num_literal(text: str) -> int | float | None:
    cleaned = re.sub(r"(?:[iu](?:8|16|32|64|128|size)|f(?:32|64))$", "", text).replace("_", "")
    if "." in cleaned or ("e" in cleaned.lower() and not cleaned.lower().startswith("0x")):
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
    if text.startswith(('b"', 'c"', "br", "cr")):
        return None
    if text.startswith("r"):
        q = text.find('"')
        return text[q + 1 : len(text) - q] if q != -1 else None
    if text.startswith('"') and text.endswith('"') and "\\" not in text:
        return text[1:-1]
    return None


def _eval_const_scalar(expr: Sequence[_ATok], literal_vars: dict[str, bool | None], rel_path: str) -> Any:
    """Evaluate simple constant bool/int/str expressions for tautology and dead-branch detection."""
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
            return literal_vars.get(tok.text)
        if tok.kind == "NUMBER":
            return _parse_num_literal(tok.text)
        if tok.kind == "STRING":
            return _decode_simple_string(tok.text)
        return None
    if _is_op(cur[0], "!"):
        val = _eval_const_scalar(cur[1:], literal_vars, rel_path)
        return (not val) if isinstance(val, bool) else None
    if _is_op(cur[0], "-"):
        val = _eval_const_scalar(cur[1:], literal_vars, rel_path)
        return (-val) if (isinstance(val, (int, float)) and not isinstance(val, bool)) else None
    for op_group in (frozenset({"||"}), frozenset({"&&"}), _CMP_OPS, frozenset({"+", "-"}), frozenset({"*", "/"})):
        idx = _find_lowest_prec_binary_op(cur, op_group, rel_path)
        if idx == -1:
            continue
        op = cur[idx].text
        lv = _eval_const_scalar(cur[:idx], literal_vars, rel_path)
        rv = _eval_const_scalar(cur[idx + 1 :], literal_vars, rel_path)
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
                return int(lv / rv) if type(lv) is int else (lv / rv)
            fn = _INT_OPS.get(op)
            return fn(lv, rv) if fn is not None else None
        return None
    return None


def _eval_const_bool(expr: Sequence[_ATok], literal_vars: dict[str, bool | None], rel_path: str) -> bool | None:
    val = _eval_const_scalar(expr, literal_vars, rel_path)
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
    literal_vars: dict[str, bool | None],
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

    # Block `{ let x = lit; ...; lit_tail }`.
    if _is_op(cur[0], "{") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
        stmts = _split_top_level(cur[1:-1], ";", rel_path)
        if not stmts:
            return True
        bvars = dict(literal_vars)
        for stmt in stmts[:-1]:
            if not stmt:
                continue
            if _is_ident(stmt[0], "let"):
                eq_idx = _find_lowest_prec_binary_op(stmt[1:], frozenset({"="}), rel_path)
                if eq_idx == -1:
                    return False
                pat, init = stmt[1 : 1 + eq_idx], stmt[1 + eq_idx + 1 :]
                if not _is_pure_literal_expr(init, bvars, rel_path, ctor_aliases):
                    return False
                names, is_simple = _extract_pattern_idents(pat, rel_path)
                if is_simple:
                    bvars[names[0]] = _eval_const_bool(init, bvars, rel_path)
                else:
                    for nm in names:
                        bvars[nm] = None
            elif not _is_pure_literal_expr(stmt, bvars, rel_path, ctor_aliases):
                return False
        return True if not stmts[-1] else _is_pure_literal_expr(stmts[-1], bvars, rel_path, ctor_aliases)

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

    # Binary operators.
    for op_group in (
        frozenset({"||"}), frozenset({"&&"}), _CMP_OPS, frozenset({"|"}), frozenset({"^"}),
        frozenset({"&"}), frozenset({"<<", ">>"}), frozenset({"+", "-"}), frozenset({"*", "/", "%"}),
    ):
        idx = _find_lowest_prec_binary_op(cur, op_group, rel_path)
        if idx != -1:
            return _is_pure_literal_expr(cur[:idx], literal_vars, rel_path, ctor_aliases) and _is_pure_literal_expr(
                cur[idx + 1 :], literal_vars, rel_path, ctor_aliases
            )

    # Cast `<expr> as <Type>`.
    top = _top_level_tokens(cur, rel_path)
    for idx, tok in enumerate(cur):
        if _is_ident(tok, "as") and idx > 0 and tok in top:
            return _is_pure_literal_expr(cur[:idx], literal_vars, rel_path, ctor_aliases)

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

    # Option/Result constructors (`None`, `Some(lit)`, `Ok(lit)`, `Err(lit)`) and `matches!(lit, ...)`.
    segs, after = _parse_leading_path(cur, 0)
    ctor = _is_option_result_ctor(segs, ctor_aliases)
    if ctor == "None" and after == len(cur):
        return True
    if ctor in ("Some", "Ok", "Err") and after < len(cur) and _is_op(cur[after], "(") and _match_delim(cur, after, rel_path) == len(cur) - 1:
        return _is_pure_literal_expr(cur[after + 1 : -1], literal_vars, rel_path, ctor_aliases)
    if _is_std_or_bare_macro(segs, frozenset({"matches"})) and after + 1 < len(cur) and _is_op(cur[after], "!") and _is_open(cur[after + 1]):
        if _match_delim(cur, after + 1, rel_path) == len(cur) - 1:
            args = _split_top_level(cur[after + 2 : -1], ",", rel_path)
            return bool(args) and _is_pure_literal_expr(args[0], literal_vars, rel_path, ctor_aliases)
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
    i, n = 0, len(pat_tokens)
    while i < n:
        if _is_open(pat_tokens[i]):
            i = _match_delim(pat_tokens, i, rel_path) + 1
            continue
        if _is_ident(pat_tokens[i], "if"):
            return False
        i += 1
    for arm in _split_top_level(pat_tokens, "|", rel_path):
        cur = _unwrap_parens(arm, rel_path)
        if not cur:
            continue
        if len(cur) == 1 and _is_op(cur[0], ".."):
            return True
        if len(cur) == 1 and cur[0].kind == "IDENT":
            name = _strip_raw(cur[0].text)
            if name == "_" or (name not in ("true", "false", "None") and (name[0].islower() or name[0] == "_")):
                return True
        if len(cur) == 2 and cur[0].kind == "IDENT" and cur[0].text in ("mut", "ref") and cur[1].kind == "IDENT":
            name = _strip_raw(cur[1].text)
            if name[0].islower() or name[0] == "_":
                return True
        if _is_op(cur[0], "(") and _match_delim(cur, 0, rel_path) == len(cur) - 1:
            elems = [e for e in _split_top_level(cur[1:-1], ",", rel_path) if e]
            if elems and all(_is_irrefutable_pattern(e, rel_path) for e in elems):
                return True
    return False


def _analyze_matches_call(
    args_tokens: Sequence[_ATok], literal_vars: dict[str, bool | None], rel_path: str, ctor_aliases: dict[str, str] | None = None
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
    expr: Sequence[_ATok], literal_vars: dict[str, bool | None], rel_path: str, ctor_aliases: dict[str, str] | None = None
) -> tuple[bool, str]:
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return True, "empty assertion condition"
    if _is_pure_literal_expr(cur, literal_vars, rel_path, ctor_aliases):
        return True, "constant/literal assertion condition"
    const_b = _eval_const_bool(cur, literal_vars, rel_path)
    if const_b is not None:
        return True, f"constant boolean condition (evaluates to {str(const_b).lower()})"

    if _find_lowest_prec_binary_op(cur, frozenset({"||"}), rel_path) != -1:
        pos_keys: set[tuple[tuple[str, str], ...]] = set()
        neg_keys: set[tuple[tuple[str, str], ...]] = set()
        for d in _split_top_level(cur, "||", rel_path):
            du = _unwrap_parens(d, rel_path)
            taut, why = _is_tautological_bool_expr(du, literal_vars, rel_path, ctor_aliases)
            if taut and _eval_const_bool(du, literal_vars, rel_path) is not False:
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
        if all(_is_tautological_bool_expr(c, literal_vars, rel_path, ctor_aliases)[0] for c in _split_top_level(cur, "&&", rel_path)):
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
    literal_vars: dict[str, bool | None],
    rel_path: str,
    ctor_aliases: dict[str, str] | None = None,
) -> AssertionFinding:
    args = _split_top_level(args_tokens, ",", rel_path)
    if args and not args[-1]:
        args.pop()
    if macro_name == "assert":
        if not args or not args[0]:
            return AssertionFinding("assert", line, True, "empty assert!() invocation")
        taut, why = _is_tautological_bool_expr(args[0], literal_vars, rel_path, ctor_aliases)
        return AssertionFinding("assert", line, taut, why)
    if len(args) < 2 or not args[0] or not args[1]:
        return AssertionFinding(macro_name, line, True, f"malformed {macro_name}!() with fewer than 2 arguments")
    lhs, rhs = args[0], args[1]
    if _is_pure_literal_expr(lhs, literal_vars, rel_path, ctor_aliases) and _is_pure_literal_expr(rhs, literal_vars, rel_path, ctor_aliases):
        return AssertionFinding(macro_name, line, True, f"{macro_name}! compares only literal/constant expressions")
    if macro_name == "assert_eq" and not _expr_has_call(lhs) and _normalize_expr_key(lhs, rel_path) == _normalize_expr_key(rhs, rel_path):
        return AssertionFinding(macro_name, line, True, "assert_eq! compares identical non-call expression to itself")
    return AssertionFinding(macro_name, line, False, f"non-trivial {macro_name}!(...) assertion")


def _expr_is_literal_ok_or_err(expr: Sequence[_ATok], rel_path: str, ctor_aliases: dict[str, str] | None = None) -> str | None:
    cur = _unwrap_parens(expr, rel_path)
    if not cur:
        return None
    segs, after = _parse_leading_path(cur, 0)
    ctor = _is_option_result_ctor(segs, ctor_aliases)
    if ctor in ("Ok", "Err") and after < len(cur) and _is_op(cur[after], "(") and _match_delim(cur, after, rel_path) == len(cur) - 1:
        return ctor
    return None


def _expr_has_matches_call(
    expr: Sequence[_ATok], literal_vars: dict[str, bool | None], rel_path: str, ctor_aliases: dict[str, str] | None = None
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
        self.valid: list[AssertionFinding] = []
        self.tautological: list[AssertionFinding] = []
        self.shadowed_macros: list[tuple[int, str]] = []
        self.has_behavioral_code = False

    def _record(self, finding: AssertionFinding) -> None:
        (self.tautological if finding.tautological else self.valid).append(finding)

    def _skip_stmt(self, tokens: Sequence[_ATok], idx: int, *, semi_only: bool = False) -> int:
        n = len(tokens)
        while idx < n:
            tok = tokens[idx]
            if _is_open(tok):
                end = _match_delim(tokens, idx, self.rel_path)
                if not semi_only and _is_op(tok, "{"):
                    return end + 1
                idx = end + 1
                continue
            if _is_op(tok, ";"):
                return idx + 1
            idx += 1
        return n

    @staticmethod
    def _sync_mutated(parent: dict[str, bool | None], branch: dict[str, bool | None]) -> None:
        for k in list(parent):
            if k not in branch:
                parent.pop(k, None)

    def _invalidate_mutated_vars(self, expr: Sequence[_ATok], literal_vars: dict[str, bool | None]) -> None:
        n = len(expr)
        for i, tok in enumerate(expr):
            if tok.kind != "IDENT" or tok.text not in literal_vars:
                continue
            if i >= 2 and _is_op(expr[i - 2], "&") and _is_ident(expr[i - 1], "mut"):
                literal_vars.pop(tok.text, None)
                continue
            # Follow postfix projections `.field` / `[idx]` to detect `x = ...`, `x[0] = ...`, `x.f = ...`, `x.mut_method(...)`.
            k = i + 1
            while k < n:
                if _is_op(expr[k], "["):
                    k = _match_delim(expr, k, self.rel_path) + 1
                    continue
                if _is_op(expr[k], ".") and k + 1 < n:
                    if expr[k + 1].kind == "IDENT" and k + 2 < n and _is_op(expr[k + 2], "("):
                        if expr[k + 1].text not in _TRIVIAL_OPT_RES_METHODS:
                            literal_vars.pop(tok.text, None)
                            break
                        k = _match_delim(expr, k + 2, self.rel_path) + 1
                        continue
                    k += 2
                    continue
                break
            if k < n and expr[k].kind == "OP" and expr[k].text in _ASSIGN_OPS:
                literal_vars.pop(tok.text, None)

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
                if j >= 0 and (expr[j].kind == "IDENT" or (expr[j].kind == "OP" and expr[j].text in (".", "::", "!", ">", ">>", ")", "]", "?"))):
                    continue
                return list(expr[j + 1 : q_idx])
            if tok.kind == "OP" and tok.text in (">", ">>"):
                depth, k = (2 if tok.text == ">>" else 1), j - 1
                while k >= 0 and depth > 0:
                    if expr[k].kind == "OP":
                        depth += 2 if expr[k].text == ">>" else (1 if expr[k].text == ">" else (-1 if expr[k].text == "<" else 0))
                    k -= 1
                if k >= 0 and _is_op(expr[k], "::"):
                    j = k - 1
                    continue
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

    def _looks_like_closure_start(self, expr: Sequence[_ATok], idx: int) -> bool:
        if idx == 0:
            return True
        prev = expr[idx - 1]
        return (prev.kind == "OP" and prev.text in ("(", "[", "{", ",", "=", ";", ":", "=>", "->", "!", "&")) or (
            prev.kind == "IDENT" and prev.text in ("return", "move", "async")
        )

    def _skip_closure(self, expr: Sequence[_ATok], pipe_idx: int) -> int:
        n = len(expr)
        j = pipe_idx + 1
        if expr[pipe_idx].text != "||":
            while j < n and not _is_op(expr[j], "|"):
                j = (_match_delim(expr, j, self.rel_path) + 1) if _is_open(expr[j]) else (j + 1)
            j += 1
        if j < n and _is_op(expr[j], "->"):
            j += 1
            while j < n and not _is_op(expr[j], "{"):
                j = (_match_delim(expr, j, self.rel_path) + 1) if _is_open(expr[j]) else (j + 1)
        if j < n and _is_op(expr[j], "{"):
            return _match_delim(expr, j, self.rel_path) + 1
        while j < n and not (expr[j].kind == "OP" and expr[j].text in (",", ";")):
            j = (_match_delim(expr, j, self.rel_path) + 1) if _is_open(expr[j]) else (j + 1)
        return j

    def _check_result_return_value(
        self, ret_expr: Sequence[_ATok], line: int, literal_vars: dict[str, bool | None], *, in_conditional: bool, cond_has_matches: bool
    ) -> None:
        if not ret_expr:
            return
        ctor = _expr_is_literal_ok_or_err(ret_expr, self.rel_path, self.ctor_aliases)
        if ctor == "Err":
            if in_conditional:
                kind = "matches_check" if cond_has_matches else "result_err_check"
                self._record(AssertionFinding(kind, line, False, "conditional Result::Err(...) check"))
            return
        if ctor == "Ok" or _is_pure_literal_expr(ret_expr, literal_vars, self.rel_path, self.ctor_aliases):
            return
        self._record(AssertionFinding("result_return", line, False, "direct Result propagation from non-literal expression"))

    def _scan_expr(
        self,
        expr: Sequence[_ATok],
        literal_vars: dict[str, bool | None],
        *,
        in_conditional: bool,
        cond_has_matches: bool = False,
        is_tail_return: bool = False,
    ) -> bool:
        """Scan an expression for assertions, `?`, conditional panics, and behavioral code."""
        if not expr:
            return False
        self._invalidate_mutated_vars(expr, literal_vars)
        i, n, diverges, saw_behavioral = 0, len(expr), False, False

        while i < n:
            tok = expr[i]
            if tok.kind == "ATTR":
                close = _match_delim(expr, i, self.rel_path)
                if _is_forbidden_cfg_attr(expr[i + 1 : close]):
                    return False
                i = close + 1
                continue

            if tok.kind == "IDENT" and tok.text in ("move", "async"):
                nxt = i + 2 if (tok.text == "async" and i + 1 < n and _is_ident(expr[i + 1], "move")) else (i + 1)
                if nxt < n and expr[nxt].kind == "OP" and expr[nxt].text in ("|", "||"):
                    i = self._skip_closure(expr, nxt)
                    continue
                if tok.text == "async" and nxt < n and _is_op(expr[nxt], "{"):
                    close = _match_delim(expr, nxt, self.rel_path)
                    if close + 2 < n and _is_op(expr[close + 1], ".") and _is_ident(expr[close + 2], "await"):
                        self._walk_block(expr[nxt + 1 : close], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False)
                        saw_behavioral = True
                        i = close + 3
                        continue
                    i = close + 1
                    continue

            if tok.kind == "OP" and tok.text in ("|", "||") and self._looks_like_closure_start(expr, i):
                i = self._skip_closure(expr, i)
                continue

            if _is_ident(tok, "return"):
                ret_expr = expr[i + 1 :]
                if ret_expr:
                    self._scan_expr(ret_expr, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                    if self.returns_result:
                        self._check_result_return_value(ret_expr, tok.line, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                return True

            if tok.kind == "IDENT" and tok.text in ("break", "continue"):
                rest = expr[i + 1 :]
                if rest and rest[0].kind == "LIFETIME":
                    rest = rest[1:]
                if rest and tok.text == "break":
                    self._scan_expr(rest, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                return True

            if _is_ident(tok, "if"):
                i, bdiv = self._walk_if(expr, i, literal_vars, in_conditional=in_conditional, is_fn_root=False)
                diverges = diverges or bdiv
                continue
            if _is_ident(tok, "match"):
                i, mdiv = self._walk_match(expr, i, literal_vars, in_conditional=in_conditional)
                diverges = diverges or mdiv
                continue
            if tok.kind == "IDENT" and tok.text in ("while", "for", "loop"):
                i = self._walk_loop(expr, i, literal_vars, in_conditional=in_conditional)
                continue
            if _is_ident(tok, "unsafe") and i + 1 < n and _is_op(expr[i + 1], "{"):
                close = _match_delim(expr, i + 1, self.rel_path)
                diverges = diverges or self._walk_block(expr[i + 2 : close], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False)
                i = close + 1
                continue
            if _is_op(tok, "{"):
                close = _match_delim(expr, i, self.rel_path)
                diverges = diverges or self._walk_block(expr[i + 1 : close], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False)
                i = close + 1
                continue

            if tok.kind == "IDENT" or _is_op(tok, "::"):
                segs, after = _parse_leading_path(expr, i)
                if segs and after + 1 < n and _is_op(expr[after], "!") and _is_open(expr[after + 1]):
                    close = _match_delim(expr, after + 1, self.rel_path)
                    assert_kind = _is_std_or_bare_macro(segs, _ASSERT_MACROS)
                    if assert_kind is not None:
                        finding = _analyze_assert_macro(assert_kind, expr[after + 2 : close], tok.line, literal_vars, self.rel_path, self.ctor_aliases)
                        self._record(finding)
                        if not finding.tautological:
                            saw_behavioral = True
                    else:
                        div_kind = _is_std_or_bare_macro(segs, _DIVERGING_MACROS)
                        if div_kind is not None:
                            if div_kind == "panic" and in_conditional:
                                kind = "matches_check" if cond_has_matches else "conditional_panic"
                                self._record(AssertionFinding(kind, tok.line, False, f"conditional {div_kind}!() failure check"))
                            if i == 0 and close == n - 1:
                                diverges = True
                    i = close + 1
                    continue

            if _is_op(tok, "?") and self.returns_result:
                operand = self._postfix_operand_before(expr, i)
                if not operand or _is_pure_literal_expr(operand, literal_vars, self.rel_path, self.ctor_aliases):
                    self._record(AssertionFinding("result_try", tok.line, True, "'?' applied to literal/constant Result"))
                else:
                    self._record(AssertionFinding("result_try", tok.line, False, "error-propagating '?' check on Result"))
                    saw_behavioral = True
                i += 1
                continue

            if tok.kind == "OP" and tok.text in ("(", "["):
                close = _match_delim(expr, i, self.rel_path)
                for part in _split_top_level(expr[i + 1 : close], ",", self.rel_path):
                    if part:
                        self._scan_expr(part, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
                i = close + 1
                continue

            if tok.kind == "IDENT" and _strip_raw(tok.text) not in _NON_BEHAVIORAL_IDENTS and tok.text not in literal_vars and tok.text not in self.ctor_aliases:
                saw_behavioral = True
            i += 1

        if saw_behavioral:
            self.has_behavioral_code = True
        if is_tail_return and self.returns_result and not diverges:
            self._check_result_return_value(expr, expr[0].line, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches)
        return diverges

    def _find_block_open(self, tokens: Sequence[_ATok], start: int) -> int:
        i, n = start, len(tokens)
        while i < n:
            if _is_op(tokens[i], "{"):
                return i
            i = (_match_delim(tokens, i, self.rel_path) + 1) if _is_open(tokens[i]) else (i + 1)
        return -1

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

    def _walk_if(
        self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, bool | None], *, in_conditional: bool, is_fn_root: bool
    ) -> tuple[int, bool]:
        n = len(tokens)
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return n, False
        cond, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)
        then_body = tokens[open_b + 1 : close_b]
        const_val: bool | None = None
        cond_taut = cond_matches = False

        if cond and _is_ident(cond[0], "let"):
            eq_idx = _find_lowest_prec_binary_op(cond, frozenset({"="}), self.rel_path)
            scrut = cond[eq_idx + 1 :] if eq_idx != -1 else ()
            self._scan_expr(scrut, literal_vars, in_conditional=in_conditional)
            cond_taut = _is_pure_literal_expr(scrut, literal_vars, self.rel_path, self.ctor_aliases)
            if not cond_taut:
                self.has_behavioral_code = True
        else:
            self._scan_expr(cond, literal_vars, in_conditional=in_conditional)
            const_val = _eval_const_bool(cond, literal_vars, self.rel_path)
            cond_matches = _expr_has_matches_call(cond, literal_vars, self.rel_path, self.ctor_aliases)
            if const_val is None and not _is_pure_literal_expr(cond, literal_vars, self.rel_path, self.ctor_aliases):
                self.has_behavioral_code = True

        then_div = else_div = False
        if const_val is not False:
            tvars = dict(literal_vars)
            then_div = self._walk_block(then_body, tvars, in_conditional=(in_conditional if const_val is True else not cond_taut), cond_has_matches=cond_matches, is_fn_root=is_fn_root)
            self._sync_mutated(literal_vars, tvars)

        after = close_b + 1
        if after < n and _is_ident(tokens[after], "else"):
            nxt = after + 1
            if nxt < n and _is_ident(tokens[nxt], "if"):
                if const_val is True:
                    after = self._skip_if_chain(tokens, nxt)
                else:
                    after, else_div = self._walk_if(tokens, nxt, literal_vars, in_conditional=(in_conditional if const_val is False else True), is_fn_root=is_fn_root)
            elif nxt < n and _is_op(tokens[nxt], "{"):
                eclose = _match_delim(tokens, nxt, self.rel_path)
                if const_val is not True:
                    evars = dict(literal_vars)
                    else_div = self._walk_block(tokens[nxt + 1 : eclose], evars, in_conditional=(in_conditional if const_val is False else not cond_taut), cond_has_matches=cond_matches, is_fn_root=is_fn_root)
                    self._sync_mutated(literal_vars, evars)
                after = eclose + 1

        return after, (then_div if const_val is True else (else_div if const_val is False else (then_div and else_div)))

    def _is_known_nonempty_literal_iter(self, it: Sequence[_ATok], literal_vars: dict[str, bool | None]) -> bool:
        """Return True only when a pure-literal `for` iterator is demonstrably non-empty."""
        if _is_op(it[0], "[") and _match_delim(it, 0, self.rel_path) == len(it) - 1:
            inner = it[1:-1]
            if not inner:
                return False
            semi = _split_top_level(inner, ";", self.rel_path)
            if len(semi) == 2:
                cnt = _eval_const_scalar(semi[1], literal_vars, self.rel_path)
                return type(cnt) is int and cnt > 0
            return bool([e for e in _split_top_level(inner, ",", self.rel_path) if e])
        rng = _find_lowest_prec_binary_op(it, frozenset({"..", "..="}), self.rel_path)
        if rng != -1:
            lo = _eval_const_scalar(it[:rng], literal_vars, self.rel_path)
            hi = _eval_const_scalar(it[rng + 1 :], literal_vars, self.rel_path)
            if type(lo) is int and type(hi) is int:
                return (lo < hi) if it[rng].text == ".." else (lo <= hi)
            return False
        segs, after = _parse_leading_path(it, 0)
        ctor = _is_option_result_ctor(segs, self.ctor_aliases)
        return ctor in ("Some", "Ok") and after < len(it) and _is_op(it[after], "(")

    def _walk_loop(self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, bool | None], *, in_conditional: bool) -> int:
        kw = tokens[idx].text
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return len(tokens)
        head, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)

        if kw == "while":
            if head and _is_ident(head[0], "let"):
                eq_idx = _find_lowest_prec_binary_op(head, frozenset({"="}), self.rel_path)
                scrut = head[eq_idx + 1 :] if eq_idx != -1 else ()
                self._scan_expr(scrut, literal_vars, in_conditional=in_conditional)
                if _is_pure_literal_expr(scrut, literal_vars, self.rel_path, self.ctor_aliases):
                    return close_b + 1
                self.has_behavioral_code = True
            else:
                self._scan_expr(head, literal_vars, in_conditional=in_conditional)
                const_b = _eval_const_bool(head, literal_vars, self.rel_path)
                if const_b is False or (_is_pure_literal_expr(head, literal_vars, self.rel_path, self.ctor_aliases) and const_b is not True):
                    return close_b + 1
                if not _is_pure_literal_expr(head, literal_vars, self.rel_path, self.ctor_aliases):
                    self.has_behavioral_code = True
        elif kw == "for":
            in_idx = next((k for k, t in enumerate(head) if _is_ident(t, "in")), -1)
            if in_idx != -1:
                it = _unwrap_parens(head[in_idx + 1 :], self.rel_path)
                self._scan_expr(it, literal_vars, in_conditional=in_conditional)
                if not it:
                    return close_b + 1
                # Reject `std::iter::empty()` / `core::iter::empty()` / `iter::empty()` and empty/literal-none iterators.
                segs, _ = _parse_leading_path(it, 0)
                if len(segs) >= 2 and segs[-2:] == ("iter", "empty"):
                    return close_b + 1
                if _is_pure_literal_expr(it, literal_vars, self.rel_path, self.ctor_aliases):
                    if not self._is_known_nonempty_literal_iter(it, literal_vars):
                        return close_b + 1
                else:
                    rng = _find_lowest_prec_binary_op(it, frozenset({"..", "..="}), self.rel_path)
                    if rng != -1:
                        lo = _eval_const_scalar(it[:rng], literal_vars, self.rel_path)
                        hi = _eval_const_scalar(it[rng + 1 :], literal_vars, self.rel_path)
                        if type(lo) is int and type(hi) is int and ((it[rng].text == ".." and lo >= hi) or (it[rng].text == "..=" and lo > hi)):
                            return close_b + 1
                    self.has_behavioral_code = True

        lvars = dict(literal_vars)
        self._walk_block(tokens[open_b + 1 : close_b], lvars, in_conditional=True, is_fn_root=False)
        self._sync_mutated(literal_vars, lvars)
        return close_b + 1

    def _walk_match(
        self, tokens: Sequence[_ATok], idx: int, literal_vars: dict[str, bool | None], *, in_conditional: bool, is_fn_root: bool = False
    ) -> tuple[int, bool]:
        open_b = self._find_block_open(tokens, idx + 1)
        if open_b == -1:
            return len(tokens), False
        scrut, close_b = tokens[idx + 1 : open_b], _match_delim(tokens, open_b, self.rel_path)
        if self._scan_expr(scrut, literal_vars, in_conditional=in_conditional):
            return close_b + 1, True
        scrut_lit = _is_pure_literal_expr(scrut, literal_vars, self.rel_path, self.ctor_aliases)
        if not scrut_lit:
            self.has_behavioral_code = True

        arms = tokens[open_b + 1 : close_b]
        j, m, arm_idx = 0, len(arms), 0
        saw_irref = False
        all_div = True
        while j < m:
            k = j
            while k < m and not _is_op(arms[k], "=>"):
                k = (_match_delim(arms, k, self.rel_path) + 1) if _is_open(arms[k]) else (k + 1)
            if k >= m:
                break
            pat, bstart = arms[j:k], k + 1
            if bstart >= m:
                break
            irref = _is_irrefutable_pattern(pat, self.rel_path)
            arm_cond = in_conditional if (arm_idx == 0 and irref) else (not scrut_lit)
            avars = dict(literal_vars)
            if _is_op(arms[bstart], "{"):
                bend = _match_delim(arms, bstart, self.rel_path)
                arm_div = self._walk_block(arms[bstart + 1 : bend], avars, in_conditional=arm_cond, is_fn_root=is_fn_root)
                j = bend + 2 if (bend + 1 < m and _is_op(arms[bend + 1], ",")) else (bend + 1)
            else:
                e = bstart
                while e < m and not _is_op(arms[e], ","):
                    e = (_match_delim(arms, e, self.rel_path) + 1) if _is_open(arms[e]) else (e + 1)
                arm_div = self._scan_expr(arms[bstart:e], avars, in_conditional=arm_cond, is_tail_return=is_fn_root)
                j = e + 1
            all_div = all_div and arm_div
            arm_idx += 1
            if irref:
                saw_irref = True
                break
        return close_b + 1, (arm_idx > 0 and saw_irref and all_div)

    def _walk_block(
        self, tokens: Sequence[_ATok], literal_vars: dict[str, bool | None], *, in_conditional: bool, cond_has_matches: bool = False, is_fn_root: bool
    ) -> bool:
        """Walk statements in a block; return True if block unconditionally diverges."""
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
                for ln, orig, bound, is_std_root in _parse_use_entries(tokens, i + 1, end - 1, self.rel_path):
                    if bound in _STD_PREFIXES:
                        self.shadowed_macros.append((ln, f"use ... {bound}"))
                    elif bound in _SHADOWABLE_MACROS and not is_std_root:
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
                if scan + 1 < n and tokens[scan + 1].kind == "IDENT":
                    eq = _find_lowest_prec_binary_op(tokens[scan + 1 : end - 1], frozenset({"="}), self.rel_path)
                    if eq != -1:
                        init = tokens[scan + 2 + eq : end - 1]
                        if _is_pure_literal_expr(init, literal_vars, self.rel_path, self.ctor_aliases):
                            literal_vars[tokens[scan + 1].text] = _eval_const_bool(init, literal_vars, self.rel_path)
                i = end
                continue

            if _is_ident(tok, "let"):
                end = self._skip_stmt(tokens, i + 1, semi_only=True)
                stmt = tokens[i + 1 : end - 1] if (end > i + 1 and _is_op(tokens[end - 1], ";")) else tokens[i + 1 : end]
                eq = _find_lowest_prec_binary_op(stmt, frozenset({"="}), self.rel_path)
                if eq != -1:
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
                    if self._scan_expr(init, literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches):
                        return True
                    init_lit = _is_pure_literal_expr(init, literal_vars, self.rel_path, self.ctor_aliases)
                    if else_idx != -1 and else_idx + 1 < len(rhs) and _is_op(rhs[else_idx + 1], "{"):
                        eclose = _match_delim(rhs, else_idx + 1, self.rel_path)
                        self._walk_block(rhs[else_idx + 2 : eclose], dict(literal_vars), in_conditional=not init_lit, is_fn_root=False)
                    names, is_simple = _extract_pattern_idents(pat, self.rel_path)
                    if init_lit:
                        if is_simple:
                            literal_vars[names[0]] = _eval_const_bool(init, literal_vars, self.rel_path)
                        else:
                            for nm in names:
                                literal_vars[nm] = None
                    else:
                        for nm in names:
                            literal_vars.pop(nm, None)
                i = end
                continue

            if _is_ident(tok, "if"):
                tail_root = is_fn_root and (self._skip_if_chain(tokens, i) == n)
                next_i, div = self._walk_if(tokens, i, literal_vars, in_conditional=in_conditional, is_fn_root=tail_root)
                next_i += int(next_i < n and _is_op(tokens[next_i], ";"))
                if div:
                    return True
                i = next_i
                continue
            if _is_ident(tok, "match"):
                ob = self._find_block_open(tokens, i + 1)
                mend = (_match_delim(tokens, ob, self.rel_path) + 1) if ob != -1 else n
                next_i, mdiv = self._walk_match(tokens, i, literal_vars, in_conditional=in_conditional, is_fn_root=(is_fn_root and mend == n))
                if mdiv:
                    return True
                i = next_i + int(next_i < n and _is_op(tokens[next_i], ";"))
                continue
            if tok.kind == "IDENT" and tok.text in ("while", "for", "loop"):
                next_i = self._walk_loop(tokens, i, literal_vars, in_conditional=in_conditional)
                i = next_i + int(next_i < n and _is_op(tokens[next_i], ";"))
                continue
            if _is_ident(tok, "unsafe") and i + 1 < n and _is_op(tokens[i + 1], "{"):
                close = _match_delim(tokens, i + 1, self.rel_path)
                if self._walk_block(tokens[i + 2 : close], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False):
                    return True
                i = close + 1
                continue
            if _is_op(tok, "{"):
                close = _match_delim(tokens, i, self.rel_path)
                if self._walk_block(tokens[i + 1 : close], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_fn_root=False):
                    return True
                i = close + 1
                continue

            j = i
            while j < n and not _is_op(tokens[j], ";"):
                j = (_match_delim(tokens, j, self.rel_path) + 1) if _is_open(tokens[j]) else (j + 1)
            has_semi = j < n and _is_op(tokens[j], ";")
            if self._scan_expr(tokens[i:j], literal_vars, in_conditional=in_conditional, cond_has_matches=cond_has_matches, is_tail_return=(is_fn_root and not has_semi and j == n)):
                return True
            i = j + 1 if has_semi else j
        return False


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
        returns_result = _signature_returns_result(sig_source, rel_path)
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
