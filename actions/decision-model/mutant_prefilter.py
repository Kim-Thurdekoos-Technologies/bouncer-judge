"""Deterministic mutant pre-filter and context-sufficiency gate (#112)."""

from __future__ import annotations

import ast
import io
import re
import textwrap
import tokenize
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

try:
    from . import packet as packet_mod
except ImportError:  # pragma: no cover - direct sys.path import
    import packet as packet_mod  # type: ignore[no-redef]

PREFILTER_DECISION_SOURCE = "deterministic_prefilter"
GLIDE_DECISION_SOURCE = "glide_choice"
RULE_PACKET_TRUNCATED = "packet_truncated"
RULE_MISSING_ENCLOSING_FUNCTION = "missing_enclosing_function"
RULE_OMITTED_CONTEXT_MARKER = "omitted_context_marker"
RULE_NOOP_DIFF = "noop_comment_or_whitespace_diff"
RULE_BOUNDARY_GUARD = "boundary_guard_identical_return"

_RUST_INT_TYPES = frozenset({"i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128", "usize"})
_RUST_UNSIGNED_TYPES = frozenset({"u8", "u16", "u32", "u64", "u128", "usize"})
_RUST_PRIMITIVE_RET_TYPES = _RUST_INT_TYPES | frozenset({"bool"})
_BOUNDARY_SWAP_PAIRS = frozenset({frozenset({"<=", "<"}), frozenset({">=", ">"})})
_EQ_HOLDING_OPS = frozenset({"==", "<=", ">="})
_MUTATING_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="})
_PY_FSTRING_TOK_TYPES = frozenset(
    tok_type for name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END") if (tok_type := getattr(tokenize, name, None)) is not None
)

_OMIT_PATTERNS = (
    re.compile(r"^\s*(?:\.\.\.\s*\[(?:truncated|omitted|elided|snipped)\]|\[(?:truncated|omitted|elided|snipped|\.\.\.)\]|<(?:truncated|omitted|elided|snipped)>)\s*$", re.I | re.M),
    re.compile(r"^\s*\.\.\.\s*(?:(?://|#).*|\(?\d+\s+lines?\s+(?:omitted|elided|truncated|skipped|hidden)\)?|(?:rest|more|omitted|elided|truncated|skipped)\b.*)?$", re.I | re.M),
    re.compile(r"(?:^|[\s;{}()\[\],])//[^\n]*(?:\.\.\.|\b(?:omitted|elided|truncated|snipped)\b)", re.I | re.M),
    re.compile(r"(?:^|\s)#(?!\[|!)[^\n]*(?:\.\.\.|\b(?:omitted|elided|truncated|snipped)\b)", re.I | re.M),
    re.compile(r"/\*[^*]*(?:\.\.\.|\b(?:omitted|elided|truncated|snipped)\b)[^*]*\*/", re.I),
)
_RUST_TOK_RE = re.compile(
    r"[ \t\r\n]+|///[^\n]*|//![^\n]*|//[^\n]*|/\*[\s\S]*?\*/"
    r'|"(?:\\.|[^"\\])*"' + r"|'(?:\\.|[^'\\])'|'[A-Za-z_]\w*|[A-Za-z_]\w*"
    r"|[0-9][0-9A-Za-z_]*(?:\.[0-9][0-9A-Za-z_]*)?"
    r"|\.\.=|<<=|>>=|\.\.|<=|>=|==|!=|&&|\|\||::|->|=>|<<|>>|\+=|-=|\*=|/=|%=|&=|\|=|\^="
    r"|[{}()\[\];,.:?+\-*/%&|^!~<>@#=]"
)
_RUST_LEAD_RE = re.compile(r"^(?:\s|//(?![/!])[^\n]*\n)*")
_RUST_FN_RE = re.compile(r"^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:const\s+)?fn\s+[A-Za-z_]\w*\s*\(([^()]*)\)\s*->\s*([A-Za-z_]\w*)\s*\{")
_RUST_PARAM_RE = re.compile(r"^\s*(mut\s+)?([A-Za-z_]\w*)\s*:\s*([A-Za-z_]\w*)\s*$")
_RUST_INT_LIT_RE = re.compile(r"^(-)?([0-9][0-9_]*)(?:_?(i8|i16|i32|i64|i128|isize|u8|u16|u32|u64|u128|usize))?$")
_A = r"(?:-\s*)?\w+"
_RUST_IF_GUARD_RE = re.compile(rf"^if\s+\(?\s*({_A})\s*(==|!=|<=|<|>=|>)\s*({_A})\s*\)?\s*\{{\s*return\s+({_A})\s*;?\s*\}}$")
_RUST_IF_ELSE_RE = re.compile(rf"^if\s+\(?\s*({_A})\s*(<=|<|>=|>)\s*({_A})\s*\)?\s*\{{\s*(return\s+)?({_A})\s*;?\s*\}}\s*else\s*\{{\s*(return\s+)?({_A})\s*;?\s*\}}$")
_RUST_IF_ELIF_RE = re.compile(rf"^if\s+\(?\s*({_A})\s*(<=|<|>=|>)\s*({_A})\s*\)?\s*\{{\s*return\s+({_A})\s*;?\s*\}}\s*else\s+if\s+\(?\s*({_A})\s*(==|<=|>=)\s*({_A})\s*\)?\s*\{{\s*return\s+({_A})\s*;?\s*\}}(\s*else\s*\{{[\s\S]*\}})?$")
_RUST_RET_RE = re.compile(rf"^(return\s+)?({_A})\s*(;)?$")

Atom = tuple[str, Any]
Stmt = tuple[Any, ...]


@dataclass(frozen=True)
class PrefilterDecision:
    """Inert deterministic pre-filter verdict emitted before any Fastino GLiDE call."""

    rule_id: str
    band: str
    check_conclusion: str
    chosen_option: str
    diagnostic: str


def _unsure(rule_id: str) -> PrefilterDecision:
    return PrefilterDecision(rule_id, "unsure", "failure", "uncertain", f"prefilter:{rule_id}")


def _equiv(rule_id: str) -> PrefilterDecision:
    return PrefilterDecision(rule_id, "pass", "success", "equivalent_mutant", f"prefilter:{rule_id}")


def _parse_single_hunk_diff(diff_text: str) -> tuple[list[str], list[str]] | None:
    removed, added, hunks, state = [], [], 0, 0
    for raw in diff_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if (not raw or raw.startswith(("diff --git ", "index "))) and state == 0:
            continue
        if raw.startswith(("--- ", "+++ ")) and state == 0 and hunks == 0:
            continue
        if raw.startswith("@@"):
            if state > 0 or hunks >= 1:
                return None
            hunks += 1
        elif raw.startswith(("-", "+")):
            if state == 2:
                return None
            state = 1
            (removed if raw[0] == "-" else added).append(raw[1:])
        elif raw.startswith(" ") or raw == "":
            if state == 1:
                state = 2
        else:
            return None
    return (removed, added) if (removed or added) else None


def _strip_diff_pad_pair(removed: Sequence[str], added: Sequence[str]) -> tuple[list[str], list[str]]:
    both = [ln for ln in (*removed, *added) if ln != ""]
    if both and all(ln.startswith(" ") for ln in both):
        return (
            [ln[1:] if ln.startswith(" ") else "" for ln in removed],
            [ln[1:] if ln.startswith(" ") else "" for ln in added],
        )
    return list(removed), list(added)


def _tokenize_rust(text: str, *, reject_multiline_block_comments: bool = False) -> list[tuple[str, str]] | None:
    tokens: list[tuple[str, str]] = []
    pos, n = 0, len(text)
    while pos < n:
        m = _RUST_TOK_RE.match(text, pos)
        if m is None:
            return None
        tok, pos = m.group(0), m.end()
        if tok[0] in " \t\r\n":
            continue
        if tok.startswith("//"):
            if tok.startswith(("///", "//!")):
                return None
            continue
        if tok.startswith("/*"):
            if tok.startswith(("/**", "/*!")) or "/*" in tok[2:-2] or (reject_multiline_block_comments and ("\n" in tok or "\r" in tok)):
                return None
            continue
        if tok in ("r", "b", "c", "br", "cr") and pos < n and text[pos] in ('"', "#"):
            return None
        kind = "STR" if tok[0] == '"' else ("CHAR" if tok[0] == "'" and len(tok) >= 3 and tok[-1] == "'" else ("LIFE" if tok[0] == "'" else ("NUM" if tok[0].isdigit() else ("ID" if tok[0].isalpha() or tok[0] == "_" else "OP"))))
        tokens.append((kind, tok))
    return tokens


def _tokenize_python(text: str) -> tuple[list[tuple[int, str]], list[str]] | None:
    if re.search(r"#[^\n]*coding[:=]", text):
        return None
    indents = [ln[: len(ln) - len(s)] for ln in text.split("\n") if (s := ln.lstrip(" \t")) and not s.startswith("#")]
    try:
        raw_toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return None
    if any(t.type in _PY_FSTRING_TOK_TYPES for t in raw_toks):
        return None
    toks = [(t.type, t.string) for t in raw_toks if t.type not in (tokenize.COMMENT, tokenize.NL, tokenize.ENDMARKER, tokenize.ENCODING)]
    return toks, indents


def _py_has_multiline_or_bad_tokens(fn_text: str) -> bool:
    try:
        for tok in tokenize.generate_tokens(io.StringIO(textwrap.dedent(fn_text)).readline):
            if tok.type in _PY_FSTRING_TOK_TYPES or (tok.type == tokenize.STRING and tok.start[0] != tok.end[0]):
                return True
    except (tokenize.TokenError, IndentationError):
        return True
    return False


def _is_noop_diff(file_path: str, removed: Sequence[str], added: Sequence[str], fn_text: str) -> bool:
    low = file_path.strip().lower()
    rem_lines, add_lines = _strip_diff_pad_pair(removed, added)
    old_txt, new_txt = "\n".join(rem_lines), "\n".join(add_lines)
    if low.endswith(".rs"):
        fn_toks = _tokenize_rust(fn_text, reject_multiline_block_comments=True)
        if fn_toks is None or any(k == "STR" and ("\n" in v or "\r" in v) for k, v in fn_toks):
            return False
        t_o, t_n = _tokenize_rust(old_txt), _tokenize_rust(new_txt)
        return t_o is not None and t_o == t_n
    if low.endswith(".py"):
        if _py_has_multiline_or_bad_tokens(fn_text):
            return False
        p_o, p_n = _tokenize_python(old_txt), _tokenize_python(new_txt)
        return p_o is not None and p_o == p_n
    return False


def _extract_boundary_swap(file_path: str, removed: Sequence[str], added: Sequence[str]) -> tuple[str, str] | None:
    if len(removed) != 1 or len(added) != 1:
        return None
    rem_lines, add_lines = _strip_diff_pad_pair(removed, added)
    old_ln, new_ln, low = rem_lines[0], add_lines[0], file_path.strip().lower()
    if low.endswith(".rs"):
        t_o, t_n, op_k = _tokenize_rust(old_ln), _tokenize_rust(new_ln), "OP"
    elif low.endswith(".py"):
        old_indent = old_ln[: len(old_ln) - len(old_ln.lstrip(" \t"))]
        new_indent = new_ln[: len(new_ln) - len(new_ln.lstrip(" \t"))]
        if old_indent != new_indent:
            return None
        po, pn = _tokenize_python(old_ln.lstrip()), _tokenize_python(new_ln.lstrip())
        t_o, t_n, op_k = (po[0] if po else None), (pn[0] if pn else None), tokenize.OP
    else:
        return None
    if t_o is None or t_n is None or len(t_o) != len(t_n):
        return None
    diffs = [(a, b) for a, b in zip(t_o, t_n) if a != b]
    if len(diffs) == 1 and diffs[0][0][0] == op_k and diffs[0][1][0] == op_k and frozenset({diffs[0][0][1], diffs[0][1][1]}) in _BOUNDARY_SWAP_PAIRS:
        return old_ln, new_ln
    return None


def _apply_unique_line(fn_text: str, old_ln: str, new_ln: str) -> str | None:
    lines, old_s, new_s = fn_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), old_ln.strip(), new_ln.strip()
    if not old_s or not new_s or old_s == new_s:
        return None
    exact = [i for i, ln in enumerate(lines) if ln.strip() == old_s]
    if len(exact) == 1:
        i = exact[0]
        lines[i] = lines[i][: len(lines[i]) - len(lines[i].lstrip(" \t"))] + new_s
        return "\n".join(lines)
    if exact:
        return None
    sub = [i for i, ln in enumerate(lines) if old_s in ln]
    if len(sub) != 1 or lines[sub[0]].count(old_s) != 1:
        return None
    lines[sub[0]] = lines[sub[0]].replace(old_s, new_s, 1)
    return "\n".join(lines)


def _same_at_boundary(r1: Atom, r2: Atom, lhs: Atom, rhs: Atom) -> bool:
    return r1 == r2 or (r1 == lhs and r2 == rhs) or (r1 == rhs and r2 == lhs)


def _verify_stmts(stmts_o: Sequence[Stmt], stmts_m: Sequence[Stmt]) -> bool:
    """Verify normalized statement lists differ by one <=/< or >=/> guard with identical boundary return."""
    if len(stmts_o) != len(stmts_m):
        return False
    diffs = [i for i, (a, b) in enumerate(zip(stmts_o, stmts_m)) if a != b]
    if len(diffs) != 1:
        return False
    idx = diffs[0]
    so, sm = stmts_o[idx], stmts_m[idx]
    if so[0] != "if_ret" or sm[0] != "if_ret":
        return False
    _, lhs, op_o, rhs, r1, orelse_o = so
    _, lhs_m, op_m, rhs_m, r1_m, orelse_m = sm
    if (lhs, rhs, r1, orelse_o) != (lhs_m, rhs_m, r1_m, orelse_m) or frozenset({op_o, op_m}) not in _BOUNDARY_SWAP_PAIRS:
        return False
    if orelse_o is not None:
        if orelse_o[0] == "ret":
            return _same_at_boundary(r1, orelse_o[1], lhs, rhs)
        return orelse_o[0] == "if_ret" and orelse_o[2] in _EQ_HOLDING_OPS and {orelse_o[1], orelse_o[3]} == {lhs, rhs} and _same_at_boundary(r1, orelse_o[4], lhs, rhs)
    if idx + 1 < len(stmts_o):
        nxt = stmts_o[idx + 1]
        if (nxt[0] == "ret" and _same_at_boundary(r1, nxt[1], lhs, rhs)) or (nxt[0] == "if_ret" and nxt[2] in _EQ_HOLDING_OPS and {nxt[1], nxt[3]} == {lhs, rhs} and _same_at_boundary(r1, nxt[4], lhs, rhs)):
            return True
    if idx > 0:
        prv = stmts_o[idx - 1]
        if prv[0] == "if_ret" and prv[5] is None and prv[2] in _EQ_HOLDING_OPS and {prv[1], prv[3]} == {lhs, rhs} and _same_at_boundary(prv[4], r1, lhs, rhs):
            return True
    return False


def _py_parse_stmts(fn_text: str) -> list[Stmt] | None:
    try:
        mod = ast.parse(textwrap.dedent(fn_text))
    except SyntaxError:
        return None
    if len(mod.body) != 1 or not isinstance(mod.body[0], ast.FunctionDef) or mod.body[0].decorator_list:
        return None
    fn = mod.body[0]
    if fn.returns is not None and not (isinstance(fn.returns, ast.Name) and fn.returns.id in ("int", "bool")):
        return None
    mutated: set[str] = set()
    match_as = getattr(ast, "MatchAs", ())
    match_star = getattr(ast, "MatchStar", ())
    match_map = getattr(ast, "MatchMapping", ())
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            mutated.add(node.id)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            mutated.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            mutated.add(node.name)
        elif isinstance(node, ast.alias):
            mutated.add(node.asname or node.name.split(".")[0])
        elif isinstance(node, ast.ClassDef):
            mutated.add(node.name)
        elif match_as and isinstance(node, match_as) and node.name:
            mutated.add(node.name)
        elif match_star and isinstance(node, match_star) and node.name:
            mutated.add(node.name)
        elif match_map and isinstance(node, match_map) and node.rest:
            mutated.add(node.rest)
        elif isinstance(node, ast.Lambda):
            mutated.update(a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node is not fn:
            mutated.update([node.name] + [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs])
    int_params = frozenset(a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs if isinstance(a.annotation, ast.Name) and a.annotation.id == "int" and a.arg not in mutated)
    if not int_params:
        return None

    def _atom(n: ast.AST | None) -> Atom | None:
        if isinstance(n, ast.Constant) and isinstance(n.value, (bool, int)):
            return ("bool" if isinstance(n.value, bool) else "int", n.value)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)) and isinstance(n.operand, ast.Constant) and isinstance(n.operand.value, int) and not isinstance(n.operand.value, bool):
            return ("int", -n.operand.value if isinstance(n.op, ast.USub) else n.operand.value)
        return ("var", n.id) if (isinstance(n, ast.Name) and n.id in int_params) else None

    def _cmp(t: ast.AST) -> tuple[Atom, str, Atom] | None:
        if not isinstance(t, ast.Compare) or len(t.ops) != 1 or len(t.comparators) != 1:
            return None
        op = {ast.LtE: "<=", ast.Lt: "<", ast.GtE: ">=", ast.Gt: ">", ast.Eq: "=="}.get(type(t.ops[0]))
        lhs, rhs = _atom(t.left), _atom(t.comparators[0])
        return (lhs, op, rhs) if (op and lhs and rhs and "bool" not in (lhs[0], rhs[0]) and "var" in (lhs[0], rhs[0])) else None

    def _norm(stmt: ast.stmt) -> Stmt:
        if isinstance(stmt, ast.Return) and (a := _atom(stmt.value)) is not None:
            return ("ret", a)
        if isinstance(stmt, ast.If) and len(stmt.body) == 1 and isinstance(stmt.body[0], ast.Return):
            c, r1 = _cmp(stmt.test), _atom(stmt.body[0].value)
            if c is not None and r1 is not None:
                if not stmt.orelse:
                    return ("if_ret", c[0], c[1], c[2], r1, None)
                if len(stmt.orelse) == 1 and (sub := _norm(stmt.orelse[0]))[0] in ("ret", "if_ret"):
                    return ("if_ret", c[0], c[1], c[2], r1, sub)
                return ("if_ret", c[0], c[1], c[2], r1, ("other", tuple(ast.dump(s) for s in stmt.orelse)))
        return ("other", ast.dump(stmt))

    return [_norm(s) for s in fn.body]


def _rust_parse_stmts(fn_text: str) -> list[Stmt] | None:
    text = fn_text.replace("\r\n", "\n").replace("\r", "\n")
    if "unsafe" in text or "macro_rules!" in text:
        return None
    lead = _RUST_LEAD_RE.match(text)
    off = lead.end() if lead else 0
    m = _RUST_FN_RE.match(text[off:])
    if m is None or m.group(2) not in _RUST_PRIMITIVE_RET_TYPES:
        return None
    int_params: dict[str, str] = {}
    for seg in (s.strip() for s in m.group(1).split(",") if s.strip()):
        pm = _RUST_PARAM_RE.match(seg)
        if pm is None or pm.group(1) or pm.group(2) in int_params:
            return None
        if pm.group(3) in _RUST_INT_TYPES:
            int_params[pm.group(2)] = pm.group(3)
    toks = _tokenize_rust(text[off + m.end() :]) if int_params else None
    if not toks or any(k == "STR" for k, _ in toks):
        return None

    in_let, depth, pdepth, bdepth, raw_stmts, cur = False, 1, 0, 0, [], []
    for i, (k, v) in enumerate(toks):
        in_let = True if (k == "ID" and v == "let") else (False if (k == "OP" and v in ("=", ";")) else in_let)
        if (k == "ID" and v == "mut" and i > 0 and toks[i - 1] == ("OP", "&")) or (
            k == "ID" and v in int_params and (in_let or (i > 0 and toks[i - 1] == ("ID", "mut")) or (i + 1 < len(toks) and toks[i + 1][0] == "OP" and toks[i + 1][1] in _MUTATING_OPS))
        ):
            return None
        if k == "OP" and v == "{":
            depth += 1
            cur.append(v)
        elif k == "OP" and v == "}":
            depth -= 1
            if depth == 0:
                if cur:
                    raw_stmts.append(" ".join(cur))
                if i != len(toks) - 1:
                    return None
                break
            cur.append(v)
            if depth == 1 and pdepth == 0 and bdepth == 0 and not (i + 1 < len(toks) and toks[i + 1] == ("ID", "else")):
                raw_stmts.append(" ".join(cur))
                cur = []
        elif k == "OP" and v in "()[]":
            pdepth += 1 if v == "(" else (-1 if v == ")" else 0)
            bdepth += 1 if v == "[" else (-1 if v == "]" else 0)
            cur.append(v)
        elif k == "OP" and v == ";" and depth == 1 and pdepth == 0 and bdepth == 0:
            cur.append(v)
            raw_stmts.append(" ".join(cur))
            cur = []
        else:
            cur.append(v)
    if depth or pdepth or bdepth:
        return None

    def _atom(raw: str, exp_t: str | None = None) -> tuple[Atom, str | None] | None:
        s = re.sub(r"\s+", "", raw)
        if s in ("true", "false"):
            return (("bool", s == "true"), "bool")
        if s in int_params:
            return (("var", s), int_params[s]) if (exp_t is None or int_params[s] == exp_t) else None
        lm = _RUST_INT_LIT_RE.match(s)
        if lm is None:
            return None
        val, suf = (-int(lm.group(2).replace("_", "")) if lm.group(1) else int(lm.group(2).replace("_", ""))), lm.group(3)
        if (suf and exp_t and suf != exp_t) or ((suf or exp_t) in _RUST_UNSIGNED_TYPES and val < 0):
            return None
        return (("int", val), suf)

    def _cmp(a: str, op: str, b: str) -> tuple[Atom, str, Atom] | None:
        x, y = _atom(a), _atom(b)
        if not x or not y or "bool" in (x[0][0], y[0][0]) or "var" not in (x[0][0], y[0][0]):
            return None
        ct = x[1] if x[0][0] == "var" else y[1]
        vx, vy = _atom(a, ct), _atom(b, ct)
        return (vx[0], op, vy[0]) if (vx and vy) else None

    out: list[Stmt] = []
    for i, s in enumerate(raw_stmts):
        is_last = i == len(raw_stmts) - 1
        if (mg := _RUST_IF_GUARD_RE.match(s)) and (c := _cmp(mg.group(1), mg.group(2), mg.group(3))) and (r1 := _atom(mg.group(4))):
            out.append(("if_ret", c[0], c[1], c[2], r1[0], None))
        elif (me := _RUST_IF_ELSE_RE.match(s)) and ((me.group(4) and me.group(6)) or is_last) and (c := _cmp(me.group(1), me.group(2), me.group(3))) and (r1 := _atom(me.group(5))) and (r2 := _atom(me.group(7))):
            out.append(("if_ret", c[0], c[1], c[2], r1[0], ("ret", r2[0])))
        elif (mi := _RUST_IF_ELIF_RE.match(s)) and (c := _cmp(mi.group(1), mi.group(2), mi.group(3))) and (c2 := _cmp(mi.group(5), mi.group(6), mi.group(7))) and (r1 := _atom(mi.group(4))) and (r2 := _atom(mi.group(8))):
            out.append(("if_ret", c[0], c[1], c[2], r1[0], ("if_ret", c2[0], c2[1], c2[2], r2[0], mi.group(9))))
        elif (mr := _RUST_RET_RE.match(s)) and (mr.group(1) or (is_last and not mr.group(3))) and (r := _atom(mr.group(2))):
            out.append(("ret", r[0]))
        else:
            out.append(("other", s))
    return out


def evaluate_mutant_prefilter(
    mutant: Mapping[str, Any],
    *,
    packet: packet_mod.PrunedPacket | None = None,
    was_truncated: bool = False,
) -> PrefilterDecision | None:
    """Evaluate deterministic context-sufficiency and provably sound equivalence pre-checks."""
    if not isinstance(mutant, Mapping):
        return None
    if was_truncated or (packet is not None and bool(packet.was_truncated)):
        return _unsure(RULE_PACKET_TRUNCATED)
    raw_fn = mutant.get("enclosing_function", "")
    if not isinstance(raw_fn, str) or not raw_fn.strip():
        return _unsure(RULE_MISSING_ENCLOSING_FUNCTION)
    if packet is not None:
        try:
            elem = ET.fromstring(packet.xml).find("enclosing_function")
            if elem is None or not (elem.text or "").strip():
                return _unsure(RULE_MISSING_ENCLOSING_FUNCTION)
        except ET.ParseError:
            return _unsure(RULE_MISSING_ENCLOSING_FUNCTION)
    raw_diff, raw_tests = mutant.get("mutant_diff", ""), mutant.get("relevant_tests", "")
    tests_text = raw_tests if isinstance(raw_tests, str) else ("\n".join(t for t in raw_tests if isinstance(t, str)) if isinstance(raw_tests, Sequence) else "")
    for blob in (raw_fn, raw_diff if isinstance(raw_diff, str) else "", tests_text):
        if blob and any(pat.search(blob) for pat in _OMIT_PATTERNS):
            return _unsure(RULE_OMITTED_CONTEXT_MARKER)

    file_path = str(mutant.get("file_path") or "").strip()
    parsed = _parse_single_hunk_diff(raw_diff) if (file_path and isinstance(raw_diff, str) and raw_diff.strip()) else None
    if parsed is None:
        return None
    removed, added = parsed
    if _is_noop_diff(file_path, removed, added, raw_fn):
        return _equiv(RULE_NOOP_DIFF)
    swap = _extract_boundary_swap(file_path, removed, added)
    if swap is not None and (mut_fn := _apply_unique_line(raw_fn, swap[0], swap[1])) is not None:
        parser = _rust_parse_stmts if file_path.lower().endswith(".rs") else (_py_parse_stmts if file_path.lower().endswith(".py") else None)
        if parser is not None:
            so, sm = parser(raw_fn), parser(mut_fn)
            if so is not None and sm is not None and _verify_stmts(so, sm):
                return _equiv(RULE_BOUNDARY_GUARD)
    return None
