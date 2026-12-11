#!/usr/bin/env python3
"""Detects deleted or newly ignored/skipped Rust tests, doctests, and shell tests between base and head."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

DOCTEST_LINE_RE = re.compile(r" \(line \d+\): test$")
HELPER_FILE_RE = re.compile(r"^(?:lib|common|helpers?|.*[-_](?:lib|helpers?))\.sh$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
TEST_FUNC_RE = re.compile(r"^test_[A-Za-z0-9_]+$")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
FD_REDIR_RE = re.compile(r"^[0-9]*(&?>|>>|<&|>&|<>|<|<<<|<<-?)$")
DYNAMIC_RUNNER_RE = re.compile(r"\b(?:declare\s+-F|typeset\s+-f|compgen\s+-A\s+function|shunit2)\b")
LOCAL_DESC_RE = re.compile(r"^(?:what|desc|description|name|label|title)=\$(1|2)$")
SKIP_CMDS = frozenset({"skip", "skip_test", "xfail"})
TRIVIAL_ZERO_CMDS = frozenset({"true", ":", "echo", "printf", "return", "exit"})
NOOP_BODY_CMDS = frozenset({"true", ":", "echo", "printf", "local", "declare", "typeset"})
BUILTIN_RUNNERS: dict[str, tuple[int, int, bool]] = {
    "check": (2, 3, True),
    "agy_decision": (2, 3, False),
    "agy_nojq": (2, 3, False),
    "run_case": (1, 2, False),
    "test_case": (1, 2, False),
    "assert_case": (1, 2, False),
}


@dataclass
class ShellCmd:
    words: list[str]
    prefix_op: str | None = None
    suffix_op: str | None = None
    dead_reason: str | None = None
    conditional: bool = False
    in_subshell: bool = False


@dataclass
class ShellCaseSummary:
    active_uncond: Counter[str] = field(default_factory=Counter)
    active_cond: Counter[str] = field(default_factory=Counter)
    skipped: Counter[str] = field(default_factory=Counter)
    skip_reasons: dict[str, str] = field(default_factory=dict)
    commented_out: Counter[str] = field(default_factory=Counter)
    neutralized_helpers: set[str] = field(default_factory=set)

    @property
    def total_cases(self) -> int:
        return sum(self.active_uncond.values()) + sum(self.active_cond.values()) + sum(self.skipped.values())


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
            if isinstance(meta, dict):
                tests[f"{suite_name}::{case_name}"] = bool(meta.get("ignored", False))
    return tests


def load_doctests(path: Path) -> Counter[str]:
    if not path.is_file():
        raise RuntimeError(f"missing doctest list file: {path}")
    counts: Counter[str] = Counter()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.endswith(": test"):
            counts[f"doctest::{DOCTEST_LINE_RE.sub(' (line)', line)}"] += 1
    return counts


def load_exceptions(path: Path) -> list[dict[str, object]]:
    if not path.is_file():
        raise RuntimeError(f"missing test-exceptions file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON in {path}: {exc}") from exc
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
        if item["action"] not in ("delete", "ignore", "skip"):
            raise RuntimeError(f"exception entry {idx} action must be 'delete', 'ignore', or 'skip'")
    return items


def is_exempt(
    exceptions: list[dict[str, object]],
    test_id: str,
    actions: str | tuple[str, ...],
    pr_number: str,
    base_sha: str,
) -> bool:
    allowed = (actions,) if isinstance(actions, str) else actions
    for item in exceptions:
        if item["test_id"] != test_id or item["action"] not in allowed:
            continue
        if item.get("pr") is not None and str(item["pr"]) != pr_number:
            continue
        if item.get("base_sha") is not None and str(item["base_sha"]) != base_sha:
            continue
        return True
    return False


def unquote_word(raw: str) -> str:
    """Static bash word unquoting without executing expansions."""
    out: list[str] = []
    i, n = 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            if raw[i + 1] != "\n":
                out.append(raw[i + 1])
            i += 2
        elif ch == "'":
            end = raw.find("'", i + 1)
            out.append(raw[i + 1 :] if end == -1 else raw[i + 1 : end])
            i = n if end == -1 else end + 1
        elif ch == "$" and i + 1 < n and raw[i + 1] == "'":
            i += 2
            while i < n and raw[i] != "'":
                if raw[i] == "\\" and i + 1 < n:
                    out.append({"n": "\n", "t": "\t", "r": "\r"}.get(raw[i + 1], raw[i + 1]))
                    i += 2
                else:
                    out.append(raw[i])
                    i += 1
            i += 1
        elif ch == '"':
            i += 1
            while i < n and raw[i] != '"':
                if raw[i] == "\\" and i + 1 < n and raw[i + 1] in ('"', "\\", "$", "`", "\n"):
                    if raw[i + 1] != "\n":
                        out.append(raw[i + 1])
                    i += 2
                else:
                    out.append(raw[i])
                    i += 1
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _scan_balanced_paren(text: str, i: int) -> int:
    n, depth, i = len(text), 1, i + 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
        elif ch == "'":
            end = text.find("'", i + 1)
            i = n if end == -1 else end + 1
        elif ch == '"':
            i = _scan_double_quote(text, i)
        elif ch == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
        else:
            depth += 1 if ch == "(" else (-1 if ch == ")" else 0)
            i += 1
    return i


def _scan_double_quote(text: str, i: int) -> int:
    n, i = len(text), i + 1
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
        elif ch == "$" and i + 1 < n and text[i + 1] == "(":
            i = _scan_balanced_paren(text, i + 1)
        elif ch == "`":
            i += 1
            while i < n and text[i] != "`":
                i += 2 if text[i] == "\\" and i + 1 < n else 1
            i += 1
        elif ch == '"':
            return i + 1
        else:
            i += 1
    return n


def tokenize_shell(text: str) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """Static bash lexer handling quotes, $(...), line continuations, comments, and heredocs."""
    tokens: list[tuple[str, str]] = []
    comments: list[str] = []
    noop_heredocs: list[str] = []
    pending_heredocs: list[tuple[str, bool, bool]] = []
    expect_delim: tuple[bool, bool] | None = None
    line_head: str | None = None
    i, n = 0, len(text)

    while i < n:
        ch = text[i]
        if ch in " \t\r":
            i += 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            continue
        if ch == "\n":
            tokens.append(("OP", "\n"))
            i += 1
            line_head = None
            while pending_heredocs:
                delim, strip_tabs, is_noop = pending_heredocs.pop(0)
                body: list[str] = []
                while i < n:
                    nl = text.find("\n", i)
                    line = text[i:] if nl == -1 else text[i:nl]
                    i = n if nl == -1 else nl + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        break
                    body.append(line)
                if is_noop:
                    noop_heredocs.append("\n".join(body))
            continue
        if ch == "#":
            nl = text.find("\n", i)
            end = n if nl == -1 else nl
            comments.append(text[i + 1 : end])
            i = end
            continue
        if text[i : i + 3] in ("<<<", "<<-", ";;&"):
            op = text[i : i + 3]
            if op == "<<-":
                expect_delim = (True, line_head in (":", "true"))
                tokens.append(("REDIR", op))
            else:
                tokens.append(("REDIR" if op == "<<<" else "OP", op))
                if op == ";;&":
                    line_head = None
            i += 3
            continue
        if text[i : i + 2] in ("&&", "||", ";;", ";&", "|&", "<<", ">>", "<&", ">&", "<>"):
            op = text[i : i + 2]
            if op == "<<":
                expect_delim = (False, line_head in (":", "true"))
                tokens.append(("REDIR", op))
            elif op in (">>", "<&", ">&", "<>"):
                tokens.append(("REDIR", op))
            else:
                tokens.append(("OP", op))
                line_head = None
            i += 2
            continue
        if ch in ";|&()":
            tokens.append(("OP", ch))
            line_head = None
            i += 1
            continue
        if ch in "<>":
            tokens.append(("REDIR", ch))
            i += 1
            continue

        start = i
        while i < n and text[i] not in " \t\r\n;|&()<>":
            c = text[i]
            if c == "\\" and i + 1 < n:
                i += 2
            elif c == "'":
                end = text.find("'", i + 1)
                i = n if end == -1 else end + 1
            elif c == "$" and i + 1 < n and text[i + 1] == "'":
                i += 2
                while i < n and text[i] != "'":
                    i += 2 if text[i] == "\\" and i + 1 < n else 1
                i = min(n, i + 1)
            elif c == '"':
                i = _scan_double_quote(text, i)
            elif c == "$" and i + 1 < n and text[i + 1] == "(":
                i = _scan_balanced_paren(text, i + 1)
            elif c == "`":
                i += 1
                while i < n and text[i] != "`":
                    i += 2 if text[i] == "\\" and i + 1 < n else 1
                i = min(n, i + 1)
            else:
                i += 1
        word = text[start:i]
        if word.isdigit() and i < n and text[i] in "<>":
            rstart = i
            i += 2 if text[i : i + 2] in (">&", "<&", ">>", "<>") else 1
            tokens.append(("REDIR", word + text[rstart:i]))
            continue
        if expect_delim is not None:
            pending_heredocs.append((unquote_word(word), expect_delim[0], expect_delim[1]))
            expect_delim = None
        elif line_head is None:
            line_head = unquote_word(word)
        tokens.append(("WORD", word))

    return tokens, comments, noop_heredocs


def _strip_redirections(raw_tokens: list[tuple[str, str]]) -> list[str]:
    words: list[str] = []
    skip_next = False
    for kind, val in raw_tokens:
        if skip_next:
            skip_next = False
        elif kind == "REDIR" or FD_REDIR_RE.match(val):
            skip_next = True
        else:
            words.append(val)
    return words


def _combine_truth(prev: bool | None, op: str | None, cur: bool | None) -> bool | None:
    if op == "&&":
        return False if (prev is False or cur is False) else (True if (prev is True and cur is True) else None)
    if op == "||":
        return True if (prev is True or cur is True) else (False if (prev is False and cur is False) else None)
    return cur


def _eval_single_test(words: list[str]) -> bool | None:
    """Evaluate constant bash test expressions; return None if dynamic."""
    neg, idx = False, 0
    while idx < len(words) and words[idx] == "!":
        neg, idx = not neg, idx + 1
    rem = words[idx:]
    if not rem:
        return None
    head, res = unquote_word(rem[0]), None
    if head in ("true", ":"):
        res = True
    elif head == "false":
        res = False
    elif head == "((":
        inner = " ".join(rem[1:]).rstrip(")").strip()
        if re.fullmatch(r"[+-]?\d+", inner):
            res = int(inner) != 0
    elif head in ("[", "test", "[["):
        end_tok = "]" if head == "[" else ("]]" if head == "[[" else None)
        body = rem[1:-1] if (end_tok and rem[-1] == end_tok) else (rem[1:] if end_tok is None else None)
        if body is not None and not any("$" in w or "`" in w for w in body):
            u = [unquote_word(w) for w in body]
            if len(u) == 1:
                res = bool(u[0])
            elif len(u) == 2 and u[0] in ("-z", "-n"):
                res = (len(u[1]) == 0) if u[0] == "-z" else (len(u[1]) > 0)
            elif len(u) == 3:
                lhs, op, rhs = u
                if op in ("=", "==", "!="):
                    res = (lhs == rhs) if op != "!=" else (lhs != rhs)
                elif op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge") and re.fullmatch(r"[+-]?\d+", lhs) and re.fullmatch(r"[+-]?\d+", rhs):
                    a, b = int(lhs), int(rhs)
                    res = {"-eq": a == b, "-ne": a != b, "-lt": a < b, "-le": a <= b, "-gt": a > b, "-ge": a >= b}[op]
    return None if res is None else ((not res) if neg else res)


def _eval_chain_truth(cmds: list[tuple[str | None, list[str]]]) -> bool | None:
    truth: bool | None = None
    for op, words in cmds:
        truth = _combine_truth(truth, op, _eval_single_test(words))
    return truth


def parse_shell_file(
    text: str,
) -> tuple[list[ShellCmd], dict[str, tuple[list[ShellCmd], str | None]], list[str], list[str], bool]:
    """Statically parse shell commands, functions, and reachability without executing code."""
    tokens, comments, noop_heredocs = tokenize_shell(text)
    has_dyn = bool(DYNAMIC_RUNNER_RE.search(text))

    units: list[tuple[str, object]] = []
    cur_raw: list[tuple[str, str]] = []
    cur_op: str | None = None
    case_stack: list[str] = []
    i, nt = 0, len(tokens)

    def flush(suffix_op: str | None = None) -> None:
        nonlocal cur_raw
        if cur_raw:
            words = _strip_redirections(cur_raw)
            if words:
                units.append(("CMD", (cur_op, words, suffix_op)))
            cur_raw = []

    while i < nt:
        kind, val = tokens[i]
        if case_stack and case_stack[-1] == "header":
            if kind == "WORD" and val == "in":
                case_stack[-1], cur_raw, cur_op = "pattern", [], None
            i += 1
            continue
        if case_stack and case_stack[-1] == "pattern":
            if kind == "WORD" and val == "esac" and not cur_raw:
                case_stack.pop()
                units.append(("KW", "esac"))
                cur_op = None
            elif kind == "OP" and val == ")":
                case_stack[-1], cur_raw, cur_op = "body", [], None
            elif kind == "OP" and val in ("\n", ";"):
                cur_raw = []
            elif kind == "WORD":
                cur_raw.append((kind, val))
            i += 1
            continue
        if not cur_raw and kind == "WORD":
            # Detect `function name [()] {` or `name() {`
            fn_name, j = None, -1
            if val == "function" and i + 1 < nt and tokens[i + 1][0] == "WORD" and IDENT_RE.match(tokens[i + 1][1]):
                fn_name, j = tokens[i + 1][1], i + 2
                if j + 1 < nt and tokens[j] == ("OP", "(") and tokens[j + 1] == ("OP", ")"):
                    j += 2
            elif IDENT_RE.match(val) and i + 2 < nt and tokens[i + 1] == ("OP", "(") and tokens[i + 2] == ("OP", ")"):
                fn_name, j = val, i + 3
            if fn_name is not None:
                while j < nt and tokens[j] == ("OP", "\n"):
                    j += 1
                if j < nt and tokens[j] in (("WORD", "{"), ("OP", "(")):
                    units.append(("FUNC_START", (fn_name, tokens[j][1])))
                    cur_op, i = None, j + 1
                    continue
            if val == "case":
                case_stack.append("header")
                units.append(("KW", "case"))
                cur_op, i = None, i + 1
                continue
            if val == "esac" and case_stack:
                case_stack.pop()
                units.append(("KW", "esac"))
                cur_op, i = None, i + 1
                continue
            if val in ("{", "}"):
                units.append(("BRACE", val))
                cur_op, i = None, i + 1
                continue
        if kind == "OP":
            flush(val)
            if val in (";;", ";&", ";;&") and case_stack and case_stack[-1] == "body":
                case_stack[-1], cur_op = "pattern", None
            elif val == "(":
                units.append(("SUBSHELL_START", cur_op))
                cur_op = None
            elif val == ")":
                units.append(("SUBSHELL_END", None))
                cur_op = None
            else:
                cur_op = val
            i += 1
            continue
        cur_raw.append((kind, val))
        i += 1
    flush()

    top_cmds: list[ShellCmd] = []
    functions: dict[str, tuple[list[ShellCmd], str | None]] = {}
    # Control-flow stacks: dicts keep state compact without extra boilerplate classes.
    if_stack: list[dict[str, object]] = []
    loop_stack: list[dict[str, object]] = []
    func_frame: dict[str, object] | None = None
    case_depth = subshell_depth = 0
    top_term = top_cond_exit = False
    chain_truth: bool | None = None
    chain_dead = chain_cond = False

    def reset_chain() -> None:
        nonlocal chain_truth, chain_dead, chain_cond
        chain_truth, chain_dead, chain_cond = None, False, False

    def dead_reason_now() -> str | None:
        if func_frame is None and top_term:
            return "unreachable after exit"
        if func_frame is not None and func_frame["term"]:
            return "unreachable after return"
        if any(f["phase"] != "cond" and f["dead"] for f in if_stack):
            return "unreachable branch"
        if any(lp["phase"] == "body" and (lp["dead"] or lp["term"]) for lp in loop_stack):
            return "unreachable loop"
        return "short-circuited" if chain_dead else None

    def is_cond_now() -> bool:
        return (
            (func_frame is None and top_cond_exit)
            or (func_frame is not None and bool(func_frame["cond_exit"]))
            or case_depth > 0
            or chain_cond
            or any(f["phase"] != "cond" and f["cond"] for f in if_stack)
        )

    def emit_cmd(words: list[str], prefix_op: str | None, suffix_op: str | None) -> None:
        nonlocal top_term, top_cond_exit, chain_truth, chain_dead, chain_cond
        if prefix_op == "&&":
            if chain_truth is False:
                chain_dead = True
            elif chain_truth is None:
                chain_cond = True
        elif prefix_op == "||":
            if chain_truth is True:
                chain_dead = True
            elif chain_truth is None:
                chain_cond = True
        else:
            reset_chain()

        dead, cond = dead_reason_now(), is_cond_now()
        cmd = ShellCmd(words, prefix_op, suffix_op, dead, cond, subshell_depth > 0)
        (func_frame["cmds"] if func_frame is not None else top_cmds).append(cmd)  # type: ignore[union-attr]
        chain_truth = _combine_truth(chain_truth, prefix_op, _eval_single_test(words))

        if subshell_depth == 0 and dead is None:
            head = unquote_word(words[0])
            if func_frame is None:
                if head in ("exit", "finish"):
                    if not cond:
                        top_term = True
                    elif head == "finish" or len(words) == 1 or unquote_word(words[1]) == "0":
                        top_cond_exit = True
            elif head in ("return", "exit"):
                if not cond:
                    func_frame["term"] = True
                elif len(words) == 1 or unquote_word(words[1]) == "0":
                    func_frame["cond_exit"] = True
            if loop_stack and loop_stack[-1]["phase"] == "body" and head in ("break", "continue") and not cond:
                loop_stack[-1]["term"] = True

    def handle_cmd(op: str | None, words: list[str], next_op: str | None) -> None:
        while words:
            kw = words[0]
            if kw == "if":
                if_stack.append({"phase": "cond", "cmds": [], "any_true": False, "all_false": True, "dead": False, "cond": False})
                reset_chain()
            elif kw == "elif" and if_stack:
                if_stack[-1].update({"phase": "cond", "cmds": [], "dead": False, "cond": False})
                reset_chain()
            elif kw == "then" and if_stack and if_stack[-1]["phase"] == "cond":
                fr = if_stack[-1]
                t = _eval_chain_truth(fr["cmds"])  # type: ignore[arg-type]
                fr["phase"] = "then"
                if fr["any_true"] or t is False:
                    fr["dead"], fr["cond"] = True, False
                elif t is True:
                    fr["any_true"], fr["all_false"], fr["dead"], fr["cond"] = True, False, False, False
                else:
                    fr["all_false"], fr["dead"], fr["cond"] = False, False, True
                reset_chain()
            elif kw == "else" and if_stack:
                fr = if_stack[-1]
                fr["phase"] = "else"
                fr["dead"] = bool(fr["any_true"])
                fr["cond"] = not fr["any_true"] and not fr["all_false"]
                reset_chain()
            elif kw == "fi" and if_stack:
                if_stack.pop()
                reset_chain()
            elif kw in ("for", "while", "until"):
                lp: dict[str, object] = {"kind": kw, "phase": "cond", "cmds": [], "dead": False, "term": False}
                if kw == "for":
                    if "in" in words[2:]:
                        in_idx = words.index("in", 2)
                        lp["dead"] = not any(w != "do" for w in words[in_idx + 1 :])
                    loop_stack.append(lp)
                    if "do" in words:
                        lp["phase"] = "body"
                        words, op = words[words.index("do") + 1 :], None
                        continue
                    return
                loop_stack.append(lp)
                reset_chain()
            elif kw == "do" and loop_stack and loop_stack[-1]["phase"] == "cond":
                lp = loop_stack[-1]
                lp["phase"] = "body"
                t = _eval_chain_truth(lp["cmds"])  # type: ignore[arg-type]
                lp["dead"] = (lp["kind"] == "while" and t is False) or (lp["kind"] == "until" and t is True)
                reset_chain()
            elif kw == "done" and loop_stack:
                loop_stack.pop()
                reset_chain()
            elif kw in ("{", "}"):
                pass
            else:
                if if_stack and if_stack[-1]["phase"] == "cond":
                    if_stack[-1]["cmds"].append((op, words))  # type: ignore[union-attr]
                elif loop_stack and loop_stack[-1]["phase"] == "cond":
                    loop_stack[-1]["cmds"].append((op, words))  # type: ignore[union-attr]
                else:
                    emit_cmd(words, op, next_op)
                return
            words, op = words[1:], None

    for utype, payload in units:
        if utype == "FUNC_START":
            fn_name, open_tok = payload  # type: ignore[misc]
            if func_frame is None:
                func_frame = {
                    "name": fn_name, "close": "}" if open_tok == "{" else ")",
                    "depth": 1, "dead": dead_reason_now(), "term": False, "cond_exit": False, "cmds": [],
                }
            else:
                func_frame["depth"] = int(func_frame["depth"]) + 1  # type: ignore[arg-type]
        elif utype == "BRACE" and func_frame is not None and func_frame["close"] == "}":
            func_frame["depth"] = int(func_frame["depth"]) + (1 if payload == "{" else -1)  # type: ignore[arg-type]
            if func_frame["depth"] == 0:
                functions[str(func_frame["name"])] = (func_frame["cmds"], func_frame["dead"])  # type: ignore[assignment]
                func_frame = None
        elif utype == "SUBSHELL_START":
            if func_frame is not None and func_frame["close"] == ")":
                func_frame["depth"] = int(func_frame["depth"]) + 1  # type: ignore[arg-type]
            else:
                subshell_depth += 1
        elif utype == "SUBSHELL_END":
            if func_frame is not None and func_frame["close"] == ")":
                func_frame["depth"] = int(func_frame["depth"]) - 1  # type: ignore[arg-type]
                if func_frame["depth"] == 0:
                    functions[str(func_frame["name"])] = (func_frame["cmds"], func_frame["dead"])  # type: ignore[assignment]
                    func_frame = None
            elif subshell_depth > 0:
                subshell_depth -= 1
        elif utype == "KW":
            case_depth += 1 if payload == "case" else (-1 if case_depth > 0 else 0)
        elif utype == "CMD":
            op, words, next_op = payload  # type: ignore[misc]
            handle_cmd(op, words, next_op)

    return top_cmds, functions, comments, noop_heredocs, has_dyn


def _strip_cmd_wrappers(words: list[str]) -> list[str]:
    idx = 0
    while idx < len(words):
        w = unquote_word(words[idx])
        if ENV_ASSIGN_RE.match(w):
            idx += 1
        elif w in ("command", "builtin"):
            idx += 1
            while idx < len(words) and unquote_word(words[idx]).startswith("-"):
                idx += 1
        elif w == "env":
            idx += 1
            while idx < len(words):
                cur = unquote_word(words[idx])
                if cur in ("-u", "-C", "--unset"):
                    idx += 2
                elif cur.startswith("-") or ENV_ASSIGN_RE.match(cur):
                    idx += 1
                else:
                    break
        else:
            break
    return words[idx:]


def _is_trivial_check_cmd(want_code: str, cmd_words: list[str]) -> bool:
    core = _strip_cmd_wrappers(cmd_words)
    if not core:
        return True
    head = os.path.basename(unquote_word(core[0]))
    if want_code == "0" and head in TRIVIAL_ZERO_CMDS:
        return True
    if want_code != "0" and (
        (head == "false" and want_code == "1")
        or (head in ("return", "exit") and len(core) >= 2 and unquote_word(core[1]) == want_code)
    ):
        return True
    if head in ("sh", "bash") and len(core) >= 3 and unquote_word(core[1]) == "-c":
        snippet = unquote_word(core[2]).strip()
        if want_code == "0" and snippet in ("true", ":", "exit 0", "exit"):
            return True
        if want_code != "0" and snippet in (f"exit {want_code}", "false" if want_code == "1" else ""):
            return True
    return False


def _discover_runners(functions: dict[str, tuple[list[ShellCmd], str | None]]) -> dict[str, tuple[int, int, bool]]:
    runners: dict[str, tuple[int, int, bool]] = {}
    for fn_name, (cmds, _dead) in functions.items():
        if fn_name in ("says", "finish") or TEST_FUNC_RE.match(fn_name):
            continue
        has_fail = has_msg = False
        desc_idx: int | None = None
        for cmd in cmds:
            u = [unquote_word(w) for w in cmd.words]
            if not u:
                continue
            joined = " ".join(u)
            has_fail = has_fail or "failed=1" in joined or (u[0] in ("exit", "return") and len(u) >= 2 and u[1] != "0")
            has_msg = has_msg or "FAIL" in joined
            if u[0] in ("local", "declare") or ENV_ASSIGN_RE.match(u[0]):
                for tok in u:
                    m = LOCAL_DESC_RE.match(tok)
                    if m:
                        desc_idx = int(m.group(1))
        if has_fail and has_msg and desc_idx is not None:
            runners[fn_name] = (desc_idx, desc_idx + 1, False)
    return runners


def _is_helper_neutralized(fn_name: str, cmds: list[ShellCmd]) -> bool:
    live = [c for c in cmds if c.dead_reason is None]
    if not live:
        return True
    for cmd in live:
        core = _strip_cmd_wrappers(cmd.words)
        if not core:
            continue
        head = unquote_word(core[0])
        if head in ("local", "declare", "typeset"):
            continue
        if not cmd.conditional and not cmd.in_subshell:
            if (head in ("return", "exit") and (len(core) == 1 or unquote_word(core[1]) == "0")) or head in SKIP_CMDS:
                return True
        break
    for cmd in live:
        u = [unquote_word(w) for w in cmd.words]
        if not u:
            continue
        if any(t.startswith("failed=") and t != "failed=0" for t in u):
            return False
        if u[0] in ("exit", "return") and (u[1] if len(u) >= 2 else "0") != "0":
            return False
        if u[0] in BUILTIN_RUNNERS and u[0] != fn_name:
            return False
    return True


def _test_func_skip_reason(cmds: list[ShellCmd]) -> str | None:
    live = [c for c in cmds if c.dead_reason is None]
    if not live:
        return "empty body"
    has_real = False
    for cmd in live:
        core = _strip_cmd_wrappers(cmd.words)
        if not core:
            continue
        head = unquote_word(core[0])
        if not cmd.conditional and not cmd.in_subshell:
            if head in SKIP_CMDS:
                return "explicit skip"
            if head == "return" and len(core) >= 2 and unquote_word(core[1]) == "77":
                return "skip exit code 77"
            if head in ("return", "exit") and not has_real:
                return "short-circuited body"
        if head not in NOOP_BODY_CMDS and head not in ("return", "exit"):
            has_real = True
    return None if has_real else "no-op body"


def _norm_case_name(raw: str) -> str:
    return " ".join(raw.replace("\r", " ").replace("\n", " ").split())


def analyze_shell_file(
    parsed: tuple[list[ShellCmd], dict[str, tuple[list[ShellCmd], str | None]], list[str], list[str], bool],
    runners: dict[str, tuple[int, int, bool]],
) -> ShellCaseSummary:
    top_cmds, functions, comments, noop_heredocs, has_dyn = parsed
    summary = ShellCaseSummary()

    for fn_name, (cmds, _dead) in functions.items():
        if (fn_name in runners or fn_name == "finish") and _is_helper_neutralized(fn_name, cmds):
            summary.neutralized_helpers.add(fn_name)
    for cmd in top_cmds:
        if cmd.dead_reason is None and cmd.words and unquote_word(cmd.words[0]) == "alias":
            for arg in cmd.words[1:]:
                eq = unquote_word(arg).split("=", 1)
                if len(eq) == 2 and (eq[0] in runners or eq[0] == "finish"):
                    summary.neutralized_helpers.add(eq[0])

    # Transitive reachability of helper and test_* functions from top-level code.
    called_uncond: set[str] = set()
    called_any: set[str] = set()
    queue: list[tuple[str, bool]] = []

    def mark_calls(cmds: list[ShellCmd], parent_cond: bool) -> None:
        for cmd in cmds:
            if cmd.dead_reason is not None or not cmd.words:
                continue
            core = _strip_cmd_wrappers(cmd.words)
            if not core:
                continue
            head = unquote_word(core[0])
            if head in functions:
                is_cond = parent_cond or cmd.conditional
                if head not in called_any:
                    called_any.add(head)
                    queue.append((head, is_cond))
                if not is_cond and head not in called_uncond:
                    called_uncond.add(head)
                    queue.append((head, False))

    mark_calls(top_cmds, False)
    while queue:
        fn_name, is_cond = queue.pop(0)
        fn_cmds, fn_dead = functions[fn_name]
        if fn_dead is None:
            mark_calls(fn_cmds, is_cond)

    def record_calls(cmds: list[ShellCmd], extra_dead: str | None, extra_cond: bool) -> None:
        for cmd in cmds:
            if not cmd.words:
                continue
            head = unquote_word(cmd.words[0])
            if head not in runners:
                continue
            desc_idx, min_args, is_check_style = runners[head]
            if len(cmd.words) <= desc_idx:
                continue
            name = _norm_case_name(unquote_word(cmd.words[desc_idx]))
            if not name:
                continue
            reason = extra_dead or cmd.dead_reason
            if reason is None and is_check_style and (
                cmd.in_subshell or cmd.prefix_op in ("|", "|&") or cmd.suffix_op in ("|", "|&", "&")
            ):
                reason = "subshell or pipeline hides failure"
            elif reason is None and len(cmd.words) < min_args:
                reason = "missing command"
            elif reason is None and is_check_style and _is_trivial_check_cmd(unquote_word(cmd.words[1]), cmd.words[3:]):
                reason = "no-op command"
            if reason is not None:
                summary.skipped[name] += 1
                summary.skip_reasons.setdefault(name, reason)
            elif extra_cond or cmd.conditional:
                summary.active_cond[name] += 1
            else:
                summary.active_uncond[name] += 1

    record_calls(top_cmds, None, False)
    for fn_name, (fn_cmds, fn_dead) in functions.items():
        if fn_name in runners or fn_name in ("says", "finish"):
            continue
        is_cond = not has_dyn and fn_name not in called_uncond
        if TEST_FUNC_RE.match(fn_name):
            skip_reason = fn_dead or _test_func_skip_reason(fn_cmds)
            if skip_reason is None and not has_dyn and fn_name not in called_any:
                skip_reason = "not called"
            if skip_reason is not None:
                summary.skipped[fn_name] += 1
                summary.skip_reasons.setdefault(fn_name, skip_reason)
            elif is_cond:
                summary.active_cond[fn_name] += 1
            else:
                summary.active_uncond[fn_name] += 1
            record_calls(fn_cmds, skip_reason, is_cond)
        else:
            uncalled = fn_dead or (f"inside uncalled function '{fn_name}'" if not has_dyn and fn_name not in called_any else None)
            record_calls(fn_cmds, uncalled, is_cond)

    for snippet in [c.lstrip("#").strip() for c in comments] + noop_heredocs:
        if not snippet:
            continue
        s_top, s_funcs, _, _, _ = parse_shell_file(snippet)
        for fn_name in s_funcs:
            if TEST_FUNC_RE.match(fn_name):
                summary.commented_out[fn_name] += 1
        for cmd in s_top:
            if not cmd.words:
                continue
            head = unquote_word(cmd.words[0])
            if head in runners:
                desc_idx, min_args, _ = runners[head]
                if len(cmd.words) > desc_idx and len(cmd.words) >= min_args:
                    name = _norm_case_name(unquote_word(cmd.words[desc_idx]))
                    if name:
                        summary.commented_out[name] += 1
            elif TEST_FUNC_RE.match(head):
                summary.commented_out[head] += 1
    return summary


def _read_regular_utf8_no_symlink(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"cannot safely open shell test file {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"non-regular file in shell tests: {path}")
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
            fd = -1
    finally:
        if fd != -1:
            os.close(fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"invalid UTF-8 in shell test file {path}: {exc}") from exc


def load_shell_tests(
    directory: Path,
    extra_runners: dict[str, tuple[int, int, bool]] | None = None,
) -> tuple[dict[str, ShellCaseSummary], dict[str, tuple[int, int, bool]]]:
    if not os.path.lexists(directory):
        return {}, dict(BUILTIN_RUNNERS)
    if os.path.islink(directory) or not directory.is_dir():
        raise RuntimeError(f"shell tests path is not a regular directory: {directory}")

    parsed_files = {}
    for entry in sorted(os.scandir(directory), key=lambda e: e.name):
        if not entry.name.endswith(".sh"):
            continue
        entry_path = Path(entry.path)
        if entry.is_symlink():
            raise RuntimeError(f"symlink not allowed in shell tests: {entry_path}")
        if not entry.is_file(follow_symlinks=False):
            raise RuntimeError(f"non-regular file in shell tests: {entry_path}")
        parsed_files[entry.name] = parse_shell_file(_read_regular_utf8_no_symlink(entry_path))

    runners = dict(BUILTIN_RUNNERS)
    for src in (extra_runners or {},):
        for name, cfg in src.items():
            runners.setdefault(name, cfg)
    for parsed in parsed_files.values():
        for name, cfg in _discover_runners(parsed[1]).items():
            runners.setdefault(name, cfg)

    return {name: analyze_shell_file(parsed, runners) for name, parsed in parsed_files.items()}, runners


def check_shell_ledger(
    base_dir: Path,
    head_dir: Path,
    exceptions: list[dict[str, object]],
    pr_number: str,
    base_sha: str,
) -> tuple[list[str], int, int, int]:
    base_files, base_runners = load_shell_tests(base_dir)
    head_files, _ = load_shell_tests(head_dir, extra_runners=base_runners)
    violations: list[str] = []
    base_total = head_total = added_total = 0

    for filename in sorted(set(base_files) | set(head_files)):
        base_s, head_s = base_files.get(filename), head_files.get(filename)
        is_helper = bool(HELPER_FILE_RE.match(filename))
        file_id = f"shell::scripts/tests/{filename}"

        if base_s is not None and head_s is None:
            if is_helper and base_s.total_cases == 0:
                continue
            base_total += base_s.total_cases
            if not is_exempt(exceptions, file_id, "delete", pr_number, base_sha):
                violations.append(f"DELETED  {file_id} (shell test file removed; {base_s.total_cases} cases)")
            continue

        assert head_s is not None
        for helper_fn in sorted(head_s.neutralized_helpers - (base_s.neutralized_helpers if base_s else set())):
            helper_id = f"{file_id}::{helper_fn}"
            if not is_exempt(exceptions, helper_id, ("skip", "ignore"), pr_number, base_sha) and not is_exempt(
                exceptions, file_id, ("skip", "ignore"), pr_number, base_sha
            ):
                violations.append(f"SKIPPED  {helper_id} (short-circuited test helper)")

        if is_helper and (base_s is None or base_s.total_cases == 0) and head_s.total_cases == 0:
            continue

        b_uncond = base_s.active_uncond if base_s else Counter()
        b_cond = base_s.active_cond if base_s else Counter()
        b_skip = base_s.skipped if base_s else Counter()
        b_comm = base_s.commented_out if base_s else Counter()

        base_total += sum(b_uncond.values()) + sum(b_cond.values())
        head_total += sum(head_s.active_uncond.values()) + sum(head_s.active_cond.values())

        for case in sorted(set(b_uncond) | set(b_cond) | set(b_skip) | set(head_s.active_uncond) | set(head_s.active_cond) | set(head_s.skipped)):
            case_id = f"{file_id}::{case}"
            bu, bc, bs = b_uncond.get(case, 0), b_cond.get(case, 0), b_skip.get(case, 0)
            hu, hc, hs = head_s.active_uncond.get(case, 0), head_s.active_cond.get(case, 0), head_s.skipped.get(case, 0)
            b_act, h_act = bu + bc, hu + hc
            if h_act > b_act:
                added_total += h_act - b_act
            if hs > bs and not is_exempt(exceptions, case_id, ("skip", "ignore"), pr_number, base_sha):
                violations.append(f"SKIPPED  {case_id} ({head_s.skip_reasons.get(case, 'skipped')})")
            if hu < bu and hc > bc and not is_exempt(exceptions, case_id, ("skip", "ignore"), pr_number, base_sha):
                violations.append(f"SKIPPED  {case_id} (conditionally gated)")
            b_tot, h_tot = b_act + bs, h_act + hs
            if h_tot < b_tot:
                if head_s.commented_out.get(case, 0) - b_comm.get(case, 0) > 0:
                    if not is_exempt(exceptions, case_id, ("skip", "ignore"), pr_number, base_sha):
                        violations.append(f"SKIPPED  {case_id} (commented out)")
                elif not is_exempt(exceptions, case_id, "delete", pr_number, base_sha):
                    suffix = f" (count {b_tot} -> {h_tot})" if b_tot > 1 else ""
                    violations.append(f"DELETED  {case_id}{suffix}")

    return violations, base_total, head_total, added_total


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-nextest", required=True, type=Path)
    parser.add_argument("--head-nextest", required=True, type=Path)
    parser.add_argument("--base-doctests", required=True, type=Path)
    parser.add_argument("--head-doctests", required=True, type=Path)
    parser.add_argument("--base-ignored-doctests", required=True, type=Path)
    parser.add_argument("--head-ignored-doctests", required=True, type=Path)
    parser.add_argument("--base-shell-tests-dir", type=Path, default=None)
    parser.add_argument("--head-shell-tests-dir", type=Path, default=None)
    parser.add_argument("--exceptions", required=True, type=Path)
    parser.add_argument("--pr", default="")
    parser.add_argument("--base-sha", default="")
    args = parser.parse_args()

    if (args.base_shell_tests_dir is None) != (args.head_shell_tests_dir is None):
        print(
            "judge: FAIL  test-ledger could not load inputs: "
            "--base-shell-tests-dir and --head-shell-tests-dir must be provided together"
        )
        return 1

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

    shell_checked = args.base_shell_tests_dir is not None and args.head_shell_tests_dir is not None
    shell_base = shell_head = shell_added = 0
    if shell_checked:
        assert args.base_shell_tests_dir is not None and args.head_shell_tests_dir is not None
        try:
            shell_violations, shell_base, shell_head, shell_added = check_shell_ledger(
                args.base_shell_tests_dir,
                args.head_shell_tests_dir,
                exceptions,
                args.pr,
                args.base_sha,
            )
        except RuntimeError as exc:
            print(f"judge: FAIL  test-ledger could not load inputs: {exc}")
            return 1
        violations.extend(shell_violations)

    if violations:
        print("judge: FAIL  deleted or loosened tests detected:")
        for v in violations:
            print(f"  - {v}")
        print(
            "judge: to remove, ignore, or skip a test intentionally, Mia must record an exemption "
            "in bouncer-judge (actions/pr-guards/policy/test-exceptions.json)."
        )
        return 1

    added = sum(1 for t in head_tests if t not in base_tests)
    shell_suffix = (
        f", shell_base={shell_base}, shell_head={shell_head}, shell_added={shell_added}"
        if shell_checked
        else ""
    )
    print(
        f"judge: PASS  test-ledger (base={len(base_tests)}, head={len(head_tests)}, "
        f"added={added}, doctests={sum(head_docs.values())}{shell_suffix})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
