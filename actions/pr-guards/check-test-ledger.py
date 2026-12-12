#!/usr/bin/env python3
"""Detects deleted/ignored/skipped Rust, doctest, and shell/Bats tests and verifies Bats JUnit XML."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

DOCTEST_LINE_RE = re.compile(r" \(line \d+\): test$")
SH_CALL_DESC_IDX = {"check": 2, "agy_decision": 2, "agy_nojq": 2, "run_case": 1, "test_case": 1, "assert_case": 1}
DYNAMIC_NODE_TYPES = frozenset({"ParamExp", "CmdSubst", "ArithmExp"})


@dataclass
class ShellSuite:
    kind: str  # "sh" or "bats"
    tests: list[str] = field(default_factory=list)
    static_skips: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def read_regular_bytes(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise RuntimeError(f"cannot open regular file {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(f"not a regular file: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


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
    try:
        data = json.loads(read_regular_bytes(path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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


def _unescape_dbl(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`"):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _slice_node(node: dict[str, object], src_bytes: bytes) -> str:
    pos, end = node.get("Pos"), node.get("End")
    if not (isinstance(pos, dict) and isinstance(end, dict)):
        raise RuntimeError(f"shfmt AST node missing Pos/End: {node.get('Type')}")
    s, e = pos.get("Offset"), end.get("Offset")
    if not (isinstance(s, int) and isinstance(e, int)):
        raise RuntimeError(f"shfmt AST node has non-integer offsets: {node.get('Type')}")
    return src_bytes[s:e].decode("utf-8")


def extract_word_text(word: dict[str, object], src_bytes: bytes) -> str:
    chunks: list[str] = []
    for part in word.get("Parts") or []:
        if not isinstance(part, dict):
            continue
        ptype = part.get("Type")
        if ptype in ("Lit", "SglQuoted"):
            chunks.append(str(part.get("Value", "")))
        elif ptype == "DblQuoted":
            for sub in part.get("Parts") or []:
                if isinstance(sub, dict):
                    chunks.append(_unescape_dbl(str(sub.get("Value", ""))) if sub.get("Type") == "Lit" else _slice_node(sub, src_bytes))
        else:
            chunks.append(_slice_node(part, src_bytes))
    return "".join(chunks)


def _walk_ast(node: object) -> Iterator[dict[str, object]]:
    if isinstance(node, dict):
        yield node
        for val in node.values():
            if isinstance(val, (dict, list)):
                yield from _walk_ast(val)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                yield from _walk_ast(item)


def _has_dynamic_bats_desc(word: dict[str, object]) -> bool:
    return any(
        n.get("Type") in DYNAMIC_NODE_TYPES
        or (n.get("Type") == "SglQuoted" and any(c in str(n.get("Value", "")) for c in "$`"))
        for n in _walk_ast(word)
    )


def _body_has_static_skip(body: object, src_bytes: bytes) -> bool:
    for node in _walk_ast(body):
        if node.get("Type") != "CallExpr":
            continue
        args = node.get("Args")
        if not (isinstance(args, list) and args and isinstance(args[0], dict)):
            continue
        cmd = extract_word_text(args[0], src_bytes)
        if cmd == "skip" or (
            cmd in ("command", "builtin") and len(args) >= 2 and isinstance(args[1], dict) and extract_word_text(args[1], src_bytes) == "skip"
        ):
            return True
    return False


def _parse_shfmt(src_bytes: bytes, lang: str, path: Path) -> dict[str, object]:
    try:
        proc = subprocess.run(["shfmt", "-ln", lang, "--to-json"], input=src_bytes, capture_output=True, check=False)
    except FileNotFoundError as exc:
        raise RuntimeError("shfmt not found in PATH") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"shfmt -ln {lang} failed for {path}: {proc.stderr.decode('utf-8', 'replace').strip()}")
    try:
        ast = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"invalid shfmt JSON output for {path}: {exc}") from exc
    if not isinstance(ast, dict):
        raise RuntimeError(f"unexpected shfmt AST root for {path}")
    return ast


def parse_sh_suite(path: Path, stem: str) -> ShellSuite:
    src_bytes = read_regular_bytes(path)
    ast = _parse_shfmt(src_bytes, "bash", path)
    suite, counts = ShellSuite(kind="sh"), Counter[str]()

    def record(desc: str) -> None:
        counts[desc] += 1
        suite.tests.append(f"shell::{stem}::{desc if counts[desc] == 1 else f'{desc} ({counts[desc]})'}")

    def visit(node: object) -> None:
        if isinstance(node, list):
            for item in node:
                visit(item)
            return
        if not isinstance(node, dict):
            return
        ntype = node.get("Type")
        if ntype == "FuncDecl":
            fn = str(node["Name"].get("Value", "")) if isinstance(node.get("Name"), dict) else ""
            if fn.startswith("test_"):
                record(fn)
            if fn in SH_CALL_DESC_IDX:
                return
        elif ntype == "CallExpr":
            args = node.get("Args")
            if isinstance(args, list) and args and isinstance(args[0], dict):
                idx = SH_CALL_DESC_IDX.get(extract_word_text(args[0], src_bytes))
                if idx is not None and len(args) > idx and isinstance(args[idx], dict):
                    desc = extract_word_text(args[idx], src_bytes)
                    if desc.strip():
                        record(desc)
        for val in node.values():
            if isinstance(val, (dict, list)):
                visit(val)

    visit(ast)
    return suite


def parse_bats_suite(path: Path, stem: str) -> ShellSuite:
    src_bytes = read_regular_bytes(path)
    ast = _parse_shfmt(src_bytes, "bats", path)
    suite, seen, setup_skips = ShellSuite(kind="bats"), set[str](), list[str]()
    for node in _walk_ast(ast):
        ntype = node.get("Type")
        if ntype == "TestDecl":
            desc_word = node.get("Description")
            if not isinstance(desc_word, dict):
                raise RuntimeError(f"Bats TestDecl missing Description in {path}")
            desc = extract_word_text(desc_word, src_bytes)
            if _has_dynamic_bats_desc(desc_word):
                suite.errors.append(f"DYNAMIC  {path.name}: unescaped expansion in @test name {desc!r}")
            if not desc.strip():
                suite.errors.append(f"EMPTY_DESC  {path.name}: empty @test name")
                continue
            test_id = f"shell::{stem}::{desc}"
            if test_id in seen:
                suite.errors.append(f"DUPLICATE  {test_id} (duplicate @test name in {path.name})")
            else:
                seen.add(test_id)
                suite.tests.append(test_id)
            if _body_has_static_skip(node.get("Body"), src_bytes):
                suite.static_skips[test_id] = "static skip in @test"
        elif ntype == "FuncDecl":
            fn = str(node["Name"].get("Value", "")) if isinstance(node.get("Name"), dict) else ""
            if fn in ("setup", "setup_file") and _body_has_static_skip(node.get("Body"), src_bytes):
                setup_skips.append(fn)
    if not suite.tests:
        suite.errors.append(f"EMPTY_BATS  {path.name} (0 @test declarations)")
    for test_id in suite.tests if setup_skips else ():
        suite.static_skips.setdefault(test_id, f"static skip in {', '.join(setup_skips)}")
    return suite


def load_shell_tests_dir(dir_path: Path) -> tuple[dict[str, ShellSuite], list[str]]:
    if dir_path.is_symlink():
        raise RuntimeError(f"shell tests dir must not be a symlink: {dir_path}")
    if not dir_path.exists():
        return {}, []
    if not dir_path.is_dir():
        raise RuntimeError(f"shell tests path is not a directory: {dir_path}")
    suites, ambiguous = {}, []
    for entry in sorted(dir_path.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            raise RuntimeError(f"symlink not allowed in shell tests dir: {entry}")
        if entry.is_dir() or entry.suffix not in (".sh", ".bats"):
            continue
        parsed = parse_sh_suite(entry, entry.stem) if entry.suffix == ".sh" else parse_bats_suite(entry, entry.stem)
        if entry.stem in suites:
            ambiguous.append(f"AMBIGUOUS  {entry.stem}.sh and {entry.stem}.bats both exist in {dir_path.name}")
            if parsed.kind == "bats":
                suites[entry.stem] = parsed
        else:
            suites[entry.stem] = parsed
    return suites, ambiguous


def compare_shell_suites(
    base_suites: dict[str, ShellSuite],
    head_suites: dict[str, ShellSuite],
    head_ambiguous: list[str],
    exceptions: list[dict[str, object]],
    pr_number: str,
    base_sha: str,
) -> list[str]:
    violations = list(head_ambiguous)
    for _, h_suite in sorted(head_suites.items()):
        violations.extend(h_suite.errors)
        for test_id, reason in sorted(h_suite.static_skips.items()):
            if not is_exempt(exceptions, test_id, "skip", pr_number, base_sha):
                violations.append(f"SKIPPED  {test_id} ({reason})")
    for stem, b_suite in sorted(base_suites.items()):
        h_suite = head_suites.get(stem)
        h_ids = set(h_suite.tests) if h_suite is not None else set()
        if b_suite.kind == "bats":
            if h_suite is None and not b_suite.tests and not is_exempt(exceptions, f"shell::{stem}", "delete", pr_number, base_sha):
                violations.append(f"DELETED  shell::{stem} (base .bats file removed)")
            elif h_suite is not None and h_suite.kind == "sh" and not is_exempt(exceptions, f"shell::{stem}", "delete", pr_number, base_sha):
                violations.append(f"DOWNGRADED  shell::{stem} (base .bats downgraded to .sh)")
        for test_id in b_suite.tests:
            if test_id not in h_ids and not is_exempt(exceptions, test_id, "delete", pr_number, base_sha):
                violations.append(f"DELETED  {test_id}")
    return violations


def _nonneg_int(attrs: dict[str, str], key: str, label: str) -> int:
    try:
        val = int(attrs.get(key, "0"))
    except ValueError as exc:
        raise RuntimeError(f"invalid JUnit attribute {key}={attrs.get(key)!r} in {label}") from exc
    if val < 0:
        raise RuntimeError(f"negative JUnit attribute {key}={val} in {label}")
    return val


def verify_bats_junit(
    junit_dir: Path,
    base_suites: dict[str, ShellSuite],
    head_suites: dict[str, ShellSuite],
    exceptions: list[dict[str, object]],
    pr_number: str,
    base_sha: str,
) -> tuple[int, list[str]]:
    if junit_dir.is_symlink():
        raise RuntimeError(f"Bats JUnit dir must not be a symlink: {junit_dir}")
    head_bats_ids = {t for s in head_suites.values() if s.kind == "bats" for t in s.tests}
    base_bats_ids = {t for s in base_suites.values() if s.kind == "bats" for t in s.tests}
    if not any(s.kind == "bats" for s in (*head_suites.values(), *base_suites.values())):
        return 0, []
    if not junit_dir.exists() or not junit_dir.is_dir():
        raise RuntimeError(f"missing Bats JUnit dir: {junit_dir}")

    xml_files: list[Path] = []
    for root_str, dirnames, filenames in os.walk(junit_dir, followlinks=False):
        root_p = Path(root_str)
        dirnames.sort()
        for name in dirnames:
            if (root_p / name).is_symlink():
                raise RuntimeError(f"symlink directory not allowed in Bats JUnit dir: {root_p / name}")
        for name in sorted(filenames):
            fpath = root_p / name
            if fpath.is_symlink():
                raise RuntimeError(f"symlink file not allowed in Bats JUnit dir: {fpath}")
            if fpath.suffix == ".xml":
                xml_files.append(fpath)
    if not xml_files:
        raise RuntimeError(f"no JUnit XML files found under {junit_dir}")

    violations, junit_passed, junit_exempt_skipped, junit_bad = [], set[str](), set[str](), set[str]()
    for xml_path in xml_files:
        rel = str(xml_path.relative_to(junit_dir))
        try:
            root = ET.fromstring(read_regular_bytes(xml_path))
        except ET.ParseError as exc:
            raise RuntimeError(f"invalid JUnit XML in {xml_path}: {exc}") from exc
        if root.tag not in ("testsuite", "testsuites"):
            raise RuntimeError(f"unexpected JUnit root tag <{root.tag}> in {xml_path}")
        suites_el = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
        for ts in suites_el:
            ts_name = ts.attrib.get("name", "")
            ts_f, ts_e, ts_s = (_nonneg_int(ts.attrib, k, rel) for k in ("failures", "errors", "skipped"))
            tc_f = tc_e = tc_unex_s = tc_ex_s = 0
            for tc in ts.findall("testcase"):
                stem, name = Path(tc.attrib.get("classname") or ts_name or "").stem, tc.attrib.get("name")
                if not stem or not name:
                    violations.append(f"JUNIT_INVALID  {rel}: testcase missing classname or name")
                    continue
                test_id = f"shell::{stem}::{name}"
                has_f, has_e, has_s = (tc.find(tag) is not None for tag in ("failure", "error", "skipped"))
                if has_f:
                    tc_f += 1; junit_bad.add(test_id); violations.append(f"JUNIT_FAILURE  {test_id}")
                if has_e:
                    tc_e += 1; junit_bad.add(test_id); violations.append(f"JUNIT_ERROR  {test_id}")
                if has_s:
                    if is_exempt(exceptions, test_id, "skip", pr_number, base_sha):
                        tc_ex_s += 1; junit_exempt_skipped.add(test_id)
                    else:
                        tc_unex_s += 1; junit_bad.add(test_id); violations.append(f"JUNIT_SKIPPED  {test_id}")
                if not (has_f or has_e or has_s):
                    junit_passed.add(test_id)
            if ts_f > tc_f:
                violations.append(f"JUNIT_FAILURE  {rel} testsuite={ts_name} failures={ts_f}")
            if ts_e > tc_e:
                violations.append(f"JUNIT_ERROR  {rel} testsuite={ts_name} errors={ts_e}")
            if ts_s > tc_unex_s + tc_ex_s:
                violations.append(f"JUNIT_SKIPPED  {rel} testsuite={ts_name} skipped={ts_s} (exempt={tc_ex_s})")

    for test_id in sorted(head_bats_ids):
        if test_id not in junit_bad | junit_passed | junit_exempt_skipped and not is_exempt(exceptions, test_id, "skip", pr_number, base_sha):
            violations.append(f"NOT_EXECUTED  {test_id} (missing from Bats JUnit report)")
    for test_id in sorted(base_bats_ids - head_bats_ids):
        if not (is_exempt(exceptions, test_id, "delete", pr_number, base_sha) or is_exempt(exceptions, test_id, "skip", pr_number, base_sha)):
            violations.append(f"DELETED  {test_id} (base .bats test did not execute)")
    return len(junit_passed), violations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-nextest", type=Path)
    parser.add_argument("--head-nextest", type=Path)
    parser.add_argument("--base-doctests", type=Path)
    parser.add_argument("--head-doctests", type=Path)
    parser.add_argument("--base-ignored-doctests", type=Path)
    parser.add_argument("--head-ignored-doctests", type=Path)
    parser.add_argument("--base-shell-tests-dir", type=Path)
    parser.add_argument("--head-shell-tests-dir", type=Path)
    parser.add_argument("--bats-junit-dir", type=Path)
    parser.add_argument("--exceptions", required=True, type=Path)
    parser.add_argument("--pr", default="")
    parser.add_argument("--base-sha", default="")
    args = parser.parse_args()

    rust_flags = (
        args.base_nextest, args.head_nextest, args.base_doctests,
        args.head_doctests, args.base_ignored_doctests, args.head_ignored_doctests,
    )
    has_all_rust = all(f is not None for f in rust_flags)
    if any(f is not None for f in rust_flags) and not has_all_rust:
        print("judge: FAIL  test-ledger requires all 6 Rust nextest/doctest flags together")
        return 1
    if not has_all_rust and args.bats_junit_dir is None and args.head_shell_tests_dir is None:
        print("judge: FAIL  test-ledger requires Rust ledger flags, shell test dirs, or --bats-junit-dir")
        return 1
    if args.bats_junit_dir is not None and args.head_shell_tests_dir is None:
        print("judge: FAIL  --bats-junit-dir requires --head-shell-tests-dir")
        return 1
    if (args.base_shell_tests_dir is None) != (args.head_shell_tests_dir is None) and args.bats_junit_dir is None:
        print("judge: FAIL  --base-shell-tests-dir and --head-shell-tests-dir must be provided together")
        return 1

    try:
        exceptions = load_exceptions(args.exceptions)
        base_tests = load_nextest(args.base_nextest) if has_all_rust else {}
        head_tests = load_nextest(args.head_nextest) if has_all_rust else {}
        base_docs = load_doctests(args.base_doctests) if has_all_rust else Counter[str]()
        head_docs = load_doctests(args.head_doctests) if has_all_rust else Counter[str]()
        base_ign_docs = load_doctests(args.base_ignored_doctests) if has_all_rust else Counter[str]()
        head_ign_docs = load_doctests(args.head_ignored_doctests) if has_all_rust else Counter[str]()
        base_suites, base_amb = load_shell_tests_dir(args.base_shell_tests_dir) if args.base_shell_tests_dir else ({}, [])
        if base_amb:
            raise RuntimeError("; ".join(base_amb))
        head_suites, head_amb = load_shell_tests_dir(args.head_shell_tests_dir) if args.head_shell_tests_dir else ({}, [])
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

    if args.head_shell_tests_dir is not None:
        violations.extend(compare_shell_suites(base_suites, head_suites, head_amb, exceptions, args.pr, args.base_sha))

    junit_passed_count = 0
    if args.bats_junit_dir is not None:
        try:
            junit_passed_count, junit_violations = verify_bats_junit(
                args.bats_junit_dir, base_suites, head_suites, exceptions, args.pr, args.base_sha
            )
        except RuntimeError as exc:
            print(f"judge: FAIL  test-ledger could not load inputs: {exc}")
            return 1
        violations.extend(junit_violations)

    if violations:
        print("judge: FAIL  deleted, skipped, or loosened tests detected:")
        for v in violations:
            print(f"  - {v}")
        print(
            "judge: to remove, ignore, or skip a test intentionally, Mia must record an exemption "
            "in bouncer-judge (actions/pr-guards/policy/test-exceptions.json)."
        )
        return 1

    sb, sh = sum(len(s.tests) for s in base_suites.values()), sum(len(s.tests) for s in head_suites.values())
    if has_all_rust:
        added = sum(1 for t in head_tests if t not in base_tests)
        extra = f", shell_base={sb}, shell_head={sh}" if args.head_shell_tests_dir else ""
        extra += f", bats_junit_passed={junit_passed_count}" if args.bats_junit_dir else ""
        print(
            f"judge: PASS  test-ledger (base={len(base_tests)}, head={len(head_tests)}, "
            f"added={added}, doctests={sum(head_docs.values())}{extra})"
        )
    else:
        print(f"judge: PASS  test-ledger (shell_base={sb}, shell_head={sh}, bats_junit_passed={junit_passed_count})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
