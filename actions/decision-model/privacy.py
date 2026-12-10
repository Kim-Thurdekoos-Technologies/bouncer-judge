"""Stdlib-only outbound pre-send privacy guard for Fastino GLiDE requests (#79)."""

from __future__ import annotations

import html
import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Iterable

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policy" / "restricted-terms.json"
PRIVACY_EXIT_CODE = 3

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fastino_api_key", re.compile(r"fast_sk_[A-Za-z0-9_\-]{4,}")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_sk_token", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b")),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b(?:password|passwd|api_key|secret_key|access_token)\b"
            r"(?:\\?['\"])?\s*(?:=|:)\s*(?:\\?['\"][^'\"\r\n\\]{4,}\\?['\"]"
            r"|(?!(?:&?(?:mut\s+)?(?:str|String|Option|Vec|Result|Box|Arc|Rc|bool|usize|"
            r"u\d+|i\d+|None|null|true|false|self|Self)\b))"
            r"[A-Za-z0-9_./+!@#$%^&*\-]{6,}(?=\s|$|[,;}\]'\"<]|\\[nr'\"]))"
        ),
    ),
)


class PrivacyBlockError(ValueError):
    """Fail-closed outbound block (exit 3) carrying only violation kinds and counts."""

    exit_code: int = PRIVACY_EXIT_CODE

    def __init__(self, error_code: str, violations: dict[str, int], detail: str | None = None) -> None:
        self.error_code = error_code
        self.violations = {k: int(v) for k, v in sorted(violations.items()) if int(v) > 0}
        summary = ", ".join(f"{k}={v}" for k, v in self.violations.items()) or "none"
        msg = f"privacy block ({error_code}, exit {self.exit_code}): {summary}"
        super().__init__(f"{msg} ({detail})" if detail else msg)


def _compile_term_pattern(term: str) -> re.Pattern[str]:
    escaped = r"\s+".join(re.escape(part) for part in term.split())
    return re.compile(rf"(?i)(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])")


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


def _scan_text(text: str, term_patterns: tuple[re.Pattern[str], ...]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for kind, pattern in SECRET_PATTERNS:
        hits = len(pattern.findall(text))
        if hits:
            counts[kind] = hits
    restricted = sum(len(pat.findall(text)) for pat in term_patterns)
    if restricted:
        counts["restricted_term"] = restricted
    return counts


def load_restricted_terms(policy_path: Path | None = None) -> tuple[str, ...]:
    """Load judge-owned restricted-terms.json fail-closed (refusing symlinks/malformed/empty files)."""
    path = Path(policy_path) if policy_path is not None else DEFAULT_POLICY_PATH
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise PrivacyBlockError("policy_unreadable", {"policy_file": 1}, "policy missing") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PrivacyBlockError("policy_symlink_or_nonregular", {"policy_file": 1}, "not regular")

    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PrivacyBlockError("policy_symlink_or_nonregular", {"policy_file": 1}, "not regular")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            raw = json.load(handle)
    except PrivacyBlockError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PrivacyBlockError("policy_malformed", {"policy_file": 1}, "invalid JSON") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if not isinstance(raw, dict) or isinstance(raw.get("schema_version"), bool) or raw.get("schema_version") != 1:
        raise PrivacyBlockError("policy_malformed", {"policy_file": 1}, "invalid schema_version")
    raw_terms = raw.get("terms")
    if not isinstance(raw_terms, list) or not raw_terms or any(not isinstance(t, str) or not t.strip() for t in raw_terms):
        raise PrivacyBlockError("policy_malformed", {"policy_file": 1}, "invalid terms")
    return tuple(t.strip() for t in raw_terms)


def scan_outbound_bytes(
    payload: bytes, *, policy_path: Path | None = None, extra_restricted_terms: Iterable[str] = ()
) -> None:
    """Scan exact serialized UTF-8 request bytes (raw, HTML-unescaped, and JSON-decoded views)."""
    if not isinstance(payload, (bytes, bytearray)):
        raise PrivacyBlockError("invalid_payload", {"invalid_payload": 1})
    try:
        text = bytes(payload).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PrivacyBlockError("invalid_utf8", {"invalid_utf8": 1}) from exc

    terms = list(load_restricted_terms(policy_path))
    terms.extend(str(t).strip() for t in extra_restricted_terms if str(t).strip())
    term_patterns = tuple(_compile_term_pattern(t) for t in dict.fromkeys(terms))

    view_counts: list[dict[str, int]] = [
        _scan_text(text, term_patterns),
        _scan_text(html.unescape(text), term_patterns),
    ]
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if parsed is not None:
        strings: list[str] = []
        _extract_json_strings(parsed, strings)
        json_totals: dict[str, int] = {}
        for s in strings:
            c_raw = _scan_text(s, term_patterns)
            c_html = _scan_text(html.unescape(s), term_patterns)
            for kind in set(c_raw) | set(c_html):
                json_totals[kind] = json_totals.get(kind, 0) + max(c_raw.get(kind, 0), c_html.get(kind, 0))
        view_counts.append(json_totals)

    violations: dict[str, int] = {}
    for counts in view_counts:
        for kind, val in counts.items():
            violations[kind] = max(violations.get(kind, 0), val)

    if violations:
        has_secret = any(k != "restricted_term" for k in violations)
        raise PrivacyBlockError("looks_like_secret" if has_secret else "restricted_content", violations)
