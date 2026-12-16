#!/usr/bin/env python3
"""Issue #46: Privileged whole-engine grade verdict verifier for bouncer-judge.

Never executes candidate PR code. Verifies worker artifact SHA-256 digest, rejects
symlinks and path traversal, checks `candidate_tree` / `head_sha` / `run_id` / `run_attempt`
provenance, verifies judge-owned requirements register digest integrity, reconstructs and
re-evaluates the grade report against the judge-owned Stage 5 ratchet baseline, enforces
the gate fail-closed, and publishes a concise deterministic summary without leaking
private controls or unsafe untrusted strings.

Exit codes:
  0  Artifact verified and grade gate passed (with nextest exit code 0).
  1  Artifact verified, grade gate failed (or nextest exited 100).
  2  Fail-closed input, symlink, digest, provenance, register, baseline, or integrity error.
  3  Redaction guard blocked output (no summary written).
"""

from __future__ import annotations

import argparse
import hmac
import html
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import MappingProxyType
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from assertions import AssertionCheckResult, AssertionFinding  # noqa: E402
from mapper import (  # noqa: E402
    SCHEMA_VERSION as MAPPER_SCHEMA_VERSION,
    ClaimExecution,
    MappingResult,
    RequirementGrade,
    TestClaim,
)
from register import (  # noqa: E402
    DEFAULT_REGISTER_PATH,
    REQ_ID_RE,
    RegisterError,
    RequirementsRegister,
    _read_regular_file_no_symlinks,
    _validate_raw_path,
    compute_sha256,
    load_register,
)
from report import (  # noqa: E402
    DEFAULT_BASELINE_PATH,
    VALID_MODES,
    GradeReport,
    ReportError,
    _write_regular_file_no_symlinks,
    evaluate_report,
    load_baseline,
    validate_baseline_against_register,
)
from worker import (  # noqa: E402
    ALLOWED_EXECUTION_SOURCES,
    ALLOWED_NEXTEST_EXIT_CODES,
    ARTIFACT_SCHEMA,
    ARTIFACT_SCHEMA_VERSION,
    HEX40_RE,
    PROTECTED_PATH_SEGMENTS,
    RUN_ID_RE,
    EngineGradeCIError,
    append_regular_file_no_symlinks,
    compute_artifact_binding,
    validate_hex40,
    validate_run_attempt,
    validate_run_id,
    validate_sha256,
)

SUMMARY_SCHEMA = "bouncer-judge.engine-grade-summary.v1"
SUMMARY_SCHEMA_VERSION = 1
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_ARTIFACT_DIR_ENTRIES = 64
MAX_ARTIFACT_DIR_DEPTH = 8

_TOP_KEYS = frozenset({
    "artifact_schema",
    "binding_sha256",
    "execution",
    "mapping",
    "provenance",
    "register",
    "report",
    "schema_version",
})
_PROV_KEYS = frozenset({"candidate_tree", "head_sha", "run_attempt", "run_id"})
_EXEC_KEYS = frozenset({"nextest_exit_code", "source"})
_REG_KEYS = frozenset({"register_version", "schema_version", "sha256"})
_MAP_KEYS = frozenset({
    "claims",
    "counts",
    "grades",
    "passed_automatic_ids",
    "register_sha256",
    "register_version",
    "schema_version",
    "unrelated_executed_tests",
})
_CLAIM_KEYS = frozenset({
    "assertion_check",
    "candidate_nextest_ids",
    "file_path",
    "fn_name",
    "ignored_in_source",
    "line",
    "package_name",
    "requirement_ids",
    "target_kind",
    "test_path",
})
_EXEC_CLAIM_KEYS = frozenset({
    "assertion_check",
    "candidate_nextest_ids",
    "detail",
    "file_path",
    "fn_name",
    "ignored_in_source",
    "line",
    "matched_nextest_ids",
    "package_name",
    "status",
    "test_path",
})
_GRADE_REQ_KEYS = frozenset({"claiming_tests", "credited", "kind", "milestone", "requirement_id", "status", "title"})
_GRADE_ALLOWED_KEYS = _GRADE_REQ_KEYS | frozenset({"ignored_automated_claims", "reviewer"})
_ASSERT_KEYS = frozenset({"passed", "reason", "status", "tautological_assertions", "valid_assertions"})
_FINDING_KEYS = frozenset({"detail", "kind", "line", "tautological"})

_SAFE_VERSION_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_CTRL_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\ufffe\uffff]"
)
_PRIVATE_MARKERS = (
    "controls.json",
    "verdicts.json",
    "assignments.json",
    "judge_secret",
    "judge_private",
    "verdict_store",
    "negative_control",
    "negative-controls",
    ".judge-private",
    ".control.json",
    "openai_api_key",
    "anthropic_api_key",
    "fastino_api_key",
    "expected_failed_assertion",
    "private_mutation_patch",
    "begin mutation patch",
)
_FORBIDDEN_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})"),
    re.compile(r"(?<![A-Za-z0-9])fast_sk_[A-Za-z0-9_\-]{4,}"),
    re.compile(r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}"),
    re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{12,}"),
    re.compile(r"(?i)(?:mutants\.out[/\\]|\.mutant\.patch\b|changed by cargo-mutants)"),
    re.compile(r"(?m)^diff --git\s+\S+\s+\S+"),
)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _require_dict(val: Any, *, code: str, label: str, required: frozenset[str], allowed: frozenset[str] | None = None) -> Mapping[str, Any]:
    if not isinstance(val, dict):
        raise EngineGradeCIError(code, f"{label} must be an object")
    keys = set(val.keys())
    if required - keys:
        raise EngineGradeCIError(code, f"{label} missing required fields")
    cap = required if allowed is None else allowed
    if keys - cap:
        raise EngineGradeCIError(code, f"{label} contains unknown fields")
    return val


def _require_str(val: Any, *, code: str, label: str) -> str:
    if not isinstance(val, str):
        raise EngineGradeCIError(code, f"{label} must be a string")
    return val


def _require_str_tuple(val: Any, *, code: str, label: str) -> tuple[str, ...]:
    if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
        raise EngineGradeCIError(code, f"{label} must be a list of strings")
    return tuple(val)


def _safe_version(value: str) -> str:
    if _SAFE_VERSION_RE.fullmatch(value):
        return value
    cleaned = re.sub(r"[^A-Za-z0-9._+-]", "_", value).strip("_")[:128]
    return cleaned or "unknown"


def _validate_safe_req_ids(ids: Sequence[str]) -> tuple[str, ...]:
    out: list[str] = []
    for rid in ids:
        if not isinstance(rid, str) or not REQ_ID_RE.fullmatch(rid) or ".." in rid:
            raise EngineGradeCIError("report_integrity_mismatch", "invalid requirement id in summary")
        out.append(rid)
    return tuple(out)


def _scan_text_for_leaks(text: str, extra_markers: tuple[str, ...]) -> bool:
    cleaned = _CTRL_BIDI_RE.sub("", _ANSI_RE.sub("", text)).replace("\r\n", "\n").replace("\r", "\n")
    low = cleaned.lower()
    if any(m in low for m in _PRIVATE_MARKERS) or any(m in low for m in extra_markers):
        return True
    return any(pat.search(cleaned) is not None for pat in _FORBIDDEN_PATTERNS)


def assert_no_private_leak(text: str, *, extra_markers: Sequence[str] = ()) -> None:
    """Fail closed if rendered public output contains private control markers, diffs, or secrets."""
    extras = tuple(dict.fromkeys(m.strip().lower() for m in extra_markers if isinstance(m, str) and len(m.strip()) >= 4))
    if _scan_text_for_leaks(text, extras) or _scan_text_for_leaks(html.unescape(text), extras):
        raise EngineGradeCIError("redaction_blocked", "redaction guard blocked summary output")


def _scan_artifact_root_no_symlinks(root_path: str | Path) -> Path:
    try:
        raw = _validate_raw_path(root_path, label="artifact-root", allow_trailing_slash=True)
    except RegisterError as exc:
        raise EngineGradeCIError("missing_or_invalid_artifact", str(exc)) from exc
    if raw.is_symlink() or not raw.is_dir():
        raise EngineGradeCIError("missing_or_invalid_artifact", "artifact-root must be an existing non-symlink directory")
    seen = 0

    def _walk(cur: Path, depth: int) -> None:
        nonlocal seen
        if depth > MAX_ARTIFACT_DIR_DEPTH:
            raise EngineGradeCIError("missing_or_invalid_artifact", "artifact-root exceeds maximum nesting depth")
        with os.scandir(cur) as it:
            for entry in sorted(it, key=lambda e: e.name):
                seen += 1
                if seen > MAX_ARTIFACT_DIR_ENTRIES:
                    raise EngineGradeCIError("missing_or_invalid_artifact", "artifact-root exceeds maximum entry count")
                if entry.is_symlink():
                    raise EngineGradeCIError("missing_or_invalid_artifact", "artifact-root contains a symlink")
                if entry.is_dir(follow_symlinks=False):
                    _walk(Path(entry.path), depth + 1)

    try:
        _walk(raw, 0)
    except OSError as exc:
        raise EngineGradeCIError("missing_or_invalid_artifact", "cannot inspect artifact-root") from exc
    return raw


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise EngineGradeCIError("missing_or_invalid_artifact", "duplicate JSON key in artifact")
        obj[key] = value
    return obj


def _reject_json_const(_token: str) -> Any:
    raise EngineGradeCIError("missing_or_invalid_artifact", "non-standard JSON constant in artifact")


def _load_json_strict(raw_bytes: bytes) -> Any:
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        return json.loads(text, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_json_const)
    except EngineGradeCIError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EngineGradeCIError("missing_or_invalid_artifact", "artifact is not valid strict UTF-8 JSON") from exc


def _parse_finding(raw: Any, label: str) -> AssertionFinding:
    code = "report_integrity_mismatch"
    obj = _require_dict(raw, code=code, label=label, required=_FINDING_KEYS)
    if not _is_int(obj["line"]) or obj["line"] < 1 or not isinstance(obj["tautological"], bool):
        raise EngineGradeCIError(code, f"{label} has invalid line or tautological flag")
    return AssertionFinding(
        kind=_require_str(obj["kind"], code=code, label=f"{label}.kind"),
        line=obj["line"],
        tautological=obj["tautological"],
        detail=_require_str(obj["detail"], code=code, label=f"{label}.detail"),
    )


def _parse_assertion_check(raw: Any, label: str) -> AssertionCheckResult | None:
    if raw is None:
        return None
    code = "report_integrity_mismatch"
    obj = _require_dict(raw, code=code, label=label, required=_ASSERT_KEYS)
    if not isinstance(obj["passed"], bool):
        raise EngineGradeCIError(code, f"{label}.passed must be a boolean")
    raw_valid, raw_taut = obj["valid_assertions"], obj["tautological_assertions"]
    if not isinstance(raw_valid, list) or not isinstance(raw_taut, list):
        raise EngineGradeCIError(code, f"{label} assertion lists must be lists")
    return AssertionCheckResult(
        passed=obj["passed"],
        status=_require_str(obj["status"], code=code, label=f"{label}.status"),
        reason=_require_str(obj["reason"], code=code, label=f"{label}.reason"),
        valid_assertions=tuple(_parse_finding(f, f"{label}.valid[{i}]") for i, f in enumerate(raw_valid)),
        tautological_assertions=tuple(_parse_finding(f, f"{label}.taut[{i}]") for i, f in enumerate(raw_taut)),
    )


def _parse_mapping(raw: Any, register: RequirementsRegister) -> MappingResult:
    code = "report_integrity_mismatch"
    obj = _require_dict(raw, code=code, label="mapping", required=_MAP_KEYS)
    if not _is_int(obj["schema_version"]) or obj["schema_version"] != MAPPER_SCHEMA_VERSION:
        raise EngineGradeCIError(code, "unsupported mapping schema_version")
    if obj["register_version"] != register.register_version:
        raise EngineGradeCIError(code, "mapping register_version mismatch")
    reg_sha = obj["register_sha256"]
    if not isinstance(reg_sha, str) or not hmac.compare_digest(reg_sha, register.sha256):
        raise EngineGradeCIError(code, "mapping register_sha256 mismatch")

    raw_claims = obj["claims"]
    if not isinstance(raw_claims, list):
        raise EngineGradeCIError(code, "mapping.claims must be a list")
    claims: list[TestClaim] = []
    claims_by_key: dict[tuple[str, int, str], TestClaim] = {}
    for idx, item in enumerate(raw_claims):
        cl = f"mapping.claims[{idx}]"
        cobj = _require_dict(item, code=code, label=cl, required=_CLAIM_KEYS)
        if not _is_int(cobj["line"]) or cobj["line"] < 1 or not isinstance(cobj["ignored_in_source"], bool):
            raise EngineGradeCIError(code, f"{cl} has invalid line or ignored_in_source")
        req_ids = _require_str_tuple(cobj["requirement_ids"], code=code, label=f"{cl}.requirement_ids")
        if not req_ids or len(set(req_ids)) != len(req_ids) or any(rid not in register.by_id for rid in req_ids):
            raise EngineGradeCIError(code, f"{cl} has empty, duplicate, or unknown requirement_ids")
        claim = TestClaim(
            file_path=_require_str(cobj["file_path"], code=code, label=f"{cl}.file_path"),
            line=cobj["line"],
            fn_name=_require_str(cobj["fn_name"], code=code, label=f"{cl}.fn_name"),
            test_path=_require_str(cobj["test_path"], code=code, label=f"{cl}.test_path"),
            package_name=_require_str(cobj["package_name"], code=code, label=f"{cl}.package_name"),
            target_kind=_require_str(cobj["target_kind"], code=code, label=f"{cl}.target_kind"),
            candidate_nextest_ids=_require_str_tuple(cobj["candidate_nextest_ids"], code=code, label=f"{cl}.candidate_nextest_ids"),
            requirement_ids=tuple(sorted(req_ids)),
            ignored_in_source=cobj["ignored_in_source"],
            assertion_check=_parse_assertion_check(cobj["assertion_check"], f"{cl}.assertion_check"),
        )
        key = (claim.file_path, claim.line, claim.fn_name)
        if key in claims_by_key:
            raise EngineGradeCIError(code, "duplicate claim entry in mapping.claims")
        claims_by_key[key] = claim
        claims.append(claim)

    raw_grades = obj["grades"]
    if not isinstance(raw_grades, list):
        raise EngineGradeCIError(code, "mapping.grades must be a list")
    grades: list[RequirementGrade] = []
    by_id: dict[str, RequirementGrade] = {}
    grade_claim_keys: dict[str, set[tuple[str, int, str]]] = {}
    for idx, item in enumerate(raw_grades):
        gl = f"mapping.grades[{idx}]"
        gobj = _require_dict(item, code=code, label=gl, required=_GRADE_REQ_KEYS, allowed=_GRADE_ALLOWED_KEYS)
        req_id = _require_str(gobj["requirement_id"], code=code, label=f"{gl}.requirement_id")
        if req_id not in register.by_id or req_id in by_id:
            raise EngineGradeCIError(code, "unknown or duplicate requirement_id in mapping.grades")
        if not isinstance(gobj["credited"], bool):
            raise EngineGradeCIError(code, f"{gl}.credited must be a boolean")
        reviewer = gobj.get("reviewer")
        if reviewer is not None and not isinstance(reviewer, str):
            raise EngineGradeCIError(code, f"{gl}.reviewer must be a string")
        ignored_claims = (
            _require_str_tuple(gobj["ignored_automated_claims"], code=code, label=f"{gl}.ignored_automated_claims")
            if "ignored_automated_claims" in gobj
            else ()
        )
        raw_cts = gobj["claiming_tests"]
        if not isinstance(raw_cts, list):
            raise EngineGradeCIError(code, f"{gl}.claiming_tests must be a list")
        execs: list[ClaimExecution] = []
        seen_keys: set[tuple[str, int, str]] = set()
        for cidx, ct_raw in enumerate(raw_cts):
            ctl = f"{gl}.claiming_tests[{cidx}]"
            ctobj = _require_dict(ct_raw, code=code, label=ctl, required=_EXEC_CLAIM_KEYS)
            if not _is_int(ctobj["line"]) or not isinstance(ctobj["ignored_in_source"], bool):
                raise EngineGradeCIError(code, f"{ctl} has invalid line or ignored_in_source")
            key = (
                _require_str(ctobj["file_path"], code=code, label=f"{ctl}.file_path"),
                ctobj["line"],
                _require_str(ctobj["fn_name"], code=code, label=f"{ctl}.fn_name"),
            )
            if key in seen_keys or key not in claims_by_key:
                raise EngineGradeCIError(code, f"{ctl} is duplicate or missing from mapping.claims")
            claim = claims_by_key[key]
            if req_id not in claim.requirement_ids:
                raise EngineGradeCIError(code, f"{ctl} does not claim {req_id}")
            if (
                ctobj["test_path"] != claim.test_path
                or ctobj["package_name"] != claim.package_name
                or ctobj["ignored_in_source"] != claim.ignored_in_source
                or _require_str_tuple(ctobj["candidate_nextest_ids"], code=code, label=f"{ctl}.candidate_nextest_ids")
                != claim.candidate_nextest_ids
                or _parse_assertion_check(ctobj["assertion_check"], f"{ctl}.assertion_check") != claim.assertion_check
            ):
                raise EngineGradeCIError(code, f"{ctl} disagrees with mapping.claims")
            seen_keys.add(key)
            execs.append(
                ClaimExecution(
                    claim=claim,
                    matched_nextest_ids=_require_str_tuple(ctobj["matched_nextest_ids"], code=code, label=f"{ctl}.matched_nextest_ids"),
                    status=_require_str(ctobj["status"], code=code, label=f"{ctl}.status"),
                    detail=_require_str(ctobj["detail"], code=code, label=f"{ctl}.detail"),
                )
            )
        grade = RequirementGrade(
            requirement_id=req_id,
            title=_require_str(gobj["title"], code=code, label=f"{gl}.title"),
            kind=_require_str(gobj["kind"], code=code, label=f"{gl}.kind"),
            milestone=_require_str(gobj["milestone"], code=code, label=f"{gl}.milestone"),
            status=_require_str(gobj["status"], code=code, label=f"{gl}.status"),
            credited=gobj["credited"],
            claiming_tests=tuple(execs),
            reviewer=reviewer,
            ignored_automated_claims=ignored_claims,
        )
        by_id[req_id] = grade
        grade_claim_keys[req_id] = seen_keys
        grades.append(grade)

    expected_keys_by_req: dict[str, set[tuple[str, int, str]]] = {r.id: set() for r in register.automatic}
    for claim in claims:
        key = (claim.file_path, claim.line, claim.fn_name)
        for rid in claim.requirement_ids:
            if rid in expected_keys_by_req:
                expected_keys_by_req[rid].add(key)
    for rid, exp_keys in expected_keys_by_req.items():
        if grade_claim_keys.get(rid, set()) != exp_keys:
            raise EngineGradeCIError(code, "mapping.grades omits or adds claiming tests relative to mapping.claims")

    sorted_grades = tuple(sorted(grades, key=lambda g: g.requirement_id))
    result = MappingResult(
        schema_version=MAPPER_SCHEMA_VERSION,
        register_version=register.register_version,
        register_sha256=register.sha256,
        grades=sorted_grades,
        by_id=MappingProxyType(by_id),
        claims=tuple(sorted(claims, key=lambda c: (c.file_path, c.line, c.fn_name))),
        unrelated_executed_tests=_require_str_tuple(obj["unrelated_executed_tests"], code=code, label="mapping.unrelated_executed_tests"),
    )
    if (
        not isinstance(obj["counts"], dict)
        or not all(isinstance(k, str) and _is_int(v) for k, v in obj["counts"].items())
        or obj["counts"] != result.counts()
        or _require_str_tuple(obj["passed_automatic_ids"], code=code, label="mapping.passed_automatic_ids")
        != result.passed_automatic_ids()
    ):
        raise EngineGradeCIError(code, "mapping counts or passed_automatic_ids mismatch")
    return result


def _validate_safe_output_path(path: str | Path, *, label: str) -> Path:
    try:
        raw = _validate_raw_path(path, label=label)
    except RegisterError as exc:
        raise EngineGradeCIError("invalid_input", str(exc)) from exc
    full = raw if raw.is_absolute() else (Path(os.getcwd()) / raw)
    for seg in (*full.parts, *Path(os.path.realpath(full)).parts):
        if seg.lower() in PROTECTED_PATH_SEGMENTS:
            raise EngineGradeCIError("invalid_input", f"{label} points to a protected path")
    return full


def _render_report_summary(
    *,
    report: GradeReport,
    status: str,
    reason: str | None,
    candidate_tree: str,
    artifact_sha256: str,
    nextest_exit_code: int,
    run_id: str,
    run_attempt: int,
) -> tuple[dict[str, Any], list[str], str]:
    c = report.counts
    g = report.gate
    safe_reg_ver = _safe_version(report.register_version)
    regressed = _validate_safe_req_ids(g.regressed_ids)
    failed = _validate_safe_req_ids(g.failed_ids)
    weak = _validate_safe_req_ids(g.weak_assertion_ids)
    skipped = _validate_safe_req_ids(g.skipped_ids)
    blocking = _validate_safe_req_ids(g.blocking_ids)
    no_test = _validate_safe_req_ids(g.no_test_ids)
    unsigned = _validate_safe_req_ids(g.unsigned_human_signoff_ids)

    counts_dict = {k: int(c[k]) for k in sorted(c)}
    summary: dict[str, Any] = {
        "artifact_sha256": artifact_sha256,
        "baseline_sha256": report.baseline.sha256,
        "blocking_ids": list(blocking),
        "candidate_tree": candidate_tree,
        "counts": counts_dict,
        "failed_ids": list(failed),
        "mode": report.mode,
        "nextest_exit_code": nextest_exit_code,
        "no_test_ids": list(no_test),
        "reason": reason,
        "register_sha256": report.register_sha256,
        "register_version": safe_reg_ver,
        "regressed_ids": list(regressed),
        "run_attempt": run_attempt,
        "run_id": run_id,
        "schema": SUMMARY_SCHEMA,
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "skipped_ids": list(skipped),
        "status": status,
        "unsigned_human_signoff_ids": list(unsigned),
        "weak_assertion_ids": list(weak),
    }

    reason_part = f" reason={reason}" if reason else ""
    log_lines = [
        (
            f"engine-grade-verdict: status={status}{reason_part} mode={report.mode} tree={candidate_tree} "
            f"register={safe_reg_ver} register_sha256={report.register_sha256[:12]} "
            f"baseline_sha256={report.baseline.sha256[:12]} artifact_sha256={artifact_sha256[:12]} "
            f"nextest_rc={nextest_exit_code}"
        ),
        (
            f"engine-grade-verdict: counts passed={counts_dict['passed']} failed={counts_dict['failed']} "
            f"weak_assertion={counts_dict['weak_assertion']} skipped={counts_dict['skipped']} "
            f"no_test={counts_dict['no_test']} human_signoff={counts_dict['human_signoff']} "
            f"human_signoff_signed={counts_dict['human_signoff_signed']} "
            f"human_signoff_unsigned={counts_dict['human_signoff_unsigned']} "
            f"deferred={counts_dict['deferred']} regressed={counts_dict['regressed']} "
            f"baseline_passed={counts_dict['baseline_passed']} total={counts_dict['total']}"
        ),
    ]
    id_rows: list[tuple[str, str, tuple[str, ...]]] = [
        ("regressed", "Regressed", regressed),
        ("failed", "Failed", failed),
        ("weak_assertion", "Weak assertion", weak),
        ("skipped", "Skipped", skipped),
    ]
    if report.mode == "strict":
        id_rows.extend([("no_test", "No test (strict)", no_test), ("unsigned_human_signoff", "Unsigned sign-off (strict)", unsigned)])
    id_rows.append(("blocking", "Blocking", blocking))
    for log_key, _, ids in id_rows:
        if ids:
            log_lines.append(f"engine-grade-verdict: {log_key}={','.join(ids)}")

    md_lines = [
        f"## Engine Grade Summary: {status}",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | `{status}` |",
        f"| Mode | `{report.mode}` |",
        f"| Candidate Tree | `{candidate_tree}` |",
        f"| Register | `{safe_reg_ver}` (`{report.register_sha256[:12]}`) |",
        f"| Baseline SHA-256 | `{report.baseline.sha256[:12]}` |",
        f"| Artifact SHA-256 | `{artifact_sha256[:12]}` |",
        f"| Nextest Exit Code | `{nextest_exit_code}` |",
    ]
    if reason:
        md_lines.append(f"| Reason | `{reason}` |")
    md_lines.extend([
        "",
        "| Passed | Failed | Weak Assertion | Skipped | No Test | Regressed | Human Sign-off | Deferred | Total |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        (
            f"| {counts_dict['passed']} | {counts_dict['failed']} | {counts_dict['weak_assertion']} | "
            f"{counts_dict['skipped']} | {counts_dict['no_test']} | {counts_dict['regressed']} | "
            f"{counts_dict['human_signoff_signed']}/{counts_dict['human_signoff']} | "
            f"{counts_dict['deferred']} | {counts_dict['total']} |"
        ),
    ])
    bullets = [f"- **{label}:** {', '.join(f'`{rid}`' for rid in ids)}" for _, label, ids in id_rows if ids]
    if bullets:
        md_lines.extend(["", *bullets])
    markdown = "\n".join(md_lines) + "\n"
    return summary, log_lines, markdown


def verify_engine_grade(
    *,
    artifact_file: str | Path,
    expected_artifact_sha256: str,
    expected_tree: str,
    expected_head_sha: str,
    expected_run_id: str,
    expected_run_attempt: int | str = 1,
    artifact_root: str | Path | None = None,
    worker_candidate_tree: str | None = None,
    require_source: str | None = None,
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    lock_path: str | Path | None = None,
    register_root: str | Path | None = None,
    baseline_path: str | Path = DEFAULT_BASELINE_PATH,
    baseline_root: str | Path | None = None,
    mode: str | None = None,
    public_output: str | Path | None = None,
    summary_file: str | Path | None = None,
    extra_private_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Verify artifact digest, provenance, register/baseline integrity, and Stage 5 ratchet."""
    exp_sha = validate_sha256(expected_artifact_sha256, label="expected-artifact-sha256")
    exp_tree = validate_hex40(expected_tree, label="expected-tree")
    exp_head = validate_hex40(expected_head_sha, label="head-sha")
    exp_run_id = validate_run_id(expected_run_id)
    exp_attempt = validate_run_attempt(expected_run_attempt)
    if worker_candidate_tree is not None:
        w_tree = validate_hex40(worker_candidate_tree, label="worker-candidate-tree")
        if not hmac.compare_digest(w_tree, exp_tree):
            raise EngineGradeCIError("provenance_mismatch", "worker candidate-tree disagrees with outer-gate candidate-tree")
    if mode is not None and (not isinstance(mode, str) or mode not in VALID_MODES):
        raise EngineGradeCIError("invalid_input", "invalid evaluation mode")
    if require_source is not None and require_source not in ALLOWED_EXECUTION_SOURCES:
        raise EngineGradeCIError("invalid_input", "invalid require-source value")

    pub_path = _validate_safe_output_path(public_output, label="public-output") if public_output is not None else None
    sum_path = _validate_safe_output_path(summary_file, label="summary-file") if summary_file is not None else None

    root_checked = _scan_artifact_root_no_symlinks(artifact_root) if artifact_root is not None else None
    try:
        raw_bytes = _read_regular_file_no_symlinks(
            artifact_file, root_dir=root_checked, label="engine-grade artifact", max_bytes=MAX_ARTIFACT_BYTES
        )
    except RegisterError as exc:
        raise EngineGradeCIError("missing_or_invalid_artifact", str(exc)) from exc

    actual_sha = compute_sha256(raw_bytes)
    if not hmac.compare_digest(actual_sha, exp_sha):
        raise EngineGradeCIError("artifact_digest_mismatch", "artifact SHA-256 does not match expected digest")

    raw_obj = _load_json_strict(raw_bytes)
    top = _require_dict(raw_obj, code="missing_or_invalid_artifact", label="artifact", required=_TOP_KEYS)
    if top["artifact_schema"] != ARTIFACT_SCHEMA or not _is_int(top["schema_version"]) or top["schema_version"] != ARTIFACT_SCHEMA_VERSION:
        raise EngineGradeCIError("missing_or_invalid_artifact", "unsupported artifact schema or version")

    binding = top["binding_sha256"]
    payload_no_binding = {k: v for k, v in top.items() if k != "binding_sha256"}
    expected_binding = compute_artifact_binding(payload_no_binding)
    if not isinstance(binding, str) or not hmac.compare_digest(binding, expected_binding):
        raise EngineGradeCIError("report_integrity_mismatch", "artifact binding_sha256 mismatch")

    prov = _require_dict(top["provenance"], code="provenance_mismatch", label="provenance", required=_PROV_KEYS)
    art_tree = _require_str(prov["candidate_tree"], code="provenance_mismatch", label="provenance.candidate_tree")
    art_head = _require_str(prov["head_sha"], code="provenance_mismatch", label="provenance.head_sha")
    art_run_id = _require_str(prov["run_id"], code="provenance_mismatch", label="provenance.run_id")
    art_attempt = prov["run_attempt"]
    if (
        not HEX40_RE.fullmatch(art_tree)
        or not hmac.compare_digest(art_tree, exp_tree)
        or not HEX40_RE.fullmatch(art_head)
        or not hmac.compare_digest(art_head, exp_head)
        or art_run_id != exp_run_id
        or not _is_int(art_attempt)
        or art_attempt != exp_attempt
    ):
        raise EngineGradeCIError("provenance_mismatch", "artifact provenance does not match authoritative workflow values")

    exec_obj = _require_dict(top["execution"], code="report_integrity_mismatch", label="execution", required=_EXEC_KEYS)
    source = _require_str(exec_obj["source"], code="report_integrity_mismatch", label="execution.source")
    nextest_rc = exec_obj["nextest_exit_code"]
    if source not in ALLOWED_EXECUTION_SOURCES or not _is_int(nextest_rc) or nextest_rc not in ALLOWED_NEXTEST_EXIT_CODES:
        raise EngineGradeCIError("report_integrity_mismatch", "invalid execution metadata")
    if require_source is not None and source != require_source:
        raise EngineGradeCIError("provenance_mismatch", "artifact execution source is not permitted")

    try:
        register = load_register(register_path, lock_path=lock_path, root_dir=register_root)
    except RegisterError as exc:
        raise EngineGradeCIError("register_integrity_error", str(exc)) from exc

    art_reg = _require_dict(top["register"], code="register_integrity_error", label="register", required=_REG_KEYS)
    art_reg_sha = art_reg["sha256"]
    if (
        not _is_int(art_reg["schema_version"])
        or art_reg["schema_version"] != register.schema_version
        or art_reg["register_version"] != register.register_version
        or not isinstance(art_reg_sha, str)
        or not hmac.compare_digest(art_reg_sha, register.sha256)
    ):
        raise EngineGradeCIError("register_integrity_error", "artifact register digest or version does not match judge register")

    try:
        baseline = load_baseline(baseline_path, root_dir=baseline_root)
        validate_baseline_against_register(baseline, register)
    except ReportError as exc:
        raise EngineGradeCIError("baseline_integrity_error", str(exc)) from exc

    mapping = _parse_mapping(top["mapping"], register)
    try:
        recomputed = evaluate_report(register, mapping, baseline, mode=mode)
    except ReportError as exc:
        raise EngineGradeCIError("report_integrity_mismatch", str(exc)) from exc

    if not isinstance(top["report"], dict):
        raise EngineGradeCIError("report_integrity_mismatch", "artifact report must be an object")
    got_report_json = json.dumps(top["report"], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    exp_report_json = json.dumps(recomputed.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if got_report_json != exp_report_json:
        raise EngineGradeCIError("report_integrity_mismatch", "artifact report does not match recomputed grade")

    overall_passed = bool(recomputed.gate.passed) and nextest_rc == 0
    status = "PASS" if overall_passed else "FAIL"
    reason = None if overall_passed else ("grade_gate_failed" if not recomputed.gate.passed else "nextest_run_failed")

    summary, log_lines, markdown = _render_report_summary(
        report=recomputed,
        status=status,
        reason=reason,
        candidate_tree=exp_tree,
        artifact_sha256=actual_sha,
        nextest_exit_code=nextest_rc,
        run_id=exp_run_id,
        run_attempt=exp_attempt,
    )
    summary_json = json.dumps(summary, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    for blob in (register.register_version, summary_json, "\n".join(log_lines), markdown):
        assert_no_private_leak(blob, extra_markers=extra_private_markers)

    if pub_path is not None:
        try:
            _write_regular_file_no_symlinks(pub_path, summary_json.encode("utf-8"), label="public-output")
        except ReportError as exc:
            raise EngineGradeCIError("io_error", str(exc)) from exc
    if sum_path is not None:
        append_regular_file_no_symlinks(sum_path, markdown.encode("utf-8"), label="summary-file")

    return {
        "log_lines": log_lines,
        "markdown": markdown,
        "passed": overall_passed,
        "reason": reason,
        "status": status,
        "summary": summary,
    }


def _write_fail_closed_summary(
    *,
    code: str,
    raw_tree: str,
    raw_run_id: str,
    raw_run_attempt: str,
    public_output: str,
    summary_file: str,
) -> tuple[str, str]:
    safe_tree = raw_tree if HEX40_RE.fullmatch(raw_tree) else "none"
    safe_run = raw_run_id if RUN_ID_RE.fullmatch(raw_run_id) else "none"
    safe_attempt = int(raw_run_attempt) if re.fullmatch(r"[1-9][0-9]{0,9}", raw_run_attempt) else None
    payload: dict[str, Any] = {
        "candidate_tree": None if safe_tree == "none" else safe_tree,
        "reason": code,
        "run_attempt": safe_attempt,
        "run_id": None if safe_run == "none" else safe_run,
        "schema": SUMMARY_SCHEMA,
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "status": "FAIL",
    }
    md = (
        "## Engine Grade Summary: FAIL\n\n"
        "| Field | Value |\n"
        "| --- | --- |\n"
        "| Status | `FAIL` |\n"
        f"| Reason | `{code}` |\n"
        f"| Candidate Tree | `{safe_tree}` |\n"
    )
    if public_output:
        try:
            pub = _validate_safe_output_path(public_output, label="public-output")
            _write_regular_file_no_symlinks(
                pub, (json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8"), label="public-output"
            )
        except (EngineGradeCIError, ReportError):
            pass
    if summary_file:
        try:
            sp = _validate_safe_output_path(summary_file, label="summary-file")
            append_regular_file_no_symlinks(sp, md.encode("utf-8"), label="summary-file")
        except EngineGradeCIError:
            pass
    return safe_tree, safe_run


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify tree-hash-bound whole-engine grade artifact.")
    parser.add_argument("--artifact-file", required=True, help="Path to downloaded engine-grade-artifact.json.")
    parser.add_argument("--artifact-root", default="", help="Optional download root directory for symlink/traversal checks.")
    parser.add_argument("--expected-artifact-sha256", required=True, help="64-hex SHA-256 digest from worker job output.")
    parser.add_argument("--expected-tree", required=True, help="40-hex candidate git tree hash from outer-gate.")
    parser.add_argument("--worker-candidate-tree", default=None, help="Optional 40-hex candidate tree hash from worker output.")
    parser.add_argument("--head-sha", required=True, help="40-hex authoritative commit SHA (github.sha).")
    parser.add_argument("--run-id", required=True, help="Authoritative GitHub Actions run ID.")
    parser.add_argument("--run-attempt", default="1", help="Authoritative GitHub Actions run attempt.")
    parser.add_argument("--require-source", default="", help="Optional required execution source (e.g. cargo-nextest).")
    parser.add_argument("--register", default=str(DEFAULT_REGISTER_PATH), help="Path to judge-owned requirements.json.")
    parser.add_argument("--lock", default=None, help="Path to requirements.sha256 lockfile.")
    parser.add_argument("--register-root", default=None, help="Optional root boundary for register symlink checks.")
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE_PATH), help="Path to judge-owned baseline.json.")
    parser.add_argument("--baseline-root", default=None, help="Optional root boundary for baseline symlink checks.")
    parser.add_argument("--mode", choices=sorted(VALID_MODES), default=None, help="Optional gate mode override.")
    parser.add_argument("--public-output", default="", help="Optional path to write isolated public summary JSON.")
    parser.add_argument("--summary-file", default="", help="Optional path to append concise Markdown Step Summary.")
    parser.add_argument("--private-marker", action="append", default=[], help="Additional private marker to block.")
    args = parser.parse_args(argv)

    summary_target = args.summary_file or os.environ.get("GITHUB_STEP_SUMMARY", "")
    try:
        res = verify_engine_grade(
            artifact_file=args.artifact_file,
            artifact_root=args.artifact_root or None,
            expected_artifact_sha256=args.expected_artifact_sha256,
            expected_tree=args.expected_tree,
            worker_candidate_tree=args.worker_candidate_tree,
            expected_head_sha=args.head_sha,
            expected_run_id=args.run_id,
            expected_run_attempt=args.run_attempt,
            require_source=args.require_source or None,
            register_path=args.register,
            lock_path=args.lock,
            register_root=args.register_root,
            baseline_path=args.baseline,
            baseline_root=args.baseline_root,
            mode=args.mode,
            public_output=args.public_output or None,
            summary_file=summary_target or None,
            extra_private_markers=args.private_marker,
        )
    except EngineGradeCIError as exc:
        if exc.code == "redaction_blocked":
            print("engine-grade-verdict: status=FAIL reason=redaction_blocked")
            return 3
        safe_tree, safe_run = _write_fail_closed_summary(
            code=exc.code,
            raw_tree=args.expected_tree,
            raw_run_id=args.run_id,
            raw_run_attempt=args.run_attempt,
            public_output=args.public_output,
            summary_file=summary_target,
        )
        print(f"engine-grade-verdict: status=FAIL reason={exc.code} tree={safe_tree} run={safe_run}")
        return 2
    except OSError:
        safe_tree, safe_run = _write_fail_closed_summary(
            code="io_error",
            raw_tree=args.expected_tree,
            raw_run_id=args.run_id,
            raw_run_attempt=args.run_attempt,
            public_output=args.public_output,
            summary_file=summary_target,
        )
        print(f"engine-grade-verdict: status=FAIL reason=io_error tree={safe_tree} run={safe_run}")
        return 2

    for line in res["log_lines"]:
        print(line)
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
