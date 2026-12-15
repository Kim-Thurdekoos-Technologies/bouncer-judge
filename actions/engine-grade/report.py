#!/usr/bin/env python3
"""Slice #57: Deterministic whole-engine grade reports with Stage 5 ratchet baseline.

Evaluates a mapped candidate Rust repository (`mapper.py`) against a verified judge-owned
frozen requirements register (`register.py`) and ratchet baseline (`policy/baseline.json`).
Produces byte-identical canonical text and JSON reports (no timestamps, host paths, or
non-deterministic ordering) separating `passed`, `failed`, `skipped`, `no_test`,
`human_signoff` (naming the required reviewer when unsigned), and `deferred` rows.

Exit codes (CLI):
  0  Grade gate passed.
  1  Grade gate failed (report emitted).
  2  Fail-closed input, integrity, symlink, schema, or usage error.
"""

from __future__ import annotations

import argparse
import errno
import hmac
import json
import os
import secrets
import stat
import sys
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

try:
    from .mapper import (
        DEFAULT_SCAN_DIRS,
        ClaimExecution,
        MapperError,
        MappingResult,
        RequirementGrade,
        map_candidate_checkout,
    )
    from .register import (
        DEFAULT_POLICY_DIR,
        DEFAULT_REGISTER_PATH,
        REQ_ID_RE,
        SHA256_BARE_RE,
        RegisterError,
        Requirement,
        RequirementsRegister,
        _read_regular_file_no_symlinks,
        _validate_raw_path,
        _validate_str,
        compute_sha256,
        load_register,
    )
except ImportError:
    from mapper import (  # type: ignore[no-redef]
        DEFAULT_SCAN_DIRS,
        ClaimExecution,
        MapperError,
        MappingResult,
        RequirementGrade,
        map_candidate_checkout,
    )
    from register import (  # type: ignore[no-redef]
        DEFAULT_POLICY_DIR,
        DEFAULT_REGISTER_PATH,
        REQ_ID_RE,
        SHA256_BARE_RE,
        RegisterError,
        Requirement,
        RequirementsRegister,
        _read_regular_file_no_symlinks,
        _validate_raw_path,
        _validate_str,
        compute_sha256,
        load_register,
    )

SCHEMA_VERSION = 1
DEFAULT_BASELINE_PATH = DEFAULT_POLICY_DIR / "baseline.json"
MAX_BASELINE_BYTES = 4 * 1024 * 1024

VALID_MODES = frozenset({"ratchet", "strict"})
ROW_BUCKETS = ("passed", "failed", "skipped", "no_test", "human_signoff", "deferred")
AUTO_STATUSES = frozenset({"passed", "failed", "skipped", "no_test"})
CLAIM_STATUSES = frozenset({"passed", "failed", "aborted", "weak_assertion", "ignored", "skipped", "deselected"})

REQUIRED_BASELINE_KEYS = frozenset({"schema_version", "passed"})
OPTIONAL_BASELINE_KEYS = frozenset(
    {"milestone", "mode", "register_version", "register_sha256", "human_signoffs", "description"}
)
ALLOWED_BASELINE_KEYS = REQUIRED_BASELINE_KEYS | OPTIONAL_BASELINE_KEYS
REQUIRED_SIGNOFF_KEYS = frozenset({"reviewer", "evidence"})
ALLOWED_SIGNOFF_KEYS = frozenset({"reviewer", "evidence", "notes"})
_UNSAFE_TEXT_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class ReportError(ValueError):
    """Raised fail-closed when baseline, mapping consistency, mode, or I/O is invalid."""


@dataclass(frozen=True)
class HumanSignoff:
    requirement_id: str
    reviewer: str
    evidence: str
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"evidence": self.evidence, "reviewer": self.reviewer}
        if self.notes is not None:
            out["notes"] = self.notes
        return out


@dataclass(frozen=True)
class RatchetBaseline:
    schema_version: int
    mode: str
    sha256: str
    passed: tuple[str, ...]
    human_signoffs: Mapping[str, HumanSignoff]
    milestone: str | None = None
    register_version: str | None = None
    register_sha256: str | None = None
    description: str | None = None

    def to_summary_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "human_signoff_ids": sorted(self.human_signoffs.keys()),
            "mode": self.mode,
            "passed": sorted(set(self.passed)),
            "schema_version": self.schema_version,
            "sha256": self.sha256,
        }
        for key in ("milestone", "register_version", "register_sha256"):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        return out


@dataclass(frozen=True)
class ReportRow:
    requirement_id: str
    title: str
    kind: str
    milestone: str
    status: str
    credited: bool
    in_baseline: bool
    regressed: bool
    weak_assertion: bool
    claiming_tests: tuple[ClaimExecution, ...]
    reviewer: str | None = None
    signed: bool | None = None
    signoff: HumanSignoff | None = None
    ignored_automated_claims: tuple[str, ...] = ()
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "claiming_tests": [ct.to_dict() for ct in self.claiming_tests],
            "credited": self.credited,
            "in_baseline": self.in_baseline,
            "kind": self.kind,
            "milestone": self.milestone,
            "regressed": self.regressed,
            "requirement_id": self.requirement_id,
            "status": self.status,
            "title": self.title,
            "weak_assertion": self.weak_assertion,
        }
        if self.kind == "human_signoff":
            out["reviewer"] = self.reviewer
            out["signed"] = bool(self.signed)
            out["signoff"] = self.signoff.to_dict() if self.signoff is not None else None
        elif self.reviewer is not None:
            out["reviewer"] = self.reviewer
        if self.ignored_automated_claims:
            out["ignored_automated_claims"] = list(self.ignored_automated_claims)
        if self.notes is not None:
            out["notes"] = self.notes
        return out


@dataclass(frozen=True)
class GateEvaluation:
    mode: str
    passed: bool
    passed_ids: tuple[str, ...]
    new_passed_ids: tuple[str, ...]
    failed_ids: tuple[str, ...]
    weak_assertion_ids: tuple[str, ...]
    skipped_ids: tuple[str, ...]
    no_test_ids: tuple[str, ...]
    regressed_ids: tuple[str, ...]
    unsigned_human_signoff_ids: tuple[str, ...]
    blocking_ids: tuple[str, ...]
    blocking_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocking_ids": list(self.blocking_ids),
            "blocking_reasons": list(self.blocking_reasons),
            "failed_ids": list(self.failed_ids),
            "mode": self.mode,
            "new_passed_ids": list(self.new_passed_ids),
            "no_test_ids": list(self.no_test_ids),
            "passed": self.passed,
            "passed_ids": list(self.passed_ids),
            "regressed_ids": list(self.regressed_ids),
            "skipped_ids": list(self.skipped_ids),
            "unsigned_human_signoff_ids": list(self.unsigned_human_signoff_ids),
            "weak_assertion_ids": list(self.weak_assertion_ids),
        }


@dataclass(frozen=True)
class GradeReport:
    schema_version: int
    mode: str
    verdict: str
    register_schema_version: int
    register_version: str
    register_sha256: str
    baseline: RatchetBaseline
    rows: Mapping[str, tuple[ReportRow, ...]]
    counts: Mapping[str, int]
    gate: GateEvaluation
    unrelated_executed_tests: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": self.baseline.to_summary_dict(),
            "counts": dict(self.counts),
            "gate": self.gate.to_dict(),
            "mode": self.mode,
            "register": {
                "register_version": self.register_version,
                "schema_version": self.register_schema_version,
                "sha256": self.register_sha256,
            },
            "rows": {bucket: [row.to_dict() for row in self.rows[bucket]] for bucket in ROW_BUCKETS},
            "schema_version": self.schema_version,
            "unrelated_executed_tests": list(self.unrelated_executed_tests),
            "verdict": self.verdict,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2, ensure_ascii=True) + "\n"

    def to_text(self) -> str:
        return render_text_report(self)


def _sanitize_text(value: str) -> str:
    """Escape control, newline, bidi/format, and surrogate characters deterministically."""
    parts: list[str] = []
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_TEXT_CATEGORIES:
            code = ord(ch)
            parts.append(f"\\x{code:02x}" if code < 0x100 else (f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"))
        else:
            parts.append(ch)
    return "".join(parts)


def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ReportError(f"duplicate JSON key in baseline: {key!r}")
        obj[key] = value
    return obj


def _reject_json_const(token: str) -> Any:
    raise ReportError(f"non-standard JSON constant not allowed in baseline: {token!r}")


def _validate_policy_str(value: Any, *, field_name: str, context: str) -> str:
    try:
        checked = _validate_str(value, field_name=field_name, context=context)
    except RegisterError as exc:
        raise ReportError(str(exc)) from exc
    if any(unicodedata.category(ch) == "Cf" for ch in checked):
        raise ReportError(f"{context}: field {field_name!r} must not contain invisible/format characters")
    return checked


def _validate_req_id(value: Any, *, field_name: str, context: str) -> str:
    req_id = _validate_policy_str(value, field_name=field_name, context=context)
    if not REQ_ID_RE.fullmatch(req_id) or ".." in req_id:
        raise ReportError(f"{context}: invalid requirement id {req_id!r}")
    return req_id


def parse_baseline_bytes(raw_bytes: bytes) -> RatchetBaseline:
    """Parse and strictly validate raw UTF-8 engine-grade baseline JSON bytes."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ReportError("baseline input must be bytes")
    data_bytes = bytes(raw_bytes)
    digest = compute_sha256(data_bytes)
    try:
        raw = json.loads(
            data_bytes.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_dup_keys,
            parse_constant=_reject_json_const,
        )
    except ReportError:
        raise
    except UnicodeDecodeError as exc:
        raise ReportError(f"baseline is not valid UTF-8: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ReportError(f"baseline contains invalid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ReportError("baseline top-level JSON value must be an object")
    if extra := sorted(set(raw) - ALLOWED_BASELINE_KEYS):
        raise ReportError(f"baseline has unknown top-level field(s): {', '.join(extra)}")
    if missing := sorted(REQUIRED_BASELINE_KEYS - set(raw)):
        raise ReportError(f"baseline is missing required field(s): {', '.join(missing)}")

    schema_version = raw["schema_version"]
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != SCHEMA_VERSION:
        raise ReportError(f"baseline schema_version must be integer {SCHEMA_VERSION}, got {schema_version!r}")

    mode = "ratchet"
    if "mode" in raw:
        raw_mode = raw["mode"]
        if not isinstance(raw_mode, str) or raw_mode not in VALID_MODES:
            raise ReportError(f"baseline mode must be one of {', '.join(sorted(VALID_MODES))}, got {raw_mode!r}")
        mode = raw_mode

    milestone = _validate_policy_str(raw["milestone"], field_name="milestone", context="baseline") if "milestone" in raw else None
    register_version = (
        _validate_policy_str(raw["register_version"], field_name="register_version", context="baseline")
        if "register_version" in raw
        else None
    )
    register_sha256: str | None = None
    if "register_sha256" in raw:
        raw_sha = raw["register_sha256"]
        if not isinstance(raw_sha, str) or not SHA256_BARE_RE.fullmatch(raw_sha):
            raise ReportError(f"baseline register_sha256 must be a 64-char lowercase hex SHA-256, got {raw_sha!r}")
        register_sha256 = raw_sha
    description = (
        _validate_policy_str(raw["description"], field_name="description", context="baseline")
        if "description" in raw
        else None
    )

    raw_passed = raw["passed"]
    if not isinstance(raw_passed, list):
        raise ReportError("baseline 'passed' must be a list of requirement IDs")
    seen_passed: set[str] = set()
    for idx, item in enumerate(raw_passed):
        req_id = _validate_req_id(item, field_name=f"passed[{idx}]", context="baseline")
        if req_id in seen_passed:
            raise ReportError(f"duplicate requirement id in baseline 'passed': {req_id!r}")
        seen_passed.add(req_id)

    signoffs: dict[str, HumanSignoff] = {}
    if "human_signoffs" in raw:
        raw_signoffs = raw["human_signoffs"]
        if not isinstance(raw_signoffs, dict):
            raise ReportError("baseline 'human_signoffs' must be a JSON object")
        for raw_key, entry in sorted(raw_signoffs.items()):
            req_id = _validate_req_id(raw_key, field_name="human_signoffs key", context="baseline")
            ctx = f"baseline human_signoffs[{req_id!r}]"
            if not isinstance(entry, dict):
                raise ReportError(f"{ctx}: entry must be a JSON object")
            if extra_s := sorted(set(entry) - ALLOWED_SIGNOFF_KEYS):
                raise ReportError(f"{ctx}: unknown field(s): {', '.join(extra_s)}")
            if missing_s := sorted(REQUIRED_SIGNOFF_KEYS - set(entry)):
                raise ReportError(f"{ctx}: missing required field(s): {', '.join(missing_s)}")
            signoffs[req_id] = HumanSignoff(
                requirement_id=req_id,
                reviewer=_validate_policy_str(entry["reviewer"], field_name="reviewer", context=ctx),
                evidence=_validate_policy_str(entry["evidence"], field_name="evidence", context=ctx),
                notes=_validate_policy_str(entry["notes"], field_name="notes", context=ctx) if "notes" in entry else None,
            )

    return RatchetBaseline(
        schema_version=schema_version,
        mode=mode,
        sha256=digest,
        passed=tuple(sorted(seen_passed)),
        human_signoffs=MappingProxyType(signoffs),
        milestone=milestone,
        register_version=register_version,
        register_sha256=register_sha256,
        description=description,
    )


def load_baseline(baseline_path: str | Path = DEFAULT_BASELINE_PATH, *, root_dir: str | Path | None = None) -> RatchetBaseline:
    """Load, symlink-check, and strictly validate a judge-owned baseline JSON file."""
    try:
        raw_bytes = _read_regular_file_no_symlinks(
            baseline_path, root_dir=root_dir, label="engine-grade baseline", max_bytes=MAX_BASELINE_BYTES
        )
    except RegisterError as exc:
        raise ReportError(str(exc)) from exc
    return parse_baseline_bytes(raw_bytes)


def validate_baseline_against_register(baseline: RatchetBaseline, register: RequirementsRegister) -> None:
    """Verify fail-closed that a baseline matches the loaded requirements register."""
    if (
        isinstance(baseline.schema_version, bool)
        or not isinstance(baseline.schema_version, int)
        or baseline.schema_version != SCHEMA_VERSION
    ):
        raise ReportError(f"unsupported baseline schema_version: {baseline.schema_version!r}")
    if baseline.mode not in VALID_MODES:
        raise ReportError(f"unsupported baseline mode: {baseline.mode!r}")
    if len(set(baseline.passed)) != len(baseline.passed):
        raise ReportError("duplicate requirement id in baseline 'passed'")
    if baseline.register_sha256 is not None:
        if not isinstance(baseline.register_sha256, str) or not SHA256_BARE_RE.fullmatch(baseline.register_sha256):
            raise ReportError(f"invalid baseline register_sha256: {baseline.register_sha256!r}")
        if not hmac.compare_digest(baseline.register_sha256, register.sha256):
            raise ReportError(
                f"baseline register_sha256 mismatch: baseline expects {baseline.register_sha256}, "
                f"register is {register.sha256} (pass matching --baseline for a custom register)"
            )
    if baseline.register_version is not None and baseline.register_version != register.register_version:
        raise ReportError(
            f"baseline register_version mismatch: baseline expects {baseline.register_version!r}, "
            f"register is {register.register_version!r}"
        )
    for req_id in baseline.passed:
        req = register.by_id.get(req_id)
        if req is None:
            raise ReportError(f"unknown requirement id in baseline 'passed': {req_id!r}")
        if req.kind != "automatic":
            raise ReportError(
                f"non-automatic requirement {req_id!r} (kind={req.kind!r}) cannot appear in baseline 'passed'"
            )
    for req_id, signoff in sorted(baseline.human_signoffs.items()):
        req = register.by_id.get(req_id)
        if req is None:
            raise ReportError(f"unknown requirement id in baseline 'human_signoffs': {req_id!r}")
        if req.kind != "human_signoff":
            raise ReportError(
                f"requirement {req_id!r} (kind={req.kind!r}) cannot appear in baseline 'human_signoffs'"
            )
        if req.reviewer is None:
            raise ReportError(
                f"cannot accept human sign-off for {req_id!r}: register specifies no required reviewer"
            )
        if signoff.reviewer != req.reviewer:
            raise ReportError(
                f"human sign-off reviewer mismatch for {req_id!r}: expected {req.reviewer!r}, got {signoff.reviewer!r}"
            )


def _claim_is_weak(ct: ClaimExecution) -> bool:
    chk = ct.claim.assertion_check
    return ct.status == "weak_assertion" or chk is None or chk.passed is not True


def _validate_grade_row(req: Requirement, grade: RequirementGrade) -> tuple[tuple[ClaimExecution, ...], bool]:
    """Cross-check a single RequirementGrade against its register entry (fail-closed)."""
    if (
        grade.requirement_id != req.id
        or grade.kind != req.kind
        or grade.title != req.title
        or grade.milestone != req.milestone
        or grade.reviewer != req.reviewer
    ):
        raise ReportError(f"mapping grade metadata mismatch for requirement {req.id!r}")
    if not isinstance(grade.credited, bool):
        raise ReportError(f"mapping grade for {req.id!r} has non-boolean 'credited'")

    if req.kind in ("human_signoff", "deferred"):
        if grade.status != req.kind or grade.credited or grade.claiming_tests:
            raise ReportError(f"non-automatic requirement {req.id!r} has invalid mapping grade status={grade.status!r}")
        return (), False

    if grade.status not in AUTO_STATUSES:
        raise ReportError(f"automatic requirement {req.id!r} has unsupported status {grade.status!r}")
    if grade.credited != (grade.status == "passed"):
        raise ReportError(f"automatic requirement {req.id!r} has inconsistent status={grade.status!r} and credited={grade.credited!r}")

    sorted_tests = tuple(sorted(grade.claiming_tests, key=lambda ct: (ct.claim.file_path, ct.claim.line, ct.claim.fn_name)))
    for ct in sorted_tests:
        if ct.status not in CLAIM_STATUSES:
            raise ReportError(f"requirement {req.id!r} has unsupported claiming test status {ct.status!r}")
        if not isinstance(ct.claim.requirement_ids, (tuple, list, set, frozenset)) or req.id not in ct.claim.requirement_ids:
            raise ReportError(f"requirement {req.id!r} includes claiming test {ct.claim.fn_name!r} that does not claim it")

    has_weak = any(_claim_is_weak(ct) for ct in sorted_tests)
    has_failed = any(ct.status in ("failed", "aborted", "weak_assertion") for ct in sorted_tests)
    has_skipped = any(ct.status in ("ignored", "skipped", "deselected") or ct.claim.ignored_in_source for ct in sorted_tests)

    if not sorted_tests:
        expected = "no_test"
    elif has_weak or has_failed:
        expected = "failed"
    elif has_skipped:
        expected = "skipped"
    elif all(ct.status == "passed" for ct in sorted_tests):
        expected = "passed"
    else:
        expected = "failed"

    if grade.status != expected:
        raise ReportError(f"automatic requirement {req.id!r} status {grade.status!r} does not match claiming tests (expected {expected!r})")
    return sorted_tests, has_weak


def evaluate_report(
    register: RequirementsRegister,
    mapping: MappingResult,
    baseline: RatchetBaseline,
    *,
    mode: str | None = None,
) -> GradeReport:
    """Evaluate a verified register, mapping result, and baseline into a deterministic GradeReport."""
    validate_baseline_against_register(baseline, register)
    effective_mode = baseline.mode if mode is None else mode
    if not isinstance(effective_mode, str) or effective_mode not in VALID_MODES:
        raise ReportError(f"invalid evaluation mode {effective_mode!r}; expected one of: {', '.join(sorted(VALID_MODES))}")

    if (
        isinstance(mapping.schema_version, bool)
        or not isinstance(mapping.schema_version, int)
        or mapping.schema_version != SCHEMA_VERSION
    ):
        raise ReportError(f"unsupported mapping schema_version: {mapping.schema_version!r}")
    if (
        not isinstance(mapping.register_sha256, str)
        or not SHA256_BARE_RE.fullmatch(mapping.register_sha256)
        or not hmac.compare_digest(mapping.register_sha256, register.sha256)
    ):
        raise ReportError("mapping register_sha256 does not match loaded register")
    if mapping.register_version != register.register_version:
        raise ReportError("mapping register_version does not match loaded register")

    if len(mapping.grades) != len(register.requirements) or len(mapping.by_id) != len(register.requirements):
        raise ReportError("mapping grades do not match the requirement set in the loaded register")
    seen_grade_ids: set[str] = set()
    for grade in mapping.grades:
        if grade.requirement_id in seen_grade_ids:
            raise ReportError(f"duplicate requirement id in mapping grades: {grade.requirement_id!r}")
        if mapping.by_id.get(grade.requirement_id) != grade:
            raise ReportError(f"mapping grades and by_id disagree for {grade.requirement_id!r}")
        seen_grade_ids.add(grade.requirement_id)
    if seen_grade_ids != set(register.by_id):
        raise ReportError("mapping requirement IDs do not match the loaded register")

    baseline_passed = set(baseline.passed)
    buckets: dict[str, list[ReportRow]] = {bucket: [] for bucket in ROW_BUCKETS}
    weak_ids: list[str] = []
    signed_human: list[str] = []
    unsigned_human: list[str] = []

    for req in register.requirements:
        grade = mapping.by_id[req.id]
        sorted_tests, has_weak = _validate_grade_row(req, grade)
        in_base = req.id in baseline_passed
        regressed = in_base and grade.status != "passed"
        if has_weak:
            weak_ids.append(req.id)

        signoff = baseline.human_signoffs.get(req.id) if req.kind == "human_signoff" else None
        signed = (signoff is not None) if req.kind == "human_signoff" else None
        if req.kind == "human_signoff":
            (signed_human if signed else unsigned_human).append(req.id)

        row = ReportRow(
            requirement_id=req.id,
            title=req.title,
            kind=req.kind,
            milestone=req.milestone,
            status=grade.status,
            credited=grade.credited,
            in_baseline=in_base,
            regressed=regressed,
            weak_assertion=has_weak,
            claiming_tests=sorted_tests,
            reviewer=req.reviewer,
            signed=signed,
            signoff=signoff,
            ignored_automated_claims=tuple(sorted(grade.ignored_automated_claims)),
            notes=req.notes if req.kind == "deferred" else None,
        )
        buckets[row.status].append(row)

    passed_ids = tuple(r.requirement_id for r in buckets["passed"])
    passed_set = set(passed_ids)
    new_passed_ids = tuple(rid for rid in passed_ids if rid not in baseline_passed)
    failed_ids = tuple(r.requirement_id for r in buckets["failed"])
    weak_assertion_ids = tuple(sorted(weak_ids))
    skipped_ids = tuple(r.requirement_id for r in buckets["skipped"])
    no_test_ids = tuple(r.requirement_id for r in buckets["no_test"])
    regressed_ids = tuple(sorted(rid for rid in baseline.passed if rid not in passed_set))
    unsigned_ids = tuple(sorted(unsigned_human))

    reasons: list[str] = []
    reasons.extend(f"failed: {rid}" for rid in failed_ids)
    reasons.extend(f"weak_assertion: {rid}" for rid in weak_assertion_ids)
    reasons.extend(f"skipped: {rid}" for rid in skipped_ids)
    reasons.extend(f"regressed: {rid}" for rid in regressed_ids)
    blocking_set = set(failed_ids) | set(weak_assertion_ids) | set(skipped_ids) | set(regressed_ids)
    if effective_mode == "strict":
        reasons.extend(f"no_test (strict): {rid}" for rid in no_test_ids)
        for rid in unsigned_ids:
            reviewer = register.by_id[rid].reviewer or "unassigned"
            reasons.append(f"unsigned human_signoff (strict): {rid} (required reviewer: {reviewer})")
        blocking_set.update(no_test_ids)
        blocking_set.update(unsigned_ids)

    blocking_ids = tuple(sorted(blocking_set))
    blocking_reasons = tuple(reasons)
    gate_passed = not blocking_ids and not blocking_reasons

    counts = {
        "active_total": len(register.active),
        "automatic_total": len(register.automatic),
        "baseline_passed": len(baseline.passed),
        "deferred": len(buckets["deferred"]),
        "failed": len(buckets["failed"]),
        "human_signoff": len(buckets["human_signoff"]),
        "human_signoff_signed": len(signed_human),
        "human_signoff_unsigned": len(unsigned_ids),
        "no_test": len(buckets["no_test"]),
        "passed": len(buckets["passed"]),
        "regressed": len(regressed_ids),
        "skipped": len(buckets["skipped"]),
        "total": len(register.requirements),
        "weak_assertion": len(weak_assertion_ids),
    }

    return GradeReport(
        schema_version=SCHEMA_VERSION,
        mode=effective_mode,
        verdict="PASS" if gate_passed else "FAIL",
        register_schema_version=register.schema_version,
        register_version=register.register_version,
        register_sha256=register.sha256,
        baseline=baseline,
        rows=MappingProxyType({bucket: tuple(buckets[bucket]) for bucket in ROW_BUCKETS}),
        counts=MappingProxyType(counts),
        gate=GateEvaluation(
            mode=effective_mode,
            passed=gate_passed,
            passed_ids=passed_ids,
            new_passed_ids=new_passed_ids,
            failed_ids=failed_ids,
            weak_assertion_ids=weak_assertion_ids,
            skipped_ids=skipped_ids,
            no_test_ids=no_test_ids,
            regressed_ids=regressed_ids,
            unsigned_human_signoff_ids=unsigned_ids,
            blocking_ids=blocking_ids,
            blocking_reasons=blocking_reasons,
        ),
        unrelated_executed_tests=tuple(sorted(mapping.unrelated_executed_tests)),
    )


def render_text_report(report: GradeReport) -> str:
    """Render a deterministic, single-line-sanitized plain-text grade report."""
    c = report.counts
    base_parts = [f"sha256={report.baseline.sha256}", f"policy_mode={report.baseline.mode}"]
    if report.baseline.milestone is not None:
        base_parts.append(f"milestone={_sanitize_text(report.baseline.milestone)}")
    base_parts.extend([f"passed={len(report.baseline.passed)}", f"human_signoffs={len(report.baseline.human_signoffs)}"])

    lines = [
        f"Engine Grade Report: {report.verdict} (mode={report.mode})",
        f"Register: {_sanitize_text(report.register_version)} (sha256={report.register_sha256})",
        f"Baseline: {', '.join(base_parts)}",
        (
            f"Counts: passed={c['passed']}, failed={c['failed']} (weak_assertion={c['weak_assertion']}), "
            f"skipped={c['skipped']}, no_test={c['no_test']}, "
            f"human_signoff={c['human_signoff']} (signed={c['human_signoff_signed']}, unsigned={c['human_signoff_unsigned']}), "
            f"deferred={c['deferred']}, regressed={c['regressed']}, total={c['total']}"
        ),
    ]

    for bucket in ROW_BUCKETS:
        bucket_rows = report.rows[bucket]
        lines.append("")
        if bucket == "human_signoff":
            lines.append(
                f"human_signoff ({c['human_signoff']}; signed={c['human_signoff_signed']}, unsigned={c['human_signoff_unsigned']}):"
            )
        else:
            lines.append(f"{bucket} ({len(bucket_rows)}):")
        if not bucket_rows:
            lines.append("  (none)")
            continue
        for row in bucket_rows:
            rid = _sanitize_text(row.requirement_id)
            milestone = _sanitize_text(row.milestone)
            title = _sanitize_text(row.title)
            if bucket == "passed":
                tag = " [NEW]" if not row.in_baseline else ""
                tests_desc = ", ".join(
                    f"{_sanitize_text(ct.claim.file_path)}:{ct.claim.line} {_sanitize_text(ct.claim.fn_name)}"
                    for ct in row.claiming_tests
                )
                lines.append(f"  - {rid} [{milestone}]{tag}: {title} (tests: {tests_desc})")
            elif bucket in ("failed", "skipped", "no_test"):
                tags = []
                if row.regressed:
                    tags.append("[REGRESSED]")
                if row.weak_assertion:
                    tags.append("[WEAK_ASSERTION]")
                tag_str = f" {' '.join(tags)}" if tags else ""
                lines.append(f"  - {rid} [{milestone}]{tag_str}: {title}")
                for ct in row.claiming_tests:
                    if ct.status != "passed" or _claim_is_weak(ct):
                        extra = ""
                        if ct.status != "weak_assertion" and _claim_is_weak(ct):
                            astat = ct.claim.assertion_check.status if ct.claim.assertion_check is not None else "missing"
                            extra = f" (assertion: {_sanitize_text(astat)})"
                        lines.append(
                            f"    * {_sanitize_text(ct.claim.file_path)}:{ct.claim.line} "
                            f"{_sanitize_text(ct.claim.fn_name)} [{_sanitize_text(ct.status)}]: "
                            f"{_sanitize_text(ct.detail)}{extra}"
                        )
            elif bucket == "human_signoff":
                reviewer = _sanitize_text(row.reviewer) if row.reviewer is not None else "unassigned"
                if row.signed and row.signoff is not None:
                    ev = _sanitize_text(row.signoff.evidence)
                    notes_part = f", notes: {_sanitize_text(row.signoff.notes)}" if row.signoff.notes is not None else ""
                    lines.append(f"  - {rid} [{milestone}] SIGNED (reviewer: {reviewer}, evidence: {ev}{notes_part}): {title}")
                else:
                    lines.append(f"  - {rid} [{milestone}] UNSIGNED (required reviewer: {reviewer}): {title}")
                if row.ignored_automated_claims:
                    ignored = ", ".join(_sanitize_text(item) for item in row.ignored_automated_claims)
                    lines.append(f"    * ignored automated claim(s): {ignored}")
            else:
                lines.append(f"  - {rid} [{milestone}]: {title}")
                if row.ignored_automated_claims:
                    ignored = ", ".join(_sanitize_text(item) for item in row.ignored_automated_claims)
                    lines.append(f"    * ignored automated claim(s): {ignored}")

    lines.append("")
    lines.append(f"Blocking reasons ({len(report.gate.blocking_reasons)}):")
    if not report.gate.blocking_reasons:
        lines.append("  (none)")
    else:
        for reason in report.gate.blocking_reasons:
            lines.append(f"  - {_sanitize_text(reason)}")
    return "\n".join(lines) + "\n"


def grade_checkout(
    candidate_root: str | Path,
    nextest_run_path: str | Path,
    *,
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    lock_path: str | Path | None = None,
    register_root: str | Path | None = None,
    baseline_path: str | Path = DEFAULT_BASELINE_PATH,
    baseline_root: str | Path | None = None,
    nextest_list_path: str | Path | None = None,
    mode: str | None = None,
    scan_dirs: Sequence[str] = DEFAULT_SCAN_DIRS,
) -> GradeReport:
    """Load verified register & baseline, map candidate checkout against nextest, and grade."""
    if mode is not None and (not isinstance(mode, str) or mode not in VALID_MODES):
        raise ReportError(f"invalid evaluation mode {mode!r}; expected one of: {', '.join(sorted(VALID_MODES))}")
    register = load_register(register_path, lock_path=lock_path, root_dir=register_root)
    baseline = load_baseline(baseline_path, root_dir=baseline_root)
    validate_baseline_against_register(baseline, register)
    mapping = map_candidate_checkout(
        candidate_root,
        nextest_run_path,
        register=register,
        nextest_list_path=nextest_list_path,
        scan_dirs=scan_dirs,
    )
    return evaluate_report(register, mapping, baseline, mode=mode)


def _normalize_output_path(path: str | Path, *, label: str) -> tuple[Path, list[str]]:
    try:
        target = _validate_raw_path(path, label=label)
    except RegisterError as exc:
        raise ReportError(str(exc)) from exc
    full_target = target if target.is_absolute() else (Path(os.getcwd()) / target)
    if ".." in full_target.parts:
        raise ReportError(f"{label} path must not contain '..' traversal segments: {full_target}")
    parts = [p for p in full_target.parts[1:] if p not in ("", ".")]
    if not parts:
        raise ReportError(f"{label} path refers to a directory, not a regular file: {target}")
    return target, parts


def _reject_non_regular_existing(dir_fd: int, filename: str, *, label: str, display: Path) -> None:
    try:
        st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ReportError(f"{label} is a symlink: {display}")
    if not stat.S_ISREG(st.st_mode):
        raise ReportError(f"{label} is not a regular file: {display}")


def _write_regular_file_no_symlinks(path: str | Path, content: bytes, *, label: str) -> None:
    """Atomically write bytes without traversing or replacing symlinks or non-regular files."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    if not o_nofollow or not o_directory:
        raise ReportError("platform lacks O_NOFOLLOW/O_DIRECTORY required for safe file writes")
    target, parts = _normalize_output_path(path, label=label)
    cur_fd = -1
    tmp_fd = -1
    tmp_name: str | None = None
    try:
        cur_fd = os.open("/", os.O_RDONLY | o_directory)
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        filename = parts[-1]
        _reject_non_regular_existing(cur_fd, filename, label=label, display=target)
        tmp_name = f".engine-grade-tmp-{os.getpid()}-{secrets.token_hex(6)}"
        tmp_fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow, 0o644, dir_fd=cur_fd)
        view = memoryview(content)
        while view:
            written = os.write(tmp_fd, view)
            view = view[written:]
        os.close(tmp_fd)
        tmp_fd = -1
        _reject_non_regular_existing(cur_fd, filename, label=label, display=target)
        os.replace(tmp_name, filename, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
        tmp_name = None
    except ReportError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise ReportError(f"{label} traverses a symlink: {target}") from exc
        raise ReportError(f"cannot write {label} ({target}): {exc.strerror or exc}") from exc
    finally:
        if tmp_fd >= 0:
            os.close(tmp_fd)
        if tmp_name is not None and cur_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=cur_fd)
            except OSError:
                pass
        if cur_fd >= 0:
            os.close(cur_fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit deterministic whole-engine grade reports evaluated against a Stage 5 ratchet baseline."
    )
    parser.add_argument("--candidate-dir", required=True, help="Path to candidate Rust repository checkout.")
    parser.add_argument("--nextest-json", required=True, help="Path to cargo nextest libtest-json[-plus] output.")
    parser.add_argument("--nextest-list-json", default=None, help="Optional path to cargo nextest list JSON.")
    parser.add_argument("--register", default=str(DEFAULT_REGISTER_PATH), help="Path to requirements.json.")
    parser.add_argument("--lock", default=None, help="Path to SHA-256 lockfile (default: sibling .sha256).")
    parser.add_argument("--register-root", default=None, help="Optional root boundary for register symlink checks.")
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE_PATH), help="Path to judge-owned baseline.json.")
    parser.add_argument("--baseline-root", default=None, help="Optional root boundary for baseline symlink checks.")
    parser.add_argument(
        "--mode",
        choices=sorted(VALID_MODES),
        default=None,
        help="Override gate mode (default: baseline 'mode', which defaults to 'ratchet').",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical JSON instead of text on stdout.")
    parser.add_argument("--text-out", default=None, help="Optional path to write the deterministic text report.")
    parser.add_argument("--json-out", default=None, help="Optional path to write the deterministic JSON report.")
    args = parser.parse_args(argv)

    try:
        text_parts = _normalize_output_path(args.text_out, label="text-out")[1] if args.text_out is not None else None
        json_parts = _normalize_output_path(args.json_out, label="json-out")[1] if args.json_out is not None else None
        if text_parts is not None and json_parts is not None and text_parts == json_parts:
            raise ReportError("--text-out and --json-out must refer to different files")

        report = grade_checkout(
            args.candidate_dir,
            args.nextest_json,
            register_path=args.register,
            lock_path=args.lock,
            register_root=args.register_root,
            baseline_path=args.baseline,
            baseline_root=args.baseline_root,
            nextest_list_path=args.nextest_list_json,
            mode=args.mode,
        )
        text_body = report.to_text()
        json_body = report.to_json()
        if args.text_out is not None:
            _write_regular_file_no_symlinks(args.text_out, text_body.encode("utf-8"), label="text-out")
        if args.json_out is not None:
            _write_regular_file_no_symlinks(args.json_out, json_body.encode("utf-8"), label="json-out")
    except (RegisterError, MapperError, ReportError) as exc:
        print(f"engine-grade report: {exc}", file=sys.stderr)
        return 2

    sys.stdout.write(json_body if args.as_json else text_body)
    return 0 if report.gate.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
