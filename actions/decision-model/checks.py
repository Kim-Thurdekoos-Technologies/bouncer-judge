"""Stateless per-check pruned-packet parallel noul checks for bouncer-judge (#80)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import os
import re
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

try:
    from . import client as client_mod, packet as packet_mod, principles_lint as lint_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod
except ImportError:  # pragma: no cover - direct sys.path import
    import client as client_mod, packet as packet_mod, principles_lint as lint_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod  # type: ignore[no-redef]

CATEGORY_SLOTS: tuple[str, ...] = ("promise-match", "scope-discipline", "pr-description-match")
DEFAULT_SPEC_FILES: dict[str, str] = {slot: f"{slot}.json" for slot in CATEGORY_SLOTS}
DEFAULT_THRESHOLDS_PATH = Path(__file__).resolve().parent / "policy" / "thresholds.json"
DEFAULT_SPECS_DIR = Path(__file__).resolve().parent / "specs"
CHECK_NAME_PREFIX = "decision-model / "
RETENTION_HARD_STOP_DIAGNOSTIC = "RETENTION UNCONFIRMED — HARD STOP"
MICROCENTS_PER_INPUT_TOKEN = 4  # $0.04 / 1M input tokens = 4 microcents / token
DEFAULT_NOUL_VERDICT_MAP: dict[str, str] = {"true": "pass", "false": "block", "unsure": "unsure"}
_ALLOWED_VERDICT_BANDS = frozenset({"pass", "block", "unsure"})
_EXIT_CODE_PRIORITY: dict[int, int] = {5: 0, 3: 1, 4: 2, 2: 3}
_CTRL_WS_RE = re.compile(r"[\x00-\x1f\x7f]+")

PathLike = Union[str, Path]
DiffFilesLike = Union[Sequence[Mapping[str, str]], Mapping[str, str]]


class ThresholdPolicyError(ValueError):
    """Fail-closed error (exit 3) for missing, symlinked, or malformed thresholds.json."""
    exit_code: int = 3

    def __init__(self, message: str, *, error_code: str = "invalid_thresholds") -> None:
        self.error_code = error_code
        super().__init__(message)


class SpecLintError(ValueError):
    """Fail-closed error (exit 2) when a QuestionSpec violates the 11 Design Principles."""
    exit_code: int = 2

    def __init__(self, spec_id: str, violations: Sequence[lint_mod.LintViolation]) -> None:
        self.spec_id, self.error_code, self.violations = spec_id, "spec_lint_failed", tuple(violations)
        super().__init__(f"spec {spec_id!r} failed principles_lint: {', '.join(v.code for v in self.violations) or 'unknown'}")


@dataclass(frozen=True)
class ConfidenceBands:
    block_max: float
    pass_min: float
    max_l1_shift: float | None = None

    def to_dict(self) -> dict[str, float]:
        out: dict[str, float] = {"block_max": self.block_max, "pass_min": self.pass_min}
        if self.max_l1_shift is not None:
            out["max_l1_shift"] = self.max_l1_shift
        return out


@dataclass(frozen=True)
class ThresholdPolicy:
    schema_version: int
    calibrated_model: str
    defaults: ConfidenceBands
    categories: dict[str, ConfidenceBands]

    def for_category(self, category: str) -> ConfidenceBands:
        return self.categories.get(category, self.defaults)


@dataclass(frozen=True)
class QuestionVerdict:
    question_id: str
    spec_question_id: str
    category: str
    probability: float | None
    band: str
    check_conclusion: str
    thresholds: ConfidenceBands
    criterion_index: int | None = None
    criterion_text: str | None = None
    error_code: str | None = None
    diagnostic: str = ""
    is_sufficiency_gate: bool = False

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["thresholds"] = self.thresholds.to_dict()
        for opt in ("criterion_index", "criterion_text"):
            if out.get(opt) is None:
                out.pop(opt, None)
        if not out.get("is_sufficiency_gate"):
            out.pop("is_sufficiency_gate", None)
        return out


@dataclass(frozen=True)
class CategoryVerdict:
    category: str
    check_name: str
    spec_id: str
    question_spec_hash: str
    band: str
    check_conclusion: str
    candidate_tree: str
    packet_sha256: str
    serving_model: str
    thresholds: ConfidenceBands
    questions: tuple[QuestionVerdict, ...]
    error_code: str | None = None
    diagnostic: str = ""
    request_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "thresholds": self.thresholds.to_dict(),
            "questions": [q.to_dict() for q in self.questions],
        }


@dataclass(frozen=True)
class _CallOutcome:
    slot: str
    resp: client_mod.DecisionResponse | None = None
    latency_ms: float = 0.0
    error_exit_code: int | None = None
    error_code: str | None = None
    diagnostic: str = ""
    serving_model: str = ""
    retention: str = ""
    request_id: str = ""
    usage: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class NoulSuiteResult:
    ok: bool
    exit_code: int
    candidate_tree: str
    packet_sha256: str
    slicing_spec_id: str
    slicing_spec_hash: str
    serving_model: str
    expected_model: str
    retention: str
    request_id: str
    categories: dict[str, CategoryVerdict]
    usage: dict[str, Any]
    error_code: str | None = None
    diagnostic: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "categories": {k: v.to_dict() for k, v in self.categories.items()}}


def _validate_max_l1_shift(raw: Any, label: str = "max_l1_shift") -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ThresholdPolicyError(f"{label} must be a finite number")
    try:
        fl1 = float(raw)
    except OverflowError as exc:
        raise ThresholdPolicyError(f"{label} overflows float") from exc
    if not (math.isfinite(fl1) and 0.0 <= fl1 < 2.0):
        raise ThresholdPolicyError(f"{label} requires 0.0 <= max_l1_shift < 2.0 (got {fl1})")
    return 0.0 if fl1 == 0.0 else fl1


def _parse_bands(raw: Any, label: str) -> ConfidenceBands:
    if not isinstance(raw, Mapping):
        raise ThresholdPolicyError(f"{label} must be a mapping with block_max and pass_min")
    keys = set(raw.keys())
    if not {"block_max", "pass_min"}.issubset(keys) or not keys.issubset({"block_max", "pass_min", "max_l1_shift"}):
        raise ThresholdPolicyError(f"{label} must define block_max and pass_min (with optional max_l1_shift)")
    bmax, pmin = raw["block_max"], raw["pass_min"]
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (bmax, pmin)):
        raise ThresholdPolicyError(f"{label} bounds must be finite numbers")
    try:
        fb, fp = float(bmax), float(pmin)
    except OverflowError as exc:
        raise ThresholdPolicyError(f"{label} bounds overflow float") from exc
    if not (math.isfinite(fb) and math.isfinite(fp) and 0.0 < fb < fp < 1.0):
        raise ThresholdPolicyError(f"{label} requires 0.0 < block_max < pass_min < 1.0 (got {fb}, {fp})")
    max_l1_shift = _validate_max_l1_shift(raw["max_l1_shift"], f"{label}.max_l1_shift") if "max_l1_shift" in raw else None
    return ConfidenceBands(block_max=fb, pass_min=fp, max_l1_shift=max_l1_shift)


def load_thresholds(policy_path: Union[PathLike, None] = None) -> ThresholdPolicy:
    """Load thresholds.json fail-closed using lstat + O_NOFOLLOW + fstat."""
    path = Path(policy_path) if policy_path is not None else DEFAULT_THRESHOLDS_PATH
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ThresholdPolicyError(f"thresholds file unreadable: {path}", error_code="thresholds_unreadable") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ThresholdPolicyError(f"thresholds path must be a regular non-symlink file: {path}", error_code="thresholds_symlink_or_nonregular")
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ThresholdPolicyError(f"thresholds path is not a regular file: {path}", error_code="thresholds_symlink_or_nonregular")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd, raw = -1, json.load(handle)
    except ThresholdPolicyError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ThresholdPolicyError(f"invalid thresholds JSON: {exc}", error_code="thresholds_malformed") from exc
    finally:
        if fd >= 0:
            os.close(fd)

    if not isinstance(raw, Mapping) or isinstance(raw.get("schema_version"), bool) or raw.get("schema_version") != 1:
        raise ThresholdPolicyError("thresholds must be a JSON object with schema_version=1")
    cal_model = raw.get("calibrated_model")
    if not isinstance(cal_model, str) or cal_model.strip() != client_mod.PINNED_SERVING_MODEL:
        raise ThresholdPolicyError(f"thresholds calibrated_model must be {client_mod.PINNED_SERVING_MODEL!r}", error_code="thresholds_model_unpinned")
    defaults = _parse_bands(raw.get("defaults"), "defaults")
    raw_cats = raw.get("categories")
    if not isinstance(raw_cats, Mapping):
        raise ThresholdPolicyError("thresholds categories must be a mapping")
    categories = {str(k): _parse_bands(v, f"categories.{k}") for k, v in raw_cats.items()}
    missing = [slot for slot in CATEGORY_SLOTS if slot not in categories]
    if missing:
        raise ThresholdPolicyError(f"thresholds missing required categories: {', '.join(missing)}")
    return ThresholdPolicy(1, client_mod.PINNED_SERVING_MODEL, defaults, categories)


def _normalize_categories(categories: Sequence[str] | None) -> tuple[str, ...]:
    if categories is None:
        return CATEGORY_SLOTS
    if isinstance(categories, (str, bytes, bytearray)) or not isinstance(categories, Sequence) or not categories:
        raise client_mod.BadRequestError(
            "categories must be a non-empty sequence of valid category slots",
            error_code="unknown_category_slot",
        )
    selected: set[str] = set()
    for item in categories:
        if not isinstance(item, str) or item not in CATEGORY_SLOTS:
            raise client_mod.BadRequestError(
                f"unknown category slot: {item!r}",
                error_code="unknown_category_slot",
            )
        selected.add(item)
    return tuple(slot for slot in CATEGORY_SLOTS if slot in selected)


def load_noul_specs(
    *,
    specs_dir: Union[PathLike, None] = None,
    spec_paths: Mapping[str, PathLike] | None = None,
    categories: Sequence[str] | None = None,
) -> dict[str, spec_mod.QuestionSpec]:
    """Load and lint selected noul QuestionSpecs fail-closed before any Fastino call."""
    selected_slots = _normalize_categories(categories)
    if spec_paths is not None:
        unknown_slots = sorted(str(k) for k in spec_paths if k not in CATEGORY_SLOTS)
        if unknown_slots:
            raise client_mod.BadRequestError(f"unknown spec_paths category slots: {', '.join(unknown_slots)}", error_code="unknown_spec_slot")
    base_dir = Path(specs_dir) if specs_dir is not None else DEFAULT_SPECS_DIR
    loaded: dict[str, spec_mod.QuestionSpec] = {}
    for label in selected_slots:
        path_str = str(Path(spec_paths[label]) if (spec_paths is not None and label in spec_paths) else (base_dir / DEFAULT_SPEC_FILES[label]))
        qspec = spec_mod.load_spec_file(path_str)
        report = lint_mod.lint_spec(qspec)
        if not report.passed:
            raise SpecLintError(qspec.spec_id, report.violations)
        if qspec.category_slot != label or qspec.calibrated_model != client_mod.PINNED_SERVING_MODEL:
            raise spec_mod.SpecValidationError(f"spec {qspec.spec_id!r} slot/model mismatch for {label!r}")
        if (label == "promise-match" and qspec.shape != "per_item_noul") or qspec.shape not in ("single_noul", "parallel_noul", "per_item_noul") or not qspec.questions or any(q.get("type") != "noul" for q in qspec.questions):
            raise spec_mod.SpecValidationError(f"spec {qspec.spec_id!r} must be a valid noul spec")
        loaded[label] = qspec
    return loaded


def compose_spec_policy(spec: spec_mod.QuestionSpec) -> str:
    """Render a single spec's compact policy rubric and examples under the 500-word cap."""
    text = (
        f"[{spec.category_slot}]\n"
        f"{str(spec.policy['rubric']).strip()}\n"
        f"Pass example: {str(spec.policy['positive_example']).strip()}\n"
        f"Block example: {str(spec.policy['negative_example']).strip()}"
    )
    if len(text.split()) > packet_mod.MAX_POLICY_WORDS:
        raise packet_mod.PacketBuildError(
            f"policy for {spec.category_slot!r} exceeds {packet_mod.MAX_POLICY_WORDS} words ({len(text.split())})"
        )
    return text


def compose_shared_policy(specs: Mapping[str, spec_mod.QuestionSpec]) -> str:
    """Combine compact rubrics and examples from all 3 specs under the 500-word packet cap."""
    combined = "\n\n".join(compose_spec_policy(specs[slot]) for slot in CATEGORY_SLOTS)
    if len(combined.split()) > packet_mod.MAX_POLICY_WORDS:
        raise packet_mod.PacketBuildError(f"combined policy exceeds {packet_mod.MAX_POLICY_WORDS} words ({len(combined.split())})")
    return combined


def _resolve_noul_verdict_map(verdict_map: Mapping[str, Any] | None) -> dict[str, str]:
    if verdict_map is None:
        return dict(DEFAULT_NOUL_VERDICT_MAP)
    if not isinstance(verdict_map, Mapping):
        raise ValueError("verdict_map must be a mapping")
    resolved = {
        "true": verdict_map.get("true", DEFAULT_NOUL_VERDICT_MAP["true"]),
        "false": verdict_map.get("false", DEFAULT_NOUL_VERDICT_MAP["false"]),
        "unsure": verdict_map.get("unsure", DEFAULT_NOUL_VERDICT_MAP["unsure"]),
    }
    for k, val in resolved.items():
        if not isinstance(val, str) or val not in _ALLOWED_VERDICT_BANDS:
            raise ValueError(f"verdict_map[{k!r}]={val!r} must be in {sorted(_ALLOWED_VERDICT_BANDS)}")
    return resolved


def classify_noul_probability(
    raw_value: Any,
    thresholds: ConfidenceBands,
    verdict_map: Mapping[str, str] | None = None,
) -> tuple[float | None, str, str, str | None]:
    """Map a noul probability via 3-band confidence rules and verdict_map (never rounding at 0.50)."""
    vmap = _resolve_noul_verdict_map(verdict_map)
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
        return None, "unsure", "failure", "malformed_probability"
    try:
        prob = float(raw_value)
    except OverflowError:
        return None, "unsure", "failure", "malformed_probability"
    if not math.isfinite(prob) or prob < 0.0 or prob > 1.0:
        return None, "unsure", "failure", "malformed_probability"
    if prob >= thresholds.pass_min:
        band = vmap["true"]
        return prob, band, ("success" if band == "pass" else "failure"), None
    if prob <= thresholds.block_max:
        band = vmap["false"]
        return prob, band, ("success" if band == "pass" else "failure"), None
    return prob, vmap["unsure"], "failure", None


def aggregate_strict_and(verdicts: Sequence[QuestionVerdict]) -> tuple[str, str]:
    """Deterministic strict-AND aggregation across atomic noul verdicts."""
    if not verdicts:
        return "block", "failure"
    if any(v.is_sufficiency_gate and v.band != "pass" for v in verdicts):
        return "unsure", "failure"
    if all(v.band == "pass" and v.check_conclusion == "success" for v in verdicts):
        return "pass", "success"
    return ("block", "failure") if any(v.band == "block" for v in verdicts) else ("unsure", "failure")


def _clean_done_when_criteria(done_when_criteria: Sequence[str]) -> list[str]:
    if isinstance(done_when_criteria, (str, bytes, bytearray)) or not isinstance(done_when_criteria, Sequence):
        raise client_mod.BadRequestError("done_when_criteria must be a sequence of strings", error_code="invalid_criteria")
    clean_criteria: list[str] = []
    for item in done_when_criteria:
        if not isinstance(item, str):
            raise client_mod.BadRequestError("each done_when criterion must be a string", error_code="invalid_criteria")
        norm = _CTRL_WS_RE.sub(" ", item).strip()
        if norm:
            clean_criteria.append(norm)
    return clean_criteria


def _build_category_questions(
    slot: str, spec: spec_mod.QuestionSpec, clean_criteria: Sequence[str]
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    wire: dict[str, dict[str, Any]] = {}
    meta: list[dict[str, Any]] = []
    slot_policy_vmap = spec.policy.get("verdict_map")
    if slot == "promise-match":
        pm_qs = spec.questions
        for idx, criterion in enumerate(clean_criteria, start=1):
            for q in pm_qs:
                qid = f"promise_match__criterion_{idx}" if len(pm_qs) == 1 else f"promise_match__criterion_{idx}__{q['id']}"
                tmpl = str(q["instructions"])
                instr = tmpl.replace("{criterion}", criterion) if "{criterion}" in tmpl else f"{tmpl} Criterion: {criterion}"
                vmap = _resolve_noul_verdict_map(q.get("verdict_map") or slot_policy_vmap)
                wire[qid] = {
                    "type": "noul",
                    "instructions": instr,
                    "criteria": {"true": str(q["true_means"]), "false": str(q["false_means"])},
                }
                meta.append({
                    "question_id": qid, "spec_question_id": str(q["id"]), "category": "promise-match",
                    "criterion_index": idx, "criterion_text": criterion, "verdict_map": vmap,
                })
        return wire, meta

    prefix = slot.replace("-", "_")
    for q in spec.questions:
        qid = f"{prefix}__{q['id']}"
        vmap = _resolve_noul_verdict_map(q.get("verdict_map") or slot_policy_vmap)
        wire[qid] = {
            "type": "noul",
            "instructions": str(q["instructions"]),
            "criteria": {"true": str(q["true_means"]), "false": str(q["false_means"])},
        }
        meta.append({
            "question_id": qid, "spec_question_id": str(q["id"]), "category": slot,
            "criterion_index": None, "criterion_text": None, "verdict_map": vmap,
        })
    return wire, meta


def _build_suite_packet_summary(
    prepared: Sequence[tuple[str, packet_mod.PrunedPacket]], slicing_spec_id: str
) -> packet_mod.PrunedPacket:
    if len(prepared) == 1:
        only = prepared[0][1]
        suite_packet_sha256 = only.packet_sha256
        suite_slicing_spec_hash = only.slicing_spec_hash
    else:
        suite_packet_sha256 = hashlib.sha256(
            "\n".join(f"{slot}:{pkt.packet_sha256}" for slot, pkt in prepared).encode("utf-8")
        ).hexdigest()
        suite_slicing_spec_hash = hashlib.sha256(
            "\n".join(f"{slot}:{pkt.slicing_spec_hash}" for slot, pkt in prepared).encode("utf-8")
        ).hexdigest()
    return packet_mod.PrunedPacket(
        xml="",
        packet_sha256=suite_packet_sha256,
        slicing_spec_id=slicing_spec_id,
        slicing_spec_hash=suite_slicing_spec_hash,
        raw_diff_bytes=max(pkt.raw_diff_bytes for _, pkt in prepared),
        packet_bytes=sum(pkt.packet_bytes for _, pkt in prepared),
        packet_tokens_est=sum(pkt.packet_tokens_est for _, pkt in prepared),
        was_truncated=any(pkt.was_truncated for _, pkt in prepared),
        dropped_files=tuple(sorted({f for _, pkt in prepared for f in pkt.dropped_files})),
    )


def _fail_closed_result(
    *, exit_code: int, error_code: str, diagnostic: str, candidate_tree: str,
    pruned: packet_mod.PrunedPacket | None = None,
    per_slot_packets: Mapping[str, packet_mod.PrunedPacket] | None = None,
    specs: Mapping[str, spec_mod.QuestionSpec] | None = None,
    thresholds: ThresholdPolicy | None = None, serving_model: str = "", retention: str = "",
    request_id: str = "", usage: Mapping[str, Any] | None = None,
    selected_slots: Sequence[str] = CATEGORY_SLOTS,
) -> NoulSuiteResult:
    fb = ConfidenceBands(block_max=0.15, pass_min=0.85)
    cats = {
        slot: CategoryVerdict(
            slot, f"{CHECK_NAME_PREFIX}{slot}", specs[slot].spec_id if (specs and slot in specs) else "",
            specs[slot].question_spec_hash if (specs and slot in specs) else "",
            "unsure" if exit_code in (4, 5) else "block", "failure", candidate_tree,
            per_slot_packets[slot].packet_sha256 if (per_slot_packets and slot in per_slot_packets) else (pruned.packet_sha256 if pruned else ""),
            serving_model,
            thresholds.for_category(slot) if thresholds else fb, (), error_code, diagnostic, request_id="",
        )
        for slot in selected_slots
    }
    return NoulSuiteResult(
        False, exit_code, candidate_tree, pruned.packet_sha256 if pruned else "",
        pruned.slicing_spec_id if pruned else "", pruned.slicing_spec_hash if pruned else "",
        serving_model, thresholds.calibrated_model if thresholds else client_mod.PINNED_SERVING_MODEL,
        retention, request_id, cats, {} if exit_code == 5 else (dict(usage) if usage else {}), error_code, diagnostic,
    )


def _emit_run_telemetry(
    writer: telemetry_mod.TelemetryWriter | None, *, pruned: packet_mod.PrunedPacket, candidate_tree: str,
    diff_files: DiffFilesLike, evidence: Mapping[str, Any] | None, run_context: Mapping[str, Any] | None,
    fallback_reason: str | None,
) -> str:
    ctx = dict(run_context) if run_context else {}
    ctx_run = str(ctx.get("run_id") or "").strip()
    ev_run = evidence["run_id"].strip() if isinstance(evidence, Mapping) and isinstance(evidence.get("run_id"), str) else ""
    run_id = ctx_run or ev_run or f"run-{pruned.packet_sha256[:12]}"
    if writer is None:
        return run_id
    patches = list(diff_files.values()) if isinstance(diff_files, Mapping) else [str(e.get("patch", "")) for e in diff_files]
    added = sum(1 for p in patches for ln in str(p).splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    deleted = sum(1 for p in patches for ln in str(p).splitlines() if ln.startswith("-") and not ln.startswith("---"))
    writer.record_run(
        run_id=run_id, repo=str(ctx.get("repo", "unknown")), pr_number=int(ctx.get("pr_number", 0)),
        base_sha=str(ctx.get("base_sha", "")), head_sha=str(ctx.get("head_sha", "")), candidate_tree=candidate_tree,
        judge_git_sha=str(ctx.get("judge_git_sha", "")), slicing_spec_id=pruned.slicing_spec_id,
        slicing_spec_hash=pruned.slicing_spec_hash, packet_hash=pruned.packet_sha256,
        raw_diff_bytes=pruned.raw_diff_bytes, packet_bytes=pruned.packet_bytes,
        packet_tokens_est=pruned.packet_tokens_est, was_truncated=pruned.was_truncated,
        dropped_file_count=len(pruned.dropped_files), fallback_reason=fallback_reason,
        files_changed=int(ctx.get("files_changed", len(patches))), lines_added=int(ctx.get("lines_added", added)),
        lines_deleted=int(ctx.get("lines_deleted", deleted)), author_kind=str(ctx.get("author_kind", "unknown")),
        deterministic_checks_status=str(ctx.get("deterministic_checks_status", "pass")),
    )
    return run_id


def evaluate_noul_suite(
    *, glide_client: client_mod.FastinoClient, slice_contract: str, done_when_criteria: Sequence[str],
    deterministic_evidence: Mapping[str, Any] | None, diff_files: DiffFilesLike, pr_title: str = "",
    pr_body: str = "", commit_messages: Sequence[str] = (), pr_comments: Sequence[str] = (),
    raw_ci_logs: str = "", private_mutation_diffs: Sequence[str] = (), private_markers: Sequence[str] = (),
    thresholds_path: Union[PathLike, None] = None, specs_dir: Union[PathLike, None] = None,
    spec_paths: Mapping[str, PathLike] | None = None, max_packet_bytes: int = packet_mod.DEFAULT_MAX_PACKET_BYTES,
    slicing_spec_id: str = packet_mod.DEFAULT_SLICING_SPEC_ID,
    telemetry: telemetry_mod.TelemetryWriter | None = None, run_context: Mapping[str, Any] | None = None,
    execution_mode: str = "shadow", categories: Sequence[str] | None = None,
) -> NoulSuiteResult:
    """Evaluate selected noul checks with per-check pruned packets and concurrent GLiDE calls."""
    candidate_tree = (
        deterministic_evidence["candidate_tree"].strip()
        if isinstance(deterministic_evidence, Mapping) and isinstance(deterministic_evidence.get("candidate_tree"), str)
        else ""
    )
    selected_slots: tuple[str, ...] = CATEGORY_SLOTS
    thresholds: ThresholdPolicy | None = None
    specs: dict[str, spec_mod.QuestionSpec] | None = None
    prepared_packets: dict[str, packet_mod.PrunedPacket] = {}
    slot_q_meta: dict[str, list[dict[str, Any]]] = {}
    calls_to_make: list[tuple[str, packet_mod.PrunedPacket, dict[str, dict[str, Any]]]] = []
    promise_empty = False
    try:
        selected_slots = _normalize_categories(categories)
        thresholds = load_thresholds(thresholds_path)
        specs = load_noul_specs(specs_dir=specs_dir, spec_paths=spec_paths, categories=selected_slots)
        if (
            isinstance(max_packet_bytes, bool)
            or not isinstance(max_packet_bytes, int)
            or max_packet_bytes <= 0
            or max_packet_bytes > packet_mod.MAX_ALLOWED_PACKET_BYTES
        ):
            raise packet_mod.PacketBuildError(f"max_packet_bytes must be between 1 and {packet_mod.MAX_ALLOWED_PACKET_BYTES}")
        clean_criteria = _clean_done_when_criteria(done_when_criteria)
        promise_empty = ("promise-match" in selected_slots) and (not clean_criteria)

        for slot in selected_slots:
            spec = specs[slot]
            raw_inc = spec.state_slice.get("include")
            if isinstance(raw_inc, (str, bytes, bytearray)) or not isinstance(raw_inc, Sequence):
                raise spec_mod.SpecValidationError(f"spec {spec.spec_id!r} state_slice.include must be a sequence")
            raw_untr = spec.state_slice.get("untrusted_fields")
            if raw_untr is None:
                untrusted_declared: set[str] = set()
            elif (
                isinstance(raw_untr, (str, bytes, bytearray))
                or not isinstance(raw_untr, Sequence)
                or any(not isinstance(x, str) for x in raw_untr)
            ):
                raise spec_mod.SpecValidationError(
                    f"spec {spec.spec_id!r} state_slice.untrusted_fields must be a sequence of strings"
                )
            else:
                untrusted_declared = {x.strip().lower() for x in raw_untr if x.strip()}
            for field in raw_inc:
                if isinstance(field, str):
                    norm_f = field.strip().lower()
                    if norm_f in packet_mod.UNTRUSTED_PACKET_FIELDS and norm_f not in untrusted_declared:
                        raise spec_mod.SpecValidationError(
                            f"spec {spec.spec_id!r} includes untrusted field {norm_f!r} not declared in state_slice.untrusted_fields"
                        )
            raw_max_tok = spec.state_slice.get("max_packet_tokens")
            if isinstance(raw_max_tok, bool) or not isinstance(raw_max_tok, int) or raw_max_tok <= 0:
                raise spec_mod.SpecValidationError(f"spec {spec.spec_id!r} state_slice.max_packet_tokens must be a positive int")
            spec_byte_cap = raw_max_tok * 4
            pruned_slot = packet_mod.build_pr_packet(
                policy=compose_spec_policy(spec), slice_contract=slice_contract,
                deterministic_evidence=deterministic_evidence, diff_files=diff_files, pr_title=pr_title,
                pr_body=pr_body, commit_messages=commit_messages, pr_comments=pr_comments, raw_ci_logs=raw_ci_logs,
                private_mutation_diffs=private_mutation_diffs, private_markers=private_markers,
                max_packet_bytes=min(max_packet_bytes, spec_byte_cap), slicing_spec_id=slicing_spec_id,
                include_fields=raw_inc,
            )
            prepared_packets[slot] = pruned_slot
            wire_qs, q_meta = _build_category_questions(slot, spec, clean_criteria)
            slot_q_meta[slot] = q_meta
            if wire_qs:
                calls_to_make.append((slot, pruned_slot, wire_qs))

        suite_packet = _build_suite_packet_summary(
            [(slot, prepared_packets[slot]) for slot in selected_slots],
            slicing_spec_id,
        )
    except packet_mod.DeterministicPrerequisiteError as exc:
        return _fail_closed_result(
            exit_code=3, error_code="deterministic_prerequisite_failed", diagnostic=str(exc),
            candidate_tree=candidate_tree, specs=specs, thresholds=thresholds, selected_slots=selected_slots,
        )
    except (ThresholdPolicyError, SpecLintError, spec_mod.SpecValidationError, packet_mod.PacketBuildError, client_mod.BadRequestError) as exc:
        default_err = "spec_validation_error" if isinstance(exc, spec_mod.SpecValidationError) else "packet_build_error"
        return _fail_closed_result(
            exit_code=exc.exit_code, error_code=getattr(exc, "error_code", default_err), diagnostic=str(exc),
            candidate_tree=candidate_tree, specs=specs, thresholds=thresholds, selected_slots=selected_slots,
        )

    def _abort(
        code: int, err: str, diag: str, *, serving: str = "", ret: str = "", req_id: str = "", usage: Mapping[str, Any] | None = None
    ) -> NoulSuiteResult:
        _emit_run_telemetry(
            telemetry, pruned=suite_packet, candidate_tree=candidate_tree, diff_files=diff_files,
            evidence=deterministic_evidence, run_context=run_context, fallback_reason=err,
        )
        return _fail_closed_result(
            exit_code=code, error_code=err, diagnostic=diag, candidate_tree=candidate_tree,
            pruned=suite_packet, per_slot_packets=prepared_packets, specs=specs, thresholds=thresholds,
            serving_model=serving, retention=ret, request_id=req_id, usage=usage, selected_slots=selected_slots,
        )

    if not calls_to_make:
        empty_diag = "no approved Done when criteria provided; failing closed"
        empty_cats = {
            slot: CategoryVerdict(
                slot, f"{CHECK_NAME_PREFIX}{slot}", specs[slot].spec_id, specs[slot].question_spec_hash,
                "block", "failure", candidate_tree, prepared_packets[slot].packet_sha256, "",
                thresholds.for_category(slot), (), "empty_done_when_criteria", empty_diag, request_id="",
            )
            for slot in selected_slots
        }
        _emit_run_telemetry(
            telemetry, pruned=suite_packet, candidate_tree=candidate_tree, diff_files=diff_files,
            evidence=deterministic_evidence, run_context=run_context, fallback_reason="empty_done_when_criteria",
        )
        return NoulSuiteResult(
            False, 1, candidate_tree, suite_packet.packet_sha256, suite_packet.slicing_spec_id,
            suite_packet.slicing_spec_hash, "", thresholds.calibrated_model, "", "", empty_cats, {},
            "empty_done_when_criteria", empty_diag,
        )

    def _invoke_slot(slot: str, pruned_slot: packet_mod.PrunedPacket, wire_qs: dict[str, dict[str, Any]]) -> _CallOutcome:
        t0 = time.monotonic()
        try:
            resp = glide_client.decide(state=pruned_slot.xml, questions=wire_qs, store=False, require_pinned_model=True)
        except (
            client_mod.RetentionHardStopError, client_mod.ModelDriftError, privacy_mod.PrivacyBlockError,
            client_mod.WirePolicyError, client_mod.RedirectRefusedError, client_mod.ApiTransportError,
            client_mod.BadRequestError,
        ) as exc:
            diag = f"{RETENTION_HARD_STOP_DIAGNOSTIC}: {exc.error_code}" if isinstance(exc, client_mod.RetentionHardStopError) else str(exc)
            return _CallOutcome(
                slot=slot,
                error_exit_code=exc.exit_code,
                error_code=exc.error_code,
                diagnostic=diag,
                serving_model=exc.serving_model if isinstance(exc, client_mod.ModelDriftError) else "",
            )
        latency_ms = (time.monotonic() - t0) * 1000.0
        if resp.retention not in client_mod.ALLOWED_RETENTION_VALUES:
            return _CallOutcome(
                slot=slot,
                latency_ms=latency_ms,
                error_exit_code=5,
                error_code="retention_unconfirmed",
                diagnostic=f"{RETENTION_HARD_STOP_DIAGNOSTIC}: retention_unconfirmed",
            )
        if resp.serving_model != thresholds.calibrated_model:
            return _CallOutcome(
                slot=slot,
                latency_ms=latency_ms,
                error_exit_code=4,
                error_code="model_drift",
                diagnostic=f"serving model drift: got {resp.serving_model!r}, expected {thresholds.calibrated_model!r}",
                serving_model=resp.serving_model,
                retention=resp.retention,
                request_id=resp.request_id,
                usage=resp.usage,
            )
        return _CallOutcome(slot=slot, resp=resp, latency_ms=latency_ms)

    outcomes_by_slot: dict[str, _CallOutcome] = {}
    if len(calls_to_make) == 1:
        slot, pruned_slot, wire_qs = calls_to_make[0]
        outcomes_by_slot[slot] = _invoke_slot(slot, pruned_slot, wire_qs)
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(calls_to_make)) as pool:
            fut_by_slot = {
                slot: pool.submit(_invoke_slot, slot, pruned_slot, wire_qs)
                for slot, pruned_slot, wire_qs in calls_to_make
            }
            concurrent.futures.wait(fut_by_slot.values())
            unexpected: BaseException | None = None
            for slot, _, _ in calls_to_make:
                try:
                    outcomes_by_slot[slot] = fut_by_slot[slot].result()
                except BaseException as exc:  # pragma: no cover - unexpected non-domain error
                    if unexpected is None:
                        unexpected = exc
        exit5_outcomes = [
            outcomes_by_slot[slot]
            for slot, _, _ in calls_to_make
            if slot in outcomes_by_slot and outcomes_by_slot[slot].error_exit_code == 5
        ]
        if exit5_outcomes:
            worst5 = min(exit5_outcomes, key=lambda o: 0 if o.error_code == "request_was_stored" else 1)
            assert worst5.error_code is not None
            return _abort(5, worst5.error_code, worst5.diagnostic, serving="", ret="", req_id="", usage=None)
        if unexpected is not None:
            raise unexpected

    failed_outcomes = [
        outcomes_by_slot[slot]
        for slot, _, _ in calls_to_make
        if outcomes_by_slot[slot].error_exit_code is not None
    ]
    if failed_outcomes:
        worst = min(
            failed_outcomes,
            key=lambda o: (
                _EXIT_CODE_PRIORITY.get(o.error_exit_code or 4, 99),
                0 if o.error_code == "request_was_stored" else 1,
            ),
        )
        assert worst.error_exit_code is not None and worst.error_code is not None
        if worst.error_exit_code == 5:
            return _abort(5, worst.error_code, worst.diagnostic, serving="", ret="", req_id="", usage=None)
        return _abort(
            worst.error_exit_code, worst.error_code, worst.diagnostic,
            serving=worst.serving_model, ret=worst.retention, req_id=worst.request_id, usage=worst.usage,
        )

    cat_verdicts: dict[str, CategoryVerdict] = {}
    for slot in selected_slots:
        sp, bands, pkt = specs[slot], thresholds.for_category(slot), prepared_packets[slot]
        if slot == "promise-match" and promise_empty:
            cat_verdicts[slot] = CategoryVerdict(
                slot, f"{CHECK_NAME_PREFIX}{slot}", sp.spec_id, sp.question_spec_hash,
                "block", "failure", candidate_tree, pkt.packet_sha256, "",
                bands, (), "empty_done_when_criteria", "no approved Done when criteria provided; failing closed",
                request_id="",
            )
            continue
        outcome = outcomes_by_slot[slot]
        assert outcome.resp is not None
        resp = outcome.resp
        qvs_list: list[QuestionVerdict] = []
        for entry in slot_q_meta[slot]:
            qid = str(entry["question_id"])
            ans = resp.answers.get(qid)
            vmap = entry["verdict_map"]
            is_suff = vmap.get("false") == "unsure"
            raw_prob: Any = ans.get("noul") if (isinstance(ans, Mapping) and ans.get("type") in (None, "noul")) else None
            prob, band, conclusion, err_code = classify_noul_probability(raw_prob, bands, verdict_map=vmap)
            diag = f"malformed or missing noul probability for {qid}" if err_code else ""
            qvs_list.append(
                QuestionVerdict(
                    qid, str(entry["spec_question_id"]), slot, prob, band, conclusion, bands,
                    entry["criterion_index"], entry["criterion_text"], err_code, diag,
                    is_sufficiency_gate=is_suff,
                )
            )
        qvs = tuple(qvs_list)
        band, conclusion = aggregate_strict_and(qvs)
        bad_q = next((q for q in qvs if q.error_code is not None), None)
        c_err, c_diag = (bad_q.error_code, bad_q.diagnostic) if bad_q else (None, "")
        cat_verdicts[slot] = CategoryVerdict(
            slot, f"{CHECK_NAME_PREFIX}{slot}", sp.spec_id, sp.question_spec_hash,
            band, conclusion, candidate_tree, pkt.packet_sha256, resp.serving_model,
            bands, qvs, c_err, c_diag, request_id=resp.request_id,
        )

    suite_usage: dict[str, Any] = {}
    retentions: list[str] = []
    suite_request_id = ""
    suite_serving_model = ""
    for slot, _, _ in calls_to_make:
        resp = outcomes_by_slot[slot].resp
        assert resp is not None
        suite_serving_model = resp.serving_model
        retentions.append(resp.retention)
        if resp.request_id:
            suite_request_id = resp.request_id
        for k, v in resp.usage.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                suite_usage[k] = suite_usage.get(k, 0) + v
    suite_retention = "zero" if (retentions and all(r == "zero" for r in retentions)) else ("not-stored" if retentions else "")

    all_ok = all(cv.check_conclusion == "success" for cv in cat_verdicts.values())
    first_err = next((cv.error_code for cv in cat_verdicts.values() if cv.error_code), None)
    run_id = _emit_run_telemetry(
        telemetry, pruned=suite_packet, candidate_tree=candidate_tree, diff_files=diff_files,
        evidence=deterministic_evidence, run_context=run_context, fallback_reason=first_err,
    )
    if telemetry is not None:
        mode = execution_mode.strip() if isinstance(execution_mode, str) and execution_mode.strip() else "shadow"
        for slot in selected_slots:
            if slot not in outcomes_by_slot:
                continue
            outcome = outcomes_by_slot[slot]
            assert outcome.resp is not None
            resp = outcome.resp
            sp = specs[slot]
            pkt = prepared_packets[slot]
            slot_qs = cat_verdicts[slot].questions
            per_q_tok = int(resp.usage.get("input_tokens") or 0) // max(1, len(slot_qs))
            for qv in slot_qs:
                if qv.probability is None:
                    continue
                telemetry.record_inference(
                    prediction_id=f"{run_id}:{qv.question_id}", run_id=run_id, packet_hash=pkt.packet_sha256,
                    spec_id=sp.spec_id, question_spec_hash=sp.question_spec_hash, question_id=qv.question_id,
                    question_type="noul", serving_model_id=resp.serving_model, retention_header=resp.retention,
                    request_id=resp.request_id, probs={"yes": qv.probability, "no": max(0.0, min(1.0, 1.0 - qv.probability))},
                    execution_mode=mode, thresholds_applied=qv.thresholds.to_dict(), hardened_decision=qv.band,
                    abstained=(qv.band == "unsure"), latency_ms=outcome.latency_ms, http_status=resp.http_status,
                    retry_count=max(0, resp.attempts - 1), input_tokens=per_q_tok,
                    cost_microcents=per_q_tok * MICROCENTS_PER_INPUT_TOKEN,
                )

    return NoulSuiteResult(
        all_ok, 0 if all_ok else 1, candidate_tree, suite_packet.packet_sha256, suite_packet.slicing_spec_id,
        suite_packet.slicing_spec_hash, suite_serving_model, thresholds.calibrated_model, suite_retention,
        suite_request_id, cat_verdicts, suite_usage, first_err,
        next((cv.diagnostic for cv in cat_verdicts.values() if cv.diagnostic), ""),
    )
