"""Surviving-mutant choice triage check with zero-mutant short-circuit (#81)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import math
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

try:
    from . import (
        checks as checks_mod,
        client as client_mod,
        mutant_prefilter as prefilter_mod,
        packet as packet_mod,
        principles_lint as lint_mod,
        privacy as privacy_mod,
        spec as spec_mod,
        telemetry as telemetry_mod,
    )
except ImportError:  # pragma: no cover - direct sys.path import
    import checks as checks_mod  # type: ignore[no-redef]
    import client as client_mod  # type: ignore[no-redef]
    import mutant_prefilter as prefilter_mod  # type: ignore[no-redef]
    import packet as packet_mod  # type: ignore[no-redef]
    import principles_lint as lint_mod  # type: ignore[no-redef]
    import privacy as privacy_mod  # type: ignore[no-redef]
    import spec as spec_mod  # type: ignore[no-redef]
    import telemetry as telemetry_mod  # type: ignore[no-redef]

CATEGORY_SLOT = "mutant-triage"
CHECK_NAME = f"{checks_mod.CHECK_NAME_PREFIX}{CATEGORY_SLOT}"
DEFAULT_SPEC_PATH = Path(__file__).resolve().parent / "specs" / "mutant-triage.json"
DEFAULT_SLICING_SPEC_ID = "bouncer-mutant-packet-v1"
DEFAULT_MAX_MUTANT_PACKET_BYTES = 32_000
REQUIRED_MUTANT_OPTIONS: tuple[str, ...] = (
    "real_test_gap",
    "equivalent_mutant",
    "unreachable_code",
    "uncertain",
)
RUNTIME_CONSENSUS_CONTROL_KIND = "runtime_option_order_consensus"
_EXIT_CODE_PRIORITY: dict[int, int] = {5: 0, 3: 1, 4: 2, 2: 3}
PathLike = Union[str, Path]


@dataclass(frozen=True)
class _CallOutcome:
    variant: str
    resp: client_mod.DecisionResponse | None = None
    latency_ms: float = 0.0
    api_call_counted: bool = False
    error_exit_code: int | None = None
    error_code: str | None = None
    diagnostic: str = ""
    serving_model: str = ""
    retention: str = ""


@dataclass(frozen=True)
class MutantVerdict:
    mutant_id: str
    file_path: str
    candidate_tree: str
    packet_sha256: str
    option_order: tuple[str, ...]
    chosen_option: str | None
    top_probability: float | None
    probabilities: dict[str, float]
    band: str
    check_conclusion: str
    thresholds: checks_mod.ConfidenceBands
    serving_model: str
    request_id: str
    error_code: str | None = None
    diagnostic: str = ""
    reversed_option_order: tuple[str, ...] = ()
    reversed_chosen_option: str | None = None
    reversed_top_probability: float | None = None
    reversed_probabilities: dict[str, float] = field(default_factory=dict)
    reversed_request_id: str = ""
    delta_prob_l1: float | None = None
    max_l1_shift: float | None = None
    decision_flipped: bool = False
    l1_shift_exceeded: bool = False
    consensus_reason: str = ""
    decision_source: str = prefilter_mod.GLIDE_DECISION_SOURCE
    prefilter_rule: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "option_order": list(self.option_order),
            "probabilities": dict(self.probabilities),
            "thresholds": self.thresholds.to_dict(),
            "reversed_option_order": list(self.reversed_option_order),
            "reversed_probabilities": dict(self.reversed_probabilities),
        }


@dataclass(frozen=True)
class MutantTriageResult:
    ok: bool
    exit_code: int
    category: str
    check_name: str
    spec_id: str
    question_spec_hash: str
    band: str
    check_conclusion: str
    short_circuited: bool
    api_calls: int
    candidate_tree: str
    serving_model: str
    expected_model: str
    retention: str
    thresholds: checks_mod.ConfidenceBands
    mutants: tuple[MutantVerdict, ...]
    usage: dict[str, Any]
    error_code: str | None = None
    diagnostic: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "thresholds": self.thresholds.to_dict(),
            "mutants": [m.to_dict() for m in self.mutants],
            "usage": dict(self.usage),
        }


@dataclass(frozen=True)
class ConsensusDecision:
    band: str
    check_conclusion: str
    chosen_option: str | None
    canonical_choice: str | None
    canonical_top_probability: float | None
    canonical_probabilities: dict[str, float]
    canonical_band: str
    reversed_choice: str | None
    reversed_top_probability: float | None
    reversed_probabilities: dict[str, float]
    reversed_band: str
    delta_prob_l1: float | None
    max_l1_shift: float
    decision_flipped: bool
    l1_shift_exceeded: bool
    consensus_reason: str
    error_code: str | None = None
    diagnostic: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "canonical_probabilities": dict(self.canonical_probabilities),
            "reversed_probabilities": dict(self.reversed_probabilities),
        }


def extract_choice_options(question: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Extract ordered (option_key, label) pairs from a choice question object."""
    raw = question.get("options")
    out: list[tuple[str, str]] = []
    if isinstance(raw, Mapping):
        for key, val in raw.items():
            if isinstance(val, Mapping):
                out.append((str(key), str(val.get("label", val.get("description", key)))))
            else:
                out.append((str(key), str(val)))
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for item in raw:
            if isinstance(item, Mapping):
                key = str(item.get("key", item.get("id", "")))
                out.append((key, str(item.get("label", item.get("description", key)))))
            else:
                out.append((str(item), str(item)))
    return out


def load_mutant_triage_spec(spec_path: Union[PathLike, None] = None) -> spec_mod.QuestionSpec:
    """Load and lint the mutant-triage choice QuestionSpec fail-closed."""
    path = Path(spec_path) if spec_path is not None else DEFAULT_SPEC_PATH
    qspec = spec_mod.load_spec_file(path)
    report = lint_mod.lint_spec(qspec)
    if not report.passed:
        raise checks_mod.SpecLintError(qspec.spec_id, report.violations)
    if qspec.category_slot != CATEGORY_SLOT or qspec.calibrated_model != client_mod.PINNED_SERVING_MODEL:
        raise spec_mod.SpecValidationError(f"spec {qspec.spec_id!r} slot/model mismatch for {CATEGORY_SLOT!r}")
    if qspec.shape != "choice" or len(qspec.questions) != 1 or qspec.questions[0].get("type") != "choice":
        raise spec_mod.SpecValidationError(f"spec {qspec.spec_id!r} must define a single choice question")
    opts = extract_choice_options(qspec.questions[0])
    opt_keys = [k for k, _ in opts]
    if len(opt_keys) != len(set(opt_keys)) or set(opt_keys) != set(REQUIRED_MUTANT_OPTIONS):
        raise spec_mod.SpecValidationError(
            f"spec {qspec.spec_id!r} choice options must match {list(REQUIRED_MUTANT_OPTIONS)}"
        )
    vmap = qspec.questions[0].get("verdict_map", qspec.policy.get("verdict_map"))
    if not isinstance(vmap, Mapping) or set(vmap.keys()) != set(opt_keys):
        raise spec_mod.SpecValidationError(f"spec {qspec.spec_id!r} verdict_map must cover all choice options")
    if vmap.get("real_test_gap") != "block" or vmap.get("uncertain") != "unsure":
        raise spec_mod.SpecValidationError(
            f"spec {qspec.spec_id!r} must map real_test_gap->block and uncertain->unsure"
        )
    return qspec


def resolve_option_order(
    spec_options: Sequence[tuple[str, str]],
    option_order: Sequence[str] | None = None,
) -> tuple[str, ...]:
    """Validate and return an option key permutation."""
    default_keys = tuple(k for k, _ in spec_options)
    if option_order is None:
        return default_keys
    if isinstance(option_order, (str, bytes)) or not isinstance(option_order, Sequence):
        raise client_mod.BadRequestError("option_order must be a sequence of option keys", error_code="invalid_option_order")
    order = tuple(str(k) for k in option_order)
    if len(order) != len(default_keys) or len(set(order)) != len(order) or set(order) != set(default_keys):
        raise client_mod.BadRequestError(
            f"option_order must be a permutation of {list(default_keys)}", error_code="invalid_option_order"
        )
    return order


def compose_mutant_policy(qspec: spec_mod.QuestionSpec, option_order: Sequence[str]) -> str:
    """Build compact policy text including option definitions in the requested order."""
    opt_map = dict(extract_choice_options(qspec.questions[0]))
    opt_lines = "\n".join(f"- {k}: {opt_map[k].strip()}" for k in option_order)
    combined = (
        f"[mutant-triage]\n{str(qspec.policy['rubric']).strip()}\n"
        f"Options:\n{opt_lines}\n"
        f"Pass example: {str(qspec.policy['positive_example']).strip()}\n"
        f"Block example: {str(qspec.policy['negative_example']).strip()}"
    )
    if len(combined.split()) > packet_mod.MAX_POLICY_WORDS:
        raise packet_mod.PacketBuildError(
            f"mutant-triage policy exceeds {packet_mod.MAX_POLICY_WORDS} words ({len(combined.split())})"
        )
    return combined


def build_mutant_packet(
    *,
    policy: str,
    candidate_tree: str,
    mutant: Mapping[str, Any],
    private_markers: Sequence[str] = (),
    max_packet_bytes: int = DEFAULT_MAX_MUTANT_PACKET_BYTES,
    slicing_spec_id: str = DEFAULT_SLICING_SPEC_ID,
) -> packet_mod.PrunedPacket:
    """Build a minimal bounded sanitized XML packet for a single surviving mutant."""
    if not isinstance(mutant, Mapping):
        raise packet_mod.PacketBuildError("each surviving mutant must be a mapping")
    if max_packet_bytes <= 0 or max_packet_bytes > packet_mod.MAX_ALLOWED_PACKET_BYTES:
        raise packet_mod.PacketBuildError(f"max_packet_bytes must be between 1 and {packet_mod.MAX_ALLOWED_PACKET_BYTES}")
    if not isinstance(slicing_spec_id, str) or not slicing_spec_id.strip():
        raise packet_mod.PacketBuildError("slicing_spec_id must be a non-empty string")
    if not isinstance(policy, str) or not policy.strip() or len(policy.split()) > packet_mod.MAX_POLICY_WORDS:
        raise packet_mod.PacketBuildError(f"policy must be non-empty and <= {packet_mod.MAX_POLICY_WORDS} words")

    markers = tuple(
        dict.fromkeys(
            list(packet_mod.PRIVATE_FORBIDDEN_MARKERS)
            + [str(m).strip() for m in private_markers if len(str(m).strip()) >= 4]
        )
    )
    low_markers = tuple(m.lower() for m in markers)

    raw_id = mutant.get("mutant_id")
    raw_path = mutant.get("file_path")
    raw_diff = mutant.get("mutant_diff")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise packet_mod.PacketBuildError("mutant.mutant_id must be a non-empty string")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise packet_mod.PacketBuildError("mutant.file_path must be a non-empty string")
    if not isinstance(raw_diff, str) or not raw_diff.strip():
        raise packet_mod.PacketBuildError("mutant.mutant_diff must be a non-empty string")

    mutant_id = raw_id.strip()
    file_path = raw_path.strip()
    if packet_mod._has_marker(mutant_id, low_markers) or packet_mod._should_drop_path(file_path, raw_diff, low_markers):
        raise packet_mod.PacketBuildError("mutant references a forbidden or private path/marker")

    raw_fn = mutant.get("enclosing_function", "")
    if not isinstance(raw_fn, str):
        raise packet_mod.PacketBuildError("mutant.enclosing_function must be a string")
    raw_tests = mutant.get("relevant_tests", "")
    if isinstance(raw_tests, str):
        tests_str = raw_tests
    elif isinstance(raw_tests, Sequence) and not isinstance(raw_tests, (bytes, bytearray)):
        if any(not isinstance(t, str) for t in raw_tests):
            raise packet_mod.PacketBuildError("mutant.relevant_tests items must be strings")
        tests_str = "\n---\n".join(t.strip() for t in raw_tests if t.strip())
    else:
        raise packet_mod.PacketBuildError("mutant.relevant_tests must be a string or sequence of strings")

    stripped_policy = packet_mod._strip_forbidden(policy.strip(), low_markers).strip()
    if not stripped_policy:
        raise packet_mod.PacketBuildError("policy is empty after stripping forbidden lines")
    stripped_diff = packet_mod._strip_forbidden(raw_diff, low_markers)
    stripped_fn = packet_mod._strip_forbidden(raw_fn, low_markers)
    stripped_tests = packet_mod._strip_forbidden(tests_str, low_markers)
    raw_diff_bytes = len(raw_diff.encode("utf-8"))

    spec_hash = hashlib.sha256(
        json.dumps(
            {
                "slicing_spec_id": slicing_spec_id,
                "max_packet_bytes": max_packet_bytes,
                "max_policy_words": packet_mod.MAX_POLICY_WORDS,
                "fields": ["policy", "mutant_metadata", "mutant_diff", "enclosing_function", "relevant_tests"],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    c_policy = packet_mod._xml_escape(stripped_policy)

    def _render(diff_xml: str, fn_xml: str, tests_xml: str) -> str:
        return (
            f'<mutant_packet slicing_spec_id="{packet_mod._xml_escape(slicing_spec_id)}" '
            f'slicing_spec_hash="{spec_hash}" candidate_tree="{packet_mod._xml_escape(candidate_tree)}">\n'
            f"<policy>{c_policy}</policy>\n"
            f'<mutant_metadata mutant_id="{packet_mod._xml_escape(mutant_id)}" '
            f'file_path="{packet_mod._xml_escape(file_path)}"/>\n'
            f"<mutant_diff>{diff_xml}</mutant_diff>\n"
            f"<enclosing_function>{fn_xml}</enclosing_function>\n"
            f"<relevant_tests>{tests_xml}</relevant_tests>\n"
            f"</mutant_packet>"
        )

    base_bytes = len(_render("", "", "").encode("utf-8"))
    if base_bytes > max_packet_bytes:
        raise packet_mod.PacketBuildError(
            f"mutant packet envelope ({base_bytes} bytes) exceeds max_packet_bytes ({max_packet_bytes})"
        )

    budget = max_packet_bytes - base_bytes
    diff_cap = max(64, (budget * 30) // 100)
    fn_cap = max(64, (budget * 35) // 100)

    e_diff, t1 = packet_mod._truncate_utf8(packet_mod._xml_escape(stripped_diff), min(diff_cap, budget))
    rem_after_diff = max(0, budget - len(e_diff.encode("utf-8")))
    e_fn, t2 = packet_mod._truncate_utf8(packet_mod._xml_escape(stripped_fn), min(fn_cap, rem_after_diff))
    rem_after_fn = max(0, rem_after_diff - len(e_fn.encode("utf-8")))
    e_tests, t3 = packet_mod._truncate_utf8(packet_mod._xml_escape(stripped_tests), rem_after_fn)

    xml_text = _render(e_diff, e_fn, e_tests)
    xml_bytes = xml_text.encode("utf-8")
    if len(xml_bytes) > max_packet_bytes:
        raise packet_mod.PacketBuildError(
            f"mutant packet ({len(xml_bytes)} bytes) exceeds max_packet_bytes ({max_packet_bytes})"
        )
    try:
        ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise packet_mod.PacketBuildError("generated mutant packet XML failed well-formedness check") from exc

    return packet_mod.PrunedPacket(
        xml=xml_text,
        packet_sha256=hashlib.sha256(xml_bytes).hexdigest(),
        slicing_spec_id=slicing_spec_id,
        slicing_spec_hash=spec_hash,
        raw_diff_bytes=raw_diff_bytes,
        packet_bytes=len(xml_bytes),
        packet_tokens_est=(len(xml_bytes) + 3) // 4,
        was_truncated=(t1 or t2 or t3),
        dropped_files=(),
    )


def classify_choice_answer(
    raw_answer: Any,
    *,
    allowed_options: Sequence[str],
    verdict_map: Mapping[str, str],
    thresholds: checks_mod.ConfidenceBands,
) -> tuple[str | None, float | None, dict[str, float], str, str, str | None, str]:
    """Classify a Fastino GLiDE choice answer fail-closed with 3-band thresholds."""
    if not isinstance(raw_answer, Mapping) or raw_answer.get("type") not in (None, "choice"):
        return None, None, {}, "unsure", "failure", "malformed_choice_response", "missing or non-choice answer object"

    allowed_set = set(allowed_options)
    raw_probs = raw_answer.get("probabilities")
    if not isinstance(raw_probs, Mapping) or not raw_probs:
        return None, None, {}, "unsure", "failure", "malformed_probabilities", "choice answer missing probabilities mapping"

    clean_probs: dict[str, float] = {}
    for key, val in raw_probs.items():
        if not isinstance(key, str) or key not in allowed_set:
            return None, None, {}, "unsure", "failure", "unrecognized_option", f"unrecognized option key in probabilities: {key!r}"
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            return None, None, {}, "unsure", "failure", "malformed_probabilities", f"non-numeric probability for {key!r}"
        try:
            fv = float(val)
        except OverflowError:
            return None, None, {}, "unsure", "failure", "malformed_probabilities", f"overflowing probability for {key!r}"
        if not math.isfinite(fv) or fv < 0.0 or fv > 1.0:
            return None, None, {}, "unsure", "failure", "malformed_probabilities", f"out-of-range probability for {key!r}: {fv}"
        clean_probs[key] = fv

    if set(clean_probs.keys()) != allowed_set:
        return None, None, {}, "unsure", "failure", "malformed_probabilities", "probabilities missing expected option keys"

    prob_sum = sum(clean_probs.values())
    if abs(prob_sum - 1.0) > 1e-2:
        return None, None, {}, "unsure", "failure", "malformed_probabilities", f"probabilities sum to {prob_sum:.6f}, expected ~1.0"

    raw_choice = raw_answer.get("choice")
    if not isinstance(raw_choice, str) or raw_choice not in allowed_set:
        return None, None, clean_probs, "unsure", "failure", "unrecognized_option", f"unrecognized choice option: {raw_choice!r}"

    top_prob = clean_probs[raw_choice]
    max_prob = max(clean_probs.values())
    if top_prob + 1e-9 < max_prob:
        return (
            raw_choice,
            top_prob,
            clean_probs,
            "unsure",
            "failure",
            "inconsistent_choice_probabilities",
            f"choice {raw_choice!r} ({top_prob:.4f}) is below max probability ({max_prob:.4f})",
        )

    mapped = verdict_map.get(raw_choice)
    if mapped not in ("pass", "block", "unsure"):
        return raw_choice, top_prob, clean_probs, "unsure", "failure", "unrecognized_option", f"unmapped choice option: {raw_choice!r}"

    if raw_choice == "uncertain" or mapped == "unsure":
        return raw_choice, top_prob, clean_probs, "unsure", "failure", None, ""
    if top_prob < thresholds.pass_min:
        return raw_choice, top_prob, clean_probs, "unsure", "failure", None, ""
    if mapped == "block":
        return raw_choice, top_prob, clean_probs, "block", "failure", None, ""
    return raw_choice, top_prob, clean_probs, "pass", "success", None, ""


def compute_prob_l1(probs_a: Mapping[str, float], probs_b: Mapping[str, float]) -> float:
    """Compute deterministic L1 distance sum_k |p_a(k) - p_b(k)| between two probability mappings."""
    if not isinstance(probs_a, Mapping) or not isinstance(probs_b, Mapping):
        raise ValueError("probs_a and probs_b must be mappings")
    keys = set(probs_a.keys()) | set(probs_b.keys())
    if any(not isinstance(k, str) or not k.strip() for k in keys):
        raise ValueError("probability keys must be non-empty strings")
    total = 0.0
    for key in sorted(keys):
        raw_a = probs_a.get(key, 0.0)
        raw_b = probs_b.get(key, 0.0)
        if isinstance(raw_a, bool) or not isinstance(raw_a, (int, float)):
            raise ValueError(f"non-numeric probability in probs_a for {key!r}")
        if isinstance(raw_b, bool) or not isinstance(raw_b, (int, float)):
            raise ValueError(f"non-numeric probability in probs_b for {key!r}")
        try:
            fa = float(raw_a)
            fb = float(raw_b)
        except OverflowError as exc:
            raise ValueError(f"probability overflows float for {key!r}") from exc
        if not (math.isfinite(fa) and math.isfinite(fb) and 0.0 <= fa <= 1.0 and 0.0 <= fb <= 1.0):
            raise ValueError(f"probability out of [0.0, 1.0] for {key!r}: {fa}, {fb}")
        total += abs(fa - fb)
    return 0.0 if total == 0.0 else total


def perturbation_spec_hash(
    canonical_order: Sequence[str],
    perturbed_order: Sequence[str],
    *,
    op: str = "reverse_option_order",
) -> str:
    """Return a deterministic SHA-256 hex digest identifying an option-order perturbation."""
    if isinstance(canonical_order, (str, bytes, bytearray)) or not isinstance(canonical_order, Sequence) or not canonical_order:
        raise ValueError("canonical_order must be a non-empty sequence of strings")
    if isinstance(perturbed_order, (str, bytes, bytearray)) or not isinstance(perturbed_order, Sequence) or not perturbed_order:
        raise ValueError("perturbed_order must be a non-empty sequence of strings")
    if not isinstance(op, str) or not op.strip():
        raise ValueError("op must be a non-empty string")
    if any(not isinstance(k, str) or not k.strip() for k in canonical_order):
        raise ValueError("canonical_order items must be non-empty strings")
    if any(not isinstance(k, str) or not k.strip() for k in perturbed_order):
        raise ValueError("perturbed_order items must be non-empty strings")
    payload = {
        "op": op.strip(),
        "canonical_order": list(canonical_order),
        "perturbed_order": list(perturbed_order),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def resolve_dual_order_consensus(
    canonical_answer: Any,
    reversed_answer: Any,
    *,
    allowed_options: Sequence[str],
    verdict_map: Mapping[str, str],
    thresholds: checks_mod.ConfidenceBands,
    max_l1_shift: float | None = None,
) -> ConsensusDecision:
    """Resolve canonical and reversed choice answers with strict same-class and L1-shift consensus."""
    if not isinstance(thresholds, checks_mod.ConfidenceBands):
        raise checks_mod.ThresholdPolicyError("thresholds must be a ConfidenceBands instance")
    fp = checks_mod._parse_bands({"block_max": thresholds.block_max, "pass_min": thresholds.pass_min}, "thresholds").pass_min
    raw_l1 = thresholds.max_l1_shift if max_l1_shift is None else max_l1_shift
    if raw_l1 is None:
        raise checks_mod.ThresholdPolicyError("max_l1_shift must be configured for dual-order consensus")
    eff_max_l1 = checks_mod._validate_max_l1_shift(raw_l1, "max_l1_shift")
    if (
        isinstance(allowed_options, (str, bytes, bytearray))
        or not isinstance(allowed_options, Sequence)
        or not allowed_options
        or any(not isinstance(k, str) or not k.strip() for k in allowed_options)
    ):
        raise ValueError("allowed_options must be a non-empty sequence of non-empty strings")
    if not isinstance(verdict_map, Mapping):
        raise ValueError("verdict_map must be a mapping")

    c_choice, c_top, c_probs, c_band, _, c_err, c_diag = classify_choice_answer(
        canonical_answer, allowed_options=allowed_options, verdict_map=verdict_map, thresholds=thresholds,
    )
    r_choice, r_top, r_probs, r_band, _, r_err, r_diag = classify_choice_answer(
        reversed_answer, allowed_options=allowed_options, verdict_map=verdict_map, thresholds=thresholds,
    )

    allowed_set = set(allowed_options)
    delta_l1: float | None = (
        compute_prob_l1(c_probs, r_probs)
        if (set(c_probs.keys()) == allowed_set and set(r_probs.keys()) == allowed_set)
        else None
    )
    l1_exceeded = (delta_l1 > eff_max_l1) if delta_l1 is not None else False
    flipped = (c_choice != r_choice) or (c_band != r_band) if (c_choice is not None and r_choice is not None) else False

    def _decision(
        band: str, conclusion: str, chosen: str | None, reason: str,
        error_code: str | None = None, diagnostic: str = "",
    ) -> ConsensusDecision:
        return ConsensusDecision(
            band=band, check_conclusion=conclusion, chosen_option=chosen,
            canonical_choice=c_choice, canonical_top_probability=c_top, canonical_probabilities=c_probs, canonical_band=c_band,
            reversed_choice=r_choice, reversed_top_probability=r_top, reversed_probabilities=r_probs, reversed_band=r_band,
            delta_prob_l1=delta_l1, max_l1_shift=eff_max_l1, decision_flipped=flipped, l1_shift_exceeded=l1_exceeded,
            consensus_reason=reason, error_code=error_code, diagnostic=diagnostic,
        )

    if c_err is not None or r_err is not None:
        if c_err is not None and r_err is not None:
            err_code, diag = c_err, f"canonical: {c_diag}; reversed: {r_diag}"
        elif c_err is not None:
            err_code, diag = c_err, f"canonical: {c_diag}"
        else:
            err_code, diag = r_err, f"reversed: {r_diag}"
        return _decision("unsure", "failure", None, "malformed_answer", err_code, diag)

    assert c_choice is not None and r_choice is not None and c_top is not None and r_top is not None and delta_l1 is not None

    if c_choice != r_choice:
        return _decision(
            "unsure", "failure", None, "order_disagreement",
            diagnostic=f"order disagreement: canonical={c_choice!r} vs reversed={r_choice!r} (delta_prob_l1={delta_l1:.4f})",
        )
    mapped = verdict_map.get(c_choice)
    if c_choice == "uncertain" or mapped == "unsure":
        return _decision("unsure", "failure", c_choice, "agreed_uncertain")
    if c_top < fp or r_top < fp:
        return _decision(
            "unsure", "failure", c_choice, "low_confidence",
            diagnostic=f"below pass_min ({fp:.2f}): canonical={c_top:.4f}, reversed={r_top:.4f} (delta_prob_l1={delta_l1:.4f})",
        )
    if l1_exceeded:
        return _decision(
            "unsure", "failure", c_choice, "l1_shift_exceeded",
            diagnostic=f"L1 probability shift {delta_l1:.4f} exceeds max_l1_shift {eff_max_l1:.4f}",
        )
    if mapped == "block":
        return _decision("block", "failure", c_choice, "agreed_block")
    if mapped == "pass":
        return _decision("pass", "success", c_choice, "agreed_pass")
    return _decision("unsure", "failure", None, "malformed_answer", "unrecognized_option", f"unmapped choice option: {c_choice!r}")


def aggregate_mutant_verdicts(verdicts: Sequence[MutantVerdict]) -> tuple[str, str]:
    """Deterministic strict-AND aggregation across surviving-mutant verdicts."""
    if not verdicts:
        return "block", "failure"
    if all(v.band == "pass" and v.check_conclusion == "success" for v in verdicts):
        return "pass", "success"
    return ("block", "failure") if any(v.band == "block" for v in verdicts) else ("unsure", "failure")


def _emit_run_telemetry(
    writer: telemetry_mod.TelemetryWriter | None,
    *,
    candidate_tree: str,
    slicing_spec_id: str,
    slicing_spec_hash: str,
    packet_hash: str,
    raw_diff_bytes: int,
    packet_bytes: int,
    packet_tokens_est: int,
    was_truncated: bool,
    mutant_count: int,
    evidence: Mapping[str, Any] | None,
    run_context: Mapping[str, Any] | None,
    fallback_reason: str | None,
) -> str:
    ctx = dict(run_context) if run_context else {}
    ctx_run = str(ctx.get("run_id") or "").strip()
    ev_run = evidence["run_id"].strip() if isinstance(evidence, Mapping) and isinstance(evidence.get("run_id"), str) else ""
    run_id = ctx_run or ev_run or f"mutant-{packet_hash[:12]}"
    if writer is None:
        return run_id
    writer.record_run(
        run_id=run_id,
        repo=str(ctx.get("repo", "unknown")),
        pr_number=int(ctx.get("pr_number", 0)),
        base_sha=str(ctx.get("base_sha", "")),
        head_sha=str(ctx.get("head_sha", "")),
        candidate_tree=candidate_tree,
        judge_git_sha=str(ctx.get("judge_git_sha", "")),
        slicing_spec_id=slicing_spec_id,
        slicing_spec_hash=slicing_spec_hash,
        packet_hash=packet_hash,
        raw_diff_bytes=raw_diff_bytes,
        packet_bytes=packet_bytes,
        packet_tokens_est=packet_tokens_est,
        was_truncated=was_truncated,
        dropped_file_count=0,
        fallback_reason=fallback_reason,
        files_changed=int(ctx.get("files_changed", mutant_count)),
        lines_added=int(ctx.get("lines_added", 0)),
        lines_deleted=int(ctx.get("lines_deleted", 0)),
        author_kind=str(ctx.get("author_kind", "unknown")),
        deterministic_checks_status=str(ctx.get("deterministic_checks_status", "pass")),
    )
    return run_id


def _fail_closed_result(
    *,
    exit_code: int,
    error_code: str,
    diagnostic: str,
    candidate_tree: str,
    qspec: spec_mod.QuestionSpec | None = None,
    thresholds: checks_mod.ThresholdPolicy | None = None,
    api_calls: int = 0,
    serving_model: str = "",
    retention: str = "",
    usage: Mapping[str, Any] | None = None,
) -> MutantTriageResult:
    bands = thresholds.for_category(CATEGORY_SLOT) if thresholds is not None else checks_mod.ConfidenceBands(0.15, 0.85)
    return MutantTriageResult(
        ok=False,
        exit_code=exit_code,
        category=CATEGORY_SLOT,
        check_name=CHECK_NAME,
        spec_id=qspec.spec_id if qspec is not None else "",
        question_spec_hash=qspec.question_spec_hash if qspec is not None else "",
        band="unsure" if exit_code in (4, 5) else "block",
        check_conclusion="failure",
        short_circuited=False,
        api_calls=api_calls,
        candidate_tree=candidate_tree,
        serving_model=serving_model,
        expected_model=thresholds.calibrated_model if thresholds is not None else client_mod.PINNED_SERVING_MODEL,
        retention=retention,
        thresholds=bands,
        mutants=(),
        usage=dict(usage) if usage else {},
        error_code=error_code,
        diagnostic=diagnostic,
    )


def evaluate_mutant_triage(
    *,
    glide_client: client_mod.FastinoClient,
    deterministic_evidence: Mapping[str, Any] | None,
    surviving_mutants: Sequence[Mapping[str, Any]],
    option_order: Sequence[str] | None = None,
    private_markers: Sequence[str] = (),
    thresholds_path: Union[PathLike, None] = None,
    spec_path: Union[PathLike, None] = None,
    max_packet_bytes: int = DEFAULT_MAX_MUTANT_PACKET_BYTES,
    slicing_spec_id: str = DEFAULT_SLICING_SPEC_ID,
    telemetry: telemetry_mod.TelemetryWriter | None = None,
    run_context: Mapping[str, Any] | None = None,
    execution_mode: str = "shadow",
    dual_order: bool = True,
) -> MutantTriageResult:
    """Triage surviving mutants with zero-mutant short-circuit and optional dual-order consensus."""
    candidate_tree = (
        deterministic_evidence["candidate_tree"].strip()
        if isinstance(deterministic_evidence, Mapping) and isinstance(deterministic_evidence.get("candidate_tree"), str)
        else ""
    )
    thresholds: checks_mod.ThresholdPolicy | None = None
    qspec: spec_mod.QuestionSpec | None = None

    try:
        if not isinstance(dual_order, bool):
            raise client_mod.BadRequestError("dual_order must be a bool", error_code="invalid_dual_order")
        thresholds = checks_mod.load_thresholds(thresholds_path)
        if CATEGORY_SLOT not in thresholds.categories:
            raise checks_mod.ThresholdPolicyError(f"thresholds missing required category {CATEGORY_SLOT!r}")
        bands = thresholds.for_category(CATEGORY_SLOT)
        eff_max_l1_shift: float | None = None
        if dual_order:
            if bands.max_l1_shift is None:
                raise checks_mod.ThresholdPolicyError(
                    f"thresholds category {CATEGORY_SLOT!r} requires max_l1_shift when dual_order=True",
                    error_code="missing_max_l1_shift",
                )
            eff_max_l1_shift = checks_mod._validate_max_l1_shift(
                bands.max_l1_shift, f"categories.{CATEGORY_SLOT}.max_l1_shift"
            )
        qspec = load_mutant_triage_spec(spec_path)
        spec_options = extract_choice_options(qspec.questions[0])
        ordered_keys = resolve_option_order(spec_options, option_order)
        reversed_keys = tuple(reversed(ordered_keys))

        markers = tuple(
            dict.fromkeys(
                list(packet_mod.PRIVATE_FORBIDDEN_MARKERS)
                + [str(m).strip() for m in private_markers if len(str(m).strip()) >= 4]
            )
        )
        safe_evidence = packet_mod._validate_evidence(deterministic_evidence, tuple(m.lower() for m in markers))
        candidate_tree = safe_evidence["candidate_tree"]

        if isinstance(surviving_mutants, (str, bytes)) or not isinstance(surviving_mutants, Sequence):
            raise client_mod.BadRequestError("surviving_mutants must be a sequence of mutant mappings", error_code="invalid_mutants")
        if max_packet_bytes <= 0 or max_packet_bytes > packet_mod.MAX_ALLOWED_PACKET_BYTES:
            raise packet_mod.PacketBuildError(f"max_packet_bytes must be between 1 and {packet_mod.MAX_ALLOWED_PACKET_BYTES}")
    except packet_mod.DeterministicPrerequisiteError as exc:
        return _fail_closed_result(
            exit_code=3, error_code="deterministic_prerequisite_failed", diagnostic=str(exc),
            candidate_tree=candidate_tree, qspec=qspec, thresholds=thresholds,
        )
    except (
        checks_mod.ThresholdPolicyError,
        checks_mod.SpecLintError,
        spec_mod.SpecValidationError,
        packet_mod.PacketBuildError,
        client_mod.BadRequestError,
    ) as exc:
        default_err = "spec_validation_error" if isinstance(exc, spec_mod.SpecValidationError) else "packet_build_error"
        return _fail_closed_result(
            exit_code=exc.exit_code, error_code=getattr(exc, "error_code", default_err), diagnostic=str(exc),
            candidate_tree=candidate_tree, qspec=qspec, thresholds=thresholds,
        )

    # Principle 1: Deterministic short-circuit on zero surviving mutants (0 Fastino API calls).
    if len(surviving_mutants) == 0:
        empty_hash = hashlib.sha256(b"").hexdigest()
        _emit_run_telemetry(
            telemetry,
            candidate_tree=candidate_tree,
            slicing_spec_id=slicing_spec_id,
            slicing_spec_hash=empty_hash,
            packet_hash=empty_hash,
            raw_diff_bytes=0,
            packet_bytes=0,
            packet_tokens_est=0,
            was_truncated=False,
            mutant_count=0,
            evidence=deterministic_evidence,
            run_context=run_context,
            fallback_reason="zero_surviving_mutants",
        )
        return MutantTriageResult(
            ok=True,
            exit_code=0,
            category=CATEGORY_SLOT,
            check_name=CHECK_NAME,
            spec_id=qspec.spec_id,
            question_spec_hash=qspec.question_spec_hash,
            band="pass",
            check_conclusion="success",
            short_circuited=True,
            api_calls=0,
            candidate_tree=candidate_tree,
            serving_model="",
            expected_model=thresholds.calibrated_model,
            retention="",
            thresholds=bands,
            mutants=(),
            usage={},
            error_code=None,
            diagnostic="zero surviving mutants; deterministic short-circuit pass",
        )

    spec_byte_cap = min(max_packet_bytes, int(qspec.state_slice["max_packet_tokens"]) * 4)
    question = qspec.questions[0]
    qid = str(question["id"])
    verdict_map = dict(question.get("verdict_map") or qspec.policy.get("verdict_map") or {})
    opt_map = dict(spec_options)

    def _wire_q(order: Sequence[str]) -> dict[str, dict[str, Any]]:
        return client_mod._validate_wire_questions(
            {qid: {"type": "choice", "instructions": str(question["instructions"]), "criteria": {k: opt_map[k].strip() for k in order}}}
        )

    try:
        policy_text = compose_mutant_policy(qspec, ordered_keys)
        reversed_policy_text = compose_mutant_policy(qspec, reversed_keys) if dual_order else ""
        wire_questions = _wire_q(ordered_keys)
        reversed_wire_questions = _wire_q(reversed_keys) if dual_order else None
        prepared: list[tuple[str, str, Mapping[str, Any], packet_mod.PrunedPacket, packet_mod.PrunedPacket | None]] = []
        for entry in surviving_mutants:
            pkt_kw = dict(candidate_tree=candidate_tree, mutant=entry, private_markers=private_markers, max_packet_bytes=spec_byte_cap, slicing_spec_id=slicing_spec_id)
            pruned_canon = build_mutant_packet(policy=policy_text, **pkt_kw)
            pruned_rev = build_mutant_packet(policy=reversed_policy_text, **pkt_kw) if dual_order else None
            prepared.append((str(entry["mutant_id"]).strip(), str(entry["file_path"]).strip(), entry, pruned_canon, pruned_rev))
    except (packet_mod.PacketBuildError, client_mod.BadRequestError) as exc:
        return _fail_closed_result(
            exit_code=exc.exit_code, error_code=getattr(exc, "error_code", "packet_build_error"), diagnostic=str(exc),
            candidate_tree=candidate_tree, qspec=qspec, thresholds=thresholds,
        )

    combined_packet_hash = hashlib.sha256(
        "\n".join(f"{pc.packet_sha256}:{pr.packet_sha256}" if pr is not None else pc.packet_sha256 for _, _, _, pc, pr in prepared).encode("utf-8")
    ).hexdigest()
    total_raw_diff = sum(pc.raw_diff_bytes for _, _, _, pc, _ in prepared)
    total_packet_bytes = sum(pc.packet_bytes + (pr.packet_bytes if pr is not None else 0) for _, _, _, pc, pr in prepared)
    total_tokens_est = sum(pc.packet_tokens_est + (pr.packet_tokens_est if pr is not None else 0) for _, _, _, pc, pr in prepared)
    any_truncated = any(pc.was_truncated or (pr is not None and pr.was_truncated) for _, _, _, pc, pr in prepared)
    slicing_hash = prepared[0][3].slicing_spec_hash
    pert_hash = perturbation_spec_hash(ordered_keys, reversed_keys, op="reverse_option_order") if dual_order else ""

    verdicts: list[MutantVerdict] = []
    inf_records: list[dict[str, Any]] = []
    ctrl_records: list[dict[str, Any]] = []
    total_usage: dict[str, int] = {}
    retentions: list[str] = []
    api_calls = 0
    last_serving_model = ""

    def _abort(code: int, err: str, diag: str, *, serving: str = "", ret: str = "") -> MutantTriageResult:
        if code != 5:
            _emit_run_telemetry(
                telemetry, candidate_tree=candidate_tree, slicing_spec_id=slicing_spec_id, slicing_spec_hash=slicing_hash,
                packet_hash=combined_packet_hash, raw_diff_bytes=total_raw_diff, packet_bytes=total_packet_bytes,
                packet_tokens_est=total_tokens_est, was_truncated=any_truncated, mutant_count=len(prepared),
                evidence=deterministic_evidence, run_context=run_context, fallback_reason=err,
            )
        return _fail_closed_result(
            exit_code=code, error_code=err, diagnostic=diag, candidate_tree=candidate_tree, qspec=qspec, thresholds=thresholds,
            api_calls=api_calls, serving_model=serving if code != 5 else "", retention=ret if code != 5 else "",
            usage=total_usage if code != 5 else {},
        )

    def _invoke_call(variant: str, xml_state: str, wire_qs: Mapping[str, Any]) -> _CallOutcome:
        t0 = time.monotonic()
        try:
            resp = glide_client.decide(state=xml_state, questions=wire_qs, store=False, require_pinned_model=True)
        except (
            client_mod.RetentionHardStopError, client_mod.ModelDriftError, privacy_mod.PrivacyBlockError,
            client_mod.WirePolicyError, client_mod.RedirectRefusedError, client_mod.ApiTransportError, client_mod.BadRequestError,
        ) as exc:
            counted = not isinstance(exc, (privacy_mod.PrivacyBlockError, client_mod.WirePolicyError, client_mod.BadRequestError))
            diag = f"{checks_mod.RETENTION_HARD_STOP_DIAGNOSTIC}: {exc.error_code}" if isinstance(exc, client_mod.RetentionHardStopError) else str(exc)
            return _CallOutcome(
                variant=variant, latency_ms=(time.monotonic() - t0) * 1000.0, api_call_counted=counted,
                error_exit_code=exc.exit_code, error_code=exc.error_code, diagnostic=diag,
                serving_model=exc.serving_model if isinstance(exc, client_mod.ModelDriftError) else "",
            )
        latency_ms = (time.monotonic() - t0) * 1000.0
        if resp.retention not in client_mod.ALLOWED_RETENTION_VALUES:
            ret_err = "request_was_stored" if str(resp.retention or "").strip().lower() == "stored" else "retention_unconfirmed"
            return _CallOutcome(
                variant=variant, latency_ms=latency_ms, api_call_counted=True, error_exit_code=5, error_code=ret_err,
                diagnostic=f"{checks_mod.RETENTION_HARD_STOP_DIAGNOSTIC}: {ret_err}",
            )
        if resp.serving_model != thresholds.calibrated_model:
            return _CallOutcome(
                variant=variant, latency_ms=latency_ms, api_call_counted=True, error_exit_code=4, error_code="model_drift",
                diagnostic=f"serving model drift: got {resp.serving_model!r}, expected {thresholds.calibrated_model!r}",
                serving_model=resp.serving_model, retention=resp.retention,
            )
        return _CallOutcome(variant=variant, resp=resp, latency_ms=latency_ms, api_call_counted=True)

    def _queue_inference(
        mutant_id: str, variant: str | None, packet_hash: str, resp: client_mod.DecisionResponse,
        probs: Mapping[str, float], band: str, latency_ms: float, extra: Mapping[str, Any] | None = None,
    ) -> None:
        if not probs or abs(sum(probs.values()) - 1.0) > 1e-2:
            return
        inf_records.append({
            "mutant_id": mutant_id, "variant": variant, "packet_hash": packet_hash, "serving_model": resp.serving_model,
            "retention": resp.retention, "request_id": resp.request_id, "probs": dict(probs), "band": band,
            "latency_ms": latency_ms, "http_status": resp.http_status, "retry_count": max(0, resp.attempts - 1),
            "input_tokens": int(resp.usage.get("input_tokens") or 0), "extra": dict(extra) if extra else None,
        })

    for mutant_id, file_path, entry, pruned_canon, pruned_rev in prepared:
        pf = prefilter_mod.evaluate_mutant_prefilter(
            entry,
            packet=pruned_canon,
            was_truncated=(pruned_canon.was_truncated or (pruned_rev is not None and pruned_rev.was_truncated)),
        )
        if pf is not None:
            verdicts.append(MutantVerdict(
                mutant_id=mutant_id, file_path=file_path, candidate_tree=candidate_tree, packet_sha256=pruned_canon.packet_sha256,
                option_order=ordered_keys, chosen_option=pf.chosen_option, top_probability=None, probabilities={},
                band=pf.band, check_conclusion=pf.check_conclusion, thresholds=bands, serving_model="",
                request_id="", error_code=None, diagnostic=pf.diagnostic,
                decision_source=prefilter_mod.PREFILTER_DECISION_SOURCE, prefilter_rule=pf.rule_id,
            ))
            continue
        if dual_order:
            assert pruned_rev is not None and reversed_wire_questions is not None and eff_max_l1_shift is not None
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fut_canon = pool.submit(_invoke_call, "canonical", pruned_canon.xml, wire_questions)
                fut_rev = pool.submit(_invoke_call, "reversed", pruned_rev.xml, reversed_wire_questions)
                concurrent.futures.wait((fut_canon, fut_rev))
                outcomes: list[_CallOutcome] = []
                unexpected: BaseException | None = None
                for fut in (fut_canon, fut_rev):
                    try:
                        outcomes.append(fut.result())
                    except BaseException as exc:  # pragma: no cover - unexpected non-domain error
                        if unexpected is None:
                            unexpected = exc
            api_calls += sum(1 for o in outcomes if o.api_call_counted)
            exit5 = [o for o in outcomes if o.error_exit_code == 5]
            if exit5:
                worst5 = min(exit5, key=lambda o: 0 if o.error_code == "request_was_stored" else 1)
                assert worst5.error_code is not None
                return _abort(5, worst5.error_code, worst5.diagnostic)
            if unexpected is not None:
                raise unexpected
            failed = [o for o in outcomes if o.error_exit_code is not None]
            if failed:
                worst = min(failed, key=lambda o: (_EXIT_CODE_PRIORITY.get(o.error_exit_code or 4, 99), 0 if o.error_code == "request_was_stored" else 1))
                assert worst.error_exit_code is not None and worst.error_code is not None
                return _abort(worst.error_exit_code, worst.error_code, worst.diagnostic, serving=worst.serving_model, ret=worst.retention)

            outcome_canon, outcome_rev = outcomes[0], outcomes[1]
            assert outcome_canon.resp is not None and outcome_rev.resp is not None
            resp_canon, resp_rev = outcome_canon.resp, outcome_rev.resp
            last_serving_model = resp_canon.serving_model
            retentions.extend((resp_canon.retention, resp_rev.retention))
            for resp in (resp_canon, resp_rev):
                for uk, uv in resp.usage.items():
                    if isinstance(uv, (int, float)) and not isinstance(uv, bool):
                        total_usage[uk] = total_usage.get(uk, 0) + int(uv)

            dec = resolve_dual_order_consensus(
                resp_canon.answers.get(qid), resp_rev.answers.get(qid),
                allowed_options=ordered_keys, verdict_map=verdict_map, thresholds=bands, max_l1_shift=eff_max_l1_shift,
            )
            verdicts.append(MutantVerdict(
                mutant_id=mutant_id, file_path=file_path, candidate_tree=candidate_tree, packet_sha256=pruned_canon.packet_sha256,
                option_order=ordered_keys, chosen_option=dec.chosen_option, top_probability=dec.canonical_top_probability,
                probabilities=dec.canonical_probabilities, band=dec.band, check_conclusion=dec.check_conclusion, thresholds=bands,
                serving_model=resp_canon.serving_model, request_id=resp_canon.request_id, error_code=dec.error_code,
                diagnostic=dec.diagnostic, reversed_option_order=reversed_keys, reversed_chosen_option=dec.reversed_choice,
                reversed_top_probability=dec.reversed_top_probability, reversed_probabilities=dec.reversed_probabilities,
                reversed_request_id=resp_rev.request_id, delta_prob_l1=dec.delta_prob_l1, max_l1_shift=dec.max_l1_shift,
                decision_flipped=dec.decision_flipped, l1_shift_exceeded=dec.l1_shift_exceeded, consensus_reason=dec.consensus_reason,
            ))
            _queue_inference(
                mutant_id, "canonical", pruned_canon.packet_sha256, resp_canon, dec.canonical_probabilities, dec.canonical_band,
                outcome_canon.latency_ms,
                {"mutant_id": mutant_id, "variant": "canonical", "option_order": list(ordered_keys), "consensus_band": dec.band, "consensus_reason": dec.consensus_reason},
            )
            _queue_inference(
                mutant_id, "reversed", pruned_rev.packet_sha256, resp_rev, dec.reversed_probabilities, dec.reversed_band,
                outcome_rev.latency_ms,
                {"mutant_id": mutant_id, "variant": "reversed", "option_order": list(reversed_keys), "consensus_band": dec.band, "consensus_reason": dec.consensus_reason},
            )
            if dec.delta_prob_l1 is not None:
                ctrl_records.append({
                    "mutant_id": mutant_id, "delta_prob_l1": dec.delta_prob_l1, "decision_flipped": dec.decision_flipped,
                    "relation_satisfied": (not dec.decision_flipped) and (not dec.l1_shift_exceeded) and (dec.error_code is None),
                    "extra": {
                        "mutant_id": mutant_id, "canonical_order": list(ordered_keys), "reversed_order": list(reversed_keys),
                        "canonical_choice": dec.canonical_choice, "reversed_choice": dec.reversed_choice,
                        "canonical_band": dec.canonical_band, "reversed_band": dec.reversed_band,
                        "consensus_band": dec.band, "consensus_reason": dec.consensus_reason,
                        "max_l1_shift": dec.max_l1_shift, "l1_shift_exceeded": dec.l1_shift_exceeded,
                    },
                })
        else:
            outcome = _invoke_call("canonical", pruned_canon.xml, wire_questions)
            if outcome.api_call_counted:
                api_calls += 1
            if outcome.error_exit_code is not None:
                assert outcome.error_code is not None
                return _abort(outcome.error_exit_code, outcome.error_code, outcome.diagnostic, serving=outcome.serving_model, ret=outcome.retention)
            assert outcome.resp is not None
            resp = outcome.resp
            last_serving_model = resp.serving_model
            retentions.append(resp.retention)
            for uk, uv in resp.usage.items():
                if isinstance(uv, (int, float)) and not isinstance(uv, bool):
                    total_usage[uk] = total_usage.get(uk, 0) + int(uv)

            chosen, top_prob, clean_probs, band, conclusion, err_code, diag = classify_choice_answer(
                resp.answers.get(qid), allowed_options=ordered_keys, verdict_map=verdict_map, thresholds=bands,
            )
            verdicts.append(MutantVerdict(
                mutant_id=mutant_id, file_path=file_path, candidate_tree=candidate_tree, packet_sha256=pruned_canon.packet_sha256,
                option_order=ordered_keys, chosen_option=chosen, top_probability=top_prob, probabilities=clean_probs,
                band=band, check_conclusion=conclusion, thresholds=bands, serving_model=resp.serving_model,
                request_id=resp.request_id, error_code=err_code, diagnostic=diag,
            ))
            _queue_inference(mutant_id, None, pruned_canon.packet_sha256, resp, clean_probs, band, outcome.latency_ms)

    overall_band, overall_conclusion = aggregate_mutant_verdicts(verdicts)
    all_ok = overall_conclusion == "success"
    all_prefiltered = api_calls == 0
    first_err = next((mv.error_code for mv in verdicts if mv.error_code is not None), None)
    first_diag = next((mv.diagnostic for mv in verdicts if mv.diagnostic), "")
    overall_retention = "zero" if (retentions and all(r == "zero" for r in retentions)) else ("not-stored" if retentions else "")

    run_id = _emit_run_telemetry(
        telemetry, candidate_tree=candidate_tree, slicing_spec_id=slicing_spec_id, slicing_spec_hash=slicing_hash,
        packet_hash=combined_packet_hash, raw_diff_bytes=total_raw_diff, packet_bytes=total_packet_bytes,
        packet_tokens_est=total_tokens_est, was_truncated=any_truncated, mutant_count=len(prepared),
        evidence=deterministic_evidence, run_context=run_context,
        fallback_reason=first_err if first_err is not None else ("deterministic_prefilter" if all_prefiltered else None),
    )
    if telemetry is not None:
        mode = execution_mode.strip() if isinstance(execution_mode, str) and execution_mode.strip() else "shadow"
        for rec in inf_records:
            pred_id = f"{run_id}:{rec['mutant_id']}:{rec['variant']}" if rec["variant"] is not None else f"{run_id}:{rec['mutant_id']}"
            telemetry.record_inference(
                prediction_id=pred_id, run_id=run_id, packet_hash=rec["packet_hash"], spec_id=qspec.spec_id,
                question_spec_hash=qspec.question_spec_hash, question_id=qid, question_type="choice",
                serving_model_id=rec["serving_model"], retention_header=rec["retention"], request_id=rec["request_id"],
                probs=rec["probs"], execution_mode=mode, thresholds_applied=bands.to_dict(), hardened_decision=rec["band"],
                abstained=(rec["band"] == "unsure"), latency_ms=rec["latency_ms"], http_status=rec["http_status"],
                retry_count=rec["retry_count"], input_tokens=rec["input_tokens"],
                cost_microcents=rec["input_tokens"] * checks_mod.MICROCENTS_PER_INPUT_TOKEN, extra=rec["extra"],
            )
        for crec in ctrl_records:
            mid = crec["mutant_id"]
            telemetry.record_control(
                control_event_id=f"consensus:{run_id}:{mid}", prediction_id=f"{run_id}:{mid}:reversed",
                baseline_prediction_id=f"{run_id}:{mid}:canonical", run_id=run_id,
                control_kind=RUNTIME_CONSENSUS_CONTROL_KIND, perturbation_spec_hash=pert_hash,
                expected_relation="invariant", delta_prob_l1=crec["delta_prob_l1"],
                decision_flipped=crec["decision_flipped"], relation_satisfied=crec["relation_satisfied"],
                extra=crec["extra"],
            )

    return MutantTriageResult(
        ok=all_ok, exit_code=0 if all_ok else 1, category=CATEGORY_SLOT, check_name=CHECK_NAME, spec_id=qspec.spec_id,
        question_spec_hash=qspec.question_spec_hash, band=overall_band, check_conclusion=overall_conclusion,
        short_circuited=all_prefiltered, api_calls=api_calls, candidate_tree=candidate_tree, serving_model=last_serving_model,
        expected_model=thresholds.calibrated_model, retention=overall_retention, thresholds=bands,
        mutants=tuple(verdicts), usage=total_usage, error_code=first_err, diagnostic=first_diag,
    )
