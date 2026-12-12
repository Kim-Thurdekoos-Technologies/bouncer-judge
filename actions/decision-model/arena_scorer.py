"""Live Fastino GLiDE (glide_ro27) QuestionSpec scorer across all 6 shapes (#117)."""

from __future__ import annotations

import concurrent.futures
import math
import threading
import xml.etree.ElementTree as ET
from typing import Any, Mapping, NamedTuple, Sequence

try:
    from . import (
        arena as arena_mod,
        calibration as calibration_mod,
        checks as checks_mod,
        client as client_mod,
        mutant_triage as triage_mod,
        packet as packet_mod,
        principles_lint as lint_mod,
        privacy as privacy_mod,
        spec as spec_mod,
    )
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import arena as arena_mod  # type: ignore[no-redef]
    import calibration as calibration_mod  # type: ignore[no-redef]
    import checks as checks_mod  # type: ignore[no-redef]
    import client as client_mod  # type: ignore[no-redef]
    import mutant_triage as triage_mod  # type: ignore[no-redef]
    import packet as packet_mod  # type: ignore[no-redef]
    import principles_lint as lint_mod  # type: ignore[no-redef]
    import privacy as privacy_mod  # type: ignore[no-redef]
    import spec as spec_mod  # type: ignore[no-redef]

DEFAULT_WORKERS = 1
MAX_WORKERS = 8
MAX_TREE_DEPTH = lint_mod.MAX_TREE_DEPTH
_DEFAULT_BANDS = checks_mod.ConfidenceBands(block_max=0.15, pass_min=0.85)
_ALLOWED_TERMINALS = frozenset({"pass", "block", "unsure"})
_STATE_FIELD_ALIASES: Mapping[str, str] = {
    "policy": "policy",
    "slice_contract": "slice_contract",
    "contract": "slice_contract",
    "done_when_criteria": "slice_contract",
    "verified_evidence": "verified_evidence",
    "deterministic_evidence": "verified_evidence",
    "evidence": "verified_evidence",
    "diff": "diff",
    "diff_summary": "diff",
    "diff_files": "diff",
    "patch": "diff",
    "pr_title": "pr_title",
    "pr_body": "pr_body",
    "commit_messages": "commit_messages",
}


class _GlideBudgetStop(Exception):
    """Internal sentinel raised when max_glide_calls is exhausted before or mid-spec."""


class _WorkerStopped(Exception):
    """Internal sentinel raised by worker threads after a sibling triggered a hard stop."""


class SpecEvalResult(NamedTuple):
    spec_id: str
    question_spec_hash: str
    brier_score: float
    case_probs: dict[str, float]
    confident_count: int
    confident_correct: int
    confident_errors: int
    unsure_count: int
    error_diagnostics: tuple[dict[str, Any], ...] = ()
    split_label: str = "tuning"
    shuffle_tested_count: int = 0
    shuffle_flip_count: int = 0
    shuffle_flip_rate: float = 0.0
    mean_delta_prob_l1: float = 0.0
    max_delta_prob_l1: float = 0.0
    p50_delta_prob_l1: float = 0.0
    p95_delta_prob_l1: float = 0.0
    fitness_score: float | None = None

    @property
    def effective_fitness(self) -> float:
        if self.fitness_score is not None:
            return float(self.fitness_score)
        return arena_mod.compute_arena_fitness(
            self.brier_score,
            shuffle_flip_rate=self.shuffle_flip_rate,
            mean_delta_prob_l1=self.mean_delta_prob_l1,
            max_delta_prob_l1=self.max_delta_prob_l1,
        )


class _CaseOutcome(NamedTuple):
    case: calibration_mod.ControlCase
    prob: float
    predicted_band: str
    error_code: str | None = None
    diagnostic: str = ""


def _error_priority(exc: BaseException) -> int:
    if isinstance(exc, client_mod.RetentionHardStopError):
        return 0
    if isinstance(exc, (privacy_mod.PrivacyBlockError, client_mod.WirePolicyError, arena_mod.ArenaPolicyError)):
        return 1
    if isinstance(exc, client_mod.ModelDriftError):
        return 2
    if isinstance(exc, _GlideBudgetStop):
        return 3
    return 4


def _pick_higher_priority_error(current: BaseException | None, candidate: BaseException) -> BaseException:
    if current is None:
        return candidate
    if _error_priority(candidate) < _error_priority(current):
        return candidate
    if (
        isinstance(current, client_mod.RetentionHardStopError)
        and isinstance(candidate, client_mod.RetentionHardStopError)
        and candidate.error_code == "request_was_stored"
        and current.error_code != "request_was_stored"
    ):
        return candidate
    return current


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _resolve_thresholds(question: Mapping[str, Any], spec_obj: spec_mod.QuestionSpec) -> checks_mod.ConfidenceBands:
    raw = question.get("thresholds")
    if raw is None:
        raw = spec_obj.policy.get("thresholds")
    if raw is None:
        return _DEFAULT_BANDS
    if not isinstance(raw, Mapping) or set(raw.keys()) != {"block_max", "pass_min"}:
        raise spec_mod.SpecValidationError("thresholds must define exactly block_max and pass_min")
    bmax, pmin = raw["block_max"], raw["pass_min"]
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (bmax, pmin)):
        raise spec_mod.SpecValidationError("thresholds bounds must be finite numbers")
    fb, fp = float(bmax), float(pmin)
    if not (math.isfinite(fb) and math.isfinite(fp) and 0.0 < fb < fp < 1.0):
        raise spec_mod.SpecValidationError(f"thresholds require 0.0 < block_max < pass_min < 1.0 (got {fb}, {fp})")
    return checks_mod.ConfidenceBands(block_max=fb, pass_min=fp)


def _cap_words(text: str, max_words: int) -> str:
    words = text.split()
    if len(words) <= max_words:
        return text
    return " ".join(words[:max_words])


def _compose_policy_text(spec_obj: spec_mod.QuestionSpec, *, include_choice_options: bool = False) -> str:
    rubric = str(spec_obj.policy.get("rubric", "")).strip()
    if not rubric:
        raise packet_mod.PacketBuildError(f"spec {spec_obj.spec_id!r} policy.rubric must be non-empty")
    parts: list[str] = [f"[{spec_obj.category_slot}]", rubric]
    if include_choice_options and spec_obj.shape == "choice" and spec_obj.questions:
        opts = triage_mod.extract_choice_options(spec_obj.questions[0])
        if opts:
            parts.append("Options:\n" + "\n".join(f"- {k}: {lbl.strip()}" for k, lbl in opts))
    pos = str(spec_obj.policy.get("positive_example", "")).strip()
    neg = str(spec_obj.policy.get("negative_example", "")).strip()
    if pos:
        parts.append(f"Pass example: {pos}")
    if neg:
        parts.append(f"Block example: {neg}")
    combined = "\n".join(parts)
    if len(combined.split()) <= packet_mod.MAX_POLICY_WORDS:
        return combined
    return _cap_words(combined, packet_mod.MAX_POLICY_WORDS)


def _resolve_state_slice(
    spec_obj: spec_mod.QuestionSpec, max_packet_bytes: int
) -> tuple[tuple[str, ...], frozenset[str], int]:
    raw_inc = spec_obj.state_slice.get("include")
    if isinstance(raw_inc, (str, bytes, bytearray)) or not isinstance(raw_inc, Sequence) or not raw_inc:
        raise arena_mod.ArenaPolicyError(
            f"spec {spec_obj.spec_id!r} state_slice.include must be a non-empty sequence",
            error_code="invalid_state_slice",
        )
    raw_untr = spec_obj.state_slice.get("untrusted_fields", ())
    if raw_untr is None:
        untrusted_declared: set[str] = set()
    elif (
        isinstance(raw_untr, (str, bytes, bytearray))
        or not isinstance(raw_untr, Sequence)
        or any(not isinstance(x, str) for x in raw_untr)
    ):
        raise arena_mod.ArenaPolicyError(
            f"spec {spec_obj.spec_id!r} state_slice.untrusted_fields must be a sequence of strings",
            error_code="invalid_state_slice",
        )
    else:
        untrusted_declared = {x.strip().lower() for x in raw_untr if x.strip()}

    raw_fields: list[str] = []
    mapped_fields: set[str] = {"policy"}
    for item in raw_inc:
        if not isinstance(item, str) or not item.strip():
            raise arena_mod.ArenaPolicyError(
                f"spec {spec_obj.spec_id!r} state_slice.include entries must be non-empty strings",
                error_code="invalid_state_slice",
            )
        norm = item.strip().lower()
        if norm in lint_mod.FORBIDDEN_STATE_FIELDS:
            raise arena_mod.ArenaPolicyError(
                f"spec {spec_obj.spec_id!r} includes forbidden state_slice field {norm!r}",
                error_code="forbidden_state_field",
            )
        if norm in packet_mod.UNTRUSTED_PACKET_FIELDS and norm not in untrusted_declared:
            raise arena_mod.ArenaPolicyError(
                f"spec {spec_obj.spec_id!r} includes unfenced untrusted field {norm!r}",
                error_code="unfenced_untrusted_field",
            )
        raw_fields.append(norm)
        alias = _STATE_FIELD_ALIASES.get(norm)
        if alias is not None:
            mapped_fields.add(alias)

    raw_max_tok = spec_obj.state_slice.get("max_packet_tokens")
    if isinstance(raw_max_tok, bool) or not isinstance(raw_max_tok, int) or not (1 <= raw_max_tok <= lint_mod.MAX_PACKET_TOKENS):
        raise arena_mod.ArenaPolicyError(
            f"spec {spec_obj.spec_id!r} state_slice.max_packet_tokens must be int in 1..{lint_mod.MAX_PACKET_TOKENS}",
            error_code="invalid_state_slice",
        )
    byte_cap = min(max_packet_bytes, raw_max_tok * 4, packet_mod.MAX_ALLOWED_PACKET_BYTES)
    canonical = tuple(f for f in packet_mod.CANONICAL_PACKET_FIELDS if f in mapped_fields)
    return canonical, frozenset(raw_fields), byte_cap


def _build_generic_state_packet(policy_text: str, raw_state: Any, max_packet_bytes: int) -> str:
    state_str = raw_state if isinstance(raw_state, str) else str(raw_state)
    c_pol = packet_mod._xml_escape(policy_text.strip())
    prefix = f"<eval_packet>\n<policy>{c_pol}</policy>\n<state>"
    suffix = "</state>\n</eval_packet>"
    overhead = len(prefix.encode("utf-8")) + len(suffix.encode("utf-8"))
    if overhead > max_packet_bytes:
        raise packet_mod.PacketBuildError(f"eval packet envelope ({overhead} bytes) exceeds max_packet_bytes ({max_packet_bytes})")
    clipped, _ = packet_mod._truncate_utf8(packet_mod._xml_escape(state_str), max_packet_bytes - overhead)
    xml_text = f"{prefix}{clipped}{suffix}"
    try:
        ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise packet_mod.PacketBuildError("generated eval packet XML failed well-formedness check") from exc
    return xml_text


def _build_case_packet(
    spec_obj: spec_mod.QuestionSpec,
    case: calibration_mod.ControlCase,
    *,
    max_packet_bytes: int,
    slicing_spec_id: str,
) -> str:
    include_fields, _raw_inc, byte_cap = _resolve_state_slice(spec_obj, max_packet_bytes)
    inp = case.input_data

    # Mutant-triage cases
    mutant = inp.get("mutant")
    if mutant is None and isinstance(inp.get("surviving_mutants"), Sequence) and not isinstance(inp.get("surviving_mutants"), (str, bytes)):
        surv = inp["surviving_mutants"]
        if surv and isinstance(surv[0], Mapping):
            mutant = surv[0]
    if isinstance(mutant, Mapping):
        evidence = inp.get("deterministic_evidence")
        low_markers = tuple(m.lower() for m in packet_mod.PRIVATE_FORBIDDEN_MARKERS)
        safe_ev = packet_mod._validate_evidence(evidence, low_markers)
        policy_text = _compose_policy_text(spec_obj, include_choice_options=True)
        pruned = triage_mod.build_mutant_packet(
            policy=policy_text,
            candidate_tree=safe_ev["candidate_tree"],
            mutant=mutant,
            max_packet_bytes=byte_cap,
            slicing_spec_id=triage_mod.DEFAULT_SLICING_SPEC_ID,
        )
        return pruned.xml

    # PR-packet cases
    if "diff_files" in inp or "slice_contract" in inp:
        inc_set = frozenset(include_fields)
        policy_text = _compose_policy_text(spec_obj, include_choice_options=False)
        pruned = packet_mod.build_pr_packet(
            policy=policy_text,
            slice_contract=str(inp.get("slice_contract", "")),
            deterministic_evidence=inp.get("deterministic_evidence"),
            diff_files=inp.get("diff_files", ()),
            pr_title=str(inp.get("pr_title", "")) if "pr_title" in inc_set else "",
            pr_body=str(inp.get("pr_body", "")) if "pr_body" in inc_set else "",
            commit_messages=list(inp.get("commit_messages", ())) if "commit_messages" in inc_set else (),
            max_packet_bytes=byte_cap,
            slicing_spec_id=slicing_spec_id,
            include_fields=include_fields,
        )
        return pruned.xml

    # Generic score/state cases
    if "state" in inp:
        policy_text = _compose_policy_text(spec_obj, include_choice_options=False)
        return _build_generic_state_packet(policy_text, inp["state"], byte_cap)

    raise packet_mod.PacketBuildError(f"case {case.case_id!r} input missing diff_files/slice_contract, mutant, or state")


def _noul_wire_question(q: Mapping[str, Any], instructions: str | None = None) -> dict[str, Any]:
    return {
        "type": "noul",
        "instructions": str(q["instructions"]) if instructions is None else instructions,
        "criteria": {"true": str(q["true_means"]), "false": str(q["false_means"])},
    }


def _choice_wire_question(q: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    opts = triage_mod.extract_choice_options(q)
    if len(opts) < 2:
        raise spec_mod.SpecValidationError(f"choice question {q.get('id')!r} requires at least 2 options")
    ordered_keys = [k for k, _ in opts]
    wire = {
        "type": "choice",
        "instructions": str(q["instructions"]),
        "criteria": {k: (lbl.strip() or k) for k, lbl in opts},
    }
    return wire, ordered_keys


def _score_wire_question(q: Mapping[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
    raw_levels = q.get("levels")
    if (
        isinstance(raw_levels, (str, bytes, bytearray))
        or not isinstance(raw_levels, Sequence)
        or len(raw_levels) < 2
        or any(not isinstance(x, str) or not x.strip() for x in raw_levels)
    ):
        raise spec_mod.SpecValidationError(f"score question {q.get('id')!r} requires >=2 non-empty string levels")
    levels = tuple(x.strip() for x in raw_levels)
    if len(set(levels)) != len(levels):
        raise spec_mod.SpecValidationError(f"score question {q.get('id')!r} levels must be unique")
    wire = {
        "type": "score",
        "instructions": str(q["instructions"]),
        "criteria": list(levels),
    }
    return wire, levels


def _classify_score_answer(
    raw_answer: Any,
    *,
    levels: tuple[str, ...],
    thresholds: checks_mod.ConfidenceBands,
    verdict_map: Mapping[str, Any] | None,
) -> tuple[str | None, float | None, dict[str, float], str, float, str | None, str]:
    """Validate and classify a score answer matching calibration._evaluate_score_case."""
    if not isinstance(raw_answer, Mapping) or raw_answer.get("type") not in (None, "score"):
        return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", "missing or non-score answer object"
    raw_probs = raw_answer.get("probabilities")
    if not isinstance(raw_probs, Mapping) or set(raw_probs.keys()) != set(levels):
        return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", "score probabilities missing expected levels"
    clean_probs: dict[str, float] = {}
    for lv in levels:
        raw_v = raw_probs[lv]
        if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
            return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", f"non-numeric score probability for {lv!r}"
        try:
            fv = float(raw_v)
        except OverflowError:
            return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", f"overflowing score probability for {lv!r}"
        if not math.isfinite(fv) or fv < 0.0 or fv > 1.0:
            return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", f"out-of-range score probability for {lv!r}: {fv}"
        clean_probs[lv] = fv
    prob_sum = sum(clean_probs.values())
    if abs(prob_sum - 1.0) > 1e-2:
        return None, None, {}, "unsure", 0.5, "malformed_score_probabilities", f"score probabilities sum to {prob_sum:.6f}, expected ~1.0"

    top_lv = max(levels, key=lambda lv: clean_probs[lv])
    top_prob = clean_probs[top_lv]
    if isinstance(verdict_map, Mapping) and set(levels).issubset(verdict_map.keys()) and all(
        verdict_map[lv] in _ALLOWED_TERMINALS for lv in levels
    ):
        mapped = str(verdict_map[top_lv])
        band = "unsure" if (top_prob < thresholds.pass_min or mapped == "unsure") else mapped
        pass_prob = _clamp01(
            sum(clean_probs[lv] for lv in levels if verdict_map[lv] == "pass")
            + 0.5 * sum(clean_probs[lv] for lv in levels if verdict_map[lv] == "unsure")
        )
    else:
        band = "unsure" if top_prob < thresholds.pass_min else ("pass" if top_lv == levels[0] else "block")
        pass_prob = _clamp01(clean_probs[levels[0]])
    return top_lv, top_prob, clean_probs, band, pass_prob, None, ""


def _choice_pass_prob(clean_probs: Mapping[str, float], verdict_map: Mapping[str, Any]) -> float:
    if not clean_probs:
        return 0.5
    return _clamp01(
        sum(p for k, p in clean_probs.items() if verdict_map.get(k) == "pass")
        + 0.5 * sum(p for k, p in clean_probs.items() if verdict_map.get(k) == "unsure")
    )


def _aggregate_bands_strict_and(bands: Sequence[str]) -> str:
    if not bands:
        return "block"
    if all(b == "pass" for b in bands):
        return "pass"
    return "block" if any(b == "block" for b in bands) else "unsure"


class LiveGlideScorer:
    """Evaluates arbitrary QuestionSpec candidates against ControlCases via live Fastino GLiDE."""

    def __init__(
        self,
        glide_client: client_mod.FastinoClient,
        *,
        budget: Any | None = None,
        workers: int = DEFAULT_WORKERS,
        max_packet_bytes: int = packet_mod.DEFAULT_MAX_PACKET_BYTES,
        slicing_spec_id: str = packet_mod.DEFAULT_SLICING_SPEC_ID,
    ) -> None:
        if isinstance(workers, bool) or not isinstance(workers, int) or not (1 <= workers <= MAX_WORKERS):
            raise ValueError(f"workers must be an integer in 1..{MAX_WORKERS}, got {workers!r}")
        if (
            isinstance(max_packet_bytes, bool)
            or not isinstance(max_packet_bytes, int)
            or not (1 <= max_packet_bytes <= packet_mod.MAX_ALLOWED_PACKET_BYTES)
        ):
            raise ValueError(f"max_packet_bytes must be an integer in 1..{packet_mod.MAX_ALLOWED_PACKET_BYTES}")
        self._client = glide_client
        self._budget = budget
        self._workers = workers
        self._max_packet_bytes = max_packet_bytes
        self._slicing_spec_id = slicing_spec_id

    @property
    def workers(self) -> int:
        return self._workers

    def with_budget(self, budget: Any | None) -> LiveGlideScorer:
        return LiveGlideScorer(
            self._client,
            budget=budget,
            workers=self._workers,
            max_packet_bytes=self._max_packet_bytes,
            slicing_spec_id=self._slicing_spec_id,
        )

    def _decide(
        self, *, state: str, questions: Mapping[str, Any], stop_event: threading.Event
    ) -> client_mod.DecisionResponse:
        if stop_event.is_set():
            raise _WorkerStopped()
        if self._budget is not None and not self._budget.try_consume_glide_call(1):
            stop_event.set()
            raise _GlideBudgetStop()
        try:
            resp = self._client.decide(
                state=state,
                questions=questions,
                store=False,
                require_pinned_model=True,
            )
        except (
            client_mod.RetentionHardStopError,
            client_mod.ModelDriftError,
            client_mod.WirePolicyError,
            privacy_mod.PrivacyBlockError,
        ):
            stop_event.set()
            raise
        if resp.retention not in client_mod.ALLOWED_RETENTION_VALUES:
            stop_event.set()
            raise client_mod.RetentionHardStopError(resp.retention)
        if resp.serving_model != client_mod.PINNED_SERVING_MODEL:
            stop_event.set()
            raise client_mod.ModelDriftError(
                serving_model=resp.serving_model,
                expected_model=client_mod.PINNED_SERVING_MODEL,
                metadata={"serving_model": resp.serving_model},
            )
        return resp

    def _eval_noul_case(
        self, spec_obj: spec_mod.QuestionSpec, case: calibration_mod.ControlCase, state: str, stop_event: threading.Event
    ) -> _CaseOutcome:
        wire_qs: dict[str, dict[str, Any]] = {}
        meta: list[tuple[str, dict[str, Any], checks_mod.ConfidenceBands, dict[str, str]]] = []
        policy_vmap = spec_obj.policy.get("verdict_map")

        if spec_obj.shape == "per_item_noul":
            raw_criteria = case.input_data.get("done_when_criteria")
            clean_criteria = checks_mod._clean_done_when_criteria(() if raw_criteria is None else raw_criteria)
            if not clean_criteria:
                return _CaseOutcome(case, 0.0, "block", "empty_done_when_criteria", "no Done when criteria provided")
            for idx, criterion in enumerate(clean_criteria, start=1):
                for q in spec_obj.questions:
                    qid = f"criterion_{idx}__{q['id']}"
                    tmpl = str(q["instructions"])
                    instr = tmpl.replace("{criterion}", criterion) if "{criterion}" in tmpl else f"{tmpl} Criterion: {criterion}"
                    bands = _resolve_thresholds(q, spec_obj)
                    vmap = checks_mod._resolve_noul_verdict_map(q.get("verdict_map") or policy_vmap)
                    wire_qs[qid] = _noul_wire_question(q, instructions=instr)
                    meta.append((qid, q, bands, vmap))
        else:
            for q in spec_obj.questions:
                qid = str(q["id"])
                bands = _resolve_thresholds(q, spec_obj)
                vmap = checks_mod._resolve_noul_verdict_map(q.get("verdict_map") or policy_vmap)
                wire_qs[qid] = _noul_wire_question(q)
                meta.append((qid, q, bands, vmap))

        resp = self._decide(state=state, questions=wire_qs, stop_event=stop_event)
        verdicts: list[checks_mod.QuestionVerdict] = []
        eff_probs: list[float] = []
        for qid, q, bands, vmap in meta:
            ans = resp.answers.get(qid)
            raw_prob: Any = ans.get("noul") if (isinstance(ans, Mapping) and ans.get("type") in (None, "noul")) else None
            prob, band, conclusion, err_code = checks_mod.classify_noul_probability(raw_prob, bands, verdict_map=vmap)
            is_suff = vmap.get("false") == "unsure"
            verdicts.append(
                checks_mod.QuestionVerdict(
                    qid, str(q["id"]), spec_obj.category_slot, prob, band, conclusion, bands,
                    error_code=err_code,
                    diagnostic=f"malformed or missing noul probability for {qid}" if err_code else "",
                    is_sufficiency_gate=is_suff,
                )
            )
            if prob is not None:
                eff_p = (1.0 - prob) if (vmap.get("true") == "block" and vmap.get("false") == "pass") else prob
                eff_probs.append(_clamp01(eff_p))

        agg_band, _ = checks_mod.aggregate_strict_and(verdicts)
        bad_q = next((qv for qv in verdicts if qv.error_code is not None), None)
        case_prob = 0.5 if (bad_q is not None or not eff_probs) else min(eff_probs)
        return _CaseOutcome(
            case,
            case_prob,
            agg_band,
            bad_q.error_code if bad_q else None,
            bad_q.diagnostic if bad_q else "",
        )

    def _eval_choice_case(
        self, spec_obj: spec_mod.QuestionSpec, case: calibration_mod.ControlCase, state: str, stop_event: threading.Event
    ) -> _CaseOutcome:
        wire_qs: dict[str, dict[str, Any]] = {}
        meta: list[tuple[str, list[str], checks_mod.ConfidenceBands, dict[str, str]]] = []
        policy_vmap = spec_obj.policy.get("verdict_map")
        for q in spec_obj.questions:
            qid = str(q["id"])
            wire, ordered_keys = _choice_wire_question(q)
            bands = _resolve_thresholds(q, spec_obj)
            raw_vmap = q.get("verdict_map") if q.get("verdict_map") is not None else policy_vmap
            vmap = {str(k): str(v) for k, v in raw_vmap.items()} if isinstance(raw_vmap, Mapping) else {}
            wire_qs[qid] = wire
            meta.append((qid, ordered_keys, bands, vmap))

        resp = self._decide(state=state, questions=wire_qs, stop_event=stop_event)
        bands_out: list[str] = []
        probs_out: list[float] = []
        first_err: str | None = None
        first_diag = ""
        for qid, ordered_keys, bands, vmap in meta:
            _chosen, _top_p, clean_probs, band, _concl, err_code, diag = triage_mod.classify_choice_answer(
                resp.answers.get(qid),
                allowed_options=ordered_keys,
                verdict_map=vmap,
                thresholds=bands,
            )
            bands_out.append(band)
            probs_out.append(0.5 if err_code else _choice_pass_prob(clean_probs, vmap))
            if first_err is None and err_code is not None:
                first_err, first_diag = err_code, diag

        agg_band = _aggregate_bands_strict_and(bands_out)
        case_prob = 0.5 if (first_err is not None or not probs_out) else min(probs_out)
        return _CaseOutcome(case, case_prob, agg_band, first_err, first_diag)

    def _eval_score_case(
        self, spec_obj: spec_mod.QuestionSpec, case: calibration_mod.ControlCase, state: str, stop_event: threading.Event
    ) -> _CaseOutcome:
        wire_qs: dict[str, dict[str, Any]] = {}
        meta: list[tuple[str, tuple[str, ...], checks_mod.ConfidenceBands, Mapping[str, Any] | None]] = []
        policy_vmap = spec_obj.policy.get("verdict_map")
        for q in spec_obj.questions:
            qid = str(q["id"])
            wire, levels = _score_wire_question(q)
            bands = _resolve_thresholds(q, spec_obj)
            raw_vmap = q.get("verdict_map") if q.get("verdict_map") is not None else policy_vmap
            wire_qs[qid] = wire
            meta.append((qid, levels, bands, raw_vmap if isinstance(raw_vmap, Mapping) else None))

        resp = self._decide(state=state, questions=wire_qs, stop_event=stop_event)
        bands_out: list[str] = []
        probs_out: list[float] = []
        first_err: str | None = None
        first_diag = ""
        for qid, levels, bands, vmap in meta:
            _top_lv, _top_p, _clean, band, pass_prob, err_code, diag = _classify_score_answer(
                resp.answers.get(qid), levels=levels, thresholds=bands, verdict_map=vmap
            )
            bands_out.append(band)
            probs_out.append(pass_prob)
            if first_err is None and err_code is not None:
                first_err, first_diag = err_code, diag

        agg_band = _aggregate_bands_strict_and(bands_out)
        case_prob = 0.5 if (first_err is not None or not probs_out) else min(probs_out)
        return _CaseOutcome(case, case_prob, agg_band, first_err, first_diag)

    def _eval_tree_case(
        self, spec_obj: spec_mod.QuestionSpec, case: calibration_mod.ControlCase, state: str, stop_event: threading.Event
    ) -> _CaseOutcome:
        tree = spec_obj.tree
        if not isinstance(tree, Mapping):
            return _CaseOutcome(case, 0.5, "unsure", "invalid_tree", "two_level_tree missing tree object")
        root = tree.get("root")
        nodes = tree.get("nodes")
        raw_depth = tree.get("max_depth", MAX_TREE_DEPTH)
        if isinstance(raw_depth, bool) or not isinstance(raw_depth, int) or not (1 <= raw_depth <= MAX_TREE_DEPTH):
            return _CaseOutcome(case, 0.5, "unsure", "tree_max_depth_invalid", f"invalid tree.max_depth={raw_depth!r}")
        if not isinstance(root, str) or not root.strip() or not isinstance(nodes, Mapping):
            return _CaseOutcome(case, 0.5, "unsure", "invalid_tree", "tree missing root or nodes")

        visited: set[str] = set()
        current: Any = root
        depth = 0
        path_conf = 1.0
        policy_vmap = spec_obj.policy.get("verdict_map")

        while True:
            if not isinstance(current, str) or current not in nodes:
                return _CaseOutcome(case, 0.5, "unsure", "missing_tree_node", f"tree node not found: {current!r}")
            if current in visited:
                return _CaseOutcome(case, 0.5, "unsure", "tree_cycle", f"cycle detected at tree node {current!r}")
            depth += 1
            if depth > raw_depth:
                return _CaseOutcome(case, 0.5, "unsure", "tree_max_depth_exceeded", f"tree exceeded max_depth={raw_depth}")
            visited.add(current)

            node = nodes[current]
            if not isinstance(node, Mapping) or not isinstance(node.get("question"), Mapping) or not isinstance(node.get("branches"), Mapping):
                return _CaseOutcome(case, 0.5, "unsure", "invalid_tree_node", f"malformed tree node {current!r}")
            q = node["question"]
            branches = node["branches"]
            qid = str(q.get("id") or current)
            qtype = q.get("type")
            bands = _resolve_thresholds(q, spec_obj)

            raw_unsure_prob: float | None = None
            if qtype == "noul":
                wire_q = _noul_wire_question(q)
                resp = self._decide(state=state, questions={qid: wire_q}, stop_event=stop_event)
                ans = resp.answers.get(qid)
                raw_prob: Any = ans.get("noul") if (isinstance(ans, Mapping) and ans.get("type") in (None, "noul")) else None
                vmap = checks_mod._resolve_noul_verdict_map(q.get("verdict_map") or policy_vmap)
                prob, band, _concl, err_code = checks_mod.classify_noul_probability(raw_prob, bands, verdict_map=vmap)
                if err_code is not None or prob is None:
                    return _CaseOutcome(case, 0.5, "unsure", err_code or "malformed_probability", f"malformed noul at {current!r}")
                if prob >= bands.pass_min:
                    route_key, step_conf = "true", prob
                elif prob <= bands.block_max:
                    route_key, step_conf = "false", 1.0 - prob
                else:
                    route_key, step_conf = "unsure", 0.5
                    raw_unsure_prob = prob
                target = branches.get(route_key, branches.get(band))
            elif qtype == "choice":
                wire_q, ordered_keys = _choice_wire_question(q)
                resp = self._decide(state=state, questions={qid: wire_q}, stop_event=stop_event)
                raw_vmap = q.get("verdict_map") if q.get("verdict_map") is not None else policy_vmap
                vmap = {str(k): str(v) for k, v in raw_vmap.items()} if isinstance(raw_vmap, Mapping) else {}
                chosen, top_p, clean_probs, band, _concl, err_code, diag = triage_mod.classify_choice_answer(
                    resp.answers.get(qid),
                    allowed_options=ordered_keys,
                    verdict_map=vmap,
                    thresholds=bands,
                )
                if err_code is not None or chosen is None or top_p is None:
                    return _CaseOutcome(case, 0.5, "unsure", err_code or "malformed_choice_response", diag)
                if band == "unsure":
                    step_conf = 0.5
                    target = (
                        branches.get("unsure")
                        if "unsure" in branches
                        else branches.get("uncertain", branches.get("needs_more_info"))
                    )
                    if target is None:
                        return _CaseOutcome(case, 0.5, "unsure")
                else:
                    step_conf = top_p
                    target = branches.get(chosen, branches.get(band))
            elif qtype == "score":
                wire_q, levels = _score_wire_question(q)
                resp = self._decide(state=state, questions={qid: wire_q}, stop_event=stop_event)
                raw_vmap = q.get("verdict_map") if q.get("verdict_map") is not None else policy_vmap
                top_lv, top_p, _clean, band, _pass_p, err_code, diag = _classify_score_answer(
                    resp.answers.get(qid),
                    levels=levels,
                    thresholds=bands,
                    verdict_map=raw_vmap if isinstance(raw_vmap, Mapping) else None,
                )
                if err_code is not None or top_lv is None or top_p is None:
                    return _CaseOutcome(case, 0.5, "unsure", err_code or "malformed_score_probabilities", diag)
                if band == "unsure":
                    step_conf = 0.5
                    target = branches.get("unsure")
                    if target is None:
                        return _CaseOutcome(case, 0.5, "unsure")
                else:
                    step_conf = top_p
                    target = branches.get(top_lv, branches.get(band))
            else:
                return _CaseOutcome(case, 0.5, "unsure", "invalid_tree_question_type", f"unsupported node type {qtype!r}")

            path_conf = _clamp01(path_conf * step_conf)

            if isinstance(target, Mapping) and set(target.keys()) == {"terminal"}:
                term = target["terminal"]
                if not isinstance(term, str) or term not in _ALLOWED_TERMINALS:
                    return _CaseOutcome(case, 0.5, "unsure", "invalid_branch_target", f"invalid terminal {term!r}")
                if term == "pass":
                    final_prob = path_conf
                elif term == "block":
                    final_prob = _clamp01(1.0 - path_conf)
                else:
                    final_prob = (
                        _clamp01(raw_unsure_prob)
                        if (depth == 1 and raw_unsure_prob is not None and isinstance(branches.get("true"), Mapping) and branches["true"].get("terminal") == "pass")
                        else 0.5
                    )
                return _CaseOutcome(case, final_prob, term)
            if isinstance(target, str):
                current = target
                continue
            return _CaseOutcome(case, 0.5, "unsure", "invalid_branch_target", f"invalid branch target at node {current!r}")

    def _eval_case(
        self, spec_obj: spec_mod.QuestionSpec, case: calibration_mod.ControlCase, stop_event: threading.Event
    ) -> _CaseOutcome:
        if stop_event.is_set():
            raise _WorkerStopped()
        try:
            state = _build_case_packet(
                spec_obj,
                case,
                max_packet_bytes=self._max_packet_bytes,
                slicing_spec_id=self._slicing_spec_id,
            )
            if spec_obj.shape in ("single_noul", "parallel_noul", "per_item_noul"):
                return self._eval_noul_case(spec_obj, case, state, stop_event)
            if spec_obj.shape == "choice":
                return self._eval_choice_case(spec_obj, case, state, stop_event)
            if spec_obj.shape == "score":
                return self._eval_score_case(spec_obj, case, state, stop_event)
            if spec_obj.shape == "two_level_tree":
                return self._eval_tree_case(spec_obj, case, state, stop_event)
            return _CaseOutcome(case, 0.5, "unsure", "unsupported_spec_shape", f"unsupported shape {spec_obj.shape!r}")
        except (
            _WorkerStopped,
            _GlideBudgetStop,
            client_mod.RetentionHardStopError,
            client_mod.ModelDriftError,
            client_mod.WirePolicyError,
            privacy_mod.PrivacyBlockError,
            arena_mod.ArenaPolicyError,
            spec_mod.SpecValidationError,
        ):
            raise
        except client_mod.ApiTransportError as exc:
            return _CaseOutcome(case, 0.5, "unsure", exc.error_code, str(exc))
        except packet_mod.PacketBuildError as exc:
            return _CaseOutcome(case, 0.5, "unsure", "packet_build_error", str(exc))

    def __call__(
        self, spec_obj: spec_mod.QuestionSpec, cases: Sequence[calibration_mod.ControlCase]
    ) -> SpecEvalResult:
        if not cases:
            return SpecEvalResult(spec_obj.spec_id, spec_obj.question_spec_hash, 0.0, {}, 0, 0, 0, 0, (), "empty")

        stop_event = threading.Event()
        outcomes: list[_CaseOutcome | None] = [None] * len(cases)
        hard_err: BaseException | None = None

        if self._workers == 1 or len(cases) == 1:
            for idx, case in enumerate(cases):
                outcomes[idx] = self._eval_case(spec_obj, case, stop_event)
        else:
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(self._workers, len(cases)))
            hard_stop = False
            try:
                fut_to_idx = {
                    pool.submit(self._eval_case, spec_obj, case, stop_event): idx
                    for idx, case in enumerate(cases)
                }
                pending = set(fut_to_idx.keys())
                while pending:
                    done, pending = concurrent.futures.wait(
                        pending, return_when=concurrent.futures.FIRST_COMPLETED
                    )
                    for fut in done:
                        idx = fut_to_idx[fut]
                        try:
                            outcomes[idx] = fut.result()
                        except _WorkerStopped:
                            continue
                        except BaseException as exc:
                            stop_event.set()
                            hard_err = _pick_higher_priority_error(hard_err, exc)
                    if hard_err is not None:
                        for p in pending:
                            p.cancel()
                        hard_stop = True
                        break
            finally:
                pool.shutdown(wait=not hard_stop, cancel_futures=True)
            if hard_err is not None:
                raise hard_err

        probs: dict[str, float] = {}
        ys: list[int] = []
        ps: list[float] = []
        diags: list[dict[str, Any]] = []
        conf_n = conf_ok = conf_err = unsure_n = 0

        for item in outcomes:
            assert item is not None
            c = item.case
            probs[c.case_id] = item.prob
            ys.append(c.expected_outcome if c.expected_outcome in (0, 1) else (1 if c.expected_band == "pass" else 0))
            ps.append(item.prob)
            if item.predicted_band == "unsure":
                unsure_n += 1
            else:
                conf_n += 1
                if item.predicted_band == c.expected_band:
                    conf_ok += 1
                else:
                    conf_err += 1
            if item.predicted_band != c.expected_band or item.error_code is not None:
                diag: dict[str, Any] = {
                    "case_id": c.case_id,
                    "split": c.split,
                    "tier": c.tier,
                    "kind": c.kind,
                    "expected_band": c.expected_band,
                    "predicted_band": item.predicted_band,
                    "note": item.diagnostic or f"expected {c.expected_band}, got {item.predicted_band} (p={item.prob:.3f})",
                }
                if item.error_code is not None:
                    diag["error_code"] = item.error_code
                diags.append(diag)

        split_label = (
            "sparring"
            if all(c.split == "sparring" and c.tier == "synthetic" for c in cases)
            else ("held_out" if any(c.split != "tuning" or c.tier != "public" for c in cases) else "tuning")
        )
        return SpecEvalResult(
            spec_obj.spec_id,
            spec_obj.question_spec_hash,
            calibration_mod.compute_brier_binary(ps, ys),
            probs,
            conf_n,
            conf_ok,
            conf_err,
            unsure_n,
            tuple(diags),
            split_label,
        )
