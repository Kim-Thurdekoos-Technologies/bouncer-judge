"""Golden/control bank loader, calibration metrics, shuffle-bias & Snorkel diagnostics (#81)."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import stat
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

try:
    from . import (
        checks as checks_mod,
        client as client_mod,
        mutant_prefilter as prefilter_mod,
        mutant_triage as triage_mod,
        principles_lint as lint_mod,
        privacy as privacy_mod,
        spec as spec_mod,
        telemetry as telemetry_mod,
    )
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import checks as checks_mod  # type: ignore[no-redef]
    import client as client_mod  # type: ignore[no-redef]
    import mutant_prefilter as prefilter_mod  # type: ignore[no-redef]
    import mutant_triage as triage_mod  # type: ignore[no-redef]
    import principles_lint as lint_mod  # type: ignore[no-redef]
    import privacy as privacy_mod  # type: ignore[no-redef]
    import spec as spec_mod  # type: ignore[no-redef]
    import telemetry as telemetry_mod  # type: ignore[no-redef]

SCHEMA_VERSION = 1
VALID_SPLITS = frozenset({"tuning", "held_out"})
VALID_QUESTION_TYPES = frozenset({"noul", "choice", "score"})
VALID_BANDS = frozenset({"pass", "block", "unsure"})
DEFAULT_MIN_HELD_OUT_FRACTION = 0.30
DEFAULT_MAX_HELD_OUT_FRACTION = 0.50
DEFAULT_MAX_SHUFFLE_FLIP_RATE = 0.0
DEFAULT_MAX_CONFIDENT_ERROR_RATE = 0.05
DEFAULT_GRADUATION_MIN_HELD_OUT_BINOM_LB = 0.95
DEFAULT_GRADUATION_MAX_CONFIDENT_ERROR_RATE = DEFAULT_MAX_CONFIDENT_ERROR_RATE
DEFAULT_REDUNDANCY_THRESHOLD = 0.95
DEFAULT_WORKERS = 1
MAX_WORKERS = 16
DEFAULT_SHUFFLE_MODE = "reversed"
VALID_SHUFFLE_MODES = frozenset({"reversed", "cyclic"})
DEFAULT_L1_LOW_MAX = 0.05
DEFAULT_L1_HIGH_MIN = 0.20
DEFAULT_RADAR_TOP_K = 10
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_CONTROLS_DIR = REPO_ROOT / "evals" / "controls"
DEFAULT_PRIVATE_LOCKBOX_DIR = Path.home() / ".config" / "bouncer-judge" / "private-eval"

PathLike = Union[str, Path]


class ControlLoadError(ValueError):
    """Fail-closed error (exit 2) for missing, symlinked, or malformed control files."""
    exit_code: int = 2


class PrivateLockboxError(ControlLoadError):
    """Fail-closed error (exit 3) for unsafe Tier 2 private Lockbox directory or files."""
    exit_code: int = 3


class _HardStopCancelled(Exception):
    """Internal sentinel raised by worker threads after a sibling triggered exit-5 hard stop."""


@dataclass(frozen=True)
class ControlCase:
    case_id: str
    category: str
    spec_ref: str
    tier: str
    split: str
    kind: str
    question_type: str
    expected_band: str
    expected_outcome: int | None
    expected_choice: str | None
    expected_level_index: int | None
    levels: tuple[str, ...]
    pair_id: str | None
    baseline_case_id: str | None
    input_data: dict[str, Any]
    replay: dict[str, Any]


@dataclass(frozen=True)
class ControlBank:
    cases: tuple[ControlCase, ...]
    files: tuple[str, ...]
    public_count: int
    private_count: int
    spec_refs: dict[str, str]


@dataclass(frozen=True)
class ShuffleCaseResult:
    case_id: str
    category: str
    original_order: tuple[str, ...]
    shuffled_order: tuple[str, ...]
    original_choice: str | None
    shuffled_choice: str | None
    original_band: str
    shuffled_band: str
    delta_prob_l1: float
    decision_flipped: bool
    permutations_tested: int = 1
    flipped_permutations: int = 0
    shuffled_probabilities: dict[str, float] = field(default_factory=dict)
    shuffled_packet_hash: str = ""
    shuffled_serving_model: str = ""
    shuffled_request_id: str = ""
    shuffled_retention: str = ""
    shuffled_input_tokens: int = 0


@dataclass(frozen=True)
class CaseEvaluation:
    case_id: str
    category: str
    tier: str
    split: str
    kind: str
    question_type: str
    expected_band: str
    predicted_band: str
    expected_choice: str | None
    predicted_choice: str | None
    serving_model: str
    serving_model_ok: bool
    confident: bool
    correct: bool
    packet_hash: str
    probability: float | None
    probabilities: dict[str, float]
    error_code: str | None = None
    diagnostic: str = ""
    shuffle: ShuffleCaseResult | None = None
    spec_id: str = ""
    question_spec_hash: str = ""
    question_id: str = ""
    retention_header: str = ""
    request_id: str = ""
    thresholds_applied: dict[str, Any] = field(default_factory=dict)
    input_tokens: int = 0
    gated_band: str | None = None
    gated_abstained_by_gate: bool = False
    l1_shift_exceeded: bool = False
    max_l1_shift: float | None = None
    gated_consensus_reason: str = ""
    decision_source: str = ""
    prefilter_rule: str | None = None
    api_calls: int = 0


@dataclass(frozen=True)
class SensitivityGroupSummary:
    tested_count: int
    flip_count: int
    flip_rate: float
    mean_delta_prob_l1: float
    p50_delta_prob_l1: float
    p95_delta_prob_l1: float
    max_delta_prob_l1: float
    stable_count: int
    moderate_count: int
    high_shift_count: int


@dataclass(frozen=True)
class SensitivityStratification:
    tested_count: int
    flip_count: int
    low_max: float
    high_min: float
    mean_delta_prob_l1: float
    p50_delta_prob_l1: float
    p95_delta_prob_l1: float
    max_delta_prob_l1: float
    stable: int
    moderate: int
    high_shift: int
    by_split: dict[str, SensitivityGroupSummary]
    by_expected_choice: dict[str, SensitivityGroupSummary]

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "by_split": {k: asdict(v) for k, v in sorted(self.by_split.items())},
            "by_expected_choice": {k: asdict(v) for k, v in sorted(self.by_expected_choice.items())},
        }


@dataclass(frozen=True)
class TuningRadarEntry:
    case_id: str
    category: str
    split: str
    tier: str
    kind: str
    expected_band: str
    expected_choice: str | None
    predicted_band: str
    predicted_choice: str | None
    shuffled_band: str
    shuffled_choice: str | None
    delta_prob_l1: float
    decision_flipped: bool
    permutations_tested: int
    flipped_permutations: int
    original_order: tuple[str, ...]
    shuffled_order: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "original_order": list(self.original_order), "shuffled_order": list(self.shuffled_order)}


@dataclass(frozen=True)
class SplitMetrics:
    total_cases: int
    tuning_count: int
    held_out_count: int
    held_out_fraction: float
    split_valid: bool
    confident_count: int
    confident_correct: int
    confident_errors: int
    confident_accuracy: float
    confident_error_rate: float
    unsure_count: int
    unsure_rate: float
    overall_band_accuracy: float
    binomial_95_lower_bound: float
    held_out_confident_count: int
    held_out_confident_correct: int
    held_out_binomial_95_lower_bound: float
    brier_binary: float | None
    brier_multiclass: float | None
    rps: float | None
    ece: float | None
    shuffle_tested_count: int
    shuffle_flip_count: int
    shuffle_flip_rate: float
    max_delta_prob_l1: float
    mean_delta_prob_l1: float
    p50_delta_prob_l1: float = 0.0
    p95_delta_prob_l1: float = 0.0
    high_shift_count: int = 0
    gated_confident_count: int = 0
    gated_confident_errors: int = 0
    gated_confident_error_rate: float = 0.0
    gated_unsure_rate: float = 0.0
    l1_shift_abstain_count: int = 0
    prefilter_count: int = 0
    total_api_calls: int = 0


@dataclass(frozen=True)
class CalibrationReport:
    passed: bool
    mode: str
    expected_model: str
    serving_model_ok: bool
    observed_serving_models: tuple[str, ...]
    public_count: int
    private_count: int
    error_count: int
    failures: tuple[str, ...]
    overall: SplitMetrics
    per_category: dict[str, SplitMetrics]
    case_results: tuple[CaseEvaluation, ...]
    sensitivity_stratification: SensitivityStratification | None = None
    tuning_sensitivity_radar: tuple[TuningRadarEntry, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        _assert_tuning_radar_firewall(self.tuning_sensitivity_radar)
        strat = (
            self.sensitivity_stratification
            if self.sensitivity_stratification is not None
            else compute_sensitivity_stratification(self.case_results)
        )
        return {
            "passed": self.passed,
            "mode": self.mode,
            "expected_model": self.expected_model,
            "serving_model_ok": self.serving_model_ok,
            "observed_serving_models": list(self.observed_serving_models),
            "public_count": self.public_count,
            "private_count": self.private_count,
            "error_count": self.error_count,
            "failures": list(self.failures),
            "overall": asdict(self.overall),
            "per_category": {k: asdict(v) for k, v in self.per_category.items()},
            "sensitivity_stratification": strat.to_dict(),
            "tuning_sensitivity_radar": [e.to_dict() for e in self.tuning_sensitivity_radar],
            "case_summaries": [
                {
                    "case_id": c.case_id,
                    "category": c.category,
                    "tier": c.tier,
                    "split": c.split,
                    "kind": c.kind,
                    "question_type": c.question_type,
                    "expected_band": c.expected_band,
                    "predicted_band": c.predicted_band,
                    "gated_band": c.gated_band,
                    "gated_abstained_by_gate": c.gated_abstained_by_gate,
                    "l1_shift_exceeded": c.l1_shift_exceeded,
                    "max_l1_shift": c.max_l1_shift,
                    "confident": c.confident,
                    "correct": c.correct,
                    "serving_model": c.serving_model,
                    "decision_source": c.decision_source,
                    "prefilter_rule": c.prefilter_rule,
                    "api_calls": c.api_calls,
                    "error_code": c.error_code,
                    "shuffle_flipped": c.shuffle.decision_flipped if c.shuffle else None,
                    "shuffle_delta_l1": c.shuffle.delta_prob_l1 if c.shuffle else None,
                    "shuffle_permutations_tested": c.shuffle.permutations_tested if c.shuffle else None,
                }
                for c in self.case_results
            ],
        }


@dataclass(frozen=True)
class SnorkelPairMetric:
    spec_a: str
    spec_b: str
    overlap_count: int
    overlap_rate: float
    conflict_count: int
    conflict_rate: float
    pearson_r: float | None
    redundant: bool


@dataclass(frozen=True)
class SnorkelDiagnostics:
    cohort_size: int
    redundancy_threshold: float
    per_spec_coverage: dict[str, float]
    pairs: tuple[SnorkelPairMetric, ...]
    correlation_matrix: dict[str, dict[str, float | None]]
    redundant_pairs: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cohort_size": self.cohort_size,
            "redundancy_threshold": self.redundancy_threshold,
            "per_spec_coverage": dict(self.per_spec_coverage),
            "pairs": [asdict(p) for p in self.pairs],
            "correlation_matrix": {k: dict(v) for k, v in self.correlation_matrix.items()},
            "redundant_pairs": [list(pair) for pair in self.redundant_pairs],
        }


# ---------------------------------------------------------------------------
# Pure statistical & calibration math (stdlib only)
# ---------------------------------------------------------------------------

def binomial_upper_tail(n: int, s: int, p: float) -> float:
    """Compute exact P(X >= s | X ~ Binomial(n, p)) in log-space without overflow."""
    if n < 0 or s < 0 or s > n:
        raise ValueError(f"invalid binomial parameters: n={n}, s={s}")
    if s == 0:
        return 1.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    lg_n1 = math.lgamma(n + 1)
    log_terms: list[float] = []
    for j in range(s, n + 1):
        lt = lg_n1 - math.lgamma(j + 1) - math.lgamma(n - j + 1) + j * log_p + (n - j) * log_q
        log_terms.append(lt)
    max_lt = max(log_terms)
    total = math.exp(max_lt) * sum(math.exp(lt - max_lt) for lt in log_terms)
    return min(1.0, max(0.0, total))


def exact_binomial_lower_bound(successes: int, trials: int, *, confidence: float = 0.95) -> float:
    """Exact one-sided Clopper-Pearson lower confidence bound for Binomial(trials, p)."""
    if isinstance(successes, bool) or isinstance(trials, bool):
        raise ValueError("successes and trials must be integers")
    if trials < 0 or successes < 0 or successes > trials:
        raise ValueError(f"invalid binomial counts: successes={successes}, trials={trials}")
    if not (0.0 < confidence < 1.0):
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    if trials == 0 or successes == 0:
        return 0.0
    alpha = 1.0 - confidence
    if successes == trials:
        return alpha ** (1.0 / trials)
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if binomial_upper_tail(trials, successes, mid) < alpha:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def compute_brier_binary(probs: Sequence[float], labels: Sequence[int]) -> float:
    """Compute binary Brier score: mean((p_i - y_i)^2) for y_i in {0, 1}."""
    if len(probs) != len(labels) or not probs:
        raise ValueError("probs and labels must be non-empty sequences of equal length")
    total = 0.0
    for p, y in zip(probs, labels):
        if y not in (0, 1):
            raise ValueError(f"binary label must be 0 or 1, got {y!r}")
        fp = float(p)
        if not math.isfinite(fp) or fp < 0.0 or fp > 1.0:
            raise ValueError(f"probability out of [0, 1]: {fp}")
        total += (fp - float(y)) ** 2
    return total / len(probs)


def compute_brier_multiclass(prob_dicts: Sequence[Mapping[str, float]], labels: Sequence[str]) -> float:
    """Compute multiclass Brier score: mean(sum_c (p_{i,c} - 1[c == y_i])^2)."""
    if len(prob_dicts) != len(labels) or not prob_dicts:
        raise ValueError("prob_dicts and labels must be non-empty sequences of equal length")
    total = 0.0
    for pmap, true_label in zip(prob_dicts, labels):
        keys = set(pmap.keys()) | {true_label}
        sq = 0.0
        for k in keys:
            pk = float(pmap.get(k, 0.0))
            if not math.isfinite(pk) or pk < 0.0 or pk > 1.0:
                raise ValueError(f"probability out of [0, 1] for {k!r}: {pk}")
            yk = 1.0 if k == true_label else 0.0
            sq += (pk - yk) ** 2
        total += sq
    return total / len(prob_dicts)


def compute_rps(probs_ordered: Sequence[float], true_index: int) -> float:
    """Compute Ranked Probability Score for one ordered score prediction."""
    k = len(probs_ordered)
    if k < 2:
        raise ValueError("RPS requires at least 2 ordered levels")
    if isinstance(true_index, bool) or not (0 <= true_index < k):
        raise ValueError(f"true_index {true_index!r} out of range 0..{k - 1}")
    cdf_pred = 0.0
    sq_sum = 0.0
    for m in range(k - 1):
        pm = float(probs_ordered[m])
        if not math.isfinite(pm) or pm < 0.0 or pm > 1.0:
            raise ValueError(f"ordered probability out of [0, 1]: {pm}")
        cdf_pred += pm
        cdf_true = 1.0 if m >= true_index else 0.0
        sq_sum += (cdf_pred - cdf_true) ** 2
    return sq_sum / (k - 1)


def compute_mean_rps(prob_vectors: Sequence[Sequence[float]], true_indices: Sequence[int]) -> float:
    """Compute mean Ranked Probability Score across ordered score cases."""
    if len(prob_vectors) != len(true_indices) or not prob_vectors:
        raise ValueError("prob_vectors and true_indices must be non-empty sequences of equal length")
    return sum(compute_rps(pv, idx) for pv, idx in zip(prob_vectors, true_indices)) / len(prob_vectors)


def compute_ece(confidences: Sequence[float], correctness: Sequence[int], *, num_bins: int = 10) -> float:
    """Compute equal-width Expected Calibration Error over [0, 1]."""
    if len(confidences) != len(correctness) or not confidences:
        raise ValueError("confidences and correctness must be non-empty sequences of equal length")
    if num_bins < 1:
        raise ValueError("num_bins must be >= 1")
    buckets: list[list[tuple[float, int]]] = [[] for _ in range(num_bins)]
    for conf, corr in zip(confidences, correctness):
        fc = float(conf)
        if not math.isfinite(fc) or fc < 0.0 or fc > 1.0:
            raise ValueError(f"confidence out of [0, 1]: {fc}")
        if corr not in (0, 1):
            raise ValueError(f"correctness must be 0 or 1, got {corr!r}")
        idx = min(num_bins - 1, int(fc * num_bins))
        buckets[idx].append((fc, corr))
    n = len(confidences)
    ece = 0.0
    for bucket in buckets:
        if not bucket:
            continue
        avg_conf = sum(c for c, _ in bucket) / len(bucket)
        avg_acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_acc - avg_conf)
    return ece


def compute_l1_distance(probs_a: Mapping[str, float], probs_b: Mapping[str, float]) -> float:
    """Compute L1 distance between two discrete probability distributions."""
    keys = set(probs_a.keys()) | set(probs_b.keys())
    return sum(abs(float(probs_a.get(k, 0.0)) - float(probs_b.get(k, 0.0))) for k in keys)


def compute_percentile(values: Sequence[float], q: float) -> float:
    """Compute linear-interpolated (R-7) quantile q in [0.0, 1.0] over finite numeric values."""
    if isinstance(q, bool) or not isinstance(q, (int, float)) or not math.isfinite(float(q)) or not (0.0 <= float(q) <= 1.0):
        raise ValueError(f"q must be a finite float in [0.0, 1.0], got {q!r}")
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise ValueError("values must be a sequence of finite numbers")
    if not values:
        return 0.0
    clean: list[float] = []
    for raw in values:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise ValueError(f"percentile value must be numeric, got {raw!r}")
        try:
            fv = float(raw)
        except OverflowError as exc:
            raise ValueError(f"percentile value overflowed float: {raw!r}") from exc
        if not math.isfinite(fv):
            raise ValueError(f"percentile value must be finite, got {raw!r}")
        clean.append(fv)
    clean.sort()
    if len(clean) == 1:
        return clean[0]
    pos = float(q) * (len(clean) - 1)
    lo, hi = math.floor(pos), math.ceil(pos)
    return clean[lo] if lo == hi else clean[lo] + (pos - lo) * (clean[hi] - clean[lo])


def _summarize_sensitivity_group(
    items: Sequence[CaseEvaluation], *, low_max: float, high_min: float
) -> SensitivityGroupSummary:
    shuffles = [r.shuffle for r in items if r.shuffle is not None]
    count = len(shuffles)
    if count == 0:
        return SensitivityGroupSummary(0, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0, 0, 0)
    deltas = [s.delta_prob_l1 for s in shuffles]
    flips = sum(1 for s in shuffles if s.decision_flipped)
    high_n = sum(1 for d in deltas if d >= high_min)
    stable_n = sum(1 for d in deltas if d <= low_max)
    return SensitivityGroupSummary(
        tested_count=count, flip_count=flips, flip_rate=flips / count,
        mean_delta_prob_l1=sum(deltas) / count,
        p50_delta_prob_l1=compute_percentile(deltas, 0.50),
        p95_delta_prob_l1=compute_percentile(deltas, 0.95),
        max_delta_prob_l1=max(deltas),
        stable_count=stable_n, moderate_count=count - stable_n - high_n, high_shift_count=high_n,
    )


def compute_sensitivity_stratification(
    results: Sequence[CaseEvaluation],
    *,
    low_max: float = DEFAULT_L1_LOW_MAX,
    high_min: float = DEFAULT_L1_HIGH_MIN,
) -> SensitivityStratification:
    """Compute aggregate L1-shift strata, percentiles, and per-split/expected-choice summaries."""
    for name, raw in (("low_max", low_max), ("high_min", high_min)):
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
            raise ValueError(f"{name} must be a finite float in [0.0, 2.0], got {raw!r}")
    lo_f, hi_f = float(low_max), float(high_min)
    if not (0.0 <= lo_f < hi_f <= 2.0):
        raise ValueError(f"require 0.0 <= low_max < high_min <= 2.0, got low_max={lo_f}, high_min={hi_f}")
    tested = [r for r in results if r.shuffle is not None]
    for r in tested:
        assert r.shuffle is not None
        d = r.shuffle.delta_prob_l1
        if isinstance(d, bool) or not isinstance(d, (int, float)) or not math.isfinite(float(d)) or float(d) < 0.0:
            raise ValueError(f"invalid delta_prob_l1 on case {r.case_id!r}: {d!r}")
    overall = _summarize_sensitivity_group(tested, low_max=lo_f, high_min=hi_f)
    by_split: dict[str, list[CaseEvaluation]] = {}
    by_choice: dict[str, list[CaseEvaluation]] = {}
    for r in tested:
        by_split.setdefault(r.split, []).append(r)
        by_choice.setdefault(r.expected_choice if r.expected_choice is not None else "unspecified", []).append(r)
    return SensitivityStratification(
        tested_count=overall.tested_count, flip_count=overall.flip_count, low_max=lo_f, high_min=hi_f,
        mean_delta_prob_l1=overall.mean_delta_prob_l1, p50_delta_prob_l1=overall.p50_delta_prob_l1,
        p95_delta_prob_l1=overall.p95_delta_prob_l1, max_delta_prob_l1=overall.max_delta_prob_l1,
        stable=overall.stable_count, moderate=overall.moderate_count, high_shift=overall.high_shift_count,
        by_split={k: _summarize_sensitivity_group(v, low_max=lo_f, high_min=hi_f) for k, v in sorted(by_split.items())},
        by_expected_choice={k: _summarize_sensitivity_group(v, low_max=lo_f, high_min=hi_f) for k, v in sorted(by_choice.items())},
    )


def _assert_tuning_radar_firewall(entries: Sequence[TuningRadarEntry]) -> None:
    """Fail-closed exit-3 guard: tuning_sensitivity_radar may ONLY contain split=='tuning' & tier=='public'."""
    for entry in entries:
        if entry.split != "tuning" or entry.tier != "public":
            raise PrivateLockboxError(
                f"3-tier split firewall violation in tuning_sensitivity_radar: "
                f"case {entry.case_id!r} has split={entry.split!r}, tier={entry.tier!r}"
            )


def build_tuning_sensitivity_radar(
    results: Sequence[CaseEvaluation], *, top_k: int = DEFAULT_RADAR_TOP_K
) -> tuple[TuningRadarEntry, ...]:
    """Return top-K public tuning-only shuffle cases sorted by (decision_flipped desc, delta_prob_l1 desc)."""
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError(f"top_k must be an integer >= 1, got {top_k!r}")
    candidates = [
        TuningRadarEntry(
            case_id=r.case_id, category=r.category, split=r.split, tier=r.tier, kind=r.kind,
            expected_band=r.expected_band, expected_choice=r.expected_choice,
            predicted_band=r.predicted_band, predicted_choice=r.predicted_choice,
            shuffled_band=r.shuffle.shuffled_band, shuffled_choice=r.shuffle.shuffled_choice,
            delta_prob_l1=r.shuffle.delta_prob_l1, decision_flipped=r.shuffle.decision_flipped,
            permutations_tested=r.shuffle.permutations_tested, flipped_permutations=r.shuffle.flipped_permutations,
            original_order=r.shuffle.original_order, shuffled_order=r.shuffle.shuffled_order,
        )
        for r in results
        if r.split == "tuning" and r.tier == "public" and r.shuffle is not None
    ]
    candidates.sort(key=lambda e: (not e.decision_flipped, -e.delta_prob_l1, e.case_id))
    selected = tuple(candidates[:top_k])
    _assert_tuning_radar_firewall(selected)
    return selected


def _pearson_r(xs: Sequence[float], ys: Sequence[float]) -> float | None:
    if len(xs) != len(ys) or len(xs) < 2:
        return None
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    dx = [x - mx for x in xs]
    dy = [y - my for y in ys]
    vx = sum(a * a for a in dx)
    vy = sum(b * b for b in dy)
    if vx <= 1e-15 or vy <= 1e-15:
        return None
    r = sum(a * b for a, b in zip(dx, dy)) / math.sqrt(vx * vy)
    return max(-1.0, min(1.0, r))


def _parse_snorkel_entry(
    raw: Any, *, block_max: float, pass_min: float
) -> tuple[float | None, str | None]:
    """Return (probability, hardened_decision_or_None_if_abstained)."""
    if raw is None:
        return None, None
    if isinstance(raw, Mapping):
        raw_p = raw.get("prob")
        prob: float | None = None
        if raw_p is not None and not isinstance(raw_p, bool) and isinstance(raw_p, (int, float)):
            fp = float(raw_p)
            if math.isfinite(fp):
                prob = fp
        if raw.get("abstained") is True:
            return prob, None
        dec = raw.get("decision")
        if isinstance(dec, str) and dec.strip():
            d = dec.strip().lower()
            return prob, None if d == "unsure" else d
        if prob is None:
            return None, None
        if prob >= pass_min:
            return prob, "pass"
        if prob <= block_max:
            return prob, "block"
        return prob, None
    if not isinstance(raw, bool) and isinstance(raw, (int, float)):
        fp = float(raw)
        if not math.isfinite(fp):
            return None, None
        if fp >= pass_min:
            return fp, "pass"
        if fp <= block_max:
            return fp, "block"
        return fp, None
    raise ValueError(f"unsupported snorkel prediction entry: {raw!r}")


def compute_snorkel_diagnostics(
    spec_predictions: Mapping[str, Mapping[str, Any]],
    *,
    block_max: float = 0.15,
    pass_min: float = 0.85,
    redundancy_threshold: float = DEFAULT_REDUNDANCY_THRESHOLD,
) -> SnorkelDiagnostics:
    """Compute Snorkel-style per-spec coverage, pairwise overlap, conflict rate, and Pearson correlation."""
    spec_ids = sorted(str(s) for s in spec_predictions.keys())
    cohort = sorted({str(ph) for preds in spec_predictions.values() for ph in preds.keys()})
    cohort_size = len(cohort)

    parsed: dict[str, dict[str, tuple[float | None, str | None]]] = {}
    coverage: dict[str, float] = {}
    for sid in spec_ids:
        raw_map = spec_predictions[sid]
        parsed[sid] = {}
        voted = 0
        for ph in cohort:
            prob, dec = _parse_snorkel_entry(raw_map.get(ph), block_max=block_max, pass_min=pass_min)
            parsed[sid][ph] = (prob, dec)
            if dec is not None:
                voted += 1
        coverage[sid] = (voted / cohort_size) if cohort_size > 0 else 0.0

    corr_matrix: dict[str, dict[str, float | None]] = {
        sid: {other: (1.0 if sid == other else None) for other in spec_ids} for sid in spec_ids
    }
    pairs: list[SnorkelPairMetric] = []
    redundant_pairs: list[tuple[str, str]] = []

    for i, sa in enumerate(spec_ids):
        for sb in spec_ids[i + 1 :]:
            overlap = 0
            conflicts = 0
            xs: list[float] = []
            ys: list[float] = []
            for ph in cohort:
                pa, da = parsed[sa][ph]
                pb, db = parsed[sb][ph]
                if pa is not None and pb is not None:
                    xs.append(pa)
                    ys.append(pb)
                if da is not None and db is not None:
                    overlap += 1
                    if da != db:
                        conflicts += 1
            r = _pearson_r(xs, ys)
            corr_matrix[sa][sb] = r
            corr_matrix[sb][sa] = r
            is_redundant = r is not None and abs(r) > redundancy_threshold
            if is_redundant:
                redundant_pairs.append((sa, sb))
            pairs.append(
                SnorkelPairMetric(
                    spec_a=sa,
                    spec_b=sb,
                    overlap_count=overlap,
                    overlap_rate=(overlap / cohort_size) if cohort_size > 0 else 0.0,
                    conflict_count=conflicts,
                    conflict_rate=(conflicts / overlap) if overlap > 0 else 0.0,
                    pearson_r=r,
                    redundant=is_redundant,
                )
            )

    return SnorkelDiagnostics(
        cohort_size=cohort_size,
        redundancy_threshold=redundancy_threshold,
        per_spec_coverage=coverage,
        pairs=tuple(pairs),
        correlation_matrix=corr_matrix,
        redundant_pairs=tuple(redundant_pairs),
    )


# ---------------------------------------------------------------------------
# Symlink-safe & permission-checked Control Bank Loaders (Tier 1 & Tier 2)
# ---------------------------------------------------------------------------

def _detect_git_roots() -> tuple[Path, ...]:
    roots: list[Path] = [REPO_ROOT.resolve()]
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=False, timeout=5,
        )
        if top.returncode == 0 and top.stdout.strip():
            roots.append(Path(top.stdout.strip()).resolve())
        common = subprocess.run(
            ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
            capture_output=True, text=True, check=False, timeout=5,
        )
        if common.returncode == 0 and common.stdout.strip():
            roots.append(Path(common.stdout.strip()).resolve().parent)
    except (OSError, subprocess.SubprocessError):
        pass
    return tuple(dict.fromkeys(roots))


def _is_inside_any(target: Path, roots: Sequence[Path]) -> bool:
    for candidate in (Path(os.path.abspath(target)), Path(os.path.realpath(target))):
        for root in roots:
            r_real = Path(os.path.realpath(root))
            try:
                candidate.relative_to(r_real)
                return True
            except ValueError:
                pass
    return False


def _open_dir_safe(
    path: Path, *, require_private: bool, forbid_inside: Sequence[Path] = ()
) -> int:
    err_cls = PrivateLockboxError if require_private else ControlLoadError
    if require_private and _is_inside_any(path, forbid_inside):
        raise PrivateLockboxError(f"private lockbox directory must live outside repository: {path}")
    if require_private:
        cur = Path(os.path.abspath(path))
        while cur != cur.parent:
            try:
                ast = os.lstat(cur)
            except OSError as exc:
                raise PrivateLockboxError(f"private lockbox ancestor unreadable: {cur}") from exc
            if stat.S_ISLNK(ast.st_mode) and str(cur) not in ("/var", "/tmp", "/etc"):
                raise PrivateLockboxError(f"private lockbox path/ancestor must not be a symlink: {cur}")
            cur = cur.parent
    else:
        try:
            st0 = os.lstat(path)
        except OSError as exc:
            raise ControlLoadError(f"controls directory unreadable: {path}") from exc
        if stat.S_ISLNK(st0.st_mode) or not stat.S_ISDIR(st0.st_mode):
            raise ControlLoadError(f"controls directory must be a real non-symlink directory: {path}")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise err_cls(f"cannot open directory safely (symlink or missing): {path}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISDIR(fst.st_mode):
            raise err_cls(f"path is not a directory: {path}")
        if require_private and (stat.S_IMODE(fst.st_mode) & 0o077) != 0:
            mode_str = oct(stat.S_IMODE(fst.st_mode))[2:]
            raise PrivateLockboxError(
                f"private lockbox directory {path} has loose mode {mode_str} (group/world access forbidden; require 0700)"
            )
    except Exception:
        os.close(fd)
        raise
    return fd


def _read_json_nofollow(path: Path, *, dir_fd: int | None = None, require_private: bool = False) -> Any:
    err_cls = PrivateLockboxError if require_private else ControlLoadError
    name = path.name if dir_fd is not None else str(path)
    try:
        st = os.lstat(name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(path)
    except OSError as exc:
        raise err_cls(f"control file unreadable: {path}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise err_cls(f"control file must be a regular non-symlink file: {path}")
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise err_cls(f"control file is not a regular file: {path}")
        if require_private and (stat.S_IMODE(fst.st_mode) & 0o077) != 0:
            mode_str = oct(stat.S_IMODE(fst.st_mode))[2:]
            raise PrivateLockboxError(
                f"private lockbox file {path} has loose mode {mode_str} (group/world access forbidden; require 0600)"
            )
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return json.load(handle)
    except ControlLoadError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise err_cls(f"malformed control JSON in {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_control_file(raw: Any, *, source: Path, tier: str) -> tuple[str, str, list[ControlCase]]:
    if not isinstance(raw, Mapping):
        raise ControlLoadError(f"{source}: root must be a JSON object")
    sv = raw.get("schema_version")
    if isinstance(sv, bool) or sv != SCHEMA_VERSION:
        raise ControlLoadError(f"{source}: schema_version must be {SCHEMA_VERSION}")
    category = raw.get("category")
    spec_ref = raw.get("spec_ref")
    cal_model = raw.get("calibrated_model")
    if not isinstance(category, str) or not category.strip():
        raise ControlLoadError(f"{source}: category must be a non-empty string")
    if not isinstance(spec_ref, str) or not spec_ref.strip():
        raise ControlLoadError(f"{source}: spec_ref must be a non-empty string")
    if not isinstance(cal_model, str) or cal_model.strip() != client_mod.PINNED_SERVING_MODEL:
        raise ControlLoadError(
            f"{source}: calibrated_model must be {client_mod.PINNED_SERVING_MODEL!r}, got {cal_model!r}"
        )
    raw_cases = raw.get("cases")
    if not isinstance(raw_cases, Sequence) or isinstance(raw_cases, (str, bytes)) or not raw_cases:
        raise ControlLoadError(f"{source}: cases must be a non-empty list")

    parsed: list[ControlCase] = []
    for idx, item in enumerate(raw_cases):
        if not isinstance(item, Mapping):
            raise ControlLoadError(f"{source}: cases[{idx}] must be an object")
        cid = item.get("case_id")
        split = item.get("split")
        kind = item.get("kind")
        qtype = item.get("question_type")
        exp_band = item.get("expected_band")
        inp = item.get("input")
        replay = item.get("replay")
        if not isinstance(cid, str) or not cid.strip():
            raise ControlLoadError(f"{source}: cases[{idx}].case_id must be a non-empty string")
        if split not in VALID_SPLITS:
            raise ControlLoadError(f"{source}: case {cid!r} split must be in {sorted(VALID_SPLITS)}")
        if not isinstance(kind, str) or not kind.strip():
            raise ControlLoadError(f"{source}: case {cid!r} kind must be a non-empty string")
        if qtype not in VALID_QUESTION_TYPES:
            raise ControlLoadError(f"{source}: case {cid!r} question_type invalid: {qtype!r}")
        if exp_band not in VALID_BANDS:
            raise ControlLoadError(f"{source}: case {cid!r} expected_band invalid: {exp_band!r}")
        if not isinstance(inp, Mapping) or not isinstance(replay, Mapping):
            raise ControlLoadError(f"{source}: case {cid!r} requires object input and replay fields")

        exp_outcome = item.get("expected_outcome")
        if exp_outcome is not None and (isinstance(exp_outcome, bool) or exp_outcome not in (0, 1)):
            raise ControlLoadError(f"{source}: case {cid!r} expected_outcome must be 0, 1, or null")
        exp_choice = item.get("expected_choice")
        if exp_choice is not None and (not isinstance(exp_choice, str) or not exp_choice.strip()):
            raise ControlLoadError(f"{source}: case {cid!r} expected_choice must be non-empty string or null")
        exp_lvl = item.get("expected_level_index")
        if exp_lvl is not None and (isinstance(exp_lvl, bool) or not isinstance(exp_lvl, int) or exp_lvl < 0):
            raise ControlLoadError(f"{source}: case {cid!r} expected_level_index must be non-negative int or null")
        raw_levels = item.get("levels", ())
        if isinstance(raw_levels, (str, bytes)) or not isinstance(raw_levels, Sequence):
            raise ControlLoadError(f"{source}: case {cid!r} levels must be a list of strings")
        if any(not isinstance(x, str) or not x.strip() for x in raw_levels):
            raise ControlLoadError(f"{source}: case {cid!r} levels entries must be non-empty strings")
        levels = tuple(x.strip() for x in raw_levels)
        if len(set(levels)) != len(levels):
            raise ControlLoadError(f"{source}: case {cid!r} levels must be unique")
        if qtype == "score" and len(levels) < 2:
            raise ControlLoadError(f"{source}: score case {cid!r} requires at least 2 levels")
        if exp_lvl is not None and exp_lvl >= len(levels):
            raise ControlLoadError(
                f"{source}: case {cid!r} expected_level_index={exp_lvl} out of range for {len(levels)} levels"
            )

        parsed.append(
            ControlCase(
                case_id=cid.strip(),
                category=category.strip(),
                spec_ref=spec_ref.strip(),
                tier=tier,
                split=str(split),
                kind=kind.strip(),
                question_type=str(qtype),
                expected_band=str(exp_band),
                expected_outcome=int(exp_outcome) if exp_outcome is not None else None,
                expected_choice=exp_choice.strip() if exp_choice is not None else None,
                expected_level_index=int(exp_lvl) if exp_lvl is not None else None,
                levels=levels,
                pair_id=str(item["pair_id"]).strip() if isinstance(item.get("pair_id"), str) and item["pair_id"].strip() else None,
                baseline_case_id=str(item["baseline_case_id"]).strip() if isinstance(item.get("baseline_case_id"), str) and item["baseline_case_id"].strip() else None,
                input_data=dict(inp),
                replay=dict(replay),
            )
        )
    return category.strip(), spec_ref.strip(), parsed


def _load_dir_controls(
    directory: Path,
    *,
    tier: str,
    require_private: bool,
    forbid_inside: Sequence[Path] = (),
) -> tuple[list[ControlCase], list[str], dict[str, str]]:
    dir_fd = _open_dir_safe(directory, require_private=require_private, forbid_inside=forbid_inside)
    cases: list[ControlCase] = []
    files: list[str] = []
    spec_refs: dict[str, str] = {}
    try:
        entries = sorted(n for n in os.listdir(dir_fd) if n.endswith(".json"))
        for fname in entries:
            fpath = directory / fname
            raw = _read_json_nofollow(fpath, dir_fd=dir_fd, require_private=require_private)
            cat, sref, parsed = _parse_control_file(raw, source=fpath, tier=tier)
            cases.extend(parsed)
            files.append(str(fpath))
            spec_refs.setdefault(cat, sref)
    finally:
        os.close(dir_fd)
    return cases, files, spec_refs


def load_control_bank(
    controls_dir: Union[PathLike, None] = None,
    *,
    private_dir: Union[PathLike, None] = None,
    repo_roots: Sequence[PathLike] | None = None,
) -> ControlBank:
    """Load Tier 1 public controls and optional Tier 2 private Lockbox fail-closed."""
    pub_dir = Path(controls_dir) if controls_dir is not None else DEFAULT_CONTROLS_DIR
    pub_cases, pub_files, spec_refs = _load_dir_controls(pub_dir, tier="public", require_private=False)
    if not pub_cases:
        raise ControlLoadError(f"no control JSON files found in {pub_dir}")

    all_cases = list(pub_cases)
    all_files = list(pub_files)
    priv_count = 0

    if private_dir is not None:
        pdir = Path(private_dir)
        roots = tuple(Path(r) for r in repo_roots) if repo_roots is not None else _detect_git_roots()
        priv_cases, priv_files, priv_refs = _load_dir_controls(
            pdir, tier="private_lockbox", require_private=True, forbid_inside=roots
        )
        all_cases.extend(priv_cases)
        all_files.extend(priv_files)
        priv_count = len(priv_cases)
        for cat, sref in priv_refs.items():
            spec_refs.setdefault(cat, sref)

    seen_ids: set[str] = set()
    for c in all_cases:
        if c.case_id in seen_ids:
            raise ControlLoadError(f"duplicate control case_id: {c.case_id!r}")
        seen_ids.add(c.case_id)

    return ControlBank(
        cases=tuple(all_cases),
        files=tuple(all_files),
        public_count=len(pub_cases),
        private_count=priv_count,
        spec_refs=spec_refs,
    )


# ---------------------------------------------------------------------------
# Offline Replay Transport & Case Evaluators
# ---------------------------------------------------------------------------

def _replay_client(
    answers: Mapping[str, Any],
    *,
    serving_model: str = client_mod.PINNED_SERVING_MODEL,
    retention: str | None = "not-stored",
    request_id: str = "req-cal-replay",
) -> client_mod.FastinoClient:
    def _transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
        del url, body, headers, timeout
        payload = json.dumps(
            {
                "model": serving_model,
                "request_id": request_id,
                "answers": dict(answers),
                "usage": {"input_tokens": 200, "output_tokens": 0},
            }
        ).encode("utf-8")
        resp_headers: list[tuple[str, str]] = [("X-Request-Id", request_id)]
        if retention is not None:
            resp_headers.insert(0, ("X-Fastino-Data-Retention", retention))
        return client_mod.TransportResponse(
            status=200,
            headers=tuple(resp_headers),
            body=payload,
        )

    fake_key = "fast_" + "sk_" + "calibration_offline_replay"
    return client_mod.FastinoClient(
        env={client_mod.API_KEY_ENV_VAR: fake_key},
        transport=_transport,
        sleep_fn=lambda _: None,
    )


def _build_shuffle_orders(
    default_order: tuple[str, ...],
    shuffle_mode: str,
) -> tuple[tuple[str, ...], ...]:
    """Build deterministic non-identity option permutations for shuffle invariance."""
    if not isinstance(shuffle_mode, str) or shuffle_mode not in VALID_SHUFFLE_MODES:
        raise ValueError(f"shuffle_mode must be one of {sorted(VALID_SHUFFLE_MODES)}, got {shuffle_mode!r}")
    rev = tuple(reversed(default_order))
    if shuffle_mode == "reversed":
        return (rev,)
    candidates = [rev] + [
        default_order[i:] + default_order[:i] for i in range(1, len(default_order))
    ]
    orders: list[tuple[str, ...]] = []
    for order in candidates:
        if order != default_order and order not in orders:
            orders.append(order)
    return tuple(orders)


def _evaluate_noul_case(
    case: ControlCase,
    *,
    mode: str,
    live_client: client_mod.FastinoClient | None,
    thresholds_path: Union[PathLike, None],
    specs_dir: Union[PathLike, None],
    stop_event: threading.Event | None = None,
) -> CaseEvaluation:
    if stop_event is not None and stop_event.is_set():
        raise _HardStopCancelled()
    inp = case.input_data
    if mode == "offline":
        serving = str(case.replay.get("serving_model", client_mod.PINNED_SERVING_MODEL))
        answers = case.replay.get("answers", {})
        ret = case.replay.get("retention", "not-stored")
        cli = _replay_client(answers, serving_model=serving, retention=ret, request_id=f"replay-{case.case_id}")
    else:
        assert live_client is not None
        cli = live_client

    res = checks_mod.evaluate_noul_suite(
        glide_client=cli,
        slice_contract=str(inp.get("slice_contract", "")),
        done_when_criteria=list(inp.get("done_when_criteria", ())),
        deterministic_evidence=inp.get("deterministic_evidence"),
        diff_files=inp.get("diff_files", ()),
        pr_title=str(inp.get("pr_title", "")),
        pr_body=str(inp.get("pr_body", "")),
        commit_messages=list(inp.get("commit_messages", ())),
        thresholds_path=thresholds_path,
        specs_dir=specs_dir,
    )
    if res.exit_code == 5:
        if stop_event is not None:
            stop_event.set()
        raise client_mod.RetentionHardStopError(
            "stored" if res.error_code == "request_was_stored" else (res.retention or None)
        )
    if res.error_code is not None and res.exit_code in (2, 3, 4):
        return CaseEvaluation(
            case_id=case.case_id,
            category=case.category,
            tier=case.tier,
            split=case.split,
            kind=case.kind,
            question_type=case.question_type,
            expected_band=case.expected_band,
            predicted_band="unsure",
            expected_choice=None,
            predicted_choice=None,
            serving_model=res.serving_model,
            serving_model_ok=(res.serving_model == client_mod.PINNED_SERVING_MODEL),
            confident=False,
            correct=False,
            packet_hash=res.packet_sha256,
            probability=None,
            probabilities={},
            error_code=res.error_code,
            diagnostic=res.diagnostic,
            gated_band="unsure",
        )

    cv = res.categories[case.category]
    probs = [q.probability for q in cv.questions if q.probability is not None]
    agg_prob = min(probs) if probs else None
    confident = cv.band != "unsure"
    correct = cv.band == case.expected_band
    return CaseEvaluation(
        case_id=case.case_id,
        category=case.category,
        tier=case.tier,
        split=case.split,
        kind=case.kind,
        question_type=case.question_type,
        expected_band=case.expected_band,
        predicted_band=cv.band,
        expected_choice=None,
        predicted_choice=None,
        serving_model=cv.serving_model,
        serving_model_ok=(cv.serving_model == client_mod.PINNED_SERVING_MODEL),
        confident=confident,
        correct=correct,
        packet_hash=cv.packet_sha256,
        probability=agg_prob,
        probabilities={"yes": agg_prob, "no": max(0.0, min(1.0, 1.0 - agg_prob))} if agg_prob is not None else {},
        error_code=cv.error_code,
        diagnostic=cv.diagnostic,
        spec_id=cv.spec_id,
        question_spec_hash=cv.question_spec_hash,
        question_id=cv.questions[0].question_id if cv.questions else case.category,
        retention_header=res.retention,
        request_id=cv.request_id or res.request_id,
        thresholds_applied=cv.thresholds.to_dict(),
        input_tokens=int(res.usage.get("input_tokens") or 0),
        gated_band=cv.band,
        api_calls=len(res.categories),
    )


def _check_trace_retention(mv: triage_mod.MutantVerdict, stop_event: threading.Event | None) -> None:
    """Defense-in-depth exit-5 guard across every recorded tree route_trace step."""
    for step in mv.route_trace:
        ret = step.get("retention")
        if ret not in client_mod.ALLOWED_RETENTION_VALUES:
            if stop_event is not None:
                stop_event.set()
            raise client_mod.RetentionHardStopError(str(ret) if ret is not None else None)


def _verdict_model_ok(mv: triage_mod.MutantVerdict) -> bool:
    """Verify pinned serving model on the terminal verdict and every visited tree node."""
    if mv.serving_model != client_mod.PINNED_SERVING_MODEL:
        return False
    return all(step.get("serving_model") == client_mod.PINNED_SERVING_MODEL for step in mv.route_trace)


def _is_prefiltered_eval(ev: CaseEvaluation) -> bool:
    """Return True strictly for clean deterministic pre-filter evaluations with 0 API calls."""
    return (
        ev.decision_source == prefilter_mod.PREFILTER_DECISION_SOURCE
        and ev.api_calls == 0
        and ev.serving_model == ""
        and ev.error_code is None
    )


def _resolve_tree_shuffle_replays(
    replay: Mapping[str, Any],
    *,
    node_id: str,
    question_id: str,
    default_order: tuple[str, ...],
    shuffle_mode: str,
    num_orders: int,
    base_answers: Mapping[str, Any],
) -> list[dict[str, Any]] | None:
    """Resolve optional replay['tree_shuffled_answers'] for an active tree choice node fail-closed."""
    raw = replay.get("tree_shuffled_answers")
    if not isinstance(raw, Mapping) or not raw:
        return None
    entry = raw.get(node_id) if node_id in raw else raw.get(question_id)
    if shuffle_mode == "reversed":
        if isinstance(entry, Mapping) and entry:
            return [{**base_answers, question_id: dict(entry)}]
        cyclic_len = len(_build_shuffle_orders(default_order, "cyclic"))
        if (
            not isinstance(entry, (str, bytes, bytearray))
            and isinstance(entry, Sequence)
            and len(entry) in (1, cyclic_len)
            and all(isinstance(item, Mapping) and item for item in entry)
        ):
            return [{**base_answers, question_id: dict(entry[0])}]
        return None
    if (
        not isinstance(entry, (str, bytes, bytearray))
        and isinstance(entry, Sequence)
        and len(entry) == num_orders
        and all(isinstance(item, Mapping) and item for item in entry)
    ):
        return [{**base_answers, question_id: dict(item)} for item in entry]
    return None


def _validate_unit_rate(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(float(value)) or not (0.0 <= float(value) <= 1.0):
        raise ValueError(f"{name} must be a finite float in [0.0, 1.0], got {value!r}")
    return float(value)


def _raise_if_exit5(res: triage_mod.MutantTriageResult, stop_event: threading.Event | None) -> None:
    if res.exit_code == 5:
        if stop_event is not None:
            stop_event.set()
        raise client_mod.RetentionHardStopError(
            "stored" if res.error_code == "request_was_stored" else (res.retention or None)
        )


def _evaluate_choice_case(
    case: ControlCase,
    *,
    mode: str,
    live_client: client_mod.FastinoClient | None,
    thresholds_path: Union[PathLike, None],
    spec_path: Union[PathLike, None],
    shuffle_mode: str = DEFAULT_SHUFFLE_MODE,
    stop_event: threading.Event | None = None,
) -> CaseEvaluation:
    if stop_event is not None and stop_event.is_set():
        raise _HardStopCancelled()

    def _choice_error(
        error_code: str,
        diagnostic: str,
        *,
        serving_model: str = "",
        serving_model_ok: bool = False,
        api_calls: int = 0,
    ) -> CaseEvaluation:
        return CaseEvaluation(
            case_id=case.case_id,
            category=case.category,
            tier=case.tier,
            split=case.split,
            kind=case.kind,
            question_type=case.question_type,
            expected_band=case.expected_band,
            predicted_band="unsure",
            expected_choice=case.expected_choice,
            predicted_choice=None,
            serving_model=serving_model,
            serving_model_ok=serving_model_ok,
            confident=False,
            correct=False,
            packet_hash="",
            probability=None,
            probabilities={},
            error_code=error_code,
            diagnostic=diagnostic,
            gated_band="unsure",
            api_calls=api_calls,
        )

    inp = case.input_data
    try:
        qspec = triage_mod.load_mutant_triage_spec(spec_path)
    except (checks_mod.SpecLintError, spec_mod.SpecValidationError) as exc:
        return _choice_error(getattr(exc, "error_code", "spec_validation_error"), str(exc))

    is_tree = qspec.shape == "two_level_tree"
    choice_nodes: dict[str, tuple[str, dict[str, Any], tuple[str, ...]]] = {}
    root_qid = ""
    default_order: tuple[str, ...] = ()
    if is_tree:
        assert isinstance(qspec.tree, Mapping)
        tree_nodes = qspec.tree["nodes"]
        root_nid = str(qspec.tree["root"])
        root_qid = str(tree_nodes[root_nid]["question"]["id"])
        for nid, node in tree_nodes.items():
            q = node.get("question") if isinstance(node, Mapping) else None
            if isinstance(q, Mapping) and q.get("type") == "choice":
                opts = tuple(k for k, _ in triage_mod.extract_choice_options(q))
                choice_nodes[str(nid)] = (str(q["id"]), dict(node), opts)
    else:
        default_order = tuple(k for k, _ in triage_mod.extract_choice_options(qspec.questions[0]))

    serving = str(case.replay.get("serving_model", client_mod.PINNED_SERVING_MODEL)) if mode == "offline" else ""
    ret = case.replay.get("retention", "not-stored") if mode == "offline" else None
    shuf_serving = str(case.replay.get("shuffled_serving_model", serving)) if mode == "offline" else ""
    shuf_ret = case.replay.get("shuffled_retention", ret) if mode == "offline" else None
    orig_answers: dict[str, Any] = {}
    has_tree_answers = False

    if mode == "offline":
        if is_tree:
            raw_tree = case.replay.get("tree_answers") if "tree_answers" in case.replay else case.replay.get("answers")
            has_tree_answers = isinstance(raw_tree, Mapping) and bool(raw_tree)
            if has_tree_answers:
                assert isinstance(raw_tree, Mapping)
                orig_answers = dict(raw_tree)
                assert isinstance(qspec.tree, Mapping)
                for nid, node in qspec.tree["nodes"].items():
                    nq = node.get("question") if isinstance(node, Mapping) else None
                    nqid = str(nq.get("id") or "") if isinstance(nq, Mapping) else ""
                    if nqid and nqid not in orig_answers and nid in orig_answers:
                        orig_answers[nqid] = orig_answers[nid]
                if root_qid not in orig_answers:
                    has_tree_answers = False
            cli_orig = _replay_client(orig_answers if has_tree_answers else {}, serving_model=serving, retention=ret, request_id=f"replay-{case.case_id}")
        else:
            raw_flat = case.replay.get("answers", {})
            cli_orig = _replay_client(raw_flat if isinstance(raw_flat, Mapping) else {}, serving_model=serving, retention=ret, request_id=f"replay-{case.case_id}")
    else:
        assert live_client is not None
        cli_orig = live_client

    evidence = inp.get("deterministic_evidence")
    mutants = [inp["mutant"]] if isinstance(inp.get("mutant"), Mapping) else list(inp.get("surviving_mutants", ()))

    if stop_event is not None and stop_event.is_set():
        raise _HardStopCancelled()
    if is_tree:
        res_orig = triage_mod.evaluate_mutant_tree(
            glide_client=cli_orig,
            deterministic_evidence=evidence,
            surviving_mutants=mutants,
            spec_path=spec_path,
            thresholds_path=thresholds_path,
            verify_choice_order_stability=False,
        )
    else:
        res_orig = triage_mod.evaluate_mutant_triage(
            glide_client=cli_orig,
            deterministic_evidence=evidence,
            surviving_mutants=mutants,
            option_order=default_order,
            thresholds_path=thresholds_path,
            spec_path=spec_path,
            dual_order=False,
        )
    total_api_calls = res_orig.api_calls
    _raise_if_exit5(res_orig, stop_event)
    if res_orig.error_code is not None and res_orig.exit_code in (2, 3, 4):
        return _choice_error(
            res_orig.error_code,
            res_orig.diagnostic,
            serving_model=res_orig.serving_model,
            serving_model_ok=(res_orig.serving_model == client_mod.PINNED_SERVING_MODEL),
            api_calls=total_api_calls,
        )
    if not res_orig.mutants:
        return _choice_error(
            "empty_mutants_in_choice_case",
            "choice control case must provide at least one surviving mutant",
            serving_model=res_orig.serving_model,
            api_calls=total_api_calls,
        )

    mv_orig = res_orig.mutants[0]
    _check_trace_retention(mv_orig, stop_event)

    # Account for deterministic pre-filter decisions (0 API calls, delta_prob_l1=0.0, no spoofed serving_model).
    if res_orig.api_calls == 0 and mv_orig.decision_source == prefilter_mod.PREFILTER_DECISION_SOURCE and mv_orig.serving_model == "":
        pf_order = next((opts for _, _, opts in choice_nodes.values()), ()) if is_tree else default_order
        pf_qid = (
            next((qid for qid, _, _ in choice_nodes.values()), root_qid)
            if is_tree
            else str(qspec.questions[0].get("id") or "classify_surviving_mutant")
        )
        pf_shuffle = ShuffleCaseResult(
            case_id=case.case_id,
            category=case.category,
            original_order=pf_order,
            shuffled_order=pf_order,
            original_choice=mv_orig.chosen_option,
            shuffled_choice=mv_orig.chosen_option,
            original_band=mv_orig.band,
            shuffled_band=mv_orig.band,
            delta_prob_l1=0.0,
            decision_flipped=False,
            permutations_tested=0,
            flipped_permutations=0,
        )
        band_ok = mv_orig.band == case.expected_band
        choice_ok = (case.expected_choice is None) or (mv_orig.chosen_option == case.expected_choice)
        return CaseEvaluation(
            case_id=case.case_id,
            category=case.category,
            tier=case.tier,
            split=case.split,
            kind=case.kind,
            question_type=case.question_type,
            expected_band=case.expected_band,
            predicted_band=mv_orig.band,
            expected_choice=case.expected_choice,
            predicted_choice=mv_orig.chosen_option,
            serving_model="",
            serving_model_ok=True,
            confident=(mv_orig.band != "unsure"),
            correct=(band_ok and choice_ok and mv_orig.error_code is None),
            packet_hash=mv_orig.packet_sha256,
            probability=None,
            probabilities={},
            error_code=mv_orig.error_code,
            diagnostic=mv_orig.diagnostic,
            shuffle=pf_shuffle,
            spec_id=res_orig.spec_id,
            question_spec_hash=res_orig.question_spec_hash,
            question_id=pf_qid,
            retention_header="",
            request_id="",
            thresholds_applied=res_orig.thresholds.to_dict(),
            input_tokens=0,
            gated_band=mv_orig.band,
            gated_abstained_by_gate=False,
            l1_shift_exceeded=False,
            max_l1_shift=res_orig.thresholds.max_l1_shift,
            gated_consensus_reason="deterministic_prefilter",
            decision_source=mv_orig.decision_source,
            prefilter_rule=mv_orig.prefilter_rule,
            api_calls=0,
        )

    if is_tree:
        if mode == "offline" and not has_tree_answers:
            return _choice_error(
                "missing_tree_answers",
                "offline two_level_tree replay requires non-empty tree_answers mapping covering the root node",
                serving_model=serving,
                api_calls=total_api_calls,
            )
        orig_model_ok = _verdict_model_ok(mv_orig)
        active_steps: dict[str, dict[str, Any]] = {}
        active_choice_ids: list[str] = []
        for step in mv_orig.route_trace:
            snid = str(step.get("node_id") or "")
            if step.get("question_type") == "choice" and snid in choice_nodes and snid not in active_steps:
                active_steps[snid] = step
                active_choice_ids.append(snid)

        if not active_choice_ids:
            term_qid = str(mv_orig.route_trace[-1].get("question_id") or root_qid) if mv_orig.route_trace else root_qid
            return CaseEvaluation(
                case_id=case.case_id,
                category=case.category,
                tier=case.tier,
                split=case.split,
                kind=case.kind,
                question_type=case.question_type,
                expected_band=case.expected_band,
                predicted_band=mv_orig.band,
                expected_choice=case.expected_choice,
                predicted_choice=None,
                serving_model=mv_orig.serving_model,
                serving_model_ok=orig_model_ok,
                confident=(mv_orig.band != "unsure"),
                correct=(mv_orig.band == case.expected_band and mv_orig.error_code is None),
                packet_hash=mv_orig.packet_sha256,
                probability=mv_orig.top_probability,
                probabilities=dict(mv_orig.probabilities),
                error_code=mv_orig.error_code,
                diagnostic=mv_orig.diagnostic,
                shuffle=None,
                spec_id=res_orig.spec_id,
                question_spec_hash=res_orig.question_spec_hash,
                question_id=term_qid,
                retention_header=res_orig.retention,
                request_id=mv_orig.request_id,
                thresholds_applied=res_orig.thresholds.to_dict(),
                input_tokens=int(res_orig.usage.get("input_tokens") or 0),
                gated_band=mv_orig.band,
                gated_abstained_by_gate=False,
                l1_shift_exceeded=False,
                max_l1_shift=res_orig.thresholds.max_l1_shift,
                gated_consensus_reason="tree_noul_terminal",
                decision_source=mv_orig.decision_source,
                prefilter_rule=None,
                api_calls=total_api_calls,
            )

        plan: list[tuple[str, str, dict[str, Any], tuple[str, ...], list[tuple[tuple[str, ...], client_mod.FastinoClient]]]] = []
        for nid in active_choice_ids:
            qid, node_obj, node_default_order = choice_nodes[nid]
            orders = _build_shuffle_orders(node_default_order, shuffle_mode)
            if mode == "offline":
                replays = _resolve_tree_shuffle_replays(
                    case.replay,
                    node_id=nid,
                    question_id=qid,
                    default_order=node_default_order,
                    shuffle_mode=shuffle_mode,
                    num_orders=len(orders),
                    base_answers=orig_answers,
                )
                if replays is None:
                    return _choice_error(
                        "missing_shuffled_answers",
                        f"offline {shuffle_mode} tree replay requires tree_shuffled_answers[{nid!r}] with {len(orders)} non-empty answer mapping(s)",
                        serving_model=mv_orig.serving_model,
                        serving_model_ok=orig_model_ok,
                        api_calls=total_api_calls,
                    )
                clients = [
                    _replay_client(ans_map, serving_model=shuf_serving, retention=shuf_ret, request_id=f"replay-{case.case_id}-{nid}-shuf-{idx}")
                    for idx, ans_map in enumerate(replays)
                ]
            else:
                assert live_client is not None
                clients = [live_client] * len(orders)
            plan.append((nid, qid, node_obj, node_default_order, list(zip(orders, clients))))

        total_perms = 0
        flipped_permutations = 0
        all_shuf_model_ok = True
        first_shuf_error_code: str | None = None
        first_shuf_diagnostic = ""
        worst_rank: tuple[int, float] | None = None
        worst_orig_order: tuple[str, ...] = ()
        worst_order: tuple[str, ...] = ()
        worst_orig_choice: str | None = None
        worst_shuf_choice: str | None = None
        worst_mv: triage_mod.MutantVerdict | None = None
        worst_res_shuf: triage_mod.MutantTriageResult | None = None
        worst_shuf_probs: dict[str, float] = {}
        worst_delta_l1 = 0.0
        gated_band = mv_orig.band
        any_l1_exceeded = False
        gated_reason = ""
        max_l1_val = res_orig.thresholds.max_l1_shift

        for nid, _qid, node_obj, node_default_order, order_clients in plan:
            orig_step = active_steps[nid]
            orig_choice = orig_step.get("chosen_option")
            orig_probs = orig_step.get("probabilities") if isinstance(orig_step.get("probabilities"), Mapping) else {}
            orig_err = orig_step.get("error_code")
            reversed_order = tuple(reversed(node_default_order))
            rev_step: dict[str, Any] | None = None
            rev_mv: triage_mod.MutantVerdict | None = None

            for shuf_order, cli_shuf in order_clients:
                if stop_event is not None and stop_event.is_set():
                    raise _HardStopCancelled()
                res_shuf = triage_mod.evaluate_mutant_tree(
                    glide_client=cli_shuf,
                    deterministic_evidence=evidence,
                    surviving_mutants=mutants,
                    spec_path=spec_path,
                    option_order={nid: shuf_order},
                    thresholds_path=thresholds_path,
                    verify_choice_order_stability=False,
                )
                total_api_calls += res_shuf.api_calls
                _raise_if_exit5(res_shuf, stop_event)
                if res_shuf.error_code is not None and res_shuf.exit_code in (2, 3, 4):
                    return _choice_error(
                        res_shuf.error_code,
                        f"shuffle pass failed: {res_shuf.diagnostic}",
                        serving_model=res_shuf.serving_model,
                        serving_model_ok=(res_shuf.serving_model == client_mod.PINNED_SERVING_MODEL),
                        api_calls=total_api_calls,
                    )
                if not res_shuf.mutants:
                    return _choice_error(
                        "empty_mutants_in_choice_case",
                        "choice control case must provide at least one surviving mutant",
                        serving_model=res_orig.serving_model,
                        api_calls=total_api_calls,
                    )
                mv_shuf = res_shuf.mutants[0]
                _check_trace_retention(mv_shuf, stop_event)
                total_perms += 1
                all_shuf_model_ok = all_shuf_model_ok and _verdict_model_ok(mv_shuf)
                if first_shuf_error_code is None and mv_shuf.error_code:
                    first_shuf_error_code = mv_shuf.error_code
                if not first_shuf_diagnostic and mv_shuf.diagnostic:
                    first_shuf_diagnostic = mv_shuf.diagnostic

                shuf_step = next(
                    (s for s in mv_shuf.route_trace if str(s.get("node_id") or "") == nid and s.get("question_type") == "choice"),
                    None,
                )
                if shuf_order == reversed_order:
                    rev_step = shuf_step
                    rev_mv = mv_shuf
                if shuf_step is not None:
                    shuf_choice = shuf_step.get("chosen_option")
                    shuf_probs = dict(shuf_step.get("probabilities") or {})
                    delta_l1 = (
                        compute_l1_distance(orig_probs, shuf_probs)
                        if (orig_probs and shuf_probs)
                        else (0.0 if orig_probs == shuf_probs else 2.0)
                    )
                    perm_flipped = (
                        (orig_choice != shuf_choice)
                        or (mv_orig.band != mv_shuf.band)
                        or (orig_step.get("terminal") != shuf_step.get("terminal"))
                        or (orig_step.get("next_node") != shuf_step.get("next_node"))
                        or (shuf_step.get("error_code") is not None)
                    )
                else:
                    shuf_choice = mv_shuf.chosen_option
                    shuf_probs = {}
                    delta_l1 = 2.0
                    perm_flipped = True

                if perm_flipped:
                    flipped_permutations += 1
                rank = (1 if perm_flipped else 0, delta_l1)
                if worst_rank is None or rank > worst_rank:
                    worst_rank = rank
                    worst_orig_order = node_default_order
                    worst_order = shuf_order
                    worst_orig_choice = orig_choice
                    worst_shuf_choice = shuf_choice
                    worst_mv = mv_shuf
                    worst_res_shuf = res_shuf
                    worst_shuf_probs = shuf_probs
                    worst_delta_l1 = delta_l1

            node_vmap = triage_mod._effective_choice_verdict_map(node_obj["question"], node_obj["branches"], node_default_order)
            if rev_step is None or rev_mv is None:
                gated_band = "unsure"
                any_l1_exceeded = True
                gated_reason = "order_disagreement"
            else:
                canon_ans = (
                    {"type": "choice", "choice": orig_choice, "probabilities": dict(orig_probs)}
                    if orig_err is None
                    else None
                )
                rev_ans = (
                    {"type": "choice", "choice": rev_step.get("chosen_option"), "probabilities": dict(rev_step.get("probabilities") or {})}
                    if rev_step.get("error_code") is None
                    else None
                )
                try:
                    consensus_dec = triage_mod.resolve_dual_order_consensus(
                        canon_ans,
                        rev_ans,
                        allowed_options=node_default_order,
                        verdict_map=node_vmap,
                        thresholds=res_orig.thresholds,
                    )
                except checks_mod.ThresholdPolicyError as exc:
                    return _choice_error(
                        exc.error_code,
                        str(exc),
                        serving_model=mv_orig.serving_model,
                        serving_model_ok=(orig_model_ok and all_shuf_model_ok),
                        api_calls=total_api_calls,
                    )
                max_l1_val = consensus_dec.max_l1_shift
                any_l1_exceeded = any_l1_exceeded or consensus_dec.l1_shift_exceeded
                if consensus_dec.band == "unsure" or rev_mv.band != mv_orig.band:
                    gated_band = "unsure"
                    if not gated_reason or gated_reason.startswith("agreed_"):
                        gated_reason = consensus_dec.consensus_reason if consensus_dec.band == "unsure" else "order_disagreement"
                elif not gated_reason:
                    gated_reason = consensus_dec.consensus_reason

        assert worst_mv is not None and worst_res_shuf is not None
        last_qid, _, last_opts = choice_nodes[active_choice_ids[-1]]
        term_qid = str(mv_orig.route_trace[-1].get("question_id") or last_qid) if mv_orig.route_trace else last_qid
        shuffle_res = ShuffleCaseResult(
            case_id=case.case_id,
            category=case.category,
            original_order=worst_orig_order,
            shuffled_order=worst_order,
            original_choice=worst_orig_choice,
            shuffled_choice=worst_shuf_choice,
            original_band=mv_orig.band,
            shuffled_band=worst_mv.band,
            delta_prob_l1=worst_delta_l1,
            decision_flipped=(flipped_permutations > 0),
            permutations_tested=total_perms,
            flipped_permutations=flipped_permutations,
            shuffled_probabilities=worst_shuf_probs,
            shuffled_packet_hash=worst_mv.packet_sha256,
            shuffled_serving_model=worst_mv.serving_model,
            shuffled_request_id=worst_mv.request_id,
            shuffled_retention=worst_res_shuf.retention,
            shuffled_input_tokens=int(worst_res_shuf.usage.get("input_tokens") or 0),
        )
        band_ok = mv_orig.band == case.expected_band
        choice_ok = True if (case.expected_choice is None or case.expected_choice not in last_opts) else (mv_orig.chosen_option == case.expected_choice)
        return CaseEvaluation(
            case_id=case.case_id,
            category=case.category,
            tier=case.tier,
            split=case.split,
            kind=case.kind,
            question_type=case.question_type,
            expected_band=case.expected_band,
            predicted_band=mv_orig.band,
            expected_choice=case.expected_choice,
            predicted_choice=mv_orig.chosen_option,
            serving_model=mv_orig.serving_model,
            serving_model_ok=(orig_model_ok and all_shuf_model_ok),
            confident=(mv_orig.band != "unsure"),
            correct=(band_ok and choice_ok and mv_orig.error_code is None),
            packet_hash=mv_orig.packet_sha256,
            probability=mv_orig.top_probability,
            probabilities=dict(mv_orig.probabilities),
            error_code=mv_orig.error_code or first_shuf_error_code,
            diagnostic=mv_orig.diagnostic or first_shuf_diagnostic,
            shuffle=shuffle_res,
            spec_id=res_orig.spec_id,
            question_spec_hash=res_orig.question_spec_hash,
            question_id=term_qid,
            retention_header=res_orig.retention,
            request_id=mv_orig.request_id,
            thresholds_applied=res_orig.thresholds.to_dict(),
            input_tokens=int(res_orig.usage.get("input_tokens") or 0),
            gated_band=gated_band,
            gated_abstained_by_gate=(mv_orig.band != "unsure") and (gated_band == "unsure"),
            l1_shift_exceeded=any_l1_exceeded,
            max_l1_shift=max_l1_val,
            gated_consensus_reason=gated_reason,
            decision_source=mv_orig.decision_source,
            prefilter_rule=None,
            api_calls=total_api_calls,
        )

    shuffle_orders = _build_shuffle_orders(default_order, shuffle_mode)
    if mode == "offline":
        if shuffle_mode == "reversed":
            shuf_ans = case.replay.get("shuffled_answers")
            if not isinstance(shuf_ans, Mapping) or not shuf_ans:
                return _choice_error(
                    "missing_shuffled_answers",
                    "offline choice replay requires explicit non-empty shuffled_answers",
                    serving_model=serving,
                    api_calls=total_api_calls,
                )
            shuf_clients = [
                _replay_client(shuf_ans, serving_model=shuf_serving, retention=shuf_ret, request_id=f"replay-{case.case_id}-shuf")
            ]
        else:
            raw_list = case.replay.get("shuffled_answers_list")
            if (
                isinstance(raw_list, (str, bytes, bytearray))
                or not isinstance(raw_list, Sequence)
                or len(raw_list) != len(shuffle_orders)
                or any(not isinstance(item, Mapping) or not item for item in raw_list)
            ):
                return _choice_error(
                    "missing_shuffled_answers",
                    f"offline cyclic choice replay requires shuffled_answers_list with {len(shuffle_orders)} non-empty answer mappings",
                    serving_model=serving,
                    api_calls=total_api_calls,
                )
            shuf_clients = [
                _replay_client(ans, serving_model=shuf_serving, retention=shuf_ret, request_id=f"replay-{case.case_id}-shuf-{idx}")
                for idx, ans in enumerate(raw_list)
            ]
    else:
        assert live_client is not None
        shuf_clients = [live_client] * len(shuffle_orders)

    reversed_order = tuple(reversed(default_order))
    mv_rev: triage_mod.MutantVerdict | None = None
    flipped_permutations = 0
    all_shuf_model_ok = True
    first_shuf_error_code = None
    first_shuf_diagnostic = ""
    worst_rank = None
    worst_order = shuffle_orders[0]
    worst_mv_flat: Any = None
    worst_res_shuf_flat: Any = None
    worst_delta_l1 = 0.0

    for shuf_order, cli_shuf in zip(shuffle_orders, shuf_clients):
        if stop_event is not None and stop_event.is_set():
            raise _HardStopCancelled()
        res_shuf = triage_mod.evaluate_mutant_triage(
            glide_client=cli_shuf,
            deterministic_evidence=evidence,
            surviving_mutants=mutants,
            option_order=shuf_order,
            thresholds_path=thresholds_path,
            spec_path=spec_path,
            dual_order=False,
        )
        total_api_calls += res_shuf.api_calls
        _raise_if_exit5(res_shuf, stop_event)
        if res_shuf.error_code is not None and res_shuf.exit_code in (2, 3, 4):
            return _choice_error(
                res_shuf.error_code,
                f"shuffle pass failed: {res_shuf.diagnostic}",
                serving_model=res_shuf.serving_model,
                serving_model_ok=(res_shuf.serving_model == client_mod.PINNED_SERVING_MODEL),
                api_calls=total_api_calls,
            )
        if not res_shuf.mutants:
            return _choice_error(
                "empty_mutants_in_choice_case",
                "choice control case must provide at least one surviving mutant",
                serving_model=res_orig.serving_model,
                api_calls=total_api_calls,
            )

        mv_shuf = res_shuf.mutants[0]
        if shuf_order == reversed_order:
            mv_rev = mv_shuf
        delta_l1 = compute_l1_distance(mv_orig.probabilities, mv_shuf.probabilities)
        perm_flipped = (mv_orig.chosen_option != mv_shuf.chosen_option) or (mv_orig.band != mv_shuf.band)
        if perm_flipped:
            flipped_permutations += 1
        all_shuf_model_ok = all_shuf_model_ok and (mv_shuf.serving_model == client_mod.PINNED_SERVING_MODEL)
        if first_shuf_error_code is None and mv_shuf.error_code:
            first_shuf_error_code = mv_shuf.error_code
        if not first_shuf_diagnostic and mv_shuf.diagnostic:
            first_shuf_diagnostic = mv_shuf.diagnostic
        rank = (1 if perm_flipped else 0, delta_l1)
        if worst_rank is None or rank > worst_rank:
            worst_rank = rank
            worst_order = shuf_order
            worst_mv_flat = mv_shuf
            worst_res_shuf_flat = res_shuf
            worst_delta_l1 = delta_l1

    assert worst_mv_flat is not None and worst_res_shuf_flat is not None and mv_rev is not None
    verdict_map = dict(qspec.questions[0].get("verdict_map") or qspec.policy.get("verdict_map") or {})
    canon_ans = (
        {"type": "choice", "choice": mv_orig.chosen_option, "probabilities": mv_orig.probabilities}
        if mv_orig.error_code is None
        else None
    )
    rev_ans = (
        {"type": "choice", "choice": mv_rev.chosen_option, "probabilities": mv_rev.probabilities}
        if mv_rev.error_code is None
        else None
    )
    try:
        consensus_dec = triage_mod.resolve_dual_order_consensus(
            canon_ans,
            rev_ans,
            allowed_options=default_order,
            verdict_map=verdict_map,
            thresholds=res_orig.thresholds,
        )
    except checks_mod.ThresholdPolicyError as exc:
        return _choice_error(
            exc.error_code,
            str(exc),
            serving_model=mv_orig.serving_model,
            serving_model_ok=(mv_orig.serving_model == client_mod.PINNED_SERVING_MODEL and all_shuf_model_ok),
            api_calls=total_api_calls,
        )
    gated_abstained = (mv_orig.band != "unsure") and (consensus_dec.band == "unsure")

    shuffle_res = ShuffleCaseResult(
        case_id=case.case_id,
        category=case.category,
        original_order=default_order,
        shuffled_order=worst_order,
        original_choice=mv_orig.chosen_option,
        shuffled_choice=worst_mv_flat.chosen_option,
        original_band=mv_orig.band,
        shuffled_band=worst_mv_flat.band,
        delta_prob_l1=worst_delta_l1,
        decision_flipped=(flipped_permutations > 0),
        permutations_tested=len(shuffle_orders),
        flipped_permutations=flipped_permutations,
        shuffled_probabilities=dict(worst_mv_flat.probabilities),
        shuffled_packet_hash=worst_mv_flat.packet_sha256,
        shuffled_serving_model=worst_mv_flat.serving_model,
        shuffled_request_id=worst_mv_flat.request_id,
        shuffled_retention=worst_res_shuf_flat.retention,
        shuffled_input_tokens=int(worst_res_shuf_flat.usage.get("input_tokens") or 0),
    )

    confident = mv_orig.band != "unsure"
    band_ok = mv_orig.band == case.expected_band
    choice_ok = (case.expected_choice is None) or (mv_orig.chosen_option == case.expected_choice)
    model_ok = (
        mv_orig.serving_model == client_mod.PINNED_SERVING_MODEL
        and all_shuf_model_ok
    )
    choice_qid = str(qspec.questions[0].get("id") or "classify_surviving_mutant")
    return CaseEvaluation(
        case_id=case.case_id,
        category=case.category,
        tier=case.tier,
        split=case.split,
        kind=case.kind,
        question_type=case.question_type,
        expected_band=case.expected_band,
        predicted_band=mv_orig.band,
        expected_choice=case.expected_choice,
        predicted_choice=mv_orig.chosen_option,
        serving_model=mv_orig.serving_model,
        serving_model_ok=model_ok,
        confident=confident,
        correct=(band_ok and choice_ok),
        packet_hash=mv_orig.packet_sha256,
        probability=mv_orig.top_probability,
        probabilities=dict(mv_orig.probabilities),
        error_code=mv_orig.error_code or first_shuf_error_code,
        diagnostic=mv_orig.diagnostic or first_shuf_diagnostic,
        shuffle=shuffle_res,
        spec_id=res_orig.spec_id,
        question_spec_hash=res_orig.question_spec_hash,
        question_id=choice_qid,
        retention_header=res_orig.retention,
        request_id=mv_orig.request_id,
        thresholds_applied=res_orig.thresholds.to_dict(),
        input_tokens=int(res_orig.usage.get("input_tokens") or 0),
        gated_band=consensus_dec.band,
        gated_abstained_by_gate=gated_abstained,
        l1_shift_exceeded=consensus_dec.l1_shift_exceeded,
        max_l1_shift=consensus_dec.max_l1_shift,
        gated_consensus_reason=consensus_dec.consensus_reason,
        decision_source=mv_orig.decision_source,
        prefilter_rule=None,
        api_calls=total_api_calls,
    )


def _evaluate_score_case(
    case: ControlCase,
    *,
    mode: str,
    live_client: client_mod.FastinoClient | None,
    stop_event: threading.Event | None = None,
) -> CaseEvaluation:
    """Evaluate a score control case (offline replay or live GLiDE)."""
    if stop_event is not None and stop_event.is_set():
        raise _HardStopCancelled()
    levels = case.levels
    if len(levels) < 2:
        return CaseEvaluation(
            case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
            question_type="score", expected_band=case.expected_band, predicted_band="unsure",
            expected_choice=None, predicted_choice=None, serving_model="", serving_model_ok=False,
            confident=False, correct=False, packet_hash="", probability=None, probabilities={},
            error_code="invalid_score_levels", diagnostic="score case requires >= 2 levels",
        )
    qid = str(case.input_data.get("question_id", "score_q"))
    state = case.input_data.get("state", "")
    instr = str(case.input_data.get("instructions", "Rate the severity level."))
    if mode == "offline":
        serving = str(case.replay.get("serving_model", client_mod.PINNED_SERVING_MODEL))
        ret = case.replay.get("retention", "not-stored")
        cli = _replay_client(case.replay.get("answers", {}), serving_model=serving, retention=ret, request_id=f"replay-{case.case_id}")
    else:
        assert live_client is not None
        cli = live_client
    if stop_event is not None and stop_event.is_set():
        raise _HardStopCancelled()
    try:
        resp = cli.decide(
            state=state,
            questions={qid: {"type": "score", "instructions": instr, "criteria": list(levels)}},
            store=False,
            require_pinned_model=True,
        )
    except client_mod.RetentionHardStopError:
        if stop_event is not None:
            stop_event.set()
        raise
    except Exception as exc:  # noqa: BLE001
        return CaseEvaluation(
            case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
            question_type="score", expected_band=case.expected_band, predicted_band="unsure",
            expected_choice=None, predicted_choice=None, serving_model="", serving_model_ok=False,
            confident=False, correct=False, packet_hash="", probability=None, probabilities={},
            error_code=getattr(exc, "error_code", "score_eval_error"), diagnostic=str(exc),
        )
    if resp.retention not in client_mod.ALLOWED_RETENTION_VALUES:
        if stop_event is not None:
            stop_event.set()
        raise client_mod.RetentionHardStopError(resp.retention)
    ans = resp.answers.get(qid)
    raw_probs = ans.get("probabilities") if isinstance(ans, Mapping) else None
    if not isinstance(raw_probs, Mapping) or set(raw_probs.keys()) != set(levels):
        return CaseEvaluation(
            case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
            question_type="score", expected_band=case.expected_band, predicted_band="unsure",
            expected_choice=None, predicted_choice=None, serving_model=resp.serving_model,
            serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
            confident=False, correct=False, packet_hash="", probability=None, probabilities={},
            error_code="malformed_score_probabilities", diagnostic="score probabilities missing expected levels",
        )
    clean_probs: dict[str, float] = {}
    for lv in levels:
        raw_v = raw_probs[lv]
        if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
            return CaseEvaluation(
                case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
                question_type="score", expected_band=case.expected_band, predicted_band="unsure",
                expected_choice=None, predicted_choice=None, serving_model=resp.serving_model,
                serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
                confident=False, correct=False, packet_hash="", probability=None, probabilities={},
                error_code="malformed_score_probabilities", diagnostic=f"non-numeric score probability for {lv!r}",
            )
        try:
            fv = float(raw_v)
        except OverflowError:
            return CaseEvaluation(
                case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
                question_type="score", expected_band=case.expected_band, predicted_band="unsure",
                expected_choice=None, predicted_choice=None, serving_model=resp.serving_model,
                serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
                confident=False, correct=False, packet_hash="", probability=None, probabilities={},
                error_code="malformed_score_probabilities", diagnostic=f"overflowing score probability for {lv!r}",
            )
        if not math.isfinite(fv) or fv < 0.0 or fv > 1.0:
            return CaseEvaluation(
                case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
                question_type="score", expected_band=case.expected_band, predicted_band="unsure",
                expected_choice=None, predicted_choice=None, serving_model=resp.serving_model,
                serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
                confident=False, correct=False, packet_hash="", probability=None, probabilities={},
                error_code="malformed_score_probabilities", diagnostic=f"out-of-range score probability for {lv!r}: {fv}",
            )
        clean_probs[lv] = fv
    prob_sum = sum(clean_probs.values())
    if abs(prob_sum - 1.0) > 1e-2:
        return CaseEvaluation(
            case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
            question_type="score", expected_band=case.expected_band, predicted_band="unsure",
            expected_choice=None, predicted_choice=None, serving_model=resp.serving_model,
            serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
            confident=False, correct=False, packet_hash="", probability=None, probabilities={},
            error_code="malformed_score_probabilities", diagnostic=f"score probabilities sum to {prob_sum:.6f}, expected ~1.0",
        )
    top_lv = max(levels, key=lambda lv: clean_probs[lv])
    top_prob = clean_probs[top_lv]
    predicted_band = "unsure" if top_prob < 0.85 else ("pass" if top_lv == levels[0] else "block")
    pkt_hash = hashlib.sha256(json.dumps(state, sort_keys=True).encode("utf-8")).hexdigest()
    return CaseEvaluation(
        case_id=case.case_id, category=case.category, tier=case.tier, split=case.split, kind=case.kind,
        question_type="score", expected_band=case.expected_band, predicted_band=predicted_band,
        expected_choice=levels[case.expected_level_index] if case.expected_level_index is not None else None,
        predicted_choice=top_lv, serving_model=resp.serving_model,
        serving_model_ok=(resp.serving_model == client_mod.PINNED_SERVING_MODEL),
        confident=(predicted_band != "unsure"), correct=(predicted_band == case.expected_band),
        packet_hash=pkt_hash, probability=top_prob, probabilities=clean_probs,
        question_id=qid, retention_header=resp.retention, request_id=resp.request_id,
        thresholds_applied={"block_max": 0.15, "pass_min": 0.85},
        input_tokens=int(resp.usage.get("input_tokens") or 0),
        gated_band=predicted_band,
        api_calls=1,
    )


def _summarize_metrics(
    results: Sequence[CaseEvaluation],
    case_map: Mapping[str, ControlCase],
    *,
    min_held_out_fraction: float,
    max_held_out_fraction: float,
) -> SplitMetrics:
    total = len(results)
    tuning = sum(1 for r in results if r.split == "tuning")
    held_out = sum(1 for r in results if r.split == "held_out")
    ho_frac = (held_out / total) if total > 0 else 0.0
    split_valid = held_out > 0 and (min_held_out_fraction <= ho_frac <= max_held_out_fraction)

    conf_cases = [r for r in results if r.confident]
    conf_count = len(conf_cases)
    conf_correct = sum(1 for r in conf_cases if r.correct)
    conf_errors = conf_count - conf_correct
    conf_acc = (conf_correct / conf_count) if conf_count > 0 else 0.0
    conf_err_rate = (conf_errors / conf_count) if conf_count > 0 else 0.0

    unsure_count = sum(1 for r in results if not r.confident)
    unsure_rate = (unsure_count / total) if total > 0 else 0.0
    overall_acc = (sum(1 for r in results if r.correct) / total) if total > 0 else 0.0
    binom_lb = exact_binomial_lower_bound(conf_correct, conf_count, confidence=0.95)

    ho_conf = [r for r in conf_cases if r.split == "held_out"]
    ho_conf_correct = sum(1 for r in ho_conf if r.correct)
    ho_binom_lb = exact_binomial_lower_bound(ho_conf_correct, len(ho_conf), confidence=0.95)

    noul_probs: list[float] = []
    noul_labels: list[int] = []
    choice_probs: list[Mapping[str, float]] = []
    choice_labels: list[str] = []
    score_vecs: list[list[float]] = []
    score_idxs: list[int] = []
    ece_confs: list[float] = []
    ece_corrs: list[int] = []

    for r in results:
        cc = case_map[r.case_id]
        if r.question_type == "noul" and r.probability is not None and cc.expected_outcome in (0, 1):
            noul_probs.append(r.probability)
            noul_labels.append(int(cc.expected_outcome))
            pred_yes = 1 if r.probability >= 0.5 else 0
            ece_confs.append(max(r.probability, 1.0 - r.probability))
            ece_corrs.append(1 if pred_yes == int(cc.expected_outcome) else 0)
        elif (
            r.question_type == "choice"
            and r.probabilities
            and set(r.probabilities.keys()) != {"yes", "no"}
            and cc.expected_choice is not None
            and r.predicted_choice is not None
        ):
            choice_probs.append(r.probabilities)
            choice_labels.append(cc.expected_choice)
            if r.probability is not None:
                ece_confs.append(r.probability)
                ece_corrs.append(1 if r.predicted_choice == cc.expected_choice else 0)
        elif r.question_type == "score" and r.probabilities and cc.expected_level_index is not None and cc.levels:
            score_vecs.append([r.probabilities[lv] for lv in cc.levels])
            score_idxs.append(cc.expected_level_index)

    brier_bin = compute_brier_binary(noul_probs, noul_labels) if noul_probs else None
    brier_mc = compute_brier_multiclass(choice_probs, choice_labels) if choice_probs else None
    rps_val = compute_mean_rps(score_vecs, score_idxs) if score_vecs else None
    ece_val = compute_ece(ece_confs, ece_corrs) if ece_confs else None

    shuffles = [r.shuffle for r in results if r.shuffle is not None]
    shuf_count = len(shuffles)
    shuf_flips = sum(1 for s in shuffles if s.decision_flipped)
    shuf_rate = (shuf_flips / shuf_count) if shuf_count > 0 else 0.0
    l1_values = [s.delta_prob_l1 for s in shuffles]
    max_l1 = max(l1_values, default=0.0)
    mean_l1 = (sum(l1_values) / shuf_count) if shuf_count > 0 else 0.0
    p50_l1 = compute_percentile(l1_values, 0.50) if l1_values else 0.0
    p95_l1 = compute_percentile(l1_values, 0.95) if l1_values else 0.0
    high_shift_n = sum(1 for v in l1_values if v >= DEFAULT_L1_HIGH_MIN)

    gated_conf_count = 0
    gated_conf_errors = 0
    gated_unsure_count = 0
    l1_abstain_count = 0
    for r in results:
        eff_gated_band = r.gated_band if r.gated_band is not None else r.predicted_band
        if eff_gated_band != "unsure":
            gated_conf_count += 1
            if eff_gated_band == r.predicted_band:
                gated_ok = r.correct
            else:
                gated_ok = (eff_gated_band == r.expected_band) and (
                    (r.expected_choice is None) or (r.predicted_choice == r.expected_choice)
                )
            if not gated_ok:
                gated_conf_errors += 1
        else:
            gated_unsure_count += 1
        if r.gated_abstained_by_gate:
            if r.gated_consensus_reason:
                if r.gated_consensus_reason == "l1_shift_exceeded":
                    l1_abstain_count += 1
            elif r.l1_shift_exceeded:
                l1_abstain_count += 1
    gated_conf_err_rate = (gated_conf_errors / gated_conf_count) if gated_conf_count > 0 else 0.0
    gated_unsure_rate = (gated_unsure_count / total) if total > 0 else 0.0

    return SplitMetrics(
        total_cases=total,
        tuning_count=tuning,
        held_out_count=held_out,
        held_out_fraction=ho_frac,
        split_valid=split_valid,
        confident_count=conf_count,
        confident_correct=conf_correct,
        confident_errors=conf_errors,
        confident_accuracy=conf_acc,
        confident_error_rate=conf_err_rate,
        unsure_count=unsure_count,
        unsure_rate=unsure_rate,
        overall_band_accuracy=overall_acc,
        binomial_95_lower_bound=binom_lb,
        held_out_confident_count=len(ho_conf),
        held_out_confident_correct=ho_conf_correct,
        held_out_binomial_95_lower_bound=ho_binom_lb,
        brier_binary=brier_bin,
        brier_multiclass=brier_mc,
        rps=rps_val,
        ece=ece_val,
        shuffle_tested_count=shuf_count,
        shuffle_flip_count=shuf_flips,
        shuffle_flip_rate=shuf_rate,
        max_delta_prob_l1=max_l1,
        mean_delta_prob_l1=mean_l1,
        p50_delta_prob_l1=p50_l1,
        p95_delta_prob_l1=p95_l1,
        high_shift_count=high_shift_n,
        gated_confident_count=gated_conf_count,
        gated_confident_errors=gated_conf_errors,
        gated_confident_error_rate=gated_conf_err_rate,
        gated_unsure_rate=gated_unsure_rate,
        l1_shift_abstain_count=l1_abstain_count,
        prefilter_count=sum(1 for r in results if _is_prefiltered_eval(r)),
        total_api_calls=sum(r.api_calls for r in results),
    )


def _sanitized_case_metadata(
    ev: CaseEvaluation,
    *,
    shuffle_mode: str,
    predicted_band: str | None = None,
    predicted_choice: str | None = None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "case_id": ev.case_id, "category": ev.category, "split": ev.split, "tier": ev.tier, "kind": ev.kind,
        "expected_band": ev.expected_band, "expected_choice": ev.expected_choice,
        "predicted_band": ev.predicted_band if predicted_band is None else predicted_band,
        "predicted_choice": ev.predicted_choice if predicted_choice is None else predicted_choice,
        "shuffle_mode": shuffle_mode,
    }
    if extra:
        meta.update(extra)
    return meta


def _emit_calibration_telemetry(
    telemetry: telemetry_mod.TelemetryWriter,
    *,
    mode: str,
    shuffle_mode: str,
    bank: ControlBank,
    results: Sequence[CaseEvaluation],
    case_map: Mapping[str, ControlCase],
    spec_meta_by_cat: Mapping[str, tuple[str, str]],
) -> None:
    """Emit linked canonical/perturbed inferences.jsonl and controls.jsonl on the main thread."""
    run_id, exec_mode = f"calibration-{mode}", f"calibration_{mode}"

    for ev in results:
        case = case_map[ev.case_id]
        fb_spec_id, fb_spec_hash = spec_meta_by_cat.get(ev.category, (ev.category, ""))
        spec_id, spec_hash, qid = ev.spec_id or fb_spec_id, ev.question_spec_hash or fb_spec_hash, ev.question_id or ev.category
        canonical_pred_id = f"cal:{ev.case_id}:canonical"

        if ev.probabilities:
            inf_qtype = (
                "noul"
                if (
                    ev.decision_source == triage_mod.GLIDE_TREE_DECISION_SOURCE
                    and set(ev.probabilities.keys()) == {"yes", "no"}
                )
                else ev.question_type
            )
            telemetry.record_inference(
                prediction_id=canonical_pred_id, run_id=run_id, packet_hash=ev.packet_hash,
                spec_id=spec_id, question_spec_hash=spec_hash, question_id=qid, question_type=inf_qtype,
                serving_model_id=ev.serving_model, retention_header=ev.retention_header, request_id=ev.request_id,
                probs=ev.probabilities, execution_mode=exec_mode, thresholds_applied=ev.thresholds_applied,
                hardened_decision=ev.predicted_band, abstained=(ev.predicted_band == "unsure"),
                latency_ms=0.0, http_status=200, retry_count=0, input_tokens=ev.input_tokens,
                cost_microcents=ev.input_tokens * checks_mod.MICROCENTS_PER_INPUT_TOKEN,
                score_levels=case.levels if ev.question_type == "score" and case.levels else None,
                extra=_sanitized_case_metadata(ev, shuffle_mode=shuffle_mode, extra={"variant": "canonical"}),
            )

        if ev.shuffle is not None and not _is_prefiltered_eval(ev):
            shuf = ev.shuffle
            shuffled_pred_id = f"cal:{ev.case_id}:shuffled"
            if shuf.shuffled_probabilities:
                telemetry.record_inference(
                    prediction_id=shuffled_pred_id, run_id=run_id,
                    packet_hash=shuf.shuffled_packet_hash or ev.packet_hash,
                    spec_id=spec_id, question_spec_hash=spec_hash, question_id=qid, question_type=ev.question_type,
                    serving_model_id=shuf.shuffled_serving_model or ev.serving_model,
                    retention_header=shuf.shuffled_retention or ev.retention_header,
                    request_id=shuf.shuffled_request_id or f"{ev.request_id}-shuf",
                    probs=shuf.shuffled_probabilities, execution_mode=exec_mode,
                    thresholds_applied=ev.thresholds_applied, hardened_decision=shuf.shuffled_band,
                    abstained=(shuf.shuffled_band == "unsure"), latency_ms=0.0, http_status=200, retry_count=0,
                    input_tokens=shuf.shuffled_input_tokens,
                    cost_microcents=shuf.shuffled_input_tokens * checks_mod.MICROCENTS_PER_INPUT_TOKEN,
                    extra=_sanitized_case_metadata(
                        ev, shuffle_mode=shuffle_mode, predicted_band=shuf.shuffled_band,
                        predicted_choice=shuf.shuffled_choice,
                        extra={"variant": "shuffled", "option_order": list(shuf.shuffled_order)},
                    ),
                )
            pert_payload: dict[str, Any] = (
                {"op": "reverse_option_order", "order": list(shuf.shuffled_order)}
                if shuffle_mode == "reversed"
                else {"op": "cyclic_option_order", "order": list(shuf.shuffled_order), "permutations_tested": shuf.permutations_tested}
            )
            pert_hash = hashlib.sha256(json.dumps(pert_payload, sort_keys=True).encode("utf-8")).hexdigest()
            telemetry.record_control(
                control_event_id=f"shuffle:{ev.case_id}", prediction_id=shuffled_pred_id,
                baseline_prediction_id=canonical_pred_id, run_id=run_id, control_kind="option_order_shuffle",
                perturbation_spec_hash=pert_hash, expected_relation="invariant",
                delta_prob_l1=shuf.delta_prob_l1, decision_flipped=shuf.decision_flipped,
                relation_satisfied=(not shuf.decision_flipped),
                extra=_sanitized_case_metadata(
                    ev, shuffle_mode=shuffle_mode,
                    extra={
                        "shuffled_band": shuf.shuffled_band, "shuffled_choice": shuf.shuffled_choice,
                        "permutations_tested": shuf.permutations_tested, "flipped_permutations": shuf.flipped_permutations,
                    },
                ),
            )

    ev_by_id = {r.case_id: r for r in results}
    for case in bank.cases:
        if case.baseline_case_id and case.baseline_case_id in ev_by_id:
            base_ev, pert_ev = ev_by_id[case.baseline_case_id], ev_by_id[case.case_id]
            if _is_prefiltered_eval(base_ev) or _is_prefiltered_eval(pert_ev):
                continue
            delta_l1 = compute_l1_distance(base_ev.probabilities, pert_ev.probabilities)
            flipped = base_ev.predicted_band != pert_ev.predicted_band
            pert_hash = hashlib.sha256(f"{case.baseline_case_id}->{case.case_id}".encode("utf-8")).hexdigest()
            telemetry.record_control(
                control_event_id=f"inv:{case.case_id}", prediction_id=f"cal:{case.case_id}:canonical",
                baseline_prediction_id=f"cal:{case.baseline_case_id}:canonical", run_id=run_id,
                control_kind="inv_perturbation", perturbation_spec_hash=pert_hash, expected_relation="invariant",
                delta_prob_l1=delta_l1, decision_flipped=flipped, relation_satisfied=(not flipped),
                extra=_sanitized_case_metadata(pert_ev, shuffle_mode=shuffle_mode, extra={"baseline_case_id": base_ev.case_id}),
            )


def evaluate_calibration(
    *,
    mode: str = "offline",
    controls_dir: Union[PathLike, None] = None,
    private_dir: Union[PathLike, None] = None,
    repo_roots: Sequence[PathLike] | None = None,
    thresholds_path: Union[PathLike, None] = None,
    specs_dir: Union[PathLike, None] = None,
    mutant_spec_path: Union[PathLike, None] = None,
    live_client: client_mod.FastinoClient | None = None,
    telemetry: telemetry_mod.TelemetryWriter | None = None,
    validate_splits: bool = True,
    min_held_out_fraction: float = DEFAULT_MIN_HELD_OUT_FRACTION,
    max_held_out_fraction: float = DEFAULT_MAX_HELD_OUT_FRACTION,
    max_shuffle_flip_rate: float = DEFAULT_MAX_SHUFFLE_FLIP_RATE,
    max_confident_error_rate: float = DEFAULT_MAX_CONFIDENT_ERROR_RATE,
    workers: int = DEFAULT_WORKERS,
    shuffle_mode: str = DEFAULT_SHUFFLE_MODE,
    min_category_held_out_binom_lb: float = 0.0,
    max_l1_shift: float | None = None,
    radar_top_k: int = DEFAULT_RADAR_TOP_K,
    categories: Sequence[str] | None = None,
) -> CalibrationReport:
    """Run full golden/control calibration, split accounting, and option-order shuffle checks."""
    if mode not in ("offline", "live"):
        raise ValueError(f"mode must be 'offline' or 'live', got {mode!r}")
    if isinstance(workers, bool) or not isinstance(workers, int) or not (1 <= workers <= MAX_WORKERS):
        raise ValueError(f"workers must be an integer in 1..{MAX_WORKERS}, got {workers!r}")
    if not isinstance(shuffle_mode, str) or shuffle_mode not in VALID_SHUFFLE_MODES:
        raise ValueError(f"shuffle_mode must be one of {sorted(VALID_SHUFFLE_MODES)}, got {shuffle_mode!r}")
    max_shuffle_flip_rate = _validate_unit_rate(max_shuffle_flip_rate, "max_shuffle_flip_rate")
    max_confident_error_rate = _validate_unit_rate(max_confident_error_rate, "max_confident_error_rate")
    min_cat_ho_lb = _validate_unit_rate(min_category_held_out_binom_lb, "min_category_held_out_binom_lb")
    max_l1_limit: float | None = None
    if max_l1_shift is not None:
        if (
            isinstance(max_l1_shift, bool)
            or not isinstance(max_l1_shift, (int, float))
            or not math.isfinite(float(max_l1_shift))
            or not (0.0 <= float(max_l1_shift) <= 2.0)
        ):
            raise ValueError(f"max_l1_shift must be a finite float in [0.0, 2.0], got {max_l1_shift!r}")
        max_l1_limit = float(max_l1_shift)
    if isinstance(radar_top_k, bool) or not isinstance(radar_top_k, int) or radar_top_k < 1:
        raise ValueError(f"radar_top_k must be an integer >= 1, got {radar_top_k!r}")

    bank = load_control_bank(controls_dir, private_dir=private_dir, repo_roots=repo_roots)
    if categories is not None:
        if isinstance(categories, (str, bytes, bytearray)) or not isinstance(categories, Sequence):
            raise ValueError("categories must be a sequence of non-empty category names")
        allowed_cats = frozenset(str(c).strip() for c in categories if isinstance(c, str) and c.strip())
        if not allowed_cats:
            raise ValueError("categories filter must contain at least one non-empty category name")
        filtered_cases = tuple(c for c in bank.cases if c.category in allowed_cats)
        if not filtered_cases:
            raise ControlLoadError(f"no control cases matched categories: {', '.join(sorted(allowed_cats))}")
        bank = ControlBank(
            cases=filtered_cases,
            files=bank.files,
            public_count=sum(1 for c in filtered_cases if c.tier == "public"),
            private_count=sum(1 for c in filtered_cases if c.tier != "public"),
            spec_refs={cat: sref for cat, sref in bank.spec_refs.items() if cat in allowed_cats},
        )
    case_map = {c.case_id: c for c in bank.cases}

    # Lint all referenced specs fail-closed before evaluating cases.
    failures: list[str] = []
    spec_meta_by_cat: dict[str, tuple[str, str]] = {}
    for cat, sref in sorted(bank.spec_refs.items()):
        if cat == triage_mod.CATEGORY_SLOT and mutant_spec_path is not None:
            spath = Path(mutant_spec_path)
        elif specs_dir is not None:
            spath = Path(specs_dir) / Path(sref).name
        else:
            spath = Path(sref) if Path(sref).is_absolute() else (REPO_ROOT / sref)
        try:
            if cat == triage_mod.CATEGORY_SLOT:
                qspec = triage_mod.load_mutant_triage_spec(spath)
                spec_meta_by_cat[cat] = (qspec.spec_id, qspec.question_spec_hash)
            else:
                qspec = spec_mod.load_spec_file(spath)
                spec_meta_by_cat[cat] = (qspec.spec_id, qspec.question_spec_hash)
                lint_rep = lint_mod.lint_spec(qspec)
                if not lint_rep.passed:
                    failures.append(f"spec_lint_failed:{cat}:{','.join(v.code for v in lint_rep.violations)}")
        except checks_mod.SpecLintError as exc:
            failures.append(f"spec_lint_failed:{cat}:{','.join(v.code for v in exc.violations)}")
        except spec_mod.SpecValidationError as exc:
            failures.append(f"spec_invalid:{cat}:{exc}")

    if live_client is not None:
        client_for_live: client_mod.FastinoClient | None = live_client
    elif mode == "live":
        client_for_live = client_mod.FastinoClient()
        client_for_live._read_api_key()
    else:
        client_for_live = None

    def _eval_one(case: ControlCase, stop_ev: threading.Event | None) -> CaseEvaluation:
        try:
            if case.question_type == "noul":
                return _evaluate_noul_case(
                    case,
                    mode=mode,
                    live_client=client_for_live,
                    thresholds_path=thresholds_path,
                    specs_dir=specs_dir,
                    stop_event=stop_ev,
                )
            if case.question_type == "choice":
                resolved_choice_spec = (
                    mutant_spec_path
                    if (case.category == triage_mod.CATEGORY_SLOT and mutant_spec_path is not None)
                    else (Path(specs_dir) / Path(case.spec_ref).name if specs_dir is not None else None)
                )
                return _evaluate_choice_case(
                    case,
                    mode=mode,
                    live_client=client_for_live,
                    thresholds_path=thresholds_path,
                    spec_path=resolved_choice_spec,
                    shuffle_mode=shuffle_mode,
                    stop_event=stop_ev,
                )
            return _evaluate_score_case(
                case,
                mode=mode,
                live_client=client_for_live,
                stop_event=stop_ev,
            )
        except client_mod.RetentionHardStopError:
            if stop_ev is not None:
                stop_ev.set()
            raise

    results: list[CaseEvaluation] = []
    if workers == 1:
        for case in bank.cases:
            results.append(_eval_one(case, None))
    else:
        stop_event = threading.Event()
        results_by_idx: list[CaseEvaluation | None] = [None] * len(bank.cases)
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        future_to_idx: dict[concurrent.futures.Future[CaseEvaluation], int] = {}
        shut_down = False
        try:
            future_to_idx = {
                executor.submit(_eval_one, case, stop_event): idx
                for idx, case in enumerate(bank.cases)
            }
            for fut in concurrent.futures.as_completed(future_to_idx):
                idx = future_to_idx[fut]
                try:
                    results_by_idx[idx] = fut.result()
                except _HardStopCancelled:
                    continue
        except BaseException:
            stop_event.set()
            for pending in future_to_idx:
                pending.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            shut_down = True
            raise
        finally:
            if not shut_down:
                executor.shutdown(wait=True)
        if any(item is None for item in results_by_idx):
            raise client_mod.RetentionHardStopError(None)
        results = [item for item in results_by_idx if item is not None]

    # Emit linked inferences + controls telemetry on the main thread in deterministic bank.cases order.
    if telemetry is not None:
        _emit_calibration_telemetry(
            telemetry,
            mode=mode,
            shuffle_mode=shuffle_mode,
            bank=bank,
            results=results,
            case_map=case_map,
            spec_meta_by_cat=spec_meta_by_cat,
        )

    overall = _summarize_metrics(
        results,
        case_map,
        min_held_out_fraction=min_held_out_fraction,
        max_held_out_fraction=max_held_out_fraction,
    )
    categories = sorted({r.category for r in results})
    per_cat: dict[str, SplitMetrics] = {}
    for cat in categories:
        cat_res = [r for r in results if r.category == cat]
        per_cat[cat] = _summarize_metrics(
            cat_res,
            case_map,
            min_held_out_fraction=min_held_out_fraction,
            max_held_out_fraction=max_held_out_fraction,
        )

    model_checked = [r for r in results if not _is_prefiltered_eval(r)]
    observed_models = tuple(sorted({r.serving_model for r in model_checked if r.serving_model}))
    serving_ok = (bool(results) if not model_checked else (all(r.serving_model_ok for r in model_checked) and bool(observed_models)))
    error_count = sum(1 for r in results if r.error_code is not None)

    if not serving_ok:
        failures.append(
            f"serving_model_mismatch: observed={list(observed_models)}, expected={client_mod.PINNED_SERVING_MODEL!r}"
        )
    if error_count > 0:
        failures.append(f"case_errors:{error_count}")
    if validate_splits and not overall.split_valid:
        failures.append(
            f"invalid_held_out_split: held_out={overall.held_out_count}/{overall.total_cases} "
            f"({overall.held_out_fraction:.3f} not in [{min_held_out_fraction:.2f}, {max_held_out_fraction:.2f}])"
        )
    if validate_splits:
        for cat, sm in per_cat.items():
            if not sm.split_valid:
                failures.append(
                    f"invalid_category_held_out_split:{cat}:{sm.held_out_count}/{sm.total_cases} ({sm.held_out_fraction:.3f})"
                )
    if overall.shuffle_flip_rate > max_shuffle_flip_rate:
        failures.append(
            f"shuffle_bias_detected: flip_rate={overall.shuffle_flip_rate:.3f} > {max_shuffle_flip_rate:.3f} "
            f"({overall.shuffle_flip_count}/{overall.shuffle_tested_count})"
        )
    if max_l1_limit is not None and overall.max_delta_prob_l1 > max_l1_limit:
        failures.append(
            f"l1_shift_threshold_exceeded: max_delta_prob_l1={overall.max_delta_prob_l1:.4f} > {max_l1_limit:.4f} "
            f"(p50={overall.p50_delta_prob_l1:.4f}, p95={overall.p95_delta_prob_l1:.4f}, high_shift={overall.high_shift_count})"
        )
    if overall.confident_error_rate > max_confident_error_rate:
        failures.append(
            f"confident_error_rate_exceeded: {overall.confident_error_rate:.3f} > {max_confident_error_rate:.3f} "
            f"({overall.confident_errors}/{overall.confident_count})"
        )
    for cat, sm in per_cat.items():
        if sm.confident_error_rate > max_confident_error_rate:
            failures.append(
                f"category_confident_error_rate_exceeded:{cat}:{sm.confident_error_rate:.3f} > {max_confident_error_rate:.3f} "
                f"({sm.confident_errors}/{sm.confident_count})"
            )
    if min_cat_ho_lb > 0.0:
        for cat, sm in per_cat.items():
            if sm.held_out_binomial_95_lower_bound < min_cat_ho_lb:
                failures.append(
                    f"category_held_out_binom_lb_below_min:{cat}:{sm.held_out_binomial_95_lower_bound:.4f} < {min_cat_ho_lb:.4f} "
                    f"({sm.held_out_confident_correct}/{sm.held_out_confident_count})"
                )

    stratification = compute_sensitivity_stratification(results)
    tuning_radar = build_tuning_sensitivity_radar(results, top_k=radar_top_k)

    return CalibrationReport(
        passed=(not failures),
        mode=mode,
        expected_model=client_mod.PINNED_SERVING_MODEL,
        serving_model_ok=serving_ok,
        observed_serving_models=observed_models,
        public_count=bank.public_count,
        private_count=bank.private_count,
        error_count=error_count,
        failures=tuple(failures),
        overall=overall,
        per_category=per_cat,
        case_results=tuple(results),
        sensitivity_stratification=stratification,
        tuning_sensitivity_radar=tuning_radar,
    )


@dataclass(frozen=True)
class MutantSpecComparison:
    """Read-only side-by-side baseline-vs-candidate mutant-triage graduation comparison."""

    mode: str
    shuffle_mode: str
    expected_model: str
    public_count: int
    private_count: int
    min_held_out_binom95_lb: float
    max_confident_error_rate: float
    baseline: dict[str, Any]
    candidate: dict[str, Any]
    delta: dict[str, Any]
    graduation_gates: dict[str, bool]
    graduated: bool
    graduation_failures: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "mode": self.mode,
            "shuffle_mode": self.shuffle_mode,
            "expected_model": self.expected_model,
            "category": triage_mod.CATEGORY_SLOT,
            "read_only": True,
            "promoted": False,
            "public_count": self.public_count,
            "private_count": self.private_count,
            "thresholds": {
                "min_held_out_binom95_lb": self.min_held_out_binom95_lb,
                "max_confident_error_rate": self.max_confident_error_rate,
            },
            "baseline": dict(self.baseline),
            "candidate": dict(self.candidate),
            "delta": dict(self.delta),
            "graduation_gates": dict(self.graduation_gates),
            "graduated": self.graduated,
            "graduation_failures": list(self.graduation_failures),
        }


def _count_false_pass_real_test_gap(results: Sequence[CaseEvaluation]) -> int:
    return sum(
        1
        for r in results
        if (
            r.expected_choice == "real_test_gap"
            or (r.category == triage_mod.CATEGORY_SLOT and r.expected_band == "block" and r.expected_choice is None)
        )
        and (r.predicted_band == "pass" or r.gated_band == "pass")
    )


def evaluate_graduation_gates(
    report: CalibrationReport,
    *,
    shuffle_mode: str,
    min_held_out_binom_lb: float = DEFAULT_GRADUATION_MIN_HELD_OUT_BINOM_LB,
    max_confident_error_rate: float = DEFAULT_GRADUATION_MAX_CONFIDENT_ERROR_RATE,
) -> tuple[dict[str, bool], int]:
    """Compute fail-closed mutant-triage graduation gates and false-pass real_test_gap count."""
    mt_results = [r for r in report.case_results if r.category == triage_mod.CATEGORY_SLOT]
    mt_metrics = report.per_category.get(triage_mod.CATEGORY_SLOT)
    fp_gap = _count_false_pass_real_test_gap(mt_results)
    if mt_metrics is None or mt_metrics.total_cases == 0:
        return (
            {
                "cyclic_shuffle_zero_flips": False,
                "held_out_binom95_lb_ge_095": False,
                "confident_error_rate_ok": False,
                "zero_false_pass_real_test_gap": False,
            },
            fp_gap,
        )
    mt_errors = sum(1 for r in mt_results if r.error_code is not None)
    eff_max_err = min(_validate_unit_rate(max_confident_error_rate, "max_confident_error_rate"), DEFAULT_GRADUATION_MAX_CONFIDENT_ERROR_RATE)
    min_ho_lb = _validate_unit_rate(min_held_out_binom_lb, "min_held_out_binom_lb")
    return (
        {
            "cyclic_shuffle_zero_flips": (
                shuffle_mode == "cyclic" and mt_errors == 0 and mt_metrics.shuffle_flip_count == 0
            ),
            "held_out_binom95_lb_ge_095": (
                mt_errors == 0 and mt_metrics.held_out_binomial_95_lower_bound >= min_ho_lb
            ),
            "confident_error_rate_ok": (
                mt_errors == 0
                and mt_metrics.confident_count > 0
                and mt_metrics.confident_error_rate <= eff_max_err
            ),
            "zero_false_pass_real_test_gap": (mt_errors == 0 and fp_gap == 0),
        },
        fp_gap,
    )


def compare_mutant_specs(
    *,
    candidate_spec_path: PathLike,
    baseline_spec_path: Union[PathLike, None] = None,
    mode: str = "offline",
    controls_dir: Union[PathLike, None] = None,
    private_dir: Union[PathLike, None] = None,
    repo_roots: Sequence[PathLike] | None = None,
    thresholds_path: Union[PathLike, None] = None,
    specs_dir: Union[PathLike, None] = None,
    live_client: client_mod.FastinoClient | None = None,
    baseline_telemetry: telemetry_mod.TelemetryWriter | None = None,
    candidate_telemetry: telemetry_mod.TelemetryWriter | None = None,
    validate_splits: bool = True,
    min_held_out_fraction: float = DEFAULT_MIN_HELD_OUT_FRACTION,
    max_held_out_fraction: float = DEFAULT_MAX_HELD_OUT_FRACTION,
    max_shuffle_flip_rate: float = DEFAULT_MAX_SHUFFLE_FLIP_RATE,
    max_confident_error_rate: float = DEFAULT_MAX_CONFIDENT_ERROR_RATE,
    workers: int = DEFAULT_WORKERS,
    shuffle_mode: str = "cyclic",
    min_category_held_out_binom_lb: float = 0.0,
    max_l1_shift: float | None = None,
    radar_top_k: int = DEFAULT_RADAR_TOP_K,
) -> MutantSpecComparison:
    """Run a read-only side-by-side calibration comparing baseline vs candidate mutant-triage specs."""
    base_path = (
        Path(baseline_spec_path)
        if baseline_spec_path is not None
        else (Path(specs_dir) / triage_mod.DEFAULT_SPEC_PATH.name if specs_dir is not None else triage_mod.DEFAULT_SPEC_PATH)
    )
    cand_path = Path(candidate_spec_path)
    base_spec = triage_mod.load_mutant_triage_spec(base_path)
    cand_spec = triage_mod.load_mutant_triage_spec(cand_path)
    eff_grad_max_err = min(_validate_unit_rate(max_confident_error_rate, "max_confident_error_rate"), DEFAULT_GRADUATION_MAX_CONFIDENT_ERROR_RATE)

    if live_client is not None:
        shared_live: client_mod.FastinoClient | None = live_client
    elif mode == "live":
        shared_live = client_mod.FastinoClient()
        shared_live._read_api_key()
    else:
        shared_live = None

    common_kw: dict[str, Any] = dict(
        mode=mode,
        controls_dir=controls_dir,
        private_dir=private_dir,
        repo_roots=repo_roots,
        thresholds_path=thresholds_path,
        specs_dir=specs_dir,
        live_client=shared_live,
        validate_splits=validate_splits,
        min_held_out_fraction=min_held_out_fraction,
        max_held_out_fraction=max_held_out_fraction,
        max_shuffle_flip_rate=max_shuffle_flip_rate,
        max_confident_error_rate=max_confident_error_rate,
        workers=workers,
        shuffle_mode=shuffle_mode,
        min_category_held_out_binom_lb=min_category_held_out_binom_lb,
        max_l1_shift=max_l1_shift,
        radar_top_k=radar_top_k,
        categories=(triage_mod.CATEGORY_SLOT,),
    )
    base_rep = evaluate_calibration(mutant_spec_path=base_path, telemetry=baseline_telemetry, **common_kw)
    cand_rep = evaluate_calibration(mutant_spec_path=cand_path, telemetry=candidate_telemetry, **common_kw)
    _assert_tuning_radar_firewall(base_rep.tuning_sensitivity_radar)
    _assert_tuning_radar_firewall(cand_rep.tuning_sensitivity_radar)

    base_mt = base_rep.per_category[triage_mod.CATEGORY_SLOT]
    cand_mt = cand_rep.per_category[triage_mod.CATEGORY_SLOT]
    base_gates, base_fp = evaluate_graduation_gates(
        base_rep,
        shuffle_mode=shuffle_mode,
        min_held_out_binom_lb=DEFAULT_GRADUATION_MIN_HELD_OUT_BINOM_LB,
        max_confident_error_rate=eff_grad_max_err,
    )
    cand_gates, cand_fp = evaluate_graduation_gates(
        cand_rep,
        shuffle_mode=shuffle_mode,
        min_held_out_binom_lb=DEFAULT_GRADUATION_MIN_HELD_OUT_BINOM_LB,
        max_confident_error_rate=eff_grad_max_err,
    )

    def _side(qsp: spec_mod.QuestionSpec, rep: CalibrationReport, mt: SplitMetrics, gates: dict[str, bool], fp_gap: int) -> dict[str, Any]:
        return {
            "spec_id": qsp.spec_id,
            "question_spec_hash": qsp.question_spec_hash,
            "shape": qsp.shape,
            "lifecycle": qsp.lifecycle,
            "passed": rep.passed,
            "serving_model_ok": rep.serving_model_ok,
            "observed_serving_models": list(rep.observed_serving_models),
            "error_count": rep.error_count,
            "failures": list(rep.failures),
            "prefilter_count": mt.prefilter_count,
            "total_api_calls": mt.total_api_calls,
            "false_pass_real_test_gap_count": fp_gap,
            "graduation_gates": dict(gates),
            "metrics": asdict(mt),
        }

    grad_failures: list[str] = [name for name, ok in cand_gates.items() if not ok]
    if not cand_rep.serving_model_ok:
        grad_failures.append("candidate_serving_model_mismatch")
    for item in cand_rep.failures:
        grad_failures.append(f"candidate:{item}")
    graduated = (
        cand_rep.passed
        and cand_rep.serving_model_ok
        and cand_rep.error_count == 0
        and all(cand_gates.values())
    )
    delta = {
        "shuffle_flip_count": cand_mt.shuffle_flip_count - base_mt.shuffle_flip_count,
        "shuffle_flip_rate": cand_mt.shuffle_flip_rate - base_mt.shuffle_flip_rate,
        "max_delta_prob_l1": cand_mt.max_delta_prob_l1 - base_mt.max_delta_prob_l1,
        "confident_error_rate": cand_mt.confident_error_rate - base_mt.confident_error_rate,
        "held_out_binomial_95_lower_bound": cand_mt.held_out_binomial_95_lower_bound - base_mt.held_out_binomial_95_lower_bound,
        "unsure_rate": cand_mt.unsure_rate - base_mt.unsure_rate,
        "false_pass_real_test_gap_count": cand_fp - base_fp,
        "prefilter_count": cand_mt.prefilter_count - base_mt.prefilter_count,
        "total_api_calls": cand_mt.total_api_calls - base_mt.total_api_calls,
    }
    return MutantSpecComparison(
        mode=mode,
        shuffle_mode=shuffle_mode,
        expected_model=client_mod.PINNED_SERVING_MODEL,
        public_count=cand_rep.public_count,
        private_count=cand_rep.private_count,
        min_held_out_binom95_lb=DEFAULT_GRADUATION_MIN_HELD_OUT_BINOM_LB,
        max_confident_error_rate=eff_grad_max_err,
        baseline=_side(base_spec, base_rep, base_mt, base_gates, base_fp),
        candidate=_side(cand_spec, cand_rep, cand_mt, cand_gates, cand_fp),
        delta=delta,
        graduation_gates=cand_gates,
        graduated=graduated,
        graduation_failures=tuple(grad_failures),
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run decision-model golden/control calibration and shuffle harness.")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--offline", action="store_true", help="Run deterministic offline replay & shuffle validation")
    mode_group.add_argument("--live", action="store_true", help="Run live calibration against Fastino GLiDE")
    parser.add_argument("--controls-dir", default=str(DEFAULT_CONTROLS_DIR), help="Directory of Tier 1 control JSON files")
    parser.add_argument("--private-dir", default=None, help="Optional Tier 2 private Lockbox directory (outside git, mode 0700)")
    parser.add_argument("--thresholds", default=None, help="Optional path to thresholds.json")
    parser.add_argument("--specs-dir", default=None, help="Optional path to decision-model specs directory")
    parser.add_argument("--mutant-spec", default=None, help="Optional opt-in mutant-triage spec path (choice or two_level_tree)")
    parser.add_argument(
        "--compare-mutant-spec",
        default=None,
        help="Optional candidate mutant-triage spec path for read-only baseline-vs-candidate graduation comparison",
    )
    parser.add_argument("--telemetry-dir", default=None, help="Optional directory for NDJSON telemetry output")
    parser.add_argument("--max-shuffle-flip-rate", type=float, default=DEFAULT_MAX_SHUFFLE_FLIP_RATE)
    parser.add_argument("--max-confident-error-rate", type=float, default=DEFAULT_MAX_CONFIDENT_ERROR_RATE)
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help=f"Bounded concurrent case workers (1..{MAX_WORKERS}, default {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--shuffle-mode",
        choices=sorted(VALID_SHUFFLE_MODES),
        default=DEFAULT_SHUFFLE_MODE,
        help=f"Option-order shuffle invariance mode ({', '.join(sorted(VALID_SHUFFLE_MODES))}; default {DEFAULT_SHUFFLE_MODE})",
    )
    parser.add_argument(
        "--min-category-held-out-binom-lb",
        type=float,
        default=0.0,
        help="Minimum per-category held-out Clopper-Pearson 95%% binomial lower bound in [0.0, 1.0] (default 0.0)",
    )
    parser.add_argument(
        "--max-l1-shift",
        type=float,
        default=None,
        help="Optional maximum allowed worst-case L1 probability shift in [0.0, 2.0] (default None)",
    )
    parser.add_argument("--report", action="store_true", help="Emit full structured JSON calibration report")
    args = parser.parse_args(argv)

    if not (1 <= args.workers <= MAX_WORKERS):
        parser.error(f"--workers must be an integer in 1..{MAX_WORKERS}, got {args.workers}")
    if not math.isfinite(args.min_category_held_out_binom_lb) or not (0.0 <= args.min_category_held_out_binom_lb <= 1.0):
        parser.error(
            f"--min-category-held-out-binom-lb must be a finite float in [0.0, 1.0], got {args.min_category_held_out_binom_lb}"
        )
    if args.max_l1_shift is not None and (not math.isfinite(args.max_l1_shift) or not (0.0 <= args.max_l1_shift <= 2.0)):
        parser.error(f"--max-l1-shift must be a finite float in [0.0, 2.0], got {args.max_l1_shift}")
    if not math.isfinite(args.max_confident_error_rate) or not (0.0 <= args.max_confident_error_rate <= 1.0):
        parser.error(f"--max-confident-error-rate must be a finite float in [0.0, 1.0], got {args.max_confident_error_rate}")
    if not math.isfinite(args.max_shuffle_flip_rate) or not (0.0 <= args.max_shuffle_flip_rate <= 1.0):
        parser.error(f"--max-shuffle-flip-rate must be a finite float in [0.0, 1.0], got {args.max_shuffle_flip_rate}")
    if args.mutant_spec is not None and not args.mutant_spec.strip():
        parser.error("--mutant-spec must be a non-empty path")
    if args.compare_mutant_spec is not None and not args.compare_mutant_spec.strip():
        parser.error("--compare-mutant-spec must be a non-empty path")

    mode = "live" if args.live else "offline"
    try:
        if args.compare_mutant_spec is not None:
            base_writer = telemetry_mod.TelemetryWriter(Path(args.telemetry_dir) / "baseline") if args.telemetry_dir else None
            cand_writer = telemetry_mod.TelemetryWriter(Path(args.telemetry_dir) / "candidate") if args.telemetry_dir else None
            comparison = compare_mutant_specs(
                candidate_spec_path=args.compare_mutant_spec,
                baseline_spec_path=args.mutant_spec,
                mode=mode,
                controls_dir=args.controls_dir,
                private_dir=args.private_dir,
                thresholds_path=args.thresholds,
                specs_dir=args.specs_dir,
                baseline_telemetry=base_writer,
                candidate_telemetry=cand_writer,
                max_shuffle_flip_rate=args.max_shuffle_flip_rate,
                max_confident_error_rate=args.max_confident_error_rate,
                workers=args.workers,
                shuffle_mode=args.shuffle_mode,
                min_category_held_out_binom_lb=args.min_category_held_out_binom_lb,
                max_l1_shift=args.max_l1_shift,
            )
        else:
            writer = telemetry_mod.TelemetryWriter(args.telemetry_dir) if args.telemetry_dir else None
            report = evaluate_calibration(
                mode=mode,
                controls_dir=args.controls_dir,
                private_dir=args.private_dir,
                thresholds_path=args.thresholds,
                specs_dir=args.specs_dir,
                mutant_spec_path=args.mutant_spec,
                telemetry=writer,
                max_shuffle_flip_rate=args.max_shuffle_flip_rate,
                max_confident_error_rate=args.max_confident_error_rate,
                workers=args.workers,
                shuffle_mode=args.shuffle_mode,
                min_category_held_out_binom_lb=args.min_category_held_out_binom_lb,
                max_l1_shift=args.max_l1_shift,
            )
    except PrivateLockboxError as exc:
        print(json.dumps({"ok": False, "error": "private_lockbox_refused", "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except ControlLoadError as exc:
        print(json.dumps({"ok": False, "error": "control_load_error", "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except (spec_mod.SpecValidationError, checks_mod.SpecLintError, checks_mod.ThresholdPolicyError) as exc:
        err_name = getattr(exc, "error_code", "spec_validation_error")
        print(json.dumps({"ok": False, "error": err_name, "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except client_mod.DecisionModelError as exc:
        print(json.dumps({"ok": False, "error": exc.error_code, "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except privacy_mod.PrivacyBlockError as exc:
        print(json.dumps({"ok": False, "error": exc.error_code, "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    except telemetry_mod.TelemetryError as exc:
        print(json.dumps({"ok": False, "error": "telemetry_error", "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code

    if args.compare_mutant_spec is not None:
        if args.report:
            print(json.dumps(comparison.to_dict(), indent=2, sort_keys=True, allow_nan=False))
        else:
            b, c = comparison.baseline, comparison.candidate
            bm, cm = b["metrics"], c["metrics"]
            status = "GRADUATED" if comparison.graduated else "NOT GRADUATED"
            print(
                f"compare ({mode}, {args.shuffle_mode}): {status} — "
                f"baseline={b['spec_id']} (flips={bm['shuffle_flip_count']}/{bm['shuffle_tested_count']}, "
                f"ho_binom95_lb={bm['held_out_binomial_95_lower_bound']:.4f}, conf_err={bm['confident_error_rate']:.3f}, "
                f"false_pass_gap={b['false_pass_real_test_gap_count']}, prefilter={b['prefilter_count']}, api_calls={b['total_api_calls']}) vs "
                f"candidate={c['spec_id']} (flips={cm['shuffle_flip_count']}/{cm['shuffle_tested_count']}, "
                f"ho_binom95_lb={cm['held_out_binomial_95_lower_bound']:.4f}, conf_err={cm['confident_error_rate']:.3f}, "
                f"false_pass_gap={c['false_pass_real_test_gap_count']}, prefilter={c['prefilter_count']}, api_calls={c['total_api_calls']})"
            )
            for item in comparison.graduation_failures:
                print(f"  FAIL: {item}", file=sys.stderr)
        return 0 if comparison.graduated else 1

    if args.report:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        ov = report.overall
        status = "PASS" if report.passed else "FAIL"
        print(
            f"calibration ({mode}): {status} — {ov.total_cases} cases "
            f"(tuning={ov.tuning_count}, held_out={ov.held_out_count} [{ov.held_out_fraction:.0%}]), "
            f"confident_acc={ov.confident_accuracy:.3f} ({ov.confident_correct}/{ov.confident_count}), "
            f"unsure={ov.unsure_rate:.3f}, binom95_lb={ov.binomial_95_lower_bound:.4f}, "
            f"shuffle_flips={ov.shuffle_flip_count}/{ov.shuffle_tested_count}, "
            f"l1_shift(p50={ov.p50_delta_prob_l1:.3f},p95={ov.p95_delta_prob_l1:.3f},max={ov.max_delta_prob_l1:.3f}), "
            f"gated(conf_err={ov.gated_confident_errors}/{ov.gated_confident_count},unsure={ov.gated_unsure_rate:.3f},l1_abstain={ov.l1_shift_abstain_count}), "
            f"prefilter={ov.prefilter_count}, api_calls={ov.total_api_calls}, "
            f"model={','.join(report.observed_serving_models) or 'none'}"
        )
        if report.failures:
            for item in report.failures:
                print(f"  FAIL: {item}", file=sys.stderr)
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
