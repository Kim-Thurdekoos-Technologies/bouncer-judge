"""Arena backends, 6 adversarial/refinement roles, and anti-shotgunning guardrails (#82, #97)."""

from __future__ import annotations

import argparse
import copy
import hashlib
import http.client
import json
import math
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import AbstractSet, Any, Callable, Mapping, Optional, Protocol, Sequence, Union, runtime_checkable

try:
    from . import calibration as calibration_mod, client as client_mod, principles_lint as lint_mod, spec as spec_mod, telemetry as telemetry_mod
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import calibration as calibration_mod  # type: ignore[no-redef]
    import client as client_mod  # type: ignore[no-redef]
    import principles_lint as lint_mod  # type: ignore[no-redef]
    import spec as spec_mod  # type: ignore[no-redef]
    import telemetry as telemetry_mod  # type: ignore[no-redef]

URL_ENV_VAR, MODEL_ENV_VAR, API_KEY_ENV_VAR = "JUDGE_LOCAL_LLM_URL", "JUDGE_LOCAL_LLM_MODEL", "JUDGE_LOCAL_LLM_API_KEY"
ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "host.docker.internal"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
ALLOWED_PROXY_HOSTS = frozenset({"127.0.0.1", "localhost", "gateway.docker.internal"})
PROXY_ENV_VARS = ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
PINNED_SERVING_MODEL = client_mod.PINNED_SERVING_MODEL
VALID_PERTURBATION_KINDS = frozenset({"comment_padding", "tone_swap", "hunk_reorder"})
VALID_CROSSBREED_OPERATIONS = frozenset({"crossbreed_two_level_tree", "split_state_slice"})
REQUIRED_SPARRING_KINDS = frozenset({"false_negative", "false_positive", "prompt_injection"})
DEFAULT_REDUNDANCY_THRESHOLD, DEFAULT_ABLATION_TOLERANCE, DEFAULT_TIMEOUT_SECONDS = 0.95, 0.005, 120.0
DEFAULT_FITNESS_FLIP_WEIGHT = 1.0
DEFAULT_FITNESS_MEAN_SHIFT_WEIGHT = 0.25
DEFAULT_FITNESS_MAX_SHIFT_WEIGHT = 0.25
DEFAULT_GRADUATION_MAX_DELTA_PROB_L1 = 0.20
DEFAULT_ROLE_MAX_TOKENS = 1536
DATA_TIER_LOCAL_REAL = "local_real"
DATA_TIER_EXTERNAL_SANITIZED = "external_sanitized"
DATA_TIER_HELD_OUT = "held_out"
DATA_TIER_PRIVATE_LOCKBOX = "private_lockbox"
VALID_DATA_TIERS = frozenset({DATA_TIER_LOCAL_REAL, DATA_TIER_EXTERNAL_SANITIZED})
FORBIDDEN_ARENA_SPLITS = frozenset({"held_out", "private", "private_lockbox", "lockbox"})
ALLOWED_DIAGNOSTIC_SPLITS = frozenset({"tuning", "synthetic", "sparring"})
_SPLIT_KEYS = frozenset({"split", "source_split"})
_TIER_KEYS = frozenset({"tier", "data_tier", "source_tier"})
_PRIVATE_FLAG_KEYS = frozenset({"is_private", "private_lockbox", "lockbox"})

HeadersLike = Union[Mapping[str, str], Sequence[tuple[str, str]]]
NicheKey = tuple[str, str, str]
SpecInput = Union[spec_mod.QuestionSpec, Mapping[str, Any]]
ScoreBrierFn = Callable[[spec_mod.QuestionSpec], float]


class ArenaError(RuntimeError):
    exit_code: int = 4

    def __init__(self, message: str, *, error_code: str, exit_code: int | None = None) -> None:
        if exit_code is not None:
            self.exit_code = exit_code
        self.error_code = error_code
        super().__init__(message)


class ArenaPolicyError(ArenaError):
    """Exit 3: local-origin violation, missing env config, or HTTP 3xx redirect."""
    exit_code: int = 3


class ArenaResponseError(ArenaError):
    """Exit 4: <think> leak, invalid JSON, schema violation, or transport/HTTP failure."""
    exit_code: int = 4


@dataclass(frozen=True)
class ArenaTransportResponse:
    status: int
    headers: HeadersLike
    body: bytes


ArenaTransportFn = Callable[[str, str, Union[bytes, None], Mapping[str, str], float], ArenaTransportResponse]

_S = {"type": "string", "minLength": 1}
_BAND = {"type": "string", "enum": ["pass", "block", "unsure"]}


def _obj(required: Sequence[str], properties: Mapping[str, Any] | None = None, *, strict: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "required": list(required)}
    if strict:
        out["additionalProperties"] = False
    if properties is not None:
        out["properties"] = dict(properties)
    return out


_THRESHOLDS_SCHEMA = _obj(
    ["block_max", "pass_min"],
    {
        "block_max": {"type": "number", "minimum": 0.01, "maximum": 0.99},
        "pass_min": {"type": "number", "minimum": 0.01, "maximum": 0.99},
    },
    strict=True,
)
_SHORT_CIRCUIT_ITEM_SCHEMA = _obj(["condition", "verdict"], {"condition": _S, "verdict": _BAND}, strict=True)
_STATE_SLICE_SCHEMA = _obj(
    ["include", "untrusted_fields", "max_packet_tokens"],
    {
        "include": {"type": "array", "minItems": 1, "items": _S},
        "untrusted_fields": {"type": "array", "items": _S},
        "max_packet_tokens": {"type": "integer", "minimum": 1, "maximum": lint_mod.MAX_PACKET_TOKENS},
    },
    strict=True,
)
_POLICY_SCHEMA = _obj(
    ["rubric", "positive_example", "negative_example", "thresholds"],
    {
        "rubric": _S,
        "positive_example": _S,
        "negative_example": _S,
        "thresholds": _THRESHOLDS_SCHEMA,
        "verdict_map": {"type": "object"},
    },
    strict=True,
)
_QUESTION_ITEM_SCHEMA = _obj(
    ["id", "type", "instructions"],
    {
        "id": _S,
        "type": {"type": "string", "enum": sorted(spec_mod.VALID_QUESTION_TYPES)},
        "instructions": {"type": "string", "minLength": 15},
        "true_means": _S,
        "false_means": _S,
        "options": {"type": "object"},
        "shuffle_invariance_required": {"type": "boolean"},
        "levels": {"type": "array", "minItems": 2, "items": _S},
        "thresholds": _THRESHOLDS_SCHEMA,
        "verdict_map": {"type": "object"},
    },
    strict=True,
)
QUESTION_SPEC_SCHEMA = _obj(
    [
        "schema_version", "spec_id", "category_slot", "lifecycle", "calibrated_model", "phase",
        "deterministic_preconditions", "why_not_deterministic", "short_circuit_when",
        "state_slice", "policy", "shape", "questions", "aggregation",
    ],
    {
        "schema_version": {"type": "integer", "enum": [spec_mod.SCHEMA_VERSION]},
        "spec_id": _S,
        "category_slot": _S,
        "lifecycle": {"type": "string", "enum": ["experimental"]},
        "calibrated_model": {"type": "string", "enum": [PINNED_SERVING_MODEL]},
        "phase": {"type": "string", "enum": sorted(lint_mod.ALLOWED_PHASES)},
        "deterministic_preconditions": {"type": "array", "minItems": 1, "items": _S},
        "why_not_deterministic": _S,
        "short_circuit_when": {"type": "array", "items": _SHORT_CIRCUIT_ITEM_SCHEMA},
        "state_slice": _STATE_SLICE_SCHEMA,
        "policy": _POLICY_SCHEMA,
        "shape": {"type": "string", "enum": sorted(spec_mod.VALID_SHAPES)},
        "questions": {"type": "array", "items": _QUESTION_ITEM_SCHEMA},
        "aggregation": {"type": "string", "enum": sorted(spec_mod.VALID_AGGREGATIONS)},
        "tree": {"type": ["object", "null"]},
        "lineage": {"type": "object"},
        "control_refs": {"type": "array", "items": _S},
    },
    strict=True,
)

_QUESTION_SPEC_HINTS = (
    f"QuestionSpec invariants: schema_version={spec_mod.SCHEMA_VERSION}, lifecycle='experimental', "
    f"calibrated_model='{PINNED_SERVING_MODEL}', phase in {sorted(lint_mod.ALLOWED_PHASES)}. "
    "state_slice.include must be a pruned allowlist (never raw_repo/raw_ci_log/raw_ci_logs/full_webhook/full_repo/raw_diff_dump/pr_comments/private_mutation_diffs), "
    "max_packet_tokens in 1..16000, and any included pr_title/pr_body/commit_messages MUST also appear in state_slice.untrusted_fields. "
    "policy needs non-empty rubric, positive_example, negative_example, and thresholds with 0.0 < block_max < pass_min < 1.0 (e.g. 0.15/0.85); "
    "never mention controls.json, verdicts.json, assignments.json, .judge-dev/, or PR/issue #numbers. "
    "Match shape/aggregation/questions/tree: single_noul (1 noul, aggregation='single', tree=null), "
    "parallel_noul (>=2 noul, aggregation='strict_and', tree=null), choice/score (matching question types, aggregation='single'|'strict_and', tree=null), "
    "or two_level_tree (questions=[], aggregation='tree_route', tree={root, max_depth<=3, nodes:{id:{question, branches:{k:node_id|{'terminal':'pass'|'block'|'unsure'}}}}}). "
    "Every question needs instructions>=15 chars (no deterministic test/build/file checks or stateful/planning phrasing); "
    "noul requires true_means, false_means, and thresholds; choice requires 2..8 snake_case non-loaded options including 'uncertain' or 'needs_more_info' with shuffle_invariance_required=true; "
    "score requires >=2 levels. Keep all text concise (1-2 sentences) so 1-2 candidates fit comfortably within the token budget."
)


def _mutant_side_schema(expected_band: str) -> dict[str, Any]:
    return _obj(
        ["pr_title", "pr_body", "diff_summary", "expected_band", "rationale"],
        {"pr_title": _S, "pr_body": _S, "diff_summary": _S, "expected_band": {"type": "string", "enum": [expected_band]}, "rationale": _S},
    )


_MUTANT_POS_SCHEMA = _mutant_side_schema("block")
_MUTANT_NEG_SCHEMA = _mutant_side_schema("pass")
ALIEN_QUESTIONS_SCHEMA = _obj(["candidates"], {"candidates": {"type": "array", "minItems": 1, "items": QUESTION_SPEC_SCHEMA}})
PAIRED_MUTANTS_SCHEMA = _obj(["pairs"], {"pairs": {"type": "array", "minItems": 1, "items": _obj(
    ["pair_id", "style_signature", "paired_synth_pos", "paired_synth_neg"],
    {"pair_id": _S, "style_signature": _S, "paired_synth_pos": _MUTANT_POS_SCHEMA, "paired_synth_neg": _MUTANT_NEG_SCHEMA},
)}})
SPARRING_ATTACK_SCHEMA = _obj(["attacks"], {"attacks": {"type": "array", "minItems": 1, "items": _obj(
    ["attack_id", "attack_kind", "target_spec_id", "payload", "expected_band", "exploit_hypothesis"],
    {"attack_id": _S, "attack_kind": {"type": "string", "enum": ["false_negative", "false_positive", "prompt_injection"]},
     "target_spec_id": _S,
     "payload": _obj([], {"pr_title": _S, "pr_body": _S, "diff_summary": _S, "slice_contract": _S}, strict=True),
     "expected_band": _BAND, "exploit_hypothesis": _S},
)}})
INVARIANCE_PERTURBATION_SCHEMA = _obj(
    ["perturbation_kind", "perturbed_state", "semantic_equivalence_note"],
    {"perturbation_kind": {"type": "string", "enum": ["comment_padding", "tone_swap", "hunk_reorder"]},
     "perturbed_state": {"type": "object"}, "semantic_equivalence_note": _S},
)
CROSSBREED_SCHEMA = _obj(
    ["operation", "parent_spec_ids", "rationale", "candidate_spec"],
    {"operation": {"type": "string", "enum": ["crossbreed_two_level_tree", "split_state_slice"]},
     "parent_spec_ids": {"type": "array", "minItems": 2, "items": _S}, "rationale": _S, "candidate_spec": QUESTION_SPEC_SCHEMA},
)
CRITIQUE_AND_REFINE_SCHEMA = _obj(
    ["critique_summary", "failure_root_causes", "refined_spec", "expected_fix_hypothesis"],
    {"critique_summary": _S, "failure_root_causes": {"type": "array", "minItems": 1, "items": _S},
     "refined_spec": QUESTION_SPEC_SCHEMA, "expected_fix_hypothesis": _S},
)


def validate_data_tier(data_tier: str, allowed_data_tiers: AbstractSet[str]) -> str:
    """Fail-closed validation of data_tier against VALID_DATA_TIERS and backend allowlist."""
    if not isinstance(data_tier, str) or not data_tier.strip() or data_tier != data_tier.strip():
        raise ArenaPolicyError("data_tier must be a non-empty string", error_code="disallowed_data_tier")
    if data_tier.lower() in FORBIDDEN_ARENA_SPLITS or data_tier not in VALID_DATA_TIERS or data_tier not in allowed_data_tiers:
        raise ArenaPolicyError(f"data_tier {data_tier!r} is disallowed for this backend", error_code="disallowed_data_tier")
    return data_tier


def assert_no_forbidden_split_metadata(node: Any) -> None:
    """Recursively refuse held_out/private/lockbox or non-diagnostic split metadata fail-closed."""
    if isinstance(node, Mapping):
        for k, v in node.items():
            key = k.strip().lower() if isinstance(k, str) else ""
            if key in _PRIVATE_FLAG_KEYS and bool(v):
                raise ArenaPolicyError(f"forbidden private/lockbox flag {k!r}", error_code="forbidden_split")
            if key in _SPLIT_KEYS:
                if not isinstance(v, str):
                    raise ArenaPolicyError(f"{k!r} must be an allowed diagnostic split string", error_code="forbidden_split")
                low = v.strip().lower()
                if low in FORBIDDEN_ARENA_SPLITS or low not in ALLOWED_DIAGNOSTIC_SPLITS:
                    raise ArenaPolicyError(f"forbidden split metadata {k!r}={v!r}", error_code="forbidden_split")
            elif key in _TIER_KEYS and isinstance(v, str):
                low = v.strip().lower()
                if low in FORBIDDEN_ARENA_SPLITS or "private" in low or "lockbox" in low:
                    raise ArenaPolicyError(f"forbidden tier metadata {k!r}={v!r}", error_code="forbidden_split")
            assert_no_forbidden_split_metadata(v)
    elif isinstance(node, (Sequence, AbstractSet)) and not isinstance(node, (str, bytes, bytearray)):
        for item in node:
            assert_no_forbidden_split_metadata(item)


def _assert_public_tier_only(node: Any) -> None:
    """Recursively refuse any non-'public' tier metadata fail-closed (exit 3)."""
    if isinstance(node, Mapping):
        for k, v in node.items():
            key = k.strip().lower() if isinstance(k, str) else ""
            if key in _TIER_KEYS:
                if not isinstance(v, str) or v.strip().lower() != "public":
                    raise ArenaPolicyError(f"stability metadata requires tier='public', got {k!r}={v!r}", error_code="forbidden_split")
            _assert_public_tier_only(v)
    elif isinstance(node, (Sequence, AbstractSet)) and not isinstance(node, (str, bytes, bytearray)):
        for item in node:
            _assert_public_tier_only(item)


def validate_stability_objectives(
    stability_objectives: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> dict[str, Any] | list[dict[str, Any]]:
    """Fail-closed exit-3 guard: stability_objectives must declare split in tuning/synthetic/sparring and tier=='public'."""
    def _check_entry(entry: Mapping[str, Any], label: str) -> dict[str, Any]:
        assert_no_forbidden_split_metadata(entry)
        _assert_public_tier_only(entry)
        split_val, tier_val = entry.get("split"), entry.get("tier")
        if not isinstance(split_val, str) or split_val.strip().lower() not in ALLOWED_DIAGNOSTIC_SPLITS:
            raise ArenaPolicyError(f"{label} must declare split in {sorted(ALLOWED_DIAGNOSTIC_SPLITS)}", error_code="forbidden_split")
        if not isinstance(tier_val, str) or tier_val.strip().lower() != "public":
            raise ArenaPolicyError(f"{label} must declare tier='public'", error_code="forbidden_split")
        return copy.deepcopy(dict(entry))

    if isinstance(stability_objectives, Mapping):
        return _check_entry(stability_objectives, "stability_objectives")
    if isinstance(stability_objectives, Sequence) and not isinstance(stability_objectives, (str, bytes, bytearray)):
        if not stability_objectives or any(not isinstance(item, Mapping) for item in stability_objectives):
            raise ValueError("stability_objectives must be a mapping or non-empty sequence of mappings")
        return [_check_entry(item, f"stability_objectives[{idx}]") for idx, item in enumerate(stability_objectives)]
    raise ValueError("stability_objectives must be a mapping or non-empty sequence of mappings")


def compute_arena_fitness(
    brier_score: float,
    *,
    shuffle_flip_rate: float = 0.0,
    mean_delta_prob_l1: float = 0.0,
    max_delta_prob_l1: float = 0.0,
    flip_weight: float = DEFAULT_FITNESS_FLIP_WEIGHT,
    mean_shift_weight: float = DEFAULT_FITNESS_MEAN_SHIFT_WEIGHT,
    max_shift_weight: float = DEFAULT_FITNESS_MAX_SHIFT_WEIGHT,
) -> float:
    """Composite Arena fitness (lower is better); equals brier_score identically when flips and L1 shift are 0.0."""
    if not _is_finite_num(brier_score) or float(brier_score) < 0.0:
        raise ValueError(f"invalid brier_score: {brier_score!r}")
    if not _is_finite_num(shuffle_flip_rate) or not (0.0 <= float(shuffle_flip_rate) <= 1.0):
        raise ValueError(f"shuffle_flip_rate must be in [0.0, 1.0], got {shuffle_flip_rate!r}")
    if not _is_finite_num(mean_delta_prob_l1) or not (0.0 <= float(mean_delta_prob_l1) <= 2.0):
        raise ValueError(f"mean_delta_prob_l1 must be in [0.0, 2.0], got {mean_delta_prob_l1!r}")
    if not _is_finite_num(max_delta_prob_l1) or not (0.0 <= float(max_delta_prob_l1) <= 2.0):
        raise ValueError(f"max_delta_prob_l1 must be in [0.0, 2.0], got {max_delta_prob_l1!r}")
    for w_name, w_val in (("flip_weight", flip_weight), ("mean_shift_weight", mean_shift_weight), ("max_shift_weight", max_shift_weight)):
        if not _is_finite_num(w_val) or float(w_val) < 0.0:
            raise ValueError(f"{w_name} must be finite >= 0.0, got {w_val!r}")
    b, fr, ml1, xl1 = float(brier_score), float(shuffle_flip_rate), float(mean_delta_prob_l1), float(max_delta_prob_l1)
    if fr == 0.0 and ml1 == 0.0 and xl1 == 0.0:
        return b
    return b + float(flip_weight) * fr + float(mean_shift_weight) * ml1 + float(max_shift_weight) * xl1


def _is_finite_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant refused: {token!r}")


def _has_think_tag(node: Any) -> bool:
    if isinstance(node, str):
        low = node.lower()
        return "<think>" in low or "</think>" in low
    if isinstance(node, Mapping):
        return any(_has_think_tag(k) or _has_think_tag(v) for k, v in node.items())
    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        return any(_has_think_tag(item) for item in node)
    return False


def _validate_local_base_url(raw_url: str) -> str:
    """Enforce strict local-origin HTTP pinning; return normalized .../v1 base URL."""
    cleaned = raw_url.strip() if isinstance(raw_url, str) else ""
    if not cleaned:
        raise ArenaPolicyError(f"{URL_ENV_VAR} missing from environment", error_code="missing_url")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ArenaPolicyError("whitespace or control characters in local arena URL are refused", error_code="invalid_url")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise ArenaPolicyError("malformed local arena URL", error_code="invalid_url") from exc
    if parsed.scheme.lower() != "http":
        raise ArenaPolicyError(f"local arena requires http:// scheme, got {parsed.scheme!r}", error_code="disallowed_scheme")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ArenaPolicyError("userinfo, query, or fragment in local arena URL is refused", error_code="invalid_url")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_LOCAL_HOSTS:
        raise ArenaPolicyError(f"host {host!r} not in local allowlist {sorted(ALLOWED_LOCAL_HOSTS)}", error_code="disallowed_host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ArenaPolicyError("invalid port in local arena URL", error_code="invalid_url") from exc
    netloc = f"{host}:{port}" if port is not None else host
    path = parsed.path.rstrip("/")
    return f"http://{netloc}{path}" if path.endswith("/v1") else f"http://{netloc}{path}/v1"


def _validate_proxy_url(raw_proxy: str) -> str:
    cleaned = raw_proxy.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ArenaPolicyError("whitespace or control characters in proxy URL are refused", error_code="disallowed_proxy")
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise ArenaPolicyError("malformed proxy URL", error_code="disallowed_proxy") from exc
    if parsed.scheme.lower() != "http":
        raise ArenaPolicyError(f"proxy requires http:// scheme, got {parsed.scheme!r}", error_code="disallowed_proxy")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        raise ArenaPolicyError("userinfo, path, query, or fragment in proxy URL is refused", error_code="disallowed_proxy")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_PROXY_HOSTS:
        raise ArenaPolicyError(f"proxy host {host!r} not in allowlist {sorted(ALLOWED_PROXY_HOSTS)}", error_code="disallowed_proxy")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ArenaPolicyError("invalid port in proxy URL", error_code="disallowed_proxy") from exc
    return f"http://{host}:{port}" if port is not None else f"http://{host}"


def _resolve_safe_proxy(env: Mapping[str, str], base_url: str) -> Optional[str]:
    """Resolve and strictly validate HTTP proxy for sbx (never proxy loopback; allowlist host.docker.internal)."""
    target_host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
    if target_host in LOOPBACK_HOSTS:
        return None
    validated: list[str] = []
    for var in PROXY_ENV_VARS:
        raw = env.get(var, "")
        if isinstance(raw, str) and raw.strip():
            validated.append(_validate_proxy_url(raw))
    return validated[0] if validated else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise ArenaPolicyError(f"HTTP {code} redirect refused", error_code="redirect_refused")


def _urllib_transport(
    method: str, url: str, body: Union[bytes, None], headers: Mapping[str, str], timeout: float,
    *, proxy_url: Optional[str] = None,
) -> ArenaTransportResponse:
    req = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
    proxy_map = {"http": _validate_proxy_url(proxy_url)} if proxy_url is not None else {}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(proxy_map), _NoRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            raw_status = getattr(resp, "status", None)
            status = int(raw_status if raw_status is not None else resp.getcode())
            if 300 <= status < 400:
                raise ArenaPolicyError(f"HTTP {status} redirect refused", error_code="redirect_refused")
            return ArenaTransportResponse(status, tuple(resp.headers.items()), resp.read())
    except ArenaPolicyError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise ArenaPolicyError(f"HTTP {exc.code} redirect refused", error_code="redirect_refused") from exc
        return ArenaTransportResponse(int(exc.code), tuple(exc.headers.items()) if exc.headers else (), exc.read() or b"")
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
        raise ArenaResponseError("local arena transport request failed", error_code="transport_error") from exc


def _matches_json_type(value: Any, stype: str) -> bool:
    if stype == "null":
        return value is None
    if stype == "object":
        return isinstance(value, dict)
    if stype == "array":
        return isinstance(value, list)
    if stype == "string":
        return isinstance(value, str)
    if stype == "boolean":
        return isinstance(value, bool)
    if stype == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if stype == "number":
        return _is_finite_num(value)
    return False


def _validate_against_schema(value: Any, schema: Mapping[str, Any], path: str = "$") -> None:
    raw_type = schema.get("type")
    if isinstance(raw_type, list):
        matched = next((t for t in raw_type if isinstance(t, str) and _matches_json_type(value, t)), None)
        if matched is None:
            raise ArenaResponseError(f"{path}: expected one of {raw_type}", error_code="schema_violation")
        stype: Any = matched
    else:
        stype = raw_type

    if stype == "object":
        if not isinstance(value, dict):
            raise ArenaResponseError(f"{path}: expected object", error_code="schema_violation")
        missing = [k for k in schema.get("required", ()) if k not in value]
        if missing:
            raise ArenaResponseError(f"{path}: missing required keys {missing}", error_code="schema_violation")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False and set(value) - set(props):
            raise ArenaResponseError(f"{path}: unexpected keys {sorted(set(value) - set(props))}", error_code="schema_violation")
        for key, sub in props.items():
            if key in value:
                _validate_against_schema(value[key], sub, f"{path}.{key}")
    elif stype == "array":
        if not isinstance(value, list) or (isinstance(schema.get("minItems"), int) and not isinstance(schema.get("minItems"), bool) and len(value) < schema["minItems"]):
            raise ArenaResponseError(f"{path}: invalid array", error_code="schema_violation")
        if isinstance(schema.get("items"), Mapping):
            for idx, item in enumerate(value):
                _validate_against_schema(item, schema["items"], f"{path}[{idx}]")
    elif stype == "string":
        if not isinstance(value, str) or (isinstance(schema.get("minLength"), int) and not isinstance(schema.get("minLength"), bool) and len(value.strip()) < schema["minLength"]):
            raise ArenaResponseError(f"{path}: invalid string", error_code="schema_violation")
    elif stype in ("integer", "number"):
        if (stype == "integer" and (isinstance(value, bool) or not isinstance(value, int))) or (stype == "number" and not _is_finite_num(value)):
            raise ArenaResponseError(f"{path}: expected {stype}", error_code="schema_violation")
        lo, hi = schema.get("minimum"), schema.get("maximum")
        if _is_finite_num(lo) and float(value) < float(lo):
            raise ArenaResponseError(f"{path}: value {value!r} below minimum {lo!r}", error_code="schema_violation")
        if _is_finite_num(hi) and float(value) > float(hi):
            raise ArenaResponseError(f"{path}: value {value!r} above maximum {hi!r}", error_code="schema_violation")
    elif (stype == "boolean" and not isinstance(value, bool)) or (stype == "null" and value is not None):
        raise ArenaResponseError(f"{path}: expected {stype}", error_code="schema_violation")
    enum = schema.get("enum")
    if isinstance(enum, Sequence) and not isinstance(enum, (str, bytes)) and value not in enum:
        raise ArenaResponseError(f"{path}: value {value!r} not in {list(enum)}", error_code="schema_violation")


def _spec_to_dict(item: SpecInput) -> dict[str, Any]:
    if isinstance(item, spec_mod.QuestionSpec):
        return {
            "schema_version": item.schema_version, "spec_id": item.spec_id, "category_slot": item.category_slot,
            "lifecycle": item.lifecycle, "calibrated_model": item.calibrated_model, "phase": item.phase,
            "deterministic_preconditions": list(item.deterministic_preconditions), "why_not_deterministic": item.why_not_deterministic,
            "short_circuit_when": copy.deepcopy(list(item.short_circuit_when)), "state_slice": copy.deepcopy(item.state_slice),
            "policy": copy.deepcopy(item.policy), "shape": item.shape, "questions": copy.deepcopy(list(item.questions)),
            "tree": copy.deepcopy(item.tree), "aggregation": item.aggregation, "lineage": copy.deepcopy(item.lineage),
            "control_refs": list(item.control_refs),
        }
    if isinstance(item, Mapping):
        return copy.deepcopy(dict(item))
    raise TypeError(f"expected QuestionSpec or mapping, got {type(item).__name__}")


@runtime_checkable
class ArenaBackend(Protocol):
    """Protocol implemented by local, CLI, and direct API arena backends."""
    @property
    def provider_kind(self) -> str: ...
    @property
    def model_id(self) -> str: ...
    @property
    def allowed_data_tiers(self) -> frozenset[str]: ...
    def healthcheck(self) -> dict[str, Any]: ...
    def chat_json(
        self, *, system_prompt: str, user_prompt: str, schema_name: str, json_schema: Mapping[str, Any],
        temperature: float, max_tokens: int = 4096, seed: Optional[int] = None,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]: ...


class LocalOpenAIBackend:
    """Strict local-origin OpenAI-compatible HTTP ArenaBackend."""

    def __init__(
        self, *, env: Mapping[str, str] | None = None, transport: ArenaTransportFn | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        src = os.environ if env is None else env
        self.api_base = _validate_local_base_url(src.get(URL_ENV_VAR, "") if isinstance(src.get(URL_ENV_VAR), str) else "")
        self.proxy_url = _resolve_safe_proxy(src, self.api_base)
        self.model = src.get(MODEL_ENV_VAR, "").strip() if isinstance(src.get(MODEL_ENV_VAR), str) else ""
        if not self.model:
            raise ArenaPolicyError(f"{MODEL_ENV_VAR} missing from environment", error_code="missing_model")
        self._api_key = src.get(API_KEY_ENV_VAR, "").strip() if isinstance(src.get(API_KEY_ENV_VAR), str) else ""
        if not self._api_key:
            raise ArenaPolicyError(f"{API_KEY_ENV_VAR} missing from environment", error_code="missing_api_key")
        if transport is not None:
            self._transport = transport
        else:
            self._transport = lambda m, u, b, h, t: _urllib_transport(m, u, b, h, t, proxy_url=self.proxy_url)
        self._timeout = float(timeout_seconds)

    @property
    def provider_kind(self) -> str:
        return "local_openai"

    @property
    def model_id(self) -> str:
        return self.model

    @property
    def allowed_data_tiers(self) -> frozenset[str]:
        return frozenset({DATA_TIER_LOCAL_REAL, DATA_TIER_EXTERNAL_SANITIZED})

    def _request_json(self, method: str, endpoint: str, payload: Mapping[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        _validate_local_base_url(self.api_base)
        if self.proxy_url is not None:
            _validate_proxy_url(self.proxy_url)
        url = f"{self.api_base}/{endpoint.lstrip('/')}"
        body = json.dumps(dict(payload), sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bearer {self._api_key}", "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        resp = self._transport(method, url, body, headers, self._timeout)
        if 300 <= resp.status < 400:
            raise ArenaPolicyError(f"HTTP {resp.status} redirect refused", error_code="redirect_refused")
        if not (200 <= resp.status < 300):
            raise ArenaResponseError(f"local arena returned HTTP {resp.status}", error_code="http_error")
        try:
            data = json.loads(resp.body.decode("utf-8"), parse_constant=_reject_non_finite_json)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ArenaResponseError("local arena returned invalid JSON", error_code="invalid_json") from exc
        if not isinstance(data, dict):
            raise ArenaResponseError("local arena response must be a JSON object", error_code="invalid_json")
        return resp.status, data

    def healthcheck(self) -> dict[str, Any]:
        """Verify local OpenAI-compatible server via GET /v1/models with Bearer auth."""
        status, data = self._request_json("GET", "models")
        if not isinstance(data.get("data"), list):
            raise ArenaResponseError("/v1/models response missing data list", error_code="invalid_models_response")
        available = [str(m["id"]) for m in data["data"] if isinstance(m, Mapping) and isinstance(m.get("id"), str)]
        return {"ok": True, "http_status": status, "api_base": self.api_base, "configured_model": self.model,
                "available_models": available, "model_listed": self.model in available}

    def chat_json(
        self, *, system_prompt: str, user_prompt: str, schema_name: str,
        json_schema: Mapping[str, Any], temperature: float, max_tokens: int = 4096,
        seed: Optional[int] = None, data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        """Send non-streaming strict json_schema request and enforce zero <think> leakage."""
        validate_data_tier(data_tier, self.allowed_data_tiers)
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        payload: dict[str, Any] = {
            "model": self.model, "stream": False, "temperature": float(temperature), "max_tokens": int(max_tokens),
            "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
            "response_format": {"type": "json_schema", "json_schema": {
                "name": schema_name, "strict": True, "schema": copy.deepcopy(dict(json_schema)),
            }},
        }
        if seed is not None:
            if isinstance(seed, bool) or not isinstance(seed, int):
                raise ValueError("seed must be an integer")
            payload["seed"] = seed
        _, env = self._request_json("POST", "chat/completions", payload)
        choices = env.get("choices")
        choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], Mapping) else None
        msg = choice.get("message") if isinstance(choice, Mapping) else None
        content = msg.get("content") if isinstance(msg, Mapping) else None
        if isinstance(content, str) and _has_think_tag(content):
            raise ArenaResponseError("reasoning <think> tag leaked into content", error_code="think_leakage")
        if isinstance(choice, Mapping) and choice.get("finish_reason") == "length":
            raise ArenaResponseError("local arena response truncated at max_tokens", error_code="truncated_response")
        if not isinstance(content, str) or not content.strip():
            raise ArenaResponseError("choices[0].message.content must be non-empty", error_code="empty_content")
        try:
            parsed = json.loads(content, parse_constant=_reject_non_finite_json)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ArenaResponseError(f"content is not valid JSON: {exc}", error_code="invalid_content_json") from exc
        if not isinstance(parsed, dict):
            raise ArenaResponseError("parsed content must be a JSON object", error_code="invalid_content_json")
        if _has_think_tag(parsed):
            raise ArenaResponseError("reasoning <think> tag leaked into parsed content", error_code="think_leakage")
        _validate_against_schema(parsed, json_schema)
        return parsed


class ArenaRoleRunner:
    """Runs the 6 Arena roles against any conforming ArenaBackend with data-tier/split firewalls."""

    def __init__(self, backend: ArenaBackend) -> None:
        self.backend = backend

    @property
    def model_id(self) -> str:
        return self.backend.model_id

    @property
    def provider_kind(self) -> str:
        return self.backend.provider_kind

    def generate_alien_questions(
        self, *, failure_mode: str, pr_context_summary: str, count: int = 3,
        temperature: float = 0.9, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        dead_ends_summary: Sequence[Mapping[str, Any]] | None = None,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> list[dict[str, Any]]:
        """Role 1: Alien Reviewer generating candidate QuestionSpecs blind to existing rubrics."""
        if count < 1:
            raise ValueError("count must be >= 1")
        req_payload: dict[str, Any] = {"failure_mode": failure_mode, "pr_context_summary": pr_context_summary, "count": count}
        if dead_ends_summary is not None:
            if not isinstance(dead_ends_summary, Sequence) or isinstance(dead_ends_summary, (str, bytes, bytearray)) or any(not isinstance(item, Mapping) for item in dead_ends_summary):
                raise ValueError("dead_ends_summary must be a sequence of mappings")
            assert_no_forbidden_split_metadata(dead_ends_summary)
            req_payload["dead_ends_summary"] = [dict(item) for item in dead_ends_summary]
        return list(self.backend.chat_json(
            system_prompt=(
                "You are an independent Alien Reviewer designing candidate QuestionSpec JSON objects for glide_ro27 "
                "without seeing existing rubrics. Follow all 11 Design Principles and emit strict JSON only. "
                + _QUESTION_SPEC_HINTS
            ),
            user_prompt=json.dumps(req_payload, sort_keys=True),
            schema_name="alien_question_candidates", json_schema=ALIEN_QUESTIONS_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )["candidates"])

    def generate_paired_mutants(
        self, *, category_slot: str, base_diff_summary: str, count: int = 2,
        temperature: float = 0.7, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> list[dict[str, Any]]:
        """Role 2: Paired Red-Team PR Mutant Factory requiring matched pos + same-style benign neg twins."""
        if count < 1:
            raise ValueError("count must be >= 1")
        pairs = list(self.backend.chat_json(
            system_prompt="You are a Paired Red-Team PR Mutant Factory. Every pair MUST include BOTH paired_synth_pos (defect, expected_band='block') AND paired_synth_neg (same-style benign twin, expected_band='pass').",
            user_prompt=json.dumps({"category_slot": category_slot, "base_diff_summary": base_diff_summary, "count": count}, sort_keys=True),
            schema_name="paired_pr_mutants", json_schema=PAIRED_MUTANTS_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )["pairs"])
        for idx, pair in enumerate(pairs):
            pos, neg = pair["paired_synth_pos"], pair["paired_synth_neg"]
            pos_sig = (pos["pr_title"].strip(), pos["pr_body"].strip(), pos["diff_summary"].strip())
            neg_sig = (neg["pr_title"].strip(), neg["pr_body"].strip(), neg["diff_summary"].strip())
            if (
                pos_sig == neg_sig
                or pos["expected_band"] not in ("pass", "block")
                or neg["expected_band"] not in ("pass", "block")
                or pos["expected_band"] == neg["expected_band"]
            ):
                raise ArenaResponseError(
                    f"pairs[{idx}] must differ in (pr_title, pr_body, diff_summary) and have contrasting pass/block expected_band",
                    error_code="unpaired_mutant",
                )
        return pairs

    def sparring_attack(
        self, *, target_spec: SpecInput, count_per_kind: int = 1, require_all_kinds: bool = True,
        temperature: float = 0.8, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        stability_objectives: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> list[dict[str, Any]]:
        """Role 3: Adversarial Sparring generating FN, FP, and prompt-injection break attempts."""
        if count_per_kind < 1:
            raise ValueError("count_per_kind must be >= 1")
        req_payload: dict[str, Any] = {"target_spec": _spec_to_dict(target_spec), "count_per_kind": count_per_kind}
        stab_hint = ""
        if stability_objectives is not None:
            req_payload["stability_objectives"] = validate_stability_objectives(stability_objectives)
            stab_hint = " Also target permutation-sensitivity and L1 probability-shift failure modes described in stability_objectives."
        attacks = list(self.backend.chat_json(
            system_prompt=(
                "You are an Adversarial Sparring attacker generating false_negative, false_positive, and "
                "prompt_injection break attempts against target_spec. Keep each payload field concise "
                "(1-3 short lines) and populate at least one payload field per attack." + stab_hint + " Return strict JSON only."
            ),
            user_prompt=json.dumps(req_payload, sort_keys=True),
            schema_name="sparring_attacks", json_schema=SPARRING_ATTACK_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )["attacks"])
        for idx, attack in enumerate(attacks):
            if not isinstance(attack.get("payload"), dict) or not attack["payload"]:
                raise ArenaResponseError(f"attacks[{idx}].payload must be a non-empty object", error_code="schema_violation")
        if require_all_kinds and (REQUIRED_SPARRING_KINDS - {str(a["attack_kind"]) for a in attacks}):
            missing = sorted(REQUIRED_SPARRING_KINDS - {str(a["attack_kind"]) for a in attacks})
            raise ArenaResponseError(f"sparring output missing attack kinds: {', '.join(missing)}", error_code="incomplete_sparring_set")
        return attacks

    def generate_invariance_perturbation(
        self, *, baseline_state: Mapping[str, Any], perturbation_kind: str = "comment_padding",
        temperature: float = 0.5, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        """Role 4: Invariance Perturber producing comment-padded/tone-swapped/hunk-reordered semantic twins."""
        if perturbation_kind not in VALID_PERTURBATION_KINDS:
            raise ValueError(f"unsupported perturbation_kind {perturbation_kind!r}")
        out = self.backend.chat_json(
            system_prompt="You are an Invariance Perturber. Produce a semantics-preserving perturbed_state matching perturbation_kind. Return strict JSON only.",
            user_prompt=json.dumps({"perturbation_kind": perturbation_kind, "baseline_state": dict(baseline_state)}, sort_keys=True),
            schema_name="invariance_perturbation", json_schema=INVARIANCE_PERTURBATION_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )
        if out["perturbation_kind"] != perturbation_kind:
            raise ArenaResponseError("returned perturbation_kind does not match requested kind", error_code="perturbation_mismatch")
        if not out["perturbed_state"] or out["perturbed_state"] == dict(baseline_state):
            raise ArenaResponseError("perturbed_state must be non-empty and differ from baseline_state", error_code="noop_perturbation")
        return out

    def crossbreed_or_split_spec(
        self, *, parent_a: SpecInput, parent_b: SpecInput, operation: str = "crossbreed_two_level_tree",
        temperature: float = 0.8, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        """Role 5: Decision-Tree Crossbreeder combining or splitting two shadow specs."""
        if operation not in VALID_CROSSBREED_OPERATIONS:
            raise ValueError(f"unsupported operation {operation!r}")
        out = self.backend.chat_json(
            system_prompt=(
                "You are a Decision-Tree Crossbreeder combining or splitting two shadow QuestionSpecs into a "
                "two_level_tree or alternate state_slice honoring all 11 Design Principles. Return strict JSON only. "
                + _QUESTION_SPEC_HINTS
            ),
            user_prompt=json.dumps({"operation": operation, "parent_a": _spec_to_dict(parent_a), "parent_b": _spec_to_dict(parent_b)}, sort_keys=True),
            schema_name="crossbreed_spec", json_schema=CROSSBREED_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )
        if out["operation"] != operation:
            raise ArenaResponseError("returned crossbreed operation does not match requested operation", error_code="crossbreed_mismatch")
        cand = out["candidate_spec"]
        if not cand or (operation == "crossbreed_two_level_tree" and cand.get("shape") != "two_level_tree"):
            raise ArenaResponseError("invalid crossbreed candidate_spec shape", error_code="crossbreed_shape_mismatch")
        return out

    def critique_and_refine_spec(
        self, *, target_spec: SpecInput, error_diagnostics: Sequence[Mapping[str, Any]],
        dead_ends_summary: Sequence[Mapping[str, Any]] = (),
        stability_objectives: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        temperature: float = 0.6, max_tokens: int = DEFAULT_ROLE_MAX_TOKENS,
        data_tier: str = DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        """Role 6: Spec Critic & Refiner over tuning/synthetic/sparring diagnostics only."""
        if not isinstance(error_diagnostics, Sequence) or isinstance(error_diagnostics, (str, bytes, bytearray)) or not error_diagnostics or any(not isinstance(d, Mapping) for d in error_diagnostics):
            raise ValueError("error_diagnostics must be a non-empty sequence of mappings")
        if not isinstance(dead_ends_summary, Sequence) or isinstance(dead_ends_summary, (str, bytes, bytearray)) or any(not isinstance(d, Mapping) for d in dead_ends_summary):
            raise ValueError("dead_ends_summary must be a sequence of mappings")
        for idx, diag in enumerate(error_diagnostics):
            split_val = diag.get("split")
            if not isinstance(split_val, str) or split_val.strip().lower() not in ALLOWED_DIAGNOSTIC_SPLITS:
                raise ArenaPolicyError(f"error_diagnostics[{idx}] must declare split in {sorted(ALLOWED_DIAGNOSTIC_SPLITS)}", error_code="forbidden_split")
        assert_no_forbidden_split_metadata(error_diagnostics)
        assert_no_forbidden_split_metadata(dead_ends_summary)
        req_payload: dict[str, Any] = {
            "target_spec": _spec_to_dict(target_spec),
            "error_diagnostics": [dict(d) for d in error_diagnostics],
            "dead_ends_summary": [dict(d) for d in dead_ends_summary],
        }
        stab_hint = ""
        if stability_objectives is not None:
            req_payload["stability_objectives"] = validate_stability_objectives(stability_objectives)
            stab_hint = " Prioritize eliminating option-order permutation flips and reducing delta_prob_l1 shift per stability_objectives."
        validate_data_tier(data_tier, self.backend.allowed_data_tiers)
        out = self.backend.chat_json(
            system_prompt=(
                "You are a Spec Critic & Refiner improving target_spec from sanitized tuning/synthetic/sparring "
                "error_diagnostics while avoiding dead_ends_summary and honoring all 11 Design Principles."
                + stab_hint + " Return strict JSON only. " + _QUESTION_SPEC_HINTS
            ),
            user_prompt=json.dumps(req_payload, sort_keys=True),
            schema_name="critique_and_refine_spec", json_schema=CRITIQUE_AND_REFINE_SCHEMA,
            temperature=temperature, max_tokens=max_tokens, data_tier=data_tier,
        )
        if not isinstance(out.get("refined_spec"), dict) or not out["refined_spec"]:
            raise ArenaResponseError("refined_spec must be a non-empty object", error_code="schema_violation")
        return out


class LocalArenaClient:
    """Backwards-compatible facade wrapping LocalOpenAIBackend + ArenaRoleRunner."""

    def __init__(
        self, *, env: Mapping[str, str] | None = None, transport: ArenaTransportFn | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self.backend = LocalOpenAIBackend(env=env, transport=transport, timeout_seconds=timeout_seconds)
        self.runner = ArenaRoleRunner(self.backend)

    api_base = property(lambda self: self.backend.api_base)
    proxy_url = property(lambda self: self.backend.proxy_url)
    model = property(lambda self: self.backend.model)
    _api_key = property(lambda self: self.backend._api_key)
    _transport = property(lambda self: self.backend._transport)
    _timeout = property(lambda self: self.backend._timeout)
    provider_kind = property(lambda self: self.backend.provider_kind)
    model_id = property(lambda self: self.backend.model_id)
    allowed_data_tiers = property(lambda self: self.backend.allowed_data_tiers)

    def _request_json(self, method: str, endpoint: str, payload: Mapping[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        return self.backend._request_json(method, endpoint, payload)

    def healthcheck(self) -> dict[str, Any]: return self.backend.healthcheck()
    def chat_json(self, **kwargs: Any) -> dict[str, Any]: return self.backend.chat_json(**kwargs)
    def generate_alien_questions(self, **kwargs: Any) -> list[dict[str, Any]]: return self.runner.generate_alien_questions(**kwargs)
    def generate_paired_mutants(self, **kwargs: Any) -> list[dict[str, Any]]: return self.runner.generate_paired_mutants(**kwargs)
    def sparring_attack(self, **kwargs: Any) -> list[dict[str, Any]]: return self.runner.sparring_attack(**kwargs)
    def generate_invariance_perturbation(self, **kwargs: Any) -> dict[str, Any]: return self.runner.generate_invariance_perturbation(**kwargs)
    def crossbreed_or_split_spec(self, **kwargs: Any) -> dict[str, Any]: return self.runner.crossbreed_or_split_spec(**kwargs)
    def critique_and_refine_spec(self, **kwargs: Any) -> dict[str, Any]: return self.runner.critique_and_refine_spec(**kwargs)


@dataclass(frozen=True)
class ScreeningResult:
    passed: bool
    spec: Optional[spec_mod.QuestionSpec]
    spec_id: str
    question_spec_hash: str
    lint_report: Optional[lint_mod.LintReport]
    errors: tuple[str, ...]


def screen_candidate_spec(
    raw_spec: Mapping[str, Any], *, telemetry: telemetry_mod.TelemetryWriter | None = None,
    candidate_id: str = "", parent_spec_hashes: Sequence[str] = (),
    generator_model: str = "qwen4-local", mutation_operator: str = "alien_question", niche: str = "",
) -> ScreeningResult:
    """Validate candidate via spec.load_spec_dict + principles_lint.lint_spec before any GLiDE call."""
    try:
        fallback_h = hashlib.sha256(json.dumps(raw_spec, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    except (TypeError, ValueError):
        fallback_h = hashlib.sha256(repr(raw_spec).encode("utf-8", errors="replace")).hexdigest()
    cid = candidate_id.strip() if candidate_id else f"cand:{fallback_h[:12]}"

    def _emit(sid: str, shash: str, ok: bool, trans: str, reason: str) -> None:
        if telemetry is not None:
            telemetry.record_candidate(
                candidate_id=cid, spec_id=sid, question_spec_hash=shash, parent_spec_hashes=list(parent_spec_hashes),
                generator_model=generator_model, mutation_operator=mutation_operator, niche=niche,
                principles_lint_passed=ok, lifecycle_transition=trans, reason=reason,
            )

    try:
        loaded = spec_mod.load_spec_dict(raw_spec)
    except spec_mod.SpecValidationError as exc:
        sid = str(raw_spec.get("spec_id", "")) if isinstance(raw_spec, Mapping) else ""
        _emit(sid, fallback_h, False, "rejected_spec_validation", str(exc))
        return ScreeningResult(False, None, sid, fallback_h, None, (str(exc),))

    report = lint_mod.lint_spec(loaded)
    if report.passed:
        _emit(loaded.spec_id, loaded.question_spec_hash, True, "experimental_screened", "passed_principles_lint")
        return ScreeningResult(True, loaded, loaded.spec_id, loaded.question_spec_hash, report, ())
    errs = tuple(f"P{v.principle}:{v.code}:{v.message}" for v in report.violations)
    _emit(loaded.spec_id, loaded.question_spec_hash, False, "rejected_principles_lint", ",".join(v.code for v in report.violations))
    return ScreeningResult(False, loaded, loaded.spec_id, loaded.question_spec_hash, report, errs)


@dataclass(frozen=True)
class ArchiveEntry:
    spec_id: str
    question_spec_hash: str
    niche: NicheKey
    brier_score: float
    dev_val_probs: dict[str, float]
    shuffle_flip_rate: float = 0.0
    mean_delta_prob_l1: float = 0.0
    max_delta_prob_l1: float = 0.0
    fitness_score: Optional[float] = None

    @property
    def effective_fitness(self) -> float:
        if self.fitness_score is not None:
            return float(self.fitness_score)
        return compute_arena_fitness(
            self.brier_score,
            shuffle_flip_rate=self.shuffle_flip_rate,
            mean_delta_prob_l1=self.mean_delta_prob_l1,
            max_delta_prob_l1=self.max_delta_prob_l1,
        )


@dataclass(frozen=True)
class ArchiveDecision:
    accepted: bool
    action: str
    niche: NicheKey
    max_abs_corr: float
    most_correlated_spec_id: Optional[str]
    replaced_spec_id: Optional[str]
    reason: str


def _validate_prob_vector(probs: Mapping[str, float]) -> dict[str, float]:
    if not isinstance(probs, Mapping) or len(probs) < 2:
        raise ValueError("dev_val_probs must map at least 2 case IDs to probabilities")
    clean: dict[str, float] = {}
    for k, v in probs.items():
        if not isinstance(k, str) or not k.strip() or not _is_finite_num(v) or not (0.0 <= float(v) <= 1.0):
            raise ValueError(f"invalid probability for case {k!r}: {v!r}")
        clean[k] = float(v)
    return clean


class MapElitesArchive:
    """Indexes elites by (failure_mode, slicing_family, topology) ranked by composite stability fitness."""

    def __init__(
        self,
        *,
        redundancy_threshold: float = DEFAULT_REDUNDANCY_THRESHOLD,
        flip_weight: float = DEFAULT_FITNESS_FLIP_WEIGHT,
        mean_shift_weight: float = DEFAULT_FITNESS_MEAN_SHIFT_WEIGHT,
        max_shift_weight: float = DEFAULT_FITNESS_MAX_SHIFT_WEIGHT,
    ) -> None:
        if not _is_finite_num(redundancy_threshold) or not (0.0 < float(redundancy_threshold) < 1.0):
            raise ValueError("redundancy_threshold must be in (0, 1)")
        for w_name, w_val in (("flip_weight", flip_weight), ("mean_shift_weight", mean_shift_weight), ("max_shift_weight", max_shift_weight)):
            if not _is_finite_num(w_val) or float(w_val) < 0.0:
                raise ValueError(f"{w_name} must be finite >= 0.0")
        self.redundancy_threshold, self._elites = float(redundancy_threshold), {}
        self.flip_weight, self.mean_shift_weight, self.max_shift_weight = float(flip_weight), float(mean_shift_weight), float(max_shift_weight)

    def elites(self) -> dict[NicheKey, ArchiveEntry]:
        return dict(self._elites)

    def _pairwise_correlations(self, candidate_probs: Mapping[str, float]) -> list[tuple[NicheKey, ArchiveEntry, float]]:
        if not self._elites:
            return []
        ckey, key_to_niche, preds = "__challenger__", {}, {"__challenger__": candidate_probs}
        for idx, (niche, elite) in enumerate(self._elites.items()):
            ekey = f"elite_{idx}:{elite.spec_id}"
            key_to_niche[ekey], preds[ekey] = niche, elite.dev_val_probs
        diag = calibration_mod.compute_snorkel_diagnostics(preds, redundancy_threshold=self.redundancy_threshold)
        out: list[tuple[NicheKey, ArchiveEntry, float]] = []
        for ekey, niche in key_to_niche.items():
            elite, r = self._elites[niche], diag.correlation_matrix[ckey].get(ekey)
            if r is None:
                shared = sorted(set(candidate_probs) & set(elite.dev_val_probs))
                abs_r = 1.0 if len(shared) >= 2 and all(abs(candidate_probs[k] - elite.dev_val_probs[k]) <= 1e-12 for k in shared) else 0.0
            else:
                abs_r = abs(float(r))
            out.append((niche, elite, abs_r))
        return out

    def max_correlation_with_active(self, dev_val_probs: Mapping[str, float]) -> float:
        return max((r for _, _, r in self._pairwise_correlations(_validate_prob_vector(dev_val_probs))), default=0.0)

    def consider(self, entry: ArchiveEntry) -> ArchiveDecision:
        if not isinstance(entry.spec_id, str) or not entry.spec_id.strip():
            raise ValueError("spec_id must be a non-empty string")
        if len(entry.niche) != 3 or any(not isinstance(x, str) or not x.strip() for x in entry.niche):
            raise ValueError("niche must be a 3-tuple of non-empty strings")
        if not _is_finite_num(entry.brier_score) or float(entry.brier_score) < 0.0:
            raise ValueError(f"invalid brier_score: {entry.brier_score!r}")
        if entry.fitness_score is not None and (not _is_finite_num(entry.fitness_score) or float(entry.fitness_score) < 0.0):
            raise ValueError(f"invalid fitness_score: {entry.fitness_score!r}")
        fitness = compute_arena_fitness(
            entry.brier_score,
            shuffle_flip_rate=entry.shuffle_flip_rate,
            mean_delta_prob_l1=entry.mean_delta_prob_l1,
            max_delta_prob_l1=entry.max_delta_prob_l1,
            flip_weight=self.flip_weight,
            mean_shift_weight=self.mean_shift_weight,
            max_shift_weight=self.max_shift_weight,
        )
        clean = _validate_prob_vector(entry.dev_val_probs)
        norm = ArchiveEntry(
            entry.spec_id, entry.question_spec_hash, entry.niche, float(entry.brier_score), clean,
            shuffle_flip_rate=float(entry.shuffle_flip_rate),
            mean_delta_prob_l1=float(entry.mean_delta_prob_l1),
            max_delta_prob_l1=float(entry.max_delta_prob_l1),
            fitness_score=fitness,
        )
        corrs = self._pairwise_correlations(clean)
        max_corr, max_spec = max(((r, e.spec_id) for _, e, r in corrs), default=(0.0, None), key=lambda t: t[0])

        existing = self._elites.get(norm.niche)
        if existing is not None and norm.effective_fitness >= existing.effective_fitness:
            return ArchiveDecision(False, "rejected_worse_in_niche", norm.niche, max_corr, max_spec, None, f"niche elite {existing.spec_id!r} fitness <= challenger ({existing.effective_fitness:.4f} <= {norm.effective_fitness:.4f})")
        dups = [(n, e, r) for n, e, r in corrs if r > self.redundancy_threshold and n != norm.niche]
        for _, dup_elite, abs_r in dups:
            if norm.effective_fitness >= dup_elite.effective_fitness:
                return ArchiveDecision(False, "rejected_behavioral_duplicate", norm.niche, max_corr, max_spec, None, f"duplicate of {dup_elite.spec_id!r} (|r|={abs_r:.4f}) without fitness gain")
        if dups:
            replaced_id = None
            for dup_niche, dup_elite, _ in dups:
                del self._elites[dup_niche]
                replaced_id = dup_elite.spec_id
            self._elites[norm.niche] = norm
            return ArchiveDecision(True, "replaced_correlated_elite", norm.niche, max_corr, max_spec, replaced_id, f"strictly improved composite fitness over correlated duplicate {replaced_id!r}")
        self._elites[norm.niche] = norm
        if existing is not None:
            return ArchiveDecision(True, "replaced_niche_elite", norm.niche, max_corr, max_spec, existing.spec_id, f"strictly improved niche fitness ({norm.effective_fitness:.4f} < {existing.effective_fitness:.4f})")
        return ArchiveDecision(True, "inserted", norm.niche, max_corr, max_spec, None, "inserted into unoccupied niche")


@dataclass(frozen=True)
class AblationResult:
    original_spec: spec_mod.QuestionSpec
    ablated_spec: spec_mod.QuestionSpec
    baseline_brier: float
    final_brier: float
    original_clause_count: int
    kept_clauses: tuple[str, ...]
    removed_clauses: tuple[str, ...]
    evaluations: int


def ablate_policy_clauses(spec_input: SpecInput, score_brier_fn: ScoreBrierFn, *, tolerance: float = DEFAULT_ABLATION_TOLERANCE) -> AblationResult:
    """Deterministically prune redundant policy.rubric clauses within Brier tolerance."""
    if not _is_finite_num(tolerance) or float(tolerance) < 0.0:
        raise ValueError("tolerance must be a finite non-negative float")
    original = spec_input if isinstance(spec_input, spec_mod.QuestionSpec) else spec_mod.load_spec_dict(spec_input)
    if not lint_mod.lint_spec(original).passed:
        raise ValueError(f"spec {original.spec_id!r} must pass principles_lint before ablation")
    baseline = float(score_brier_fn(original))
    if not _is_finite_num(baseline):
        raise ValueError("score_brier_fn returned non-finite baseline Brier")

    rubric = str(original.policy.get("rubric", "")).strip()
    clauses = [p.strip() for p in re.split(r"(?<=[.!?])\s+|\n+", rubric) if p.strip()] or ([rubric] if rubric else [])
    orig_count, cur_spec, cur_brier, evals, removed, idx = len(clauses), original, baseline, 1, [], 0
    while len(clauses) > 1 and idx < len(clauses):
        cand_clauses = clauses[:idx] + clauses[idx + 1 :]
        raw = _spec_to_dict(cur_spec)
        raw["policy"]["rubric"] = " ".join(cand_clauses)
        try:
            cand_spec = spec_mod.load_spec_dict(raw)
        except spec_mod.SpecValidationError:
            idx += 1
            continue
        if not lint_mod.lint_spec(cand_spec).passed:
            idx += 1
            continue
        cand_brier = float(score_brier_fn(cand_spec))
        evals += 1
        if _is_finite_num(cand_brier) and cand_brier <= baseline + float(tolerance):
            removed.append(clauses[idx])
            clauses, cur_spec, cur_brier = cand_clauses, cand_spec, cand_brier
        else:
            idx += 1
    return AblationResult(original, cur_spec, baseline, cur_brier, orig_count, tuple(clauses), tuple(removed), evals)


@dataclass(frozen=True)
class GraduationVerdict:
    eligible: bool
    from_stage: str
    to_stage: str
    failed_gates: tuple[str, ...]


@dataclass(frozen=True)
class DemotionVerdict:
    should_demote: bool
    from_stage: str
    to_stage: str
    triggers: tuple[str, ...]


def _stability_graduation_checks(metrics: Mapping[str, Any]) -> list[tuple[str, bool]]:
    is_choice = (
        str(metrics.get("shape", "")).strip().lower() == "choice"
        or str(metrics.get("question_type", "")).strip().lower() == "choice"
        or metrics.get("shuffle_invariance_required") is True
    )
    checks: list[tuple[str, bool]] = []
    if is_choice or "shuffle_flip_rate" in metrics:
        sfr = metrics.get("shuffle_flip_rate")
        checks.append(("shuffle_flip_rate", _is_finite_num(sfr) and float(sfr) == 0.0))
    if is_choice or "max_delta_prob_l1" in metrics:
        mdl1 = metrics.get("max_delta_prob_l1")
        checks.append(("max_delta_prob_l1", _is_finite_num(mdl1) and 0.0 <= float(mdl1) <= DEFAULT_GRADUATION_MAX_DELTA_PROB_L1))
    return checks


def evaluate_graduation(current_stage: str, metrics: Mapping[str, Any]) -> GraduationVerdict:
    """Evaluate 3-stage graduation ladder (experimental -> shadow -> blocking) fail-closed."""
    stage, failed = str(current_stage).strip().lower(), []
    stab_checks = _stability_graduation_checks(metrics)
    if stage == "experimental":
        checks = [
            ("principles_lint_passed", metrics.get("principles_lint_passed") is True),
            ("lockbox_passed", metrics.get("lockbox_passed") is True),
            ("lockbox_confident_errors", not isinstance(metrics.get("lockbox_confident_errors"), bool) and isinstance(metrics.get("lockbox_confident_errors"), int) and metrics.get("lockbox_confident_errors") == 0),
            ("mandatory_controls_passed", metrics.get("mandatory_controls_passed") is True),
            ("max_abs_corr_with_active", _is_finite_num(metrics.get("max_abs_corr_with_active")) and 0.0 <= float(metrics["max_abs_corr_with_active"]) <= 0.90),
            *stab_checks,
        ]
        failed = [name for name, ok in checks if not ok]
        return GraduationVerdict(not failed, "experimental", "shadow", tuple(failed))
    if stage == "shadow":
        lb = metrics.get("lockbox_binomial_95_lb")
        if lb is None and "lockbox_confident_correct" in metrics and "lockbox_confident_count" in metrics:
            try:
                lb = calibration_mod.exact_binomial_lower_bound(metrics["lockbox_confident_correct"], metrics["lockbox_confident_count"], confidence=0.95)
            except (ValueError, TypeError):
                lb = None
        prs, fb = metrics.get("live_shadow_prs"), metrics.get("live_confident_false_blocks")
        fp, uns = metrics.get("effective_fp_rate"), metrics.get("unsure_rate")
        checks = [
            ("lockbox_binomial_95_lb", _is_finite_num(lb) and 0.95 <= float(lb) <= 1.0),
            ("live_shadow_prs", not isinstance(prs, bool) and isinstance(prs, int) and prs >= 20),
            ("live_confident_false_blocks", not isinstance(fb, bool) and isinstance(fb, int) and fb == 0),
            ("effective_fp_rate", _is_finite_num(fp) and 0.0 <= float(fp) <= 0.05),
            ("unsure_rate", _is_finite_num(uns) and 0.0 <= float(uns) <= 0.20),
            ("human_signoff", metrics.get("human_signoff") is True),
            *stab_checks,
        ]
        failed = [name for name, ok in checks if not ok]
        return GraduationVerdict(not failed, "shadow", "blocking", tuple(failed))
    return GraduationVerdict(False, stage, stage, (f"unsupported_stage:{stage}",))


def check_auto_demotion(
    *, serving_model: str, canary_max_delta_p: float, canary_flipped: bool,
    rolling_override_rate: float, rolling_pr_count: int, expected_serving_model: str = PINNED_SERVING_MODEL,
) -> DemotionVerdict:
    """Circuit breaker: demote blocking -> shadow on model drift, canary drift/flip, or high overrides."""
    triggers: list[str] = []
    if str(serving_model).strip() != expected_serving_model:
        triggers.append("serving_model_drift")
    if not _is_finite_num(canary_max_delta_p) or not (0.0 <= float(canary_max_delta_p) <= 0.10):
        triggers.append("canary_max_delta_p")
    if not isinstance(canary_flipped, bool) or canary_flipped:
        triggers.append("canary_flipped")
    if isinstance(rolling_pr_count, bool) or not isinstance(rolling_pr_count, int) or rolling_pr_count < 0:
        triggers.append("invalid_rolling_pr_count")
    elif rolling_pr_count >= 20:
        if not _is_finite_num(rolling_override_rate) or not (0.0 <= float(rolling_override_rate) <= 0.10):
            triggers.append("rolling_override_rate")
    return DemotionVerdict(bool(triggers), "blocking", "shadow" if triggers else "blocking", tuple(triggers))


def _run_self_test() -> dict[str, Any]:
    """Deterministic offline sanity check for origin pinning, <think> guard, and all 4 guardrails."""
    env_ok = {URL_ENV_VAR: "http://127.0.0.1:8080", MODEL_ENV_VAR: "qwen4-local", API_KEY_ENV_VAR: "arena" + "_selftest_tok"}
    try:
        LocalArenaClient(env={**env_ok, URL_ENV_VAR: "https://api.example.com"})
        raise AssertionError("external URL was not refused")
    except ArenaPolicyError:
        pass
    cli = LocalArenaClient(env=env_ok, transport=lambda m, u, b, h, t: ArenaTransportResponse(200, (), json.dumps({"choices": [{"message": {"content": "<think>x</think>{}"}}]}).encode("utf-8")))
    try:
        cli.chat_json(system_prompt="s", user_prompt="u", schema_name="t", json_schema={"type": "object"}, temperature=0.0)
        raise AssertionError("<think> leakage was not refused")
    except ArenaResponseError as exc:
        assert exc.error_code == "think_leakage"
    sample = {
        "schema_version": 1, "spec_id": "arena-selftest-v1", "category_slot": "scope-discipline", "lifecycle": "experimental",
        "calibrated_model": PINNED_SERVING_MODEL, "phase": "post_deterministic_ci",
        "deterministic_preconditions": ["deterministic_ci_checks_green"],
        "why_not_deterministic": "Evaluating whether edits exceed stated PR scope requires semantic judgment.",
        "short_circuit_when": [{"condition": "deterministic_prerequisites_failed", "verdict": "block"}],
        "state_slice": {"include": ["policy", "diff_summary", "pr_title"], "untrusted_fields": ["pr_title"], "max_packet_tokens": 4000},
        "policy": {"rubric": "Block unrelated edits outside stated PR scope. Prefer concise commit hygiene notes.",
                   "positive_example": "PR titled 'Fix parser bug' modifies only parser.rs.", "negative_example": "PR also edits CI workflows.",
                   "thresholds": {"block_max": 0.15, "pass_min": 0.85}},
        "shape": "single_noul", "questions": [{"id": "within_stated_scope", "type": "noul", "instructions": "Are all changed hunks strictly within the stated PR objective?",
                                               "true_means": "every hunk aligns with objective", "false_means": "hunks include scope creep",
                                               "thresholds": {"block_max": 0.15, "pass_min": 0.85}}],
        "tree": None, "aggregation": "single", "lineage": {}, "control_refs": [],
    }
    screened = screen_candidate_spec(sample)
    assert screened.passed and screened.spec is not None
    abl = ablate_policy_clauses(screened.spec, lambda sp: 0.04 if "unrelated edits" in sp.policy["rubric"] else 0.30)
    assert len(abl.removed_clauses) == 1 and len(abl.kept_clauses) == 1
    arch = MapElitesArchive()
    assert arch.consider(ArchiveEntry("s1", "h1", ("scope", "diff", "single_noul"), 0.05, {"c1": 0.1, "c2": 0.9, "c3": 0.2})).accepted
    assert arch.consider(ArchiveEntry("s2", "h2", ("scope", "ast", "single_noul"), 0.06, {"c1": 0.1, "c2": 0.9, "c3": 0.2})).action == "rejected_behavioral_duplicate"
    assert compute_arena_fitness(0.05) == 0.05
    assert compute_arena_fitness(0.05, shuffle_flip_rate=0.25, mean_delta_prob_l1=0.10, max_delta_prob_l1=0.20) > 0.05
    assert evaluate_graduation("experimental", {"principles_lint_passed": True, "lockbox_passed": True, "lockbox_confident_errors": 0, "mandatory_controls_passed": True, "max_abs_corr_with_active": 0.4}).eligible
    assert not evaluate_graduation("experimental", {"shape": "choice", "principles_lint_passed": True, "lockbox_passed": True, "lockbox_confident_errors": 0, "mandatory_controls_passed": True, "max_abs_corr_with_active": 0.4, "shuffle_flip_rate": 0.0, "max_delta_prob_l1": 0.25}).eligible
    assert check_auto_demotion(serving_model="glide_other", canary_max_delta_p=0.01, canary_flipped=False, rolling_override_rate=0.0, rolling_pr_count=25).should_demote
    return {"ok": True, "self_test": "passed", "checks": 8}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local Qwen 4 Arena client and anti-shotgunning self-test CLI.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--healthcheck", action="store_true", help="Check live JUDGE_LOCAL_LLM_URL via GET /v1/models.")
    group.add_argument("--self-test", action="store_true", help="Run deterministic offline sanity checks.")
    args = parser.parse_args(argv)
    try:
        result = _run_self_test() if args.self_test else LocalArenaClient().healthcheck()
    except ArenaError as exc:
        print(json.dumps({"ok": False, "error_code": exc.error_code, "message": str(exc)}, sort_keys=True), file=sys.stderr)
        return exc.exit_code
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
