"""Declarative Question Spec loader and canonical SHA-256 hasher for decision-model checks."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

SCHEMA_VERSION, SPEC_EXIT_CODE = 1, 2
VALID_LIFECYCLES = frozenset({"experimental", "shadow", "blocking", "retired"})
VALID_SHAPES = frozenset({"single_noul", "parallel_noul", "per_item_noul", "choice", "score", "two_level_tree"})
VALID_AGGREGATIONS = frozenset({"single", "strict_and", "tree_route"})
VALID_QUESTION_TYPES = frozenset({"noul", "choice", "score"})
VOLATILE_HASH_FIELDS = frozenset({"question_spec_hash", "lifecycle", "lineage", "notes", "created_at", "updated_at"})
ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "schema_version", "spec_id", "question_spec_hash", "category_slot", "lifecycle", "calibrated_model", "phase",
    "deterministic_preconditions", "why_not_deterministic", "short_circuit_when", "state_slice", "policy",
    "shape", "questions", "tree", "aggregation", "lineage", "control_refs", "notes", "created_at", "updated_at",
})
SpecSource = Union[Mapping[str, Any], str, Path]


class SpecValidationError(ValueError):
    """Fail-closed validation error (exit 2) for malformed or unsafe QuestionSpec inputs."""
    exit_code: int = SPEC_EXIT_CODE


@dataclass(frozen=True)
class QuestionSpec:
    schema_version: int
    spec_id: str
    question_spec_hash: str
    category_slot: str
    lifecycle: str
    calibrated_model: str
    phase: str
    deterministic_preconditions: tuple[str, ...]
    why_not_deterministic: str
    short_circuit_when: tuple[Any, ...]
    state_slice: dict[str, Any]
    policy: dict[str, Any]
    shape: str
    questions: tuple[dict[str, Any], ...]
    tree: dict[str, Any] | None
    aggregation: str
    lineage: dict[str, Any]
    control_refs: tuple[str, ...]


def _req_str(raw: Mapping[str, Any], key: str, *, allow_empty: bool = False, default: str | None = None) -> str:
    val = raw.get(key, default)
    if not isinstance(val, str) or (not allow_empty and not val.strip()):
        raise SpecValidationError(f"{key} must be a {'string' if allow_empty else 'non-empty string'}")
    return val


def _str_tuple(raw: Mapping[str, Any], key: str) -> tuple[str, ...]:
    val = raw.get(key, ())
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)) or any(not isinstance(x, str) for x in val):
        raise SpecValidationError(f"{key} must be a list of strings")
    return tuple(val)


def _norm_q(item: Any, fallback_id: str | None = None) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise SpecValidationError("each question must be an object")
    q = copy.deepcopy(dict(item))
    qid = q.get("id", fallback_id)
    if not isinstance(qid, str) or not qid.strip():
        raise SpecValidationError("question id must be a non-empty string")
    qtype = q.get("type")
    if qtype not in VALID_QUESTION_TYPES:
        raise SpecValidationError(f"question {qid!r} has invalid type {qtype!r}")
    if qtype == "choice":
        opts = q.get("options")
        valid_opts = isinstance(opts, Mapping) or (isinstance(opts, Sequence) and not isinstance(opts, (str, bytes)))
        if not valid_opts or len(opts) < 2:
            raise SpecValidationError(f"choice question {qid!r} requires at least 2 options")
    q["id"] = qid.strip()
    return q


def _norm_questions(raw_qs: Any) -> tuple[dict[str, Any], ...]:
    if isinstance(raw_qs, Mapping):
        qs = tuple(_norm_q(v, fallback_id=str(k)) for k, v in sorted(raw_qs.items(), key=lambda kv: str(kv[0])))
    elif isinstance(raw_qs, Sequence) and not isinstance(raw_qs, (str, bytes)):
        qs = tuple(_norm_q(v) for v in raw_qs)
    else:
        raise SpecValidationError("questions must be a list or mapping of question objects")
    if len({q["id"] for q in qs}) != len(qs):
        raise SpecValidationError("duplicate question id in questions")
    return qs


def _validate_shape(shape: str, agg: str, qs: tuple[dict[str, Any], ...], tree: dict[str, Any] | None) -> None:
    if shape == "two_level_tree":
        nodes = tree.get("nodes") if isinstance(tree, dict) else None
        root = tree.get("root") if isinstance(tree, dict) else None
        if agg != "tree_route" or not isinstance(root, str) or not root.strip() or not isinstance(nodes, Mapping) or root not in nodes:
            raise SpecValidationError("two_level_tree requires aggregation='tree_route' and tree with root in nodes")
        for nid, node in nodes.items():
            if not isinstance(nid, str) or not isinstance(node, Mapping):
                raise SpecValidationError("tree.nodes entries must map string ids to objects")
            if "question" not in node:
                raise SpecValidationError(f"tree node {nid!r} must contain a question object")
            node["question"] = _norm_q(node["question"], fallback_id=nid)
            branches = node.get("branches")
            if not isinstance(branches, Mapping) or not branches:
                raise SpecValidationError(f"tree node {nid!r} must contain a non-empty branches mapping")
        return
    if not qs:
        raise SpecValidationError(f"shape {shape!r} requires at least one question")
    qtypes = [q["type"] for q in qs]
    rules = {
        "single_noul": len(qs) == 1 and qtypes == ["noul"] and agg == "single",
        "parallel_noul": len(qs) >= 2 and all(t == "noul" for t in qtypes) and agg == "strict_and",
        "per_item_noul": all(t == "noul" for t in qtypes) and agg in ("single", "strict_and"),
        "choice": all(t == "choice" for t in qtypes) and agg in ("single", "strict_and"),
        "score": all(t == "score" for t in qtypes) and agg in ("single", "strict_and"),
    }
    if not rules[shape]:
        raise SpecValidationError(f"invalid questions/aggregation for shape {shape!r}")


def compute_question_spec_hash(canonical_payload: Mapping[str, Any]) -> str:
    """Return canonical SHA-256 hex digest excluding volatile metadata fields."""
    filtered = {k: v for k, v in canonical_payload.items() if k not in VOLATILE_HASH_FIELDS}
    try:
        encoded = json.dumps(filtered, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SpecValidationError(f"spec is not valid canonical JSON: {exc}") from exc
    return hashlib.sha256(encoded).hexdigest()


def load_spec_dict(raw: Mapping[str, Any]) -> QuestionSpec:
    """Validate a raw dict and return a frozen QuestionSpec with canonical SHA-256 hash."""
    if not isinstance(raw, Mapping):
        raise SpecValidationError("spec root must be a JSON object")
    unknown = sorted(k for k in raw if k not in ALLOWED_TOP_LEVEL_KEYS)
    if unknown:
        raise SpecValidationError(f"unknown top-level spec keys: {', '.join(unknown)}")
    sv = raw.get("schema_version")
    if isinstance(sv, bool) or sv != SCHEMA_VERSION:
        raise SpecValidationError(f"schema_version must be integer {SCHEMA_VERSION}")

    spec_id, category_slot = _req_str(raw, "spec_id").strip(), _req_str(raw, "category_slot").strip()
    lifecycle = _req_str(raw, "lifecycle").strip()
    if lifecycle not in VALID_LIFECYCLES:
        raise SpecValidationError(f"lifecycle must be one of {sorted(VALID_LIFECYCLES)}")
    calibrated_model = _req_str(raw, "calibrated_model", allow_empty=True, default="")
    phase = _req_str(raw, "phase", allow_empty=True, default="")
    preconditions = _str_tuple(raw, "deterministic_preconditions")
    why_not = _req_str(raw, "why_not_deterministic", allow_empty=True, default="")

    raw_sc = raw.get("short_circuit_when", ())
    if isinstance(raw_sc, Mapping):
        short_circuit: tuple[Any, ...] = (copy.deepcopy(dict(raw_sc)),)
    elif isinstance(raw_sc, Sequence) and not isinstance(raw_sc, (str, bytes)):
        short_circuit = tuple(copy.deepcopy(x) for x in raw_sc)
    else:
        raise SpecValidationError("short_circuit_when must be a list or object")

    if not isinstance(raw.get("state_slice"), Mapping) or not isinstance(raw.get("policy"), Mapping):
        raise SpecValidationError("state_slice and policy must be objects")
    state_slice, policy = copy.deepcopy(dict(raw["state_slice"])), copy.deepcopy(dict(raw["policy"]))

    shape, agg = _req_str(raw, "shape").strip(), _req_str(raw, "aggregation").strip()
    if shape not in VALID_SHAPES or agg not in VALID_AGGREGATIONS:
        raise SpecValidationError(f"invalid shape={shape!r} or aggregation={agg!r}")
    questions = _norm_questions(raw.get("questions", () if shape == "two_level_tree" else None))
    raw_tree = raw.get("tree")
    if raw_tree is not None and not isinstance(raw_tree, Mapping):
        raise SpecValidationError("tree must be an object or null")
    tree = copy.deepcopy(dict(raw_tree)) if isinstance(raw_tree, Mapping) else None
    _validate_shape(shape, agg, questions, tree)

    raw_lineage = raw.get("lineage", {})
    if not isinstance(raw_lineage, Mapping):
        raise SpecValidationError("lineage must be an object")
    lineage, control_refs = copy.deepcopy(dict(raw_lineage)), _str_tuple(raw, "control_refs")
    if raw.get("question_spec_hash") is not None and not isinstance(raw["question_spec_hash"], str):
        raise SpecValidationError("question_spec_hash must be a string when present")

    spec_hash = compute_question_spec_hash({
        "schema_version": SCHEMA_VERSION, "spec_id": spec_id, "category_slot": category_slot,
        "calibrated_model": calibrated_model, "phase": phase, "deterministic_preconditions": list(preconditions),
        "why_not_deterministic": why_not, "short_circuit_when": list(short_circuit), "state_slice": state_slice,
        "policy": policy, "shape": shape, "questions": list(questions), "tree": tree,
        "aggregation": agg, "control_refs": list(control_refs),
    })
    return QuestionSpec(
        SCHEMA_VERSION, spec_id, spec_hash, category_slot, lifecycle, calibrated_model, phase, preconditions,
        why_not, short_circuit, state_slice, policy, shape, questions, tree, agg, lineage, control_refs,
    )


def load_spec_file(path: Union[str, Path]) -> QuestionSpec:
    """Load a QuestionSpec JSON file fail-closed, refusing symlinks and non-regular files."""
    p = Path(path)
    try:
        st = os.lstat(p)
    except OSError as exc:
        raise SpecValidationError(f"spec file unreadable: {p}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SpecValidationError(f"spec path must be a regular non-symlink file: {p}")
    fd = -1
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SpecValidationError(f"spec path is not a regular file: {p}")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            raw = json.load(handle)
    except SpecValidationError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpecValidationError(f"invalid spec JSON in {p}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    return load_spec_dict(raw)


def load_spec(source: SpecSource) -> QuestionSpec:
    """Load a QuestionSpec from a mapping or JSON file path."""
    return load_spec_dict(source) if isinstance(source, Mapping) else load_spec_file(source)
