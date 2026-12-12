#!/usr/bin/env python3
"""Cross-family 5-stage stateless Arena loop CLI, 3-tier firewall, and dead_ends ledger (#98)."""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple, Sequence, Union

try:
    from . import arena as arena_mod, arena_backends as backends_mod, arena_scorer as scorer_mod, calibration as calibration_mod, client as client_mod, mutant_triage as triage_mod, packet as packet_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import arena as arena_mod, arena_backends as backends_mod, arena_scorer as scorer_mod, calibration as calibration_mod, client as client_mod, mutant_triage as triage_mod, packet as packet_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod  # type: ignore[no-redef]

VALID_ROLES = frozenset({"generate", "critique", "sparring", "crossbreed"})
LOCAL_PACKET_EXTENSIONS = frozenset({".json", ".xml", ".txt"})
FORBIDDEN_LEDGER_KEYS = frozenset({"raw_diff", "diff_text", "api_key", "fastino_api_key", "secret", "prompt_text", "patch"})
TUNING_BRIER_REJECT_THRESHOLD, DEFAULT_MAX_INGEST_BYTES = 0.50, 16_000
DEFAULT_MAX_TUNING_FLIP_RATE = 0.0
DEFAULT_MAX_TUNING_L1_SHIFT = arena_mod.DEFAULT_GRADUATION_MAX_DELTA_PROB_L1
VALID_OFFLINE_SHUFFLE_MODES = frozenset({"auto", "reversed", "cyclic"})
_DEFAULT_MUTANT_VERDICT_MAP: Mapping[str, str] = {
    "real_test_gap": "block",
    "equivalent_mutant": "pass",
    "unreachable_code": "pass",
    "uncertain": "unsure",
}
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SPARRING_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SPARRING_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_VALID_SPARRING_BANDS = frozenset({"pass", "block", "unsure"})
PathLike = Union[str, Path]

_GlideBudgetStop = scorer_mod._GlideBudgetStop
SpecEvalResult = scorer_mod.SpecEvalResult


class IngestedContext(NamedTuple):
    source: str
    data_tier: str
    summary: str
    byte_length: int

GlideScorerFn = Callable[[spec_mod.QuestionSpec, Sequence[calibration_mod.ControlCase]], SpecEvalResult]

class BackendBinding(NamedTuple):
    backend_id: str
    family: str
    is_local: bool
    backend: arena_mod.ArenaBackend
    runner: arena_mod.ArenaRoleRunner

class _CandidateState(NamedTuple):
    spec: spec_mod.QuestionSpec
    binding: BackendBinding
    parent_spec_hashes: tuple[str, ...]
    mutation_operator: str
    niche: tuple[str, str, str]
    eval_result: SpecEvalResult


class BudgetTracker:
    """Thread-safe hard budget caps for rounds, external frontier calls, and GLiDE calls."""

    def __init__(self, *, max_rounds: int = 1, max_frontier_calls: int = 8, max_glide_calls: int = 32) -> None:
        if any(isinstance(v, bool) or not isinstance(v, int) for v in (max_rounds, max_frontier_calls, max_glide_calls)) or max_rounds < 1 or max_frontier_calls < 0 or max_glide_calls < 0:
            raise arena_mod.ArenaPolicyError("invalid budget bounds", error_code="invalid_budget")
        self.max_rounds, self.max_frontier_calls, self.max_glide_calls = max_rounds, max_frontier_calls, max_glide_calls
        self.rounds_completed = self.frontier_calls_used = self.glide_calls_used = self.local_calls_used = 0
        self.frontier_budget_exhausted = self.glide_budget_exhausted = False
        self._lock = threading.Lock()

    def _consume(self, attr: str, cap: int, flag: str, n: int) -> bool:
        with self._lock:
            used = getattr(self, attr)
            if used + n > cap:
                setattr(self, flag, True)
                return False
            setattr(self, attr, used + n)
            return True

    def try_consume_frontier_call(self, count: int = 1) -> bool: return self._consume("frontier_calls_used", self.max_frontier_calls, "frontier_budget_exhausted", count)
    def try_consume_glide_call(self, count: int = 1) -> bool: return self._consume("glide_calls_used", self.max_glide_calls, "glide_budget_exhausted", count)
    def record_local_call(self, count: int = 1) -> None:
        with self._lock: self.local_calls_used += count
    def snapshot(self) -> dict[str, Any]:
        with self._lock: return {k: getattr(self, k) for k in ("max_rounds", "rounds_completed", "max_frontier_calls", "frontier_calls_used", "frontier_budget_exhausted", "max_glide_calls", "glide_calls_used", "glide_budget_exhausted", "local_calls_used")}


_SINGLE_VENDOR_FAMILIES: Mapping[str, str] = {
    "cli:claude": "anthropic",
    "api:anthropic": "anthropic",
    "cli:codex": "openai",
    "api:openai": "openai",
    "api:gemini": "gemini",
}
_AGY_MODEL_FAMILY_TOKENS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("anthropic", ("claude", "opus", "sonnet", "haiku"), ()),
    ("gemini", ("gemini", "gemma"), ()),
    ("openai", ("gpt", "codex"), ("o1", "o3", "o4")),
    ("qwen", ("qwen",), ()),
    ("deepseek", ("deepseek",), ()),
    ("llama", ("llama",), ()),
    ("mistral", ("mistral", "mixtral", "codestral"), ()),
    ("xai", ("grok",), ()),
)
_AGY_PROVIDER_FALLBACK_TOKENS: Mapping[str, str] = {
    "anthropic": "anthropic",
    "google": "gemini",
    "openai": "openai",
    "xai": "xai",
}


def is_local_backend(backend: arena_mod.ArenaBackend) -> bool:
    return backend.provider_kind == "local_openai" and arena_mod.DATA_TIER_LOCAL_REAL in backend.allowed_data_tiers


def extract_model_family(backend: arena_mod.ArenaBackend) -> str:
    """Resolve canonical model family so multi-model CLI agy separates distinct model families."""
    if is_local_backend(backend):
        return "local"
    kind = str(backend.provider_kind).strip().lower()
    if kind in _SINGLE_VENDOR_FAMILIES:
        return _SINGLE_VENDOR_FAMILIES[kind]
    if kind == "cli:agy":
        model_attr = getattr(backend, "model", None)
        raw_model = model_attr if (isinstance(model_attr, str) and model_attr.strip()) else backend.model_id
        if not isinstance(raw_model, str):
            return "cli:agy"
        cleaned = raw_model.strip()
        if cleaned.lower().startswith("agy:"):
            cleaned = cleaned[4:].strip()
        cleaned = cleaned.split("@", 1)[0].strip()
        if not cleaned or cleaned.lower() == "agy":
            return "cli:agy"
        tokens = [t for t in re.split(r"[^a-z0-9]+", cleaned.lower()) if t]
        for tok in tokens:
            for family, prefix_keys, exact_keys in _AGY_MODEL_FAMILY_TOKENS:
                if tok in exact_keys or any(
                    tok == kw or (tok.startswith(kw) and len(tok) > len(kw) and tok[len(kw)].isdigit())
                    for kw in prefix_keys
                ):
                    return family
        for tok in tokens:
            if tok in _AGY_PROVIDER_FALLBACK_TOKENS:
                return _AGY_PROVIDER_FALLBACK_TOKENS[tok]
        return "cli:agy"
    return backend.provider_kind


def bind_backend(backend_id: str, backend: arena_mod.ArenaBackend) -> BackendBinding:
    local = is_local_backend(backend)
    return BackendBinding(backend_id, extract_model_family(backend), local, backend, arena_mod.ArenaRoleRunner(backend))

def parse_backend_spec(spec_str: str, *, env: Mapping[str, str] | None = None, timeout_seconds: float | None = None, policy_path: Path | None = None) -> BackendBinding:
    """Parse qwen4, agy[:model], claude[:model], codex[:model], or api:<provider>:<model>."""
    raw = spec_str.strip() if isinstance(spec_str, str) else ""
    if not raw: raise arena_mod.ArenaPolicyError("backend spec must be non-empty", error_code="invalid_backend_spec")
    if raw in ("qwen4", "local", "local_openai"):
        return bind_backend(raw, arena_mod.LocalOpenAIBackend(env=env, timeout_seconds=timeout_seconds or 120.0))
    parts = raw.split(":")
    head = parts[0].lower()
    if head in backends_mod.SUPPORTED_CLIS and len(parts) in (1, 2):
        mraw = parts[1].strip() if len(parts) == 2 and parts[1].strip() else None
        model, effort = (mraw.split("@", 1) + [None])[:2] if (mraw and "@" in mraw) else (mraw, None)
        return bind_backend(raw, backends_mod.CliArenaBackend(head, model=model or None, effort=effort or None, timeout_seconds=timeout_seconds or 180.0, policy_path=policy_path))
    if head == "api" and len(parts) == 3 and parts[1].strip() and parts[2].strip():
        return bind_backend(raw, backends_mod.FrontierApiBackend(provider=parts[1].strip(), model=parts[2].strip(), timeout_seconds=timeout_seconds or 120.0))
    raise arena_mod.ArenaPolicyError(f"unsupported backend spec: {spec_str!r}", error_code="invalid_backend_spec")

def enforce_backend_context_firewall(binding: BackendBinding, context: IngestedContext) -> str:
    """Enforce strict 3-tier data firewall fail-closed (exit 3)."""
    tier = str(context.data_tier).strip().lower()
    if tier in arena_mod.FORBIDDEN_ARENA_SPLITS:
        raise arena_mod.ArenaPolicyError(f"forbidden data tier {tier!r}", error_code="forbidden_split")
    if tier == arena_mod.DATA_TIER_LOCAL_REAL and not is_local_backend(binding.backend):
        raise arena_mod.ArenaPolicyError(f"local_real context {context.source!r} refused for {binding.backend_id!r}", error_code="disallowed_data_tier")
    return arena_mod.validate_data_tier(tier, binding.backend.allowed_data_tiers)

def assert_diagnostic_cases_allowed(diagnostics: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Fail-closed guard: ONLY tuning/synthetic/sparring diagnostics may enter LLM prompts or dead_ends."""
    clean: list[dict[str, Any]] = []
    for idx, raw in enumerate(diagnostics):
        if not isinstance(raw, Mapping): raise arena_mod.ArenaPolicyError(f"diagnostic[{idx}] must be a mapping", error_code="forbidden_split")
        arena_mod.assert_no_forbidden_split_metadata(raw)
        split, tier = str(raw.get("split", "")).strip().lower(), str(raw.get("tier", "public")).strip().lower()
        tier_ok = tier == "public" or (split == "sparring" and tier == "synthetic")
        if split not in arena_mod.ALLOWED_DIAGNOSTIC_SPLITS or tier in arena_mod.FORBIDDEN_ARENA_SPLITS or not tier_ok:
            raise arena_mod.ArenaPolicyError(f"diagnostic[{idx}] disallowed split={split!r} tier={tier!r}", error_code="forbidden_split")
        clean.append(dict(raw))
    return clean


def _assert_radar_diagnostics_allowed(
    diagnostics: Sequence[Mapping[str, Any]], *, policy_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Fail-closed exit-3 guard: radar diagnostics MUST declare split in tuning/synthetic/sparring and tier=='public'."""
    if isinstance(diagnostics, (str, bytes, bytearray)) or not isinstance(diagnostics, Sequence):
        raise arena_mod.ArenaPolicyError("radar_diagnostics must be a sequence of mappings", error_code="forbidden_split")
    clean: list[dict[str, Any]] = []
    for idx, raw in enumerate(diagnostics):
        if not isinstance(raw, Mapping):
            raise arena_mod.ArenaPolicyError(f"radar_diagnostics[{idx}] must be a mapping", error_code="forbidden_split")
        arena_mod.assert_no_forbidden_split_metadata(raw)
        arena_mod._assert_public_tier_only(raw)
        _check_forbidden_ledger_keys(raw)
        split_val, tier_val = raw.get("split"), raw.get("tier")
        if not isinstance(split_val, str) or split_val.strip().lower() not in arena_mod.ALLOWED_DIAGNOSTIC_SPLITS:
            raise arena_mod.ArenaPolicyError(f"radar_diagnostics[{idx}] disallowed split={split_val!r}", error_code="forbidden_split")
        if not isinstance(tier_val, str) or tier_val.strip().lower() != "public":
            raise arena_mod.ArenaPolicyError(f"radar_diagnostics[{idx}] requires tier='public', got {tier_val!r}", error_code="forbidden_split")
        entry = dict(raw)
        raw_bytes = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        privacy_mod.scan_outbound_bytes(raw_bytes, policy_path=policy_path)
        clean.append(entry)
    return clean


def load_radar_diagnostics(path: PathLike, *, policy_path: Path | None = None) -> list[dict[str, Any]]:
    """Load and 3-tier-validate a tuning-only radar diagnostics JSON bundle fail-closed (exit 3 on firewall/symlink)."""
    p = Path(path)
    cur = Path(os.path.abspath(p)).parent
    while cur != cur.parent:
        try:
            ast = os.lstat(cur)
        except OSError as exc:
            raise ValueError(f"radar diagnostics ancestor unreadable: {cur}") from exc
        if stat.S_ISLNK(ast.st_mode) and str(cur) not in ("/var", "/tmp", "/etc"):
            raise arena_mod.ArenaPolicyError(f"radar diagnostics ancestor symlink refused: {cur}", error_code="symlink_refused")
        cur = cur.parent
    try:
        st = os.lstat(p)
    except FileNotFoundError as exc:
        raise ValueError(f"radar diagnostics file not found: {p}") from exc
    except OSError as exc:
        raise ValueError(f"radar diagnostics file unreadable: {p}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise arena_mod.ArenaPolicyError(f"radar diagnostics must be regular non-symlink file: {p}", error_code="symlink_refused")
    text = _read_regular_nofollow(p)
    try:
        data = json.loads(text, parse_constant=arena_mod._reject_non_finite_json)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"invalid radar diagnostics JSON in {p}: {exc}") from exc
    arena_mod.assert_no_forbidden_split_metadata(data)
    _check_forbidden_ledger_keys(data)
    if isinstance(data, Mapping):
        if str(data.get("artifact_kind", "")).strip().lower() == "golden_bank_nomination_pack":
            raise arena_mod.ArenaPolicyError("golden_bank_nomination_pack is refused as --radar-diagnostics", error_code="forbidden_split")
        raw_priv = data.get("private_count")
        if raw_priv is not None and (isinstance(raw_priv, bool) or not isinstance(raw_priv, int) or raw_priv > 0):
            raise arena_mod.ArenaPolicyError("private_lockbox records present in radar diagnostics input", error_code="forbidden_split")
        arena_mod._assert_public_tier_only(data)
        if "diagnostics" in data:
            raw_entries = data["diagnostics"]
        elif "tuning_sensitivity_radar" in data:
            raw_entries = data["tuning_sensitivity_radar"]
        else:
            raise ValueError(f"radar diagnostics object in {p} missing 'diagnostics' or 'tuning_sensitivity_radar'")
    elif isinstance(data, list):
        raw_entries = data
    else:
        raise ValueError(f"radar diagnostics JSON in {p} must be an object or array")
    if not isinstance(raw_entries, list):
        raise ValueError(f"radar diagnostics entries in {p} must be a JSON array")
    return _assert_radar_diagnostics_allowed(raw_entries, policy_path=policy_path)

def split_control_cases(cases: Sequence[calibration_mod.ControlCase]) -> tuple[list[calibration_mod.ControlCase], list[calibration_mod.ControlCase]]:
    return ([c for c in cases if c.split == "tuning" and c.tier == "public"], [c for c in cases if not (c.split == "tuning" and c.tier == "public")])

def _truncate_utf8(text: str, max_bytes: int) -> str:
    if max_bytes < 1: raise ValueError("max_bytes must be >= 1")
    raw = text.encode("utf-8")
    return text if len(raw) <= max_bytes else raw[:max_bytes].decode("utf-8", errors="ignore") + "\n...[truncated]"

def _read_regular_nofollow(target: str | Path, *, dir_fd: int | None = None) -> str:
    st = os.lstat(target, dir_fd=dir_fd) if dir_fd is not None else os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise arena_mod.ArenaPolicyError(f"symlink/non-regular file refused: {target}", error_code="symlink_refused")
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(target, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode): raise arena_mod.ArenaPolicyError(f"not regular: {target}", error_code="symlink_refused")
        with os.fdopen(fd, "r", encoding="utf-8") as h:
            fd = -1
            return h.read()
    except arena_mod.ArenaPolicyError: raise
    except OSError as exc: raise arena_mod.ArenaPolicyError(f"cannot read file: {target}", error_code="symlink_refused") from exc
    finally:
        if fd >= 0: os.close(fd)

def ingest_local_repo(repo_path: PathLike, *, git_ref: str = "HEAD", max_bytes: int = DEFAULT_MAX_INGEST_BYTES) -> list[IngestedContext]:
    """Strictly read-only local git show ingestion tagged DATA_TIER_LOCAL_REAL."""
    ref, p = (git_ref.strip() if isinstance(git_ref, str) else ""), Path(repo_path)
    if not ref or ref.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in ref):
        raise arena_mod.ArenaPolicyError(f"invalid git_ref {git_ref!r}", error_code="invalid_git_ref")
    try:
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode): raise arena_mod.ArenaPolicyError(f"local repo must be non-symlink dir: {p}", error_code="unsafe_local_repo")
        proc = subprocess.run(["git", "-C", str(p), "show", "--stat", "--patch", "--no-color", ref, "--"], capture_output=True, text=True, check=False, timeout=15, shell=False)
    except arena_mod.ArenaPolicyError: raise
    except (OSError, subprocess.SubprocessError) as exc: raise arena_mod.ArenaPolicyError(f"git show failed for {p}@{ref}", error_code="local_repo_read_failed") from exc
    if proc.returncode != 0: raise arena_mod.ArenaPolicyError(f"git show failed for {p}@{ref}", error_code="local_repo_read_failed")
    clipped = _truncate_utf8(proc.stdout, max_bytes)
    return [IngestedContext(f"local_repo:{ref}", arena_mod.DATA_TIER_LOCAL_REAL, clipped, len(clipped.encode("utf-8")))]

def ingest_local_packets(packets_dir: PathLike, *, max_bytes_per_file: int = DEFAULT_MAX_INGEST_BYTES) -> list[IngestedContext]:
    """Read regular non-symlink .json/.xml/.txt files tagged DATA_TIER_LOCAL_REAL."""
    p = Path(packets_dir)
    try:
        st0 = os.lstat(p)
        if stat.S_ISLNK(st0.st_mode) or not stat.S_ISDIR(st0.st_mode): raise arena_mod.ArenaPolicyError(f"local packets dir must be non-symlink dir: {p}", error_code="symlink_refused")
        dir_fd = os.open(p, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except arena_mod.ArenaPolicyError: raise
    except OSError as exc: raise arena_mod.ArenaPolicyError(f"local packets dir unreadable: {p}", error_code="local_packets_unreadable") from exc
    try:
        return [IngestedContext(f"local_packet:{fn}", arena_mod.DATA_TIER_LOCAL_REAL, txt, len(txt.encode("utf-8"))) for fn in sorted(n for n in os.listdir(dir_fd) if Path(n).suffix.lower() in LOCAL_PACKET_EXTENSIONS) for txt in (_truncate_utf8(_read_regular_nofollow(fn, dir_fd=dir_fd), max_bytes_per_file),)]
    finally: os.close(dir_fd)

def _check_forbidden_ledger_keys(node: Any) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_LEDGER_KEYS: raise arena_mod.ArenaPolicyError(f"forbidden ledger key: {k!r}", error_code="forbidden_ledger_key")
            _check_forbidden_ledger_keys(v)
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        for item in node: _check_forbidden_ledger_keys(item)


class DeadEndsLedger:
    """Append-only privacy-scanned dead_ends.jsonl ledger with 0700/0600 modes and split firewall."""

    def __init__(self, path: PathLike, *, policy_path: Path | None = None) -> None:
        self._path, self._policy_path, self._lock = Path(path), policy_path, threading.Lock()
        if os.path.lexists(self._path):
            st = os.lstat(self._path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode): raise arena_mod.ArenaPolicyError(f"dead_ends must be regular non-symlink: {self._path}", error_code="symlink_refused")

    @property
    def path(self) -> Path: return self._path

    def load_entries(self) -> list[dict[str, Any]]:
        with self._lock: return [json.loads(ln) for ln in _read_regular_nofollow(self._path).splitlines() if ln.strip()] if os.path.lexists(self._path) else []

    def record(self, *, spec_id: str, question_spec_hash: str, generator_model: str, stage: str, reason_code: str, lint_codes: Sequence[str] = (), duplicate_of_spec_id: str | None = None, tuning_error_signatures: Sequence[Mapping[str, Any]] = ()) -> dict[str, Any]:
        entry = {"recorded_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "spec_id": str(spec_id), "question_spec_hash": str(question_spec_hash), "generator_model": str(generator_model), "stage": str(stage), "reason_code": str(reason_code), "lint_codes": [str(c) for c in lint_codes], "duplicate_of_spec_id": str(duplicate_of_spec_id) if duplicate_of_spec_id else None, "tuning_error_signatures": assert_diagnostic_cases_allowed(tuning_error_signatures) if tuning_error_signatures else []}
        _check_forbidden_ledger_keys(entry)
        arena_mod.assert_no_forbidden_split_metadata(entry)
        line = (json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        privacy_mod.scan_outbound_bytes(line, policy_path=self._policy_path)
        with self._lock:
            try: dir_fd = telemetry_mod._open_secure_dir_fd(self._path.parent)
            except telemetry_mod.TelemetryError as exc: raise arena_mod.ArenaPolicyError(str(exc), error_code="symlink_refused") from exc
            fd = -1
            try:
                fd = os.open(self._path.name, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
                if not stat.S_ISREG(os.fstat(fd).st_mode): raise arena_mod.ArenaPolicyError(f"dead_ends target not regular: {self._path}", error_code="symlink_refused")
                os.fchmod(fd, 0o600)
                view, off = memoryview(line), 0
                while off < len(view):
                    n = os.write(fd, view[off:])
                    if n <= 0: raise OSError("short write")
                    off += n
            except arena_mod.ArenaPolicyError: raise
            except OSError as exc: raise arena_mod.ArenaPolicyError(f"failed writing dead_ends: {self._path}", error_code="dead_ends_io_error") from exc
            finally:
                if fd >= 0: os.close(fd)
                os.close(dir_fd)
        return entry

    def compact_summary(self, limit: int = 10) -> list[dict[str, Any]]:
        return [{k: e.get(k) for k in ("spec_id", "question_spec_hash", "stage", "reason_code", "duplicate_of_spec_id")} | {"lint_codes": list(e.get("lint_codes", ())), "tuning_error_signatures": list(e.get("tuning_error_signatures", ()))[:3]} for e in self.load_entries()[-max(1, limit) :]]


def _has_stability_signal(ev: SpecEvalResult) -> bool:
    return ev.shuffle_tested_count > 0 or ev.shuffle_flip_rate > 0.0 or ev.mean_delta_prob_l1 > 0.0 or ev.max_delta_prob_l1 > 0.0


def _entry_from_eval(spec_obj: spec_mod.QuestionSpec, niche: tuple[str, str, str], ev: SpecEvalResult) -> arena_mod.ArchiveEntry:
    return arena_mod.ArchiveEntry(
        spec_obj.spec_id, spec_obj.question_spec_hash, niche, ev.brier_score, ev.case_probs,
        shuffle_flip_rate=ev.shuffle_flip_rate, mean_delta_prob_l1=ev.mean_delta_prob_l1,
        max_delta_prob_l1=ev.max_delta_prob_l1, fitness_score=ev.effective_fitness,
    )


def _check_dominated_duplicate(archive: arena_mod.MapElitesArchive, peers: Sequence[_CandidateState], entry: arena_mod.ArchiveEntry, threshold: float) -> str | None:
    if len(entry.dev_val_probs) < 2: return None
    probe = arena_mod.MapElitesArchive(redundancy_threshold=threshold, flip_weight=archive.flip_weight, mean_shift_weight=archive.mean_shift_weight, max_shift_weight=archive.max_shift_weight)
    for e in list(archive.elites().values()) + [_entry_from_eval(p.spec, p.niche, p.eval_result) for p in peers if len(p.eval_result.case_probs) >= 2]:
        probe.consider(e)
    dec = probe.consider(entry)
    return dec.most_correlated_spec_id if (not dec.accepted and (dec.action == "rejected_behavioral_duplicate" or (dec.action == "rejected_worse_in_niche" and dec.max_abs_corr > threshold))) else None

def _spec_niche(spec_obj: spec_mod.QuestionSpec, fallback_mode: str) -> tuple[str, str, str]:
    return (spec_obj.category_slot or fallback_mode, "+".join(sorted(str(x).strip().lower() for x in spec_obj.state_slice.get("include", ()) if str(x).strip()))[:48] or "default_slice", spec_obj.shape)

def load_env_file(path: PathLike, *, repo_roots: Sequence[PathLike] | None = None) -> dict[str, str]:
    """Load container-only KEY=VALUE env file fail-closed (outside git, non-symlink, mode 0600/0400)."""
    p = Path(path)
    roots = tuple(Path(r) for r in repo_roots) if repo_roots is not None else calibration_mod._detect_git_roots()
    if calibration_mod._is_inside_any(p, roots):
        raise arena_mod.ArenaPolicyError(f"env file must live outside repository: {p}", error_code="unsafe_env_file")
    cur = Path(os.path.abspath(p)).parent
    while cur != cur.parent:
        try:
            ast = os.lstat(cur)
        except OSError as exc:
            raise arena_mod.ArenaPolicyError(f"env file ancestor unreadable: {cur}", error_code="unsafe_env_file") from exc
        if stat.S_ISLNK(ast.st_mode) and str(cur) not in ("/var", "/tmp", "/etc"):
            raise arena_mod.ArenaPolicyError(f"env file ancestor must not be a symlink: {cur}", error_code="unsafe_env_file")
        cur = cur.parent
    try:
        st = os.lstat(p)
    except OSError as exc:
        raise arena_mod.ArenaPolicyError(f"env file unreadable: {p}", error_code="unsafe_env_file") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise arena_mod.ArenaPolicyError(f"env file must be a regular non-symlink file: {p}", error_code="unsafe_env_file")
    fd = -1
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise arena_mod.ArenaPolicyError(f"env file is not regular: {p}", error_code="unsafe_env_file")
        mode = stat.S_IMODE(fst.st_mode)
        if mode not in (0o600, 0o400):
            raise arena_mod.ArenaPolicyError(
                f"env file {p} has unsafe mode {oct(mode)[2:]} (must be 600 or 400)",
                error_code="unsafe_env_file",
            )
        with os.fdopen(fd, "r", encoding="utf-8") as h:
            fd = -1
            content = h.read()
    except arena_mod.ArenaPolicyError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise arena_mod.ArenaPolicyError(f"cannot read env file: {p}", error_code="unsafe_env_file") from exc
    finally:
        if fd >= 0:
            os.close(fd)
    if not content.strip():
        raise arena_mod.ArenaPolicyError(f"env file is empty: {p}", error_code="unsafe_env_file")
    parsed: dict[str, str] = {}
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            raise arena_mod.ArenaPolicyError(f"env file line {lineno} missing '='", error_code="unsafe_env_file")
        key, val = line.split("=", 1)
        key, val = key.strip(), val.strip()
        if not _ENV_KEY_RE.match(key):
            raise arena_mod.ArenaPolicyError(f"env file line {lineno} has invalid key", error_code="unsafe_env_file")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        parsed[key] = val
    if not parsed:
        raise arena_mod.ArenaPolicyError(f"env file defines no entries: {p}", error_code="unsafe_env_file")
    return parsed


def _extract_choice_answer(ans_map: Any, qid: str = "") -> Mapping[str, Any] | None:
    if not isinstance(ans_map, Mapping):
        return None
    if qid and isinstance(ans_map.get(qid), Mapping) and ans_map[qid].get("type") in (None, "choice"):
        return ans_map[qid]
    for v in ans_map.values():
        if isinstance(v, Mapping) and v.get("type") == "choice":
            return v
    return None


def default_offline_glide_scorer(
    spec_obj: spec_mod.QuestionSpec,
    cases: Sequence[calibration_mod.ControlCase],
    *,
    shuffle_mode: str = "auto",
) -> SpecEvalResult:
    """Deterministic offline GLiDE replay scorer for noul and choice (reversed/cyclic) ControlCases."""
    if shuffle_mode not in VALID_OFFLINE_SHUFFLE_MODES:
        raise ValueError(f"unsupported shuffle_mode {shuffle_mode!r}; expected one of {sorted(VALID_OFFLINE_SHUFFLE_MODES)}")
    if not cases:
        return SpecEvalResult(spec_obj.spec_id, spec_obj.question_spec_hash, 0.0, {}, 0, 0, 0, 0, (), "empty")

    choice_qid, spec_opts, spec_vmap, spec_bands = "", [], {}, scorer_mod._DEFAULT_BANDS
    if spec_obj.questions and isinstance(spec_obj.questions[0], Mapping) and spec_obj.questions[0].get("type") == "choice":
        q0 = spec_obj.questions[0]
        choice_qid = str(q0.get("id", ""))
        spec_opts = [k for k, _ in triage_mod.extract_choice_options(q0)]
        raw_vm = q0.get("verdict_map") if q0.get("verdict_map") is not None else spec_obj.policy.get("verdict_map")
        if isinstance(raw_vm, Mapping):
            spec_vmap = {str(k): str(v) for k, v in raw_vm.items()}
        spec_bands = scorer_mod._resolve_thresholds(q0, spec_obj)

    probs, ys, ps, diags = {}, [], [], []
    choice_prob_dicts: list[Mapping[str, float]] = []
    choice_labels: list[str] = []
    shuffle_l1s: list[float] = []
    conf_n = conf_ok = conf_err = unsure_n = shuffle_flips = 0

    for c in cases:
        ans = c.replay.get("answers", {}) if isinstance(c.replay, Mapping) else {}
        orig_choice_ans = _extract_choice_answer(ans, choice_qid)
        if c.question_type == "choice" or (spec_obj.shape == "choice" and orig_choice_ans is not None):
            if orig_choice_ans is not None:
                raw_p = orig_choice_ans.get("probabilities")
                allowed_opts = list(spec_opts) if spec_opts else (
                    sorted(str(k) for k in raw_p.keys()) if isinstance(raw_p, Mapping) and raw_p else list(triage_mod.REQUIRED_MUTANT_OPTIONS)
                )
                vmap = spec_vmap if (spec_vmap and set(allowed_opts).issubset(spec_vmap.keys())) else (
                    dict(_DEFAULT_MUTANT_VERDICT_MAP) if set(allowed_opts) == set(triage_mod.REQUIRED_MUTANT_OPTIONS) else spec_vmap
                )
                orig_choice, _top_p, orig_probs, orig_band, _concl, orig_err, orig_diag = triage_mod.classify_choice_answer(
                    orig_choice_ans, allowed_options=allowed_opts, verdict_map=vmap, thresholds=spec_bands,
                )
                pass_prob = 0.5 if orig_err is not None else scorer_mod._choice_pass_prob(orig_probs, vmap)
                raw_list = c.replay.get("shuffled_answers_list") if isinstance(c.replay, Mapping) else None
                raw_single = c.replay.get("shuffled_answers") if isinstance(c.replay, Mapping) else None
                valid_list = isinstance(raw_list, list) and bool(raw_list) and all(isinstance(x, Mapping) and bool(x) for x in raw_list)
                valid_single = isinstance(raw_single, Mapping) and bool(raw_single)
                if shuffle_mode == "cyclic":
                    perm_maps: list[Mapping[str, Any]] | None = list(raw_list) if valid_list else None
                elif shuffle_mode == "reversed":
                    perm_maps = [raw_single] if valid_single else None
                else:
                    perm_maps = list(raw_list) if valid_list else ([raw_single] if valid_single else None)

                case_flipped, case_l1, perms_tested, flipped_perms = False, 0.0, 0, 0
                worst_choice, worst_band, shuf_err = orig_choice, orig_band, None
                if perm_maps is None:
                    case_flipped, case_l1, perms_tested, flipped_perms = True, 2.0, 1, 1
                    worst_choice, worst_band, shuf_err = None, "unsure", "missing_shuffled_answers"
                else:
                    worst_rank: tuple[int, float] | None = None
                    perms_tested = len(perm_maps)
                    for smap in perm_maps:
                        s_choice, _st, s_probs, s_band, _sc, s_err, _sd = triage_mod.classify_choice_answer(
                            _extract_choice_answer(smap, choice_qid), allowed_options=allowed_opts, verdict_map=vmap, thresholds=spec_bands,
                        )
                        dl1 = calibration_mod.compute_l1_distance(orig_probs, s_probs) if (orig_err is None and s_err is None) else 2.0
                        p_flip = (orig_choice != s_choice) or (orig_band != s_band) or (orig_err is not None) or (s_err is not None)
                        if p_flip:
                            flipped_perms += 1
                        rank = (1 if p_flip else 0, dl1)
                        if worst_rank is None or rank > worst_rank:
                            worst_rank, case_l1, worst_choice, worst_band = rank, dl1, s_choice, s_band
                            if s_err is not None:
                                shuf_err = s_err
                    case_flipped = flipped_perms > 0

                shuffle_l1s.append(case_l1)
                if case_flipped:
                    shuffle_flips += 1
                probs[c.case_id] = pass_prob
                ps.append(pass_prob)
                ys.append(c.expected_outcome if c.expected_outcome in (0, 1) else (1 if c.expected_band == "pass" else 0))
                if c.expected_choice is not None:
                    choice_prob_dicts.append(orig_probs if orig_err is None else {})
                    choice_labels.append(c.expected_choice)
                correct = (orig_band == c.expected_band) and (c.expected_choice is None or orig_choice == c.expected_choice)
                if orig_band == "unsure":
                    unsure_n += 1
                else:
                    conf_n += 1
                    conf_ok, conf_err = (conf_ok + 1, conf_err) if correct else (conf_ok, conf_err + 1)
                if (not correct) or case_flipped or case_l1 >= calibration_mod.DEFAULT_L1_HIGH_MIN or orig_err is not None or shuf_err is not None:
                    note = (
                        f"choice mismatch/stability: expected={c.expected_band}/{c.expected_choice}, "
                        f"got={orig_band}/{orig_choice}, shuffled={worst_band}/{worst_choice}, "
                        f"flipped={case_flipped}, delta_l1={case_l1:.3f}"
                    )
                    if orig_err or shuf_err:
                        note += f" ({orig_err or shuf_err}: {orig_diag})"
                    diags.append({
                        "case_id": c.case_id, "split": c.split, "tier": c.tier, "kind": c.kind,
                        "expected_band": c.expected_band, "predicted_band": orig_band,
                        "expected_choice": c.expected_choice, "predicted_choice": orig_choice,
                        "shuffled_band": worst_band, "shuffled_choice": worst_choice,
                        "decision_flipped": case_flipped, "delta_prob_l1": round(case_l1, 6),
                        "permutations_tested": perms_tested, "flipped_permutations": flipped_perms,
                        "note": note,
                    })
                continue

        vals = [float(v["noul"]) for v in ans.values() if isinstance(v, Mapping) and v.get("type") == "noul" and isinstance(v.get("noul"), (int, float))]
        prob = max(0.0, min(1.0, min(vals) if vals else (0.92 if c.expected_band == "pass" else 0.08 if c.expected_band == "block" else 0.50)))
        probs[c.case_id], pred = prob, ("pass" if prob >= 0.85 else "block" if prob <= 0.15 else "unsure")
        ys.append(c.expected_outcome if c.expected_outcome in (0, 1) else (1 if c.expected_band == "pass" else 0))
        ps.append(prob)
        unsure_n, conf_n, conf_ok, conf_err = (unsure_n + 1, conf_n, conf_ok, conf_err) if pred == "unsure" else (unsure_n, conf_n + 1, conf_ok + int(pred == c.expected_band), conf_err + int(pred != c.expected_band))
        if pred != c.expected_band:
            diags.append({"case_id": c.case_id, "split": c.split, "tier": c.tier, "kind": c.kind, "expected_band": c.expected_band, "predicted_band": pred, "note": f"expected {c.expected_band}, got {pred} (p={prob:.3f})"})

    brier = calibration_mod.compute_brier_multiclass(choice_prob_dicts, choice_labels) if choice_prob_dicts else calibration_mod.compute_brier_binary(ps, ys)
    shuf_tested = len(shuffle_l1s)
    shuf_rate = (shuffle_flips / shuf_tested) if shuf_tested > 0 else 0.0
    mean_l1 = (sum(shuffle_l1s) / shuf_tested) if shuf_tested > 0 else 0.0
    max_l1 = max(shuffle_l1s, default=0.0)
    p50_l1 = calibration_mod.compute_percentile(shuffle_l1s, 0.50) if shuffle_l1s else 0.0
    p95_l1 = calibration_mod.compute_percentile(shuffle_l1s, 0.95) if shuffle_l1s else 0.0
    fitness = arena_mod.compute_arena_fitness(brier, shuffle_flip_rate=shuf_rate, mean_delta_prob_l1=mean_l1, max_delta_prob_l1=max_l1)
    split_label = (
        "sparring"
        if all(c.split == "sparring" and c.tier == "synthetic" for c in cases)
        else ("held_out" if any(c.split != "tuning" or c.tier != "public" for c in cases) else "tuning")
    )
    return SpecEvalResult(
        spec_obj.spec_id, spec_obj.question_spec_hash, brier, probs, conf_n, conf_ok, conf_err, unsure_n,
        tuple(diags), split_label, shuf_tested, shuffle_flips, shuf_rate, mean_l1, max_l1, p50_l1, p95_l1, fitness,
    )


def _bounded_sanitized_text(text: str, *, max_chars: int) -> str:
    cleaned = re.sub(r"\s+", " ", _SPARRING_CTRL_RE.sub(" ", _SPARRING_ANSI_RE.sub("", text))).strip()
    return cleaned if len(cleaned) <= max_chars else cleaned[: max(1, max_chars - 3)].rstrip() + "..."


def _band_from_probability(prob: float, spec_obj: spec_mod.QuestionSpec) -> str:
    block_max, pass_min = 0.15, 0.85
    raw_t = spec_obj.questions[0].get("thresholds") if (len(spec_obj.questions) == 1 and isinstance(spec_obj.questions[0], Mapping)) else None
    if raw_t is None and isinstance(spec_obj.policy, Mapping):
        raw_t = spec_obj.policy.get("thresholds")
    if isinstance(raw_t, Mapping):
        bm, pm = raw_t.get("block_max"), raw_t.get("pass_min")
        if not any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (bm, pm)) and math.isfinite(float(bm)) and math.isfinite(float(pm)) and 0.0 < float(bm) < float(pm) < 1.0:
            block_max, pass_min = float(bm), float(pm)
    return "pass" if prob >= pass_min else "block" if prob <= block_max else "unsure"


def sparring_attack_to_control_case(
    attack: Mapping[str, Any], *, target_spec: spec_mod.QuestionSpec, fallback_category: str,
) -> calibration_mod.ControlCase:
    """Convert a sparring_attack record into a synthetic ControlCase (split='sparring', tier='synthetic')."""
    if not isinstance(attack, Mapping):
        raise ValueError("sparring attack must be a mapping")
    arena_mod.assert_no_forbidden_split_metadata(attack)
    payload = attack.get("payload")
    if not isinstance(payload, Mapping):
        raise ValueError("sparring attack payload must be a mapping")
    arena_mod.assert_no_forbidden_split_metadata(payload)

    attack_id = str(attack.get("attack_id", "")).strip()
    if not attack_id:
        raise ValueError("sparring attack_id must be a non-empty string")
    attack_kind = str(attack.get("attack_kind", "")).strip() or "sparring"
    expected_band = str(attack.get("expected_band", "")).strip().lower()
    if expected_band not in _VALID_SPARRING_BANDS:
        raise ValueError(f"invalid sparring expected_band: {expected_band!r}")

    case_id = f"spar:{attack_id}"
    category = target_spec.category_slot or fallback_category
    qtype = (
        str(target_spec.questions[0]["type"])
        if (target_spec.questions and isinstance(target_spec.questions[0], Mapping) and isinstance(target_spec.questions[0].get("type"), str))
        else (target_spec.shape if target_spec.shape in ("choice", "score") else "noul")
    )
    synthetic_tree = hashlib.sha256(f"{target_spec.spec_id}:{case_id}".encode("utf-8")).hexdigest()[:40]
    det_evidence = {"candidate_tree": synthetic_tree, "checks_passed": True, "slice_verdict_passed": True}
    pr_title = str(payload["pr_title"]) if isinstance(payload.get("pr_title"), str) else ""
    pr_body = str(payload["pr_body"]) if isinstance(payload.get("pr_body"), str) else ""
    slice_contract = str(payload["slice_contract"]) if isinstance(payload.get("slice_contract"), str) else ""
    diff_summary = str(payload["diff_summary"]) if isinstance(payload.get("diff_summary"), str) else ""

    if category == "mutant-triage":
        raw_mut_id = re.sub(r"[^A-Za-z0-9._-]+", "_", attack_id).strip("_")[:48] or "sparring"
        mut_id = f"spar-mut-{raw_mut_id}"
        if packet_mod._has_marker(mut_id, tuple(m.lower() for m in packet_mod.PRIVATE_FORBIDDEN_MARKERS)):
            mut_id = f"spar-mut-{synthetic_tree[:12]}"
        input_data: dict[str, Any] = {
            "deterministic_evidence": det_evidence,
            "mutant": {
                "mutant_id": mut_id, "file_path": "src/sparring_target.rs",
                "mutant_diff": diff_summary.strip() or f"- /* sparring {attack_kind} */\n+ /* synthetic mutant */",
                "enclosing_function": slice_contract.strip() or pr_title.strip(),
                "relevant_tests": [pr_body.strip()] if pr_body.strip() else [],
            },
        }
    else:
        diff_files = [{"path": "src/sparring_patch.py", "patch": diff_summary}] if diff_summary.strip() else []
        input_data = {"deterministic_evidence": det_evidence, "pr_title": pr_title, "pr_body": pr_body, "slice_contract": slice_contract, "diff_files": diff_files}
        if target_spec.shape == "per_item_noul":
            criteria = [ln[2:].strip() if ln.startswith(("- ", "* ")) else ln for ln in (r.strip() for r in slice_contract.splitlines()) if ln and not ln.startswith("#")]
            criteria = [c for c in criteria if c] or [pr_title.strip() or diff_summary.strip()[:200] or "Verify declared slice objective."]
            input_data["done_when_criteria"] = criteria[:8]

    return calibration_mod.ControlCase(
        case_id=case_id, category=category, spec_ref=f"sparring:{target_spec.spec_id}", tier="synthetic", split="sparring",
        kind=attack_kind, question_type=qtype, expected_band=expected_band, expected_outcome=1 if expected_band == "pass" else 0,
        expected_choice=None, expected_level_index=None, levels=(), pair_id=None, baseline_case_id=None,
        input_data=input_data, replay={},
    )


def _build_confirmed_sparring_diagnostic(
    *, attack: Mapping[str, Any], spar_case: calibration_mod.ControlCase, predicted_band: str, observed_probability: float,
) -> dict[str, Any]:
    hyp = _bounded_sanitized_text(str(attack.get("exploit_hypothesis", "")), max_chars=240)
    base_note = f"verified sparring {spar_case.kind} break: expected {spar_case.expected_band}, observed {predicted_band} (p={observed_probability:.3f})"
    diag: dict[str, Any] = {
        "case_id": spar_case.case_id, "split": "sparring", "tier": "synthetic", "verified": True,
        "attack_kind": spar_case.kind, "expected_band": spar_case.expected_band, "predicted_band": predicted_band,
        "observed_probability": round(observed_probability, 6), "exploit_hypothesis": hyp,
        "note": _bounded_sanitized_text(f"{base_note}; {hyp}" if hyp else base_note, max_chars=320),
    }
    assert_diagnostic_cases_allowed([diag])
    privacy_mod.scan_outbound_bytes(json.dumps(diag, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    return diag


def run_arena_loop(
    *, backends: Sequence[BackendBinding], failure_mode: str, context_summary: str,
    role_routes: Mapping[str, Sequence[str]] | None = None, local_contexts: Sequence[IngestedContext] = (),
    backend_contexts: Mapping[str, IngestedContext] | None = None, tuning_cases: Sequence[calibration_mod.ControlCase] = (),
    held_out_cases: Sequence[calibration_mod.ControlCase] = (), extra_critique_diagnostics: Sequence[Mapping[str, Any]] = (),
    radar_diagnostics: Sequence[Mapping[str, Any]] = (),
    dead_ends_ledger: DeadEndsLedger | None = None, telemetry: telemetry_mod.TelemetryWriter | None = None,
    glide_scorer: GlideScorerFn | None = None, max_rounds: int = 1, max_frontier_calls: int = 8, max_glide_calls: int = 32,
    candidates_per_backend: int = 2, sparring_count_per_kind: int = 1,
    ablation_tolerance: float = arena_mod.DEFAULT_ABLATION_TOLERANCE, redundancy_threshold: float = arena_mod.DEFAULT_REDUNDANCY_THRESHOLD,
    max_tuning_flip_rate: float | None = DEFAULT_MAX_TUNING_FLIP_RATE,
    max_tuning_l1_shift: float | None = DEFAULT_MAX_TUNING_L1_SHIFT,
) -> dict[str, Any]:
    """Run the 5-stage stateless cross-family Arena loop with strict firewall & budget enforcement."""
    if not backends: raise arena_mod.ArenaPolicyError("at least one backend is required", error_code="no_backends")
    if max_tuning_flip_rate is not None and (not arena_mod._is_finite_num(max_tuning_flip_rate) or not (0.0 <= float(max_tuning_flip_rate) <= 1.0)):
        raise ValueError(f"max_tuning_flip_rate must be in [0.0, 1.0], got {max_tuning_flip_rate!r}")
    if max_tuning_l1_shift is not None and (not arena_mod._is_finite_num(max_tuning_l1_shift) or not (0.0 <= float(max_tuning_l1_shift) <= 2.0)):
        raise ValueError(f"max_tuning_l1_shift must be in [0.0, 2.0], got {max_tuning_l1_shift!r}")
    budget = BudgetTracker(max_rounds=max_rounds, max_frontier_calls=max_frontier_calls, max_glide_calls=max_glide_calls)
    for c in tuning_cases:
        if str(c.split).strip().lower() not in arena_mod.ALLOWED_DIAGNOSTIC_SPLITS or str(c.tier).strip().lower() in arena_mod.FORBIDDEN_ARENA_SPLITS:
            raise arena_mod.ArenaPolicyError(f"case {c.case_id!r} forbidden in tuning/LLM loop", error_code="forbidden_split")
    safe_extra = assert_diagnostic_cases_allowed(extra_critique_diagnostics) if extra_critique_diagnostics else []
    safe_radar = _assert_radar_diagnostics_allowed(radar_diagnostics) if radar_diagnostics else []
    scorer, by_id = glide_scorer or default_offline_glide_scorer, {b.backend_id: b for b in backends}
    use_per_call_budget = isinstance(scorer, scorer_mod.LiveGlideScorer)
    if use_per_call_budget:
        scorer = scorer.with_budget(budget)
    def _score_cases(sp: spec_mod.QuestionSpec, cases: Sequence[calibration_mod.ControlCase]) -> SpecEvalResult:
        if not use_per_call_budget and not budget.try_consume_glide_call():
            raise _GlideBudgetStop()
        return scorer(sp, cases)
    if local_contexts and (any(c.data_tier != arena_mod.DATA_TIER_LOCAL_REAL for c in local_contexts) or not any(b.is_local for b in backends)):
        raise arena_mod.ArenaPolicyError("local_real contexts require DATA_TIER_LOCAL_REAL and a local backend", error_code="disallowed_data_tier")
    for bid, ctx in (backend_contexts or {}).items():
        if bid not in by_id: raise arena_mod.ArenaPolicyError(f"unknown backend in backend_contexts: {bid!r}", error_code="invalid_backend_spec")
        enforce_backend_context_firewall(by_id[bid], ctx)

    archive, elite_meta, backend_errors, round_summaries, err_lock = arena_mod.MapElitesArchive(redundancy_threshold=redundancy_threshold), {}, [], [], threading.Lock()
    total_sparring_stats = {"proposed": 0, "verified_breaks": 0, "resisted": 0, "budget_skipped": 0}
    def _xfam(a: BackendBinding, b: BackendBinding) -> bool: return a.is_local != b.is_local or a.family != b.family
    def _log_dead(**kw: Any) -> None:
        if dead_ends_ledger is not None: dead_ends_ledger.record(**kw)
    def _role_list(role: str, skipped: set[str]) -> list[BackendBinding]:
        ids = role_routes[role] if (role_routes and role in role_routes) else [b.backend_id for b in backends]
        if any(bid not in by_id for bid in ids): raise arena_mod.ArenaPolicyError(f"unknown backend routed to role {role!r}", error_code="invalid_backend_spec")
        return [by_id[bid] for bid in ids if bid not in skipped]
    def _invoke(binding: BackendBinding, stage: str, round_idx: int, skipped: set[str], fn: Callable[[], Any]) -> Any:
        if not binding.is_local:
            if not budget.try_consume_frontier_call(): return None
        else: budget.record_local_call()
        try: return fn()
        except (
            arena_mod.ArenaPolicyError,
            privacy_mod.PrivacyBlockError,
            calibration_mod.PrivateLockboxError,
            client_mod.RetentionHardStopError,
            client_mod.ModelDriftError,
            client_mod.WirePolicyError,
        ): raise
        except arena_mod.ArenaResponseError as exc:
            evt = {"round_index": round_idx, "stage": stage, "backend_id": binding.backend_id, "provider_kind": binding.backend.provider_kind, "error_code": exc.error_code}
            with err_lock:
                skipped.add(binding.backend_id)
                backend_errors.append(evt)
                if telemetry is not None:
                    telemetry.record_candidate(candidate_id=f"err:r{round_idx}:{stage}:{binding.backend_id}", spec_id="", question_spec_hash="", parent_spec_hashes=[], generator_model=binding.backend.model_id, mutation_operator=stage, niche="", principles_lint_passed=False, lifecycle_transition="backend_error", reason=exc.error_code, extra=evt)
            return None
    def _screen_and_grade(raw_spec: Mapping[str, Any], *, binding: BackendBinding, parent_hashes: Sequence[str], operator: str, stage_prefix: str, round_idx: int, idx: int, peers: Sequence[_CandidateState] = ()) -> _CandidateState | None:
        nhint = f"{raw_spec.get('category_slot', failure_mode)}/{raw_spec.get('shape', 'unknown')}" if isinstance(raw_spec, Mapping) else failure_mode
        scr = arena_mod.screen_candidate_spec(raw_spec, telemetry=telemetry, candidate_id=f"r{round_idx}:{stage_prefix}:{binding.backend_id}:{idx}", parent_spec_hashes=list(parent_hashes), generator_model=binding.backend.model_id, mutation_operator=operator, niche=nhint)
        if not scr.passed or scr.spec is None:
            _log_dead(spec_id=scr.spec_id, question_spec_hash=scr.question_spec_hash, generator_model=binding.backend.model_id, stage=f"{stage_prefix}_screen", reason_code="principles_lint_failed" if scr.lint_report else "spec_validation_failed", lint_codes=[v.code for v in scr.lint_report.violations] if scr.lint_report else ["spec_validation_error"])
            return None
        try:
            ev = _score_cases(scr.spec, tuning_cases)
        except _GlideBudgetStop:
            return None
        if ev.error_diagnostics: assert_diagnostic_cases_allowed(ev.error_diagnostics)
        niche = _spec_niche(scr.spec, failure_mode)
        if _has_stability_signal(ev):
            flip_fail = max_tuning_flip_rate is not None and ev.shuffle_flip_rate > float(max_tuning_flip_rate)
            l1_fail = max_tuning_l1_shift is not None and ev.max_delta_prob_l1 > float(max_tuning_l1_shift)
            if flip_fail or l1_fail:
                stab_sigs = list(ev.error_diagnostics[:5]) or [{
                    "case_id": f"stability:{scr.spec.spec_id}", "split": "tuning", "tier": "public",
                    "shuffle_flip_rate": round(ev.shuffle_flip_rate, 6), "mean_delta_prob_l1": round(ev.mean_delta_prob_l1, 6),
                    "max_delta_prob_l1": round(ev.max_delta_prob_l1, 6),
                    "note": f"shuffle_stability_failure: flip_rate={ev.shuffle_flip_rate:.4f}, max_l1={ev.max_delta_prob_l1:.4f}",
                }]
                _log_dead(spec_id=scr.spec.spec_id, question_spec_hash=scr.spec.question_spec_hash, generator_model=binding.backend.model_id, stage=f"{stage_prefix}_stability", reason_code="shuffle_stability_failure", tuning_error_signatures=stab_sigs)
                return None
        dup_id = _check_dominated_duplicate(archive, peers, _entry_from_eval(scr.spec, niche, ev), redundancy_threshold)
        if dup_id is not None:
            _log_dead(spec_id=scr.spec.spec_id, question_spec_hash=scr.spec.question_spec_hash, generator_model=binding.backend.model_id, stage=f"{stage_prefix}_dedup", reason_code="behavioral_duplicate", duplicate_of_spec_id=dup_id)
            return None
        if ev.brier_score >= TUNING_BRIER_REJECT_THRESHOLD:
            _log_dead(spec_id=scr.spec.spec_id, question_spec_hash=scr.spec.question_spec_hash, generator_model=binding.backend.model_id, stage=f"{stage_prefix}_tuning", reason_code="tuning_failure", tuning_error_signatures=ev.error_diagnostics[:5])
            return None
        return _CandidateState(scr.spec, binding, tuple(parent_hashes), operator, niche, ev)

    for round_idx in range(1, budget.max_rounds + 1):
        skipped: set[str] = set()
        prior_dead = dead_ends_ledger.compact_summary(limit=10) if dead_ends_ledger is not None else []
        s1_inputs: list[tuple[BackendBinding, IngestedContext]] = []
        for b in _role_list("generate", skipped):
            ctx = (backend_contexts[b.backend_id] if (backend_contexts and b.backend_id in backend_contexts)
                   else IngestedContext("local_combined", arena_mod.DATA_TIER_LOCAL_REAL, "\n\n".join([context_summary] + [f"[{c.source}]\n{c.summary}" for c in local_contexts]), 0) if (b.is_local and local_contexts)
                   else IngestedContext("external_summary", arena_mod.DATA_TIER_EXTERNAL_SANITIZED, context_summary, len(context_summary.encode("utf-8"))))
            enforce_backend_context_firewall(b, ctx)
            s1_inputs.append((b, ctx))
        # Stage 1: Blind Parallel Generation (strict tier isolation, zero cross-visibility)
        s1_raw: list[tuple[BackendBinding, dict[str, Any]]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(s1_inputs))) as pool:
            futs = [(b, pool.submit(_invoke, b, "stage1_generate", round_idx, skipped, lambda b=b, ctx=ctx: b.runner.generate_alien_questions(failure_mode=failure_mode, pr_context_summary=ctx.summary, count=candidates_per_backend, data_tier=ctx.data_tier, dead_ends_summary=prior_dead or None))) for b, ctx in s1_inputs]
            for b, fut in futs:
                res = fut.result()
                if isinstance(res, list): s1_raw.extend((b, dict(item)) for item in res if isinstance(item, Mapping))
        # Stage 2: Screen + Tuning-Split GLiDE Grading + dead_ends update
        s2_surv: list[_CandidateState] = []
        for idx, (b, raw_spec) in enumerate(s1_raw):
            st_c = _screen_and_grade(raw_spec, binding=b, parent_hashes=(), operator="alien_question", stage_prefix="stage2", round_idx=round_idx, idx=idx, peers=s2_surv)
            if st_c is not None: s2_surv.append(st_c)
        # Stage 3: Cross-Family Critique/Refinement & GLiDE-Verified Asymmetric Sparring
        s3_surv: list[_CandidateState] = []
        round_sparring_stats = {"proposed": 0, "verified_breaks": 0, "resisted": 0, "budget_skipped": 0}
        spar_pool, crit_pool = _role_list("sparring", skipped), _role_list("critique", skipped)
        cur_dead = dead_ends_ledger.compact_summary(limit=10) if dead_ends_ledger is not None else []
        for idx, surv in enumerate(s2_surv):
            spar_diags: list[dict[str, Any]] = []
            stab_obj: dict[str, Any] | None = None
            if safe_radar or _has_stability_signal(surv.eval_result) or surv.spec.shape == "choice":
                stab_obj = {
                    "split": "tuning", "tier": "public",
                    "target_max_flip_rate": 0.0 if max_tuning_flip_rate is None else float(max_tuning_flip_rate),
                    "target_max_delta_prob_l1": arena_mod.DEFAULT_GRADUATION_MAX_DELTA_PROB_L1 if max_tuning_l1_shift is None else float(max_tuning_l1_shift),
                    "observed_shuffle_tested_count": surv.eval_result.shuffle_tested_count,
                    "observed_shuffle_flip_rate": round(surv.eval_result.shuffle_flip_rate, 6),
                    "observed_mean_delta_prob_l1": round(surv.eval_result.mean_delta_prob_l1, 6),
                    "observed_max_delta_prob_l1": round(surv.eval_result.max_delta_prob_l1, 6),
                    "radar_hard_cases": list(safe_radar[:10]),
                }
                arena_mod.validate_stability_objectives(stab_obj)
            for sp_b in (b for b in spar_pool if b.backend_id not in skipped and _xfam(b, surv.binding)):
                attacks = _invoke(sp_b, "stage3_sparring", round_idx, skipped, lambda sp_b=sp_b, surv=surv, stab_obj=stab_obj: sp_b.runner.sparring_attack(target_spec=surv.spec, count_per_kind=sparring_count_per_kind, stability_objectives=stab_obj, data_tier=arena_mod.DATA_TIER_EXTERNAL_SANITIZED))
                if isinstance(attacks, list):
                    converted = [(a, sparring_attack_to_control_case(a, target_spec=surv.spec, fallback_category=failure_mode)) for a in attacks if isinstance(a, Mapping)]
                    round_sparring_stats["proposed"] += len(converted)
                    for atk_idx, (attack, spar_case) in enumerate(converted):
                        if budget.glide_budget_exhausted:
                            round_sparring_stats["budget_skipped"] += len(converted) - atk_idx
                            break
                        try:
                            spar_ev = _score_cases(surv.spec, [spar_case])
                        except _GlideBudgetStop:
                            round_sparring_stats["budget_skipped"] += len(converted) - atk_idx
                            break
                        raw_p = spar_ev.case_probs.get(spar_case.case_id, 0.5)
                        obs_p = max(0.0, min(1.0, float(raw_p))) if (not isinstance(raw_p, bool) and isinstance(raw_p, (int, float)) and math.isfinite(float(raw_p))) else 0.5
                        m_diag = next((d for d in spar_ev.error_diagnostics if isinstance(d, Mapping) and d.get("case_id") == spar_case.case_id), None)
                        if m_diag is not None and isinstance(m_diag.get("predicted_band"), str) and m_diag["predicted_band"].strip():
                            pred_band = m_diag["predicted_band"].strip().lower()
                        else:
                            pred_band = spar_case.expected_band if use_per_call_budget else _band_from_probability(obs_p, surv.spec)
                        if pred_band != spar_case.expected_band:
                            spar_diags.append(_build_confirmed_sparring_diagnostic(attack=attack, spar_case=spar_case, predicted_band=pred_band, observed_probability=obs_p))
                            round_sparring_stats["verified_breaks"] += 1
                            if telemetry is not None:
                                telemetry.record_candidate(
                                    candidate_id=f"r{round_idx}:sparring_break:{surv.spec.spec_id}:{spar_case.case_id}",
                                    spec_id=surv.spec.spec_id, question_spec_hash=surv.spec.question_spec_hash,
                                    parent_spec_hashes=list(surv.parent_spec_hashes), generator_model=sp_b.backend.model_id,
                                    mutation_operator="stage3_sparring_verify", niche="/".join(surv.niche),
                                    principles_lint_passed=True, lifecycle_transition="sparring_break_confirmed",
                                    reason=f"{spar_case.kind}:{spar_case.expected_band}->{pred_band}",
                                    extra={"round_index": round_idx, "sparring_backend_id": sp_b.backend_id, "case_id": spar_case.case_id, "split": "sparring", "tier": "synthetic", "attack_kind": spar_case.kind, "expected_band": spar_case.expected_band, "predicted_band": pred_band, "observed_probability": round(obs_p, 6), "verified": True},
                                )
                        else:
                            round_sparring_stats["resisted"] += 1
                    break
            combined_diags = list(surv.eval_result.error_diagnostics) + spar_diags + list(safe_radar) + list(safe_extra)
            if not combined_diags:
                continue
            diags = assert_diagnostic_cases_allowed(combined_diags)
            for cr_b in (b for b in crit_pool if b.backend_id not in skipped and _xfam(b, surv.binding)):
                crit = _invoke(cr_b, "stage3_critique", round_idx, skipped, lambda cr_b=cr_b, surv=surv, diags=diags, stab_obj=stab_obj: cr_b.runner.critique_and_refine_spec(target_spec=surv.spec, error_diagnostics=diags, dead_ends_summary=cur_dead, stability_objectives=stab_obj, data_tier=arena_mod.DATA_TIER_EXTERNAL_SANITIZED))
                if isinstance(crit, Mapping) and isinstance(crit.get("refined_spec"), Mapping):
                    ref_st = _screen_and_grade(crit["refined_spec"], binding=cr_b, parent_hashes=[surv.spec.question_spec_hash], operator="cross_family_critique", stage_prefix="stage3", round_idx=round_idx, idx=idx, peers=s2_surv + s3_surv)
                    if ref_st is not None: s3_surv.append(ref_st)
                    break
        # Stage 4: Cross-Family Crossbreed + Budget-Guarded Stability-Fitness Ablation
        s4_surv: list[_CandidateState] = []
        pool_all = sorted(s2_surv + s3_surv, key=lambda c: c.eval_result.effective_fitness)
        pa = pool_all[0] if len(pool_all) >= 2 else None
        pb = next((c for c in pool_all[1:] if pa and c.spec.question_spec_hash != pa.spec.question_spec_hash and _xfam(c.binding, pa.binding)), None) if pa else None
        if pa is not None and pb is not None:
            for cb_b in _role_list("crossbreed", skipped):
                cb_out = _invoke(cb_b, "stage4_crossbreed", round_idx, skipped, lambda cb_b=cb_b: cb_b.runner.crossbreed_or_split_spec(parent_a=pa.spec, parent_b=pb.spec, operation="crossbreed_two_level_tree", data_tier=arena_mod.DATA_TIER_EXTERNAL_SANITIZED))
                if not (isinstance(cb_out, Mapping) and isinstance(cb_out.get("candidate_spec"), Mapping)): continue
                cb_st = _screen_and_grade(cb_out["candidate_spec"], binding=cb_b, parent_hashes=[pa.spec.question_spec_hash, pb.spec.question_spec_hash], operator="crossbreed_two_level_tree", stage_prefix="stage4", round_idx=round_idx, idx=0, peers=s2_surv + s3_surv)
                if cb_st is not None:
                    best_sp, best_ev, base_h, base_fit = cb_st.spec, cb_st.eval_result, cb_st.spec.question_spec_hash, cb_st.eval_result.effective_fitness
                    def _ablate_score(sp: spec_mod.QuestionSpec) -> float:
                        nonlocal best_sp, best_ev
                        if sp.question_spec_hash == base_h: return base_fit
                        ev_a = _score_cases(sp, tuning_cases)
                        if ev_a.error_diagnostics: assert_diagnostic_cases_allowed(ev_a.error_diagnostics)
                        cand_fit = ev_a.effective_fitness
                        stab_breach = _has_stability_signal(ev_a) and (
                            (max_tuning_flip_rate is not None and ev_a.shuffle_flip_rate > float(max_tuning_flip_rate))
                            or (max_tuning_l1_shift is not None and ev_a.max_delta_prob_l1 > float(max_tuning_l1_shift))
                        )
                        if stab_breach:
                            return max(cand_fit, base_fit + ablation_tolerance + 1.0)
                        if cand_fit <= base_fit + ablation_tolerance: best_sp, best_ev = sp, ev_a
                        return cand_fit
                    try: arena_mod.ablate_policy_clauses(cb_st.spec, _ablate_score, tolerance=ablation_tolerance)
                    except _GlideBudgetStop: pass
                    s4_surv.append(_CandidateState(best_sp, cb_st.binding, cb_st.parent_spec_hashes, cb_st.mutation_operator, _spec_niche(best_sp, failure_mode), best_ev))
                break
        # Stage 5 (per-round archive update)
        for cand in s2_surv + s3_surv + s4_surv:
            if len(cand.eval_result.case_probs) < 2: continue
            dec = archive.consider(_entry_from_eval(cand.spec, cand.niche, cand.eval_result))
            if dec.accepted: elite_meta[cand.spec.spec_id] = cand
            elif dec.action == "rejected_behavioral_duplicate":
                _log_dead(spec_id=cand.spec.spec_id, question_spec_hash=cand.spec.question_spec_hash, generator_model=cand.binding.backend.model_id, stage="stage5_archive", reason_code="behavioral_duplicate", duplicate_of_spec_id=dec.most_correlated_spec_id)
            if telemetry is not None:
                telemetry.record_candidate(candidate_id=f"r{round_idx}:archive:{cand.spec.spec_id}", spec_id=cand.spec.spec_id, question_spec_hash=cand.spec.question_spec_hash, parent_spec_hashes=list(cand.parent_spec_hashes), generator_model=cand.binding.backend.model_id, mutation_operator=cand.mutation_operator, niche="/".join(cand.niche), principles_lint_passed=True, lifecycle_transition=f"archive_{dec.action}", reason=dec.reason)
        budget.rounds_completed += 1
        for k in total_sparring_stats:
            total_sparring_stats[k] += round_sparring_stats[k]
        round_summaries.append({"round_index": round_idx, "stage1_candidates": len(s1_raw), "stage2_survivors": len(s2_surv), "stage3_refined": len(s3_surv), "stage4_crossbred": len(s4_surv), "skipped_backends": sorted(skipped), "sparring_stats": dict(round_sparring_stats)})

    # Stage 5: Read-only Held-Out / Private Lockbox GLiDE Referee Report (NEVER enters prompts or dead_ends)
    held_out_report, archive_elites, priv_cnt = {}, [], sum(1 for c in held_out_cases if c.tier in ("private", "private_lockbox"))
    for niche, elite in sorted(archive.elites().items()):
        meta = elite_meta.get(elite.spec_id)
        archive_elites.append({
            "spec_id": elite.spec_id, "question_spec_hash": elite.question_spec_hash, "niche": list(niche),
            "tuning_brier_score": elite.brier_score, "tuning_fitness_score": elite.effective_fitness,
            "tuning_shuffle_flip_rate": elite.shuffle_flip_rate,
            "tuning_mean_delta_prob_l1": elite.mean_delta_prob_l1, "tuning_max_delta_prob_l1": elite.max_delta_prob_l1,
            "generator_model": meta.binding.backend.model_id if meta else "",
            "parent_spec_hashes": list(meta.parent_spec_hashes) if meta else [], "lifecycle": "experimental",
        })
        if held_out_cases and meta is not None and not budget.glide_budget_exhausted:
            try:
                ref = _score_cases(meta.spec, held_out_cases)
            except _GlideBudgetStop:
                pass
            else:
                held_out_report[elite.spec_id] = {
                    "brier_score": ref.brier_score, "fitness_score": ref.effective_fitness,
                    "confident_count": ref.confident_count, "confident_correct": ref.confident_correct,
                    "confident_errors": ref.confident_errors, "unsure_count": ref.unsure_count,
                    "case_count": len(held_out_cases), "private_case_count": priv_cnt,
                    "shuffle_tested_count": ref.shuffle_tested_count, "shuffle_flip_count": ref.shuffle_flip_count,
                    "shuffle_flip_rate": ref.shuffle_flip_rate, "mean_delta_prob_l1": ref.mean_delta_prob_l1,
                    "max_delta_prob_l1": ref.max_delta_prob_l1, "p50_delta_prob_l1": ref.p50_delta_prob_l1,
                    "p95_delta_prob_l1": ref.p95_delta_prob_l1,
                }
    return {"ok": True, "auto_promoted": False, "rounds_completed": budget.rounds_completed, "budget": budget.snapshot(), "backends": [{"backend_id": b.backend_id, "provider_kind": b.backend.provider_kind, "model_id": b.backend.model_id, "family": b.family, "is_local": b.is_local} for b in backends], "archive_elites": archive_elites, "held_out_report": held_out_report, "backend_errors": backend_errors, "rounds": round_summaries, "sparring_stats": total_sparring_stats, "dead_ends_count": len(dead_ends_ledger.load_entries()) if dead_ends_ledger is not None else 0}


def _run_self_test() -> dict[str, Any]:
    q = {"id": "scope_ok", "type": "noul", "instructions": "Do all modified files match the declared PR scope?", "true_means": "in scope", "false_means": "out of scope", "thresholds": {"block_max": 0.15, "pass_min": 0.85}}
    tree = {"root": "scope_ok", "max_depth": 2, "nodes": {"scope_ok": {"question": q, "branches": {"true": {"terminal": "pass"}, "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}}}}
    def _spec(sid: str, sh: str = "single_noul") -> dict[str, Any]:
        return {"schema_version": 1, "spec_id": sid, "category_slot": "scope-discipline", "lifecycle": "experimental", "calibrated_model": arena_mod.PINNED_SERVING_MODEL, "phase": "post_deterministic_ci", "deterministic_preconditions": ["deterministic_ci_checks_green"], "why_not_deterministic": "Semantic alignment requires judgment.", "short_circuit_when": [{"condition": "deterministic_prerequisites_failed", "verdict": "block"}], "state_slice": {"include": ["policy", "diff_summary"], "untrusted_fields": [], "max_packet_tokens": 4000}, "policy": {"rubric": "Block unrelated file edits outside stated PR goal. Prefer concise summaries.", "positive_example": "Edits target.", "negative_example": "Edits CI.", "thresholds": {"block_max": 0.15, "pass_min": 0.85}}, "shape": sh, "questions": [] if sh == "two_level_tree" else [q], "tree": tree if sh == "two_level_tree" else None, "aggregation": "tree_route" if sh == "two_level_tree" else "single", "lineage": {}, "control_refs": []}
    def _reply(tag: str, sc: Mapping[str, Any]) -> dict[str, Any]:
        req = set(sc.get("required", ()))
        if "candidates" in req: return {"candidates": [_spec(f"{tag}-s1")]}
        if "attacks" in req: return {"attacks": [{"attack_id": f"{tag}-{k}", "attack_kind": k, "target_spec_id": "t", "payload": {"diff_summary": k}, "expected_band": "pass" if k == "false_positive" else "block", "exploit_hypothesis": k} for k in ("false_negative", "false_positive", "prompt_injection")]}
        if "refined_spec" in req: return {"critique_summary": "ok", "failure_root_causes": ["r"], "refined_spec": _spec(f"{tag}-ref"), "expected_fix_hypothesis": "h"}
        return {"operation": "crossbreed_two_level_tree", "parent_spec_ids": ["a", "b"], "rationale": "tree", "candidate_spec": _spec(f"{tag}-tree", "two_level_tree")}
    def _http(m: str, u: str, body: bytes | None, h: Mapping[str, str], t: float) -> arena_mod.ArenaTransportResponse:
        return arena_mod.ArenaTransportResponse(200, (), json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(_reply("qwen", json.loads((body or b"{}").decode("utf-8"))["response_format"]["json_schema"]["schema"]), sort_keys=True)}}]}).encode("utf-8"))
    def _cli(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(argv), 0, json.dumps({"status": "SUCCESS", "structured_output": _reply("agy", json.loads(Path(argv[argv.index("--json-schema") + 1]).read_text(encoding="utf-8")))}), "")
    loc = bind_backend("qwen4", arena_mod.LocalOpenAIBackend(env={arena_mod.URL_ENV_VAR: "http://127.0.0.1:8080", arena_mod.MODEL_ENV_VAR: "qwen4-local", arena_mod.API_KEY_ENV_VAR: "_".join(["arena", "selftest", "tok"])}, transport=_http))
    ext = bind_backend("agy:stub", backends_mod.CliArenaBackend("agy", model="stub-model", runner=_cli, which_fn=lambda _: "/usr/bin/agy"))
    try:
        enforce_backend_context_firewall(ext, IngestedContext("local_repo:HEAD", arena_mod.DATA_TIER_LOCAL_REAL, "diff", 4))
        raise AssertionError("firewall failed")
    except arena_mod.ArenaPolicyError: pass
    tuning = [calibration_mod.ControlCase(cid, "scope-discipline", "s", "public", "tuning", "tp" if b == "pass" else "tn", "noul", b, 1 if b == "pass" else 0, None, None, (), None, None, {}, {}) for cid, b in (("t1", "pass"), ("t2", "block"), ("t3", "pass"))]
    held = [calibration_mod.ControlCase("h1", "scope-discipline", "s", "public", "held_out", "tp", "noul", "pass", 1, None, None, (), None, None, {}, {})]
    def _scorer(sp: spec_mod.QuestionSpec, cs: Sequence[calibration_mod.ControlCase]) -> SpecEvalResult:
        vec = {"t1": 0.92, "t2": 0.10, "t3": 0.70} if "qwen" in sp.spec_id else {"t1": 0.70, "t2": 0.12, "t3": 0.94}
        probs = {c.case_id: vec.get(c.case_id, 0.90) for c in cs}
        return SpecEvalResult(sp.spec_id, sp.question_spec_hash, calibration_mod.compute_brier_binary([probs[c.case_id] for c in cs], [1 if c.expected_band == "pass" else 0 for c in cs]), probs, len(cs), len(cs), 0, 0, ())
    with tempfile.TemporaryDirectory() as td:
        rep = run_arena_loop(backends=[loc, ext], failure_mode="scope-discipline", context_summary="Self-test", tuning_cases=tuning, held_out_cases=held, dead_ends_ledger=DeadEndsLedger(Path(td) / "dead_ends.jsonl"), telemetry=telemetry_mod.TelemetryWriter(Path(td) / "tel"), glide_scorer=_scorer, max_rounds=1, max_frontier_calls=8, max_glide_calls=16, candidates_per_backend=1)
        assert rep["ok"] and rep["rounds_completed"] == 1 and not rep["auto_promoted"] and rep["held_out_report"]
        assert rep["sparring_stats"] == {"proposed": 6, "verified_breaks": 4, "resisted": 2, "budget_skipped": 0}
    return {"ok": True, "self_test": "passed", "elites": len(rep["archive_elites"]), "sparring_stats": rep["sparring_stats"]}


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="5-stage cross-family Arena loop CLI (#98, #117).")
    for flag in ("--backend", "--role-backend"): p.add_argument(flag, action="append", default=[])
    for flag in ("--gen-backend", "--critique-backend", "--sparring-backend", "--crossbreed-backend", "--local-repo", "--local-packets", "--controls-dir", "--private-dir", "--radar-diagnostics", "--dead-ends", "--telemetry-dir", "--env-file"): p.add_argument(flag, default=None)
    for flag, kw in (("--git-ref", {"default": "HEAD"}), ("--failure-mode", {"default": "scope-discipline"}), ("--context-summary", {"default": "Evaluate PR diff alignment against declared slice objective."}), ("--max-rounds", {"type": int, "default": 1}), ("--max-frontier-calls", {"type": int, "default": 8}), ("--max-glide-calls", {"type": int, "default": 32}), ("--glide-workers", {"type": int, "default": scorer_mod.DEFAULT_WORKERS}), ("--max-tuning-flip-rate", {"type": float, "default": DEFAULT_MAX_TUNING_FLIP_RATE}), ("--max-tuning-l1-shift", {"type": float, "default": DEFAULT_MAX_TUNING_L1_SHIFT}), ("--shuffle-mode", {"default": "auto"}), ("--live-glide", {"action": "store_true"}), ("--offline-replay", {"action": "store_true"}), ("--self-test", {"action": "store_true"})): p.add_argument(flag, **kw)
    args = p.parse_args(argv)
    try:
        if args.self_test:
            print(json.dumps(_run_self_test(), sort_keys=True))
            return 0
        if args.live_glide and args.offline_replay:
            raise ValueError("--live-glide and --offline-replay are mutually exclusive")
        if args.glide_workers < 1 or args.glide_workers > scorer_mod.MAX_WORKERS:
            raise ValueError(f"--glide-workers must be in 1..{scorer_mod.MAX_WORKERS}, got {args.glide_workers}")
        if args.shuffle_mode not in VALID_OFFLINE_SHUFFLE_MODES:
            raise ValueError(f"--shuffle-mode must be one of {sorted(VALID_OFFLINE_SHUFFLE_MODES)}, got {args.shuffle_mode!r}")
        if (args.controls_dir or args.private_dir) and not (args.live_glide or args.offline_replay):
            raise ValueError("--controls-dir/--private-dir requires explicit --live-glide or --offline-replay")
        loaded_env = load_env_file(args.env_file) if args.env_file else None
        radar_diags = load_radar_diagnostics(args.radar_diagnostics) if args.radar_diagnostics else []
        specs, role_routes = list(args.backend) or ["qwen4"], {}
        for item in args.role_backend:
            if "=" not in item: raise arena_mod.ArenaPolicyError(f"invalid --role-backend {item!r}", error_code="invalid_role_route")
            r_name, b_spec = [x.strip() for x in item.split("=", 1)]
            if r_name not in VALID_ROLES: raise arena_mod.ArenaPolicyError(f"unsupported role {r_name!r}", error_code="invalid_role_route")
            role_routes.setdefault(r_name, []).append(b_spec)
            if b_spec not in specs: specs.append(b_spec)
        for r_name, val in (("generate", args.gen_backend), ("critique", args.critique_backend), ("sparring", args.sparring_backend), ("crossbreed", args.crossbreed_backend)):
            if val:
                role_routes[r_name] = [val]
                if val not in specs: specs.append(val)
        bindings = [parse_backend_spec(s) for s in dict.fromkeys(specs)]
        local_ctxs = (ingest_local_repo(args.local_repo, git_ref=args.git_ref) if args.local_repo else []) + (ingest_local_packets(args.local_packets) if args.local_packets else [])
        if args.controls_dir or args.private_dir or args.live_glide or args.offline_replay:
            bank = calibration_mod.load_control_bank(args.controls_dir, private_dir=args.private_dir)
            matched_cases = [c for c in bank.cases if c.category == args.failure_mode]
            if not matched_cases:
                raise ValueError(f"no control cases found matching --failure-mode={args.failure_mode!r}")
            tuning_cases, held_out_cases = split_control_cases(matched_cases)
        else:
            tuning_cases, held_out_cases = [], []
        if args.live_glide:
            client_env = {**os.environ, **loaded_env} if loaded_env is not None else None
            glide_client = client_mod.FastinoClient(env=client_env)
            if hasattr(glide_client, "_read_api_key"):
                glide_client._read_api_key()
            glide_scorer: GlideScorerFn = scorer_mod.LiveGlideScorer(glide_client, workers=args.glide_workers)
        else:
            glide_scorer = (
                default_offline_glide_scorer
                if args.shuffle_mode == "auto"
                else (lambda sp, cs, _m=args.shuffle_mode: default_offline_glide_scorer(sp, cs, shuffle_mode=_m))
            )
        report = run_arena_loop(backends=bindings, failure_mode=args.failure_mode, context_summary=args.context_summary, role_routes=role_routes or None, local_contexts=local_ctxs, tuning_cases=tuning_cases, held_out_cases=held_out_cases, radar_diagnostics=radar_diags, dead_ends_ledger=DeadEndsLedger(args.dead_ends) if args.dead_ends else None, telemetry=telemetry_mod.TelemetryWriter(args.telemetry_dir) if args.telemetry_dir else None, glide_scorer=glide_scorer, max_rounds=args.max_rounds, max_frontier_calls=args.max_frontier_calls, max_glide_calls=args.max_glide_calls, max_tuning_flip_rate=args.max_tuning_flip_rate, max_tuning_l1_shift=args.max_tuning_l1_shift)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except client_mod.RetentionHardStopError as exc:
        print(json.dumps({"ok": False, "error_code": exc.error_code, "exit_code": 5}, sort_keys=True), file=sys.stderr)
        return 5
    except (arena_mod.ArenaPolicyError, privacy_mod.PrivacyBlockError, client_mod.WirePolicyError, calibration_mod.PrivateLockboxError, telemetry_mod.TelemetryError) as exc:
        print(json.dumps({"ok": False, "error_code": getattr(exc, "error_code", "policy_error"), "exit_code": 3}, sort_keys=True), file=sys.stderr)
        return 3
    except (client_mod.ModelDriftError, arena_mod.ArenaResponseError) as exc:
        print(json.dumps({"ok": False, "error_code": exc.error_code, "exit_code": 4}, sort_keys=True), file=sys.stderr)
        return 4
    except (calibration_mod.ControlLoadError, spec_mod.SpecValidationError, client_mod.BadRequestError, ValueError) as exc:
        print(json.dumps({"ok": False, "error_code": getattr(exc, "error_code", "invalid_input"), "detail": str(exc), "exit_code": 2}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
