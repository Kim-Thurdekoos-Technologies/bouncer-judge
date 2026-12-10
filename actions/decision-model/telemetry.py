"""Five-stream append-only NDJSON telemetry writer with privacy & permission enforcement."""

from __future__ import annotations

import json
import math
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

try:
    from . import privacy
except ImportError:  # pragma: no cover - direct sys.path import
    import privacy  # type: ignore[no-redef]

SCHEMA_VERSION, TELEMETRY_EXIT_CODE = 1, 3
STREAMS = frozenset({"runs", "inferences", "controls", "outcomes", "candidates"})
FORBIDDEN_KEYS = frozenset({"raw_diff", "diff_text", "api_key", "fastino_api_key", "secret", "prompt_text"})
RESERVED_ENVELOPE_KEYS = frozenset({"schema_version", "stream", "recorded_at"})
PathLike = Union[str, Path]


class TelemetryError(ValueError):
    """Fail-closed error on unsafe paths, forbidden keys, or invalid telemetry payloads."""
    exit_code: int = TELEMETRY_EXIT_CODE


def _check_forbidden_keys(node: Any) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str) and k.strip().lower() in FORBIDDEN_KEYS:
                raise TelemetryError(f"forbidden raw/secret telemetry key refused: {k!r}")
            _check_forbidden_keys(v)
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        for item in node:
            _check_forbidden_keys(item)


def compute_prob_stats(
    probs: Mapping[str, Any], *, question_type: str, score_levels: Sequence[str] | None = None
) -> dict[str, Any]:
    """Compute validated probs dict, Shannon entropy (bits), margin, and score moments."""
    if not isinstance(probs, Mapping) or not probs:
        raise TelemetryError("probs must be a non-empty mapping")
    clean: dict[str, float] = {}
    for k, v in probs.items():
        if not isinstance(k, str) or not k.strip() or isinstance(v, bool) or not isinstance(v, (int, float)):
            raise TelemetryError(f"invalid probs entry: {k!r}")
        fv = float(v)
        if not math.isfinite(fv) or fv < 0.0 or fv > 1.0:
            raise TelemetryError(f"probs[{k!r}]={fv} out of [0.0, 1.0]")
        clean[k] = fv
    total = sum(clean.values())
    if abs(total - 1.0) > 1e-2:
        raise TelemetryError(f"probs must sum to ~1.0 (got {total:.6f})")

    vals = sorted(clean.values(), reverse=True)
    raw_entropy = -sum(p * math.log2(p) for p in vals if p > 0.0)
    stats: dict[str, Any] = {
        "probs": clean,
        "entropy": 0.0 if raw_entropy == 0.0 else raw_entropy,
        "margin": (vals[0] - vals[1]) if len(vals) >= 2 else vals[0],
    }
    if question_type == "score":
        if score_levels is not None:
            lvs = [str(lv) for lv in score_levels]
            if len(lvs) != len(set(lvs)) or set(lvs) != set(clean.keys()):
                raise TelemetryError("score_levels must uniquely match probs keys without duplicates")
            pairs = [(float(i), clean[lv]) for i, lv in enumerate(lvs)]
        else:
            try:
                parsed = [(float(k), p) for k, p in clean.items()]
                pairs = parsed if all(math.isfinite(x) for x, _ in parsed) else [(float(i), p) for i, p in enumerate(clean.values())]
            except ValueError:
                pairs = [(float(i), p) for i, p in enumerate(clean.values())]
        expected = sum(x * p for x, p in pairs)
        stats["expected_level"] = expected
        stats["std_dev"] = math.sqrt(max(0.0, sum(((x - expected) ** 2) * p for x, p in pairs)))
    return stats


def _open_dir_nofollow(path: Union[str, Path], *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags)
    except OSError as exc:
        raise TelemetryError(f"telemetry directory must be a real non-symlink directory: {path}") from exc
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise TelemetryError(f"telemetry path is not a directory: {path}")
    except Exception:
        os.close(fd)
        raise
    return fd


def _open_secure_dir_fd(base_dir: Path) -> int:
    """Safely create (if missing) and open base_dir with O_DIRECTORY|O_NOFOLLOW and mode 0700."""
    target = Path(os.path.abspath(base_dir))
    missing: list[str] = []
    anc = target
    while not os.path.lexists(anc):
        parent = anc.parent
        if parent == anc:
            break
        missing.append(anc.name)
        anc = parent

    p = anc
    while p != p.parent:
        try:
            pst = os.lstat(p)
        except OSError as exc:
            raise TelemetryError(f"telemetry ancestor unreadable: {p}") from exc
        if stat.S_ISLNK(pst.st_mode) and str(p) not in ("/var", "/tmp", "/etc"):
            raise TelemetryError(f"telemetry ancestor must not be a symlink: {p}")
        p = p.parent

    cur_fd = _open_dir_nofollow(anc)
    try:
        for seg in reversed(missing):
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise TelemetryError(f"failed creating telemetry directory segment {seg!r}: {exc}") from exc
            next_fd = _open_dir_nofollow(seg, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            os.fchmod(cur_fd, 0o700)
        os.fchmod(cur_fd, 0o700)
    except Exception:
        os.close(cur_fd)
        raise
    return cur_fd


class TelemetryWriter:
    """Append-only 5-stream NDJSON writer enforcing 0700/0600 modes, O_NOFOLLOW, and privacy scan."""

    def __init__(self, base_dir: PathLike, *, policy_path: Path | None = None) -> None:
        self._base_dir, self._policy_path = Path(base_dir), policy_path
        dir_fd = _open_secure_dir_fd(self._base_dir)
        os.close(dir_fd)

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def stream_path(self, stream: str) -> Path:
        if stream not in STREAMS:
            raise TelemetryError(f"unknown telemetry stream {stream!r}; expected one of {sorted(STREAMS)}")
        return self._base_dir / f"{stream}.jsonl"

    def write_record(self, stream: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Validate, privacy-scan, and append a single NDJSON record to <base_dir>/<stream>.jsonl."""
        path = self.stream_path(stream)
        if not isinstance(payload, Mapping):
            raise TelemetryError("telemetry payload must be a mapping")
        record: dict[str, Any] = {
            **dict(payload),
            "schema_version": SCHEMA_VERSION,
            "stream": stream,
            "recorded_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        _check_forbidden_keys(record)
        try:
            line = (json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise TelemetryError(f"telemetry record is not JSON-serializable: {exc}") from exc
        privacy.scan_outbound_bytes(line, policy_path=self._policy_path)
        fname = f"{stream}.jsonl"
        dir_fd = _open_secure_dir_fd(self._base_dir)
        fd = -1
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(fname, flags, 0o600, dir_fd=dir_fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise TelemetryError(f"telemetry target is not a regular file: {path}")
            os.fchmod(fd, 0o600)
            view, off = memoryview(line), 0
            while off < len(view):
                n = os.write(fd, view[off:])
                if n <= 0:
                    raise TelemetryError(f"short write to telemetry stream: {path}")
                off += n
        except TelemetryError:
            raise
        except OSError as exc:
            raise TelemetryError(f"failed writing telemetry stream {path}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)
        return record

    def _emit(self, stream: str, fields: dict[str, Any], extra: Mapping[str, Any] | None) -> dict[str, Any]:
        if extra is not None:
            if not isinstance(extra, Mapping):
                raise TelemetryError("extra must be a mapping")
            protected = set(fields.keys()) | RESERVED_ENVELOPE_KEYS
            overlap = sorted(str(k) for k in extra if str(k) in protected)
            if overlap:
                raise TelemetryError(f"extra cannot overwrite core/reserved telemetry fields: {', '.join(overlap)}")
            fields.update(extra)
        return self.write_record(stream, fields)

    def record_run(
        self, *, run_id: str, repo: str, pr_number: int, base_sha: str, head_sha: str, candidate_tree: str,
        judge_git_sha: str, slicing_spec_id: str, slicing_spec_hash: str, packet_hash: str,
        raw_diff_bytes: int, packet_bytes: int, packet_tokens_est: int, was_truncated: bool,
        dropped_file_count: int, fallback_reason: str | None, files_changed: int, lines_added: int,
        lines_deleted: int, author_kind: str, deterministic_checks_status: str,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._emit("runs", {
            "run_id": run_id, "repo": repo, "pr_number": int(pr_number), "base_sha": base_sha, "head_sha": head_sha,
            "candidate_tree": candidate_tree, "judge_git_sha": judge_git_sha, "slicing_spec_id": slicing_spec_id,
            "slicing_spec_hash": slicing_spec_hash, "packet_hash": packet_hash, "raw_diff_bytes": int(raw_diff_bytes),
            "packet_bytes": int(packet_bytes), "packet_tokens_est": int(packet_tokens_est),
            "was_truncated": bool(was_truncated), "dropped_file_count": int(dropped_file_count),
            "fallback_reason": fallback_reason, "files_changed": int(files_changed), "lines_added": int(lines_added),
            "lines_deleted": int(lines_deleted), "author_kind": author_kind,
            "deterministic_checks_status": deterministic_checks_status,
        }, extra)

    def record_inference(
        self, *, prediction_id: str, run_id: str, packet_hash: str, spec_id: str, question_spec_hash: str,
        question_id: str, question_type: str, serving_model_id: str, retention_header: str, request_id: str,
        probs: Mapping[str, float], execution_mode: str, thresholds_applied: Mapping[str, Any],
        hardened_decision: str, abstained: bool, latency_ms: float, http_status: int, retry_count: int,
        input_tokens: int, cost_microcents: int, score_levels: Sequence[str] | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        stats = compute_prob_stats(probs, question_type=question_type, score_levels=score_levels)
        return self._emit("inferences", {
            "prediction_id": prediction_id, "run_id": run_id, "packet_hash": packet_hash, "spec_id": spec_id,
            "question_spec_hash": question_spec_hash, "question_id": question_id, "question_type": question_type,
            "serving_model_id": serving_model_id, "retention_header": retention_header, "request_id": request_id,
            **stats, "execution_mode": execution_mode, "thresholds_applied": dict(thresholds_applied),
            "hardened_decision": hardened_decision, "abstained": bool(abstained), "latency_ms": float(latency_ms),
            "http_status": int(http_status), "retry_count": int(retry_count), "input_tokens": int(input_tokens),
            "cost_microcents": int(cost_microcents),
        }, extra)

    def record_control(
        self, *, control_event_id: str, prediction_id: str, baseline_prediction_id: str, run_id: str,
        control_kind: str, perturbation_spec_hash: str, expected_relation: str, delta_prob_l1: float,
        decision_flipped: bool, relation_satisfied: bool, extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._emit("controls", {
            "control_event_id": control_event_id, "prediction_id": prediction_id,
            "baseline_prediction_id": baseline_prediction_id, "run_id": run_id, "control_kind": control_kind,
            "perturbation_spec_hash": perturbation_spec_hash, "expected_relation": expected_relation,
            "delta_prob_l1": float(delta_prob_l1), "decision_flipped": bool(decision_flipped),
            "relation_satisfied": bool(relation_satisfied),
        }, extra)

    def record_outcome(
        self, *, outcome_id: str, prediction_id: str, repo: str, pr_number: int, head_sha: str,
        label_source: str, label_value: str, label_reliability: float, reason_code: str,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._emit("outcomes", {
            "outcome_id": outcome_id, "prediction_id": prediction_id, "repo": repo, "pr_number": int(pr_number),
            "head_sha": head_sha, "label_source": label_source, "label_value": label_value,
            "label_reliability": float(label_reliability), "reason_code": reason_code,
        }, extra)

    def record_candidate(
        self, *, candidate_id: str, spec_id: str, question_spec_hash: str, parent_spec_hashes: Sequence[str],
        generator_model: str, mutation_operator: str, niche: str, principles_lint_passed: bool,
        lifecycle_transition: str, reason: str, extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._emit("candidates", {
            "candidate_id": candidate_id, "spec_id": spec_id, "question_spec_hash": question_spec_hash,
            "parent_spec_hashes": list(parent_spec_hashes), "generator_model": generator_model,
            "mutation_operator": mutation_operator, "niche": niche,
            "principles_lint_passed": bool(principles_lint_passed),
            "lifecycle_transition": lifecycle_transition, "reason": reason,
        }, extra)
