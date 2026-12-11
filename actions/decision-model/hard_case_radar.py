#!/usr/bin/env python3
"""Permutation-sensitivity hard-case radar and privacy-safe control-bank nomination miner (#109)."""

from __future__ import annotations

import argparse
import json
import math
import os
import stat
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence, Union

try:
    from . import arena as arena_mod, arena_loop as arena_loop_mod, calibration as calibration_mod, privacy as privacy_mod, telemetry as telemetry_mod
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import arena as arena_mod, arena_loop as arena_loop_mod, calibration as calibration_mod, privacy as privacy_mod, telemetry as telemetry_mod  # type: ignore[no-redef]

SCHEMA_VERSION, INPUT_EXIT_CODE, POLICY_EXIT_CODE = 1, 2, 3
DEFAULT_MIN_L1_SHIFT, DEFAULT_LOW_MARGIN_MAX, DEFAULT_TOP_K = calibration_mod.DEFAULT_L1_HIGH_MIN, 0.25, calibration_mod.DEFAULT_RADAR_TOP_K
FORBIDDEN_KEYS = telemetry_mod.FORBIDDEN_KEYS | frozenset({"patch", "raw_diff_dump"})
_TIER_KEYS, _BAND_VALUES = frozenset({"tier", "data_tier", "source_tier"}), frozenset({"pass", "block", "unsure"})
_UNCERTAIN_CHOICES, _SAFE_SYMLINKS = frozenset({"uncertain", "needs_more_info"}), frozenset({"/var", "/tmp", "/etc"})
_FW_KEYS = ("source_split", "source_tier", "data_tier", "is_private", "private_lockbox", "lockbox")
_COPY_KEYS = (
    "case_id", "category", "spec_id", "question_id", "question_type", "kind", "packet_hash",
    "expected_band", "expected_choice", "predicted_band", "predicted_choice", "shuffled_band", "shuffled_choice", "control_kind",
)
_STREAMS = ("controls", "inferences", "outcomes")
PathLike = Union[str, Path]


class RadarError(ValueError):
    exit_code: int = INPUT_EXIT_CODE

    def __init__(self, message: str, *, error_code: str = "radar_error", exit_code: int | None = None) -> None:
        self.exit_code, self.error_code = (self.exit_code if exit_code is None else exit_code), error_code
        super().__init__(message)


class RadarInputError(RadarError):
    """Exit 2: missing/malformed telemetry/report inputs or invalid parameters."""
    exit_code: int = INPUT_EXIT_CODE


class RadarPolicyError(RadarError):
    """Exit 3: 3-tier split firewall, symlink, forbidden key, privacy, or write-target refusal."""
    exit_code: int = POLICY_EXIT_CODE


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant refused: {token!r}")


def _finite_float(val: Any, name: str, lo: float, hi: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise RadarInputError(f"{name} must be finite in [{lo}, {hi}], got {val!r}", error_code="invalid_number")
    try:
        fv = float(val)
    except OverflowError as exc:
        raise RadarInputError(f"{name} overflowed float", error_code="invalid_number") from exc
    if not math.isfinite(fv) or not (lo <= fv <= hi):
        raise RadarInputError(f"{name} must be finite in [{lo}, {hi}], got {val!r}", error_code="invalid_number")
    return fv


def _int_ge(val: Any, name: str, minimum: int = 0) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < minimum:
        raise RadarInputError(f"{name} must be int >= {minimum}, got {val!r}", error_code="invalid_int")
    return int(val)


def _assert_no_forbidden_payload(node: Any, context: str) -> None:
    if isinstance(node, Mapping):
        for k, v in node.items():
            key = k.strip().lower() if isinstance(k, str) else ""
            if key in FORBIDDEN_KEYS:
                raise RadarPolicyError(f"forbidden key {k!r} refused in {context}", error_code="forbidden_key")
            if key in _TIER_KEYS and isinstance(v, str) and v.strip().lower() == arena_mod.DATA_TIER_LOCAL_REAL:
                raise RadarPolicyError(f"forbidden local_real tier refused in {context}", error_code="forbidden_data_tier")
            _assert_no_forbidden_payload(v, context)
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes, bytearray)):
        for item in node:
            _assert_no_forbidden_payload(item, context)


def _check_ancestors_no_symlink(path: Path) -> None:
    cur = Path(os.path.abspath(path))
    while not os.path.lexists(cur) and cur != cur.parent:
        cur = cur.parent
    while cur != cur.parent:
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise RadarPolicyError(f"ancestor unreadable: {cur}", error_code="unsafe_path") from exc
        if stat.S_ISLNK(st.st_mode) and str(cur) not in _SAFE_SYMLINKS:
            raise RadarPolicyError(f"symlink ancestor refused: {cur}", error_code="symlink_refused")
        cur = cur.parent


def _read_text_nofollow(path: Path, *, dir_fd: int | None = None, optional: bool = False) -> str | None:
    if dir_fd is None:
        _check_ancestors_no_symlink(path)
    target: Union[str, Path] = path.name if dir_fd is not None else path
    try:
        st = os.lstat(target, dir_fd=dir_fd) if dir_fd is not None else os.lstat(path)
    except FileNotFoundError as exc:
        if optional:
            return None
        raise RadarInputError(f"input not found: {path}", error_code="missing_input") from exc
    except OSError as exc:
        raise RadarInputError(f"input unreadable: {path}", error_code="unreadable_input") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RadarPolicyError(f"symlink/non-regular input refused: {path}", error_code="symlink_refused")
    fd = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(path, flags)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RadarPolicyError(f"not a regular file: {path}", error_code="symlink_refused")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read()
    except RadarError:
        raise
    except UnicodeDecodeError as exc:
        raise RadarInputError(f"invalid UTF-8 in {path}: {exc}", error_code="invalid_utf8") from exc
    except OSError as exc:
        raise RadarPolicyError(f"safe read failed for {path}: {exc}", error_code="symlink_refused") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _scan_json_bytes(payload: Mapping[str, Any], *, policy_path: Path | None = None, context: str) -> bytes:
    _assert_no_forbidden_payload(payload, context)
    try:
        raw = (json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise RadarInputError(f"payload is not JSON-serializable: {exc}", error_code="invalid_json") from exc
    try:
        privacy_mod.scan_outbound_bytes(raw, policy_path=policy_path)
    except privacy_mod.PrivacyBlockError as exc:
        raise RadarPolicyError(str(exc), error_code=exc.error_code) from exc
    return raw


def write_json_secure(
    path: PathLike, payload: Mapping[str, Any], *, policy_path: Path | None = None,
    private_dir: PathLike | None = None, controls_dir: PathLike | None = None,
) -> Path:
    """Privacy-scan and write JSON output with O_NOFOLLOW, 0700 parent dir, and 0600 file mode."""
    target = Path(path)
    forbidden = [
        calibration_mod.DEFAULT_CONTROLS_DIR, calibration_mod.DEFAULT_PRIVATE_LOCKBOX_DIR,
        Path.home() / ".config" / "bouncer-judge" / "private-eval",
        *(root / "evals" / "controls" for root in calibration_mod._detect_git_roots()),
        *([Path(private_dir)] if private_dir is not None else []), *([Path(controls_dir)] if controls_dir is not None else []),
    ]
    t_paths = (Path(os.path.abspath(target)), Path(os.path.realpath(target)))
    if any(tc == fc or fc in tc.parents for fdir in dict.fromkeys(forbidden) for tc in t_paths for fc in (Path(os.path.abspath(fdir)), Path(os.path.realpath(fdir)))):
        raise RadarPolicyError(f"refusing write inside evals/controls or lockbox: {target}", error_code="forbidden_write_target")
    raw = _scan_json_bytes(payload, policy_path=policy_path, context=f"output:{target.name}")
    if os.path.lexists(target) and (stat.S_ISLNK(os.lstat(target).st_mode) or not stat.S_ISREG(os.lstat(target).st_mode)):
        raise RadarPolicyError(f"output must be regular non-symlink file: {target}", error_code="symlink_refused")
    try:
        dir_fd = telemetry_mod._open_secure_dir_fd(target.parent)
    except telemetry_mod.TelemetryError as exc:
        raise RadarPolicyError(str(exc), error_code="symlink_refused") from exc
    fd = -1
    try:
        fd = os.open(target.name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RadarPolicyError(f"output is not regular file: {target}", error_code="symlink_refused")
        os.fchmod(fd, 0o600)
        view, off = memoryview(raw), 0
        while off < len(view):
            n = os.write(fd, view[off:])
            if n <= 0:
                raise OSError("short write")
            off += n
    except RadarError:
        raise
    except OSError as exc:
        raise RadarPolicyError(f"safe write failed for {target}: {exc}", error_code="write_failed") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)
    return target


def load_telemetry_streams(telemetry_dir: PathLike) -> dict[str, list[dict[str, Any]]]:
    """Load controls.jsonl, inferences.jsonl, and optional outcomes.jsonl with O_NOFOLLOW & key checks."""
    base = Path(telemetry_dir)
    _check_ancestors_no_symlink(base)
    try:
        st0 = os.lstat(base)
    except FileNotFoundError as exc:
        raise RadarInputError(f"telemetry dir not found: {base}", error_code="missing_input") from exc
    except OSError as exc:
        raise RadarInputError(f"telemetry dir unreadable: {base}", error_code="unreadable_input") from exc
    if stat.S_ISLNK(st0.st_mode) or not stat.S_ISDIR(st0.st_mode):
        raise RadarPolicyError(f"telemetry dir must be non-symlink dir: {base}", error_code="symlink_refused")
    try:
        dir_fd = os.open(base, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise RadarPolicyError(f"cannot open telemetry dir safely: {base}", error_code="symlink_refused") from exc
    streams: dict[str, list[dict[str, Any]]] = {name: [] for name in _STREAMS}
    found_core = False
    try:
        for name in _STREAMS:
            fpath = base / f"{name}.jsonl"
            text = _read_text_nofollow(fpath, dir_fd=dir_fd, optional=True)
            if text is None:
                continue
            found_core = found_core or name in ("controls", "inferences")
            for lineno, line in ((i, ln.strip()) for i, ln in enumerate(text.splitlines(), 1) if ln.strip()):
                try:
                    rec = json.loads(line, parse_constant=_reject_non_finite)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise RadarInputError(f"{fpath}:{lineno}: invalid JSON: {exc}", error_code="invalid_json") from exc
                if not isinstance(rec, dict):
                    raise RadarInputError(f"{fpath}:{lineno}: record must be JSON object", error_code="invalid_json")
                _assert_no_forbidden_payload(rec, f"{name}.jsonl:{lineno}")
                streams[name].append(rec)
    finally:
        os.close(dir_fd)
    if not found_core:
        raise RadarInputError(f"{base} must contain controls.jsonl and/or inferences.jsonl", error_code="missing_telemetry_streams")
    return streams


def load_calibration_report(report_path: PathLike) -> dict[str, Any]:
    """Load a CalibrationReport JSON file with O_NOFOLLOW and forbidden-key validation."""
    path = Path(report_path)
    text = _read_text_nofollow(path, optional=False)
    assert text is not None
    try:
        data = json.loads(text, parse_constant=_reject_non_finite)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RadarInputError(f"{path}: invalid JSON: {exc}", error_code="invalid_json") from exc
    if not isinstance(data, dict) or not any(k in data for k in ("case_summaries", "tuning_sensitivity_radar")):
        raise RadarInputError(f"{path}: not a CalibrationReport JSON object", error_code="invalid_calibration_report")
    _assert_no_forbidden_payload(data, f"calibration_report:{path.name}")
    return data


def _margin_from_probs(probs: Any) -> float | None:
    if not isinstance(probs, Mapping) or not probs:
        return None
    vals = [float(v) for v in probs.values() if not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(float(v))]
    if len(vals) != len(probs):
        return None
    vals.sort(reverse=True)
    return max(0.0, min(1.0, (vals[0] - vals[1]) if len(vals) >= 2 else vals[0]))


def _is_uncertain_undercalibrated(ev: Mapping[str, Any]) -> bool:
    if ev.get("uncertain_undercalibrated") is True:
        return True
    exp_b, pred_b = str(ev.get("expected_band") or "").strip().lower(), str(ev.get("predicted_band") or ev.get("hardened_decision") or "").strip().lower()
    exp_c, pred_c = str(ev.get("expected_choice") or "").strip().lower(), str(ev.get("predicted_choice") or "").strip().lower()
    abstained = bool(ev.get("abstained")) or pred_b == "unsure" or pred_c in _UNCERTAIN_CHOICES
    if exp_b == "unsure" or exp_c in _UNCERTAIN_CHOICES:
        return (pred_b != "unsure" and pred_c not in _UNCERTAIN_CHOICES) or (bool(exp_c) and bool(pred_c) and pred_c != exp_c)
    return abstained


def _score_and_reasons(ev: Mapping[str, Any], min_l1: float, low_m: float) -> tuple[float, list[str]]:
    raw_dl1 = ev.get("delta_prob_l1")
    dl1 = _finite_float(0.0 if raw_dl1 is None else raw_dl1, "delta_prob_l1", 0.0, 2.0)
    raw_rel = ev.get("label_reliability")
    rel = _finite_float(1.0 if raw_rel is None else raw_rel, "label_reliability", 0.0, 1.0)
    mg = _finite_float(ev["margin"], "margin", 0.0, 1.0) if ev.get("margin") is not None else None
    raw_flips, raw_perms = ev.get("flipped_permutations"), ev.get("permutations_tested")
    flips = _int_ge(0 if raw_flips is None else raw_flips, "flipped_permutations")
    perms = max(1, _int_ge(1 if raw_perms is None else raw_perms, "permutations_tested"))
    reasons, score = [], 0.0
    if bool(ev.get("decision_flipped")) or flips > 0:
        reasons.append("permutation_flip")
        score += 1000.0 + 50.0 * min(1.0, max(1, flips) / perms)
    if dl1 >= min_l1:
        reasons.append("high_l1_shift")
        score += 100.0 + min(40.0, 20.0 * dl1)
    elif dl1 > 0.0:
        score += min(0.9, 0.45 * dl1)
    if bool(ev.get("human_override")):
        reasons.append("human_override_disagreement")
        score += 20.0 + 5.0 * rel
    if mg is not None and mg <= low_m:
        reasons.append("low_margin")
        score += 1.0 + 4.0 * (1.0 - mg / max(low_m, 1e-6))
    if _is_uncertain_undercalibrated(ev):
        reasons.append("uncertain_undercalibrated")
        score += 5.0
    return round(score, 6), reasons


def compute_fragility_score(
    event: Mapping[str, Any] | None = None, *, decision_flipped: bool = False, delta_prob_l1: float = 0.0,
    human_override: bool = False, margin: float | None = None, uncertain_undercalibrated: bool = False,
    flipped_permutations: int = 0, permutations_tested: int = 1, label_reliability: float = 1.0,
    min_l1_shift: float = DEFAULT_MIN_L1_SHIFT, low_margin_max: float = DEFAULT_LOW_MARGIN_MAX,
) -> float:
    """Rank fragility: permutation flips > high L1 shift > human override > low-margin/uncertain."""
    min_l1, low_m = _finite_float(min_l1_shift, "min_l1_shift", 0.0, 2.0), _finite_float(low_margin_max, "low_margin_max", 0.0, 1.0)
    if event is not None:
        if not isinstance(event, Mapping):
            raise RadarInputError("event must be a mapping", error_code="invalid_event")
        ev = {**dict(event), **({"uncertain_undercalibrated": True} if uncertain_undercalibrated else {})}
    else:
        ev = {"decision_flipped": decision_flipped, "delta_prob_l1": delta_prob_l1, "human_override": human_override, "margin": margin, "uncertain_undercalibrated": uncertain_undercalibrated, "flipped_permutations": flipped_permutations, "permutations_tested": permutations_tested, "label_reliability": label_reliability}
    return _score_and_reasons(ev, min_l1, low_m)[0]


def _merge_label(a: Any, b: Any, *, safe_default: str, is_tier: bool = False) -> str:
    vals = [s for v in (a, b) if (s := str(v or "").strip().lower()) and s != "unspecified"]
    for v in vals:
        if v in arena_mod.FORBIDDEN_ARENA_SPLITS or (is_tier and ("private" in v or "lockbox" in v)):
            return v
    return (vals[0] if vals[0] != safe_default else vals[1]) if (len(vals) == 2 and vals[0] != vals[1]) else (vals[0] if vals else "unspecified")


def _dedup_key(rec: Mapping[str, Any], fallback: str) -> str:
    if cid := str(rec.get("case_id") or "").strip():
        return f"case:{cid}"
    if pkt := str(rec.get("packet_hash") or "").strip():
        return f"pkt:{pkt}:{str(rec.get('spec_id') or rec.get('category') or '').strip()}:{str(rec.get('question_id') or '').strip()}"
    return f"pred:{fallback}"


def _merge_candidate(bucket: dict[str, dict[str, Any]], key: str, patch: Mapping[str, Any], source: str) -> None:
    raw_dl1 = patch.get("delta_prob_l1")
    dl1 = _finite_float(0.0 if raw_dl1 is None else raw_dl1, "delta_prob_l1", 0.0, 2.0)
    mg = _finite_float(patch["margin"], "margin", 0.0, 1.0) if patch.get("margin") is not None else None
    raw_perms, raw_flips = patch.get("permutations_tested"), patch.get("flipped_permutations")
    perms = _int_ge(0 if raw_perms is None else raw_perms, "permutations_tested")
    flips = _int_ge(0 if raw_flips is None else raw_flips, "flipped_permutations")
    cur = bucket.get(key)
    if cur is None:
        bucket[key] = {**dict(patch), "candidate_id": key, "split": _merge_label(patch.get("split"), None, safe_default="tuning"), "tier": _merge_label(patch.get("tier"), None, safe_default="public", is_tier=True), "delta_prob_l1": dl1, "margin": mg, "permutations_tested": perms, "flipped_permutations": flips, "observation_count": 1, "sources": [source]}
        return
    cur["observation_count"], cur["sources"] = int(cur.get("observation_count", 1)) + 1, sorted(set(cur["sources"]) | {source})
    cur["split"] = _merge_label(cur.get("split"), patch.get("split"), safe_default="tuning")
    cur["tier"] = _merge_label(cur.get("tier"), patch.get("tier"), safe_default="public", is_tier=True)
    if cur.get("source_split") is not None or patch.get("source_split") is not None:
        cur["source_split"] = _merge_label(cur.get("source_split"), patch.get("source_split"), safe_default="tuning")
    for tk in ("source_tier", "data_tier"):
        if cur.get(tk) is not None or patch.get(tk) is not None:
            cur[tk] = _merge_label(cur.get(tk), patch.get(tk), safe_default="public", is_tier=True)
    cur["decision_flipped"] = bool(cur.get("decision_flipped")) or bool(patch.get("decision_flipped"))
    cur["delta_prob_l1"] = max(float(cur.get("delta_prob_l1") or 0.0), dl1)
    cur["permutations_tested"] = max(int(cur.get("permutations_tested") or 0), perms)
    cur["flipped_permutations"] = max(int(cur.get("flipped_permutations") or 0), flips)
    cur["abstained"] = bool(cur.get("abstained")) or bool(patch.get("abstained"))
    cur["uncertain_undercalibrated"] = bool(cur.get("uncertain_undercalibrated")) or bool(patch.get("uncertain_undercalibrated"))
    if mg is not None:
        cur["margin"] = mg if cur.get("margin") is None else min(float(cur["margin"]), mg)
    if patch.get("human_override"):
        prev_rel = float(cur.get("label_reliability") or 0.0) if cur.get("human_override") else -1.0
        new_rel = _finite_float(patch["label_reliability"] if patch.get("label_reliability") is not None else 1.0, "label_reliability", 0.0, 1.0)
        cur["human_override"] = True
        if new_rel >= prev_rel:
            cur.update({fk: patch[fk] for fk in ("human_label", "label_source", "outcome_reason_code", "label_reliability") if patch.get(fk) is not None})
    for fk in _COPY_KEYS:
        if not cur.get(fk) and patch.get(fk) not in (None, ""):
            cur[fk] = patch[fk]
    for flag in ("is_private", "private_lockbox", "lockbox"):
        if patch.get(flag):
            cur[flag] = True


def _base_patch(src: Mapping[str, Any], *fw_sources: Mapping[str, Any] | None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {k: src.get(k) for k in _COPY_KEYS if k in src}
    out["category"], out["predicted_band"] = src.get("category") or src.get("spec_id") or "", src.get("predicted_band") or src.get("hardened_decision")
    for s in (src, *fw_sources):
        for k in _FW_KEYS:
            if s and k in s and (k not in out or s[k]):
                out[k] = s[k]
    out.update(extra)
    return out


def extract_candidates(
    streams: Mapping[str, Sequence[Mapping[str, Any]]] | None = None, *, calibration_report: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Join and deduplicate controls, inferences, outcomes, and optional CalibrationReport records."""
    bucket: dict[str, dict[str, Any]] = {}
    if streams is not None:
        parsed: dict[str, list[Mapping[str, Any]]] = {}
        for sname in _STREAMS:
            raw_s = streams.get(sname, ())
            if isinstance(raw_s, (str, bytes, bytearray)) or not isinstance(raw_s, Sequence):
                raise RadarInputError(f"stream {sname!r} must be a sequence", error_code="invalid_stream")
            parsed[sname] = list(raw_s)
            for idx, rec in enumerate(parsed[sname]):
                if not isinstance(rec, Mapping):
                    raise RadarInputError(f"{sname}[{idx}] must be a mapping", error_code="invalid_event")
                _assert_no_forbidden_payload(rec, f"{sname}[{idx}]")
        controls, inferences, outcomes = parsed["controls"], parsed["inferences"], parsed["outcomes"]
        inf_by_id = {str(r["prediction_id"]): r for r in inferences if isinstance(r.get("prediction_id"), str) and r["prediction_id"]}
        perturbed = {str(c["prediction_id"]) for c in controls if isinstance(c.get("prediction_id"), str) and c["prediction_id"] != c.get("baseline_prediction_id")}
        for idx, inf in enumerate(inferences):
            pid = str(inf.get("prediction_id") or f"inf-{idx}")
            if inf.get("variant") == "shuffled" or pid in perturbed:
                continue
            mg = inf.get("margin") if inf.get("margin") is not None else _margin_from_probs(inf.get("probs"))
            patch = _base_patch(inf, split=inf.get("split"), tier=inf.get("tier"), abstained=bool(inf.get("abstained")), margin=mg)
            _merge_candidate(bucket, _dedup_key(patch, pid), patch, "inferences")
        for idx, ctrl in enumerate(controls):
            base_id = str(ctrl.get("baseline_prediction_id") or ctrl.get("prediction_id") or f"ctrl-{idx}")
            b_inf, s_inf = inf_by_id.get(base_id), inf_by_id.get(str(ctrl.get("prediction_id") or ""))
            src = {**(dict(b_inf or s_inf) if (b_inf or s_inf) else {}), **dict(ctrl)}
            sp = _merge_label(_merge_label(b_inf.get("split") if b_inf else None, s_inf.get("split") if s_inf else None, safe_default="tuning"), ctrl.get("split"), safe_default="tuning")
            tr = _merge_label(_merge_label(b_inf.get("tier") if b_inf else None, s_inf.get("tier") if s_inf else None, safe_default="public", is_tier=True), ctrl.get("tier"), safe_default="public", is_tier=True)
            mg = src.get("margin") if src.get("margin") is not None else _margin_from_probs(src.get("probs"))
            patch = _base_patch(src, b_inf, s_inf, ctrl, split=sp, tier=tr, delta_prob_l1=ctrl.get("delta_prob_l1", 0.0), decision_flipped=bool(ctrl.get("decision_flipped")), permutations_tested=ctrl.get("permutations_tested") or 1, flipped_permutations=ctrl.get("flipped_permutations") or (1 if ctrl.get("decision_flipped") else 0), abstained=bool(src.get("abstained")), margin=mg)
            _merge_candidate(bucket, _dedup_key(patch, base_id), patch, "controls")
        for idx, out in enumerate(outcomes):
            pid = str(out.get("prediction_id") or f"out-{idx}")
            inf = inf_by_id.get(pid)
            src = {**(dict(inf) if inf else {}), **dict(out)}
            key = _dedup_key(src, pid)
            ref = inf or bucket.get(key) or out
            lbl = str(out.get("label_value") or "").strip().lower()
            pb, pc = str(ref.get("predicted_band") or ref.get("hardened_decision") or "").strip().lower(), str(ref.get("predicted_choice") or "").strip().lower()
            disagrees = (out.get("overridden") is True) or (bool(lbl) and ((bool(pb) and lbl != pb) if lbl in _BAND_VALUES else ((lbl != pc) if pc else (bool(pb) and lbl != pb))))
            rel = _finite_float(out.get("label_reliability", 1.0), "label_reliability", 0.0, 1.0)
            patch = _base_patch(src, inf, out, split=_merge_label(inf.get("split") if inf else None, out.get("split"), safe_default="tuning"), tier=_merge_label(inf.get("tier") if inf else None, out.get("tier"), safe_default="public", is_tier=True), human_override=disagrees, human_label=out.get("label_value") if disagrees else None, label_source=out.get("label_source"), outcome_reason_code=out.get("reason_code"), label_reliability=rel)
            _merge_candidate(bucket, key, patch, "outcomes")
    if calibration_report is not None:
        if not isinstance(calibration_report, Mapping):
            raise RadarInputError("calibration_report must be a mapping", error_code="invalid_calibration_report")
        _assert_no_forbidden_payload(calibration_report, "calibration_report")
        for list_key in ("tuning_sensitivity_radar", "case_summaries"):
            raw_list = calibration_report.get(list_key)
            if raw_list is not None and (isinstance(raw_list, (str, bytes, bytearray)) or not isinstance(raw_list, Sequence)):
                raise RadarInputError(f"calibration_report.{list_key} must be a list of objects", error_code="invalid_calibration_report")
            for idx, elem in enumerate(raw_list or ()):
                if not isinstance(elem, Mapping):
                    raise RadarInputError(f"calibration_report.{list_key}[{idx}] must be an object", error_code="invalid_calibration_report")
        for entry in calibration_report.get("tuning_sensitivity_radar") or ():
            patch = _base_patch(entry, split=entry.get("split"), tier=entry.get("tier"), delta_prob_l1=entry.get("delta_prob_l1", 0.0), decision_flipped=bool(entry.get("decision_flipped")), permutations_tested=entry.get("permutations_tested") or 1, flipped_permutations=entry.get("flipped_permutations") or 0)
            _merge_candidate(bucket, _dedup_key(patch, str(entry.get("case_id") or "radar")), patch, "calibration_report")
        for cs in calibration_report.get("case_summaries") or ():
            patch = _base_patch(cs, split=cs.get("split"), tier=cs.get("tier"), abstained=(cs.get("confident") is False) or (cs.get("predicted_band") == "unsure"), delta_prob_l1=0.0 if cs.get("shuffle_delta_l1") is None else cs.get("shuffle_delta_l1"), decision_flipped=bool(cs.get("shuffle_flipped")), permutations_tested=0 if cs.get("shuffle_permutations_tested") is None else cs.get("shuffle_permutations_tested"))
            _merge_candidate(bucket, _dedup_key(patch, str(cs.get("case_id") or "summary")), patch, "calibration_report")
    return list(bucket.values())


def _normalize_and_rank(
    source: Mapping[str, Sequence[Mapping[str, Any]]] | Sequence[Mapping[str, Any]] | None, *,
    calibration_report: Mapping[str, Any] | None, min_l1_shift: float, low_margin_max: float, top_k: int,
) -> tuple[float, float, int, list[dict[str, Any]], list[dict[str, Any]]]:
    min_l1, low_m, k = _finite_float(min_l1_shift, "min_l1_shift", 0.0, 2.0), _finite_float(low_margin_max, "low_margin_max", 0.0, 1.0), _int_ge(top_k, "top_k", 1)
    if source is None or isinstance(source, Mapping):
        candidates = extract_candidates(source, calibration_report=calibration_report)
    elif isinstance(source, Sequence) and not isinstance(source, (str, bytes, bytearray)):
        bucket: dict[str, dict[str, Any]] = {}
        for idx, item in enumerate(source):
            if not isinstance(item, Mapping):
                raise RadarInputError(f"event[{idx}] must be a mapping", error_code="invalid_event")
            _assert_no_forbidden_payload(item, f"events[{idx}]")
            _merge_candidate(bucket, _dedup_key(item, f"ev-{idx}"), item, "events")
        for item in (extract_candidates(None, calibration_report=calibration_report) if calibration_report is not None else ()):
            _merge_candidate(bucket, item["candidate_id"], item, "calibration_report")
        candidates = list(bucket.values())
    else:
        raise RadarInputError("unsupported input container", error_code="invalid_input")
    ranked = [{**dict(c), "reasons": reasons, "fragility_score": score} for c in candidates for score, reasons in (_score_and_reasons(c, min_l1, low_m),) if reasons]
    ranked.sort(key=lambda r: (-float(r["fragility_score"]), str(r.get("case_id") or r.get("candidate_id") or "")))
    return min_l1, low_m, k, candidates, ranked


def _format_entry(idx: int, it: Mapping[str, Any], *, arena_mode: bool) -> dict[str, Any]:
    dl1 = round(float(it.get("delta_prob_l1") or 0.0), 6)
    out: dict[str, Any] = {
        "rank": idx, "case_id": str(it.get("case_id") or it["candidate_id"]) if arena_mode else it.get("case_id"),
        "split": "tuning" if arena_mode else str(it.get("split") or "unspecified"),
        "tier": "public" if arena_mode else str(it.get("tier") or "unspecified"),
        "category": it.get("category") or "", "spec_id": it.get("spec_id") or "", "question_id": it.get("question_id") or "",
        "kind": it.get("kind") or "", "fragility_score": it["fragility_score"], "reasons": list(it["reasons"]),
        "decision_flipped": bool(it.get("decision_flipped")), "delta_prob_l1": dl1,
        "human_override": bool(it.get("human_override")), "margin": it.get("margin"),
        "expected_band": it.get("expected_band"), "expected_choice": it.get("expected_choice"),
        "predicted_band": it.get("predicted_band"), "predicted_choice": it.get("predicted_choice"),
        "shuffled_band": it.get("shuffled_band"), "shuffled_choice": it.get("shuffled_choice"),
    }
    if arena_mode:
        out["note"] = f"radar hard case ({','.join(it['reasons'])}): delta_l1={dl1:.3f}, flipped={out['decision_flipped']}, expected={out['expected_band']}/{out['expected_choice']}, predicted={out['predicted_band']}/{out['predicted_choice']}"
        return out
    out.update({
        "candidate_id": it["candidate_id"], "question_type": it.get("question_type") or "", "packet_hash": it.get("packet_hash") or "",
        "permutations_tested": int(it.get("permutations_tested") or 0), "flipped_permutations": int(it.get("flipped_permutations") or 0),
        "human_label": it.get("human_label"), "outcome_reason_code": it.get("outcome_reason_code"),
        "abstained": bool(it.get("abstained")), "uncertain_undercalibrated": _is_uncertain_undercalibrated(it),
        "observation_count": int(it.get("observation_count") or 1), "sources": list(it.get("sources") or ()),
        "suggested_target_tier": "tier1_public_evals_controls" if (it.get("split") == "tuning" and it.get("tier") == "public") else "tier2_private_lockbox",
        "review_status": "pending_human_review", "auto_committed": False,
    })
    return out


def build_nomination_pack(
    source: Mapping[str, Sequence[Mapping[str, Any]]] | Sequence[Mapping[str, Any]] | None, *,
    calibration_report: Mapping[str, Any] | None = None, min_l1_shift: float = DEFAULT_MIN_L1_SHIFT,
    low_margin_max: float = DEFAULT_LOW_MARGIN_MAX, top_k: int = DEFAULT_TOP_K, policy_path: Path | None = None,
) -> dict[str, Any]:
    """Build a privacy-scanned Golden-Bank Nomination Pack pending Mia's manual curation."""
    min_l1, low_m, k, candidates, ranked = _normalize_and_rank(source, calibration_report=calibration_report, min_l1_shift=min_l1_shift, low_margin_max=low_margin_max, top_k=top_k)
    pack = {
        "schema_version": SCHEMA_VERSION, "artifact_kind": "golden_bank_nomination_pack",
        "review_status": "pending_human_review", "auto_committed": False, "min_l1_shift": min_l1, "low_margin_max": low_m, "top_k": k,
        "total_events_scanned": len(candidates), "total_candidates_matched": len(ranked),
        "nominations": [_format_entry(i, it, arena_mode=False) for i, it in enumerate(ranked[:k], 1)],
    }
    _scan_json_bytes(pack, policy_path=policy_path, context="nomination_pack")
    return pack


def build_tuning_arena_diagnostics(
    source: Mapping[str, Sequence[Mapping[str, Any]]] | Sequence[Mapping[str, Any]] | None, *,
    calibration_report: Mapping[str, Any] | None = None, min_l1_shift: float = DEFAULT_MIN_L1_SHIFT,
    low_margin_max: float = DEFAULT_LOW_MARGIN_MAX, top_k: int = DEFAULT_TOP_K, policy_path: Path | None = None,
) -> dict[str, Any]:
    """Build a strictly tuning-only (split=='tuning', tier=='public') Arena Diagnostic Bundle (exit 3)."""
    min_l1, low_m, k, candidates, ranked = _normalize_and_rank(source, calibration_report=calibration_report, min_l1_shift=min_l1_shift, low_margin_max=low_margin_max, top_k=top_k)
    try:
        if isinstance(source, Mapping):
            for sname in _STREAMS:
                arena_mod.assert_no_forbidden_split_metadata(list(source.get(sname, ())))
        elif source is not None:
            arena_mod.assert_no_forbidden_split_metadata(source)
        if calibration_report is not None:
            raw_priv = calibration_report.get("private_count")
            if _int_ge(0 if raw_priv is None else raw_priv, "private_count") > 0:
                raise RadarPolicyError("3-tier firewall refusal: private_lockbox cases present", error_code="forbidden_split")
            arena_mod.assert_no_forbidden_split_metadata(calibration_report)
        for cand in candidates:
            split, tier = str(cand.get("split") or "").strip().lower(), str(cand.get("tier") or "").strip().lower()
            if split != "tuning" or tier != "public":
                raise RadarPolicyError(f"3-tier firewall refusal: split={split!r}, tier={tier!r} on {cand.get('candidate_id')!r}", error_code="forbidden_split")
            arena_mod.assert_no_forbidden_split_metadata(cand)
        bundle = {
            "schema_version": SCHEMA_VERSION, "artifact_kind": "arena_tuning_diagnostic_bundle", "split": "tuning", "tier": "public",
            "min_l1_shift": min_l1, "low_margin_max": low_m, "top_k": k, "total_events_scanned": len(candidates),
            "total_candidates_matched": len(ranked), "diagnostics": [_format_entry(i, it, arena_mode=True) for i, it in enumerate(ranked[:k], 1)],
        }
        arena_mod.assert_no_forbidden_split_metadata(bundle)
        arena_loop_mod.assert_diagnostic_cases_allowed(bundle["diagnostics"])
    except arena_mod.ArenaPolicyError as exc:
        raise RadarPolicyError(str(exc), error_code=exc.error_code) from exc
    _scan_json_bytes(bundle, policy_path=policy_path, context="arena_diagnostics")
    return bundle


def _run_self_test() -> dict[str, Any]:
    s_flip, s_l1 = compute_fragility_score(decision_flipped=True, delta_prob_l1=0.05), compute_fragility_score(delta_prob_l1=0.30, human_override=True, margin=0.01, uncertain_undercalibrated=True)
    s_ovr, s_low = compute_fragility_score(delta_prob_l1=0.05, human_override=True), compute_fragility_score(margin=0.05, uncertain_undercalibrated=True)
    if not (s_flip > s_l1 > s_ovr > s_low > 0.0):
        raise RadarError(f"self-test ranking violated: {s_flip}, {s_l1}, {s_ovr}, {s_low}")
    sample = [{"case_id": "t-1", "split": "tuning", "tier": "public", "decision_flipped": True, "delta_prob_l1": 0.4}]
    pack, diag = build_nomination_pack(sample), build_tuning_arena_diagnostics(sample)
    if pack["review_status"] != "pending_human_review" or pack["auto_committed"] is not False or len(diag["diagnostics"]) != 1:
        raise RadarError("self-test output invariant failed")
    try:
        build_tuning_arena_diagnostics([{"case_id": "h-1", "split": "held_out", "tier": "public", "delta_prob_l1": 0.5}])
    except RadarPolicyError:
        pass
    else:
        raise RadarError("self-test firewall failed to reject held_out")
    return {"ok": True, "self_test": "passed", "scores": {"flip": s_flip, "high_l1": s_l1, "override": s_ovr, "low_margin": s_low}}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mine permutation-sensitive & undercalibrated hard cases from telemetry.")
    parser.add_argument("--telemetry-dir", default=None, help="Directory with controls.jsonl, inferences.jsonl, optional outcomes.jsonl")
    parser.add_argument("--calibration-report", default=None, help="Optional CalibrationReport JSON path")
    parser.add_argument("--min-l1-shift", type=float, default=DEFAULT_MIN_L1_SHIFT, help="Minimum delta_prob_l1 in [0.0, 2.0]")
    parser.add_argument("--top-k", type=int, default=DEFAULT_TOP_K, help="Maximum ranked entries per output bundle (>= 1)")
    parser.add_argument("--out-nominations", default=None, help="Output path for Golden-Bank Nomination Pack JSON (mode 0600)")
    parser.add_argument("--out-arena-diagnostics", default=None, help="Output path for tuning-only Arena Diagnostic Bundle JSON (mode 0600)")
    parser.add_argument("--private-dir", default=None, help="Optional Tier-2 private Lockbox directory (refused as write target)")
    parser.add_argument("--self-test", action="store_true", help="Run built-in offline ranking and 3-tier firewall self-test")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            print(json.dumps(_run_self_test(), sort_keys=True))
            return 0
        min_l1, top_k = _finite_float(args.min_l1_shift, "--min-l1-shift", 0.0, 2.0), _int_ge(args.top_k, "--top-k", 1)
        for flag, val in (("--telemetry-dir", args.telemetry_dir), ("--calibration-report", args.calibration_report), ("--out-nominations", args.out_nominations), ("--out-arena-diagnostics", args.out_arena_diagnostics), ("--private-dir", args.private_dir)):
            if val is not None and not str(val).strip():
                raise RadarInputError(f"{flag} must be a non-empty path", error_code="invalid_path")
        if args.telemetry_dir is None and args.calibration_report is None:
            raise RadarInputError("provide --telemetry-dir and/or --calibration-report", error_code="missing_input")
        streams = load_telemetry_streams(args.telemetry_dir) if args.telemetry_dir else None
        cal_report = load_calibration_report(args.calibration_report) if args.calibration_report else None
        nom_pack = build_nomination_pack(streams, calibration_report=cal_report, min_l1_shift=min_l1, top_k=top_k) if (args.out_nominations or not args.out_arena_diagnostics) else None
        arena_bundle = build_tuning_arena_diagnostics(streams, calibration_report=cal_report, min_l1_shift=min_l1, top_k=top_k) if args.out_arena_diagnostics else None
        if args.out_nominations and nom_pack is not None:
            write_json_secure(args.out_nominations, nom_pack, private_dir=args.private_dir)
        if args.out_arena_diagnostics and arena_bundle is not None:
            write_json_secure(args.out_arena_diagnostics, arena_bundle, private_dir=args.private_dir)
        if not args.out_nominations and not args.out_arena_diagnostics:
            assert nom_pack is not None
            print(json.dumps(nom_pack, indent=2, sort_keys=True))
        else:
            summary = {"ok": True, "nominations_count": len(nom_pack["nominations"]) if nom_pack is not None else 0, "arena_diagnostics_count": len(arena_bundle["diagnostics"]) if arena_bundle is not None else 0, "out_nominations": args.out_nominations, "out_arena_diagnostics": args.out_arena_diagnostics}
            _scan_json_bytes(summary, context="cli_summary")
            print(json.dumps(summary, sort_keys=True))
        return 0
    except (RadarPolicyError, privacy_mod.PrivacyBlockError, arena_mod.ArenaPolicyError, RadarInputError) as exc:
        print(json.dumps({"ok": False, "error": getattr(exc, "error_code", "radar_error"), "detail": str(exc)}, sort_keys=True), file=sys.stderr)
        return int(getattr(exc, "exit_code", POLICY_EXIT_CODE))


if __name__ == "__main__":
    raise SystemExit(main())
