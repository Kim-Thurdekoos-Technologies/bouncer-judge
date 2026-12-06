"""Slice #64: Isolated worker evidence collection and privileged provenance verification."""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass
from typing import Any

from contract_parser import ParsedContract

DEFAULT_MAX_STREAM_BYTES = 32 * 1024
DEFAULT_MAX_ITEM_BYTES = 64 * 1024

FORBIDDEN_WORKER_ENV_PREFIXES = (
    "JUDGE_SECRET",
    "JUDGE_PRIVATE",
    "VERDICT_STORE",
    "NEGATIVE_CONTROL",
    "MODEL_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
)


class CollectorError(ValueError):
    """Raised when worker isolation, provenance, execution, or size limits fail."""


@dataclass(frozen=True)
class BoundedCapture:
    exit_code: int
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    total_bytes: int


def build_isolated_worker_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Strip judge secrets, verdict storage creds, and model keys before running PR code."""
    src = base_env if base_env is not None else dict(os.environ)
    clean: dict[str, str] = {}
    for k, v in src.items():
        upper = k.upper()
        if any(upper.startswith(p) for p in FORBIDDEN_WORKER_ENV_PREFIXES):
            continue
        if upper in ("GITHUB_TOKEN", "GH_TOKEN"):
            continue
        clean[k] = v
    clean["BOUNCER_JUDGE_ISOLATED_WORKER"] = "1"
    return clean


def assert_worker_isolated(env: dict[str, str], writable_paths: list[str]) -> None:
    """Verify worker environment has no judge secrets and no write access to verdict storage."""
    leaked: list[str] = []
    for k in env:
        upper = k.upper()
        if any(upper.startswith(p) for p in FORBIDDEN_WORKER_ENV_PREFIXES) or upper in (
            "GITHUB_TOKEN",
            "GH_TOKEN",
        ):
            leaked.append(k)
    if leaked:
        raise CollectorError(f"worker environment exposes privileged keys: {sorted(leaked)}")

    for path in writable_paths:
        norm = path.replace("\\", "/")
        if "verdict-store" in norm or "bouncer-judge" in norm or "private-controls" in norm:
            raise CollectorError(f"worker has forbidden write access to protected path: {path}")


def run_bounded_command(
    cmd: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES,
    timeout_seconds: int = 120,
) -> BoundedCapture:
    """Execute a command and cap stdout/stderr bytes strictly while reading."""
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out_raw, err_raw = proc.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        proc.kill()
        out_raw, err_raw = proc.communicate()
        raise CollectorError(f"command timed out after {timeout_seconds}s: {cmd}")

    out_trunc = len(out_raw) > max_stream_bytes
    err_trunc = len(err_raw) > max_stream_bytes
    out_kept = out_raw[:max_stream_bytes]
    err_kept = err_raw[:max_stream_bytes]
    return BoundedCapture(
        exit_code=proc.returncode,
        stdout=out_kept.decode("utf-8", errors="replace"),
        stderr=err_kept.decode("utf-8", errors="replace"),
        stdout_truncated=out_trunc,
        stderr_truncated=err_trunc,
        total_bytes=len(out_raw) + len(err_raw),
    )


def compute_assignment_digest(contract: ParsedContract) -> str:
    payload = "|".join(
        [
            contract.slice_path,
            contract.planning_sha,
            contract.file_sha256,
            *[f"{it.position}:{it.sentence_sha256}:{','.join(it.selectors)}" for it in contract.items],
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_evidence_bundle(
    *,
    contract: ParsedContract,
    expected_tree: str,
    expected_run_id: str,
    bundle: dict[str, Any],
    max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES,
    max_item_bytes: int = DEFAULT_MAX_ITEM_BYTES,
) -> dict[str, Any]:
    """Privileged verifier: checks provenance, exact named tests, pass status, and size caps."""
    expected_assign = compute_assignment_digest(contract)

    if bundle.get("candidate_tree") != expected_tree:
        raise CollectorError(
            f"provenance mismatch: evidence tree {bundle.get('candidate_tree')!r} != {expected_tree!r}"
        )
    if bundle.get("assignment_digest") != expected_assign:
        raise CollectorError("provenance mismatch: evidence assignment digest does not match")
    if bundle.get("run_id") != expected_run_id:
        raise CollectorError(
            f"provenance mismatch: evidence run_id {bundle.get('run_id')!r} != {expected_run_id!r}"
        )
    if not bundle.get("trusted_collector_signature"):
        raise CollectorError("worker-authored text alone earns no credit: missing trusted collector binding")

    raw_items = bundle.get("items")
    if not isinstance(raw_items, dict):
        raise CollectorError("evidence bundle missing 'items' map")

    public_summary: list[dict[str, Any]] = []
    for item in contract.items:
        item_rec = raw_items.get(str(item.position))
        if not isinstance(item_rec, dict):
            raise CollectorError(f"missing evidence for item {item.position}")

        item_bytes = 0
        tests_map = item_rec.get("selectors")
        if not isinstance(tests_map, dict):
            raise CollectorError(f"item {item.position} missing 'selectors' map")

        for sel in item.selectors:
            rec = tests_map.get(sel)
            if not isinstance(rec, dict):
                raise CollectorError(f"item {item.position}: missing execution record for selector {sel!r}")

            matched = rec.get("executed_tests", [])
            if matched != [sel]:
                raise CollectorError(
                    f"item {item.position}: selector {sel!r} executed {matched!r} (missing or ambiguous)"
                )
            if rec.get("skipped") is True:
                raise CollectorError(f"item {item.position}: selector {sel!r} was skipped")
            if rec.get("status") != "passed":
                raise CollectorError(
                    f"item {item.position}: selector {sel!r} status is {rec.get('status')!r}, not 'passed'"
                )
            if rec.get("stdout_truncated") or rec.get("stderr_truncated"):
                raise CollectorError(
                    f"item {item.position}: selector {sel!r} output truncated (oversized evidence stays incomplete)"
                )
            out_bytes = len(str(rec.get("stdout", "")).encode("utf-8"))
            err_bytes = len(str(rec.get("stderr", "")).encode("utf-8"))
            if out_bytes > max_stream_bytes or err_bytes > max_stream_bytes:
                raise CollectorError(
                    f"item {item.position}: selector {sel!r} stream exceeds {max_stream_bytes} bytes"
                )
            item_bytes += out_bytes + err_bytes
            if item_bytes > max_item_bytes:
                raise CollectorError(
                    f"item {item.position}: total evidence {item_bytes} exceeds {max_item_bytes} bytes"
                )

        public_summary.append(
            {
                "item": item.position,
                "status": "collected",
                "selectors": list(item.selectors),
            }
        )

    return {
        "candidate_tree": expected_tree,
        "assignment_digest": expected_assign,
        "run_id": expected_run_id,
        "status": "verified",
        "items": public_summary,
    }
