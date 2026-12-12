"""Slice #65: Deterministic test-strength verification (mutations + behavioral negative controls)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from contract_parser import ParsedContract


MUTANT_COUNT_KEYS = ("viable", "caught", "missed", "unviable", "timeout", "build_error")
ALLOWED_MUTANT_RECORD_KEYS = frozenset({"outcome", "failed_tests", "assertion_reached"})


class StrengthError(ValueError):
    """Raised when a named test fails to catch a relevant mutation or pinned negative control."""

    def __init__(
        self,
        message: str,
        *,
        public_diagnostic: str | None = None,
        counts: dict[str, int] | None = None,
    ) -> None:
        super().__init__(message)
        self.public_diagnostic = public_diagnostic
        self.counts = dict(counts) if counts is not None else None


def _empty_mutant_counts() -> dict[str, int]:
    return {k: 0 for k in MUTANT_COUNT_KEYS}


def _validate_mutant_counts(raw: Any, *, selector: str) -> dict[str, int]:
    if not isinstance(raw, dict):
        diag = f"Rust test {selector!r} failed mutation strength: malformed mutant counts"
        raise StrengthError(diag, public_diagnostic=diag)
    if set(raw.keys()) != set(MUTANT_COUNT_KEYS):
        diag = f"Rust test {selector!r} failed mutation strength: invalid mutant counts schema"
        raise StrengthError(diag, public_diagnostic=diag)
    out: dict[str, int] = {}
    for key in MUTANT_COUNT_KEYS:
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            diag = f"Rust test {selector!r} failed mutation strength: invalid mutant count value"
            raise StrengthError(diag, public_diagnostic=diag)
        out[key] = val
    if out["viable"] != out["caught"] + out["missed"] + out["timeout"]:
        diag = f"Rust test {selector!r} failed mutation strength: inconsistent viable mutant count"
        raise StrengthError(diag, public_diagnostic=diag)
    return out


def verify_rust_mutation_records(
    *,
    selector: str,
    mutant_records: list[dict[str, Any]],
    mutant_counts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Require >=1 relevant mutation that built cleanly and failed an assertion in `selector`."""
    caught_count = 0
    rejected_reasons: list[str] = []
    record_counts = _empty_mutant_counts()

    for rec in mutant_records:
        if not isinstance(rec, dict):
            diag = f"Rust test {selector!r} failed mutation strength: malformed mutation record"
            raise StrengthError(diag, public_diagnostic=diag)
        extra_keys = set(rec.keys()) - ALLOWED_MUTANT_RECORD_KEYS
        if extra_keys:
            diag = f"Rust test {selector!r} failed mutation strength: disallowed fields in mutation record"
            raise StrengthError(diag, public_diagnostic=diag)

        outcome = str(rec.get("outcome", ""))
        if outcome == "Unviable":
            record_counts["unviable"] += 1
            rejected_reasons.append("build error (Unviable) earns no credit")
            continue
        if outcome in ("BuildError", "Failure"):
            record_counts["build_error"] += 1
            rejected_reasons.append(f"build error ({outcome}) earns no credit")
            continue
        if outcome == "Timeout":
            record_counts["timeout"] += 1
            record_counts["viable"] += 1
            rejected_reasons.append("timeout earns no credit")
            continue
        if outcome == "MissedMutant":
            record_counts["missed"] += 1
            record_counts["viable"] += 1
            rejected_reasons.append("uncaught outcome (MissedMutant)")
            continue
        if outcome != "CaughtMutant":
            record_counts["build_error"] += 1
            rejected_reasons.append(f"uncaught outcome ({outcome})")
            continue

        record_counts["viable"] += 1
        failed_tests = list(rec.get("failed_tests", []))
        if selector not in failed_tests:
            record_counts["missed"] += 1
            rejected_reasons.append(
                f"mutation failed other test(s) {failed_tests!r}, not {selector!r}"
            )
            continue
        if not rec.get("assertion_reached", False):
            record_counts["missed"] += 1
            rejected_reasons.append(
                f"test {selector!r} did not reach a failing assertion (e.g. setup/missing test error)"
            )
            continue
        record_counts["caught"] += 1
        caught_count += 1

    if mutant_counts is not None:
        validated = _validate_mutant_counts(mutant_counts, selector=selector)
        if validated["caught"] != record_counts["caught"] or any(
            validated[k] < record_counts[k] for k in MUTANT_COUNT_KEYS
        ):
            diag = f"Rust test {selector!r} failed mutation strength: inconsistent mutant counts"
            raise StrengthError(diag, public_diagnostic=diag)
        effective_counts = validated
    else:
        effective_counts = record_counts

    if effective_counts["viable"] == 0:
        diag = (
            f"Rust test {selector!r} failed mutation strength: zero viable mutants "
            f"(viable=0, unviable={effective_counts['unviable']}, "
            f"caught={effective_counts['caught']}, missed={effective_counts['missed']}, "
            f"timeout={effective_counts['timeout']}, build_error={effective_counts['build_error']}); "
            "cargo-mutants generated no compilable mutants for changed Rust code "
            "(for example, a changed function returning a custom non-Default enum)"
        )
        raise StrengthError(diag, public_diagnostic=diag, counts=effective_counts)

    if caught_count == 0:
        diag = (
            f"Rust test {selector!r} failed mutation strength: no viable mutant caught by selector "
            f"(viable={effective_counts['viable']}, caught={effective_counts['caught']}, "
            f"missed={effective_counts['missed']}, unviable={effective_counts['unviable']}, "
            f"timeout={effective_counts['timeout']}, build_error={effective_counts['build_error']})"
        )
        detail = "; ".join(rejected_reasons) if rejected_reasons else "no mutation records supplied"
        raise StrengthError(f"{diag}: {detail}", public_diagnostic=diag, counts=effective_counts)

    return {
        "selector": selector,
        "kind": "rust_mutation",
        "caught_mutants": caught_count,
        "mutant_counts": dict(effective_counts),
    }


def load_control_mapping(path: Path, *, expected_version: str) -> dict[str, dict[str, Any]]:
    """Load judge-owned versioned behavioral negative control mapping pinned at planning approval."""
    if not path.is_file():
        raise StrengthError(f"missing judge control mapping: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    version = str(data.get("controls_version", ""))
    if version != expected_version:
        raise StrengthError(
            f"control mapping version {version!r} does not match pinned {expected_version!r}"
        )
    controls = data.get("controls")
    if not isinstance(controls, dict):
        raise StrengthError("control mapping missing 'controls' object")
    return controls


def run_behavioral_negative_control(
    *,
    selector: str,
    control: dict[str, Any],
    candidate_dir: Path,
) -> dict[str, Any]:
    """Run a judge-owned behavioral negative control on a disposable copy and assert failure text."""
    operation = str(control.get("operation", ""))
    command = control.get("command")
    expected_assertion = str(control.get("expected_failed_assertion", "")).strip()
    if not expected_assertion:
        raise StrengthError(
            f"negative control for {selector!r} must declare a specific expected_failed_assertion"
        )
    if not isinstance(command, list) or not command:
        raise StrengthError(f"negative control for {selector!r} missing command list")

    with tempfile.TemporaryDirectory(prefix="judge-negctrl-") as tmp:
        work = Path(tmp) / "candidate"
        shutil.copytree(candidate_dir, work)

        if operation == "remove_heading":
            target = work / str(control["target_file"])
            heading = str(control["heading"])
            if not target.is_file():
                raise StrengthError(f"negative control target missing: {control['target_file']}")
            lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
            new_lines = [ln for ln in lines if ln.strip() != heading]
            if len(new_lines) == len(lines):
                raise StrengthError(f"heading {heading!r} not found in {control['target_file']}")
            target.write_text("".join(new_lines), encoding="utf-8")
        elif operation == "replace_text":
            target = work / str(control["target_file"])
            old = str(control["find"])
            new = str(control["replace"])
            text = target.read_text(encoding="utf-8")
            if old not in text:
                raise StrengthError(f"pattern {old!r} not found in {control['target_file']}")
            target.write_text(text.replace(old, new, 1), encoding="utf-8")
        else:
            raise StrengthError(f"unsupported negative control operation: {operation!r}")

        proc = subprocess.run(
            [str(c) for c in command],
            cwd=work,
            check=False,
            capture_output=True,
            text=True,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        if proc.returncode == 0:
            raise StrengthError(
                f"negative control for {selector!r} exited 0 (check failed to detect injected break)"
            )
        if expected_assertion not in combined:
            raise StrengthError(
                f"negative control for {selector!r} exited {proc.returncode} without expected "
                f"assertion {expected_assertion!r} (generic nonzero exit proves too little)"
            )

    return {
        "selector": selector,
        "kind": "negative_control",
        "operation": operation,
        "matched_assertion": expected_assertion,
    }


def verify_contract_strength(
    *,
    contract: ParsedContract,
    rust_mutations_by_selector: dict[str, list[dict[str, Any]]],
    controls_path: Path,
    pinned_controls_version: str,
    candidate_dir: Path,
    rust_mutant_counts_by_selector: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Verify every selector in `contract` proves failure detection via mutation or pinned control."""
    controls = load_control_mapping(controls_path, expected_version=pinned_controls_version)
    verified: list[dict[str, Any]] = []

    for item in contract.items:
        for sel in item.selectors:
            if sel in controls:
                verified.append(
                    run_behavioral_negative_control(
                        selector=sel,
                        control=controls[sel],
                        candidate_dir=candidate_dir,
                    )
                )
            elif sel in rust_mutations_by_selector:
                counts = (
                    rust_mutant_counts_by_selector.get(sel)
                    if rust_mutant_counts_by_selector is not None
                    else None
                )
                verified.append(
                    verify_rust_mutation_records(
                        selector=sel,
                        mutant_records=rust_mutations_by_selector[sel],
                        mutant_counts=counts,
                    )
                )
            else:
                raise StrengthError(
                    f"selector {sel!r} has neither Rust mutation evidence nor a pinned "
                    f"judge-owned negative control (unsupported item stays incomplete)"
                )
    return verified
