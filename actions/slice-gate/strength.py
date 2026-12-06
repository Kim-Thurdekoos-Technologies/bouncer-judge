"""Slice #65: Deterministic test-strength verification (mutations + behavioral negative controls)."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from contract_parser import ParsedContract


class StrengthError(ValueError):
    """Raised when a named test fails to catch a relevant mutation or pinned negative control."""


def verify_rust_mutation_records(
    *,
    selector: str,
    mutant_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Require >=1 relevant mutation that built cleanly and failed an assertion in `selector`."""
    caught_count = 0
    rejected_reasons: list[str] = []

    for rec in mutant_records:
        outcome = str(rec.get("outcome", ""))
        if outcome in ("Unviable", "BuildError"):
            rejected_reasons.append(f"build error ({outcome}) earns no credit")
            continue
        if outcome == "Timeout":
            rejected_reasons.append("timeout earns no credit")
            continue
        if outcome != "CaughtMutant":
            rejected_reasons.append(f"uncaught outcome ({outcome})")
            continue

        failed_tests = list(rec.get("failed_tests", []))
        if selector not in failed_tests:
            rejected_reasons.append(
                f"mutation failed other test(s) {failed_tests!r}, not {selector!r}"
            )
            continue
        if not rec.get("assertion_reached", False):
            rejected_reasons.append(
                f"test {selector!r} did not reach a failing assertion (e.g. setup/missing test error)"
            )
            continue
        caught_count += 1

    if caught_count == 0:
        detail = "; ".join(rejected_reasons) if rejected_reasons else "no mutation records supplied"
        raise StrengthError(
            f"Rust test {selector!r} did not catch a relevant mutation: {detail}"
        )

    return {"selector": selector, "kind": "rust_mutation", "caught_mutants": caught_count}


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
                verified.append(
                    verify_rust_mutation_records(
                        selector=sel,
                        mutant_records=rust_mutations_by_selector[sel],
                    )
                )
            else:
                raise StrengthError(
                    f"selector {sel!r} has neither Rust mutation evidence nor a pinned "
                    f"judge-owned negative control (unsupported item stays incomplete)"
                )
    return verified
