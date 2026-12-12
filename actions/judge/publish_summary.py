#!/usr/bin/env python3
"""Collects pruned per-job diagnostic fragments and publishes one Step Summary (#36).

Feeds raw outputs from compare.sh/check-policy.py, pr-guards, scripts/ci.sh,
zizmor, and slice-verdict through actions/judge/summary.py (#35), writes one
deterministic Markdown summary to $GITHUB_STEP_SUMMARY, and fails closed on
redaction leaks, size overflows, or schema violations without publishing leaked text.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import summary  # noqa: E402

FRAGMENT_SCHEMA_VERSION = 1
MAX_RAW_LOG_BYTES = 16 * 1024 * 1024
MAX_FINDINGS_PER_STEP = 24
UPSTREAM_JOBS: tuple[str, ...] = ("outer-gate", "checks", "workflows", "slice-worker", "slice-verdict")
FRAGMENT_JOBS: frozenset[str] = frozenset({"outer-gate", "checks", "workflows", "slice-verdict"})
CONTROLS_PATH = HERE.parent / "slice-gate" / "policy" / "controls.json"

_SAFE_STEP_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_COMPARE_FAIL_RE = re.compile(r"^judge:\s+(SYMLINK|MISSING|DIFFERENT|UNKNOWN|INTERNAL)\s+(\S+)(?:\s+\((.+)\))?$")
_LEDGER_VIOLATION_RE = re.compile(r"^\s*-\s+([A-Z][A-Z0-9_]*)\s+(.+)$")
_CI_TREE_RE = re.compile(r"^ci:\s+(PASS|FAIL|VOID)\s+tree\s+([0-9a-f]{40})\s*$", re.MULTILINE)
_ZIZMOR_GH_RE = re.compile(r"^::(error|warning)\s+([^:]*)::(.+)$")
_ZIZMOR_FILE_RE = re.compile(r"(?:^|,)file=([^,]+)")
_COMPARE_EXPECTED = {
    "DIFFERENT": "file matches judge copy and policy",
    "MISSING": "required protected file present",
    "UNKNOWN": "no unauthorized or shadow file present",
    "SYMLINK": "regular file or directory, not a symbolic link",
    "INTERNAL": "valid judge policy template",
}


def _clean_single_line(text: str, *, max_bytes: int) -> str:
    cleaned = summary._INLINE_WS_RE.sub(" ", summary._strip_ansi_and_control(text)).strip()
    clipped, _ = summary._truncate_utf8(cleaned, max_bytes)
    return clipped.strip() or "(empty)"


def _reject_symlink_chain(path: Path, *, root: Path | None = None) -> None:
    if root is not None:
        if root.is_symlink():
            raise summary.SchemaValidationError(f"refusing symlink root: {root}")
        rel = path.relative_to(root)
        cur = root
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise summary.SchemaValidationError(f"refusing symlink path: {cur}")
    elif path.is_symlink():
        raise summary.SchemaValidationError(f"refusing symlink path: {path}")


def _read_regular_bytes(path: Path, *, root: Path | None = None, max_bytes: int = MAX_RAW_LOG_BYTES) -> bytes:
    _reject_symlink_chain(path, root=root)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise summary.SchemaValidationError(f"cannot read regular file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise summary.SchemaValidationError(f"path is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise summary.PacketSizeError(f"file {path.name} ({st.st_size} bytes) exceeds read limit ({max_bytes} bytes)")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise summary.PacketSizeError(f"file {path.name} exceeds read limit ({max_bytes} bytes)")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _read_log_if_present(path: Path | None, *, root: Path | None = None) -> str:
    if path is None:
        return ""
    _reject_symlink_chain(path, root=root)
    if not path.exists():
        return ""
    return _read_regular_bytes(path, root=root).decode("utf-8", errors="replace")


def _load_controls_private_markers(controls_path: Path = CONTROLS_PATH) -> tuple[str, ...]:
    if not controls_path.exists():
        return ()
    try:
        data = json.loads(_read_regular_bytes(controls_path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise summary.SchemaValidationError(f"invalid slice controls JSON: {exc}") from exc
    controls = data.get("controls")
    if not isinstance(controls, dict):
        raise summary.SchemaValidationError("slice controls JSON missing 'controls' object")
    markers: list[str] = []
    for spec in controls.values():
        if not isinstance(spec, dict):
            continue
        for key in ("expected_failed_assertion", "operation", "heading", "find", "replace"):
            val = spec.get(key)
            if isinstance(val, str) and len(val.strip()) >= 4:
                markers.append(val.strip())
    return tuple(dict.fromkeys(markers))


def _make_finding(
    *, rule_id: str, status: str, step: str, target: str, expected: str, observed: str
) -> dict[str, str]:
    return {
        "rule_id": rule_id,
        "status": status,
        "step": step,
        "target": _clean_single_line(target, max_bytes=512),
        "expected": _clean_single_line(expected, max_bytes=1024),
        "observed": _clean_single_line(observed, max_bytes=1024),
    }


def _add_pruned_excerpt(
    excerpts: list[dict[str, Any]],
    *,
    step: str,
    status: str,
    raw_text: str,
    rule_id: str | None = None,
    exit_code: int | None = None,
    display_text: str | None = None,
    private_markers: Sequence[str] = (),
) -> None:
    if raw_text:
        summary.assert_redaction_clean(raw_text, private_markers=private_markers)
    candidate = display_text if (display_text and summary._strip_ansi_and_control(display_text).strip()) else raw_text
    if not summary._strip_ansi_and_control(candidate).strip():
        return
    pruned = summary.prune_excerpt(candidate, private_markers=private_markers)
    item: dict[str, Any] = {"step": step, "status": status, **pruned}
    if rule_id is not None:
        item["rule_id"] = rule_id
    if exit_code is not None:
        item["exit_code"] = exit_code
    excerpts.append(item)


def _parse_compare_failure(
    raw: str, checks: list[dict[str, str]], findings: list[dict[str, str]], excerpts: list[dict[str, Any]]
) -> None:
    step = "outer-gate/compare"
    checks.append({"name": step, "status": "FAIL"})
    summary.assert_redaction_clean(raw)
    step_findings: list[dict[str, str]] = []
    filtered_lines: list[str] = []
    for line in summary._normalize_newlines(summary._strip_ansi_and_control(raw)).splitlines():
        if not line.startswith("judge: same "):
            filtered_lines.append(line)
        m = _COMPARE_FAIL_RE.match(line.strip())
        if m and len(step_findings) < MAX_FINDINGS_PER_STEP:
            kind, target, reason = m.group(1), m.group(2), m.group(3) or line.strip()
            step_findings.append(
                _make_finding(
                    rule_id=f"policy.{kind.lower()}",
                    status="FAIL",
                    step=step,
                    target=target,
                    expected=_COMPARE_EXPECTED[kind],
                    observed=reason,
                )
            )
    if not step_findings:
        step_findings.append(
            _make_finding(
                rule_id="policy.compare_failed",
                status="FAIL",
                step=step,
                target="actions/judge/compare.sh",
                expected="protected files and policy match judge",
                observed="compare.sh or check-policy.py exited non-zero",
            )
        )
    findings.extend(step_findings)
    _add_pruned_excerpt(
        excerpts,
        step=step,
        status="FAIL",
        raw_text=raw,
        display_text="\n".join(filtered_lines),
        rule_id=step_findings[0]["rule_id"],
    )


def _parse_pr_guards_failure(
    raw: str,
    *,
    step: str,
    prefix: str,
    checks: list[dict[str, str]],
    findings: list[dict[str, str]],
    excerpts: list[dict[str, Any]],
) -> None:
    checks.append({"name": step, "status": "FAIL"})
    summary.assert_redaction_clean(raw)
    lines = summary._normalize_newlines(summary._strip_ansi_and_control(raw)).splitlines()
    step_findings: list[dict[str, str]] = []
    if prefix in ("test-ledger", "bats-junit"):
        for line in lines:
            m = _LEDGER_VIOLATION_RE.match(line)
            if m and len(step_findings) < MAX_FINDINGS_PER_STEP:
                kind, rest = m.group(1), m.group(2)
                step_findings.append(
                    _make_finding(
                        rule_id=f"{prefix}.{kind.lower()}",
                        status="FAIL",
                        step=step,
                        target=rest.split(" ", 1)[0],
                        expected="test active and passing without unexempted removal or skip",
                        observed=f"{kind} {rest}",
                    )
                )
    if not step_findings:
        for line in lines:
            s = line.strip()
            if s.startswith("judge: FAIL") and len(step_findings) < MAX_FINDINGS_PER_STEP:
                msg = s[len("judge: FAIL") :].strip() or s
                if "mixes " in msg or "mixed-pr" in msg:
                    rule_id = "pr-guards.mixed_pr"
                elif "epic-completeness" in msg or "epic" in msg:
                    rule_id = "pr-guards.epic_completeness"
                else:
                    rule_id = f"{prefix}.failed"
                step_findings.append(
                    _make_finding(
                        rule_id=rule_id,
                        status="FAIL",
                        step=step,
                        target=step,
                        expected="PR guard checks pass without violations",
                        observed=msg,
                    )
                )
    if not step_findings:
        step_findings.append(
            _make_finding(
                rule_id=f"{prefix}.failed",
                status="FAIL",
                step=step,
                target=step,
                expected="PR guard checks pass without violations",
                observed=f"{step} exited non-zero",
            )
        )
    findings.extend(step_findings)
    _add_pruned_excerpt(excerpts, step=step, status="FAIL", raw_text=raw, rule_id=step_findings[0]["rule_id"])


def _locate_ci_run_dir(ci_dir: Path | None, ci_log: str) -> Path | None:
    if ci_dir is None or not ci_dir.exists():
        return None
    if ci_dir.is_symlink() or not ci_dir.is_dir():
        raise summary.SchemaValidationError(f"refusing non-directory or symlink ci_dir: {ci_dir}")
    for m in _CI_TREE_RE.finditer(ci_log):
        candidate = ci_dir / m.group(2)
        if candidate.is_symlink():
            raise summary.SchemaValidationError(f"refusing symlink CI run directory: {candidate}")
        if candidate.is_dir():
            return candidate
    candidates: list[tuple[float, Path]] = []
    for entry in sorted(ci_dir.iterdir()):
        if entry.is_symlink() or not entry.is_dir() or entry.name.startswith("."):
            continue
        res_file = entry / "result"
        if res_file.is_symlink():
            raise summary.SchemaValidationError(f"refusing symlink CI result file: {res_file}")
        if res_file.is_file():
            candidates.append((res_file.stat().st_mtime, entry))
    if not candidates:
        return None
    candidates.sort(key=lambda pair: (pair[0], pair[1].name))
    return candidates[-1][1]


def _parse_ci_failure(
    *,
    ci_log: str,
    ci_exit_code: int | None,
    ci_dir: Path | None,
    checks: list[dict[str, str]],
    findings: list[dict[str, str]],
    excerpts: list[dict[str, Any]],
) -> None:
    if ci_log:
        summary.assert_redaction_clean(ci_log)
    run_dir = _locate_ci_run_dir(ci_dir, ci_log)
    result_text = ""
    if run_dir is not None and (run_dir / "result").exists():
        result_text = _read_regular_bytes(run_dir / "result", root=ci_dir).decode("utf-8", errors="replace").strip()
        summary.assert_redaction_clean(result_text)

    if ci_exit_code == 3 or result_text == "VOID":
        checks.append({"name": "checks/ci", "status": "VOID"})
        findings.append(
            _make_finding(
                rule_id="ci.void",
                status="VOID",
                step="checks/ci",
                target="scripts/ci.sh",
                expected="working tree unchanged during scripts/ci.sh run",
                observed="tree hash changed during scripts/ci.sh execution (VOID)",
            )
        )
        _add_pruned_excerpt(
            excerpts, step="checks/ci", status="VOID", raw_text=ci_log, rule_id="ci.void", exit_code=3
        )
        return

    parsed_failed = False
    if run_dir is not None and (run_dir / "steps.tsv").exists():
        tsv_text = _read_regular_bytes(run_dir / "steps.tsv", root=ci_dir).decode("utf-8", errors="replace")
        summary.assert_redaction_clean(tsv_text)
        step_rows: list[tuple[str, int, str]] = []
        for raw_line in tsv_text.splitlines():
            if not raw_line.strip():
                continue
            parts = raw_line.split("\t")
            if len(parts) < 4:
                raise summary.SchemaValidationError("malformed scripts/ci.sh steps.tsv row")
            s_name, s_code_raw, _s_secs, s_cmd = parts[0].strip(), parts[1].strip(), parts[2], parts[3].strip()
            if not _SAFE_STEP_RE.match(s_name):
                raise summary.SchemaValidationError(f"invalid CI step name in steps.tsv: {s_name!r}")
            try:
                s_code = int(s_code_raw)
            except ValueError as exc:
                raise summary.SchemaValidationError(f"invalid CI exit code for {s_name!r}: {s_code_raw!r}") from exc
            step_rows.append((s_name, s_code, s_cmd))

        for s_name, s_code, s_cmd in step_rows:
            step_id = f"checks/ci/{s_name}"
            if s_code == 0:
                checks.append({"name": step_id, "status": "PASS"})
                continue
            parsed_failed = True
            checks.append({"name": step_id, "status": "FAIL"})
            log_path = run_dir / f"{s_name}.log"
            step_raw = _read_log_if_present(log_path, root=ci_dir)
            if step_raw:
                summary.assert_redaction_clean(step_raw)
            first_err = next(
                (
                    ln.strip()
                    for ln in summary._normalize_newlines(summary._strip_ansi_and_control(step_raw)).splitlines()
                    if ln.strip()
                ),
                "",
            )
            obs = f"exited {s_code}: {first_err}" if first_err else f"exited {s_code}"
            findings.append(
                _make_finding(
                    rule_id=f"ci.{s_name}",
                    status="FAIL",
                    step=step_id,
                    target=f"scripts/ci.sh ({s_name})",
                    expected=f"{s_cmd} exits 0",
                    observed=obs,
                )
            )
            _add_pruned_excerpt(
                excerpts,
                step=step_id,
                status="FAIL",
                raw_text=step_raw,
                rule_id=f"ci.{s_name}",
                exit_code=s_code,
            )

    if not parsed_failed:
        checks.append({"name": "checks/ci", "status": "FAIL"})
        findings.append(
            _make_finding(
                rule_id="ci.failed",
                status="FAIL",
                step="checks/ci",
                target="scripts/ci.sh",
                expected="scripts/ci.sh --force exits 0",
                observed=f"scripts/ci.sh exited {ci_exit_code if ci_exit_code is not None else 'non-zero'}",
            )
        )
        _add_pruned_excerpt(
            excerpts,
            step="checks/ci",
            status="FAIL",
            raw_text=ci_log,
            rule_id="ci.failed",
            exit_code=ci_exit_code,
        )


def _parse_zizmor_failure(
    raw: str, checks: list[dict[str, str]], findings: list[dict[str, str]], excerpts: list[dict[str, Any]]
) -> None:
    step = "workflows/zizmor"
    checks.append({"name": step, "status": "FAIL"})
    summary.assert_redaction_clean(raw)
    step_findings: list[dict[str, str]] = []
    for line in summary._normalize_newlines(summary._strip_ansi_and_control(raw)).splitlines():
        m = _ZIZMOR_GH_RE.match(line.strip())
        if m and len(step_findings) < MAX_FINDINGS_PER_STEP:
            meta, msg = m.group(2), m.group(3).strip()
            fm = _ZIZMOR_FILE_RE.search(meta)
            target = fm.group(1) if fm else ".github/workflows"
            step_findings.append(
                _make_finding(
                    rule_id="workflows.zizmor",
                    status="FAIL",
                    step=step,
                    target=target,
                    expected="zero zizmor workflow security findings",
                    observed=msg,
                )
            )
    if not step_findings:
        step_findings.append(
            _make_finding(
                rule_id="workflows.zizmor",
                status="FAIL",
                step=step,
                target=".github/workflows",
                expected="zero zizmor workflow security findings",
                observed="zizmor reported workflow security findings",
            )
        )
    findings.extend(step_findings)
    _add_pruned_excerpt(excerpts, step=step, status="FAIL", raw_text=raw, rule_id="workflows.zizmor")


def _parse_slice_verdict(
    *,
    outcome: str,
    raw: str,
    controls_markers: Sequence[str],
    checks: list[dict[str, str]],
    findings: list[dict[str, str]],
    excerpts: list[dict[str, Any]],
) -> None:
    step = "slice-verdict"
    if raw:
        summary.assert_redaction_clean(raw, private_markers=controls_markers)
    if outcome == "success":
        checks.append({"name": step, "status": "PASS"})
        return
    if outcome == "cancelled":
        checks.append({"name": step, "status": "INCOMPLETE"})
        findings.append(
            _make_finding(
                rule_id="slice-verdict.cancelled",
                status="INCOMPLETE",
                step=step,
                target=step,
                expected="slice-verdict completes with status=PASS",
                observed="slice-verdict step was cancelled",
            )
        )
        return
    if outcome != "failure":
        return
    checks.append({"name": step, "status": "FAIL"})
    lines = summary._normalize_newlines(summary._strip_ansi_and_control(raw)).splitlines()
    diag = next((ln.split("diagnostic=", 1)[1].strip() for ln in lines if "slice-gate: diagnostic=" in ln), "")
    fc = next((ln.strip() for ln in lines if "slice-gate: fail-closed" in ln), "")
    observed = diag or fc or "slice-verdict failed closed"
    findings.append(
        _make_finding(
            rule_id="slice-verdict.failed",
            status="FAIL",
            step=step,
            target=step,
            expected="slice provenance, authorization, and test strength verified",
            observed=observed,
        )
    )
    _add_pruned_excerpt(
        excerpts,
        step=step,
        status="FAIL",
        raw_text=raw,
        rule_id="slice-verdict.failed",
        private_markers=controls_markers,
    )


def _write_json_no_symlink(path: Path, payload: Mapping[str, Any]) -> None:
    if path.is_symlink():
        raise summary.SchemaValidationError(f"refusing to write through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def collect_job_fragment(
    *,
    job: str,
    output_file: Path,
    outcomes: Mapping[str, str],
    logs: Mapping[str, Path | None],
    ci_dir: Path | None = None,
    ci_exit_code: int | None = None,
    extra_private_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """Collect, prune, redact, and write one job's bounded diagnostic fragment JSON."""
    if job not in FRAGMENT_JOBS:
        raise summary.SchemaValidationError(f"unsupported fragment job: {job!r}")
    checks: list[dict[str, str]] = []
    findings: list[dict[str, str]] = []
    excerpts: list[dict[str, Any]] = []

    try:
        if job == "outer-gate":
            cmp_out = outcomes.get("compare", "")
            if cmp_out == "success":
                checks.append({"name": "outer-gate/compare", "status": "PASS"})
            elif cmp_out == "failure":
                _parse_compare_failure(_read_log_if_present(logs.get("compare")), checks, findings, excerpts)
            elif cmp_out == "cancelled":
                checks.append({"name": "outer-gate/compare", "status": "INCOMPLETE"})
                findings.append(
                    _make_finding(
                        rule_id="policy.compare_cancelled",
                        status="INCOMPLETE",
                        step="outer-gate/compare",
                        target="actions/judge/compare.sh",
                        expected="protected files and policy match judge",
                        observed="compare step was cancelled",
                    )
                )

            pg_out = outcomes.get("pr_guards", "")
            if pg_out == "success":
                checks.append({"name": "outer-gate/pr-guards", "status": "PASS"})
            elif pg_out == "failure":
                _parse_pr_guards_failure(
                    _read_log_if_present(logs.get("pr_guards")),
                    step="outer-gate/pr-guards",
                    prefix="pr-guards",
                    checks=checks,
                    findings=findings,
                    excerpts=excerpts,
                )
            elif pg_out == "cancelled":
                checks.append({"name": "outer-gate/pr-guards", "status": "INCOMPLETE"})
                findings.append(
                    _make_finding(
                        rule_id="pr-guards.cancelled",
                        status="INCOMPLETE",
                        step="outer-gate/pr-guards",
                        target="outer-gate/pr-guards",
                        expected="static PR guards pass",
                        observed="pr-guards step was cancelled",
                    )
                )

            ct_out = outcomes.get("candidate_tree", "")
            if ct_out == "failure":
                checks.append({"name": "outer-gate/candidate-tree", "status": "FAIL"})
                findings.append(
                    _make_finding(
                        rule_id="outer-gate.candidate_tree_failed",
                        status="FAIL",
                        step="outer-gate/candidate-tree",
                        target="candidate-tree",
                        expected="clean working tree with valid 40-char git tree hash",
                        observed="candidate-tree verification failed",
                    )
                )

        elif job == "checks":
            if outcomes.get("verify_tree") == "failure":
                checks.append({"name": "checks/verify-tree", "status": "FAIL"})
                findings.append(
                    _make_finding(
                        rule_id="checks.verify_tree_failed",
                        status="FAIL",
                        step="checks/verify-tree",
                        target="candidate-tree",
                        expected="checkout tree matches outer-gate candidate-tree",
                        observed="checkout tree mismatch or dirty working tree",
                    )
                )

            tl_out = outcomes.get("test_ledger", "")
            if tl_out == "success":
                checks.append({"name": "checks/test-ledger", "status": "PASS"})
            elif tl_out == "failure":
                _parse_pr_guards_failure(
                    _read_log_if_present(logs.get("test_ledger")),
                    step="checks/test-ledger",
                    prefix="test-ledger",
                    checks=checks,
                    findings=findings,
                    excerpts=excerpts,
                )

            ci_out = outcomes.get("ci", "")
            if ci_out == "success":
                checks.append({"name": "checks/ci", "status": "PASS"})
            elif ci_out == "failure":
                _parse_ci_failure(
                    ci_log=_read_log_if_present(logs.get("ci")),
                    ci_exit_code=ci_exit_code,
                    ci_dir=ci_dir,
                    checks=checks,
                    findings=findings,
                    excerpts=excerpts,
                )

            bj_out = outcomes.get("bats_junit", "")
            if bj_out == "success":
                checks.append({"name": "checks/bats-junit", "status": "PASS"})
            elif bj_out == "failure":
                _parse_pr_guards_failure(
                    _read_log_if_present(logs.get("bats_junit")),
                    step="checks/bats-junit",
                    prefix="bats-junit",
                    checks=checks,
                    findings=findings,
                    excerpts=excerpts,
                )

        elif job == "workflows":
            zm_out = outcomes.get("zizmor", "")
            if zm_out == "success":
                checks.append({"name": "workflows/zizmor", "status": "PASS"})
            elif zm_out == "failure":
                _parse_zizmor_failure(_read_log_if_present(logs.get("zizmor")), checks, findings, excerpts)

        elif job == "slice-verdict":
            controls_markers = tuple(dict.fromkeys((*_load_controls_private_markers(), *extra_private_markers)))
            _parse_slice_verdict(
                outcome=outcomes.get("slice_verdict", ""),
                raw=_read_log_if_present(logs.get("slice_verdict")),
                controls_markers=controls_markers,
                checks=checks,
                findings=findings,
                excerpts=excerpts,
            )

        fragment: dict[str, Any] = {
            "schema_version": FRAGMENT_SCHEMA_VERSION,
            "job": job,
            "checks": checks,
            "findings": findings,
            "excerpts": excerpts,
        }
        summary.assert_redaction_clean(
            json.dumps(fragment, sort_keys=True, ensure_ascii=False),
            private_markers=extra_private_markers,
        )
        _write_json_no_symlink(output_file, fragment)
        return fragment
    except summary.RedactionError as exc:
        blocked = {
            "schema_version": FRAGMENT_SCHEMA_VERSION,
            "job": job,
            "redaction_blocked": True,
            "violations": dict(exc.violations),
        }
        _write_json_no_symlink(output_file, blocked)
        raise


def _check_job_namespace(job: str, value: Any, label: str) -> None:
    if not isinstance(value, str) or not (value == job or value.startswith(f"{job}/")):
        raise summary.SchemaValidationError(f"{label} {value!r} is outside job namespace {job!r}")


def _load_fragment(fragments_dir: Path | None, job: str) -> dict[str, Any] | None:
    if fragments_dir is None:
        return None
    frag_path = fragments_dir / f"diag-{job}" / "fragment.json"
    _reject_symlink_chain(frag_path, root=fragments_dir)
    if not frag_path.exists():
        return None
    raw = _read_regular_bytes(frag_path, root=fragments_dir, max_bytes=summary.MAX_PACKET_JSON_BYTES * 2)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise summary.SchemaValidationError(f"invalid diagnostic fragment JSON for {job}: {exc}") from exc
    if not isinstance(data, dict):
        raise summary.SchemaValidationError(f"diagnostic fragment for {job} must be a JSON object")
    if data.get("schema_version") != FRAGMENT_SCHEMA_VERSION or data.get("job") != job:
        raise summary.SchemaValidationError(f"diagnostic fragment metadata mismatch for {job}")
    if data.get("redaction_blocked") is True:
        unknown = sorted(set(data.keys()) - {"schema_version", "job", "redaction_blocked", "violations"})
        if unknown:
            raise summary.SchemaValidationError(f"blocked fragment for {job} has unknown keys: {', '.join(unknown)}")
        raw_v = data.get("violations")
        violations: dict[str, int] = {}
        if isinstance(raw_v, dict):
            for k, v in raw_v.items():
                if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool) and v > 0:
                    violations[k] = v
        raise summary.RedactionError(violations or {"redaction_blocked": 1})
    unknown = sorted(set(data.keys()) - {"schema_version", "job", "checks", "findings", "excerpts"})
    if unknown:
        raise summary.SchemaValidationError(f"diagnostic fragment for {job} has unknown keys: {', '.join(unknown)}")
    for key in ("checks", "findings", "excerpts"):
        if not isinstance(data.get(key), list):
            raise summary.SchemaValidationError(f"diagnostic fragment for {job} missing list {key!r}")
    for idx, item in enumerate(data["checks"]):
        if not isinstance(item, dict):
            raise summary.SchemaValidationError(f"{job}.checks[{idx}] must be an object")
        _check_job_namespace(job, item.get("name"), f"{job}.checks[{idx}].name")
    for idx, item in enumerate(data["findings"]):
        if not isinstance(item, dict):
            raise summary.SchemaValidationError(f"{job}.findings[{idx}] must be an object")
        _check_job_namespace(job, item.get("step"), f"{job}.findings[{idx}].step")
    for idx, item in enumerate(data["excerpts"]):
        if not isinstance(item, dict):
            raise summary.SchemaValidationError(f"{job}.excerpts[{idx}] must be an object")
        _check_job_namespace(job, item.get("step"), f"{job}.excerpts[{idx}].step")
    return data


def publish_step_summary(
    *,
    fragments_dir: Path | None,
    summary_file: Path | None,
    repository: str,
    event_name: str,
    head_sha: str,
    job_results: Mapping[str, str],
    candidate_tree: str | None = None,
    run_id: str | None = None,
    run_attempt: int | None = None,
    pr_metadata: Mapping[str, Any] | None = None,
    json_out: Path | None = None,
    private_markers: Sequence[str] = (),
    max_packet_bytes: int = summary.MAX_PACKET_JSON_BYTES,
    max_markdown_bytes: int = summary.MAX_SUMMARY_MARKDOWN_BYTES,
) -> tuple[dict[str, Any], str]:
    """Assemble job fragments + authoritative job results and publish one Step Summary."""
    all_checks: list[dict[str, str]] = []
    all_findings: list[dict[str, str]] = []
    all_excerpts: list[dict[str, Any]] = []
    controls_markers = _load_controls_private_markers()

    for job in UPSTREAM_JOBS:
        res = str(job_results.get(job, "")).strip()
        if res not in ("success", "failure", "cancelled", "skipped"):
            raise summary.SchemaValidationError(f"invalid or missing result for job {job!r}: {res!r}")
        frag = _load_fragment(fragments_dir, job) if job in FRAGMENT_JOBS else None
        if frag is not None and job == "slice-verdict":
            summary.assert_redaction_clean(
                json.dumps(frag, sort_keys=True, ensure_ascii=False),
                private_markers=tuple(dict.fromkeys((*controls_markers, *private_markers))),
            )

        if res == "success":
            if job in FRAGMENT_JOBS:
                if frag is None:
                    raise summary.SchemaValidationError(f"missing diagnostic fragment for successful job {job!r}")
                if frag["findings"] or frag["excerpts"] or any(c.get("status") != "PASS" for c in frag["checks"]):
                    raise summary.SchemaValidationError(f"job {job!r} reported success with non-PASS fragment data")
                all_checks.extend(frag["checks"] or [{"name": job, "status": "PASS"}])
            else:
                all_checks.append({"name": job, "status": "PASS"})
        elif res == "failure":
            if frag is not None and any(c.get("status") in ("FAIL", "VOID") for c in frag["checks"]):
                all_checks.extend(frag["checks"])
                all_findings.extend(frag["findings"])
                all_excerpts.extend(frag["excerpts"])
            else:
                if frag is not None:
                    all_checks.extend(c for c in frag["checks"] if c.get("name") != job)
                all_checks.append({"name": job, "status": "FAIL"})
                all_findings.append(
                    _make_finding(
                        rule_id=f"job.{job}.failed",
                        status="FAIL",
                        step=job,
                        target=job,
                        expected=f"job {job} completes with result=success",
                        observed=f"job {job} finished with result=failure",
                    )
                )
        else:
            all_checks.append({"name": job, "status": "INCOMPLETE"})
            all_findings.append(
                _make_finding(
                    rule_id=f"job.{job}.{res}",
                    status="INCOMPLETE",
                    step=job,
                    target=job,
                    expected=f"job {job} completes with result=success",
                    observed=f"job {job} was {res}",
                )
            )

    statuses = {c["status"] for c in all_checks}
    if statuses == {"PASS"}:
        overall = "PASS"
    elif "VOID" in statuses and "FAIL" not in statuses:
        overall = "VOID"
    elif "FAIL" in statuses:
        overall = "FAIL"
    else:
        overall = "INCOMPLETE"

    if pr_metadata is not None:
        if not isinstance(pr_metadata, Mapping):
            raise summary.SchemaValidationError("pr_metadata must be a mapping")
        for val in pr_metadata.values():
            if isinstance(val, str):
                summary.assert_redaction_clean(val, private_markers=private_markers)
    clean_meta = summary.sanitize_untrusted_metadata(pr_metadata)

    raw_packet: dict[str, Any] = {
        "schema_version": summary.SCHEMA_VERSION,
        "status": overall,
        "repository": repository,
        "event_name": event_name,
        "head_sha": head_sha.lower() if isinstance(head_sha, str) else head_sha,
        "checks": all_checks,
        "findings": all_findings,
        "excerpts": all_excerpts,
    }
    if candidate_tree:
        raw_packet["candidate_tree"] = candidate_tree.lower()
    if run_id:
        raw_packet["run_id"] = run_id
    if run_attempt is not None:
        raw_packet["run_attempt"] = run_attempt
    if clean_meta:
        raw_packet["untrusted_pr_metadata"] = clean_meta

    packet = summary.validate_packet(raw_packet, max_packet_bytes=max_packet_bytes, private_markers=private_markers)
    canonical_json = summary.render_json(packet, max_packet_bytes=max_packet_bytes, private_markers=private_markers)
    markdown = summary.render_markdown(
        packet,
        max_packet_bytes=max_packet_bytes,
        max_markdown_bytes=max_markdown_bytes,
        private_markers=private_markers,
    )

    if summary_file is not None:
        if summary_file.is_symlink():
            raise summary.SchemaValidationError(f"refusing to write Step Summary through symlink: {summary_file}")
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        summary_file.write_text(markdown, encoding="utf-8")
    if json_out is not None:
        if json_out.is_symlink():
            raise summary.SchemaValidationError(f"refusing to write JSON packet through symlink: {json_out}")
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(canonical_json + "\n", encoding="utf-8")
    return packet, markdown


def _opt_path(raw: str) -> Path | None:
    return Path(raw) if raw.strip() else None


def _opt_int(raw: str) -> int | None:
    s = raw.strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError as exc:
        raise summary.SchemaValidationError(f"expected integer, got {raw!r}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    c = sub.add_parser("collect", help="Collect one job's pruned diagnostic fragment JSON")
    c.add_argument("--job", required=True, choices=sorted(FRAGMENT_JOBS))
    c.add_argument("--output-file", required=True, type=Path)
    c.add_argument("--compare-log", default="")
    c.add_argument("--compare-outcome", default="")
    c.add_argument("--pr-guards-log", default="")
    c.add_argument("--pr-guards-outcome", default="")
    c.add_argument("--candidate-tree-outcome", default="")
    c.add_argument("--verify-tree-outcome", default="")
    c.add_argument("--test-ledger-log", default="")
    c.add_argument("--test-ledger-outcome", default="")
    c.add_argument("--ci-log", default="")
    c.add_argument("--ci-outcome", default="")
    c.add_argument("--ci-exit-code", default="")
    c.add_argument("--ci-dir", default="")
    c.add_argument("--bats-junit-log", default="")
    c.add_argument("--bats-junit-outcome", default="")
    c.add_argument("--zizmor-log", default="")
    c.add_argument("--zizmor-outcome", default="")
    c.add_argument("--slice-verdict-log", default="")
    c.add_argument("--slice-verdict-outcome", default="")
    c.add_argument("--private-marker", action="append", default=[])

    p = sub.add_parser("publish", help="Assemble fragments and publish one deterministic Step Summary")
    p.add_argument("--fragments-dir", default="")
    p.add_argument("--summary-file", default="")
    p.add_argument("--json-out", default="")
    p.add_argument("--repository", required=True)
    p.add_argument("--event-name", required=True)
    p.add_argument("--head-sha", required=True)
    p.add_argument("--candidate-tree", default="")
    p.add_argument("--run-id", default="")
    p.add_argument("--run-attempt", default="")
    p.add_argument("--outer-gate-result", required=True)
    p.add_argument("--checks-result", required=True)
    p.add_argument("--workflows-result", required=True)
    p.add_argument("--slice-worker-result", required=True)
    p.add_argument("--slice-verdict-result", required=True)
    p.add_argument("--pr-number", default="")
    p.add_argument("--pr-author", default="")
    p.add_argument("--pr-title", default="")
    p.add_argument("--base-ref", default="")
    p.add_argument("--head-ref", default="")
    p.add_argument("--private-marker", action="append", default=[])
    p.add_argument("--max-packet-bytes", type=int, default=summary.MAX_PACKET_JSON_BYTES)
    p.add_argument("--max-markdown-bytes", type=int, default=summary.MAX_SUMMARY_MARKDOWN_BYTES)

    args = parser.parse_args(argv)
    try:
        if args.mode == "collect":
            collect_job_fragment(
                job=args.job,
                output_file=args.output_file,
                outcomes={
                    "compare": args.compare_outcome.strip(),
                    "pr_guards": args.pr_guards_outcome.strip(),
                    "candidate_tree": args.candidate_tree_outcome.strip(),
                    "verify_tree": args.verify_tree_outcome.strip(),
                    "test_ledger": args.test_ledger_outcome.strip(),
                    "ci": args.ci_outcome.strip(),
                    "bats_junit": args.bats_junit_outcome.strip(),
                    "zizmor": args.zizmor_outcome.strip(),
                    "slice_verdict": args.slice_verdict_outcome.strip(),
                },
                logs={
                    "compare": _opt_path(args.compare_log),
                    "pr_guards": _opt_path(args.pr_guards_log),
                    "test_ledger": _opt_path(args.test_ledger_log),
                    "ci": _opt_path(args.ci_log),
                    "bats_junit": _opt_path(args.bats_junit_log),
                    "zizmor": _opt_path(args.zizmor_log),
                    "slice_verdict": _opt_path(args.slice_verdict_log),
                },
                ci_dir=_opt_path(args.ci_dir),
                ci_exit_code=_opt_int(args.ci_exit_code),
                extra_private_markers=args.private_marker,
            )
            return 0

        summary_path = _opt_path(args.summary_file) or _opt_path(os.environ.get("GITHUB_STEP_SUMMARY", ""))
        if summary_path is None:
            raise summary.SchemaValidationError("summary-file or GITHUB_STEP_SUMMARY is required")
        pr_meta: dict[str, Any] = {}
        if args.pr_number.strip():
            pr_meta["pr_number"] = _opt_int(args.pr_number)
        for key, raw_val in (
            ("pr_author", args.pr_author),
            ("pr_title", args.pr_title),
            ("base_ref", args.base_ref),
            ("head_ref", args.head_ref),
        ):
            if raw_val.strip():
                pr_meta[key] = raw_val

        packet, _ = publish_step_summary(
            fragments_dir=_opt_path(args.fragments_dir),
            summary_file=summary_path,
            json_out=_opt_path(args.json_out),
            repository=args.repository,
            event_name=args.event_name,
            head_sha=args.head_sha,
            candidate_tree=args.candidate_tree.strip() or None,
            run_id=args.run_id.strip() or None,
            run_attempt=_opt_int(args.run_attempt),
            job_results={
                "outer-gate": args.outer_gate_result,
                "checks": args.checks_result,
                "workflows": args.workflows_result,
                "slice-worker": args.slice_worker_result,
                "slice-verdict": args.slice_verdict_result,
            },
            pr_metadata=pr_meta or None,
            private_markers=args.private_marker,
            max_packet_bytes=args.max_packet_bytes,
            max_markdown_bytes=args.max_markdown_bytes,
        )
        print(f"judge: diagnostic summary published (status={packet['status']})")
        return 0
    except summary.DiagnosticSummaryError as exc:
        print(f"judge: FAIL  {exc}", file=sys.stderr)
        return exc.exit_code
    except OSError as exc:
        print(f"judge: FAIL  diagnostic summary I/O error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
