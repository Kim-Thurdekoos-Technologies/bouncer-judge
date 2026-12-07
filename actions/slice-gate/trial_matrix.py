"""Slice 01 (bouncer#183): Frozen trial matrix, record validator, legacy inventory, and cutover controls."""

from __future__ import annotations

import copy
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from assignment import AssignmentError, DISALLOWED_ACTORS, resolve_pr_assignment
from contract_parser import ContractError, parse_slice_contract

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
JUDGE_USES_RE = re.compile(
    r"^\s*uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/\.github/workflows/judge\.yml@([0-9a-f]{40})\s*$",
    re.MULTILINE,
)

PHASE_PREFIXES = {
    "pre_cutover": "trial::",
    "cutover": "cutover::",
    "post_cutover": "verify::",
}

VALID_OUTCOMES = frozenset({"pass", "fail"})
VALID_DISPOSITIONS = frozenset({"finish_under_original_rules", "await_amendment"})

REQUIRED_PRE_CUTOVER_IDS = frozenset(
    {
        "trial::event_pr_resolution",
        "trial::protected_storage",
        "trial::worker_isolation",
        "trial::isolated_public_logs",
        "trial::passing_candidate",
        "trial::relevant_break",
        "trial::missing_test",
        "trial::build_failure",
        "trial::judge_outage",
        "trial::wrong_slice",
        "trial::closed_slice_replay",
        "trial::unapproved_slice",
        "trial::override_precedence",
        "trial::inaccurate_same_run",
        "trial::stale_planning_head",
        "trial::mixed_merge_group",
    }
)

REQUIRED_CUTOVER_IDS = frozenset(
    {
        "cutover::pins_qualified_judge_sha",
        "cutover::bouncer_pr_lookup",
    }
)

REQUIRED_POST_CUTOVER_IDS = frozenset(
    {
        "verify::bouncer_push_main_lookup",
        "verify::bouncer_stale_base_blocks",
        "verify::pilot_required_measurements_01",
    }
)

CUTOVER_SLICE_PATH = "issues/done-when-activation/04-pin-caller-workflow.md"


class TrialMatrixError(ValueError):
    """Raised when the trial matrix, trial records, legacy inventory, or cutover controls fail."""


def _load_json(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise TrialMatrixError(f"missing {label}: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TrialMatrixError(f"invalid JSON in {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise TrialMatrixError(f"{label} must be a JSON object")
    return data


def load_and_validate_trial_matrix(path: Path) -> dict[str, Any]:
    """Load and strictly validate the three-phase activation trial matrix."""
    data = _load_json(path, "trial matrix")
    if data.get("schema_version") != 1:
        raise TrialMatrixError(f"unsupported trial matrix schema_version: {data.get('schema_version')!r}")
    if not str(data.get("matrix_version", "")).strip():
        raise TrialMatrixError("trial matrix missing matrix_version")
    fixture_repo = str(data.get("queue_fixture_repository", "")).strip()
    if "/" not in fixture_repo:
        raise TrialMatrixError(f"invalid queue_fixture_repository: {fixture_repo!r}")

    phases = data.get("phases")
    if not isinstance(phases, dict) or set(phases.keys()) != set(PHASE_PREFIXES.keys()):
        raise TrialMatrixError(
            f"trial matrix phases must be exactly {sorted(PHASE_PREFIXES.keys())}"
        )

    seen_ids: set[str] = set()
    ids_by_phase: dict[str, set[str]] = {}
    for phase, prefix in PHASE_PREFIXES.items():
        entries = phases[phase]
        if not isinstance(entries, list) or not entries:
            raise TrialMatrixError(f"trial matrix phase {phase!r} must be a non-empty list")
        phase_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise TrialMatrixError(f"trial matrix entry in {phase!r} must be an object")
            tid = str(entry.get("id", "")).strip()
            if not tid.startswith(prefix):
                raise TrialMatrixError(
                    f"trial {tid!r} in phase {phase!r} must start with {prefix!r}"
                )
            if tid in seen_ids:
                raise TrialMatrixError(f"duplicate trial id across phases: {tid!r}")
            expected = str(entry.get("expected_outcome", "")).strip()
            if expected not in VALID_OUTCOMES:
                raise TrialMatrixError(
                    f"trial {tid!r} has invalid expected_outcome {expected!r}"
                )
            host = str(entry.get("runner_host", "")).strip()
            if "/" not in host:
                raise TrialMatrixError(f"trial {tid!r} missing valid runner_host {host!r}")
            if not str(entry.get("description", "")).strip():
                raise TrialMatrixError(f"trial {tid!r} missing description")
            if tid == "trial::mixed_merge_group" and host != fixture_repo:
                raise TrialMatrixError(
                    f"trial::mixed_merge_group runner_host {host!r} != queue_fixture_repository {fixture_repo!r}"
                )
            seen_ids.add(tid)
            phase_ids.add(tid)
        ids_by_phase[phase] = phase_ids

    missing_pre = sorted(REQUIRED_PRE_CUTOVER_IDS - ids_by_phase["pre_cutover"])
    if missing_pre:
        raise TrialMatrixError(f"pre_cutover matrix missing required trials: {missing_pre}")
    missing_cut = sorted(REQUIRED_CUTOVER_IDS - ids_by_phase["cutover"])
    if missing_cut:
        raise TrialMatrixError(f"cutover matrix missing required controls: {missing_cut}")
    missing_post = sorted(REQUIRED_POST_CUTOVER_IDS - ids_by_phase["post_cutover"])
    if missing_post:
        raise TrialMatrixError(f"post_cutover matrix missing required checks: {missing_post}")

    return data


def verify_trial_records(
    *,
    matrix: dict[str, Any],
    records: list[dict[str, Any]],
    phase: str,
    required_judge_revision: str,
    required_config_digest: str,
) -> dict[str, Any]:
    """Validate that every trial in `phase` has a complete, matching passing record."""
    if phase not in PHASE_PREFIXES:
        raise TrialMatrixError(f"unknown phase: {phase!r}")
    if not HEX40_RE.match(required_judge_revision):
        raise TrialMatrixError(f"invalid required_judge_revision: {required_judge_revision!r}")
    if not required_config_digest.strip():
        raise TrialMatrixError("required_config_digest must be non-empty")

    expected_by_id = {e["id"]: e for e in matrix["phases"][phase]}
    matched: dict[str, dict[str, Any]] = {}

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise TrialMatrixError(f"record[{idx}] must be an object")
        rec_phase = str(rec.get("phase", "")).strip()
        if rec_phase not in PHASE_PREFIXES:
            raise TrialMatrixError(f"record[{idx}] has unknown phase {rec_phase!r}")
        if rec_phase != phase:
            continue
        tid = str(rec.get("trial_id", "")).strip()
        if tid not in expected_by_id:
            raise TrialMatrixError(f"unexpected trial_id {tid!r} in phase {phase!r}")
        if tid in matched:
            raise TrialMatrixError(f"duplicate record for trial_id {tid!r} in phase {phase!r}")

        tree = str(rec.get("candidate_tree", "")).strip()
        judge_rev = str(rec.get("judge_revision", "")).strip()
        cfg = str(rec.get("configuration_digest", "")).strip()
        runner_host = str(rec.get("runner_host", "")).strip()
        run_id = str(rec.get("run_id", "")).strip()
        expected = str(rec.get("expected_outcome", "")).strip()
        actual = str(rec.get("actual_outcome", "")).strip()

        if not HEX40_RE.match(tree):
            raise TrialMatrixError(f"trial {tid!r}: invalid or missing candidate_tree {tree!r}")
        if not HEX40_RE.match(judge_rev):
            raise TrialMatrixError(f"trial {tid!r}: invalid or missing judge_revision {judge_rev!r}")
        if judge_rev != required_judge_revision:
            raise TrialMatrixError(
                f"trial {tid!r}: judge_revision mismatch ({judge_rev} != {required_judge_revision})"
            )
        if not cfg:
            raise TrialMatrixError(f"trial {tid!r}: missing configuration_digest")
        if cfg != required_config_digest:
            raise TrialMatrixError(
                f"trial {tid!r}: configuration_digest mismatch ({cfg!r} != {required_config_digest!r})"
            )
        if runner_host != expected_by_id[tid]["runner_host"]:
            raise TrialMatrixError(
                f"trial {tid!r}: runner_host mismatch ({runner_host!r} != {expected_by_id[tid]['runner_host']!r})"
            )
        if not run_id:
            raise TrialMatrixError(f"trial {tid!r}: missing run_id")
        if expected != expected_by_id[tid]["expected_outcome"]:
            raise TrialMatrixError(
                f"trial {tid!r}: expected_outcome mismatch ({expected!r} != {expected_by_id[tid]['expected_outcome']!r})"
            )
        if actual not in VALID_OUTCOMES:
            raise TrialMatrixError(f"trial {tid!r}: invalid or missing actual_outcome {actual!r}")
        if actual != expected:
            raise TrialMatrixError(
                f"trial {tid!r}: actual_outcome {actual!r} != expected_outcome {expected!r}"
            )
        matched[tid] = rec

    missing = sorted(set(expected_by_id.keys()) - set(matched.keys()))
    if missing:
        raise TrialMatrixError(f"missing trial records for phase {phase!r}: {missing}")

    return {
        "phase": phase,
        "status": "verified",
        "judge_revision": required_judge_revision,
        "configuration_digest": required_config_digest,
        "verified_count": len(matched),
    }


def load_legacy_inventory(path: Path) -> dict[str, Any]:
    """Load and validate the frozen legacy-slice inventory."""
    data = _load_json(path, "legacy-slice inventory")
    if data.get("schema_version") != 1:
        raise TrialMatrixError(f"unsupported legacy inventory schema_version: {data.get('schema_version')!r}")
    if not HEX40_RE.match(str(data.get("baseline_main_sha", ""))):
        raise TrialMatrixError("legacy inventory missing valid 40-hex baseline_main_sha")
    approver = str(data.get("approved_by", "")).strip()
    cred = str(data.get("approval_credential", "")).strip().lower()
    if cred != "maintainer" or not approver or approver.lower() in DISALLOWED_ACTORS:
        raise TrialMatrixError(
            f"legacy inventory approval must come from maintainer, got ({approver!r}, {cred!r})"
        )
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise TrialMatrixError("legacy inventory missing 'entries' list")

    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise TrialMatrixError(f"legacy entry[{idx}] must be an object")
        sp = str(entry.get("slice_path", "")).strip()
        disp = str(entry.get("disposition", "")).strip()
        if not sp or sp in seen:
            raise TrialMatrixError(f"invalid or duplicate legacy slice_path: {sp!r}")
        if disp not in VALID_DISPOSITIONS:
            raise TrialMatrixError(f"legacy slice {sp!r} has invalid disposition {disp!r}")
        if not isinstance(entry.get("issue_number"), int) or entry["issue_number"] <= 0:
            raise TrialMatrixError(f"legacy slice {sp!r} missing positive integer issue_number")
        seen.add(sp)
    return data


def verify_legacy_inventory(
    *,
    inventory: dict[str, Any],
    main_slice_markdowns: dict[str, str],
    issue_metadata: dict[str, dict[str, Any]] | None = None,
    require_settled: bool = False,
) -> dict[str, Any]:
    """Ensure every non-conforming slice on main is classified and settled before cutover."""
    inv_by_path = {e["slice_path"]: e for e in inventory["entries"]}
    conforming: list[str] = []
    legacy_found: list[str] = []

    for slice_path, markdown in sorted(main_slice_markdowns.items()):
        try:
            parse_slice_contract(
                slice_path=slice_path,
                planning_sha="0" * 40,
                markdown=markdown,
            )
            conforming.append(slice_path)
            if slice_path in inv_by_path:
                raise TrialMatrixError(
                    f"slice {slice_path!r} conforms to two-line contract but is still listed as legacy"
                )
        except ContractError:
            legacy_found.append(slice_path)
            if slice_path not in inv_by_path:
                raise TrialMatrixError(
                    f"unclassified legacy slice on main: {slice_path!r}"
                )

    stale_entries = sorted(set(inv_by_path.keys()) - set(legacy_found))
    if stale_entries:
        raise TrialMatrixError(f"legacy inventory lists absent slices: {stale_entries}")

    settled = False
    if require_settled:
        if issue_metadata is None:
            raise TrialMatrixError("require_settled=True requires issue_metadata")
        for sp, entry in sorted(inv_by_path.items()):
            meta = issue_metadata.get(sp)
            if not isinstance(meta, dict):
                raise TrialMatrixError(f"missing GitHub issue metadata for legacy slice {sp!r}")
            state = str(meta.get("state", "")).strip().lower()
            labels = {str(lbl) for lbl in meta.get("labels", [])}
            disp = entry["disposition"]
            if disp == "finish_under_original_rules" and state != "closed":
                raise TrialMatrixError(
                    f"unsettled legacy slice {sp!r} (#{entry['issue_number']}): "
                    f"disposition is finish_under_original_rules but issue state is {state!r}"
                )
            if disp == "await_amendment" and "approved-to-build" in labels:
                raise TrialMatrixError(
                    f"legacy slice {sp!r} has disposition await_amendment and may not carry approved-to-build"
                )
        settled = True

    return {
        "conforming_count": len(conforming),
        "legacy_count": len(legacy_found),
        "settled": settled,
    }


def verify_predeclared_cutover_controls(
    *,
    controls_path: Path,
    expected_controls_version: str,
    matrix: dict[str, Any],
) -> dict[str, Any]:
    """Ensure every cutover::* selector in the matrix is predeclared with a negative control."""
    data = _load_json(controls_path, "controls mapping")
    version = str(data.get("controls_version", "")).strip()
    if version != expected_controls_version:
        raise TrialMatrixError(
            f"controls_version mismatch: {version!r} != {expected_controls_version!r}"
        )
    if str(matrix.get("controls_version", "")).strip() != version:
        raise TrialMatrixError(
            f"trial matrix controls_version {matrix.get('controls_version')!r} != controls.json {version!r}"
        )
    controls = data.get("controls")
    if not isinstance(controls, dict):
        raise TrialMatrixError("controls mapping missing 'controls' object")

    cutover_ids = [e["id"] for e in matrix["phases"]["cutover"]]
    for cid in cutover_ids:
        spec = controls.get(cid)
        if not isinstance(spec, dict):
            raise TrialMatrixError(f"cutover selector {cid!r} is not predeclared in controls.json")
        if spec.get("kind") != "cutover_control":
            raise TrialMatrixError(f"cutover selector {cid!r} must declare kind='cutover_control'")
        if not str(spec.get("operation", "")).strip():
            raise TrialMatrixError(f"cutover selector {cid!r} missing negative control operation")
        if not str(spec.get("expected_failed_assertion", "")).strip():
            raise TrialMatrixError(f"cutover selector {cid!r} missing expected_failed_assertion")

    return {"controls_version": version, "cutover_controls": cutover_ids}


def evaluate_cutover_control(
    *,
    selector: str,
    controls_path: Path,
    expected_controls_version: str,
    candidate_dir: Path,
    context: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a predeclared judge-owned cutover::* control against candidate inputs."""
    controls_data = _load_json(controls_path, "controls mapping")
    if controls_data.get("controls_version") != expected_controls_version:
        raise TrialMatrixError(
            f"controls_version mismatch: {controls_data.get('controls_version')!r} != {expected_controls_version!r}"
        )
    spec = controls_data.get("controls", {}).get(selector)
    if not isinstance(spec, dict) or spec.get("kind") != "cutover_control":
        raise TrialMatrixError(f"unsupported or undeclared cutover control: {selector!r}")

    if selector == "cutover::pins_qualified_judge_sha":
        changed = sorted(str(p) for p in context.get("changed_paths", []))
        if changed != [".github/workflows/ci.yml"]:
            raise TrialMatrixError(
                f"only .github/workflows/ci.yml may change in cutover PR, got {changed}"
            )
        ci_path = candidate_dir / ".github" / "workflows" / "ci.yml"
        if not ci_path.is_file():
            raise TrialMatrixError("missing .github/workflows/ci.yml in candidate")
        matches = JUDGE_USES_RE.findall(ci_path.read_text(encoding="utf-8"))
        if len(matches) != 1:
            raise TrialMatrixError(
                f".github/workflows/ci.yml must pin exactly one 40-hex judge SHA, found {len(matches)}"
            )
        pinned_sha = matches[0]
        called_workflow_sha = str(context.get("called_judge_workflow_sha", "")).strip()
        qualified_engine_sha = str(context.get("qualified_judge_revision", "")).strip()
        if called_workflow_sha:
            if pinned_sha != called_workflow_sha:
                raise TrialMatrixError(
                    f"ci.yml pinned judge_revision mismatch ({pinned_sha} != {called_workflow_sha})"
                )
            required_rev = qualified_engine_sha or pinned_sha
        else:
            required_rev = pinned_sha

        matrix = load_and_validate_trial_matrix(Path(str(context["matrix_path"])))
        records = list(context.get("trial_records", []))
        verify_trial_records(
            matrix=matrix,
            records=records,
            phase="pre_cutover",
            required_judge_revision=required_rev,
            required_config_digest=str(context.get("required_config_digest", "")),
        )

        inv = load_legacy_inventory(Path(str(context["legacy_inventory_path"])))
        verify_legacy_inventory(
            inventory=inv,
            main_slice_markdowns=dict(context.get("main_slice_markdowns", {})),
            issue_metadata=dict(context.get("issue_metadata", {})),
            require_settled=True,
        )

        ruleset = context.get("ruleset")
        if not isinstance(ruleset, dict):
            raise TrialMatrixError("bouncer-main ruleset metadata is missing")
        req_checks = {str(c) for c in ruleset.get("required_status_checks", [])}
        if "judge / verdict" not in req_checks:
            raise TrialMatrixError("bouncer-main ruleset must require 'judge / verdict'")

        return {"selector": selector, "status": "passed", "pinned_sha": pinned_sha}

    if selector == "cutover::bouncer_pr_lookup":
        try:
            resolved = resolve_pr_assignment(
                event_name=str(context.get("event_name", "")),
                repository=str(context.get("repository", "")),
                pr_number=int(context.get("pr_number", 0)),
                head_sha=str(context.get("head_sha", "")),
                changed_paths=list(context.get("changed_paths", [])),
                deleted_paths=list(context.get("deleted_paths", [])),
                commit_messages=list(context.get("commit_messages", [])),
                main_sha=str(context.get("main_sha", "")),
                main_files=dict(context.get("main_slice_markdowns", {})),
                issue_metadata=dict(context.get("issue_metadata", {})),
                judge_policy=dict(context.get("judge_policy", {})),
            )
        except AssignmentError as exc:
            raise TrialMatrixError(str(exc)) from exc

        if resolved.slice_path != CUTOVER_SLICE_PATH:
            if not resolved.slice_path:
                raise TrialMatrixError(
                    f"cutover PR has no protected assignment and no Closes-slice trailer "
                    f"(resolved to {resolved.classification!r}, expected {CUTOVER_SLICE_PATH!r})"
                )
            raise TrialMatrixError(
                f"cutover PR resolved to {resolved.slice_path!r}, expected {CUTOVER_SLICE_PATH!r}"
            )
        return {
            "selector": selector,
            "status": "passed",
            "slice_path": resolved.slice_path,
            "authorization_source": resolved.authorization_source,
        }

    raise TrialMatrixError(f"no evaluator registered for cutover control: {selector!r}")


def run_cutover_negative_control(
    *,
    selector: str,
    controls_path: Path,
    expected_controls_version: str,
    candidate_dir: Path,
    context: dict[str, Any],
) -> dict[str, Any]:
    """Run the predeclared behavioral negative control for a cutover::* selector on a disposable copy."""
    controls_data = _load_json(controls_path, "controls mapping")
    spec = controls_data.get("controls", {}).get(selector)
    if not isinstance(spec, dict) or spec.get("kind") != "cutover_control":
        raise TrialMatrixError(f"unsupported or undeclared cutover control: {selector!r}")
    operation = str(spec.get("operation", "")).strip()
    expected_assertion = str(spec.get("expected_failed_assertion", "")).strip()
    if not expected_assertion:
        raise TrialMatrixError(f"cutover control {selector!r} missing expected_failed_assertion")

    with tempfile.TemporaryDirectory(prefix="judge-cutover-neg-") as tmp:
        work = Path(tmp) / "candidate"
        shutil.copytree(candidate_dir, work)
        mut_ctx = copy.deepcopy(context)

        if operation == "unqualified_judge_pin":
            ci_file = work / ".github" / "workflows" / "ci.yml"
            text = ci_file.read_text(encoding="utf-8")
            broken_sha = "0" * 40
            replaced, count = JUDGE_USES_RE.subn(
                f"    uses: Kim-Thurdekoos-Technologies/bouncer-judge/.github/workflows/judge.yml@{broken_sha}",
                text,
            )
            if count != 1:
                raise TrialMatrixError("negative control could not locate judge pin in ci.yml")
            ci_file.write_text(replaced, encoding="utf-8")
        elif operation == "drop_closes_slice":
            mut_ctx["commit_messages"] = ["Pin caller workflow without slice trailer"]
        else:
            raise TrialMatrixError(f"unsupported cutover negative control operation: {operation!r}")

        try:
            evaluate_cutover_control(
                selector=selector,
                controls_path=controls_path,
                expected_controls_version=expected_controls_version,
                candidate_dir=work,
                context=mut_ctx,
            )
        except TrialMatrixError as exc:
            if expected_assertion not in str(exc):
                raise TrialMatrixError(
                    f"negative control for {selector!r} failed without expected assertion "
                    f"{expected_assertion!r}: {exc}"
                ) from exc
            return {
                "selector": selector,
                "kind": "cutover_negative_control",
                "operation": operation,
                "matched_assertion": expected_assertion,
            }

        raise TrialMatrixError(
            f"negative control for {selector!r} passed unexpectedly after {operation!r}"
        )
