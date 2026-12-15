"""Executable 11-Principle Trigger linter and CLI for decision-model QuestionSpecs."""

from __future__ import annotations

import argparse
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from . import spec as spec_mod
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import spec as spec_mod  # type: ignore[no-redef]

ALLOWED_VERDICTS = frozenset({"pass", "block", "unsure"})
ALLOWED_PHASES = frozenset({"post_deterministic_ci", "mutant_triage", "shadow_experiment"})
FORBIDDEN_STATE_FIELDS = frozenset({
    "raw_repo", "raw_ci_log", "raw_ci_logs", "full_webhook", "full_repo",
    "raw_diff_dump", "pr_comments", "private_mutation_diffs",
})
UNTRUSTED_STATE_FIELDS = frozenset({"pr_title", "pr_body", "commit_messages"})
ESCAPE_HATCH_OPTIONS = frozenset({"uncertain", "needs_more_info"})
LOADED_OPTION_TERMS = frozenset({"hack", "clean_safe", "sloppy", "risky_hack", "good_change", "bad_change", "clean_safe_change"})
FORBIDDEN_SHELL_KEYS = frozenset({"shell_cmd", "exec_cmd", "raw_command", "command_template", "shell_command"})
PINNED_CALIBRATED_MODEL = "glide_ro27"
MAX_POLICY_WORDS, MAX_PACKET_TOKENS, MAX_CHOICE_OPTIONS, MAX_TREE_DEPTH, MAX_LABEL_LENGTH_RATIO = 500, 16_000, 8, 3, 3.0

_P1_DET_RE = re.compile(
    r"(?i)\b(?:(?:did|do|are|were|have)\s+(?:the\s+)?(?:unit\s+|integration\s+)?tests?(?:\s+suite)?\s+(?:pass|passed|green|succeed)"
    r"|tests?\s+passed|cargo\.lock\b|(?:locked|lock)\s*file\s+(?:edited|modified|changed|touched)"
    r"|(?:does\s+(?:the\s+|this\s+)?)?file\s+exists?|exit\s+(?:code|status)\s+(?:is\s+|was\s+|equals?\s+)?(?:zero|0)"
    r"|compil(?:e|ation)\s+succeeded|did\s+(?:it|the\s+build|the\s+code)\s+compile|build\s+succeeded)\b"
)
_P2_STATEFUL_RE = re.compile(
    r"(?i)\b(?:remember|previous\s+(?:turn|call|message|conversation|verdict)|earlier\s+(?:turn|call|conversation)"
    r"|chat\s+history|plan\s+a\s+\w+|multi[- ]step\s+plan|step[- ]by[- ]step\s+plan|write\s+a\s+plan)\b"
)
_P3_SHELL_RE = re.compile(
    r"(?i)(?:\b(?:bash|sh|zsh)\s+-c\b|\b(?:os\.system|subprocess\.(?:run|popen|call|check_output)|exec|eval)\s*\("
    r"|\$\([^)]+\)|\b(?:rm\s+-rf|sudo\s+|git\s+push|gh\s+pr\s+merge|cargo\s+publish)\b"
    r"|\bcurl\b[^|]*\|\s*(?:sh|bash)\b|\{\{\s*(?:cmd|command|shell|exec)\b)"
)
_P4_SNAKE_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_P4_OPAQUE_RE = re.compile(r"^(?:opt|option|id|item|choice|cat|cls|label|val|v)_?\d+$")
_P5_LEAK_RE = re.compile(r"(?i)(?:controls\.json|verdicts\.json|assignments\.json|\.judge-dev/|\b(?:pr|issue)\s*#\d+\b)")


@dataclass(frozen=True)
class LintViolation:
    principle: int
    code: str
    message: str


@dataclass(frozen=True)
class LintReport:
    passed: bool
    spec_id: str
    violations: tuple[LintViolation, ...]


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _walk(node: Any, strings: list[str], keys: list[str]) -> None:
    if isinstance(node, str):
        strings.append(node)
    elif isinstance(node, Mapping):
        for k, v in node.items():
            if isinstance(k, str):
                keys.append(k)
            _walk(v, strings, keys)
    elif isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        for item in node:
            _walk(item, strings, keys)


def _extract_options(q: Mapping[str, Any]) -> list[tuple[str, str, bool]]:
    raw, out = q.get("options"), []
    if isinstance(raw, Mapping):
        for k, v in raw.items():
            if isinstance(v, Mapping):
                out.append((str(k), str(v.get("label", v.get("description", k))), v.get("enabled") is False))
            else:
                out.append((str(k), str(v), False))
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        for item in raw:
            if isinstance(item, Mapping):
                key = str(item.get("key", item.get("id", "")))
                out.append((key, str(item.get("label", item.get("description", key))), item.get("enabled") is False))
            else:
                out.append((str(item), str(item), False))
    return out


def _check_thresholds(label: str, th: Any, *, required: bool, out: list[LintViolation]) -> None:
    if th is None:
        if required:
            out.append(LintViolation(9, "p9_invalid_confidence_bands", f"{label} missing 3-band thresholds"))
        return
    if not isinstance(th, Mapping) or set(th.keys()) != {"block_max", "pass_min"}:
        out.append(LintViolation(9, "p9_invalid_confidence_bands", f"{label} thresholds must contain exactly block_max and pass_min"))
        return
    bmax, pmin = th.get("block_max"), th.get("pass_min")
    if not (_is_num(bmax) and _is_num(pmin) and 0.0 < float(bmax) < float(pmin) < 1.0):
        out.append(LintViolation(9, "p9_invalid_confidence_bands", f"{label} requires 0.0 < block_max < pass_min < 1.0"))


def _check_tree(tree: Mapping[str, Any], out: list[LintViolation]) -> None:
    root, nodes = str(tree.get("root", "")), tree.get("nodes", {})
    decl = tree.get("max_depth")
    depth_limit = MAX_TREE_DEPTH
    if decl is not None:
        if isinstance(decl, bool) or not isinstance(decl, int) or not (1 <= decl <= MAX_TREE_DEPTH):
            out.append(LintViolation(7, "p7_tree_too_deep", f"tree.max_depth={decl!r} must be 1..{MAX_TREE_DEPTH}"))
        else:
            depth_limit = decl
    if not isinstance(nodes, Mapping) or root not in nodes:
        out.append(LintViolation(7, "p7_invalid_tree_node", "tree.nodes must be a mapping containing tree.root"))
        return

    visited: set[str] = set()
    max_seen, has_cycle = 0, False

    def _dfs(nid: str, depth: int, path: set[str]) -> None:
        nonlocal max_seen, has_cycle
        visited.add(nid)
        max_seen = max(max_seen, depth)
        if depth > MAX_TREE_DEPTH:
            return
        node = nodes.get(nid)
        branches = node.get("branches") if isinstance(node, Mapping) else None
        if isinstance(branches, Mapping):
            for t in branches.values():
                if isinstance(t, str) and t in nodes:
                    if t in path:
                        has_cycle = True
                        return
                    _dfs(t, depth + 1, path | {t})

    _dfs(root, 1, {root})
    if has_cycle or max_seen > depth_limit:
        out.append(LintViolation(7, "p7_tree_too_deep", f"tree depth {max_seen} exceeds limit {depth_limit} (or contains cycle)"))
    unreachable = sorted(str(nid) for nid in nodes if nid not in visited)
    if unreachable:
        out.append(LintViolation(7, "p7_unreachable_tree_node", f"unreachable tree nodes: {', '.join(unreachable)}"))

    def _can_reach_pass(target: Any, seen: set[str] | None = None) -> bool:
        if isinstance(target, Mapping) and set(target.keys()) == {"terminal"}:
            return target["terminal"] == "pass"
        if isinstance(target, str) and target in nodes:
            seen_set = set() if seen is None else seen
            if target in seen_set:
                return False
            next_seen = seen_set | {target}
            sub = nodes.get(target)
            sub_branches = sub.get("branches") if isinstance(sub, Mapping) else None
            if isinstance(sub_branches, Mapping):
                return any(_can_reach_pass(t, next_seen) for t in sub_branches.values())
        return False

    for nid, node in nodes.items():
        q = node.get("question") if isinstance(node, Mapping) else None
        if not isinstance(node, Mapping) or not isinstance(q, Mapping):
            out.append(LintViolation(7, "p7_invalid_tree_node", f"tree node {nid!r} must contain a question object"))
        branches = node.get("branches") if isinstance(node, Mapping) else None
        if not isinstance(branches, Mapping) or not branches:
            out.append(LintViolation(7, "p7_invalid_tree_node", f"tree node {nid!r} must contain non-empty branches"))
            continue
        for bk, t in branches.items():
            if isinstance(t, Mapping) and set(t.keys()) == {"terminal"}:
                if not isinstance(t["terminal"], str) or t["terminal"] not in ALLOWED_VERDICTS:
                    out.append(LintViolation(3, "p3_invalid_verdict_key", f"tree.{nid}.{bk} terminal {t['terminal']!r} invalid"))
            elif isinstance(t, str):
                if t not in nodes:
                    out.append(LintViolation(7, "p7_dangling_branch", f"tree.{nid}.{bk} points to unknown node {t!r}"))
            else:
                out.append(LintViolation(7, "p7_invalid_branch_target", f"tree.{nid}.{bk} must be node id or {{'terminal': verdict}}"))
        if nid != root:
            has_exit = any(isinstance(t, Mapping) and set(t.keys()) == {"terminal"} for t in branches.values())
            if not has_exit:
                out.append(LintViolation(7, "p7_missing_terminal_exit", f"non-root node {nid!r} lacks explicit terminal exit"))
        if isinstance(q, Mapping):
            qtype = q.get("type")
            branch_keys = {str(k) for k in branches.keys()}
            if qtype == "noul":
                req_noul = {"true", "false", "unsure"}
                if branch_keys != req_noul:
                    missing = sorted(req_noul - branch_keys)
                    extra = sorted(branch_keys - req_noul)
                    out.append(LintViolation(
                        7, "p7_incomplete_tree_branches",
                        f"noul tree node {nid!r} branches must cover exactly true/false/unsure (missing={missing}, extra={extra})",
                    ))
            elif qtype == "choice":
                opts = _extract_options(q)
                opt_keys = [k for k, _, _ in opts]
                opt_set = set(opt_keys)
                if len(opt_keys) != len(opt_set):
                    out.append(LintViolation(7, "p7_incomplete_tree_branches", f"choice tree node {nid!r} defines duplicate option keys"))
                if branch_keys != opt_set:
                    missing = sorted(opt_set - branch_keys)
                    extra = sorted(branch_keys - opt_set)
                    out.append(LintViolation(
                        7, "p7_incomplete_tree_branches",
                        f"choice tree node {nid!r} branches must cover every option (missing={missing}, extra={extra})",
                    ))
                esc_keys = [k for k in opt_keys if k.lower() in ESCAPE_HATCH_OPTIONS]
                if not esc_keys:
                    out.append(LintViolation(9, "p9_missing_escape_hatch", f"choice tree node {nid!r} missing 'uncertain'/'needs_more_info'"))
                else:
                    q_vmap = q.get("verdict_map")
                    for ek in esc_keys:
                        if ek in branches and _can_reach_pass(branches[ek]):
                            out.append(LintViolation(9, "p9_escape_hatch_maps_to_pass", f"choice tree node {nid!r} escape hatch {ek!r} must never map to 'pass'"))
                        if isinstance(q_vmap, Mapping) and q_vmap.get(ek) == "pass":
                            out.append(LintViolation(9, "p9_escape_hatch_maps_to_pass", f"choice tree node {nid!r} verdict_map[{ek!r}] must never map to 'pass'"))
                if q.get("shuffle_invariance_required") is not True:
                    out.append(LintViolation(10, "p10_missing_shuffle_invariance", f"choice tree node {nid!r} must require shuffle_invariance_required=true"))
                q_vmap = q.get("verdict_map")
                if q_vmap is not None:
                    if not isinstance(q_vmap, Mapping) or set(q_vmap.keys()) != opt_set:
                        out.append(LintViolation(7, "p7_incomplete_tree_branches", f"choice tree node {nid!r} verdict_map must cover every option"))
                    else:
                        for bk, t in branches.items():
                            if isinstance(t, Mapping) and set(t.keys()) == {"terminal"} and bk in q_vmap and q_vmap[bk] != t["terminal"]:
                                out.append(LintViolation(
                                    3, "p3_invalid_verdict_key",
                                    f"choice tree node {nid!r} verdict_map[{bk!r}]={q_vmap[bk]!r} contradicts terminal {t['terminal']!r}",
                                ))


def lint_spec(spec: spec_mod.QuestionSpec) -> LintReport:
    """Run all 11 Decision Model Design Principle checks against a QuestionSpec."""
    v: list[LintViolation] = []
    q_entries: list[tuple[dict[str, Any], bool]] = [(q, False) for q in spec.questions]
    if isinstance(spec.tree, Mapping) and isinstance(spec.tree.get("nodes"), Mapping):
        for nid, node in spec.tree["nodes"].items():
            if isinstance(node, Mapping) and isinstance(node.get("question"), Mapping):
                q_entries.append(({**dict(node["question"]), "id": str(node["question"].get("id", nid))}, True))
    qs: list[dict[str, Any]] = [q for q, _ in q_entries]
    checked_by_tree = spec.shape == "two_level_tree" and isinstance(spec.tree, Mapping)

    # P1: Deterministic First
    if not [p for p in spec.deterministic_preconditions if p.strip()]:
        v.append(LintViolation(1, "p1_missing_preconditions", "deterministic_preconditions must be non-empty"))
    if not spec.why_not_deterministic.strip():
        v.append(LintViolation(1, "p1_missing_rationale", "why_not_deterministic must be non-empty"))

    # P3: Typed Harness (verdict_map, short_circuit_when, forbidden shell keys & routing strings)
    vmap_sources: list[tuple[str, Any]] = []
    if "verdict_map" in spec.policy and spec.policy["verdict_map"] is not None:
        vmap_sources.append(("policy.verdict_map", spec.policy["verdict_map"]))
    for q in qs:
        if "verdict_map" in q and q["verdict_map"] is not None:
            vmap_sources.append((f"question[{q['id']}].verdict_map", q["verdict_map"]))
    for loc, vm in vmap_sources:
        if not isinstance(vm, Mapping):
            v.append(LintViolation(3, "p3_invalid_verdict_key", f"{loc} must be a mapping"))
            continue
        for ok, val in vm.items():
            if not isinstance(val, str) or val not in ALLOWED_VERDICTS:
                v.append(LintViolation(3, "p3_invalid_verdict_key", f"{loc}[{ok!r}]={val!r} not in {sorted(ALLOWED_VERDICTS)}"))
    for sc in spec.short_circuit_when:
        if not isinstance(sc, Mapping) or not isinstance(sc.get("verdict"), str) or sc["verdict"] not in ALLOWED_VERDICTS:
            v.append(LintViolation(3, "p3_invalid_verdict_key", f"short_circuit_when entry must map to inert verdict in {sorted(ALLOWED_VERDICTS)}"))

    all_str: list[str] = []
    all_keys: list[str] = []
    for part in (spec.questions, spec.tree, spec.short_circuit_when, spec.policy, spec.state_slice, spec.deterministic_preconditions, spec.why_not_deterministic):
        _walk(part, all_str, all_keys)

    routing_str: list[str] = []
    routing_keys: list[str] = []
    for part in (spec.short_circuit_when, spec.state_slice, spec.policy.get("verdict_map")):
        if part is not None:
            _walk(part, routing_str, routing_keys)
    if isinstance(spec.tree, Mapping):
        if isinstance(spec.tree.get("root"), str):
            routing_str.append(spec.tree["root"])
        if isinstance(spec.tree.get("nodes"), Mapping):
            for nid, node in spec.tree["nodes"].items():
                routing_str.append(str(nid))
                if isinstance(node, Mapping):
                    _walk({k: val for k, val in node.items() if k != "question"}, routing_str, routing_keys)
    for q in qs:
        routing_str.append(str(q["id"]))
        if q.get("verdict_map") is not None:
            _walk(q["verdict_map"], routing_str, routing_keys)
        routing_str.extend(k for k, _, _ in _extract_options(q))
    if any(k.lower() in FORBIDDEN_SHELL_KEYS for k in all_keys) or any(_P3_SHELL_RE.search(s) for s in routing_str):
        v.append(LintViolation(3, "p3_shell_or_exec_template", "shell/exec command or raw command template found in spec"))

    # P4 & P10: Pruned State + Untrusted Fencing (case & whitespace normalized)
    inc_raw = spec.state_slice.get("include")
    inc = [x.strip().lower() for x in inc_raw if isinstance(x, str) and x.strip()] if isinstance(inc_raw, Sequence) and not isinstance(inc_raw, (str, bytes)) else []
    if not inc:
        v.append(LintViolation(4, "p4_missing_state_include", "state_slice.include must be a non-empty allowlist"))
    for f in inc:
        if f in FORBIDDEN_STATE_FIELDS:
            v.append(LintViolation(4, "p4_raw_dump_in_state", f"raw dump field {f!r} forbidden in state_slice.include"))
    mtok = spec.state_slice.get("max_packet_tokens")
    if isinstance(mtok, bool) or not isinstance(mtok, int) or not (1 <= mtok <= MAX_PACKET_TOKENS):
        v.append(LintViolation(4, "p4_invalid_token_budget", f"max_packet_tokens must be int in 1..{MAX_PACKET_TOKENS}"))
    untr_raw = spec.state_slice.get("untrusted_fields", ())
    untr = {x.strip().lower() for x in untr_raw if isinstance(x, str) and x.strip()} if isinstance(untr_raw, Sequence) and not isinstance(untr_raw, (str, bytes)) else set()
    for f in inc:
        if f in UNTRUSTED_STATE_FIELDS and f not in untr:
            v.append(LintViolation(10, "p10_unfenced_untrusted_field", f"untrusted field {f!r} must be in state_slice.untrusted_fields"))

    # P5: Explicit Domain Rules + Leak Scan
    rubric = spec.policy.get("rubric")
    if not isinstance(rubric, str) or not rubric.strip():
        v.append(LintViolation(5, "p5_missing_rubric", "policy.rubric must be non-empty"))
    elif len(rubric.split()) > MAX_POLICY_WORDS:
        v.append(LintViolation(5, "p5_rubric_too_long", f"policy.rubric exceeds {MAX_POLICY_WORDS} words"))
    for exk in ("positive_example", "negative_example"):
        if not isinstance(spec.policy.get(exk), str) or not spec.policy[exk].strip():
            v.append(LintViolation(5, f"p5_missing_{exk}", f"policy.{exk} must be non-empty"))
    if any(_P5_LEAK_RE.search(s) for s in all_str):
        v.append(LintViolation(5, "p5_fixture_or_repo_leak", "repo/fixture literal leak detected in spec"))

    # P6 & P7
    if spec.phase not in ALLOWED_PHASES:
        v.append(LintViolation(6, "p6_invalid_phase", f"phase {spec.phase!r} not in {sorted(ALLOWED_PHASES)}"))
    if spec.shape == "two_level_tree" and isinstance(spec.tree, Mapping):
        _check_tree(spec.tree, v)
    if "thresholds" in spec.policy:
        _check_thresholds("policy", spec.policy.get("thresholds"), required=False, out=v)

    # Per-question P1, P2, P4, P7, P8, P9, P10
    for q, from_tree in q_entries:
        qid, qtype, instr = str(q["id"]), str(q["type"]), q.get("instructions")
        if not isinstance(instr, str) or len(instr.strip()) < 15 or instr.strip().lower() == qid.lower():
            v.append(LintViolation(8, "p8_incomplete_instructions", f"question {qid!r} needs complete instructions (>=15 chars)"))
        else:
            if _P1_DET_RE.search(instr):
                v.append(LintViolation(1, "p1_deterministic_question", f"question {qid!r} asks a deterministic question"))
            if _P2_STATEFUL_RE.search(instr):
                v.append(LintViolation(2, "p2_stateful_or_planning", f"question {qid!r} uses stateful/planning instructions"))
        if qtype == "noul":
            if not (isinstance(q.get("true_means"), str) and q["true_means"].strip() and isinstance(q.get("false_means"), str) and q["false_means"].strip()):
                v.append(LintViolation(8, "p8_missing_noul_semantics", f"noul {qid!r} requires true_means and false_means"))
            _check_thresholds(f"question[{qid}]", q.get("thresholds", spec.policy.get("thresholds")), required=True, out=v)
        elif qtype == "score":
            lvs = q.get("levels")
            if not isinstance(lvs, Sequence) or isinstance(lvs, (str, bytes)) or len(lvs) < 2 or any(not isinstance(x, str) or not x.strip() for x in lvs):
                v.append(LintViolation(8, "p8_insufficient_score_levels", f"score {qid!r} requires >=2 ordered levels"))
            _check_thresholds(f"question[{qid}]", q.get("thresholds"), required=False, out=v)
        elif qtype == "choice":
            opts = _extract_options(q)
            okeys = [k for k, _, _ in opts]
            if len(opts) < 2:
                v.append(LintViolation(8, "p8_degenerate_choice", f"choice {qid!r} must define at least 2 options"))
            if len(opts) > MAX_CHOICE_OPTIONS:
                v.append(LintViolation(7, "p7_too_many_options", f"choice {qid!r} exceeds {MAX_CHOICE_OPTIONS} options"))
            for key, _, disabled in opts:
                if disabled:
                    v.append(LintViolation(4, "p4_disabled_option", f"choice {qid!r} includes disabled option {key!r}"))
                if len(key) < 2 or not _P4_SNAKE_RE.match(key) or _P4_OPAQUE_RE.match(key):
                    v.append(LintViolation(4, "p4_opaque_option_key", f"choice {qid!r} option {key!r} must be meaningful snake_case"))
                if "_and_" in key:
                    v.append(LintViolation(8, "p8_cross_product_option", f"choice {qid!r} option {key!r} is a cross-product"))
                lk = key.lower()
                if lk in LOADED_OPTION_TERMS or any(t in ("hack", "sloppy") for t in lk.split("_")) or any(t in lk for t in ("clean_safe", "risky_hack", "good_change", "bad_change")):
                    v.append(LintViolation(10, "p10_loaded_option_name", f"choice {qid!r} option {key!r} is emotionally loaded"))
            low_keys = {k.lower() for k in okeys}
            non_esc = [k for k in okeys if k.lower() not in ESCAPE_HATCH_OPTIONS]
            if len(non_esc) < 1:
                v.append(LintViolation(6, "p6_single_option_choice", f"choice {qid!r} must define at least 1 non-escape-hatch option"))
            if low_keys in ({"yes", "no"}, {"true", "false"}) or {k.lower() for k in non_esc} in ({"yes", "no"}, {"true", "false"}):
                v.append(LintViolation(8, "p8_binary_choice_use_noul", f"choice {qid!r} over binary set must use noul"))
            if len(non_esc) >= 2 and all(k.isdigit() for k in non_esc):
                v.append(LintViolation(8, "p8_numeric_choice_use_score", f"choice {qid!r} over numeric strings must use score"))
            if not (from_tree and checked_by_tree) and not (low_keys & ESCAPE_HATCH_OPTIONS):
                v.append(LintViolation(9, "p9_missing_escape_hatch", f"choice {qid!r} missing 'uncertain'/'needs_more_info'"))
            if len(opts) >= 2:
                lens = [len(lbl.strip()) for _, lbl, _ in opts]
                if min(lens) == 0 or (max(lens) / min(lens)) > MAX_LABEL_LENGTH_RATIO:
                    v.append(LintViolation(10, "p10_option_length_imbalance", f"choice {qid!r} label length ratio > {MAX_LABEL_LENGTH_RATIO}"))
            if not (from_tree and checked_by_tree) and q.get("shuffle_invariance_required") is not True:
                v.append(LintViolation(10, "p10_missing_shuffle_invariance", f"choice {qid!r} must require shuffle_invariance_required=true"))
            _check_thresholds(f"question[{qid}]", q.get("thresholds"), required=False, out=v)

    # P11: Pinned Model + Golden Set
    if spec.calibrated_model != PINNED_CALIBRATED_MODEL:
        v.append(LintViolation(11, "p11_unpinned_model", f"calibrated_model must be {PINNED_CALIBRATED_MODEL!r}"))
    if spec.lifecycle in ("shadow", "blocking") and not [r for r in spec.control_refs if r.strip()]:
        v.append(LintViolation(11, "p11_missing_control_refs", f"{spec.lifecycle} spec requires non-empty control_refs"))
    return LintReport(passed=not v, spec_id=spec.spec_id, violations=tuple(v))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint decision-model QuestionSpecs against the 11 Design Principles.")
    parser.add_argument("--dir", dest="specs_dir", default=str(Path(__file__).resolve().parent / "specs"))
    parser.add_argument("--require-specs", action="store_true")
    args = parser.parse_args(argv)
    target = Path(args.specs_dir)
    files = sorted(target.glob("*.json")) if target.is_dir() else []
    if not files:
        print(json.dumps({"ok": not args.require_specs, "checked": 0, "failed": 0, "reports": []}, sort_keys=True))
        return 1 if args.require_specs else 0
    reports, failed = [], 0
    for path in files:
        try:
            rep = lint_spec(spec_mod.load_spec_file(path))
            failed += 0 if rep.passed else 1
            reports.append({"file": str(path), "spec_id": rep.spec_id, "passed": rep.passed,
                            "violations": [{"principle": x.principle, "code": x.code, "message": x.message} for x in rep.violations]})
        except spec_mod.SpecValidationError as exc:
            failed += 1
            reports.append({"file": str(path), "spec_id": "", "passed": False,
                            "violations": [{"principle": 0, "code": "spec_validation_error", "message": str(exc)}]})
    print(json.dumps({"ok": failed == 0, "checked": len(files), "failed": failed, "reports": reports}, indent=2, sort_keys=True))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
