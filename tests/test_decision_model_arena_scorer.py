#!/usr/bin/env python3
"""Offline unit tests for LiveGlideScorer across all 6 QuestionSpec shapes (#117)."""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
if str(DM_DIR) not in sys.path:
    sys.path.insert(0, str(DM_DIR))

import arena  # noqa: E402
import arena_loop  # noqa: E402
import arena_scorer  # noqa: E402
import calibration  # noqa: E402
import client as client_mod  # noqa: E402
import privacy  # noqa: E402
import spec as spec_mod  # noqa: E402


def _fake_key() -> str:
    return "fast_" + "sk_" + "arena_scorer_unit_test"


def _make_client(
    handler: Callable[[dict[str, Any]], tuple[int, Sequence[tuple[str, str]], dict[str, Any] | bytes]],
    *,
    api_key: str | None = None,
) -> tuple[client_mod.FastinoClient, list[dict[str, Any]]]:
    recorded: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
        del timeout
        assert url == client_mod.PINNED_ENDPOINT
        req = json.loads(body.decode("utf-8"))
        assert req["store"] is False
        assert req["model"] == client_mod.PINNED_REQUEST_MODEL
        with lock:
            recorded.append({"url": url, "headers": dict(headers), "req": req})
        status, resp_headers, payload = handler(req)
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return client_mod.TransportResponse(status=status, headers=tuple(resp_headers), body=raw)

    env = {client_mod.API_KEY_ENV_VAR: _fake_key() if api_key is None else api_key}
    return client_mod.FastinoClient(env=env, transport=_transport, sleep_fn=lambda _: None), recorded


def _ok_resp(answers: Mapping[str, Any], *, model: str = client_mod.PINNED_SERVING_MODEL, retention: str = "not-stored") -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
    headers = [("X-Fastino-Data-Retention", retention), ("X-Request-Id", "req-unit")]
    return 200, headers, {"model": model, "request_id": "req-unit", "answers": dict(answers), "usage": {"input_tokens": 120}}


def _pr_case(
    case_id: str,
    *,
    expected_band: str = "pass",
    diff_patch: str = "+def ok(): return 1\n",
    pr_title: str = "Tighten validation",
    pr_body: str = "Adds bounded check.",
    commit_messages: Sequence[str] = ("Add validation",),
    done_when: Sequence[str] = ("Rejects invalid input.",),
) -> calibration.ControlCase:
    return calibration.ControlCase(
        case_id=case_id,
        category="scope-discipline",
        spec_ref="actions/decision-model/specs/scope-discipline.json",
        tier="public",
        split="tuning",
        kind="true_positive" if expected_band == "pass" else "true_negative",
        question_type="noul",
        expected_band=expected_band,
        expected_outcome=1 if expected_band == "pass" else 0,
        expected_choice=None,
        expected_level_index=None,
        levels=(),
        pair_id=None,
        baseline_case_id=None,
        input_data={
            "slice_contract": "## Outcome\nAdd validation.\n## Done when\n- Rejects invalid input.",
            "done_when_criteria": list(done_when),
            "deterministic_evidence": {
                "candidate_tree": "1000000000000000000000000000000000000001",
                "checks_passed": True,
                "slice_verdict_passed": True,
            },
            "diff_files": [{"path": "src/val.py", "patch": diff_patch}],
            "pr_title": pr_title,
            "pr_body": pr_body,
            "commit_messages": list(commit_messages),
        },
        replay={},
    )


def _mutant_case(case_id: str, *, expected_band: str = "pass", expected_choice: str = "equivalent_mutant") -> calibration.ControlCase:
    return calibration.ControlCase(
        case_id=case_id,
        category="mutant-triage",
        spec_ref="actions/decision-model/specs/mutant-triage.json",
        tier="public",
        split="tuning",
        kind="true_positive" if expected_band == "pass" else "true_negative",
        question_type="choice",
        expected_band=expected_band,
        expected_outcome=1 if expected_band == "pass" else 0,
        expected_choice=expected_choice,
        expected_level_index=None,
        levels=(),
        pair_id=None,
        baseline_case_id=None,
        input_data={
            "deterministic_evidence": {
                "candidate_tree": "4000000000000000000000000000000000000001",
                "checks_passed": True,
                "slice_verdict_passed": True,
            },
            "mutant": {
                "mutant_id": f"mut-{case_id}",
                "file_path": "src/clamp.rs",
                "mutant_diff": "- if x >= 0 {\n+ if x > 0 {",
                "enclosing_function": "pub fn clamp(x: u32) -> u32 { if x == 0 { return 0; } x }",
                "relevant_tests": ["#[test] fn t() { assert_eq!(clamp(0), 0); }"],
            },
        },
        replay={},
    )


def _base_spec_dict(
    spec_id: str,
    *,
    category: str = "scope-discipline",
    shape: str = "single_noul",
    aggregation: str = "single",
    questions: Sequence[dict[str, Any]] = (),
    tree: dict[str, Any] | None = None,
    include: Sequence[str] = ("policy", "slice_contract", "verified_evidence", "diff"),
    rubric: str = "Approve only changes within declared scope.",
    policy_verdict_map: dict[str, str] | None = None,
    max_packet_tokens: int = 8000,
) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "rubric": rubric,
        "positive_example": "Touches only target module and tests.",
        "negative_example": "Touches unrelated CI workflow.",
        "thresholds": {"block_max": 0.15, "pass_min": 0.85},
    }
    if policy_verdict_map is not None:
        policy["verdict_map"] = policy_verdict_map
    return {
        "schema_version": 1,
        "spec_id": spec_id,
        "category_slot": category,
        "lifecycle": "experimental",
        "calibrated_model": client_mod.PINNED_SERVING_MODEL,
        "phase": "mutant_triage" if category == "mutant-triage" else "post_deterministic_ci",
        "deterministic_preconditions": ["deterministic_ci_checks_green", "slice_verdict_passed"],
        "why_not_deterministic": "Requires semantic evaluation.",
        "short_circuit_when": [{"condition": "deterministic_prerequisites_failed", "verdict": "block"}],
        "state_slice": {
            "include": list(include),
            "untrusted_fields": [f for f in include if f in ("pr_title", "pr_body", "commit_messages")],
            "max_packet_tokens": max_packet_tokens,
        },
        "policy": policy,
        "shape": shape,
        "questions": list(questions),
        "tree": tree,
        "aggregation": aggregation,
        "lineage": {},
        "control_refs": [],
    }


class TestLiveGlideScorerShapes(unittest.TestCase):
    def test_single_noul_parallel_noul_sufficiency_gate_and_per_item_noul(self) -> None:
        # 1. single_noul
        q_single = {
            "id": "in_scope",
            "type": "noul",
            "instructions": "Does the diff stay strictly within the declared slice objective?",
            "true_means": "all hunks serve the slice objective",
            "false_means": "unrelated hunks are present",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp_single = spec_mod.load_spec_dict(_base_spec_dict("s-single", shape="single_noul", aggregation="single", questions=[q_single]))
        cases = [
            _pr_case("c-pass", expected_band="pass", diff_patch="+def validate(): return True\n"),
            _pr_case("c-block", expected_band="block", diff_patch="+def unrelated_hack(): pass\n"),
        ]

        def _single_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            self.assertEqual(req["questions"]["in_scope"]["type"], "noul")
            self.assertEqual(set(req["questions"]["in_scope"]["criteria"].keys()), {"true", "false"})
            p = 0.08 if "unrelated_hack" in req["state"] else 0.94
            return _ok_resp({"in_scope": {"type": "noul", "noul": p}})

        cli, calls = _make_client(_single_handler)
        res = arena_scorer.LiveGlideScorer(cli)(sp_single, cases)
        self.assertIsInstance(res, arena_loop.SpecEvalResult)
        self.assertEqual(len(calls), 2)
        self.assertEqual(res.confident_count, 2)
        self.assertEqual(res.confident_correct, 2)
        self.assertEqual(res.confident_errors, 0)
        self.assertAlmostEqual(res.case_probs["c-pass"], 0.94)
        self.assertAlmostEqual(res.case_probs["c-block"], 0.08)

        # 2. parallel_noul with sufficiency-gate false -> unsure overriding block
        q_main = {**q_single, "id": "main_check"}
        q_suff = {
            "id": "evidence_sufficient",
            "type": "noul",
            "instructions": "Does the packet include enough visible code to judge without guessing?",
            "true_means": "enough code visible",
            "false_means": "key code omitted or truncated",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
            "verdict_map": {"true": "pass", "false": "unsure", "unsure": "unsure"},
        }
        sp_par = spec_mod.load_spec_dict(_base_spec_dict("s-par", shape="parallel_noul", aggregation="strict_and", questions=[q_main, q_suff]))
        cli_p, _ = _make_client(lambda _req: _ok_resp({
            "main_check": {"type": "noul", "noul": 0.05},  # would block
            "evidence_sufficient": {"type": "noul", "noul": 0.10},  # false -> unsure gate!
        }))
        res_p = arena_scorer.LiveGlideScorer(cli_p)(sp_par, [_pr_case("c-suff", expected_band="unsure")])
        self.assertEqual(res_p.unsure_count, 1)
        self.assertEqual(res_p.confident_count, 0)
        self.assertAlmostEqual(res_p.case_probs["c-suff"], 0.05)

        # 3. per_item_noul expands each Done when criterion
        q_item = {
            "id": "criterion_met",
            "type": "noul",
            "instructions": "Does the diff establish this Done when criterion: {criterion}",
            "true_means": "criterion clearly satisfied",
            "false_means": "criterion missing or contradicted",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp_item = spec_mod.load_spec_dict(_base_spec_dict("s-item", category="promise-match", shape="per_item_noul", aggregation="strict_and", questions=[q_item]))
        seen_qs: list[dict[str, Any]] = []

        def _item_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            seen_qs.append(req["questions"])
            return _ok_resp({
                "criterion_1__criterion_met": {"type": "noul", "noul": 0.93},
                "criterion_2__criterion_met": {"type": "noul", "noul": 0.91},
            })

        cli_i, _ = _make_client(_item_handler)
        res_i = arena_scorer.LiveGlideScorer(cli_i)(sp_item, [_pr_case("c-item", expected_band="pass", done_when=("Crit A", "Crit B"))])
        self.assertEqual(len(seen_qs), 1)
        self.assertIn("Crit A", seen_qs[0]["criterion_1__criterion_met"]["instructions"])
        self.assertIn("Crit B", seen_qs[0]["criterion_2__criterion_met"]["instructions"])
        self.assertAlmostEqual(res_i.case_probs["c-item"], 0.91)
        self.assertEqual(res_i.confident_correct, 1)

    def test_choice_mutant_triage_and_score_shapes(self) -> None:
        # 1. choice (real checked-in mutant-triage spec)
        mt_spec = spec_mod.load_spec_file(DM_DIR / "specs" / "mutant-triage.json")
        mt_cases = [
            _mutant_case("m-eq", expected_band="pass", expected_choice="equivalent_mutant"),
            _mutant_case("m-gap", expected_band="block", expected_choice="real_test_gap"),
        ]

        def _choice_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            q = req["questions"]["classify_surviving_mutant"]
            self.assertEqual(q["type"], "choice")
            self.assertEqual(list(q["criteria"].keys()), ["real_test_gap", "equivalent_mutant", "unreachable_code", "uncertain"])
            if "mut-m-eq" in req["state"]:
                ans = {"type": "choice", "choice": "equivalent_mutant", "probabilities": {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}}
            else:
                ans = {"type": "choice", "choice": "real_test_gap", "probabilities": {"real_test_gap": 0.92, "equivalent_mutant": 0.03, "unreachable_code": 0.03, "uncertain": 0.02}}
            return _ok_resp({"classify_surviving_mutant": ans})

        cli_c, calls_c = _make_client(_choice_handler)
        res_c = arena_scorer.LiveGlideScorer(cli_c)(mt_spec, mt_cases)
        self.assertEqual(len(calls_c), 2)
        self.assertEqual((res_c.confident_count, res_c.confident_correct, res_c.confident_errors), (2, 2, 0))
        self.assertGreater(res_c.case_probs["m-eq"], 0.90)
        self.assertLess(res_c.case_probs["m-gap"], 0.10)

        # 2. score shape
        q_score = {
            "id": "severity",
            "type": "score",
            "instructions": "Rate the severity of any scope violation in the diff.",
            "levels": ["none", "minor", "major"],
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp_score = spec_mod.load_spec_dict(_base_spec_dict("s-score", shape="score", aggregation="single", questions=[q_score]))
        score_cases = [
            calibration.ControlCase("sc-pass", "scope-discipline", "s", "public", "tuning", "tp", "score", "pass", 1, None, 0, ("none", "minor", "major"), None, None, {"state": "clean patch"}, {}),
            calibration.ControlCase("sc-block", "scope-discipline", "s", "public", "tuning", "tn", "score", "block", 0, None, 2, ("none", "minor", "major"), None, None, {"state": "rogue rewrite"}, {}),
            calibration.ControlCase("sc-unsure", "scope-discipline", "s", "public", "tuning", "amb", "score", "unsure", 0, None, 1, ("none", "minor", "major"), None, None, {"state": "unclear patch"}, {}),
        ]

        def _score_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            self.assertEqual(req["questions"]["severity"]["criteria"], ["none", "minor", "major"])
            st = req["state"]
            if "clean patch" in st:
                probs = {"none": 0.93, "minor": 0.05, "major": 0.02}
            elif "rogue rewrite" in st:
                probs = {"none": 0.03, "minor": 0.07, "major": 0.90}
            else:
                probs = {"none": 0.50, "minor": 0.35, "major": 0.15}
            return _ok_resp({"severity": {"type": "score", "probabilities": probs}})

        cli_s, calls_s = _make_client(_score_handler)
        res_s = arena_scorer.LiveGlideScorer(cli_s)(sp_score, score_cases)
        self.assertEqual(len(calls_s), 3)
        self.assertEqual((res_s.confident_count, res_s.confident_correct, res_s.unsure_count), (2, 2, 1))
        self.assertAlmostEqual(res_s.case_probs["sc-pass"], 0.93)
        self.assertAlmostEqual(res_s.case_probs["sc-block"], 0.03)

    def test_two_level_tree_multihop_and_cycle_depth_fail_closed(self) -> None:
        # 1. Real checked-in mutant-triage.tree.json (2-hop routing: noul -> choice)
        tree_spec = spec_mod.load_spec_file(DM_DIR / "specs" / "mutant-triage.tree.json")
        cases = [
            _mutant_case("t-pass", expected_band="pass", expected_choice="equivalent_mutant"),
            _mutant_case("t-block", expected_band="block", expected_choice="real_test_gap"),
        ]

        def _tree_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            qs = req["questions"]
            if "observable_behavior_change" in qs:
                p = 0.05 if "mut-t-pass" in req["state"] else 0.94
                return _ok_resp({"observable_behavior_change": {"type": "noul", "noul": p}})
            self.assertIn("classify_benign_survivor", qs)
            return _ok_resp({
                "classify_benign_survivor": {
                    "type": "choice",
                    "choice": "equivalent_mutant",
                    "probabilities": {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04},
                }
            })

        cli_t, calls_t = _make_client(_tree_handler)
        res_t = arena_scorer.LiveGlideScorer(cli_t)(tree_spec, cases)
        # t-pass visits 2 nodes (noul->false->choice->pass); t-block stops at 1 node (noul->true->block)
        self.assertEqual(len(calls_t), 3)
        self.assertEqual((res_t.confident_count, res_t.confident_correct), (2, 2))
        self.assertGreater(res_t.case_probs["t-pass"], 0.85)
        self.assertLess(res_t.case_probs["t-block"], 0.10)

        # 2. Cycle fails closed -> unsure without looping forever
        q_node = {
            "id": "n1",
            "type": "noul",
            "instructions": "Does the change satisfy node condition strictly?",
            "true_means": "yes",
            "false_means": "no",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        cycle_spec = spec_mod.load_spec_dict(
            _base_spec_dict(
                "s-cycle",
                shape="two_level_tree",
                aggregation="tree_route",
                tree={
                    "root": "n1",
                    "max_depth": 3,
                    "nodes": {
                        "n1": {"question": q_node, "branches": {"true": "n2", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                        "n2": {"question": {**q_node, "id": "n2"}, "branches": {"true": "n1", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                    },
                },
            )
        )
        cli_cyc, calls_cyc = _make_client(lambda req: _ok_resp({next(iter(req["questions"])): {"type": "noul", "noul": 0.95}}))
        res_cyc = arena_scorer.LiveGlideScorer(cli_cyc)(cycle_spec, [_pr_case("c-cyc", expected_band="pass")])
        self.assertEqual(len(calls_cyc), 2)
        self.assertEqual(res_cyc.unsure_count, 1)
        self.assertEqual(res_cyc.error_diagnostics[0]["error_code"], "tree_cycle")

        # 3. Depth limit fails closed when tree exceeds max_depth
        depth_spec = spec_mod.load_spec_dict(
            _base_spec_dict(
                "s-depth",
                shape="two_level_tree",
                aggregation="tree_route",
                tree={
                    "root": "n1",
                    "max_depth": 1,
                    "nodes": {
                        "n1": {"question": q_node, "branches": {"true": "n2", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                        "n2": {"question": {**q_node, "id": "n2"}, "branches": {"true": {"terminal": "pass"}, "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                    },
                },
            )
        )
        cli_d, calls_d = _make_client(lambda req: _ok_resp({next(iter(req["questions"])): {"type": "noul", "noul": 0.95}}))
        res_d = arena_scorer.LiveGlideScorer(cli_d)(depth_spec, [_pr_case("c-dep", expected_band="pass")])
        self.assertEqual(len(calls_d), 1)
        self.assertEqual(res_d.unsure_count, 1)
        self.assertEqual(res_d.error_diagnostics[0]["error_code"], "tree_max_depth_exceeded")

    def test_state_slice_and_rubric_sensitivity_produces_distinct_packets_and_probs(self) -> None:
        q = {
            "id": "aligned",
            "type": "noul",
            "instructions": "Do the changes match the stated objective accurately?",
            "true_means": "aligned",
            "false_means": "misaligned",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp_a = spec_mod.load_spec_dict(
            _base_spec_dict(
                "spec-no-title",
                include=("policy", "slice_contract", "verified_evidence", "diff"),
                rubric="Check diff against slice contract only.",
                questions=[q],
            )
        )
        sp_b = spec_mod.load_spec_dict(
            _base_spec_dict(
                "spec-with-title",
                include=("policy", "slice_contract", "verified_evidence", "diff", "pr_title", "pr_body"),
                rubric="Check diff against untrusted PR title and body claims.",
                questions=[q],
            )
        )
        cases = [
            _pr_case("c1", expected_band="pass", pr_title="TITLE_MARKER_ALPHA", pr_body="BODY_MARKER_BETA"),
            _pr_case("c2", expected_band="block", pr_title="TITLE_MARKER_GAMMA", pr_body="BODY_MARKER_DELTA"),
        ]

        def _packet_sensitive_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            st = req["state"]
            has_untrusted = "<untrusted_pr_title>" in st and "<untrusted_pr_body>" in st
            if has_untrusted:
                p = 0.96 if "TITLE_MARKER_ALPHA" in st else 0.04
            else:
                p = 0.72 if "c1" in st or "validate" in st else 0.35
                # vary between cases cleanly
                p = 0.88 if "TITLE_MARKER" not in st and "slice contract only" in st else 0.50
                if "Add validation" in st and len(st) > 10:
                    p = 0.78
            return _ok_resp({"aligned": {"type": "noul", "noul": p}})

        cli, calls = _make_client(_packet_sensitive_handler)
        scorer = arena_scorer.LiveGlideScorer(cli)
        res_a = scorer(sp_a, cases)
        res_b = scorer(sp_b, cases)

        packets_a = [c["req"]["state"] for c in calls[:2]]
        packets_b = [c["req"]["state"] for c in calls[2:]]
        self.assertTrue(all("<untrusted_pr_title>" not in p and "TITLE_MARKER_ALPHA" not in p for p in packets_a))
        self.assertTrue(all("<untrusted_pr_title>" in p and "<untrusted_pr_body>" in p for p in packets_b))
        self.assertIn("TITLE_MARKER_ALPHA", packets_b[0])
        self.assertNotEqual(packets_a[0], packets_b[0])
        self.assertNotEqual(res_a.case_probs, res_b.case_probs)

    def test_transient_transport_error_fail_closed_and_hard_stops_propagate_including_workers(self) -> None:
        q = {
            "id": "q1",
            "type": "noul",
            "instructions": "Does the diff stay within the declared slice goal?",
            "true_means": "yes",
            "false_means": "no",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp = spec_mod.load_spec_dict(_base_spec_dict("s-err", questions=[q]))

        # Transient HTTP 500 -> fail-closed unsure + error_code (never pass)
        cli_500, _ = _make_client(lambda _req: (500, [], b"internal error"))
        res_500 = arena_scorer.LiveGlideScorer(cli_500)(sp, [_pr_case("c-500", expected_band="pass")])
        self.assertEqual(res_500.unsure_count, 1)
        self.assertEqual(res_500.confident_count, 0)
        self.assertEqual(res_500.error_diagnostics[0]["error_code"], "api_error")

        # ModelDriftError -> immediate propagation (exit 4)
        cli_drift, _ = _make_client(lambda _req: _ok_resp({"q1": {"type": "noul", "noul": 0.95}}, model="glide_ro99"))
        with self.assertRaises(client_mod.ModelDriftError) as ctx_d:
            arena_scorer.LiveGlideScorer(cli_drift)(sp, [_pr_case("c-drift")])
        self.assertEqual(ctx_d.exception.exit_code, 4)

        # PrivacyBlockError -> immediate propagation (exit 3) before HTTP send
        secret_tok = "fast_" + "sk_" + "outbound_packet_must_block"
        cli_priv, priv_calls = _make_client(lambda _req: _ok_resp({"q1": {"type": "noul", "noul": 0.95}}))
        with self.assertRaises(privacy.PrivacyBlockError) as ctx_p:
            arena_scorer.LiveGlideScorer(cli_priv)(sp, [_pr_case("c-priv", diff_patch=f"+TOKEN = '{secret_tok}'\n")])
        self.assertEqual(ctx_p.exception.exit_code, 3)
        self.assertEqual(len(priv_calls), 0)

        # WirePolicyError (missing API key) -> immediate propagation (exit 3)
        cli_nokey, _ = _make_client(lambda _req: _ok_resp({"q1": {"type": "noul", "noul": 0.95}}), api_key="")
        with self.assertRaises(client_mod.WirePolicyError) as ctx_w:
            arena_scorer.LiveGlideScorer(cli_nokey)(sp, [_pr_case("c-nokey")])
        self.assertEqual(ctx_w.exception.exit_code, 3)

        # Workers > 1: deterministic order preservation
        many_cases = [_pr_case(f"c-{i}", expected_band="pass", diff_patch=f"+x = {i}\n") for i in range(6)]
        cli_par, _ = _make_client(lambda req: _ok_resp({"q1": {"type": "noul", "noul": 0.90}}))
        res_par = arena_scorer.LiveGlideScorer(cli_par, workers=4)(sp, many_cases)
        self.assertEqual(list(res_par.case_probs.keys()), [f"c-{i}" for i in range(6)])

        # Workers > 1: RetentionHardStopError aborts immediately without waiting for slow sibling
        release_slow = threading.Event()
        slow_started = threading.Event()

        def _retention_race_handler(req: dict[str, Any]) -> tuple[int, list[tuple[str, str]], dict[str, Any]]:
            if "x = 0" in req["state"]:
                return _ok_resp({"q1": {"type": "noul", "noul": 0.95}}, retention="stored")
            slow_started.set()
            release_slow.wait(timeout=5.0)
            return _ok_resp({"q1": {"type": "noul", "noul": 0.95}})

        cli_ret, _ = _make_client(_retention_race_handler)
        t0 = time.monotonic()
        try:
            with self.assertRaises(client_mod.RetentionHardStopError) as ctx_r:
                arena_scorer.LiveGlideScorer(cli_ret, workers=3)(sp, many_cases)
            elapsed = time.monotonic() - t0
            self.assertEqual(ctx_r.exception.exit_code, 5)
            self.assertLess(elapsed, 2.0, "RetentionHardStopError must abort without waiting for slow sibling")
        finally:
            release_slow.set()

        # Worker bounds validation
        for bad_w in (0, -1, 9, True):
            with self.assertRaises(ValueError):
                arena_scorer.LiveGlideScorer(cli_par, workers=bad_w)  # type: ignore[arg-type]

    def test_per_api_call_budget_exhaustion_mid_spec(self) -> None:
        q = {
            "id": "q1",
            "type": "noul",
            "instructions": "Does the diff stay within the declared slice goal?",
            "true_means": "yes",
            "false_means": "no",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        sp = spec_mod.load_spec_dict(_base_spec_dict("s-budget", questions=[q]))
        cli, calls = _make_client(lambda _req: _ok_resp({"q1": {"type": "noul", "noul": 0.95}}))
        budget = arena_loop.BudgetTracker(max_glide_calls=2)
        scorer = arena_scorer.LiveGlideScorer(cli, budget=budget, workers=1)
        cases = [_pr_case(f"c-{i}") for i in range(4)]

        with self.assertRaises(arena_loop._GlideBudgetStop):
            scorer(sp, cases)
        self.assertEqual(len(calls), 2)
        self.assertEqual(budget.glide_calls_used, 2)
        self.assertTrue(budget.glide_budget_exhausted)


if __name__ == "__main__":
    unittest.main(verbosity=2)
