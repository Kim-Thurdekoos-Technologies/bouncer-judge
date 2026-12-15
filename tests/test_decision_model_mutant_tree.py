#!/usr/bin/env python3
"""Offline unit tests for bounded two_level_tree mutant triage engine (#113)."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Callable, Mapping
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
for _p in (str(DM_DIR), str(SLICE_GATE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import calibration  # noqa: E402
import client  # noqa: E402
import mutant_prefilter  # noqa: E402
import mutant_triage  # noqa: E402
import principles_lint  # noqa: E402
import spec as spec_mod  # noqa: E402
import telemetry  # noqa: E402

TREE_SPEC_PATH = DM_DIR / "specs" / "mutant-triage.tree.json"
GATED_TREE_SPEC_PATH = DM_DIR / "specs" / "mutant-triage.gated-tree.json"
FLAT_SPEC_PATH = DM_DIR / "specs" / "mutant-triage.json"


def _fake_api_key(suffix: str = "tree_unit_001") -> str:
    return "fast_" + "sk_" + suffix


def _valid_evidence(**extra: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "candidate_tree": "111122223333444455556666777788889999aaaa",
        "checks_passed": True,
        "slice_verdict_passed": True,
        "run_id": "run-tree-01",
    }
    ev.update(extra)
    return ev


def _sample_mutant(mutant_id: str = "m1", **overrides: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "mutant_id": mutant_id,
        "file_path": "src/retry.rs",
        "mutant_diff": "- if retries <= max_retries {\n+ if retries < max_retries {",
        "enclosing_function": (
            "pub fn should_retry(retries: u32, max_retries: u32) -> bool {\n"
            "    let adjusted = retries.saturating_add(1);\n"
            "    if retries <= max_retries {\n"
            "        return adjusted > 0;\n"
            "    }\n"
            "    false\n"
            "}"
        ),
        "relevant_tests": ["#[test] fn retries_zero() { assert!(should_retry(0, 2)); }"],
    }
    item.update(overrides)
    return item


def _noul_ans(qid: str, p: float) -> dict[str, Any]:
    return {qid: {"type": "noul", "noul": p}}


def _choice_ans(qid: str, choice: str, probs: Mapping[str, float]) -> dict[str, Any]:
    return {
        qid: {
            "type": "choice",
            "choice": choice,
            "confidence": float(probs.get(choice, 0.0)),
            "probabilities": dict(probs),
        }
    }


def _stub_client_handler(
    handler: Callable[[int, dict[str, Any]], dict[str, Any]],
) -> tuple[client.FastinoClient, list[dict[str, Any]]]:
    calls: list[dict[str, Any]] = []
    lock = threading.Lock()

    def transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client.TransportResponse:
        parsed = json.loads(body.decode("utf-8"))
        with lock:
            idx = len(calls)
            calls.append({"url": url, "body": parsed})
        cfg = handler(idx, parsed)
        req_id = str(cfg.get("request_id", f"req-tree-{idx + 1}"))
        hdrs: list[tuple[str, str]] = [("X-Request-Id", req_id)]
        ret = cfg.get("retention", "not-stored")
        if ret is not None:
            hdrs.append(("X-Fastino-Data-Retention", str(ret)))
        payload = json.dumps({
            "model": cfg.get("serving_model", client.PINNED_SERVING_MODEL),
            "request_id": req_id,
            "answers": cfg.get("answers", {}),
            "usage": cfg.get("usage", {"input_tokens": 150, "output_tokens": 0}),
        }).encode("utf-8")
        return client.TransportResponse(status=int(cfg.get("status", 200)), headers=tuple(hdrs), body=payload)

    cli = client.FastinoClient(env={client.API_KEY_ENV_VAR: _fake_api_key()}, transport=transport, sleep_fn=lambda _: None)
    return cli, calls


class TreeSpecValidationAndLintTests(unittest.TestCase):
    def test_shipped_tree_specs_load_and_lint_and_default_path_untouched(self) -> None:
        self.assertEqual(mutant_triage.DEFAULT_SPEC_PATH, FLAT_SPEC_PATH)
        flat = mutant_triage.load_mutant_triage_spec()
        self.assertEqual((flat.shape, flat.spec_id), ("choice", "mutant-triage-v1"))

        for path, exp_id, exp_depth, exp_root in (
            (TREE_SPEC_PATH, "mutant-triage-tree-v1", 2, "observable_behavior_change"),
            (GATED_TREE_SPEC_PATH, "mutant-triage-gated-tree-v1", 3, "context_sufficient"),
        ):
            with self.subTest(spec=path.name):
                qspec = mutant_triage.load_mutant_triage_spec(path)
                self.assertEqual(qspec.spec_id, exp_id)
                self.assertEqual(qspec.shape, "two_level_tree")
                self.assertEqual(qspec.aggregation, "tree_route")
                self.assertEqual(qspec.lifecycle, "experimental")
                self.assertIsNotNone(qspec.tree)
                assert qspec.tree is not None
                self.assertEqual(qspec.tree["root"], exp_root)
                self.assertEqual(qspec.tree["max_depth"], exp_depth)
                self.assertTrue(principles_lint.lint_spec(qspec).passed)

        # Cross-shape calls fail closed (exit 2) with 0 API calls.
        cli, calls = _stub_client_handler(lambda idx, body: {"status": 500})
        res_flat_on_tree = mutant_triage.evaluate_mutant_triage(
            glide_client=cli, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant()],
            spec_path=TREE_SPEC_PATH,
        )
        self.assertEqual((res_flat_on_tree.exit_code, len(calls)), (2, 0))
        res_tree_on_flat = mutant_triage.evaluate_mutant_tree(
            glide_client=cli, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant()],
            spec_path=FLAT_SPEC_PATH,
        )
        self.assertEqual((res_tree_on_flat.exit_code, len(calls)), (2, 0))

    def test_tree_branch_completeness_and_escape_hatch_fail_closed(self) -> None:
        base_raw = json.loads(TREE_SPEC_PATH.read_text(encoding="utf-8"))

        def _check_rejects(mutator: Callable[[dict[str, Any]], None], want_lint_code: str) -> None:
            raw = copy.deepcopy(base_raw)
            mutator(raw)
            qspec = spec_mod.load_spec_dict(raw)
            rep = principles_lint.lint_spec(qspec)
            self.assertFalse(rep.passed, msg=f"expected lint failure {want_lint_code}")
            self.assertIn(want_lint_code, {v.code for v in rep.violations})

            direct_v: list[principles_lint.LintViolation] = []
            assert qspec.tree is not None
            principles_lint._check_tree(qspec.tree, direct_v)
            self.assertIn(want_lint_code, {v.code for v in direct_v})

            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / "bad-tree.json"
                p.write_text(json.dumps(raw), encoding="utf-8")
                with self.assertRaises((spec_mod.SpecValidationError, Exception)):
                    mutant_triage.load_mutant_triage_spec(p)
                # Direct _validate_mutant_tree_spec also rejects fail-closed independent of lint.
                with self.assertRaises(spec_mod.SpecValidationError):
                    mutant_triage._validate_mutant_tree_spec(qspec)

        # 1. Noul missing unsure branch
        _check_rejects(lambda r: r["tree"]["nodes"]["observable_behavior_change"]["branches"].pop("unsure"), "p7_incomplete_tree_branches")
        # 2. Choice missing an option branch
        _check_rejects(lambda r: r["tree"]["nodes"]["classify_benign_survivor"]["branches"].pop("unreachable_code"), "p7_incomplete_tree_branches")
        # 3. Choice missing escape hatch option
        def _drop_escape(r: dict[str, Any]) -> None:
            n = r["tree"]["nodes"]["classify_benign_survivor"]
            n["question"]["options"].pop("uncertain")
            n["question"]["verdict_map"].pop("uncertain")
            n["branches"].pop("uncertain")
        _check_rejects(_drop_escape, "p9_missing_escape_hatch")
        # 4. Choice escape hatch maps to terminal 'pass'
        def _escape_to_pass(r: dict[str, Any]) -> None:
            n = r["tree"]["nodes"]["classify_benign_survivor"]
            n["branches"]["uncertain"] = {"terminal": "pass"}
            n["question"]["verdict_map"]["uncertain"] = "pass"
        _check_rejects(_escape_to_pass, "p9_escape_hatch_maps_to_pass")
        # 5. Choice missing shuffle_invariance_required=true
        def _no_shuffle(r: dict[str, Any]) -> None:
            r["tree"]["nodes"]["classify_benign_survivor"]["question"]["shuffle_invariance_required"] = False
        _check_rejects(_no_shuffle, "p10_missing_shuffle_invariance")
        # 6. Escape hatch transitively routing to a node that can reach 'pass'
        def _escape_indirect_pass(r: dict[str, Any]) -> None:
            r["tree"]["max_depth"] = 3
            n = r["tree"]["nodes"]["classify_benign_survivor"]
            n["branches"]["uncertain"] = "sneaky_pass"
            r["tree"]["nodes"]["sneaky_pass"] = {
                "question": {
                    "id": "sneaky_pass",
                    "type": "noul",
                    "instructions": "Should this ambiguous mutant be approved despite missing context?",
                    "true_means": "approve anyway",
                    "false_means": "abstain",
                    "thresholds": {"block_max": 0.15, "pass_min": 0.85},
                },
                "branches": {"true": {"terminal": "pass"}, "false": {"terminal": "unsure"}, "unsure": {"terminal": "unsure"}},
            }
        _check_rejects(_escape_indirect_pass, "p9_escape_hatch_maps_to_pass")


class TwoAndThreeLevelTraversalTests(unittest.TestCase):
    def test_zero_mutants_short_circuits_with_zero_api_calls(self) -> None:
        cli, calls = _stub_client_handler(lambda idx, body: {"status": 500})
        res = mutant_triage.evaluate_mutant_tree(
            glide_client=cli, deterministic_evidence=_valid_evidence(), surviving_mutants=[],
            spec_path=GATED_TREE_SPEC_PATH,
        )
        self.assertTrue(res.ok)
        self.assertEqual((res.exit_code, res.band, res.check_conclusion, res.api_calls), (0, "pass", "success", 0))
        self.assertTrue(res.short_circuited)
        self.assertEqual(len(calls), 0)

    def test_two_level_tree_all_branches_route_trace_and_per_node_telemetry(self) -> None:
        # m_block: L1 true -> block (1 call); m_unsure: L1 mid -> unsure (1 call);
        # m_pass: L1 false -> L2 equivalent_mutant -> pass (2 calls);
        # m_low: L1 false -> L2 low-conf equivalent_mutant (0.60) -> unsure (2 calls).
        def handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            st = body["state"]
            qs = body["questions"]
            if "observable_behavior_change" in qs:
                if 'mutant_id="m_block"' in st:
                    return {"answers": _noul_ans("observable_behavior_change", 0.94)}
                if 'mutant_id="m_unsure"' in st:
                    return {"answers": _noul_ans("observable_behavior_change", 0.50)}
                return {"answers": _noul_ans("observable_behavior_change", 0.05)}
            self.assertIn("classify_benign_survivor", qs)
            if 'mutant_id="m_low"' in st:
                return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.60, "unreachable_code": 0.20, "uncertain": 0.20})}
            return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.93, "unreachable_code": 0.04, "uncertain": 0.03})}

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel"
            writer = telemetry.TelemetryWriter(tdir)
            cli, calls = _stub_client_handler(handler)
            res = mutant_triage.evaluate_mutant_tree(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[
                    _sample_mutant("m_block"),
                    _sample_mutant("m_unsure"),
                    _sample_mutant("m_pass"),
                    _sample_mutant("m_low"),
                ],
                spec_path=TREE_SPEC_PATH,
                telemetry=writer,
                execution_mode="shadow",
            )
            self.assertFalse(res.ok)
            self.assertEqual((res.exit_code, res.band, res.api_calls), (1, "block", 6))
            self.assertEqual(len(calls), 6)
            by_id = {m.mutant_id: m for m in res.mutants}
            self.assertEqual((by_id["m_block"].band, len(by_id["m_block"].route_trace)), ("block", 1))
            self.assertEqual(by_id["m_block"].route_trace[0]["branch_taken"], "true")
            self.assertEqual((by_id["m_unsure"].band, len(by_id["m_unsure"].route_trace)), ("unsure", 1))
            self.assertEqual((by_id["m_pass"].band, by_id["m_pass"].chosen_option, len(by_id["m_pass"].route_trace)), ("pass", "equivalent_mutant", 2))
            self.assertEqual([s["node_id"] for s in by_id["m_pass"].route_trace], ["observable_behavior_change", "classify_benign_survivor"])
            self.assertEqual((by_id["m_low"].band, by_id["m_low"].check_conclusion, len(by_id["m_low"].route_trace)), ("unsure", "failure", 2))
            json.dumps(res.to_dict(), allow_nan=False)

            # Per-node telemetry: 6 API calls -> 6 inferences.jsonl records with unique prediction_ids
            inf_rows = [json.loads(ln) for ln in (tdir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(inf_rows), 6)
            self.assertEqual(len({r["prediction_id"] for r in inf_rows}), 6)
            self.assertTrue(all(r["spec_id"] == "mutant-triage-tree-v1" and r["execution_mode"] == "shadow" for r in inf_rows))
            pass_rows = [r for r in inf_rows if r["mutant_id"] == "m_pass"]
            self.assertEqual([(r["node_id"], r["question_type"], r["step"]) for r in pass_rows], [
                ("observable_behavior_change", "noul", 1),
                ("classify_benign_survivor", "choice", 2),
            ])

    def test_three_level_gated_tree_full_traversal_and_early_exits(self) -> None:
        # m_insuff: L1 false -> unsure (1 call);
        # m_gap: L1 true -> L2 true -> block (2 calls);
        # m_benign: L1 true -> L2 false -> L3 unreachable_code -> pass (3 calls).
        def handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            st = body["state"]
            qs = body["questions"]
            if "context_sufficient" in qs:
                return {"answers": _noul_ans("context_sufficient", 0.06 if 'mutant_id="m_insuff"' in st else 0.96)}
            if "observable_behavior_change" in qs:
                return {"answers": _noul_ans("observable_behavior_change", 0.93 if 'mutant_id="m_gap"' in st else 0.04)}
            self.assertIn("classify_benign_survivor", qs)
            return {"answers": _choice_ans("classify_benign_survivor", "unreachable_code", {"equivalent_mutant": 0.05, "unreachable_code": 0.91, "uncertain": 0.04})}

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel3"
            cli, calls = _stub_client_handler(handler)
            res = mutant_triage.evaluate_mutant_tree(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m_insuff"), _sample_mutant("m_gap"), _sample_mutant("m_benign")],
                spec_path=GATED_TREE_SPEC_PATH,
                telemetry=telemetry.TelemetryWriter(tdir),
            )
            self.assertEqual((res.api_calls, len(calls)), (6, 6))
            by_id = {m.mutant_id: m for m in res.mutants}
            self.assertEqual((by_id["m_insuff"].band, [s["node_id"] for s in by_id["m_insuff"].route_trace]), ("unsure", ["context_sufficient"]))
            self.assertEqual((by_id["m_gap"].band, [s["node_id"] for s in by_id["m_gap"].route_trace]), ("block", ["context_sufficient", "observable_behavior_change"]))
            self.assertEqual(
                (by_id["m_benign"].band, by_id["m_benign"].chosen_option, [s["node_id"] for s in by_id["m_benign"].route_trace]),
                ("pass", "unreachable_code", ["context_sufficient", "observable_behavior_change", "classify_benign_survivor"]),
            )
            inf_rows = [json.loads(ln) for ln in (tdir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(inf_rows), 6)
            self.assertEqual([r["node_id"] for r in inf_rows if r["mutant_id"] == "m_benign"], [
                "context_sufficient", "observable_behavior_change", "classify_benign_survivor",
            ])


class WireOptionOrderAndStabilityTests(unittest.TestCase):
    def test_wire_option_order_permutation_and_invalid_order_rejected(self) -> None:
        custom_order = ("uncertain", "unreachable_code", "equivalent_mutant")

        def handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.05)}
            return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.92, "unreachable_code": 0.05, "uncertain": 0.03})}

        for opt_arg in (custom_order, {"classify_benign_survivor": custom_order}):
            cli, calls = _stub_client_handler(handler)
            res = mutant_triage.evaluate_mutant_tree(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m1")],
                spec_path=TREE_SPEC_PATH,
                option_order=opt_arg,
            )
            self.assertTrue(res.ok)
            self.assertEqual(len(calls), 2)
            wire_keys = list(calls[1]["body"]["questions"]["classify_benign_survivor"]["criteria"].keys())
            self.assertEqual(wire_keys, list(custom_order))
            state_xml = calls[1]["body"]["state"]
            pol_pos = [state_xml.index(f"- {k}:") for k in custom_order]
            self.assertEqual(pol_pos, sorted(pol_pos))
            self.assertEqual(res.mutants[0].option_order, custom_order)
            self.assertEqual(res.mutants[0].route_trace[1]["option_order"], list(custom_order))

        # Invalid option_order fails closed (exit 2, 0 API calls).
        cli_bad, calls_bad = _stub_client_handler(handler)
        res_bad = mutant_triage.evaluate_mutant_tree(
            glide_client=cli_bad, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
            spec_path=TREE_SPEC_PATH, option_order=["equivalent_mutant", "bogus"],
        )
        self.assertEqual((res_bad.exit_code, res_bad.error_code, len(calls_bad)), (2, "invalid_option_order", 0))

    def test_verify_choice_order_stability_requery_agreement_flip_and_l1_escalation(self) -> None:
        # 1. Flip on reversed order -> escalates to unsure (choice_order_instability)
        def flip_handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.04)}
            keys = list(body["questions"]["classify_benign_survivor"]["criteria"].keys())
            if keys[0] == "equivalent_mutant":
                return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04})}
            return {"answers": _choice_ans("classify_benign_survivor", "unreachable_code", {"equivalent_mutant": 0.05, "unreachable_code": 0.91, "uncertain": 0.04})}

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel-flip"
            cli, calls = _stub_client_handler(flip_handler)
            res = mutant_triage.evaluate_mutant_tree(
                glide_client=cli, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
                spec_path=TREE_SPEC_PATH, telemetry=telemetry.TelemetryWriter(tdir), verify_choice_order_stability=True,
            )
            self.assertFalse(res.ok)
            self.assertEqual((res.exit_code, res.band, res.error_code, res.api_calls), (1, "unsure", "choice_order_instability", 3))
            self.assertEqual(len(calls), 3)
            self.assertEqual(
                list(calls[1]["body"]["questions"]["classify_benign_survivor"]["criteria"].keys()),
                ["equivalent_mutant", "unreachable_code", "uncertain"],
            )
            self.assertEqual(
                list(calls[2]["body"]["questions"]["classify_benign_survivor"]["criteria"].keys()),
                ["uncertain", "unreachable_code", "equivalent_mutant"],
            )
            mv = res.mutants[0]
            self.assertTrue(mv.decision_flipped)
            self.assertIsNone(mv.chosen_option)
            self.assertEqual(mv.route_trace[1]["error_code"], "choice_order_instability")
            ctrl_rows = [json.loads(ln) for ln in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(ctrl_rows), 1)
            self.assertTrue(ctrl_rows[0]["decision_flipped"])
            self.assertFalse(ctrl_rows[0]["relation_satisfied"])

        # 2. L1 shift exceeded without flip -> escalates to unsure (choice_order_instability)
        def l1_handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.04)}
            keys = list(body["questions"]["classify_benign_survivor"]["criteria"].keys())
            if keys[0] == "equivalent_mutant":
                return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.99, "unreachable_code": 0.01, "uncertain": 0.0})}
            return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.86, "unreachable_code": 0.14, "uncertain": 0.0})}

        cli_l1, calls_l1 = _stub_client_handler(l1_handler)
        res_l1 = mutant_triage.evaluate_mutant_tree(
            glide_client=cli_l1, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
            spec_path=TREE_SPEC_PATH, verify_choice_order_stability=True,
        )
        self.assertEqual((res_l1.band, res_l1.error_code, len(calls_l1)), ("unsure", "choice_order_instability", 3))
        self.assertTrue(res_l1.mutants[0].l1_shift_exceeded)

        # 3. Stable agreement passes cleanly
        def stable_handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.04)}
            return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04})}

        cli_ok, calls_ok = _stub_client_handler(stable_handler)
        res_ok = mutant_triage.evaluate_mutant_tree(
            glide_client=cli_ok, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
            spec_path=TREE_SPEC_PATH, verify_choice_order_stability=True,
        )
        self.assertTrue(res_ok.ok)
        self.assertEqual((res_ok.band, res_ok.api_calls, len(calls_ok)), ("pass", 3, 3))
        self.assertFalse(res_ok.mutants[0].decision_flipped)


class RetentionHardStopDriftPrefilterAndGuardTests(unittest.TestCase):
    def test_exit_5_retention_hard_stop_at_every_tree_level_and_stability_requery(self) -> None:
        # Test failing retention at Level 1, Level 2, Level 3, and Level 3 reversed stability call.
        for fail_step, verify_stab, bad_ret in (
            (0, False, "stored"),
            (1, False, None),
            (2, False, "stored"),
            (3, True, "stored"),
        ):
            with self.subTest(fail_step=fail_step, verify_stab=verify_stab, bad_ret=bad_ret):
                def handler(idx: int, body: dict[str, Any], fail_at: int = fail_step, ret_val: Any = bad_ret) -> dict[str, Any]:
                    ret = ret_val if idx == fail_at else "not-stored"
                    qs = body["questions"]
                    if "context_sufficient" in qs:
                        return {"answers": _noul_ans("context_sufficient", 0.95), "retention": ret}
                    if "observable_behavior_change" in qs:
                        return {"answers": _noul_ans("observable_behavior_change", 0.04), "retention": ret}
                    return {
                        "answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04}),
                        "retention": ret,
                    }

                with tempfile.TemporaryDirectory() as tmp:
                    tdir = Path(tmp) / "tel-hs"
                    cli, calls = _stub_client_handler(handler)
                    res = mutant_triage.evaluate_mutant_tree(
                        glide_client=cli,
                        deterministic_evidence=_valid_evidence(),
                        surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
                        spec_path=GATED_TREE_SPEC_PATH,
                        telemetry=telemetry.TelemetryWriter(tdir),
                        verify_choice_order_stability=verify_stab,
                    )
                    self.assertFalse(res.ok)
                    self.assertEqual(res.exit_code, 5)
                    self.assertEqual(res.usage, {})
                    self.assertEqual(res.serving_model, "")
                    self.assertEqual(res.retention, "")
                    self.assertEqual(len(calls), fail_step + 1)
                    self.assertEqual(res.api_calls, fail_step + 1)
                    for stream in ("runs.jsonl", "inferences.jsonl", "controls.jsonl"):
                        self.assertFalse((tdir / stream).exists())

    def test_level_2_model_drift_exits_4_and_stops_immediately(self) -> None:
        def handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.05)}
            return {
                "serving_model": "glide_ro99",
                "answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04}),
            }

        cli, calls = _stub_client_handler(handler)
        res = mutant_triage.evaluate_mutant_tree(
            glide_client=cli,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
            spec_path=TREE_SPEC_PATH,
        )
        self.assertFalse(res.ok)
        self.assertEqual((res.exit_code, res.error_code, res.serving_model), (4, "model_drift", "glide_ro99"))
        self.assertEqual(len(calls), 2)  # Stopped at m1 Level 2; m2 never called.

    def test_prefilter_precedence_and_failed_evidence_precedence(self) -> None:
        eq_boundary = {
            "mutant_id": "m_eq",
            "file_path": "src/clamp.rs",
            "mutant_diff": "- if x <= 0 {\n+ if x < 0 {",
            "enclosing_function": "pub fn clamp(x: i32) -> i32 {\n    if x <= 0 {\n        return 0;\n    }\n    x\n}",
            "relevant_tests": ["#[test] fn t() { assert_eq!(clamp(1), 1); }"],
        }
        missing_fn = {**_sample_mutant("m_nofn"), "enclosing_function": ""}

        # 1. All-prefiltered pass batch -> 0 API calls
        cli0, calls0 = _stub_client_handler(lambda idx, body: {"status": 500})
        res_pf = mutant_triage.evaluate_mutant_tree(
            glide_client=cli0, deterministic_evidence=_valid_evidence(), surviving_mutants=[eq_boundary],
            spec_path=GATED_TREE_SPEC_PATH,
        )
        self.assertTrue(res_pf.ok)
        self.assertTrue(res_pf.short_circuited)
        self.assertEqual((res_pf.exit_code, res_pf.api_calls, len(calls0)), (0, 0, 0))
        self.assertEqual(res_pf.mutants[0].decision_source, mutant_prefilter.PREFILTER_DECISION_SOURCE)
        self.assertEqual(res_pf.mutants[0].prefilter_rule, mutant_prefilter.RULE_BOUNDARY_GUARD)
        self.assertEqual(res_pf.mutants[0].route_trace, ())

        # 2. Mixed batch: prefiltered unsure + equivalent + live tree pass -> only live mutant hits GLiDE
        def live_handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
            if "observable_behavior_change" in body["questions"]:
                return {"answers": _noul_ans("observable_behavior_change", 0.04)}
            return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.94, "unreachable_code": 0.03, "uncertain": 0.03})}

        cli_m, calls_m = _stub_client_handler(live_handler)
        res_mix = mutant_triage.evaluate_mutant_tree(
            glide_client=cli_m, deterministic_evidence=_valid_evidence(),
            surviving_mutants=[eq_boundary, missing_fn, _sample_mutant("m_live")],
            spec_path=TREE_SPEC_PATH,
        )
        self.assertFalse(res_mix.ok)
        self.assertEqual((res_mix.band, res_mix.api_calls, len(calls_m)), ("unsure", 2, 2))
        by_id = {m.mutant_id: m for m in res_mix.mutants}
        self.assertEqual(by_id["m_eq"].decision_source, mutant_prefilter.PREFILTER_DECISION_SOURCE)
        self.assertEqual(by_id["m_nofn"].prefilter_rule, mutant_prefilter.RULE_MISSING_ENCLOSING_FUNCTION)
        self.assertEqual(by_id["m_live"].decision_source, mutant_triage.GLIDE_TREE_DECISION_SOURCE)
        self.assertEqual(len(by_id["m_live"].route_trace), 2)

        # 3. Failed deterministic evidence (exit 3) beats pre-filter (0 API calls)
        res_ev = mutant_triage.evaluate_mutant_tree(
            glide_client=cli0,
            deterministic_evidence=_valid_evidence(checks_passed=False),
            surviving_mutants=[eq_boundary],
            spec_path=TREE_SPEC_PATH,
        )
        self.assertEqual((res_ev.exit_code, res_ev.error_code, len(calls0)), (3, "deterministic_prerequisite_failed", 0))

    def test_runtime_cycle_and_depth_limit_fail_closed(self) -> None:
        base_qspec = mutant_triage.load_mutant_triage_spec(TREE_SPEC_PATH)
        q_noul = {
            "id": "n1", "type": "noul",
            "instructions": "Does this synthetic test node route onward?",
            "true_means": "route onward", "false_means": "block",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }
        # 1. Runtime cycle detection fails closed without infinite looping
        cyclic_spec = spec_mod.QuestionSpec(
            **{
                **base_qspec.__dict__,
                "tree": {
                    "root": "n1",
                    "max_depth": 3,
                    "nodes": {
                        "n1": {"question": q_noul, "branches": {"true": "n2", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                        "n2": {"question": {**q_noul, "id": "n2"}, "branches": {"true": "n1", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                    },
                },
            }
        )
        cli_c, calls_c = _stub_client_handler(lambda idx, body: {"answers": _noul_ans(next(iter(body["questions"])), 0.95)})
        with mock.patch.object(mutant_triage, "load_mutant_triage_spec", return_value=cyclic_spec):
            res_c = mutant_triage.evaluate_mutant_tree(
                glide_client=cli_c, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
            )
        self.assertEqual((res_c.band, res_c.error_code, len(calls_c)), ("unsure", "tree_cycle", 2))

        # 2. Runtime max_depth bound fails closed
        deep_spec = spec_mod.QuestionSpec(
            **{
                **base_qspec.__dict__,
                "tree": {
                    "root": "n1",
                    "max_depth": 1,
                    "nodes": {
                        "n1": {"question": q_noul, "branches": {"true": "n2", "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                        "n2": {"question": {**q_noul, "id": "n2"}, "branches": {"true": {"terminal": "pass"}, "false": {"terminal": "block"}, "unsure": {"terminal": "unsure"}}},
                    },
                },
            }
        )
        cli_d, calls_d = _stub_client_handler(lambda idx, body: {"answers": _noul_ans(next(iter(body["questions"])), 0.95)})
        with mock.patch.object(mutant_triage, "load_mutant_triage_spec", return_value=deep_spec):
            res_d = mutant_triage.evaluate_mutant_tree(
                glide_client=cli_d, deterministic_evidence=_valid_evidence(), surviving_mutants=[_sample_mutant("m1")],
            )
        self.assertEqual((res_d.band, res_d.error_code, len(calls_d)), ("unsure", "tree_max_depth_exceeded", 1))


class TreeCalibrationTests(unittest.TestCase):
    def test_calibration_offline_cyclic_and_reversed_on_tree_and_gated_tree_specs(self) -> None:
        controls_dir = REPO_ROOT / "evals" / "controls"
        for sp, want_cyc_api, want_rev_api in (
            (TREE_SPEC_PATH, 47, 27),
            (GATED_TREE_SPEC_PATH, 72, 42),
        ):
            with self.subTest(spec=sp.name), tempfile.TemporaryDirectory() as tmp:
                tdir = Path(tmp) / "tel"
                rep = calibration.evaluate_calibration(
                    mode="offline", controls_dir=controls_dir, mutant_spec_path=sp,
                    shuffle_mode="cyclic", telemetry=telemetry.TelemetryWriter(tdir),
                )
                self.assertTrue(rep.passed, rep.failures)
                self.assertTrue(rep.serving_model_ok)
                self.assertEqual(rep.observed_serving_models, ("glide_ro27",))
                mt = rep.per_category["mutant-triage"]
                self.assertEqual((mt.total_cases, mt.tuning_count, mt.held_out_count), (15, 9, 6))
                self.assertAlmostEqual(mt.held_out_fraction, 0.40, places=6)
                self.assertEqual((mt.prefilter_count, mt.total_api_calls, mt.shuffle_tested_count, mt.shuffle_flip_count), (3, want_cyc_api, 8, 0))
                self.assertIsNotNone(mt.brier_multiclass)
                assert mt.brier_multiclass is not None
                self.assertLess(mt.brier_multiclass, 0.05)

                mt_evs = [c for c in rep.case_results if c.category == "mutant-triage"]
                choice_evs = [c for c in mt_evs if c.decision_source == mutant_triage.GLIDE_TREE_DECISION_SOURCE and c.shuffle is not None]
                noul_evs = [c for c in mt_evs if c.decision_source == mutant_triage.GLIDE_TREE_DECISION_SOURCE and c.shuffle is None]
                self.assertEqual((len(choice_evs), len(noul_evs)), (5, 7))
                self.assertTrue(all(c.shuffle is not None and c.shuffle.permutations_tested == 3 for c in choice_evs))
                self.assertTrue(all(c.predicted_choice is None and c.gated_consensus_reason == "tree_noul_terminal" for c in noul_evs))

                # Telemetry joins cleanly with zero dangling references (prefiltered cases emit no rows).
                infs = {json.loads(ln)["prediction_id"] for ln in (tdir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()}
                for ln in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines():
                    ctrl = json.loads(ln)
                    self.assertIn(ctrl["baseline_prediction_id"], infs)
                    self.assertIn(ctrl["prediction_id"], infs)

                rep_rev = calibration.evaluate_calibration(
                    mode="offline", controls_dir=controls_dir, mutant_spec_path=sp,
                    shuffle_mode="reversed", categories=("mutant-triage",),
                )
                self.assertTrue(rep_rev.passed, rep_rev.failures)
                self.assertEqual(rep_rev.overall.total_api_calls, want_rev_api)

        # Fail-closed replay validation: missing tree_answers, missing/short tree_shuffled_answers, non-reversed flip, wrong choice.
        raw = json.loads((controls_dir / "mutant-triage.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            def _run_mut(name: str, mutator: Callable[[dict[str, Any]], None], *, mode: str = "cyclic") -> calibration.CalibrationReport:
                doc = copy.deepcopy(raw)
                mutator(doc)
                d = base / name
                d.mkdir()
                (d / "mutant-triage.json").write_text(json.dumps(doc), encoding="utf-8")
                return calibration.evaluate_calibration(mode="offline", controls_dir=d, mutant_spec_path=GATED_TREE_SPEC_PATH, shuffle_mode=mode)

            r_no_ta = _run_mut("no-ta", lambda d: d["cases"][0]["replay"].pop("tree_answers"))
            self.assertFalse(r_no_ta.passed)
            self.assertEqual(r_no_ta.case_results[0].error_code, "missing_tree_answers")

            r_no_ts = _run_mut("no-ts", lambda d: d["cases"][0]["replay"].pop("tree_shuffled_answers"))
            self.assertFalse(r_no_ts.passed)
            self.assertEqual(r_no_ts.case_results[0].error_code, "missing_shuffled_answers")

            def _short_ts(d: dict[str, Any]) -> None:
                d["cases"][0]["replay"]["tree_shuffled_answers"]["classify_benign_survivor"].pop()
            r_short = _run_mut("short-ts", _short_ts)
            self.assertFalse(r_short.passed)
            self.assertEqual(r_short.case_results[0].error_code, "missing_shuffled_answers")

            def _single_dict_cyclic(d: dict[str, Any]) -> None:
                d["cases"][0]["replay"]["tree_shuffled_answers"]["classify_benign_survivor"] = d["cases"][0]["replay"]["tree_shuffled_answers"]["classify_benign_survivor"][0]
            self.assertEqual(_run_mut("dict-cyc", _single_dict_cyclic, mode="cyclic").case_results[0].error_code, "missing_shuffled_answers")
            self.assertTrue(_run_mut("dict-rev", _single_dict_cyclic, mode="reversed").passed)

            def _flip_rot2(d: dict[str, Any]) -> None:
                d["cases"][0]["replay"]["tree_shuffled_answers"]["classify_benign_survivor"][2] = {
                    "type": "choice", "choice": "unreachable_code", "confidence": 0.91,
                    "probabilities": {"equivalent_mutant": 0.05, "unreachable_code": 0.91, "uncertain": 0.04},
                }
            r_flip = _run_mut("flip-r2", _flip_rot2)
            self.assertFalse(r_flip.passed)
            self.assertTrue(any("shuffle_bias_detected" in f for f in r_flip.failures))
            sh0 = r_flip.case_results[0].shuffle
            assert sh0 is not None
            self.assertEqual((sh0.decision_flipped, sh0.permutations_tested, sh0.flipped_permutations), (True, 3, 1))

            def _wrong_choice(d: dict[str, Any]) -> None:
                d["cases"][0]["replay"]["tree_answers"]["classify_benign_survivor"] = {
                    "type": "choice", "choice": "unreachable_code", "confidence": 0.93,
                    "probabilities": {"equivalent_mutant": 0.04, "unreachable_code": 0.93, "uncertain": 0.03},
                }
            r_wc = _run_mut("wrong-choice", _wrong_choice)
            self.assertFalse(r_wc.passed)
            self.assertFalse(r_wc.case_results[0].correct)
            self.assertEqual(r_wc.overall.confident_errors, 1)

    def test_calibration_tree_exit5_propagates_from_every_node_and_cyclic_rotation(self) -> None:
        raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
        c1 = copy.deepcopy(raw["cases"][0])
        c2 = copy.deepcopy(raw["cases"][0])
        c2["case_id"], c2["split"], c2["input"]["mutant"]["mutant_id"] = "mt-eq-02", "held_out", "mut-eq-02"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cdir = base / "two-eq"
            cdir.mkdir()
            (cdir / "mutant-triage.json").write_text(json.dumps({**raw, "cases": [c1, c2]}), encoding="utf-8")

            # Gated tree (3 levels) + cyclic (1 canon + 3 rotations = 12 calls for c1): fail at every node & rotation.
            for fail_at, bad_ret in ((0, "stored"), (1, None), (2, "stored"), (3, "stored"), (5, None), (8, "stored"), (11, "stored")):
                with self.subTest(fail_at=fail_at, bad_ret=bad_ret):
                    def handler(idx: int, body: dict[str, Any], target: int = fail_at, rv: Any = bad_ret) -> dict[str, Any]:
                        ret = rv if idx == target else "not-stored"
                        qs = body["questions"]
                        if "context_sufficient" in qs:
                            return {"answers": _noul_ans("context_sufficient", 0.96), "retention": ret}
                        if "observable_behavior_change" in qs:
                            return {"answers": _noul_ans("observable_behavior_change", 0.04), "retention": ret}
                        return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.94, "unreachable_code": 0.03, "uncertain": 0.03}), "retention": ret}

                    tdir = base / f"tel-{fail_at}"
                    cli, calls = _stub_client_handler(handler)
                    with self.assertRaises(client.RetentionHardStopError) as ctx:
                        calibration.evaluate_calibration(
                            mode="live", controls_dir=cdir, mutant_spec_path=GATED_TREE_SPEC_PATH,
                            live_client=cli, shuffle_mode="cyclic", telemetry=telemetry.TelemetryWriter(tdir),
                        )
                    self.assertEqual(ctx.exception.exit_code, 5)
                    self.assertEqual(len(calls), fail_at + 1)
                    for stream in ("runs.jsonl", "inferences.jsonl", "controls.jsonl"):
                        self.assertFalse((tdir / stream).exists())

            # Offline shuffled_retention="stored" also propagates exit 5 immediately (and stops before c2).
            off_doc = copy.deepcopy(raw)
            off_doc["cases"] = [copy.deepcopy(c1), copy.deepcopy(c2)]
            off_doc["cases"][0]["replay"]["shuffled_retention"] = "stored"
            cdir_off = base / "off-ret5"
            cdir_off.mkdir()
            (cdir_off / "mutant-triage.json").write_text(json.dumps(off_doc), encoding="utf-8")
            with self.assertRaises(client.RetentionHardStopError) as ctx_off:
                calibration.evaluate_calibration(mode="offline", controls_dir=cdir_off, mutant_spec_path=TREE_SPEC_PATH, shuffle_mode="cyclic")
            self.assertEqual(ctx_off.exception.exit_code, 5)

            # Live cyclic on 1 case with TREE_SPEC_PATH sends all 4 distinct choice orders covering every first & last slot.
            one_dir = base / "one-eq"
            one_dir.mkdir()
            (one_dir / "mutant-triage.json").write_text(json.dumps({**raw, "cases": [c1]}), encoding="utf-8")

            def ok_handler(idx: int, body: dict[str, Any]) -> dict[str, Any]:
                if "observable_behavior_change" in body["questions"]:
                    return {"answers": _noul_ans("observable_behavior_change", 0.04)}
                return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.94, "unreachable_code": 0.03, "uncertain": 0.03})}

            cli_ok, calls_ok = _stub_client_handler(ok_handler)
            rep_live = calibration.evaluate_calibration(
                mode="live", controls_dir=one_dir, mutant_spec_path=TREE_SPEC_PATH,
                live_client=cli_ok, shuffle_mode="cyclic", validate_splits=False,
            )
            self.assertTrue(rep_live.passed, rep_live.failures)
            self.assertEqual((len(calls_ok), rep_live.overall.total_api_calls), (8, 8))
            sent_orders = [
                tuple(c["body"]["questions"]["classify_benign_survivor"]["criteria"].keys())
                for c in calls_ok
                if "classify_benign_survivor" in c["body"]["questions"]
            ]
            self.assertEqual(len(set(sent_orders)), 4)
            opts = {"equivalent_mutant", "unreachable_code", "uncertain"}
            self.assertEqual({o[0] for o in sent_orders}, opts)
            self.assertEqual({o[-1] for o in sent_orders}, opts)

            # Live compare_mutant_specs: baseline exit-5 aborts before candidate runs; candidate rotation exit-5 propagates exit-5.
            flat_ans = _choice_ans("classify_surviving_mutant", "equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02})
            for fail_call in (1, 7):  # 1 = during baseline flat (5 calls total); 7 = during candidate tree rotation
                def cmp_handler(idx: int, body: dict[str, Any], target: int = fail_call) -> dict[str, Any]:
                    ret = "stored" if idx == target else "not-stored"
                    qs = body["questions"]
                    if "classify_surviving_mutant" in qs:
                        return {"answers": flat_ans, "retention": ret}
                    if "observable_behavior_change" in qs:
                        return {"answers": _noul_ans("observable_behavior_change", 0.04), "retention": ret}
                    return {"answers": _choice_ans("classify_benign_survivor", "equivalent_mutant", {"equivalent_mutant": 0.94, "unreachable_code": 0.03, "uncertain": 0.03}), "retention": ret}

                cli_cmp, calls_cmp = _stub_client_handler(cmp_handler)
                with self.assertRaises(client.RetentionHardStopError) as ctx_cmp:
                    calibration.compare_mutant_specs(
                        candidate_spec_path=TREE_SPEC_PATH, mode="live", controls_dir=one_dir,
                        live_client=cli_cmp, shuffle_mode="cyclic", validate_splits=False,
                    )
                self.assertEqual(ctx_cmp.exception.exit_code, 5)
                self.assertEqual(len(calls_cmp), fail_call + 1)

            # Concurrent workers=4 on full 15-case tree calibration aborts immediately on exit-5.
            cli_w4, calls_w4 = _stub_client_handler(
                lambda idx, body: {"answers": {}, "retention": "stored" if idx == 0 else "not-stored"}
            )
            with self.assertRaises(client.RetentionHardStopError) as ctx_w4:
                calibration.evaluate_calibration(
                    mode="live", controls_dir=REPO_ROOT / "evals" / "controls",
                    mutant_spec_path=GATED_TREE_SPEC_PATH, live_client=cli_w4,
                    shuffle_mode="cyclic", workers=4, categories=("mutant-triage",),
                )
            self.assertEqual(ctx_w4.exception.exit_code, 5)
            self.assertLess(len(calls_w4), 12)


if __name__ == "__main__":
    unittest.main(verbosity=2)
