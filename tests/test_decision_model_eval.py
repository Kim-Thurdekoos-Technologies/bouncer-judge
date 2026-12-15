#!/usr/bin/env python3
"""Offline unit tests for Slice 4 (#81): mutant-triage choice check & calibration harness."""

from __future__ import annotations

import dataclasses
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
sys.path.insert(0, str(DM_DIR))

import calibration  # noqa: E402
import checks  # noqa: E402
import client  # noqa: E402
import mutant_triage  # noqa: E402
import principles_lint  # noqa: E402
import spec  # noqa: E402
import telemetry  # noqa: E402


def _fake_api_key(suffix: str = "eval_unit_001") -> str:
    return "fast_" + "sk_" + suffix


def _valid_evidence(**extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "candidate_tree": "aaaa1111bbbb2222cccc3333dddd4444eeee5555",
        "checks_passed": True,
        "slice_verdict_passed": True,
        "run_id": "run-mt-01",
    }
    base.update(extra)
    return base


def _sample_mutant(mutant_id: str = "mut-01", **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "mutant_id": mutant_id,
        "file_path": "src/clamp.rs",
        "mutant_diff": "- if x >= 0 {\n+ if x > 0 {",
        "enclosing_function": "pub fn scale(x: u32) -> u32 { if x == 0 { return 0; } if x >= 0 { x * 2 } else { 0 } }",
        "relevant_tests": ["#[test] fn scales_zero_and_two() { assert_eq!(scale(0), 0); assert_eq!(scale(2), 4); }"],
    }
    base.update(extra)
    return base


def _choice_answer(choice: str, probs: Mapping[str, float]) -> dict[str, Any]:
    return {
        "classify_surviving_mutant": {
            "type": "choice",
            "choice": choice,
            "confidence": float(probs.get(choice, 0.0)),
            "probabilities": dict(probs),
        }
    }


def _stub_client_sequence(
    responses: list[dict[str, Any]],
) -> tuple[client.FastinoClient, list[dict[str, Any]]]:
    import threading

    calls: list[dict[str, Any]] = []
    lock = threading.Lock()

    def transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client.TransportResponse:
        with lock:
            idx = len(calls)
            calls.append({"url": url, "raw_body": body, "body": json.loads(body.decode("utf-8")), "headers": dict(headers), "timeout": timeout})
        cfg = responses[min(idx, len(responses) - 1)]
        if cfg.get("raise_exc") is not None:
            raise cfg["raise_exc"]
        hdrs: list[tuple[str, str]] = [("X-Request-Id", cfg.get("request_id", f"req-mt-{idx + 1}"))]
        retention = cfg.get("retention", "not-stored")
        if retention is not None:
            hdrs.append(("X-Fastino-Data-Retention", retention))
        payload = json.dumps(
            {
                "model": cfg.get("serving_model", client.PINNED_SERVING_MODEL),
                "request_id": cfg.get("request_id", f"req-mt-{idx + 1}"),
                "answers": cfg.get("answers", {}),
                "usage": cfg.get("usage", {"input_tokens": 300, "output_tokens": 0}),
            }
        ).encode("utf-8")
        return client.TransportResponse(status=int(cfg.get("status", 200)), headers=tuple(hdrs), body=payload)

    cli = client.FastinoClient(
        env={client.API_KEY_ENV_VAR: _fake_api_key()},
        transport=transport,
        sleep_fn=lambda _: None,
    )
    return cli, calls


class SpecsAndThresholdsTests(unittest.TestCase):
    def test_thresholds_include_mutant_triage_and_preserve_noul_compat(self) -> None:
        pol = checks.load_thresholds()
        self.assertEqual(pol.calibrated_model, "glide_ro27")
        self.assertIn("mutant-triage", pol.categories)
        self.assertEqual(
            pol.for_category("mutant-triage"),
            checks.ConfidenceBands(block_max=0.15, pass_min=0.85, max_l1_shift=0.20),
        )
        self.assertEqual(
            pol.for_category("mutant-triage").to_dict(),
            {"block_max": 0.15, "pass_min": 0.85, "max_l1_shift": 0.2},
        )
        for slot in checks.CATEGORY_SLOTS:
            self.assertIn(slot, pol.categories)
            self.assertIsNone(pol.for_category(slot).max_l1_shift)
            self.assertNotIn("max_l1_shift", pol.for_category(slot).to_dict())

    def test_all_shipped_specs_pass_principles_lint(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(DM_DIR / "principles_lint.py"), "--dir", str(DM_DIR / "specs"), "--require-specs"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["failed"], 0)
        self.assertEqual(report["checked"], 8)

        mt_spec = mutant_triage.load_mutant_triage_spec()
        self.assertEqual(mt_spec.spec_id, "mutant-triage-v1")
        self.assertEqual(mt_spec.shape, "choice")
        self.assertEqual(mt_spec.lifecycle, "shadow")

        tree_spec = spec.load_spec_file(DM_DIR / "specs" / "mutant-triage.tree.json")
        self.assertEqual(tree_spec.shape, "two_level_tree")
        self.assertEqual(tree_spec.lifecycle, "experimental")
        self.assertEqual(tree_spec.aggregation, "tree_route")
        self.assertIsNotNone(tree_spec.tree)
        assert tree_spec.tree is not None
        self.assertEqual(tree_spec.tree["max_depth"], 2)
        self.assertTrue(principles_lint.lint_spec(tree_spec).passed)

        gated_spec = mutant_triage.load_mutant_triage_spec(DM_DIR / "specs" / "mutant-triage.gated-tree.json")
        self.assertEqual(gated_spec.spec_id, "mutant-triage-gated-tree-v1")
        self.assertEqual(gated_spec.shape, "two_level_tree")
        self.assertEqual(gated_spec.lifecycle, "experimental")
        self.assertIsNotNone(gated_spec.tree)
        assert gated_spec.tree is not None
        self.assertEqual(gated_spec.tree["max_depth"], 3)
        self.assertTrue(principles_lint.lint_spec(gated_spec).passed)


class MutantTriageTests(unittest.TestCase):
    def test_zero_mutants_deterministic_short_circuit_makes_zero_api_calls(self) -> None:
        cli, calls = _stub_client_sequence([{"status": 500}])
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "telemetry"
            writer = telemetry.TelemetryWriter(tdir)
            res = mutant_triage.evaluate_mutant_triage(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[],
                telemetry=writer,
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.check_conclusion, "success")
            self.assertEqual(res.band, "pass")
            self.assertTrue(res.short_circuited)
            self.assertEqual(res.api_calls, 0)
            self.assertEqual(len(calls), 0)
            self.assertEqual(res.mutants, ())
            self.assertTrue((tdir / "runs.jsonl").exists())
            self.assertFalse((tdir / "inferences.jsonl").exists())
            self.assertFalse((tdir / "controls.jsonl").exists())
            with self.assertRaises(dataclasses.FrozenInstanceError):
                res.band = "block"  # type: ignore[misc]

    def test_deterministic_prerequisite_failure_fails_closed_even_with_zero_mutants(self) -> None:
        cli, calls = _stub_client_sequence([{"status": 200}])
        bad_ev = _valid_evidence(checks_passed=False)
        res = mutant_triage.evaluate_mutant_triage(
            glide_client=cli,
            deterministic_evidence=bad_ev,
            surviving_mutants=[],
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.exit_code, 3)
        self.assertEqual(res.check_conclusion, "failure")
        self.assertFalse(res.short_circuited)
        self.assertEqual(res.api_calls, 0)
        self.assertEqual(len(calls), 0)

    def test_all_four_choice_labels_and_low_confidence_fail_closed(self) -> None:
        cases = [
            (
                "equivalent_mutant",
                {"real_test_gap": 0.02, "equivalent_mutant": 0.92, "unreachable_code": 0.03, "uncertain": 0.03},
                "pass", "success", 0,
            ),
            (
                "unreachable_code",
                {"real_test_gap": 0.02, "equivalent_mutant": 0.03, "unreachable_code": 0.90, "uncertain": 0.05},
                "pass", "success", 0,
            ),
            (
                "real_test_gap",
                {"real_test_gap": 0.94, "equivalent_mutant": 0.02, "unreachable_code": 0.02, "uncertain": 0.02},
                "block", "failure", 1,
            ),
            (
                "uncertain",
                {"real_test_gap": 0.02, "equivalent_mutant": 0.01, "unreachable_code": 0.02, "uncertain": 0.95},
                "unsure", "failure", 1,
            ),
            (
                "equivalent_mutant",
                {"real_test_gap": 0.06, "equivalent_mutant": 0.84, "unreachable_code": 0.05, "uncertain": 0.05},
                "unsure", "failure", 1,
            ),
            (
                "unreachable_code",
                {"real_test_gap": 0.08, "equivalent_mutant": 0.08, "unreachable_code": 0.78, "uncertain": 0.06},
                "unsure", "failure", 1,
            ),
        ]
        for chosen, probs, want_band, want_conclusion, want_rc in cases:
            with self.subTest(chosen=chosen, top_prob=probs[chosen]):
                cli, calls = _stub_client_sequence([{"answers": _choice_answer(chosen, probs)}])
                res = mutant_triage.evaluate_mutant_triage(
                    glide_client=cli,
                    deterministic_evidence=_valid_evidence(),
                    surviving_mutants=[_sample_mutant()],
                )
                self.assertEqual(res.band, want_band)
                self.assertEqual(res.check_conclusion, want_conclusion)
                self.assertEqual(res.exit_code, want_rc)
                self.assertEqual(res.api_calls, 2)
                self.assertEqual(len(calls), 2)
                self.assertEqual(len(res.mutants), 1)
                self.assertEqual(res.mutants[0].candidate_tree, _valid_evidence()["candidate_tree"])
                self.assertEqual(res.mutants[0].chosen_option, chosen)

    def test_strict_and_aggregation_and_telemetry(self) -> None:
        ans_eq = _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.93, "unreachable_code": 0.03, "uncertain": 0.02})
        ans_unr = _choice_answer("unreachable_code", {"real_test_gap": 0.01, "equivalent_mutant": 0.04, "unreachable_code": 0.92, "uncertain": 0.03})
        ans_gap = _choice_answer("real_test_gap", {"real_test_gap": 0.91, "equivalent_mutant": 0.03, "unreachable_code": 0.03, "uncertain": 0.03})

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel"
            writer = telemetry.TelemetryWriter(tdir)
            cli, _ = _stub_client_sequence([{"answers": ans_eq}, {"answers": ans_eq}, {"answers": ans_unr}, {"answers": ans_unr}])
            res = mutant_triage.evaluate_mutant_triage(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
                telemetry=writer,
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.band, "pass")
            self.assertEqual(res.api_calls, 4)
            self.assertEqual(len(res.mutants), 2)
            runs = [json.loads(line) for line in (tdir / "runs.jsonl").read_text(encoding="utf-8").splitlines()]
            infs = [json.loads(line) for line in (tdir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            ctrls = [json.loads(line) for line in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(runs), 1)
            self.assertEqual(len(infs), 4)
            self.assertEqual(len(ctrls), 2)
            self.assertEqual(infs[0]["question_type"], "choice")
            self.assertEqual(infs[0]["serving_model_id"], "glide_ro27")
            self.assertTrue(all(c["control_kind"] == "runtime_option_order_consensus" for c in ctrls))

        cli_mix, _ = _stub_client_sequence([{"answers": ans_eq}, {"answers": ans_eq}, {"answers": ans_gap}, {"answers": ans_gap}])
        res_mix = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_mix,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
        )
        self.assertFalse(res_mix.ok)
        self.assertEqual(res_mix.band, "block")
        self.assertEqual(res_mix.check_conclusion, "failure")

    def test_malformed_answers_unrecognized_options_and_inconsistency_fail_closed(self) -> None:
        bad_answers = [
            {"classify_surviving_mutant": {"type": "choice", "choice": "benign_other", "probabilities": {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}}},
            {"classify_surviving_mutant": {"type": "choice", "choice": "equivalent_mutant", "probabilities": {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "extra_key": 0.04}}},
            {"classify_surviving_mutant": {"type": "choice", "choice": "equivalent_mutant", "probabilities": {"real_test_gap": 0.02, "equivalent_mutant": 0.40, "unreachable_code": 0.02, "uncertain": 0.02}}},
            {"classify_surviving_mutant": {"type": "choice", "choice": "equivalent_mutant", "probabilities": {"real_test_gap": 0.90, "equivalent_mutant": 0.04, "unreachable_code": 0.03, "uncertain": 0.03}}},
            {"classify_surviving_mutant": {"type": "noul", "noul": 0.99}},
        ]
        for idx, ans in enumerate(bad_answers):
            with self.subTest(case=idx):
                cli, _ = _stub_client_sequence([{"answers": ans}])
                res = mutant_triage.evaluate_mutant_triage(
                    glide_client=cli,
                    deterministic_evidence=_valid_evidence(),
                    surviving_mutants=[_sample_mutant()],
                )
                self.assertFalse(res.ok)
                self.assertEqual(res.check_conclusion, "failure")
                self.assertIsNotNone(res.error_code)

    def test_exit_3_4_5_and_model_drift_fail_closed_with_zero_leaked_answers(self) -> None:
        # Exit 3: secret inside mutant diff blocked locally before sending.
        secret_tok = "AKIA" + "IOSFODNN7EXAMPLE"
        cli_priv, calls_priv = _stub_client_sequence([{"answers": _choice_answer("equivalent_mutant", {"real_test_gap": 0.01, "equivalent_mutant": 0.96, "unreachable_code": 0.01, "uncertain": 0.02})}])
        res_priv = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_priv,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant(mutant_diff=f"+ let k = \"{secret_tok}\";")],
        )
        self.assertEqual(res_priv.exit_code, 3)
        self.assertEqual(res_priv.check_conclusion, "failure")
        self.assertEqual(len(calls_priv), 0)

        # Exit 4: HTTP 500 API transport error.
        cli_err, _ = _stub_client_sequence([{"status": 500}])
        res_err = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_err,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant()],
        )
        self.assertEqual(res_err.exit_code, 4)
        self.assertEqual(res_err.check_conclusion, "failure")

        # Exit 4: model drift (glide_v2 != glide_ro27).
        cli_drift, _ = _stub_client_sequence([
            {
                "serving_model": "glide_v2",
                "answers": _choice_answer("equivalent_mutant", {"real_test_gap": 0.01, "equivalent_mutant": 0.96, "unreachable_code": 0.01, "uncertain": 0.02}),
            }
        ])
        res_drift = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_drift,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant()],
        )
        self.assertEqual(res_drift.exit_code, 4)
        self.assertEqual(res_drift.error_code, "model_drift")
        self.assertEqual(res_drift.check_conclusion, "failure")

        # Exit 5: retention unconfirmed hard stop — stops immediately with ZERO leaked answers.
        for bad_ret in (None, "stored"):
            with self.subTest(retention=bad_ret):
                cli_ret, calls_ret = _stub_client_sequence([
                    {
                        "retention": bad_ret,
                        "answers": _choice_answer("equivalent_mutant", {"real_test_gap": 0.01, "equivalent_mutant": 0.96, "unreachable_code": 0.01, "uncertain": 0.02}),
                    },
                    {
                        "retention": "not-stored",
                        "answers": _choice_answer("equivalent_mutant", {"real_test_gap": 0.01, "equivalent_mutant": 0.96, "unreachable_code": 0.01, "uncertain": 0.02}),
                    },
                ])
                res_ret = mutant_triage.evaluate_mutant_triage(
                    glide_client=cli_ret,
                    deterministic_evidence=_valid_evidence(),
                    surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
                )
                self.assertEqual(res_ret.exit_code, 5)
                self.assertEqual(res_ret.check_conclusion, "failure")
                self.assertIn("RETENTION UNCONFIRMED — HARD STOP", res_ret.diagnostic)
                self.assertEqual(res_ret.mutants, ())
                self.assertEqual(res_ret.usage, {})
                self.assertEqual(len(calls_ret), 2)  # Both orders of m1 ran; did NOT send mutant #2!

    def test_option_order_permutation_preserved_on_wire_and_private_fields_stripped(self) -> None:
        reversed_order = ("uncertain", "unreachable_code", "equivalent_mutant", "real_test_gap")
        cli, calls = _stub_client_sequence([
            {"answers": _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02})}
        ])
        mutant = _sample_mutant(
            extra_private_field="SHOULD_NEVER_APPEAR_IN_PACKET",
            enclosing_function="pub fn ok() -> i32 { 1 }\n// NEGATIVE_CONTROL internal marker\n",
        )
        res = mutant_triage.evaluate_mutant_triage(
            glide_client=cli,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[mutant],
            option_order=reversed_order,
            dual_order=False,
        )
        self.assertTrue(res.ok)
        self.assertEqual(len(calls), 1)
        sent_q = calls[0]["body"]["questions"]["classify_surviving_mutant"]
        self.assertNotIn("options", sent_q)
        self.assertEqual(tuple(sent_q["criteria"].keys()), reversed_order)
        raw_wire = calls[0]["raw_body"].decode("utf-8")
        wire_positions = [raw_wire.index(f'"{k}":') for k in reversed_order]
        self.assertEqual(wire_positions, sorted(wire_positions), f"wire criteria key order altered: {raw_wire}")
        sent_state = calls[0]["body"]["state"]
        self.assertNotIn("SHOULD_NEVER_APPEAR_IN_PACKET", sent_state)
        self.assertNotIn("NEGATIVE_CONTROL", sent_state)
        ET.fromstring(sent_state)

        # Invalid option_order fails closed (exit 2) with 0 API calls.
        cli_bad, calls_bad = _stub_client_sequence([{"status": 200}])
        res_bad = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_bad,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant()],
            option_order=("real_test_gap", "uncertain"),
        )
        self.assertEqual(res_bad.exit_code, 2)
        self.assertEqual(len(calls_bad), 0)

        # Forbidden private path in mutant metadata fails closed (exit 2) with 0 API calls.
        cli_priv_path, calls_priv_path = _stub_client_sequence([{"status": 200}])
        res_priv_path = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_priv_path,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant(file_path="negative-controls/hidden.rs")],
        )
        self.assertEqual(res_priv_path.exit_code, 2)
        self.assertEqual(res_priv_path.check_conclusion, "failure")
        self.assertEqual(len(calls_priv_path), 0)

    def test_unlinted_spec_fails_closed_before_api_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = json.loads((DM_DIR / "specs" / "mutant-triage.json").read_text(encoding="utf-8"))
            bad["questions"][0]["shuffle_invariance_required"] = False
            bad_path = Path(tmp) / "bad-mt.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            cli, calls = _stub_client_sequence([{"status": 200}])
            res = mutant_triage.evaluate_mutant_triage(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant()],
                spec_path=bad_path,
            )
            self.assertEqual(res.exit_code, 2)
            self.assertEqual(res.error_code, "spec_lint_failed")
            self.assertEqual(len(calls), 0)


class DualOrderConsensusTests(unittest.TestCase):
    ALLOWED = mutant_triage.REQUIRED_MUTANT_OPTIONS
    VMAP = {"real_test_gap": "block", "equivalent_mutant": "pass", "unreachable_code": "pass", "uncertain": "unsure"}
    BANDS = checks.ConfidenceBands(block_max=0.15, pass_min=0.85, max_l1_shift=0.20)

    @staticmethod
    def _ans(choice: str, rtg: float, eq: float, unr: float, unc: float) -> dict[str, Any]:
        probs = {"real_test_gap": rtg, "equivalent_mutant": eq, "unreachable_code": unr, "uncertain": unc}
        return {"type": "choice", "choice": choice, "confidence": float(probs.get(choice, 0.0)), "probabilities": probs}

    def test_compute_prob_l1_and_perturbation_spec_hash(self) -> None:
        p1 = {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}
        p2 = {"real_test_gap": 0.02, "equivalent_mutant": 0.84, "unreachable_code": 0.12, "uncertain": 0.02}
        self.assertEqual(mutant_triage.compute_prob_l1(p1, p1), 0.0)
        self.assertAlmostEqual(mutant_triage.compute_prob_l1(p1, p2), 0.20, places=12)
        self.assertEqual(mutant_triage.compute_prob_l1(p1, p2), mutant_triage.compute_prob_l1(p2, p1))
        self.assertAlmostEqual(mutant_triage.compute_prob_l1({"a": 1.0, "b": 0.0}, {"a": 0.0, "b": 1.0}), 2.0, places=12)
        self.assertAlmostEqual(mutant_triage.compute_prob_l1({"a": 0.75}, {"b": 0.25}), 1.0, places=12)
        for bad_a in ({"a": True}, {"a": -0.1}, {"a": 1.1}, {"a": float("nan")}, {"a": float("inf")}, {"a": 10**400}, {"": 0.5}, "bad"):
            with self.assertRaises(ValueError):
                mutant_triage.compute_prob_l1(bad_a, {"a": 0.5})  # type: ignore[arg-type]

        canon = ("real_test_gap", "equivalent_mutant", "unreachable_code", "uncertain")
        rev = tuple(reversed(canon))
        h1 = mutant_triage.perturbation_spec_hash(canon, rev)
        self.assertEqual(h1, mutant_triage.perturbation_spec_hash(list(canon), list(rev)))
        self.assertEqual(len(h1), 64)
        self.assertNotEqual(h1, mutant_triage.perturbation_spec_hash(canon, canon))
        self.assertNotEqual(h1, mutant_triage.perturbation_spec_hash(canon, rev, op="cyclic_option_order"))
        for bad_args in (("abcd", rev, "reverse_option_order"), ((), rev, "reverse_option_order"), (canon, (), "reverse_option_order"), (canon, rev, " "), ((canon[0], ""), rev, "reverse_option_order")):
            with self.assertRaises(ValueError):
                mutant_triage.perturbation_spec_hash(bad_args[0], bad_args[1], op=bad_args[2])  # type: ignore[arg-type]

    def test_consensus_decision_table(self) -> None:
        exact_bands = checks.ConfidenceBands(block_max=0.15, pass_min=0.85, max_l1_shift=0.25)
        zero_bands = checks.ConfidenceBands(block_max=0.15, pass_min=0.85, max_l1_shift=0.0)
        hi_eq = self._ans("equivalent_mutant", 0.02, 0.92, 0.03, 0.03)
        lo_eq = self._ans("equivalent_mutant", 0.04, 0.84, 0.06, 0.06)
        c_one = self._ans("equivalent_mutant", 0.0, 1.0, 0.0, 0.0)
        unc = self._ans("uncertain", 0.01, 0.01, 0.02, 0.96)

        # (name, canon_ans, rev_ans, bands, want_band, want_conc, want_chosen, want_flip, want_l1_ex, want_reason)
        table = [
            ("agreed_pass_eq", self._ans("equivalent_mutant", 0.02, 0.94, 0.02, 0.02), self._ans("equivalent_mutant", 0.03, 0.90, 0.04, 0.03), self.BANDS, "pass", "success", "equivalent_mutant", False, False, "agreed_pass"),
            ("agreed_pass_unr", self._ans("unreachable_code", 0.02, 0.02, 0.94, 0.02), self._ans("unreachable_code", 0.03, 0.04, 0.90, 0.03), self.BANDS, "pass", "success", "unreachable_code", False, False, "agreed_pass"),
            ("agreed_block", self._ans("real_test_gap", 0.93, 0.02, 0.03, 0.02), self._ans("real_test_gap", 0.90, 0.04, 0.03, 0.03), self.BANDS, "block", "failure", "real_test_gap", False, False, "agreed_block"),
            ("cross_pass_disagree", self._ans("equivalent_mutant", 0.01, 0.95, 0.02, 0.02), self._ans("unreachable_code", 0.01, 0.02, 0.95, 0.02), self.BANDS, "unsure", "failure", None, True, True, "order_disagreement"),
            ("perm_flip_pass_block", self._ans("equivalent_mutant", 0.02, 0.94, 0.02, 0.02), self._ans("real_test_gap", 0.92, 0.04, 0.02, 0.02), self.BANDS, "unsure", "failure", None, True, True, "order_disagreement"),
            ("exact_l1_at_cap", c_one, self._ans("equivalent_mutant", 0.0, 0.875, 0.125, 0.0), exact_bands, "pass", "success", "equivalent_mutant", False, False, "agreed_pass"),
            ("exact_l1_over_cap", c_one, self._ans("equivalent_mutant", 0.0, 0.874, 0.126, 0.0), exact_bands, "unsure", "failure", "equivalent_mutant", False, True, "l1_shift_exceeded"),
            ("zero_l1_exact_pass", c_one, c_one, zero_bands, "pass", "success", "equivalent_mutant", False, False, "agreed_pass"),
            ("zero_l1_tiny_shift", c_one, self._ans("equivalent_mutant", 0.0, 0.999999, 0.000001, 0.0), zero_bands, "unsure", "failure", "equivalent_mutant", False, True, "l1_shift_exceeded"),
            ("block_l1_exceeded", self._ans("real_test_gap", 0.98, 0.01, 0.005, 0.005), self._ans("real_test_gap", 0.86, 0.13, 0.005, 0.005), self.BANDS, "unsure", "failure", "real_test_gap", False, True, "l1_shift_exceeded"),
            ("asym_canon_hi_rev_lo", hi_eq, lo_eq, self.BANDS, "unsure", "failure", "equivalent_mutant", True, False, "low_confidence"),
            ("asym_canon_lo_rev_hi", lo_eq, hi_eq, self.BANDS, "unsure", "failure", "equivalent_mutant", True, False, "low_confidence"),
            ("both_low_conf", lo_eq, lo_eq, self.BANDS, "unsure", "failure", "equivalent_mutant", False, False, "low_confidence"),
            ("agreed_uncertain", unc, unc, self.BANDS, "unsure", "failure", "uncertain", False, False, "agreed_uncertain"),
        ]
        for name, ans_c, ans_r, bands, w_band, w_conc, w_chosen, w_flip, w_l1_ex, w_reason in table:
            with self.subTest(case=name):
                dec = mutant_triage.resolve_dual_order_consensus(
                    ans_c, ans_r, allowed_options=self.ALLOWED, verdict_map=self.VMAP, thresholds=bands,
                )
                self.assertEqual((dec.band, dec.check_conclusion, dec.chosen_option), (w_band, w_conc, w_chosen))
                self.assertEqual((dec.decision_flipped, dec.l1_shift_exceeded, dec.consensus_reason), (w_flip, w_l1_ex, w_reason))
                self.assertIsNone(dec.error_code)
                self.assertIsNotNone(dec.delta_prob_l1)
                json.dumps(dec.to_dict(), allow_nan=False)

        with self.assertRaises(dataclasses.FrozenInstanceError):
            dec.band = "block"  # type: ignore[misc]

        # Malformed answers on canonical, reversed, or both fail closed with non-None error_code
        good = self._ans("equivalent_mutant", 0.02, 0.94, 0.02, 0.02)
        bad_sum = self._ans("equivalent_mutant", 0.1, 0.2, 0.1, 0.1)
        bad_inc = self._ans("equivalent_mutant", 0.90, 0.04, 0.03, 0.03)
        for label, ans_c, ans_r, want_err, want_l1_none in (
            ("canon_missing", None, good, "malformed_choice_response", True),
            ("rev_bad_sum", good, bad_sum, "malformed_probabilities", True),
            ("rev_inconsistent", good, bad_inc, "inconsistent_choice_probabilities", False),
            ("both_bad", None, bad_sum, "malformed_choice_response", True),
        ):
            with self.subTest(malformed=label):
                dec_m = mutant_triage.resolve_dual_order_consensus(
                    ans_c, ans_r, allowed_options=self.ALLOWED, verdict_map=self.VMAP, thresholds=self.BANDS,
                )
                self.assertEqual((dec_m.band, dec_m.check_conclusion, dec_m.chosen_option), ("unsure", "failure", None))
                self.assertEqual((dec_m.error_code, dec_m.consensus_reason), (want_err, "malformed_answer"))
                self.assertEqual(dec_m.delta_prob_l1 is None, want_l1_none)

        # Missing or invalid max_l1_shift / thresholds fails closed with ThresholdPolicyError (exit 3)
        for bad_th, bad_ov in (
            (checks.ConfidenceBands(0.15, 0.85, max_l1_shift=None), None),
            (checks.ConfidenceBands(0.15, 0.85, max_l1_shift=2.0), None),
            (checks.ConfidenceBands(0.15, 0.85, max_l1_shift=-0.1), None),
            (checks.ConfidenceBands(0.15, float("nan"), max_l1_shift=0.20), None),
            (self.BANDS, True),
            (self.BANDS, 10**400),
        ):
            with self.assertRaises(checks.ThresholdPolicyError) as ctx:
                mutant_triage.resolve_dual_order_consensus(
                    good, good, allowed_options=self.ALLOWED, verdict_map=self.VMAP,
                    thresholds=bad_th, max_l1_shift=bad_ov,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.exit_code, 3)

    @staticmethod
    def _order_routed_client(
        canonical_cfg: Mapping[str, Any],
        reversed_cfg: Mapping[str, Any],
        *,
        barrier: threading.Barrier | None = None,
    ) -> tuple[client.FastinoClient, list[dict[str, Any]]]:
        canon_order = mutant_triage.REQUIRED_MUTANT_OPTIONS
        rev_order = tuple(reversed(canon_order))
        calls: list[dict[str, Any]] = []
        lock = threading.Lock()

        def transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client.TransportResponse:
            parsed = json.loads(body.decode("utf-8"))
            keys = tuple(parsed["questions"]["classify_surviving_mutant"]["criteria"].keys())
            with lock:
                calls.append({"url": url, "raw_body": body, "body": parsed, "keys": keys})
            if barrier is not None:
                barrier.wait()
            cfg = canonical_cfg if keys == canon_order else (reversed_cfg if keys == rev_order else {})
            if cfg.get("raise_exc") is not None:
                raise cfg["raise_exc"]
            req_id = str(cfg.get("request_id", "req-canon" if keys == canon_order else "req-rev"))
            hdrs: list[tuple[str, str]] = [("X-Request-Id", req_id)]
            retention = cfg.get("retention", "not-stored")
            if retention is not None:
                hdrs.append(("X-Fastino-Data-Retention", str(retention)))
            payload = json.dumps({
                "model": cfg.get("serving_model", client.PINNED_SERVING_MODEL),
                "request_id": req_id,
                "answers": cfg.get("answers", {}),
                "usage": cfg.get("usage", {"input_tokens": 300, "output_tokens": 0}),
            }).encode("utf-8")
            return client.TransportResponse(status=int(cfg.get("status", 200)), headers=tuple(hdrs), body=payload)

        return client.FastinoClient(env={client.API_KEY_ENV_VAR: _fake_api_key()}, transport=transport, sleep_fn=lambda _: None), calls

    def test_parallel_dual_order_concurrency_wire_order_and_telemetry_schema(self) -> None:
        canon_order = mutant_triage.REQUIRED_MUTANT_OPTIONS
        rev_order = tuple(reversed(canon_order))
        ans_c = _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02})
        ans_r = _choice_answer("equivalent_mutant", {"real_test_gap": 0.03, "equivalent_mutant": 0.90, "unreachable_code": 0.04, "uncertain": 0.03})
        barrier = threading.Barrier(2, timeout=5.0)
        cli, calls = self._order_routed_client(
            {"answers": ans_c, "request_id": "req-c-1", "retention": "zero", "usage": {"input_tokens": 310, "output_tokens": 0}},
            {"answers": ans_r, "request_id": "req-r-1", "retention": "zero", "usage": {"input_tokens": 325, "output_tokens": 0}},
            barrier=barrier,
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel"
            writer = telemetry.TelemetryWriter(tdir)
            res = mutant_triage.evaluate_mutant_triage(
                glide_client=cli,
                deterministic_evidence=_valid_evidence(run_id="run-dual-01"),
                surviving_mutants=[_sample_mutant("m-par")],
                telemetry=writer,
                execution_mode="blocking",
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.exit_code, 0)
            self.assertEqual(res.band, "pass")
            self.assertEqual(res.check_conclusion, "success")
            self.assertEqual(res.api_calls, 2)
            self.assertEqual(res.retention, "zero")
            self.assertEqual(res.usage, {"input_tokens": 635, "output_tokens": 0})
            self.assertEqual(len(calls), 2)

            # Verify exact canonical vs reversed wire criteria key order and policy option order.
            by_keys = {c["keys"]: c for c in calls}
            self.assertEqual(set(by_keys.keys()), {canon_order, rev_order})
            for order in (canon_order, rev_order):
                raw_wire = by_keys[order]["raw_body"].decode("utf-8")
                crit_pos = [raw_wire.index(f'"{k}":') for k in order]
                self.assertEqual(crit_pos, sorted(crit_pos))
                state_xml = by_keys[order]["body"]["state"]
                pol_pos = [state_xml.index(f"- {k}:") for k in order]
                self.assertEqual(pol_pos, sorted(pol_pos))

            # Verify MutantVerdict dual-order audit fields and JSON serialization.
            mv = res.mutants[0]
            self.assertEqual(mv.option_order, canon_order)
            self.assertEqual(mv.reversed_option_order, rev_order)
            self.assertEqual(mv.chosen_option, "equivalent_mutant")
            self.assertEqual(mv.reversed_chosen_option, "equivalent_mutant")
            self.assertAlmostEqual(mv.top_probability or 0.0, 0.94, places=6)
            self.assertAlmostEqual(mv.reversed_top_probability or 0.0, 0.90, places=6)
            self.assertEqual(mv.request_id, "req-c-1")
            self.assertEqual(mv.reversed_request_id, "req-r-1")
            self.assertAlmostEqual(mv.delta_prob_l1 or 0.0, 0.08, places=6)
            self.assertAlmostEqual(mv.max_l1_shift or 0.0, 0.20, places=6)
            self.assertFalse(mv.decision_flipped)
            self.assertFalse(mv.l1_shift_exceeded)
            self.assertEqual(mv.consensus_reason, "agreed_pass")
            mv_dict = mv.to_dict()
            self.assertEqual(mv_dict["reversed_option_order"], list(rev_order))
            self.assertEqual(mv_dict["reversed_request_id"], "req-r-1")
            self.assertEqual(mv_dict["consensus_reason"], "agreed_pass")
            json.dumps(res.to_dict(), allow_nan=False)

            # Verify inferences.jsonl + controls.jsonl schema and 0600 permissions.
            inf_path, ctrl_path = tdir / "inferences.jsonl", tdir / "controls.jsonl"
            self.assertEqual(stat.S_IMODE(tdir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(inf_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(ctrl_path.stat().st_mode), 0o600)
            infs = [json.loads(ln) for ln in inf_path.read_text(encoding="utf-8").splitlines()]
            ctrls = [json.loads(ln) for ln in ctrl_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(infs), 2)
            self.assertEqual(len(ctrls), 1)
            self.assertEqual([r["prediction_id"] for r in infs], ["run-dual-01:m-par:canonical", "run-dual-01:m-par:reversed"])
            self.assertEqual([r["variant"] for r in infs], ["canonical", "reversed"])
            self.assertEqual([r["request_id"] for r in infs], ["req-c-1", "req-r-1"])
            self.assertNotEqual(infs[0]["packet_hash"], infs[1]["packet_hash"])
            ctrl = ctrls[0]
            self.assertEqual(ctrl["control_kind"], "runtime_option_order_consensus")
            self.assertEqual(ctrl["baseline_prediction_id"], "run-dual-01:m-par:canonical")
            self.assertEqual(ctrl["prediction_id"], "run-dual-01:m-par:reversed")
            self.assertEqual(ctrl["perturbation_spec_hash"], mutant_triage.perturbation_spec_hash(canon_order, rev_order))
            self.assertEqual(ctrl["expected_relation"], "invariant")
            self.assertAlmostEqual(ctrl["delta_prob_l1"], 0.08, places=6)
            self.assertFalse(ctrl["decision_flipped"])
            self.assertTrue(ctrl["relation_satisfied"])
            self.assertEqual(ctrl["consensus_reason"], "agreed_pass")

    def test_dual_order_runtime_consensus_outcomes_and_controls(self) -> None:
        scenarios = [
            (
                "agreed_block",
                _choice_answer("real_test_gap", {"real_test_gap": 0.94, "equivalent_mutant": 0.02, "unreachable_code": 0.02, "uncertain": 0.02}),
                _choice_answer("real_test_gap", {"real_test_gap": 0.90, "equivalent_mutant": 0.04, "unreachable_code": 0.03, "uncertain": 0.03}),
                "block", "failure", "real_test_gap", False, False, "agreed_block", True,
            ),
            (
                "agreed_uncertain",
                _choice_answer("uncertain", {"real_test_gap": 0.02, "equivalent_mutant": 0.02, "unreachable_code": 0.02, "uncertain": 0.94}),
                _choice_answer("uncertain", {"real_test_gap": 0.03, "equivalent_mutant": 0.03, "unreachable_code": 0.02, "uncertain": 0.92}),
                "unsure", "failure", "uncertain", False, False, "agreed_uncertain", True,
            ),
            (
                "order_flip",
                _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}),
                _choice_answer("real_test_gap", {"real_test_gap": 0.92, "equivalent_mutant": 0.04, "unreachable_code": 0.02, "uncertain": 0.02}),
                "unsure", "failure", None, True, True, "order_disagreement", False,
            ),
            (
                "l1_shift_exceeded",
                _choice_answer("equivalent_mutant", {"real_test_gap": 0.005, "equivalent_mutant": 0.98, "unreachable_code": 0.01, "uncertain": 0.005}),
                _choice_answer("equivalent_mutant", {"real_test_gap": 0.125, "equivalent_mutant": 0.86, "unreachable_code": 0.01, "uncertain": 0.005}),
                "unsure", "failure", "equivalent_mutant", False, True, "l1_shift_exceeded", False,
            ),
        ]
        for name, ans_c, ans_r, w_band, w_conc, w_chosen, w_flip, w_l1_ex, w_reason, w_rel_ok in scenarios:
            with self.subTest(scenario=name), tempfile.TemporaryDirectory() as tmp:
                tdir = Path(tmp) / "tel"
                cli, _ = self._order_routed_client({"answers": ans_c}, {"answers": ans_r})
                res = mutant_triage.evaluate_mutant_triage(
                    glide_client=cli,
                    deterministic_evidence=_valid_evidence(run_id=f"run-{name}"),
                    surviving_mutants=[_sample_mutant("m1")],
                    telemetry=telemetry.TelemetryWriter(tdir),
                )
                self.assertFalse(res.ok)
                self.assertEqual(res.exit_code, 1)
                self.assertEqual((res.band, res.check_conclusion), (w_band, w_conc))
                mv = res.mutants[0]
                self.assertEqual((mv.chosen_option, mv.decision_flipped, mv.l1_shift_exceeded, mv.consensus_reason), (w_chosen, w_flip, w_l1_ex, w_reason))
                ctrls = [json.loads(ln) for ln in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
                self.assertEqual(len(ctrls), 1)
                self.assertEqual(ctrls[0]["relation_satisfied"], w_rel_ok)
                self.assertEqual(ctrls[0]["decision_flipped"], w_flip)
                self.assertEqual(ctrls[0]["l1_shift_exceeded"], w_l1_ex)

    def test_dual_order_exit_precedence_reversed_drift_and_pre_send_validation(self) -> None:
        ok_ans = _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02})

        # 1. Exit-5 on reversed wins over canonical 200 OK AND over canonical exit-4, emits 0 telemetry, stops mutant #2.
        for label, canon_cfg, rev_cfg, want_err in (
            ("rev_exit5_vs_canon_200", {"answers": ok_ans}, {"answers": ok_ans, "retention": "stored"}, "request_was_stored"),
            ("rev_exit5_vs_canon_exit4", {"status": 500}, {"answers": ok_ans, "retention": None}, "retention_unconfirmed"),
            ("canon_exit5_vs_rev_drift", {"answers": ok_ans, "retention": "stored"}, {"answers": ok_ans, "serving_model": "glide_v2"}, "request_was_stored"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tdir = Path(tmp) / "tel"
                cli, calls = self._order_routed_client(canon_cfg, rev_cfg)
                res = mutant_triage.evaluate_mutant_triage(
                    glide_client=cli,
                    deterministic_evidence=_valid_evidence(),
                    surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
                    telemetry=telemetry.TelemetryWriter(tdir),
                )
                self.assertEqual(res.exit_code, 5)
                self.assertEqual(res.error_code, want_err)
                self.assertIn("RETENTION UNCONFIRMED — HARD STOP", res.diagnostic)
                self.assertEqual(res.mutants, ())
                self.assertEqual(res.usage, {})
                self.assertEqual(len(calls), 2)  # Mutant #2 never dispatched
                for stream in ("runs.jsonl", "inferences.jsonl", "controls.jsonl"):
                    self.assertFalse((tdir / stream).exists(), f"{stream} must not be emitted on exit-5")

        # 2. Reversed-call serving model drift -> exit 4 (model_drift) and stops mutant #2.
        cli_drift, calls_drift = self._order_routed_client(
            {"answers": ok_ans}, {"answers": ok_ans, "serving_model": "glide_v99"}
        )
        res_drift = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_drift,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2")],
        )
        self.assertEqual(res_drift.exit_code, 4)
        self.assertEqual(res_drift.error_code, "model_drift")
        self.assertEqual(res_drift.serving_model, "glide_v99")
        self.assertEqual(res_drift.mutants, ())
        self.assertEqual(len(calls_drift), 2)

        # 3. Exit-3 beats sibling exit-4 (precedence: 5 > 3 > 4 > 2).
        cli_p3, _ = self._order_routed_client(
            {"status": 500},
            {"raise_exc": client.WirePolicyError("blocked", error_code="wire_policy")},
        )
        res_p3 = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_p3,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant("m1")],
        )
        self.assertEqual(res_p3.exit_code, 3)

        # 4. Missing bands.max_l1_shift when dual_order=True fails closed (exit 3, 0 API calls); dual_order=False succeeds.
        with tempfile.TemporaryDirectory() as tmp:
            th = json.loads((DM_DIR / "policy" / "thresholds.json").read_text(encoding="utf-8"))
            th["categories"]["mutant-triage"].pop("max_l1_shift", None)
            th_path = Path(tmp) / "no-l1-thresholds.json"
            th_path.write_text(json.dumps(th), encoding="utf-8")

            cli_nol1, calls_nol1 = self._order_routed_client({"answers": ok_ans}, {"answers": ok_ans})
            res_nol1 = mutant_triage.evaluate_mutant_triage(
                glide_client=cli_nol1,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m1")],
                thresholds_path=th_path,
                dual_order=True,
            )
            self.assertEqual(res_nol1.exit_code, 3)
            self.assertEqual(res_nol1.error_code, "missing_max_l1_shift")
            self.assertEqual(res_nol1.api_calls, 0)
            self.assertEqual(len(calls_nol1), 0)

            res_single = mutant_triage.evaluate_mutant_triage(
                glide_client=cli_nol1,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m1")],
                thresholds_path=th_path,
                dual_order=False,
            )
            self.assertTrue(res_single.ok)
            self.assertEqual(res_single.api_calls, 1)

        # 5. Pre-send validation rejects bad mutant #2 before mutant #1 is ever sent (0 API calls).
        cli_pre, calls_pre = self._order_routed_client({"answers": ok_ans}, {"answers": ok_ans})
        res_pre = mutant_triage.evaluate_mutant_triage(
            glide_client=cli_pre,
            deterministic_evidence=_valid_evidence(),
            surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2", file_path="negative-controls/hidden.rs")],
        )
        self.assertEqual(res_pre.exit_code, 2)
        self.assertEqual(len(calls_pre), 0)

        # 6. Exit-5 on mutant #2 after mutant #1 succeeded still emits 0 telemetry, empty usage/mutants, and skips mutant #3.
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel-m2"
            cli_m2, calls_m2 = _stub_client_sequence([
                {"answers": ok_ans}, {"answers": ok_ans},
                {"answers": ok_ans}, {"answers": ok_ans, "retention": "stored"},
            ])
            res_m2 = mutant_triage.evaluate_mutant_triage(
                glide_client=cli_m2,
                deterministic_evidence=_valid_evidence(),
                surviving_mutants=[_sample_mutant("m1"), _sample_mutant("m2"), _sample_mutant("m3")],
                telemetry=telemetry.TelemetryWriter(tdir),
            )
            self.assertEqual(res_m2.exit_code, 5)
            self.assertEqual(res_m2.mutants, ())
            self.assertEqual(res_m2.usage, {})
            self.assertEqual(len(calls_m2), 4)
            for stream in ("runs.jsonl", "inferences.jsonl", "controls.jsonl"):
                self.assertFalse((tdir / stream).exists())


class CalibrationMathAndHarnessTests(unittest.TestCase):
    def test_exact_binomial_95_lower_bound(self) -> None:
        lb_59 = calibration.exact_binomial_lower_bound(59, 59, confidence=0.95)
        self.assertAlmostEqual(lb_59, 0.05 ** (1.0 / 59.0), places=12)
        self.assertGreaterEqual(lb_59, 0.950)

        lb_58 = calibration.exact_binomial_lower_bound(58, 58, confidence=0.95)
        self.assertLess(lb_58, 0.950)

        # General k > 0 cases: exactness verified via upper binomial tail == 0.05.
        for n, s in ((59, 58), (100, 95), (40, 36), (25, 20)):
            lb = calibration.exact_binomial_lower_bound(s, n, confidence=0.95)
            tail = calibration.binomial_upper_tail(n, s, lb)
            self.assertAlmostEqual(tail, 0.05, places=11)

        self.assertEqual(calibration.exact_binomial_lower_bound(0, 0), 0.0)
        self.assertEqual(calibration.exact_binomial_lower_bound(0, 20), 0.0)
        with self.assertRaises(ValueError):
            calibration.exact_binomial_lower_bound(60, 59)

    def test_brier_rps_and_ece_math(self) -> None:
        # Binary Brier
        self.assertAlmostEqual(calibration.compute_brier_binary([1.0, 0.0], [1, 0]), 0.0, places=12)
        self.assertAlmostEqual(calibration.compute_brier_binary([0.5, 0.5], [1, 0]), 0.25, places=12)
        self.assertAlmostEqual(calibration.compute_brier_binary([0.9, 0.2], [1, 0]), (0.01 + 0.04) / 2.0, places=12)

        # Multiclass Brier
        mc = calibration.compute_brier_multiclass(
            [{"a": 0.8, "b": 0.1, "c": 0.1}, {"a": 0.1, "b": 0.7, "c": 0.2}],
            ["a", "b"],
        )
        want_mc = ((0.2**2 + 0.1**2 + 0.1**2) + (0.1**2 + 0.3**2 + 0.2**2)) / 2.0
        self.assertAlmostEqual(mc, want_mc, places=12)

        # Ranked Probability Score (RPS)
        self.assertAlmostEqual(calibration.compute_rps([1.0, 0.0, 0.0], 0), 0.0, places=12)
        self.assertAlmostEqual(calibration.compute_rps([0.0, 0.0, 1.0], 0), 1.0, places=12)
        rps_near = calibration.compute_rps([0.0, 1.0, 0.0], 0)
        rps_far = calibration.compute_rps([0.0, 0.0, 1.0], 0)
        self.assertLess(rps_near, rps_far)
        self.assertAlmostEqual(rps_near, 0.5, places=12)

        # Expected Calibration Error (ECE)
        self.assertAlmostEqual(calibration.compute_ece([0.95, 0.95], [1, 1], num_bins=10), 0.05, places=12)
        self.assertAlmostEqual(calibration.compute_ece([1.0, 1.0], [1, 1], num_bins=10), 0.0, places=12)
        self.assertAlmostEqual(calibration.compute_ece([0.85, 0.85], [1, 0], num_bins=10), 0.35, places=12)

    def test_snorkel_pairwise_diagnostics_flags_redundant_and_measures_conflicts(self) -> None:
        preds = {
            "spec_a": {"p1": 0.95, "p2": 0.10, "p3": 0.92, "p4": 0.08, "p5": 0.50},
            "spec_a_clone": {"p1": 0.94, "p2": 0.11, "p3": 0.91, "p4": 0.09, "p5": 0.51},
            "spec_ortho": {"p1": 0.90, "p2": 0.90, "p3": 0.10, "p4": 0.10, "p5": None},
            "spec_const": {"p1": 0.90, "p2": 0.90, "p3": 0.90, "p4": 0.90, "p5": 0.90},
        }
        diag = calibration.compute_snorkel_diagnostics(preds, redundancy_threshold=0.95)
        self.assertEqual(diag.cohort_size, 5)
        self.assertAlmostEqual(diag.per_spec_coverage["spec_a"], 0.8, places=6)
        self.assertAlmostEqual(diag.per_spec_coverage["spec_const"], 1.0, places=6)
        self.assertIn(("spec_a", "spec_a_clone"), diag.redundant_pairs)
        self.assertNotIn(("spec_a", "spec_ortho"), diag.redundant_pairs)

        pair_map = {(p.spec_a, p.spec_b): p for p in diag.pairs}
        p_clone = pair_map[("spec_a", "spec_a_clone")]
        self.assertTrue(p_clone.redundant)
        self.assertEqual(p_clone.conflict_count, 0)
        self.assertIsNotNone(p_clone.pearson_r)
        assert p_clone.pearson_r is not None
        self.assertGreater(p_clone.pearson_r, 0.999)

        p_ortho = pair_map[("spec_a", "spec_ortho")]
        self.assertFalse(p_ortho.redundant)
        self.assertEqual(p_ortho.overlap_count, 4)
        self.assertEqual(p_ortho.conflict_count, 2)
        self.assertAlmostEqual(p_ortho.conflict_rate, 0.5, places=6)

        # Constant vector has undefined Pearson r (None), no crash.
        self.assertIsNone(diag.correlation_matrix["spec_a"]["spec_const"])

    def test_public_controls_offline_pass_and_emit_shuffle_and_inv_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "cal-telemetry"
            writer = telemetry.TelemetryWriter(tdir)
            rep = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                telemetry=writer,
            )
            self.assertTrue(rep.passed, rep.failures)
            self.assertTrue(rep.serving_model_ok)
            self.assertEqual(rep.observed_serving_models, ("glide_ro27",))
            self.assertEqual(rep.public_count, 45)
            self.assertEqual(rep.private_count, 0)
            self.assertAlmostEqual(rep.overall.held_out_fraction, 0.40, places=6)
            self.assertTrue(rep.overall.split_valid)
            self.assertEqual(rep.overall.shuffle_tested_count, 15)
            self.assertEqual(rep.overall.prefilter_count, 3)
            self.assertEqual(rep.per_category["mutant-triage"].prefilter_count, 3)
            self.assertEqual(rep.per_category["mutant-triage"].total_api_calls, 24)
            self.assertEqual(rep.overall.shuffle_flip_count, 0)
            self.assertEqual(rep.overall.shuffle_flip_rate, 0.0)
            self.assertIsNotNone(rep.overall.brier_binary)
            self.assertIsNotNone(rep.overall.brier_multiclass)
            self.assertIsNotNone(rep.overall.ece)
            self.assertEqual(
                set(rep.per_category.keys()),
                {"mutant-triage", "pr-description-match", "promise-match", "scope-discipline"},
            )
            for cat_metrics in rep.per_category.values():
                self.assertAlmostEqual(cat_metrics.held_out_fraction, 0.40, places=6)
                self.assertTrue(cat_metrics.split_valid)

            ctrl_lines = [json.loads(ln) for ln in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
            shuffle_events = [e for e in ctrl_lines if e["control_kind"] == "option_order_shuffle"]
            inv_events = [e for e in ctrl_lines if e["control_kind"] == "inv_perturbation"]
            self.assertEqual(len(shuffle_events), 12)
            self.assertTrue(all(e["relation_satisfied"] and not e["decision_flipped"] for e in shuffle_events))
            self.assertEqual(len(inv_events), 4)

    def test_forced_position_bias_fails_calibration_shuffle_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp) / "controls"
            cdir.mkdir()
            raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            # Force case 0 to flip from equivalent_mutant -> real_test_gap when options are reversed!
            raw["cases"][0]["replay"]["shuffled_answers"] = _choice_answer(
                "real_test_gap",
                {"real_test_gap": 0.91, "equivalent_mutant": 0.05, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            (cdir / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")

            tdir = Path(tmp) / "tel"
            writer = telemetry.TelemetryWriter(tdir)
            rep = calibration.evaluate_calibration(mode="offline", controls_dir=cdir, telemetry=writer)
            self.assertFalse(rep.passed)
            self.assertEqual(rep.overall.shuffle_flip_count, 1)
            self.assertGreater(rep.overall.shuffle_flip_rate, 0.0)
            self.assertTrue(any("shuffle_bias_detected" in f for f in rep.failures))

            ctrl_lines = [json.loads(ln) for ln in (tdir / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
            flipped = [e for e in ctrl_lines if e["control_kind"] == "option_order_shuffle" and e["decision_flipped"]]
            self.assertEqual(len(flipped), 1)
            self.assertFalse(flipped[0]["relation_satisfied"])
            self.assertGreater(flipped[0]["delta_prob_l1"], 1.5)

    def test_invalid_held_out_split_and_model_drift_fail_calibration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. All tuning (0% held_out) fails split validation.
            cdir = Path(tmp) / "no-heldout"
            cdir.mkdir()
            raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            for c in raw["cases"]:
                c["split"] = "tuning"
            (cdir / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")
            rep_split = calibration.evaluate_calibration(mode="offline", controls_dir=cdir)
            self.assertFalse(rep_split.passed)
            self.assertFalse(rep_split.overall.split_valid)
            self.assertTrue(any("invalid_held_out_split" in f for f in rep_split.failures))

            # 2. Serving model drift fails calibration.
            cdir2 = Path(tmp) / "drift"
            cdir2.mkdir()
            raw2 = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            raw2["cases"][0]["replay"]["serving_model"] = "glide_v2"
            (cdir2 / "mutant-triage.json").write_text(json.dumps(raw2), encoding="utf-8")
            rep_drift = calibration.evaluate_calibration(mode="offline", controls_dir=cdir2)
            self.assertFalse(rep_drift.passed)
            self.assertFalse(rep_drift.serving_model_ok)
            self.assertGreater(rep_drift.error_count, 0)

    def test_private_lockbox_loader_and_security_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            priv = base / "private-eval"
            priv.mkdir(mode=0o700)
            os.chmod(priv, 0o700)

            raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            priv_case = dict(raw["cases"][0])
            priv_case["case_id"] = "priv-mt-01"
            priv_case["split"] = "held_out"
            priv_payload = {
                "schema_version": 1,
                "category": "mutant-triage",
                "spec_ref": "actions/decision-model/specs/mutant-triage.json",
                "calibrated_model": "glide_ro27",
                "cases": [priv_case],
            }
            pfile = priv / "lockbox.json"
            pfile.write_text(json.dumps(priv_payload), encoding="utf-8")
            os.chmod(pfile, 0o600)

            # Valid 0700 dir + 0600 file outside repo loads cleanly.
            bank = calibration.load_control_bank(REPO_ROOT / "evals" / "controls", private_dir=priv)
            self.assertEqual(bank.public_count, 45)
            self.assertEqual(bank.private_count, 1)
            self.assertTrue(any(c.tier == "private_lockbox" and c.case_id == "priv-mt-01" for c in bank.cases))

            # Loose file perms (0644) refused (exit 3).
            os.chmod(pfile, 0o644)
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_f:
                calibration.load_control_bank(REPO_ROOT / "evals" / "controls", private_dir=priv)
            self.assertEqual(ctx_f.exception.exit_code, 3)
            os.chmod(pfile, 0o600)

            # Loose dir perms (0755) refused (exit 3).
            os.chmod(priv, 0o755)
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_d:
                calibration.load_control_bank(REPO_ROOT / "evals" / "controls", private_dir=priv)
            self.assertEqual(ctx_d.exception.exit_code, 3)
            os.chmod(priv, 0o700)

            # Symlinked private directory refused (exit 3).
            link_dir = base / "priv-link"
            os.symlink(priv, link_dir)
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_ld:
                calibration.load_control_bank(REPO_ROOT / "evals" / "controls", private_dir=link_dir)
            self.assertEqual(ctx_ld.exception.exit_code, 3)

            # Symlinked JSON file inside private dir refused (exit 3).
            other_json = base / "other.json"
            other_json.write_text(json.dumps(priv_payload), encoding="utf-8")
            os.chmod(other_json, 0o600)
            link_file = priv / "linked.json"
            os.symlink(other_json, link_file)
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_lf:
                calibration.load_control_bank(REPO_ROOT / "evals" / "controls", private_dir=priv)
            self.assertEqual(ctx_lf.exception.exit_code, 3)
            link_file.unlink()

            # Private dir inside repo refused (exit 3).
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_in:
                calibration.load_control_bank(
                    REPO_ROOT / "evals" / "controls",
                    private_dir=priv,
                    repo_roots=[base],
                )
            self.assertEqual(ctx_in.exception.exit_code, 3)

    def test_calibration_cli_report_and_eval_sh_offline(self) -> None:
        proc = subprocess.run(
            [
                sys.executable, "-B", str(DM_DIR / "calibration.py"),
                "--offline", "--controls-dir", str(REPO_ROOT / "evals" / "controls"), "--report",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["passed"])
        self.assertEqual(data["public_count"], 45)
        self.assertEqual(data["overall"]["shuffle_flip_count"], 0)

        eval_proc = subprocess.run(
            ["bash", str(REPO_ROOT / "scripts" / "eval.sh"), "--offline"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(eval_proc.returncode, 0, eval_proc.stdout + eval_proc.stderr)
        self.assertIn("decision-model golden/control calibration", eval_proc.stdout)
        self.assertIn("eval: PASS (offline)", eval_proc.stdout)

    def test_round1_hardening_missing_shuffle_bad_score_specs_dir_and_live_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. Missing shuffled_answers on an offline choice replay fails closed.
            cdir = base / "missing-shuffle"
            cdir.mkdir()
            raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            raw["cases"][0]["replay"].pop("shuffled_answers", None)
            (cdir / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")
            rep_shuf = calibration.evaluate_calibration(mode="offline", controls_dir=cdir)
            self.assertFalse(rep_shuf.passed)
            self.assertGreaterEqual(rep_shuf.error_count, 1)
            self.assertEqual(rep_shuf.case_results[0].error_code, "missing_shuffled_answers")

            # 2. Malformed score probabilities fail closed without crashing RPS.
            for idx, bad_probs in enumerate([
                {"low": True, "med": 0.0, "high": 0.0},
                {"low": 1.5, "med": 0.0, "high": 0.0},
                {"low": 0.3, "med": 0.3, "high": 0.0},
            ]):
                with self.subTest(bad_score_probs=idx):
                    sc_case = calibration.ControlCase(
                        case_id=f"sc-bad-{idx}",
                        category="risk-score",
                        spec_ref="actions/decision-model/specs/mutant-triage.json",
                        tier="public",
                        split="held_out",
                        kind="true_positive",
                        question_type="score",
                        expected_band="pass",
                        expected_outcome=None,
                        expected_choice=None,
                        expected_level_index=0,
                        levels=("low", "med", "high"),
                        pair_id=None,
                        baseline_case_id=None,
                        input_data={"question_id": "risk", "state": "s", "instructions": "Rate risk."},
                        replay={
                            "serving_model": "glide_ro27",
                            "answers": {"risk": {"type": "score", "probabilities": bad_probs}},
                        },
                    )
                    ev = calibration._evaluate_score_case(sc_case, mode="offline", live_client=None)
                    self.assertEqual(ev.error_code, "malformed_score_probabilities")
                    self.assertEqual(ev.probabilities, {})
                    self.assertFalse(ev.confident)

            # 3. Custom specs_dir is used for upfront spec-linting (catches bad spec in custom dir).
            sdir = base / "bad-specs"
            sdir.mkdir()
            bad_spec = json.loads((DM_DIR / "specs" / "mutant-triage.json").read_text(encoding="utf-8"))
            bad_spec["questions"][0]["shuffle_invariance_required"] = False
            (sdir / "mutant-triage.json").write_text(json.dumps(bad_spec), encoding="utf-8")
            cdir_ok = base / "ok-mt"
            cdir_ok.mkdir()
            (cdir_ok / "mutant-triage.json").write_text(
                (REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            rep_spec = calibration.evaluate_calibration(mode="offline", controls_dir=cdir_ok, specs_dir=sdir)
            self.assertFalse(rep_spec.passed)
            self.assertTrue(any("spec_lint_failed:mutant-triage" in f for f in rep_spec.failures))

            # 4. Direct --live CLI without FASTINO_API_KEY exits 3 cleanly with structured JSON (no traceback).
            clean_env = {k: v for k, v in os.environ.items() if k != client.API_KEY_ENV_VAR}
            live_proc = subprocess.run(
                [
                    sys.executable, "-B", str(DM_DIR / "calibration.py"),
                    "--live", "--controls-dir", str(REPO_ROOT / "evals" / "controls"),
                ],
                capture_output=True, text=True, check=False, env=clean_env,
            )
            self.assertEqual(live_proc.returncode, 3, live_proc.stdout + live_proc.stderr)
            self.assertNotIn("Traceback", live_proc.stderr)
            err_json = json.loads(live_proc.stderr)
            self.assertFalse(err_json["ok"])
            self.assertEqual(err_json["error"], "missing_api_key")

    def test_round2_exit5_retention_hard_stop_aborts_immediately_across_all_question_types(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. noul suite: 10 cases; first live call returns retention="stored" -> stops at 1 call.
            noul_dir = base / "noul"
            noul_dir.mkdir()
            (noul_dir / "promise-match.json").write_text(
                (REPO_ROOT / "evals" / "controls" / "promise-match.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            cli_noul, calls_noul = _stub_client_sequence([
                {"retention": "stored", "answers": {}},
                {"retention": "not-stored", "answers": {}},
            ])
            with self.assertRaises(client.RetentionHardStopError) as ctx_noul:
                calibration.evaluate_calibration(mode="live", controls_dir=noul_dir, live_client=cli_noul)
            self.assertEqual(ctx_noul.exception.exit_code, 5)
            self.assertGreaterEqual(len(calls_noul), 1)
            self.assertLessEqual(len(calls_noul), 3)

            # 2. choice suite: canonical call hits missing retention -> stops at 1 call (no shuffle, no case 2).
            choice_dir = base / "choice"
            choice_dir.mkdir()
            (choice_dir / "mutant-triage.json").write_text(
                (REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            valid_choice = _choice_answer(
                "equivalent_mutant",
                {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            cli_c1, calls_c1 = _stub_client_sequence([
                {"retention": None, "answers": valid_choice},
                {"retention": "not-stored", "answers": valid_choice},
            ])
            with self.assertRaises(client.RetentionHardStopError) as ctx_c1:
                calibration.evaluate_calibration(mode="live", controls_dir=choice_dir, live_client=cli_c1)
            self.assertEqual(ctx_c1.exception.exit_code, 5)
            self.assertEqual(len(calls_c1), 1)

            # 2b. choice suite: canonical passes, shuffled call hits retention="stored" -> stops at 2 calls.
            cli_c2, calls_c2 = _stub_client_sequence([
                {"retention": "not-stored", "answers": valid_choice},
                {"retention": "stored", "answers": valid_choice},
                {"retention": "not-stored", "answers": valid_choice},
            ])
            with self.assertRaises(client.RetentionHardStopError) as ctx_c2:
                calibration.evaluate_calibration(mode="live", controls_dir=choice_dir, live_client=cli_c2)
            self.assertEqual(ctx_c2.exception.exit_code, 5)
            self.assertEqual(len(calls_c2), 2)

            # 3. score suite: 2 cases; first call hits retention="stored" -> stops at 1 call.
            score_dir = base / "score"
            score_dir.mkdir()
            score_suite = {
                "schema_version": 1,
                "category": "blast-radius",
                "spec_ref": "actions/decision-model/specs/mutant-triage.json",
                "calibrated_model": "glide_ro27",
                "cases": [
                    {
                        "case_id": "sc-1",
                        "split": "tuning",
                        "kind": "true_positive",
                        "question_type": "score",
                        "expected_band": "pass",
                        "expected_level_index": 0,
                        "levels": ["low", "med", "high"],
                        "input": {"question_id": "risk", "state": "s1", "instructions": "Rate risk."},
                        "replay": {"serving_model": "glide_ro27", "answers": {"risk": {"type": "score", "probabilities": {"low": 0.9, "med": 0.05, "high": 0.05}}}},
                    },
                    {
                        "case_id": "sc-2",
                        "split": "held_out",
                        "kind": "true_positive",
                        "question_type": "score",
                        "expected_band": "pass",
                        "expected_level_index": 0,
                        "levels": ["low", "med", "high"],
                        "input": {"question_id": "risk", "state": "s2", "instructions": "Rate risk."},
                        "replay": {"serving_model": "glide_ro27", "answers": {"risk": {"type": "score", "probabilities": {"low": 0.9, "med": 0.05, "high": 0.05}}}},
                    },
                ],
            }
            (score_dir / "score.json").write_text(json.dumps(score_suite), encoding="utf-8")
            cli_sc, calls_sc = _stub_client_sequence([
                {"retention": "stored", "answers": {"risk": {"type": "score", "probabilities": {"low": 0.9, "med": 0.05, "high": 0.05}}}},
                {"retention": "not-stored", "answers": {"risk": {"type": "score", "probabilities": {"low": 0.9, "med": 0.05, "high": 0.05}}}},
            ])
            with self.assertRaises(client.RetentionHardStopError) as ctx_sc:
                calibration.evaluate_calibration(mode="live", controls_dir=score_dir, live_client=cli_sc)
            self.assertEqual(ctx_sc.exception.exit_code, 5)
            self.assertEqual(len(calls_sc), 1)

            # 4. calibration.main CLI exits 5 cleanly with RETENTION UNCONFIRMED — HARD STOP JSON on stderr.
            cli_ret_dir = base / "cli-ret5"
            cli_ret_dir.mkdir()
            bad_ret_raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            bad_ret_raw["cases"][0]["replay"]["retention"] = "stored"
            (cli_ret_dir / "mutant-triage.json").write_text(json.dumps(bad_ret_raw), encoding="utf-8")
            proc5 = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cli_ret_dir)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc5.returncode, 5, proc5.stdout + proc5.stderr)
            self.assertNotIn("Traceback", proc5.stderr)
            err5 = json.loads(proc5.stderr)
            self.assertFalse(err5["ok"])
            self.assertEqual(err5["error"], "request_was_stored")
            self.assertIn("RETENTION UNCONFIRMED — HARD STOP", err5["detail"])

            # 5. _parse_control_file rejects invalid score levels & out-of-range expected_level_index.
            for label, mut_fn in [
                ("oob_index", lambda c: c.update({"expected_level_index": 3})),
                ("dup_levels", lambda c: c.update({"levels": ["low", "low"]})),
                ("empty_level", lambda c: c.update({"levels": ["low", "  "]})),
                ("single_level", lambda c: c.update({"levels": ["low"]})),
            ]:
                with self.subTest(bad_score_schema=label):
                    bad_sc = json.loads(json.dumps(score_suite))
                    mut_fn(bad_sc["cases"][0])
                    bad_dir = base / f"bad-sc-{label}"
                    bad_dir.mkdir()
                    (bad_dir / "score.json").write_text(json.dumps(bad_sc), encoding="utf-8")
                    with self.assertRaises(calibration.ControlLoadError):
                        calibration.load_control_bank(bad_dir)

    def test_parallel_workers_deterministic_order_telemetry_and_concurrent_exit5_abort(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            t1, t4 = base / "tel-w1", base / "tel-w4"
            rep1 = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                telemetry=telemetry.TelemetryWriter(t1),
                workers=1,
            )
            rep4 = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                telemetry=telemetry.TelemetryWriter(t4),
                workers=4,
            )
            self.assertTrue(rep1.passed and rep4.passed)
            self.assertEqual([c.case_id for c in rep4.case_results], [c.case_id for c in rep1.case_results])
            self.assertEqual(rep4.case_results, rep1.case_results)
            self.assertEqual(rep4.overall, rep1.overall)

            def _norm_ctrl(path: Path) -> list[dict[str, Any]]:
                rows = [json.loads(ln) for ln in (path / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
                for r in rows:
                    r.pop("recorded_at", None)
                return rows

            self.assertEqual(_norm_ctrl(t4), _norm_ctrl(t1))

            # Concurrent exit-5 RetentionHardStopError aborts immediately and prevents later calls.
            lock = threading.Lock()
            call_count = 0

            def _concurrent_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client.TransportResponse:
                nonlocal call_count
                del url, body, headers, timeout
                with lock:
                    call_count += 1
                    idx = call_count
                if idx == 1:
                    ret = "stored"
                else:
                    time.sleep(0.05)
                    ret = "not-stored"
                payload = json.dumps(
                    {
                        "model": client.PINNED_SERVING_MODEL,
                        "request_id": f"req-conc-{idx}",
                        "answers": {},
                        "usage": {"input_tokens": 100, "output_tokens": 0},
                    }
                ).encode("utf-8")
                return client.TransportResponse(
                    status=200,
                    headers=(("X-Fastino-Data-Retention", ret), ("X-Request-Id", f"req-conc-{idx}")),
                    body=payload,
                )

            cli = client.FastinoClient(
                env={client.API_KEY_ENV_VAR: _fake_api_key("conc_exit5")},
                transport=_concurrent_transport,
                sleep_fn=lambda _: None,
            )
            with self.assertRaises(client.RetentionHardStopError) as ctx:
                calibration.evaluate_calibration(
                    mode="live",
                    controls_dir=REPO_ROOT / "evals" / "controls",
                    live_client=cli,
                    workers=4,
                )
            self.assertEqual(ctx.exception.exit_code, 5)
            # 40 cases total; with workers=4 and immediate hard-stop abort, far fewer than 40 calls are issued.
            self.assertLess(call_count, 15)

    def test_cyclic_shuffle_mode_offline_and_live(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            orig_raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))

            # 1. Offline cyclic without shuffled_answers_list fails closed with missing_shuffled_answers.
            cdir_miss = base / "cyclic-missing"
            cdir_miss.mkdir()
            (cdir_miss / "mutant-triage.json").write_text(json.dumps(orig_raw), encoding="utf-8")
            rep_miss = calibration.evaluate_calibration(mode="offline", controls_dir=cdir_miss, shuffle_mode="cyclic")
            self.assertFalse(rep_miss.passed)
            self.assertEqual(rep_miss.case_results[0].error_code, "missing_shuffled_answers")

            # 2. Offline cyclic pass with 4-element shuffled_answers_list.
            cyclic_raw = json.loads(json.dumps(orig_raw))
            for c in cyclic_raw["cases"]:
                c["replay"]["shuffled_answers_list"] = [dict(c["replay"]["shuffled_answers"]) for _ in range(4)]
            cdir_ok = base / "cyclic-ok"
            cdir_ok.mkdir()
            (cdir_ok / "mutant-triage.json").write_text(json.dumps(cyclic_raw), encoding="utf-8")
            rep_ok = calibration.evaluate_calibration(mode="offline", controls_dir=cdir_ok, shuffle_mode="cyclic")
            self.assertTrue(rep_ok.passed, rep_ok.failures)
            self.assertEqual(rep_ok.overall.shuffle_tested_count, 15)
            self.assertEqual(rep_ok.overall.prefilter_count, 3)
            self.assertEqual(rep_ok.overall.total_api_calls, 60)
            self.assertEqual(rep_ok.overall.shuffle_flip_count, 0)
            for c in rep_ok.case_results:
                self.assertIsNotNone(c.shuffle)
                assert c.shuffle is not None
                if c.decision_source == "deterministic_prefilter":
                    self.assertEqual((c.shuffle.permutations_tested, c.shuffle.delta_prob_l1, c.api_calls, c.serving_model), (0, 0.0, 0, ""))
                else:
                    self.assertEqual(c.shuffle.permutations_tested, 4)
            summaries = rep_ok.to_dict()["case_summaries"]
            self.assertEqual(sum(1 for s in summaries if s["shuffle_permutations_tested"] == 4), 12)
            self.assertEqual(sum(1 for s in summaries if s["decision_source"] == "deterministic_prefilter" and s["api_calls"] == 0), 3)

            # 3. Flip detection on a non-reversed cyclic rotation (index 2) while index 0 (reversed) passes.
            flip_raw = json.loads(json.dumps(cyclic_raw))
            flip_raw["cases"][0]["replay"]["shuffled_answers_list"][2] = _choice_answer(
                "real_test_gap",
                {"real_test_gap": 0.92, "equivalent_mutant": 0.04, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            cdir_flip = base / "cyclic-flip"
            cdir_flip.mkdir()
            (cdir_flip / "mutant-triage.json").write_text(json.dumps(flip_raw), encoding="utf-8")
            rep_flip = calibration.evaluate_calibration(mode="offline", controls_dir=cdir_flip, shuffle_mode="cyclic")
            self.assertFalse(rep_flip.passed)
            self.assertTrue(any("shuffle_bias_detected" in f for f in rep_flip.failures))
            sh0 = rep_flip.case_results[0].shuffle
            self.assertIsNotNone(sh0)
            assert sh0 is not None
            self.assertTrue(sh0.decision_flipped)
            self.assertEqual(sh0.permutations_tested, 4)
            self.assertEqual(sh0.flipped_permutations, 1)
            self.assertEqual(sh0.shuffled_order, calibration._build_shuffle_orders(sh0.original_order, "cyclic")[2])

            # 4. Live cyclic with 1 case: stub client verifies 5 calls (1 canonical + 4 distinct permutations).
            one_case = json.loads(json.dumps(orig_raw))
            one_case["cases"] = [one_case["cases"][0]]
            one_case["cases"][0]["split"] = "held_out"
            cdir_live = base / "cyclic-live"
            cdir_live.mkdir()
            (cdir_live / "mutant-triage.json").write_text(json.dumps(one_case), encoding="utf-8")
            ans_ok = _choice_answer(
                "equivalent_mutant",
                {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            cli_live, calls_live = _stub_client_sequence([{"answers": ans_ok}] * 5)
            rep_live = calibration.evaluate_calibration(
                mode="live",
                controls_dir=cdir_live,
                live_client=cli_live,
                shuffle_mode="cyclic",
                validate_splits=False,
            )
            self.assertTrue(rep_live.passed, rep_live.failures)
            self.assertEqual(len(calls_live), 5)
            sent_orders = [
                tuple(call["body"]["questions"]["classify_surviving_mutant"]["criteria"].keys())
                for call in calls_live
            ]
            self.assertEqual(len(set(sent_orders)), 5)
            all_opts = set(sent_orders[0])
            self.assertEqual({o[0] for o in sent_orders}, all_opts)
            self.assertEqual({o[-1] for o in sent_orders}, all_opts)

    def test_per_category_error_rate_and_held_out_binom_lb_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cdir = base / "per-cat"
            cdir.mkdir()
            for fname in ("mutant-triage.json", "pr-description-match.json", "promise-match.json", "scope-discipline.json"):
                raw = json.loads((REPO_ROOT / "evals" / "controls" / fname).read_text(encoding="utf-8"))
                if fname == "promise-match.json":
                    # Flip 1 confident case in promise-match (keep evidence_sufficient high so band is confident block).
                    for c in raw["cases"]:
                        if c["expected_band"] == "pass":
                            c["replay"]["answers"] = {
                                k: {"type": "noul", "noul": 0.96 if k.endswith("__evidence_sufficient") else 0.05}
                                for k in c["replay"]["answers"]
                            }
                            break
                (cdir / fname).write_text(json.dumps(raw), encoding="utf-8")

            rep_err = calibration.evaluate_calibration(mode="offline", controls_dir=cdir)
            self.assertFalse(rep_err.passed)
            self.assertLessEqual(rep_err.overall.confident_error_rate, 0.05)
            self.assertFalse(any(f.startswith("confident_error_rate_exceeded:") for f in rep_err.failures))
            self.assertTrue(any(f.startswith("category_confident_error_rate_exceeded:promise-match:") for f in rep_err.failures))

            # min_category_held_out_binom_lb gating: pass when threshold <= min category LB, fail when above.
            rep_base = calibration.evaluate_calibration(mode="offline", controls_dir=REPO_ROOT / "evals" / "controls")
            min_lb = min(sm.held_out_binomial_95_lower_bound for sm in rep_base.per_category.values())
            rep_lb_pass = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                min_category_held_out_binom_lb=max(0.0, min_lb - 0.01),
            )
            self.assertTrue(rep_lb_pass.passed, rep_lb_pass.failures)

            rep_lb_fail = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                min_category_held_out_binom_lb=0.95,
            )
            self.assertFalse(rep_lb_fail.passed)
            for cat in rep_lb_fail.per_category:
                self.assertTrue(
                    any(f.startswith(f"category_held_out_binom_lb_below_min:{cat}:") for f in rep_lb_fail.failures),
                    rep_lb_fail.failures,
                )

    def test_invalid_workers_shuffle_mode_and_binom_lb_validation(self) -> None:
        for bad_workers in (0, -1, calibration.MAX_WORKERS + 1, True, False, "4"):
            with self.subTest(bad_workers=bad_workers):
                with self.assertRaises(ValueError):
                    calibration.evaluate_calibration(mode="offline", workers=bad_workers)  # type: ignore[arg-type]
        for bad_mode in ("random", "", None, 123):
            with self.subTest(bad_mode=bad_mode):
                with self.assertRaises(ValueError):
                    calibration.evaluate_calibration(mode="offline", shuffle_mode=bad_mode)  # type: ignore[arg-type]
        for bad_lb in (-0.01, 1.01, float("nan"), float("inf"), True, False):
            with self.subTest(bad_lb=bad_lb):
                with self.assertRaises(ValueError):
                    calibration.evaluate_calibration(mode="offline", min_category_held_out_binom_lb=bad_lb)

        for cli_args in (
            ["--workers", "0"],
            ["--workers", str(calibration.MAX_WORKERS + 1)],
            ["--shuffle-mode", "random"],
            ["--min-category-held-out-binom-lb", "-0.1"],
            ["--min-category-held-out-binom-lb", "1.5"],
            ["--min-category-held-out-binom-lb", "nan"],
            ["--max-l1-shift", "-0.01"],
            ["--max-l1-shift", "2.01"],
            ["--max-l1-shift", "nan"],
        ):
            with self.subTest(cli_args=cli_args):
                proc = subprocess.run(
                    [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", *cli_args],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_percentile_and_sensitivity_stratification_math(self) -> None:
        self.assertEqual(calibration.compute_percentile([], 0.50), 0.0)
        self.assertAlmostEqual(calibration.compute_percentile([0.12], 0.95), 0.12, places=12)
        vals = [0.00, 0.05, 0.10, 0.20, 0.40]
        self.assertAlmostEqual(calibration.compute_percentile(vals, 0.0), 0.0, places=12)
        self.assertAlmostEqual(calibration.compute_percentile(vals, 0.50), 0.10, places=12)
        self.assertAlmostEqual(calibration.compute_percentile(vals, 0.95), 0.36, places=12)
        self.assertAlmostEqual(calibration.compute_percentile(vals, 1.0), 0.40, places=12)
        for bad_q in (-0.01, 1.01, float("nan"), True):
            with self.assertRaises(ValueError):
                calibration.compute_percentile(vals, bad_q)  # type: ignore[arg-type]
        for bad_vals in ([float("nan")], [True], "0.1"):
            with self.assertRaises(ValueError):
                calibration.compute_percentile(bad_vals, 0.5)  # type: ignore[arg-type]

        def _mk_eval(cid: str, split: str, tier: str, exp_choice: str, l1: float, flipped: bool) -> calibration.CaseEvaluation:
            shuf = calibration.ShuffleCaseResult(
                case_id=cid, category="mutant-triage",
                original_order=("a", "b"), shuffled_order=("b", "a"),
                original_choice=exp_choice, shuffled_choice="other" if flipped else exp_choice,
                original_band="pass", shuffled_band="block" if flipped else "pass",
                delta_prob_l1=l1, decision_flipped=flipped,
            )
            return calibration.CaseEvaluation(
                case_id=cid, category="mutant-triage", tier=tier, split=split, kind="true_positive",
                question_type="choice", expected_band="pass", predicted_band="pass",
                expected_choice=exp_choice, predicted_choice=exp_choice,
                serving_model="glide_ro27", serving_model_ok=True, confident=True, correct=True,
                packet_hash="h", probability=0.9, probabilities={exp_choice: 0.9, "other": 0.1},
                shuffle=shuf,
            )

        sample = [
            _mk_eval("c1", "tuning", "public", "equivalent_mutant", 0.00, False),    # stable
            _mk_eval("c2", "tuning", "public", "equivalent_mutant", 0.05, False),    # stable (== low_max)
            _mk_eval("c3", "tuning", "public", "real_test_gap", 0.12, False),        # moderate
            _mk_eval("c4", "held_out", "public", "real_test_gap", 0.20, False),      # high_shift (== high_min)
            _mk_eval("c5", "held_out", "private_lockbox", "unreachable_code", 0.40, True),  # high_shift + flip
        ]
        strat = calibration.compute_sensitivity_stratification(sample, low_max=0.05, high_min=0.20)
        self.assertEqual(strat.tested_count, 5)
        self.assertEqual(strat.flip_count, 1)
        self.assertEqual(strat.stable, 2)
        self.assertEqual(strat.moderate, 1)
        self.assertEqual(strat.high_shift, 2)
        self.assertAlmostEqual(strat.p50_delta_prob_l1, 0.12, places=12)
        self.assertAlmostEqual(strat.p95_delta_prob_l1, 0.36, places=12)
        self.assertAlmostEqual(strat.max_delta_prob_l1, 0.40, places=12)
        self.assertAlmostEqual(strat.mean_delta_prob_l1, 0.77 / 5.0, places=12)
        self.assertEqual(strat.by_split["tuning"].tested_count, 3)
        self.assertEqual(strat.by_split["tuning"].high_shift_count, 0)
        self.assertEqual(strat.by_split["held_out"].tested_count, 2)
        self.assertEqual(strat.by_split["held_out"].high_shift_count, 2)
        self.assertEqual(strat.by_split["held_out"].flip_count, 1)
        self.assertEqual(strat.by_expected_choice["equivalent_mutant"].stable_count, 2)
        self.assertEqual(strat.by_expected_choice["real_test_gap"].moderate_count, 1)
        self.assertEqual(strat.by_expected_choice["real_test_gap"].high_shift_count, 1)
        self.assertEqual(strat.by_expected_choice["unreachable_code"].flip_count, 1)
        # Stratification dict is aggregate-only and never leaks case_ids.
        strat_json = json.dumps(strat.to_dict())
        for cid in ("c1", "c2", "c3", "c4", "c5"):
            self.assertNotIn(cid, strat_json)

    def test_max_l1_shift_gate_api_and_cli(self) -> None:
        base_rep = calibration.evaluate_calibration(mode="offline", controls_dir=REPO_ROOT / "evals" / "controls")
        self.assertTrue(base_rep.passed, base_rep.failures)
        self.assertGreater(base_rep.overall.max_delta_prob_l1, 0.0)
        self.assertAlmostEqual(
            base_rep.overall.p50_delta_prob_l1,
            base_rep.per_category["mutant-triage"].p50_delta_prob_l1,
            places=12,
        )

        # Passes when max_l1_shift >= observed max_delta_prob_l1.
        rep_ok = calibration.evaluate_calibration(
            mode="offline",
            controls_dir=REPO_ROOT / "evals" / "controls",
            max_l1_shift=base_rep.overall.max_delta_prob_l1,
        )
        self.assertTrue(rep_ok.passed, rep_ok.failures)

        # Fails with l1_shift_threshold_exceeded when max_l1_shift < observed max_delta_prob_l1.
        tight_limit = max(0.0, base_rep.overall.max_delta_prob_l1 - 0.005)
        rep_fail = calibration.evaluate_calibration(
            mode="offline",
            controls_dir=REPO_ROOT / "evals" / "controls",
            max_l1_shift=tight_limit,
        )
        self.assertFalse(rep_fail.passed)
        self.assertTrue(any(f.startswith("l1_shift_threshold_exceeded:") for f in rep_fail.failures), rep_fail.failures)

        for bad_l1 in (-0.01, 2.01, float("nan"), float("inf"), True, False):
            with self.assertRaises(ValueError):
                calibration.evaluate_calibration(mode="offline", max_l1_shift=bad_l1)

        # CLI --max-l1-shift passes on generous limit and fails (exit 1) on tight limit.
        cli_ok = subprocess.run(
            [
                sys.executable, "-B", str(DM_DIR / "calibration.py"),
                "--offline", "--controls-dir", str(REPO_ROOT / "evals" / "controls"),
                "--max-l1-shift", "0.50", "--report",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cli_ok.returncode, 0, cli_ok.stdout + cli_ok.stderr)
        ok_data = json.loads(cli_ok.stdout)
        self.assertIn("sensitivity_stratification", ok_data)
        self.assertIn("tuning_sensitivity_radar", ok_data)

        cli_fail = subprocess.run(
            [
                sys.executable, "-B", str(DM_DIR / "calibration.py"),
                "--offline", "--controls-dir", str(REPO_ROOT / "evals" / "controls"),
                "--max-l1-shift", f"{tight_limit:.6f}", "--report",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cli_fail.returncode, 1, cli_fail.stdout + cli_fail.stderr)
        fail_data = json.loads(cli_fail.stdout)
        self.assertFalse(fail_data["passed"])
        self.assertTrue(any(f.startswith("l1_shift_threshold_exceeded:") for f in fail_data["failures"]))

    def test_tuning_sensitivity_radar_ranking_and_strict_3tier_firewall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            cdir = base / "controls"
            cdir.mkdir()
            raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
            # Tuning case 0: moderate L1 shift (0.16), no flip.
            raw["cases"][0]["replay"]["shuffled_answers"] = _choice_answer(
                "equivalent_mutant",
                {"real_test_gap": 0.08, "equivalent_mutant": 0.86, "unreachable_code": 0.04, "uncertain": 0.02},
            )
            # Tuning case 1: decision flip + large L1 shift (must rank #1).
            raw["cases"][1]["replay"]["shuffled_answers"] = _choice_answer(
                "equivalent_mutant",
                {"real_test_gap": 0.05, "equivalent_mutant": 0.91, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            # Held-out public case: huge flip — MUST NEVER appear in tuning_sensitivity_radar.
            ho_case = next(c for c in raw["cases"] if c["split"] == "held_out")
            ho_case["replay"]["shuffled_answers"] = _choice_answer(
                "real_test_gap",
                {"real_test_gap": 0.96, "equivalent_mutant": 0.02, "unreachable_code": 0.01, "uncertain": 0.01},
            )
            (cdir / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")

            # Tier-2 private_lockbox with BOTH held_out AND tuning-labeled cases that flip — MUST NEVER appear in radar.
            priv = base / "private-eval"
            priv.mkdir(mode=0o700)
            os.chmod(priv, 0o700)
            p_tuning = json.loads(json.dumps(raw["cases"][1]))
            p_tuning["case_id"] = "priv-tuning-flip-01"
            p_tuning["split"] = "tuning"
            p_ho = json.loads(json.dumps(ho_case))
            p_ho["case_id"] = "priv-ho-flip-01"
            p_ho["split"] = "held_out"
            pfile = priv / "lockbox.json"
            pfile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "category": "mutant-triage",
                        "spec_ref": "actions/decision-model/specs/mutant-triage.json",
                        "calibrated_model": "glide_ro27",
                        "cases": [p_tuning, p_ho],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(pfile, 0o600)

            rep = calibration.evaluate_calibration(
                mode="offline", controls_dir=cdir, private_dir=priv, validate_splits=False, radar_top_k=3
            )
            data = rep.to_dict()
            radar = data["tuning_sensitivity_radar"]
            self.assertEqual(len(radar), 3)
            self.assertTrue(all(e["split"] == "tuning" and e["tier"] == "public" for e in radar))
            radar_ids = [e["case_id"] for e in radar]
            self.assertNotIn(ho_case["case_id"], radar_ids)
            self.assertNotIn("priv-tuning-flip-01", radar_ids)
            self.assertNotIn("priv-ho-flip-01", radar_ids)
            # Flipped tuning case ranks #1, higher-L1 unflipped tuning case ranks #2.
            self.assertEqual(radar[0]["case_id"], raw["cases"][1]["case_id"])
            self.assertTrue(radar[0]["decision_flipped"])
            self.assertEqual(radar[1]["case_id"], raw["cases"][0]["case_id"])
            self.assertFalse(radar[1]["decision_flipped"])
            self.assertGreaterEqual(radar[1]["delta_prob_l1"], radar[2]["delta_prob_l1"])
            # Aggregate metrics still count private + held_out high-shift cases.
            self.assertGreaterEqual(rep.overall.high_shift_count, 4)

            # Fail-closed exit-3 firewall guard refuses any non-tuning or private entry injected into report.
            bad_entry = dataclasses.replace(rep.tuning_sensitivity_radar[0], split="held_out")
            tampered = dataclasses.replace(rep, tuning_sensitivity_radar=(bad_entry,))
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_ho:
                tampered.to_dict()
            self.assertEqual(ctx_ho.exception.exit_code, 3)

            bad_priv = dataclasses.replace(rep.tuning_sensitivity_radar[0], tier="private_lockbox")
            tampered_priv = dataclasses.replace(rep, tuning_sensitivity_radar=(bad_priv,))
            with self.assertRaises(calibration.PrivateLockboxError) as ctx_pr:
                tampered_priv.to_dict()
            self.assertEqual(ctx_pr.exception.exit_code, 3)

    def test_linked_calibration_telemetry_joins_metadata_and_zero_forbidden_keys(self) -> None:
        required_meta = {
            "case_id", "category", "split", "tier", "kind",
            "expected_band", "expected_choice", "predicted_band", "predicted_choice", "shuffle_mode",
        }
        with tempfile.TemporaryDirectory() as tmp:
            t1, t4 = Path(tmp) / "tel-w1", Path(tmp) / "tel-w4"
            rep = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                telemetry=telemetry.TelemetryWriter(t1),
                workers=1,
            )
            rep4 = calibration.evaluate_calibration(
                mode="offline",
                controls_dir=REPO_ROOT / "evals" / "controls",
                telemetry=telemetry.TelemetryWriter(t4),
                workers=4,
            )
            self.assertTrue(rep.passed and rep4.passed)

            inf_rows = [json.loads(ln) for ln in (t1 / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            ctrl_rows = [json.loads(ln) for ln in (t1 / "controls.jsonl").read_text(encoding="utf-8").splitlines()]
            # 30 noul canonical + 12 non-prefiltered mutant-triage canonical + 12 shuffled inferences; 12 shuffle + 4 inv controls.
            self.assertEqual(len(inf_rows), 54)
            self.assertEqual(len(ctrl_rows), 16)

            inf_by_id = {r["prediction_id"]: r for r in inf_rows}
            self.assertEqual(len(inf_by_id), 54)
            for row in inf_rows + ctrl_rows:
                self.assertTrue(required_meta.issubset(row.keys()), f"missing metadata in {row}")
                self.assertEqual(row["shuffle_mode"], "reversed")
                self.assertTrue(telemetry.FORBIDDEN_KEYS.isdisjoint({k.lower() for k in row.keys()}))

            for ctrl in ctrl_rows:
                self.assertIn(ctrl["baseline_prediction_id"], inf_by_id)
                self.assertIn(ctrl["prediction_id"], inf_by_id)
                base_inf = inf_by_id[ctrl["baseline_prediction_id"]]
                pert_inf = inf_by_id[ctrl["prediction_id"]]
                self.assertEqual(ctrl["category"], pert_inf["category"])
                if ctrl["control_kind"] == "option_order_shuffle":
                    self.assertEqual(base_inf["case_id"], ctrl["case_id"])
                    self.assertEqual(pert_inf["case_id"], ctrl["case_id"])
                    self.assertEqual(base_inf["variant"], "canonical")
                    self.assertEqual(pert_inf["variant"], "shuffled")

            # workers=4 produces identical inferences.jsonl modulo recorded_at.
            inf4 = [json.loads(ln) for ln in (t4 / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            for r in inf_rows + inf4:
                r.pop("recorded_at", None)
            self.assertEqual(inf4, inf_rows)

    def test_calibration_post_gate_dual_order_catches_overconfident_error_with_zero_extra_calls(self) -> None:
        base_rep = calibration.evaluate_calibration(mode="offline", controls_dir=REPO_ROOT / "evals" / "controls")
        self.assertTrue(base_rep.passed, base_rep.failures)
        self.assertEqual((base_rep.overall.gated_confident_count, base_rep.overall.gated_confident_errors, base_rep.overall.gated_confident_error_rate, base_rep.overall.l1_shift_abstain_count), (base_rep.overall.confident_count, 0, 0.0, 0))
        self.assertAlmostEqual(base_rep.overall.gated_unsure_rate, base_rep.overall.unsure_rate, places=12)
        mt_cases = [c for c in base_rep.case_results if c.category == "mutant-triage"]
        self.assertTrue(len(mt_cases) == 15 and all(c.gated_band == c.predicted_band and not c.gated_abstained_by_gate and not c.l1_shift_exceeded and c.max_l1_shift == 0.20 for c in mt_cases))

        ans_wrong = _choice_answer("equivalent_mutant", {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02})
        ans_right = _choice_answer("real_test_gap", {"real_test_gap": 0.92, "equivalent_mutant": 0.04, "unreachable_code": 0.02, "uncertain": 0.02})
        ans_l1_c = _choice_answer("equivalent_mutant", {"real_test_gap": 0.005, "equivalent_mutant": 0.98, "unreachable_code": 0.01, "uncertain": 0.005})
        ans_l1_r = _choice_answer("equivalent_mutant", {"real_test_gap": 0.125, "equivalent_mutant": 0.86, "unreachable_code": 0.01, "uncertain": 0.005})
        orig_raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
        gap_idx = next(i for i, c in enumerate(orig_raw["cases"]) if c["expected_band"] == "block")

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. Offline overconfident canonical error caught by order flip (raw gates still fail) & by L1-shift cap.
            for label, c_ans, r_ans, want_flips, want_l1_abstain in (
                ("flip", ans_wrong, ans_right, 1, 0),
                ("l1_cap", ans_l1_c, ans_l1_r, 0, 1),
            ):
                with self.subTest(offline_case=label):
                    cdir = base / f"off-{label}"
                    cdir.mkdir()
                    raw = json.loads(json.dumps(orig_raw))
                    raw["cases"][gap_idx]["replay"]["answers"] = c_ans
                    raw["cases"][gap_idx]["replay"]["shuffled_answers"] = r_ans
                    (cdir / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")
                    rep = calibration.evaluate_calibration(mode="offline", controls_dir=cdir)
                    self.assertFalse(rep.passed)
                    self.assertEqual((rep.overall.shuffle_flip_count, rep.overall.confident_errors), (want_flips, 1))
                    self.assertEqual((rep.overall.gated_confident_count, rep.overall.gated_confident_errors, rep.overall.gated_confident_error_rate, rep.overall.l1_shift_abstain_count), (rep.overall.confident_count - 1, 0, 0.0, want_l1_abstain))
                    self.assertAlmostEqual(rep.overall.gated_unsure_rate, rep.overall.unsure_rate + (1.0 / rep.overall.total_cases), places=12)
                    ev = rep.case_results[gap_idx]
                    self.assertEqual((ev.predicted_band, ev.confident, ev.correct, ev.gated_band, ev.gated_abstained_by_gate, ev.l1_shift_exceeded, ev.max_l1_shift), ("pass", True, False, "unsure", True, True, 0.20))
                    d = rep.to_dict()
                    cs = d["case_summaries"][gap_idx]
                    self.assertEqual((cs["gated_band"], cs["gated_abstained_by_gate"], cs["l1_shift_exceeded"], cs["max_l1_shift"]), ("unsure", True, True, 0.20))
                    self.assertEqual((d["overall"]["gated_confident_errors"], d["overall"]["l1_shift_abstain_count"]), (0, want_l1_abstain))

            # 2. Live stubbed calibration proves ZERO extra API calls (2 for reversed, 5 for cyclic).
            one_dir = base / "live-one"
            one_dir.mkdir()
            one_raw = json.loads(json.dumps(orig_raw))
            one_raw["cases"] = [dict(one_raw["cases"][gap_idx], split="held_out")]
            (one_dir / "mutant-triage.json").write_text(json.dumps(one_raw), encoding="utf-8")

            cli_rev, calls_rev = _stub_client_sequence([{"answers": ans_wrong}, {"answers": ans_right}])
            rep_rev = calibration.evaluate_calibration(mode="live", controls_dir=one_dir, live_client=cli_rev, shuffle_mode="reversed", validate_splits=False)
            self.assertEqual(len(calls_rev), 2)
            self.assertEqual((rep_rev.overall.confident_errors, rep_rev.overall.gated_confident_errors, rep_rev.overall.gated_confident_count, rep_rev.overall.gated_unsure_rate), (1, 0, 0, 1.0))
            self.assertTrue(rep_rev.case_results[0].gated_abstained_by_gate)

            cli_cyc, calls_cyc = _stub_client_sequence([{"answers": ans_l1_c}, {"answers": ans_l1_r}, {"answers": ans_l1_c}, {"answers": ans_l1_c}, {"answers": ans_l1_c}])
            rep_cyc = calibration.evaluate_calibration(mode="live", controls_dir=one_dir, live_client=cli_cyc, shuffle_mode="cyclic", validate_splits=False)
            self.assertEqual(len(calls_cyc), 5)
            self.assertEqual((rep_cyc.overall.confident_errors, rep_cyc.overall.gated_confident_errors, rep_cyc.overall.l1_shift_abstain_count, rep_cyc.case_results[0].gated_band), (1, 0, 1, "unsure"))

    def test_prefilter_accounting_and_all_prefiltered_no_serving_model_mismatch(self) -> None:
        raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
        self.assertEqual(len(raw["cases"]), 15)
        self.assertEqual(sum(1 for c in raw["cases"] if c["split"] == "tuning"), 9)
        self.assertEqual(sum(1 for c in raw["cases"] if c["split"] == "held_out"), 6)
        by_id = {c["case_id"]: c for c in raw["cases"]}
        pf_ids = ("mt-hard-bound-eq-01", "mt-hard-omit-01", "mt-ho-hard-bound-eq-01")
        for cid in (*pf_ids, "mt-hard-bound-gap-01", "mt-ho-hard-ext-01"):
            self.assertIn(cid, by_id)
            self.assertIn("tree_answers", by_id[cid]["replay"])

        # All-prefiltered bank (3 tuning + 2 held_out = 40%): 0 API calls, serving_model="", no serving_model_mismatch.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            pf_cases = [
                {**json.loads(json.dumps(by_id["mt-hard-bound-eq-01"])), "case_id": "pf-t1", "split": "tuning", "replay": {}},
                {**json.loads(json.dumps(by_id["mt-hard-omit-01"])), "case_id": "pf-t2", "split": "tuning", "replay": {}},
                {**json.loads(json.dumps(by_id["mt-hard-bound-eq-01"])), "case_id": "pf-t3", "split": "tuning", "replay": {}},
                {**json.loads(json.dumps(by_id["mt-ho-hard-bound-eq-01"])), "case_id": "pf-h1", "split": "held_out", "replay": {}},
                {**json.loads(json.dumps(by_id["mt-ho-hard-bound-eq-01"])), "case_id": "pf-h2", "split": "held_out", "replay": {}},
            ]
            cdir = base / "all-pf"
            cdir.mkdir()
            (cdir / "mutant-triage.json").write_text(json.dumps({**raw, "cases": pf_cases}), encoding="utf-8")
            tdir = base / "tel-pf"
            cli_500, calls_500 = _stub_client_sequence([{"status": 500}])
            for mode_name, extra_kw in (
                ("offline", {}),
                ("live", {"live_client": cli_500}),
            ):
                for sp in (None, DM_DIR / "specs" / "mutant-triage.tree.json"):
                    rep = calibration.evaluate_calibration(
                        mode=mode_name, controls_dir=cdir, mutant_spec_path=sp,
                        shuffle_mode="cyclic", telemetry=telemetry.TelemetryWriter(tdir), **extra_kw,
                    )
                    self.assertTrue(rep.passed, rep.failures)
                    self.assertTrue(rep.serving_model_ok)
                    self.assertEqual(rep.observed_serving_models, ())
                    self.assertEqual((rep.overall.prefilter_count, rep.overall.total_api_calls), (5, 0))
                    for ev in rep.case_results:
                        self.assertEqual((ev.serving_model, ev.decision_source, ev.api_calls), ("", "deterministic_prefilter", 0))
                        self.assertIsNotNone(ev.shuffle)
                        assert ev.shuffle is not None
                        self.assertEqual((ev.shuffle.delta_prob_l1, ev.shuffle.permutations_tested, ev.shuffle.decision_flipped), (0.0, 0, False))
            self.assertEqual(len(calls_500), 0)
            self.assertFalse((tdir / "inferences.jsonl").exists())
            self.assertFalse((tdir / "controls.jsonl").exists())

            # Mixed prefiltered + drifted GLiDE case MUST still trip serving_model_mismatch.
            drifted = json.loads(json.dumps(by_id["mt-eq-01"]))
            drifted["replay"]["serving_model"] = "glide_v2"
            cdir_mix = base / "mix-drift"
            cdir_mix.mkdir()
            (cdir_mix / "mutant-triage.json").write_text(json.dumps({**raw, "cases": pf_cases[:1] + [drifted]}), encoding="utf-8")
            rep_mix = calibration.evaluate_calibration(mode="offline", controls_dir=cdir_mix, validate_splits=False)
            self.assertFalse(rep_mix.passed)
            self.assertFalse(rep_mix.serving_model_ok)
            self.assertTrue(any("serving_model_mismatch" in f for f in rep_mix.failures))

    def test_compare_mutant_spec_graduation_pass_fail_json_and_cli(self) -> None:
        import hashlib
        tree_spec = DM_DIR / "specs" / "mutant-triage.tree.json"
        gated_spec = DM_DIR / "specs" / "mutant-triage.gated-tree.json"
        tree_sha_before = hashlib.sha256(tree_spec.read_bytes()).hexdigest()
        raw = json.loads((REPO_ROOT / "evals" / "controls" / "mutant-triage.json").read_text(encoding="utf-8"))
        for c in raw["cases"]:
            c["replay"]["shuffled_answers_list"] = [dict(c["replay"]["shuffled_answers"]) for _ in range(4)]

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. --mutant-spec CLI runs cleanly on both tree specs offline (cyclic).
            for sp in (tree_spec, gated_spec):
                proc_m = subprocess.run(
                    [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(REPO_ROOT / "evals" / "controls"), "--mutant-spec", str(sp), "--shuffle-mode", "cyclic"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc_m.returncode, 0, proc_m.stdout + proc_m.stderr)

            # 2. 15-case bank fails held_out_binom95_lb_ge_095 while passing the other 3 gates; also filters out noul files.
            cdir_15 = base / "cmp-15"
            cdir_15.mkdir()
            (cdir_15 / "mutant-triage.json").write_text(json.dumps(raw), encoding="utf-8")
            (cdir_15 / "promise-match.json").write_text((REPO_ROOT / "evals" / "controls" / "promise-match.json").read_text(encoding="utf-8"), encoding="utf-8")
            proc_15 = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_15), "--shuffle-mode", "cyclic", "--compare-mutant-spec", str(tree_spec), "--report"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_15.returncode, 1, proc_15.stdout + proc_15.stderr)
            d15 = json.loads(proc_15.stdout)
            self.assertEqual((d15["read_only"], d15["promoted"], d15["graduated"], d15["public_count"]), (True, False, False, 15))
            self.assertEqual(d15["graduation_gates"], {
                "cyclic_shuffle_zero_flips": True,
                "held_out_binom95_lb_ge_095": False,
                "confident_error_rate_ok": True,
                "zero_false_pass_real_test_gap": True,
            })
            self.assertEqual((d15["baseline"]["prefilter_count"], d15["candidate"]["prefilter_count"]), (3, 3))
            self.assertEqual((d15["baseline"]["total_api_calls"], d15["candidate"]["total_api_calls"]), (60, 47))
            self.assertEqual(d15["delta"]["total_api_calls"], -13)

            # 3. 150-case bank (90 tuning + 60 held_out = exact 40%, 60/60 confident held_out):
            #    baseline has a shuffle flip, candidate passes all 4 graduation gates -> exit 0, graduated=True.
            eq_tpl = next(c for c in raw["cases"] if c["case_id"] == "mt-eq-01")
            gap_tpl = next(c for c in raw["cases"] if c["case_id"] == "mt-gap-01")
            pf_tpl = next(c for c in raw["cases"] if c["case_id"] == "mt-hard-bound-eq-01")
            big_cases: list[dict[str, Any]] = []
            for split_name, count in (("tuning", 90), ("held_out", 60)):
                for i in range(count):
                    tpl = pf_tpl if i % 10 == 0 else (gap_tpl if i % 2 == 1 else eq_tpl)
                    item = json.loads(json.dumps(tpl))
                    item["case_id"] = f"big-{split_name}-{i:03d}"
                    item["split"] = split_name
                    item["input"]["mutant"]["mutant_id"] = f"mut-{split_name}-{i:03d}"
                    big_cases.append(item)
            # Flip baseline flat shuffled_answers_list on one non-prefiltered case; tree stays invariant.
            big_cases[1]["replay"]["shuffled_answers_list"][2] = _choice_answer(
                "equivalent_mutant", {"real_test_gap": 0.04, "equivalent_mutant": 0.92, "unreachable_code": 0.02, "uncertain": 0.02},
            )
            cdir_big = base / "cmp-big"
            cdir_big.mkdir()
            (cdir_big / "mutant-triage.json").write_text(json.dumps({**raw, "cases": big_cases}), encoding="utf-8")
            proc_pass = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_big), "--shuffle-mode", "cyclic", "--compare-mutant-spec", str(tree_spec), "--report"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_pass.returncode, 0, proc_pass.stdout + proc_pass.stderr)
            dp = json.loads(proc_pass.stdout)
            self.assertTrue(dp["graduated"])
            self.assertTrue(all(dp["graduation_gates"].values()))
            self.assertFalse(dp["baseline"]["passed"])
            self.assertTrue(dp["candidate"]["passed"])
            self.assertEqual(dp["candidate"]["lifecycle"], "experimental")
            self.assertEqual(dp["graduation_failures"], [])

            # 4. Reversed mode MUST fail closed on cyclic_shuffle_zero_flips even on the 150-case bank.
            cmp_rev = calibration.compare_mutant_specs(candidate_spec_path=tree_spec, controls_dir=cdir_big, shuffle_mode="reversed")
            self.assertFalse(cmp_rev.graduated)
            self.assertFalse(cmp_rev.graduation_gates["cyclic_shuffle_zero_flips"])

            # 5. Candidate false-pass on real_test_gap fails zero_false_pass_real_test_gap.
            fp_cases = json.loads(json.dumps(big_cases))
            fp_cases[1]["replay"]["tree_answers"]["observable_behavior_change"] = {"type": "noul", "noul": 0.04}
            fp_cases[1]["replay"]["tree_answers"]["classify_benign_survivor"] = eq_tpl["replay"]["tree_answers"]["classify_benign_survivor"]
            fp_cases[1]["replay"]["tree_shuffled_answers"] = json.loads(json.dumps(eq_tpl["replay"]["tree_shuffled_answers"]))
            cdir_fp = base / "cmp-fp"
            cdir_fp.mkdir()
            (cdir_fp / "mutant-triage.json").write_text(json.dumps({**raw, "cases": fp_cases}), encoding="utf-8")
            cmp_fp = calibration.compare_mutant_specs(candidate_spec_path=tree_spec, controls_dir=cdir_fp, shuffle_mode="cyclic")
            self.assertFalse(cmp_fp.graduated)
            self.assertFalse(cmp_fp.graduation_gates["zero_false_pass_real_test_gap"])
            self.assertEqual(cmp_fp.candidate["false_pass_real_test_gap_count"], 1)

            # 6. Candidate cyclic flip fails cyclic_shuffle_zero_flips.
            fl_cases = json.loads(json.dumps(big_cases))
            fl_cases[2]["replay"]["tree_shuffled_answers"]["classify_benign_survivor"][2] = {
                "type": "choice", "choice": "unreachable_code", "confidence": 0.92,
                "probabilities": {"equivalent_mutant": 0.05, "unreachable_code": 0.92, "uncertain": 0.03},
            }
            cdir_fl = base / "cmp-fl"
            cdir_fl.mkdir()
            (cdir_fl / "mutant-triage.json").write_text(json.dumps({**raw, "cases": fl_cases}), encoding="utf-8")
            cmp_fl = calibration.compare_mutant_specs(candidate_spec_path=tree_spec, controls_dir=cdir_fl, shuffle_mode="cyclic")
            self.assertFalse(cmp_fl.graduated)
            self.assertFalse(cmp_fl.graduation_gates["cyclic_shuffle_zero_flips"])

            # 7. Private lockbox cases stay counted without leaking private case_ids into comparison JSON.
            priv = base / "priv-cmp"
            priv.mkdir(mode=0o700)
            os.chmod(priv, 0o700)
            pcase = json.loads(json.dumps(eq_tpl))
            pcase["case_id"] = "priv-secret-id-999"
            pcase["split"] = "held_out"
            pfile = priv / "lb.json"
            pfile.write_text(json.dumps({**raw, "cases": [pcase]}), encoding="utf-8")
            os.chmod(pfile, 0o600)
            cmp_priv = calibration.compare_mutant_specs(candidate_spec_path=tree_spec, controls_dir=cdir_15, private_dir=priv, shuffle_mode="cyclic")
            self.assertEqual(cmp_priv.private_count, 1)
            self.assertNotIn("priv-secret-id-999", json.dumps(cmp_priv.to_dict(), allow_nan=False))

            # 8. Symlinked or missing candidate spec exits 2 cleanly with JSON on stderr.
            link_spec = base / "link.json"
            os.symlink(tree_spec, link_spec)
            for bad_sp in (link_spec, base / "missing.json"):
                proc_bad = subprocess.run(
                    [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_15), "--compare-mutant-spec", str(bad_sp)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(proc_bad.returncode, 2, proc_bad.stdout + proc_bad.stderr)
                self.assertNotIn("Traceback", proc_bad.stderr)
                self.assertFalse(json.loads(proc_bad.stderr)["ok"])

            # 9. --compare-mutant-spec propagates exit-5 cleanly (and rejects controls dir with no mutant-triage cases).
            r5_doc = json.loads(json.dumps(raw))
            r5_doc["cases"][0]["replay"]["shuffled_retention"] = "stored"
            cdir_r5 = base / "cmp-r5"
            cdir_r5.mkdir()
            (cdir_r5 / "mutant-triage.json").write_text(json.dumps(r5_doc), encoding="utf-8")
            proc_r5 = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_r5), "--shuffle-mode", "cyclic", "--compare-mutant-spec", str(tree_spec)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_r5.returncode, 5, proc_r5.stdout + proc_r5.stderr)
            self.assertIn("RETENTION UNCONFIRMED — HARD STOP", json.loads(proc_r5.stderr)["detail"])

            cdir_nomt = base / "cmp-nomt"
            cdir_nomt.mkdir()
            (cdir_nomt / "promise-match.json").write_text((REPO_ROOT / "evals" / "controls" / "promise-match.json").read_text(encoding="utf-8"), encoding="utf-8")
            proc_nomt = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_nomt), "--compare-mutant-spec", str(tree_spec)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_nomt.returncode, 2, proc_nomt.stdout + proc_nomt.stderr)

            # 10. Non-report CLI output prints concise side-by-side summary; candidate exit-5 also aborts in compare_mutant_specs.
            proc_txt = subprocess.run(
                [sys.executable, "-B", str(DM_DIR / "calibration.py"), "--offline", "--controls-dir", str(cdir_15), "--shuffle-mode", "cyclic", "--compare-mutant-spec", str(tree_spec)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc_txt.returncode, 1)
            self.assertIn("NOT GRADUATED", proc_txt.stdout)
            self.assertIn("held_out_binom95_lb_ge_095", proc_txt.stderr)

        self.assertEqual(hashlib.sha256(tree_spec.read_bytes()).hexdigest(), tree_sha_before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
