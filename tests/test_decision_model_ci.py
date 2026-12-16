#!/usr/bin/env python3
"""Offline tests for privileged decision-model CI Check-Run runner (#82)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
SLICE_GATE_DIR = REPO_ROOT / "actions" / "slice-gate"
for _p in (str(DM_DIR), str(SLICE_GATE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import client as client_mod  # noqa: E402
import run_ci  # noqa: E402
from public_log import ALWAYS_FORBIDDEN_MARKERS  # noqa: E402

TREE_SHA = "a" * 40
HEAD_SHA = "b" * 40
REPO_NAME = "Kim-Thurdekoos-Technologies/bouncer"
FAKE_FASTINO_KEY = "fast_sk_" + "offline_test_key_0001"
FAKE_GH_TOKEN = "ghp_" + "OfflineTestToken123456"

SAMPLE_CONTRACT = """# Retry backoff

## Outcome
Adds bounded retry backoff in client helper.

## Done when
- Retry helper backs off exponentially on 503 responses.
  `core::retries_on_503`
- Retry count never exceeds configured limit.
  `core::caps_retry_count`

## Not in this slice
- Unrelated CLI commands.
"""

SAMPLE_CRITERIA = (
    "Retry helper backs off exponentially on 503 responses.",
    "Retry count never exceeds configured limit.",
)

SAMPLE_EVIDENCE = {
    "schema_version": 1,
    "run_id": "82001",
    "candidate_tree": TREE_SHA,
    "attempt_count": 1,
    "overall_status": "PASS",
    "checks_passed": True,
    "slice_verdict_passed": True,
    "items": [
        {"item": 1, "status": "PASS", "test_names": ["core::retries_on_503"], "attempt_count": 1},
        {"item": 2, "status": "PASS", "test_names": ["core::caps_retry_count"], "attempt_count": 1},
    ],
}

SAMPLE_DIFF = {
    "crates/core/src/retry.rs": (
        "diff --git a/crates/core/src/retry.rs b/crates/core/src/retry.rs\n"
        "--- a/crates/core/src/retry.rs\n"
        "+++ b/crates/core/src/retry.rs\n"
        "@@ -1,3 +1,6 @@\n"
        "+pub fn backoff_ms(attempt: u32) -> u64 { 100 << attempt.min(2) }\n"
    )
}

SAMPLE_MUTANT = {
    "mutant_id": "m-001",
    "file_path": "crates/core/src/retry.rs",
    "mutant_diff": "- 100 << attempt.min(2)\n+ 100 << attempt.min(3)",
    "enclosing_function": "pub fn backoff_ms(attempt: u32) -> u64 { 100 << attempt.min(2) }",
    "relevant_tests": ["#[test] fn retries_on_503() { assert_eq!(backoff_ms(0), 100); }"],
}


def _make_noul_answers(
    *,
    promise_p: float = 0.96,
    scope_p: float = 0.95,
    pr_desc_p: float = 0.94,
    sufficiency_overrides: Mapping[str, float] | None = None,
    questions: Mapping[str, Any],
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    suff_map = sufficiency_overrides or {}
    for qid in questions:
        if qid.endswith("__evidence_sufficient"):
            if qid.startswith("promise_match__"):
                p = suff_map.get("promise-match", 0.96)
            elif qid.startswith("scope_discipline__"):
                p = suff_map.get("scope-discipline", 0.96)
            else:
                p = suff_map.get("pr-description-match", 0.96)
        elif qid.startswith("promise_match__"):
            p = promise_p
        elif qid.startswith("scope_discipline__"):
            p = scope_p
        else:
            p = pr_desc_p
        out[qid] = {"type": "noul", "noul": p, "confidence": abs(2.0 * p - 1.0)}
    return out


def _make_choice_answers(questions: Mapping[str, Any], choice: str = "equivalent_mutant", top_p: float = 0.94) -> dict[str, Any]:
    opts = ("real_test_gap", "equivalent_mutant", "unreachable_code", "uncertain")
    rem = (1.0 - top_p) / 3.0
    probs = {k: (top_p if k == choice else rem) for k in opts}
    return {qid: {"type": "choice", "choice": choice, "probabilities": probs} for qid in questions}


def _make_glide_transport(
    *,
    status: int = 200,
    retention: str | None = "not-stored",
    serving_model: str = "glide_ro27",
    promise_p: float = 0.96,
    scope_p: float = 0.95,
    pr_desc_p: float = 0.94,
    sufficiency_overrides: Mapping[str, float] | None = None,
    mutant_choice: str = "equivalent_mutant",
    mutant_prob: float = 0.94,
    calls: list[dict[str, Any]] | None = None,
    request_id_by_prefix: Mapping[str, str] | None = None,
) -> client_mod.TransportFn:
    lock = threading.Lock()

    def _transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
        req_obj = json.loads(body.decode("utf-8"))
        if calls is not None:
            with lock:
                calls.append({"url": url, "questions": list(req_obj["questions"].keys())})
        if status != 200:
            return client_mod.TransportResponse(status=status, headers=(("x-request-id", "req-err"),), body=b'{"error":"boom"}')
        qs = req_obj["questions"]
        is_choice = any(v.get("type") == "choice" for v in qs.values())
        answers = _make_choice_answers(qs, mutant_choice, mutant_prob) if is_choice else _make_noul_answers(
            promise_p=promise_p, scope_p=scope_p, pr_desc_p=pr_desc_p,
            sufficiency_overrides=sufficiency_overrides, questions=qs,
        )
        req_id = "req-ok-123"
        if request_id_by_prefix is not None:
            for qid in qs:
                for pfx, mapped_id in request_id_by_prefix.items():
                    if qid.startswith(pfx):
                        req_id = mapped_id
                        break
        resp_hdrs: list[tuple[str, str]] = [("x-request-id", req_id)]
        if retention is not None:
            resp_hdrs.append(("X-Fastino-Data-Retention", retention))
        resp_body = json.dumps(
            {
                "answers": answers,
                "model": serving_model,
                "request_id": req_id,
                "usage": {"input_tokens": 120, "output_tokens": 0},
            }
        ).encode("utf-8")
        return client_mod.TransportResponse(status=200, headers=tuple(resp_hdrs), body=resp_body)

    return _transport


class DecisionModelCITests(unittest.TestCase):
    def _client(self, transport: client_mod.TransportFn, api_key: str | None = FAKE_FASTINO_KEY) -> client_mod.FastinoClient:
        env = {"FASTINO_API_KEY": api_key} if api_key is not None else {}
        return client_mod.FastinoClient(env=env, transport=transport, sleep_fn=lambda _: None)

    def test_all_four_ruleset_b_checks_pass_and_emit_telemetry(self) -> None:
        calls: list[dict[str, Any]] = []
        client = self._client(
            _make_glide_transport(
                retention="zero",
                calls=calls,
                request_id_by_prefix={
                    "promise_match__": "req-pm-01",
                    "scope_discipline__": "req-sd-02",
                    "pr_description_match__": "req-pdm-03",
                },
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            tel_dir = Path(tmp) / "tel"
            report = run_ci.run_ci_checks(
                glide_client=client,
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(),
                pr_title="Add retry backoff",
                pr_body="Implements exponential retry backoff for 503 responses.",
                output_dir=out_dir,
                telemetry_dir=tel_dir,
                repository=REPO_NAME,
                head_sha=HEAD_SHA,
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(len(calls), 3)  # 3 concurrent per-check calls; 0-mutant short-circuit avoided a 4th API call
            names = [cr["name"] for cr in report["check_runs"]]
            self.assertEqual(names, list(run_ci.RULESET_B_CHECK_NAMES) + [run_ci.SHADOW_CHECK_NAME])
            for cr in report["check_runs"][:4]:
                self.assertEqual(cr["conclusion"], "success")
                self.assertEqual(cr["status"], "completed")
                self.assertEqual(cr["head_sha"], HEAD_SHA)
            self.assertEqual(report["check_runs"][4]["conclusion"], "neutral")
            self.assertIn("retention_header: zero", report["check_runs"][0]["output"]["summary"])
            self.assertIn("serving_model: glide_ro27", report["check_runs"][0]["output"]["summary"])
            self.assertIn("request_id: req-pm-01", report["check_runs"][0]["output"]["summary"])
            self.assertIn("request_id: req-sd-02", report["check_runs"][1]["output"]["summary"])
            self.assertIn("request_id: req-pdm-03", report["check_runs"][2]["output"]["summary"])
            self.assertIn("serving_model: short-circuit", report["check_runs"][3]["output"]["summary"])

            # Verify output artifact and NDJSON telemetry files.
            saved = json.loads((out_dir / "check-runs.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["ruleset_b_passed"])
            self.assertEqual(len(saved["check_runs"]), 5)
            runs_lines = (tel_dir / "runs.jsonl").read_text(encoding="utf-8").strip().splitlines()
            inf_lines = (tel_dir / "inferences.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(runs_lines), 2)
            self.assertGreaterEqual(len(inf_lines), 3)

    def test_block_and_unsure_map_fail_closed_while_emitting_all_checks(self) -> None:
        client = self._client(_make_glide_transport(promise_p=0.95, scope_p=0.05, pr_desc_p=0.50))
        report = run_ci.run_ci_checks(
            glide_client=client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(SAMPLE_MUTANT,),
            head_sha=HEAD_SHA,
        )
        self.assertFalse(report["ruleset_b_passed"])
        self.assertEqual(report["exit_code"], 1)
        by_name = {cr["name"]: cr for cr in report["check_runs"]}
        self.assertEqual(by_name["decision-model / promise-match"]["conclusion"], "success")
        self.assertEqual(by_name["decision-model / scope-discipline"]["conclusion"], "failure")
        self.assertIn("confidence_band: block", by_name["decision-model / scope-discipline"]["output"]["summary"])
        self.assertEqual(by_name["decision-model / pr-description-match"]["conclusion"], "failure")
        self.assertIn("confidence_band: unsure", by_name["decision-model / pr-description-match"]["output"]["summary"])
        self.assertEqual(by_name["decision-model / mutant-triage"]["conclusion"], "success")
        self.assertEqual(by_name["decision-model / shadow"]["conclusion"], "neutral")

        # Insufficient evidence escalates confident pass/block to fail-closed unsure Check Run.
        client_unsure = self._client(
            _make_glide_transport(
                promise_p=0.98, scope_p=0.02, pr_desc_p=0.95,
                sufficiency_overrides={"promise-match": 0.08, "scope-discipline": 0.09},
            )
        )
        rep_unsure = run_ci.run_ci_checks(
            glide_client=client_unsure,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(),
            head_sha=HEAD_SHA,
        )
        self.assertFalse(rep_unsure["ruleset_b_passed"])
        by_u = {cr["name"]: cr for cr in rep_unsure["check_runs"]}
        for check_name in ("decision-model / promise-match", "decision-model / scope-discipline"):
            self.assertEqual(by_u[check_name]["conclusion"], "failure")
            self.assertIn("confidence_band: unsure", by_u[check_name]["output"]["summary"])
        self.assertEqual(by_u["decision-model / pr-description-match"]["conclusion"], "success")

    def test_missing_and_invalid_fastino_api_key_fail_closed(self) -> None:
        for bad_key, expected_err in ((None, "missing_api_key"), ("sk-wrong-provider-key-1234", "not_a_fastino_key")):
            calls: list[dict[str, Any]] = []
            client = self._client(_make_glide_transport(calls=calls), api_key=bad_key)
            report = run_ci.run_ci_checks(
                glide_client=client,
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(SAMPLE_MUTANT,),
                head_sha=HEAD_SHA,
            )
            self.assertFalse(report["ruleset_b_passed"])
            self.assertEqual(report["exit_code"], 3)
            self.assertEqual(calls, [])
            for cr in report["check_runs"][:4]:
                self.assertEqual(cr["conclusion"], "failure")
                self.assertIn(f"error_code: {expected_err}", cr["output"]["summary"])
            serialized = json.dumps(report["check_runs"])
            self.assertNotIn("sk-wrong-provider-key-1234", serialized)
            self.assertNotIn("FASTINO_API_KEY", serialized)

    def test_serving_model_drift_and_api_outage_fail_closed(self) -> None:
        drift_client = self._client(_make_glide_transport(serving_model="glide_v99"))
        drift_rep = run_ci.run_ci_checks(
            glide_client=drift_client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(SAMPLE_MUTANT,),
            head_sha=HEAD_SHA,
        )
        self.assertFalse(drift_rep["ruleset_b_passed"])
        self.assertEqual(drift_rep["exit_code"], 4)
        for cr in drift_rep["check_runs"][:4]:
            self.assertEqual(cr["conclusion"], "failure")
            self.assertIn("error_code: model_drift", cr["output"]["summary"])
            self.assertIn("serving_model: glide_v99", cr["output"]["summary"])

        outage_client = self._client(_make_glide_transport(status=500))
        outage_rep = run_ci.run_ci_checks(
            glide_client=outage_client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(SAMPLE_MUTANT,),
            head_sha=HEAD_SHA,
        )
        self.assertFalse(outage_rep["ruleset_b_passed"])
        self.assertEqual(outage_rep["exit_code"], 4)
        for cr in outage_rep["check_runs"][:4]:
            self.assertEqual(cr["conclusion"], "failure")
            self.assertIn("error_code: api_error", cr["output"]["summary"])

    def test_privacy_block_exit_3_fails_closed_without_sending(self) -> None:
        calls: list[dict[str, Any]] = []
        client = self._client(_make_glide_transport(calls=calls))
        poisoned_diff = {
            "crates/core/src/retry.rs": f"+const SECRET: &str = \"{FAKE_FASTINO_KEY}\";\n"
        }
        report = run_ci.run_ci_checks(
            glide_client=client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=poisoned_diff,
            surviving_mutants=(),
            head_sha=HEAD_SHA,
        )
        self.assertFalse(report["ruleset_b_passed"])
        self.assertEqual(report["exit_code"], 3)
        self.assertEqual(calls, [])
        for cr in report["check_runs"][:3]:
            self.assertEqual(cr["conclusion"], "failure")
            self.assertIn("error_code: looks_like_secret", cr["output"]["summary"])
        self.assertNotIn(FAKE_FASTINO_KEY, json.dumps(report["check_runs"]))

    def test_retention_unconfirmed_exit_5_hard_stops_immediately(self) -> None:
        for bad_retention in (None, "stored"):
            calls: list[dict[str, Any]] = []
            client = self._client(_make_glide_transport(retention=bad_retention, calls=calls))
            report = run_ci.run_ci_checks(
                glide_client=client,
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(SAMPLE_MUTANT,),
                shadow_spec_paths=(DM_DIR / "specs" / "scope-discipline.baseline.json",),
                head_sha=HEAD_SHA,
            )
            self.assertFalse(report["ruleset_b_passed"])
            self.assertTrue(report["retention_hard_stop"])
            self.assertEqual(report["exit_code"], 5)
            # Hard stop MUST prevent any further Fastino API calls (mutant-triage & shadow skipped).
            self.assertEqual(len(calls), 3)
            self.assertTrue(all("classify_surviving_mutant" not in c["questions"] for c in calls))
            self.assertTrue(all("scope_discipline__scope_disciplined" not in c["questions"] for c in calls))
            for cr in report["check_runs"][:4]:
                self.assertEqual(cr["conclusion"], "failure")
                self.assertIn("RETENTION UNCONFIRMED — HARD STOP", cr["output"]["title"])
                self.assertIn("RETENTION UNCONFIRMED — HARD STOP", cr["output"]["summary"])
            shadow_cr = report["check_runs"][4]
            self.assertEqual(shadow_cr["conclusion"], "neutral")
            self.assertIn("RETENTION UNCONFIRMED — HARD STOP", shadow_cr["output"]["summary"])

    def test_shadow_cohort_never_blocks_ruleset_b(self) -> None:
        calls: list[dict[str, Any]] = []
        client = self._client(_make_glide_transport(calls=calls))
        with tempfile.TemporaryDirectory() as tmp:
            tel_dir = Path(tmp) / "tel"
            unsupported_spec = Path(tmp) / "unsupported-score.json"
            unsupported_spec.write_text(
                json.dumps({
                    "schema_version": 1,
                    "spec_id": "shadow-score-v1",
                    "category_slot": "scope-discipline",
                    "lifecycle": "experimental",
                    "calibrated_model": "glide_ro27",
                    "phase": "post_deterministic_ci",
                    "deterministic_preconditions": ["deterministic_ci_checks_green"],
                    "why_not_deterministic": "Blast radius scoring needs semantic context.",
                    "short_circuit_when": [{"condition": "deterministic_prerequisites_failed", "verdict": "block"}],
                    "state_slice": {"include": ["policy", "diff"], "untrusted_fields": [], "max_packet_tokens": 4000},
                    "policy": {
                        "rubric": "Score blast radius of candidate changes.",
                        "positive_example": "Isolated helper edit.",
                        "negative_example": "Cross-cutting API rewrite.",
                        "thresholds": {"block_max": 0.15, "pass_min": 0.85},
                    },
                    "shape": "score",
                    "questions": [{
                        "id": "blast_radius",
                        "type": "score",
                        "instructions": "Rate the behavioral blast radius of this candidate change.",
                        "levels": ["isolated_helper", "module_internal", "public_contract"],
                    }],
                    "tree": None,
                    "aggregation": "single",
                    "lineage": {},
                    "control_refs": [],
                }),
                encoding="utf-8",
            )
            report = run_ci.run_ci_checks(
                glide_client=client,
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(),
                shadow_spec_paths=(
                    DM_DIR / "specs" / "scope-discipline.baseline.json",
                    unsupported_spec,  # unsupported score shape -> neutral, never blocks
                ),
                telemetry_dir=tel_dir,
                head_sha=HEAD_SHA,
            )
            self.assertTrue(report["ruleset_b_passed"])
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(len(calls), 4)  # 3 blocking noul calls + 1 single-category shadow call
            self.assertEqual(calls[3]["questions"], ["scope_discipline__scope_disciplined"])
            shadow_cr = report["check_runs"][4]
            self.assertEqual(shadow_cr["name"], run_ci.SHADOW_CHECK_NAME)
            self.assertEqual(shadow_cr["conclusion"], "neutral")
            self.assertIn("shadow_specs_evaluated: 1", shadow_cr["output"]["summary"])
            self.assertIn("shadow_errors: 1", shadow_cr["output"]["summary"])
            inf_rows = [json.loads(line) for line in (tel_dir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(r["execution_mode"] == "shadow" for r in inf_rows))

    def test_shadow_cohort_executes_two_level_tree_specs_and_propagates_exit_5(self) -> None:
        # 1. Both 2-level and 3-level mutant-triage tree specs execute strictly in non-blocking shadow mode,
        # while blocking decision-model / mutant-triage stays on flat mutant-triage-v1.
        seen_questions: list[list[str]] = []

        def tree_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            req = json.loads(body.decode("utf-8"))
            qs = req["questions"]
            seen_questions.append(list(qs.keys()))
            if "classify_surviving_mutant" in qs:
                answers = _make_choice_answers(qs, choice="equivalent_mutant", top_p=0.94)
            elif "context_sufficient" in qs:
                answers = {"context_sufficient": {"type": "noul", "noul": 0.95}}
            elif "observable_behavior_change" in qs:
                answers = {"observable_behavior_change": {"type": "noul", "noul": 0.04}}
            elif "classify_benign_survivor" in qs:
                answers = {
                    "classify_benign_survivor": {
                        "type": "choice",
                        "choice": "equivalent_mutant",
                        "probabilities": {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04},
                    }
                }
            else:
                answers = _make_noul_answers(questions=qs)
            payload = json.dumps({
                "model": "glide_ro27",
                "request_id": f"req-sh-{len(seen_questions)}",
                "answers": answers,
                "usage": {"input_tokens": 120, "output_tokens": 0},
            }).encode("utf-8")
            return client_mod.TransportResponse(
                status=200,
                headers=(("X-Fastino-Data-Retention", "not-stored"), ("X-Request-Id", f"req-sh-{len(seen_questions)}")),
                body=payload,
            )

        with tempfile.TemporaryDirectory() as tmp:
            tel_dir = Path(tmp) / "tel-tree"
            report = run_ci.run_ci_checks(
                glide_client=self._client(tree_transport),
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(SAMPLE_MUTANT,),
                shadow_spec_paths=(
                    DM_DIR / "specs" / "mutant-triage.tree.json",
                    DM_DIR / "specs" / "mutant-triage.gated-tree.json",
                ),
                telemetry_dir=tel_dir,
                head_sha=HEAD_SHA,
            )
            self.assertTrue(report["ruleset_b_passed"])
            self.assertEqual(report["exit_code"], 0)
            self.assertEqual(report["mutant_result"]["spec_id"], "mutant-triage-v1")
            shadow_cr = report["check_runs"][4]
            self.assertEqual(shadow_cr["name"], run_ci.SHADOW_CHECK_NAME)
            self.assertEqual(shadow_cr["conclusion"], "success")
            self.assertIn("shadow_specs_evaluated: 2", shadow_cr["output"]["summary"])
            self.assertIn("shadow_errors: 0", shadow_cr["output"]["summary"])
            # Tree questions executed: 2-level (2 calls) + 3-level gated (3 calls) = 5 shadow calls
            self.assertIn(["context_sufficient"], seen_questions)
            self.assertIn(["observable_behavior_change"], seen_questions)
            self.assertIn(["classify_benign_survivor"], seen_questions)
            inf_rows = [json.loads(ln) for ln in (tel_dir / "inferences.jsonl").read_text(encoding="utf-8").splitlines()]
            tree_inf = [r for r in inf_rows if r["spec_id"] in ("mutant-triage-tree-v1", "mutant-triage-gated-tree-v1")]
            self.assertEqual(len(tree_inf), 5)
            self.assertTrue(all(r["execution_mode"] == "shadow" for r in tree_inf))

        # 1b. Shadow tree blocking verdict (L1 observable_behavior_change=true -> block) NEVER blocks Ruleset B.
        def tree_block_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            req = json.loads(body.decode("utf-8"))
            qs = req["questions"]
            if "classify_surviving_mutant" in qs:
                answers = _make_choice_answers(qs, choice="equivalent_mutant", top_p=0.94)
            elif "observable_behavior_change" in qs:
                answers = {"observable_behavior_change": {"type": "noul", "noul": 0.95}}
            else:
                answers = _make_noul_answers(questions=qs)
            payload = json.dumps({
                "model": "glide_ro27", "request_id": "req-sh-blk", "answers": answers,
                "usage": {"input_tokens": 120, "output_tokens": 0},
            }).encode("utf-8")
            return client_mod.TransportResponse(
                status=200,
                headers=(("X-Fastino-Data-Retention", "not-stored"), ("X-Request-Id", "req-sh-blk")),
                body=payload,
            )

        report_blk = run_ci.run_ci_checks(
            glide_client=self._client(tree_block_transport),
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(SAMPLE_MUTANT,),
            shadow_spec_paths=(DM_DIR / "specs" / "mutant-triage.tree.json",),
            head_sha=HEAD_SHA,
        )
        self.assertTrue(report_blk["ruleset_b_passed"])
        self.assertEqual(report_blk["exit_code"], 0)
        self.assertEqual(report_blk["check_runs"][3]["conclusion"], "success")
        self.assertEqual(report_blk["check_runs"][4]["name"], run_ci.SHADOW_CHECK_NAME)

        # 2. Shadow tree exit-5 retention hard-stop propagates exit_code=5 and aborts remaining shadow specs.
        hs_seen: list[list[str]] = []

        def tree_hs_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            req = json.loads(body.decode("utf-8"))
            qs = req["questions"]
            hs_seen.append(list(qs.keys()))
            ret = "not-stored"
            if "classify_surviving_mutant" in qs:
                answers = _make_choice_answers(qs, choice="equivalent_mutant", top_p=0.94)
            elif "observable_behavior_change" in qs:
                answers = {"observable_behavior_change": {"type": "noul", "noul": 0.04}}
            elif "classify_benign_survivor" in qs:
                ret = "stored"
                answers = {
                    "classify_benign_survivor": {
                        "type": "choice",
                        "choice": "equivalent_mutant",
                        "probabilities": {"equivalent_mutant": 0.92, "unreachable_code": 0.04, "uncertain": 0.04},
                    }
                }
            else:
                answers = _make_noul_answers(questions=qs)
            payload = json.dumps({
                "model": "glide_ro27",
                "request_id": f"req-hs-{len(hs_seen)}",
                "answers": answers,
                "usage": {"input_tokens": 120, "output_tokens": 0},
            }).encode("utf-8")
            return client_mod.TransportResponse(
                status=200,
                headers=(("X-Fastino-Data-Retention", ret), ("X-Request-Id", f"req-hs-{len(hs_seen)}")),
                body=payload,
            )

        report_hs = run_ci.run_ci_checks(
            glide_client=self._client(tree_hs_transport),
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            surviving_mutants=(SAMPLE_MUTANT,),
            shadow_spec_paths=(
                DM_DIR / "specs" / "mutant-triage.tree.json",
                DM_DIR / "specs" / "mutant-triage.gated-tree.json",
            ),
            head_sha=HEAD_SHA,
        )
        self.assertTrue(report_hs["retention_hard_stop"])
        self.assertEqual(report_hs["exit_code"], 5)
        shadow_hs_cr = report_hs["check_runs"][4]
        self.assertEqual(shadow_hs_cr["conclusion"], "neutral")
        self.assertIn("RETENTION UNCONFIRMED — HARD STOP", shadow_hs_cr["output"]["summary"])
        # Gated tree spec MUST NOT run after tree.json hit exit-5 hard-stop.
        self.assertNotIn(["context_sufficient"], hs_seen)

    def test_public_summary_isolation_blocks_leaks(self) -> None:
        # Clean check runs must leak zero secrets, diffs, or private markers even when PR text contains them.
        client = self._client(_make_glide_transport())
        report = run_ci.run_ci_checks(
            glide_client=client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            pr_title="Normal title",
            pr_body="mentions controls.json and JUDGE_SECRET and diff --git a/x b/x",
            private_markers=("PRIVATE_CTRL_CANARY_999",),
            head_sha=HEAD_SHA,
        )
        blob = json.dumps(report["check_runs"])
        for marker in ALWAYS_FORBIDDEN_MARKERS:
            self.assertNotIn(marker, blob)
        self.assertNotIn("diff --git ", blob)
        self.assertNotIn("@@ -1,3", blob)
        self.assertNotIn("PRIVATE_CTRL_CANARY_999", blob)

        # Direct isolation assertions fail closed on every leak class.
        for bad_text in (
            f"leaked {FAKE_FASTINO_KEY}",
            f"leaked {FAKE_GH_TOKEN}",
            "leaked controls.json",
            "leaked expected_failed_assertion",
            "diff --git a/src/lib.rs b/src/lib.rs",
            "line1\n@@ -1,2 +1,2 @@\n+x",
            "leaked PRIVATE_CTRL_CANARY_999",
        ):
            bad_payload = {
                "name": "decision-model / promise-match",
                "head_sha": HEAD_SHA,
                "status": "completed",
                "conclusion": "failure",
                "output": {"title": "t", "summary": bad_text},
            }
            with self.assertRaises(run_ci.PublicIsolationError):
                run_ci.assert_check_run_public_isolated(
                    bad_payload, private_markers=("PRIVATE_CTRL_CANARY_999",)
                )

    def test_github_publish_check_runs_offline_and_fail_closed(self) -> None:
        posted: list[dict[str, Any]] = []

        def _ok_gh(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            posted.append({"url": url, "headers": dict(headers), "body": json.loads(body.decode("utf-8"))})
            return client_mod.TransportResponse(status=201, headers=(), body=b'{"id": 1}')

        # Even when scope-discipline blocks, ALL 5 Check Runs are published to GitHub!
        client = self._client(_make_glide_transport(scope_p=0.05))
        report = run_ci.run_ci_checks(
            glide_client=client,
            slice_contract=SAMPLE_CONTRACT,
            done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE,
            diff_files=SAMPLE_DIFF,
            repository=REPO_NAME,
            head_sha=HEAD_SHA.upper(),
            publish_github=True,
            github_env={"GITHUB_TOKEN": FAKE_GH_TOKEN},
            github_transport=_ok_gh,
        )
        self.assertFalse(report["ruleset_b_passed"])
        self.assertEqual(len(posted), 5)
        self.assertEqual(posted[0]["url"], f"https://api.github.com/repos/{REPO_NAME}/check-runs")
        self.assertEqual(posted[0]["headers"]["Authorization"], f"Bearer {FAKE_GH_TOKEN}")
        self.assertEqual(posted[0]["body"]["head_sha"], HEAD_SHA)
        self.assertEqual([p["body"]["name"] for p in posted], list(run_ci.RULESET_B_CHECK_NAMES) + [run_ci.SHADOW_CHECK_NAME])
        self.assertEqual(posted[1]["body"]["conclusion"], "failure")

        # Redirects (3xx) must be refused fail-closed.
        def _redir_gh(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            return client_mod.TransportResponse(status=302, headers=(("Location", "https://evil.example"),), body=b"")

        with self.assertRaises(run_ci.GithubPublishError) as ctx_r:
            run_ci.publish_check_runs(
                repository=REPO_NAME, head_sha=HEAD_SHA, check_runs=report["check_runs"],
                env={"GITHUB_TOKEN": FAKE_GH_TOKEN}, transport=_redir_gh,
            )
        self.assertEqual(ctx_r.exception.error_code, "redirect_refused")

        # Bad repository, bad head_sha, and missing GITHUB_TOKEN must fail closed.
        for bad_repo, bad_sha, env, exp_err in (
            ("owner/../evil", HEAD_SHA, {"GITHUB_TOKEN": FAKE_GH_TOKEN}, "invalid_repository"),
            ("no-slash-repo", HEAD_SHA, {"GITHUB_TOKEN": FAKE_GH_TOKEN}, "invalid_repository"),
            (REPO_NAME, "not-a-40-char-sha", {"GITHUB_TOKEN": FAKE_GH_TOKEN}, "invalid_head_sha"),
            (REPO_NAME, HEAD_SHA, {}, "missing_github_token"),
        ):
            with self.assertRaises(run_ci.GithubPublishError) as ctx_e:
                run_ci.publish_check_runs(
                    repository=bad_repo, head_sha=bad_sha, check_runs=report["check_runs"],
                    env=env, transport=_ok_gh,
                )
            self.assertEqual(ctx_e.exception.error_code, exp_err)

    def test_cli_rejects_secret_flags_and_normalizes_public_verdict_summary(self) -> None:
        for forbidden_flag in ("--api-key", "--fastino-api-key", "--github-token", "--token"):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx_s:
                run_ci._parse_args([forbidden_flag, "nope"])
            self.assertEqual(ctx_s.exception.code, 2)

        norm_pass = run_ci._normalize_evidence({"overall_status": "PASS", "candidate_tree": TREE_SHA, "run_id": "12"})
        self.assertIsNotNone(norm_pass)
        assert norm_pass is not None
        self.assertTrue(norm_pass["checks_passed"])
        self.assertTrue(norm_pass["slice_verdict_passed"])

        norm_fail = run_ci._normalize_evidence({"overall_status": "FAIL", "candidate_tree": TREE_SHA, "run_id": "12"})
        self.assertIsNotNone(norm_fail)
        assert norm_fail is not None
        self.assertFalse(norm_fail["checks_passed"])
        self.assertFalse(norm_fail["slice_verdict_passed"])

        # Action composite YAML must not interpolate inputs.* inside run: or declare secret inputs.
        action_yml = (DM_DIR / "action.yml").read_text(encoding="utf-8")
        run_section = action_yml.split("run: |", 1)[1]
        self.assertNotIn("${{", run_section)
        self.assertNotIn("FASTINO_API_KEY", action_yml)
        self.assertNotIn("GITHUB_TOKEN", action_yml)

    def test_cli_exit_codes_for_missing_evidence_and_fail_on_red(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            # Missing evidence file -> fail-closed exit 3 (no network calls).
            orig_env = dict(os.environ)
            try:
                os.environ.pop("FASTINO_API_KEY", None)
                os.environ.pop("GITHUB_TOKEN", None)
                os.environ.pop("GITHUB_EVENT_PATH", None)
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = run_ci.main([
                        "--evidence-file", str(Path(tmp) / "missing.json"),
                        "--output-dir", str(out_dir),
                        "--head-sha", HEAD_SHA,
                    ])
            finally:
                os.environ.clear()
                os.environ.update(orig_env)
            self.assertEqual(rc, 3)
            saved = json.loads((out_dir / "check-runs.json").read_text(encoding="utf-8"))
            self.assertFalse(saved["ruleset_b_passed"])
            self.assertEqual(len(saved["check_runs"]), 5)
            for cr in saved["check_runs"][:4]:
                self.assertEqual(cr["conclusion"], "failure")

        # Verify mutant-triage fails closed on real_test_gap (block) and uncertain (unsure).
        for choice, expected_band in (("real_test_gap", "block"), ("uncertain", "unsure")):
            client = self._client(_make_glide_transport(mutant_choice=choice, mutant_prob=0.92))
            rep = run_ci.run_ci_checks(
                glide_client=client,
                slice_contract=SAMPLE_CONTRACT,
                done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE,
                diff_files=SAMPLE_DIFF,
                surviving_mutants=(SAMPLE_MUTANT,),
                head_sha=HEAD_SHA,
            )
            self.assertFalse(rep["ruleset_b_passed"])
            mt_cr = rep["check_runs"][3]
            self.assertEqual(mt_cr["name"], "decision-model / mutant-triage")
            self.assertEqual(mt_cr["conclusion"], "failure")
            self.assertIn(f"confidence_band: {expected_band}", mt_cr["output"]["summary"])

        # Verify main() returns 0 when --publish-github publishes red checks cleanly,
        # and returns non-zero when --fail-on-red is also passed.
        orig_pub = run_ci.publish_check_runs
        published_batches: list[int] = []

        def _fake_publish(**kwargs: Any) -> list[dict[str, Any]]:
            published_batches.append(len(kwargs["check_runs"]))
            return [{"name": cr["name"], "conclusion": cr["conclusion"], "http_status": 201} for cr in kwargs["check_runs"]]

        run_ci.publish_check_runs = _fake_publish  # type: ignore[assignment]
        orig_env2 = dict(os.environ)
        try:
            os.environ.pop("FASTINO_API_KEY", None)
            os.environ.pop("GITHUB_EVENT_PATH", None)
            os.environ["GITHUB_TOKEN"] = FAKE_GH_TOKEN
            with tempfile.TemporaryDirectory() as tmp2:
                base_argv = [
                    "--evidence-file", str(Path(tmp2) / "missing.json"),
                    "--repository", REPO_NAME,
                    "--head-sha", HEAD_SHA,
                    "--publish-github",
                ]
                with contextlib.redirect_stdout(io.StringIO()):
                    rc_pub = run_ci.main(base_argv)
                    rc_fail = run_ci.main(base_argv + ["--fail-on-red"])
            self.assertEqual(rc_pub, 0)
            self.assertEqual(rc_fail, 3)
            self.assertEqual(published_batches, [5, 5])
        finally:
            run_ci.publish_check_runs = orig_pub  # type: ignore[assignment]
            os.environ.clear()
            os.environ.update(orig_env2)

    def test_judge_workflow_wiring_and_secret_isolation(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "judge.yml"
        wf_text = wf_path.read_text(encoding="utf-8")

        def _extract_job_block(text: str, job_name: str) -> str:
            lines = text.splitlines()
            start = None
            for idx, line in enumerate(lines):
                if re.match(rf"^  {re.escape(job_name)}:\s*$", line):
                    start = idx
                    break
            if start is None:
                return ""
            out = [lines[start]]
            for line in lines[start + 1 :]:
                if re.match(r"^  [a-zA-Z0-9_-]+:\s*$", line) or re.match(r"^[a-zA-Z0-9_-]+:", line):
                    break
                out.append(line)
            while out and (not out[-1].strip() or re.match(r"^  #", out[-1])):
                out.pop()
            return "\n".join(out)

        def _parse_needs(job_block: str) -> list[str]:
            m_inline = re.search(r"^\s+needs:\s*\[([^\]]+)\]", job_block, re.MULTILINE)
            if m_inline:
                return [part.strip().strip("'\"") for part in m_inline.group(1).split(",") if part.strip()]
            m_single = re.search(r"^\s+needs:\s*([A-Za-z0-9_-]+)\s*$", job_block, re.MULTILINE)
            if m_single:
                return [m_single.group(1).strip()]
            return []

        header_before_jobs = wf_text.split("\njobs:", 1)[0]
        self.assertIn("workflow_call:", header_before_jobs)
        self.assertIn("secrets:", header_before_jobs)
        self.assertIn("FASTINO_API_KEY:", header_before_jobs)

        dm_block = _extract_job_block(wf_text, "decision-model")
        self.assertTrue(dm_block, "judge.yml must define a 'decision-model' job")
        dm_needs = _parse_needs(dm_block)
        for req_need in ("checks-lint", "checks-rust", "checks-shell", "slice-verdict", "engine-grade-verdict"):
            self.assertIn(req_need, dm_needs)

        # Minimal permissions, read-only checkout, no candidate execution.
        for expected in (
            "contents: read",
            "checks: write",
            "pull-requests: read",
            "issues: read",
            "persist-credentials: false",
            "fetch-depth: 0",
            "slice-verdict-public-summary",
            "decision-model-telemetry",
            "retention-days: 7",
            "if-no-files-found: ignore",
            "FASTINO_API_KEY: ${{ secrets.FASTINO_API_KEY }}",
            "GITHUB_TOKEN: ${{ github.token }}",
        ):
            self.assertIn(expected, dm_block)
        for forbidden_exec in ("cargo ", "scripts/ci.sh", "rustup ", "contents: write", "pull-requests: write", "issues: write"):
            self.assertNotIn(forbidden_exec, dm_block)

        # Ruleset A verdict job MUST remain untouched and decoupled from decision-model.
        verdict_block = _extract_job_block(wf_text, "verdict")
        self.assertTrue(verdict_block, "judge.yml must define a 'verdict' job")
        verdict_needs = _parse_needs(verdict_block)
        self.assertEqual(
            verdict_needs,
            [
                "outer-gate",
                "checks-lint",
                "checks-rust",
                "checks-shell",
                "workflows",
                "slice-worker",
                "slice-verdict",
                "engine-grade-worker",
                "engine-grade-verdict",
            ],
        )
        self.assertNotIn("decision-model", verdict_needs)
        self.assertNotIn("decision-model", verdict_block)
        self.assertNotIn("FASTINO_API_KEY", verdict_block)

        # ZERO references to FASTINO_API_KEY in any untrusted/other job.
        for other_job in (
            "outer-gate",
            "checks-lint",
            "checks-rust",
            "checks-shell",
            "workflows",
            "slice-worker",
            "slice-verdict",
            "engine-grade-worker",
            "engine-grade-verdict",
            "verdict",
        ):
            block = _extract_job_block(wf_text, other_job)
            self.assertTrue(block, f"judge.yml missing job {other_job!r}")
            self.assertNotIn("FASTINO_API_KEY", block, f"job {other_job!r} must never reference FASTINO_API_KEY")
            self.assertNotIn("secrets.", block, f"job {other_job!r} must never reference secrets")

        # Verify FASTINO_API_KEY only appears in workflow_call.secrets and decision-model job.
        total_mentions = wf_text.count("FASTINO_API_KEY")
        expected_mentions = header_before_jobs.count("FASTINO_API_KEY") + dm_block.count("FASTINO_API_KEY")
        self.assertEqual(total_mentions, expected_mentions)
        self.assertGreaterEqual(header_before_jobs.count("FASTINO_API_KEY"), 1)
        self.assertGreaterEqual(dm_block.count("FASTINO_API_KEY"), 1)

        # Caller workflow template grants checks: write and forwards FASTINO_API_KEY to judge.yml.
        ci_tmpl = (REPO_ROOT / "actions" / "judge" / "templates" / "ci.yml.template").read_text(encoding="utf-8")
        self.assertIn("checks: write", ci_tmpl)
        self.assertIn("FASTINO_API_KEY: ${{ secrets.FASTINO_API_KEY }}", ci_tmpl)

        # Verify actions/decision-model@<40-hex-sha> pin is a full 40-char commit SHA,
        # and when full git history is available (non-shallow checkout), verify it resolves
        # to a real ancestor commit with zero drift under actions/decision-model/.
        m_pin = re.search(
            r"uses:\s*Kim-Thurdekoos-Technologies/bouncer-judge/actions/decision-model@([0-9a-f]{40})\b",
            dm_block,
        )
        self.assertIsNotNone(m_pin, "decision-model action must be pinned to a full 40-char commit SHA")
        assert m_pin is not None
        pinned_sha = m_pin.group(1)
        self.assertRegex(pinned_sha, r"^[0-9a-f]{40}$")
        is_shallow = (
            subprocess.run(
                ["git", "-C", str(REPO_ROOT), "rev-parse", "--is-shallow-repository"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            == "true"
        )
        if not is_shallow:
            cat_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "cat-file", "-e", f"{pinned_sha}^{{commit}}"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cat_proc.returncode, 0, f"pinned SHA {pinned_sha} does not resolve to a commit")
            anc_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "merge-base", "--is-ancestor", pinned_sha, "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(anc_proc.returncode, 0, f"pinned SHA {pinned_sha} is not an ancestor of HEAD")
            diff_proc = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "diff", "--quiet", pinned_sha, "HEAD", "--", "actions/decision-model/"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(diff_proc.returncode, 0, f"actions/decision-model/ drifted from pinned SHA {pinned_sha}")

    def test_load_cli_inputs_diverged_git_repo_null_fields_and_merge_group(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()

            def _git(*cmd: str) -> str:
                proc = subprocess.run(
                    [
                        "git", "-C", str(repo),
                        "-c", "commit.gpgsign=false",
                        "-c", "user.name=Test",
                        "-c", "user.email=test@example.com",
                        *cmd,
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                return proc.stdout.strip()

            _git("init", "-b", "main")
            (repo / "crates" / "core" / "src").mkdir(parents=True)
            (repo / "issues" / "retry").mkdir(parents=True)
            (repo / "crates" / "core" / "src" / "lib.rs").write_text("pub fn ok() -> bool { true }\n", encoding="utf-8")
            (repo / "issues" / "retry" / "01-backoff.md").write_text(SAMPLE_CONTRACT, encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "initial commit on main")
            fork_sha = _git("rev-parse", "HEAD")

            # Advance main with a diverged commit that MUST NOT leak into PR diff_files.
            (repo / "crates" / "core" / "src" / "main_only.rs").write_text("pub fn landed_on_main() {}\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "diverged commit on main")
            base_sha = _git("rev-parse", "HEAD")

            # Create PR branch from fork_sha (before diverged main commit).
            _git("checkout", "-b", "feat/retry", fork_sha)
            (repo / "crates" / "core" / "src" / "retry.rs").write_text("pub fn backoff_ms(n: u32) -> u64 { 100 << n }\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "Add retry backoff\n\nImplements exponential backoff.\n\nCloses-slice: issues/retry/01-backoff.md")
            head_sha = _git("rev-parse", "HEAD")

            ev_file = Path(tmp) / "evidence.json"
            ev_file.write_text(json.dumps({"overall_status": "PASS", "candidate_tree": TREE_SHA, "run_id": "82099"}), encoding="utf-8")

            # 1) Normal pull_request event via GITHUB_EVENT_PATH: three-dot diff excludes main_only.rs.
            pr_event_path = Path(tmp) / "event-pr.json"
            pr_event_path.write_text(
                json.dumps(
                    {
                        "repository": {"full_name": REPO_NAME},
                        "pull_request": {
                            "number": 42,
                            "title": "Add retry backoff",
                            "body": "Implements bounded exponential retry backoff.",
                            "base": {"sha": base_sha},
                            "head": {"sha": head_sha},
                        },
                    }
                ),
                encoding="utf-8",
            )
            args = run_ci._parse_args(["--evidence-file", str(ev_file)])
            ctx = run_ci._load_cli_inputs(args, repo_dir=repo, env={"GITHUB_EVENT_PATH": str(pr_event_path)})
            self.assertEqual(ctx["repository"], REPO_NAME)
            self.assertEqual(ctx["pr_number"], 42)
            self.assertEqual(ctx["pr_title"], "Add retry backoff")
            self.assertEqual(ctx["pr_body"], "Implements bounded exponential retry backoff.")
            self.assertIn("crates/core/src/retry.rs", ctx["diff_files"])
            self.assertNotIn("crates/core/src/main_only.rs", ctx["diff_files"])
            self.assertEqual(ctx["done_when_criteria"], list(SAMPLE_CRITERIA))
            self.assertIn("Retry backoff", ctx["slice_contract"])

            # 2) pull_request event with explicit null title/body MUST coerce to "" (never "None").
            null_event_path = Path(tmp) / "event-null.json"
            null_event_path.write_text(
                json.dumps(
                    {
                        "repository": {"full_name": REPO_NAME},
                        "pull_request": {
                            "number": 43,
                            "title": None,
                            "body": None,
                            "base": {"sha": base_sha},
                            "head": {"sha": head_sha},
                        },
                    }
                ),
                encoding="utf-8",
            )
            ctx_null = run_ci._load_cli_inputs(args, repo_dir=repo, env={"GITHUB_EVENT_PATH": str(null_event_path)})
            self.assertEqual(ctx_null["pr_title"], "")
            self.assertEqual(ctx_null["pr_body"], "")
            self.assertNotEqual(ctx_null["pr_body"], "None")
            self.assertEqual(ctx_null["done_when_criteria"], list(SAMPLE_CRITERIA))

            # 3) merge_group event WITH mocked GitHub commits/{head_sha}/pulls lookup.
            mg_event_path = Path(tmp) / "event-mg.json"
            mg_event_path.write_text(
                json.dumps(
                    {
                        "repository": {"full_name": REPO_NAME},
                        "merge_group": {"base_sha": base_sha, "head_sha": head_sha},
                    }
                ),
                encoding="utf-8",
            )
            get_calls: list[str] = []

            def _ok_pulls(url: str, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
                get_calls.append(url)
                body = json.dumps([{"number": 77, "title": "API PR Title", "body": "API PR Body"}]).encode("utf-8")
                return client_mod.TransportResponse(status=200, headers=(), body=body)

            ctx_mg_api = run_ci._load_cli_inputs(
                args,
                repo_dir=repo,
                env={"GITHUB_EVENT_PATH": str(mg_event_path), "GITHUB_TOKEN": FAKE_GH_TOKEN},
                github_get_transport=_ok_pulls,
            )
            self.assertEqual(get_calls, [f"https://api.github.com/repos/{REPO_NAME}/commits/{head_sha}/pulls"])
            self.assertEqual(ctx_mg_api["pr_number"], 77)
            self.assertEqual(ctx_mg_api["pr_title"], "API PR Title")
            self.assertEqual(ctx_mg_api["pr_body"], "API PR Body")
            self.assertIn("crates/core/src/retry.rs", ctx_mg_api["diff_files"])
            self.assertNotIn("crates/core/src/main_only.rs", ctx_mg_api["diff_files"])
            self.assertEqual(ctx_mg_api["done_when_criteria"], list(SAMPLE_CRITERIA))

            # 3b) Redirect on commits/{head_sha}/pulls MUST be refused fail-closed.
            def _redir_pulls(url: str, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
                return client_mod.TransportResponse(status=302, headers=(("Location", "https://evil.example"),), body=b"")

            with self.assertRaises(run_ci.GithubPublishError) as ctx_red:
                run_ci._load_cli_inputs(
                    args,
                    repo_dir=repo,
                    env={"GITHUB_EVENT_PATH": str(mg_event_path), "GITHUB_TOKEN": FAKE_GH_TOKEN},
                    github_get_transport=_redir_pulls,
                )
            self.assertEqual(ctx_red.exception.error_code, "redirect_refused")

            # 4) merge_group event WITHOUT API lookup falls back to commit subject/messages & resolves Closes-slice.
            ctx_mg_fb = run_ci._load_cli_inputs(
                args,
                repo_dir=repo,
                env={"GITHUB_EVENT_PATH": str(mg_event_path)},
            )
            self.assertEqual(ctx_mg_fb["pr_title"], "Add retry backoff")
            self.assertIn("Closes-slice: issues/retry/01-backoff.md", ctx_mg_fb["pr_body"])
            self.assertNotIn("crates/core/src/main_only.rs", ctx_mg_fb["diff_files"])
            self.assertEqual(ctx_mg_fb["done_when_criteria"], list(SAMPLE_CRITERIA))

    def _order_routed_ci_transport(
        self, *, canon_cfg: Mapping[str, Any], rev_cfg: Mapping[str, Any], calls: list[dict[str, Any]] | None = None,
    ) -> client_mod.TransportFn:
        canon_order = ("real_test_gap", "equivalent_mutant", "unreachable_code", "uncertain")
        rev_order = tuple(reversed(canon_order))
        lock = threading.Lock()

        def _transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
            del url, headers, timeout
            qs = json.loads(body.decode("utf-8"))["questions"]
            is_choice = any(v.get("type") == "choice" for v in qs.values())
            if calls is not None:
                with lock:
                    calls.append({"questions": list(qs.keys()), "is_choice": is_choice})
            if not is_choice:
                resp_body = json.dumps({"answers": _make_noul_answers(questions=qs), "model": "glide_ro27", "request_id": "req-noul-ok", "usage": {"input_tokens": 100, "output_tokens": 0}}).encode("utf-8")
                return client_mod.TransportResponse(status=200, headers=(("x-request-id", "req-noul-ok"), ("X-Fastino-Data-Retention", "not-stored")), body=resp_body)
            keys = tuple(next(iter(qs.values()))["criteria"].keys())
            cfg = canon_cfg if keys == canon_order else (rev_cfg if keys == rev_order else {})
            req_id = str(cfg.get("request_id", "req-mt-canon" if keys == canon_order else "req-mt-rev"))
            answers = {qid: {"type": "choice", "choice": str(cfg["choice"]), "probabilities": dict(cfg["probs"])} for qid in qs}
            resp_hdrs: list[tuple[str, str]] = [("x-request-id", req_id)]
            if cfg.get("retention", "not-stored") is not None:
                resp_hdrs.append(("X-Fastino-Data-Retention", str(cfg.get("retention", "not-stored"))))
            resp_body = json.dumps({"answers": answers, "model": str(cfg.get("serving_model", "glide_ro27")), "request_id": req_id, "usage": {"input_tokens": 140, "output_tokens": 0}}).encode("utf-8")
            return client_mod.TransportResponse(status=int(cfg.get("status", 200)), headers=tuple(resp_hdrs), body=resp_body)

        return _transport

    def test_mutant_triage_dual_order_consensus_check_runs_and_public_isolation(self) -> None:
        p_eq94 = {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}
        p_eq90 = {"real_test_gap": 0.03, "equivalent_mutant": 0.90, "unreachable_code": 0.04, "uncertain": 0.03}
        p_gap92 = {"real_test_gap": 0.92, "equivalent_mutant": 0.04, "unreachable_code": 0.02, "uncertain": 0.02}
        p_eq98 = {"real_test_gap": 0.005, "equivalent_mutant": 0.98, "unreachable_code": 0.01, "uncertain": 0.005}
        p_eq86 = {"real_test_gap": 0.125, "equivalent_mutant": 0.86, "unreachable_code": 0.01, "uncertain": 0.005}
        cases = [
            (
                "pass", {"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "req-mt-c1"},
                {"choice": "equivalent_mutant", "probs": p_eq90, "request_id": "req-mt-r1"}, (SAMPLE_MUTANT,), True, 0, "success",
                ("consensus_mode: dual_order", "mutants_evaluated: 1", "order_flips: 0", "l1_shift_exceeded: 0",
                 "max_delta_prob_l1: 0.0800", "max_l1_shift: 0.2000", "request_id: req-mt-c1", "reversed_request_id: req-mt-r1"),
                ("notice:", "backoff_ms", "m-001"),
            ),
            (
                "flip_unsure", {"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "req-flip-c"},
                {"choice": "real_test_gap", "probs": p_gap92, "request_id": "req-flip-r"}, (SAMPLE_MUTANT,), False, 1, "failure",
                ("confidence_band: unsure", "consensus_mode: dual_order", "mutants_evaluated: 1", "order_flips: 1",
                 "l1_shift_exceeded: 1", "max_delta_prob_l1: 1.8000", "max_l1_shift: 0.2000", "reversed_request_id: req-flip-r",
                 "notice: dual-order perturbation-consistency gate forced unsure (order flip detected)"),
                ("backoff_ms", "m-001"),
            ),
            (
                "l1_unsure", {"choice": "equivalent_mutant", "probs": p_eq98, "request_id": "req-l1-c"},
                {"choice": "equivalent_mutant", "probs": p_eq86, "request_id": "req-l1-r"}, (SAMPLE_MUTANT,), False, 1, "failure",
                ("confidence_band: unsure", "consensus_mode: dual_order", "mutants_evaluated: 1", "order_flips: 0",
                 "l1_shift_exceeded: 1", "max_delta_prob_l1: 0.2400", "max_l1_shift: 0.2000", "reversed_request_id: req-l1-r",
                 "notice: dual-order perturbation-consistency gate forced unsure (L1 probability shift exceeded max_l1_shift)"),
                ("backoff_ms", "m-001"),
            ),
            (
                "short_circuit", {"choice": "equivalent_mutant", "probs": p_eq94}, {"choice": "equivalent_mutant", "probs": p_eq94},
                (), True, 0, "success",
                ("consensus_mode: short_circuit", "mutants_evaluated: 0", "order_flips: 0", "l1_shift_exceeded: 0",
                 "max_delta_prob_l1: none", "max_l1_shift: 0.2000", "reversed_request_id: none",
                 "notice: zero surviving mutants; deterministic short-circuit"),
                (),
            ),
        ]
        for label, c_cfg, r_cfg, muts, want_ok, want_rc, want_conc, want_lines, forbid in cases:
            with self.subTest(case=label):
                rep = run_ci.run_ci_checks(
                    glide_client=self._client(self._order_routed_ci_transport(canon_cfg=c_cfg, rev_cfg=r_cfg)),
                    slice_contract=SAMPLE_CONTRACT, done_when_criteria=SAMPLE_CRITERIA,
                    deterministic_evidence=SAMPLE_EVIDENCE, diff_files=SAMPLE_DIFF, surviving_mutants=muts,
                    private_markers=("PRIVATE_CTRL_CANARY_999",), head_sha=HEAD_SHA,
                )
                self.assertEqual((rep["ruleset_b_passed"], rep["exit_code"]), (want_ok, want_rc))
                mt_cr = rep["check_runs"][3]
                self.assertEqual(mt_cr["conclusion"], want_conc)
                summary = mt_cr["output"]["summary"]
                for line in want_lines:
                    self.assertIn(line, summary)
                for bad in forbid:
                    self.assertNotIn(bad, summary)
                run_ci.assert_check_run_public_isolated(mt_cr, private_markers=("PRIVATE_CTRL_CANARY_999",))

        # Unsafe chars in reversed_request_id sanitize to "none"; token-shaped private marker fails closed (exit 3).
        rep_dirty = run_ci.run_ci_checks(
            glide_client=self._client(self._order_routed_ci_transport(
                canon_cfg={"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "req-ok-c"},
                rev_cfg={"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "bad\ndiff --git a/x b/x"},
            )),
            slice_contract=SAMPLE_CONTRACT, done_when_criteria=SAMPLE_CRITERIA,
            deterministic_evidence=SAMPLE_EVIDENCE, diff_files=SAMPLE_DIFF, surviving_mutants=(SAMPLE_MUTANT,), head_sha=HEAD_SHA,
        )
        self.assertIn("reversed_request_id: none", rep_dirty["check_runs"][3]["output"]["summary"])

        with self.assertRaises(run_ci.PublicIsolationError) as ctx_iso:
            run_ci.run_ci_checks(
                glide_client=self._client(self._order_routed_ci_transport(
                    canon_cfg={"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "req-ok-c"},
                    rev_cfg={"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "PRIVATE_CTRL_CANARY_999"},
                )),
                slice_contract=SAMPLE_CONTRACT, done_when_criteria=SAMPLE_CRITERIA,
                deterministic_evidence=SAMPLE_EVIDENCE, diff_files=SAMPLE_DIFF, surviving_mutants=(SAMPLE_MUTANT,),
                private_markers=("PRIVATE_CTRL_CANARY_999",), head_sha=HEAD_SHA,
            )
        self.assertEqual(ctx_iso.exception.exit_code, 3)

    def test_mutant_triage_reversed_call_exit5_hard_stop_outranks_consensus_notice(self) -> None:
        second_mutant = dict(SAMPLE_MUTANT, mutant_id="m-002")
        p_eq94 = {"real_test_gap": 0.02, "equivalent_mutant": 0.94, "unreachable_code": 0.02, "uncertain": 0.02}
        p_gap92 = {"real_test_gap": 0.92, "equivalent_mutant": 0.04, "unreachable_code": 0.02, "uncertain": 0.02}
        for bad_retention, want_err in (("stored", "request_was_stored"), (None, "retention_unconfirmed")):
            with self.subTest(reversed_retention=bad_retention):
                calls: list[dict[str, Any]] = []
                cli = self._client(self._order_routed_ci_transport(
                    canon_cfg={"choice": "equivalent_mutant", "probs": p_eq94, "request_id": "req-c-ok", "retention": "not-stored"},
                    rev_cfg={"choice": "real_test_gap", "probs": p_gap92, "request_id": "req-r-bad", "retention": bad_retention},
                    calls=calls,
                ))
                report = run_ci.run_ci_checks(
                    glide_client=cli, slice_contract=SAMPLE_CONTRACT, done_when_criteria=SAMPLE_CRITERIA,
                    deterministic_evidence=SAMPLE_EVIDENCE, diff_files=SAMPLE_DIFF,
                    surviving_mutants=(SAMPLE_MUTANT, second_mutant),
                    shadow_spec_paths=(DM_DIR / "specs" / "scope-discipline.baseline.json",), head_sha=HEAD_SHA,
                )
                self.assertEqual((report["ruleset_b_passed"], report["retention_hard_stop"], report["exit_code"], len(calls)), (False, True, 5, 5))
                mt_cr, shadow_cr = report["check_runs"][3], report["check_runs"][4]
                self.assertEqual(mt_cr["conclusion"], "failure")
                self.assertIn("RETENTION UNCONFIRMED — HARD STOP", mt_cr["output"]["title"])
                for line in ("notice: RETENTION UNCONFIRMED — HARD STOP", f"error_code: {want_err}", "retention_header: unconfirmed", "mutants_evaluated: 0", "reversed_request_id: none"):
                    self.assertIn(line, mt_cr["output"]["summary"])
                self.assertNotIn("perturbation-consistency gate", mt_cr["output"]["summary"])
                self.assertEqual(shadow_cr["conclusion"], "neutral")
                self.assertIn("notice: RETENTION UNCONFIRMED — HARD STOP", shadow_cr["output"]["summary"])
                self.assertIn("shadow_specs_evaluated: 0", shadow_cr["output"]["summary"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
