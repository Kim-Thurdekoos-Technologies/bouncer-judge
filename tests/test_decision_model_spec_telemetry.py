#!/usr/bin/env python3
"""Offline unit tests for Slice 2: QuestionSpec, 11-Principle Trigger, and 5-stream telemetry."""

from __future__ import annotations

import dataclasses
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
sys.path.insert(0, str(DM_DIR))

import principles_lint  # noqa: E402
import privacy  # noqa: E402
import spec as spec_mod  # noqa: E402
import telemetry  # noqa: E402


def _base_spec(**overrides: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "schema_version": 1,
        "spec_id": "dm-contract-alignment-v1",
        "category_slot": "semantic_diff_alignment",
        "lifecycle": "shadow",
        "calibrated_model": "glide_ro27",
        "phase": "post_deterministic_ci",
        "deterministic_preconditions": ["cargo_test_green", "slice_gate_passed"],
        "why_not_deterministic": "Requires semantic judgment comparing stated PR intent against behavioral code changes.",
        "short_circuit_when": [{"condition": "deterministic_ci_failed", "verdict": "block"}],
        "state_slice": {
            "include": ["policy", "slice_contract", "verified_evidence", "diff", "pr_title", "pr_body"],
            "untrusted_fields": ["pr_title", "pr_body"],
            "max_packet_tokens": 8000,
        },
        "policy": {
            "rubric": "Pass only when behavioral diff changes match the declared slice contract without hidden side effects.",
            "positive_example": "Slice contract asks for timeout retry; diff adds bounded retry loop and unit test.",
            "negative_example": "Slice contract asks for docs tweak; diff disables authentication verification.",
        },
        "shape": "single_noul",
        "questions": [
            {
                "id": "matches_contract",
                "type": "noul",
                "instructions": "Does the behavioral diff faithfully match the declared slice contract scope?",
                "true_means": "Every behavioral code change aligns with the declared slice contract.",
                "false_means": "Diff introduces unrequested behavioral changes or omits required behavior.",
                "thresholds": {"block_max": 0.15, "pass_min": 0.85},
                "verdict_map": {"true": "pass", "false": "block", "unsure": "unsure"},
            }
        ],
        "tree": None,
        "aggregation": "single",
        "lineage": {"parent_hashes": [], "author": "unit-test"},
        "control_refs": ["controls/semantic-alignment-golden-v1"],
    }
    raw.update(overrides)
    return raw


def _choice_spec(**overrides: Any) -> dict[str, Any]:
    q = {
        "id": "review_lane",
        "type": "choice",
        "instructions": "Which review lane best fits the behavioral scope of this pull request?",
        "options": {
            "docs_update": "Documentation prose or comment updates only",
            "logic_change": "Application logic change with matching tests",
            "uncertain": "Insufficient diff context to classify safely",
        },
        "verdict_map": {"docs_update": "pass", "logic_change": "pass", "uncertain": "unsure"},
        "shuffle_invariance_required": True,
    }
    return _base_spec(spec_id="dm-lane-choice-v1", shape="choice", aggregation="single", questions=[q], **overrides)


def _score_spec(**overrides: Any) -> dict[str, Any]:
    q = {
        "id": "blast_radius",
        "type": "score",
        "instructions": "How wide is the behavioral blast radius of the changed code paths?",
        "levels": ["isolated_helper", "module_internal", "public_contract"],
    }
    return _base_spec(spec_id="dm-blast-score-v1", shape="score", aggregation="single", questions=[q], **overrides)


def _tree_spec(**overrides: Any) -> dict[str, Any]:
    tree = {
        "root": "coarse_intent",
        "max_depth": 2,
        "nodes": {
            "coarse_intent": {
                "question": {
                    "id": "coarse_intent",
                    "type": "choice",
                    "instructions": "Classify the primary behavioral intent of this candidate pull request.",
                    "options": {
                        "scoped_fix": "Targeted bug fix within a single module",
                        "api_shift": "Public interface or policy change needing review",
                        "uncertain": "Insufficient context to classify primary intent",
                    },
                    "shuffle_invariance_required": True,
                },
                "branches": {
                    "scoped_fix": {"terminal": "pass"},
                    "api_shift": "fine_api_check",
                    "uncertain": {"terminal": "unsure"},
                },
            },
            "fine_api_check": {
                "question": {
                    "id": "fine_api_check",
                    "type": "noul",
                    "instructions": "Does the public interface change preserve backward compatibility for callers?",
                    "true_means": "Existing callers continue working without signature or behavior breaks.",
                    "false_means": "Existing callers break or lose guarantees without migration.",
                    "thresholds": {"block_max": 0.20, "pass_min": 0.85},
                },
                "branches": {
                    "true": {"terminal": "pass"},
                    "false": {"terminal": "block"},
                    "unsure": {"terminal": "unsure"},
                },
            },
        },
    }
    return _base_spec(
        spec_id="dm-tree-route-v1",
        shape="two_level_tree",
        aggregation="tree_route",
        questions=[],
        tree=tree,
        **overrides,
    )


class SpecLoaderTests(unittest.TestCase):
    def test_canonical_hash_deterministic_and_excludes_volatile_fields(self) -> None:
        s1 = spec_mod.load_spec(_base_spec(lifecycle="experimental", lineage={"v": 1}, notes="draft A"))
        s2 = spec_mod.load_spec(_base_spec(lifecycle="blocking", lineage={"v": 99}, notes="promoted"))
        self.assertEqual(s1.question_spec_hash, s2.question_spec_hash)
        self.assertEqual(len(s1.question_spec_hash), 64)

        mutated = _base_spec()
        mutated["policy"]["rubric"] += " Reject silent fallbacks."
        s3 = spec_mod.load_spec(mutated)
        self.assertNotEqual(s1.question_spec_hash, s3.question_spec_hash)

        with self.assertRaises(dataclasses.FrozenInstanceError):
            s1.spec_id = "mutated"  # type: ignore[misc]

        # Mapping-form questions hash identically regardless of dict insertion order.
        q_a = {**_base_spec()["questions"][0], "id": "alpha_check"}
        q_b = {**_base_spec()["questions"][0], "id": "beta_check"}
        m1 = spec_mod.load_spec_dict(_base_spec(shape="parallel_noul", aggregation="strict_and", questions={"alpha_check": q_a, "beta_check": q_b}))
        m2 = spec_mod.load_spec_dict(_base_spec(shape="parallel_noul", aggregation="strict_and", questions={"beta_check": q_b, "alpha_check": q_a}))
        self.assertEqual(m1.question_spec_hash, m2.question_spec_hash)
        self.assertEqual([q["id"] for q in m1.questions], ["alpha_check", "beta_check"])
        self.assertEqual([q["id"] for q in m2.questions], ["alpha_check", "beta_check"])

    def test_all_six_shapes_load_cleanly(self) -> None:
        parallel = _base_spec(
            spec_id="dm-parallel-v1",
            shape="parallel_noul",
            aggregation="strict_and",
            questions=[
                _base_spec()["questions"][0],
                {**_base_spec()["questions"][0], "id": "no_hidden_bypass"},
            ],
        )
        per_item = _base_spec(spec_id="dm-per-item-v1", shape="per_item_noul", aggregation="strict_and")
        for label, raw in (
            ("single_noul", _base_spec()),
            ("parallel_noul", parallel),
            ("per_item_noul", per_item),
            ("choice", _choice_spec()),
            ("score", _score_spec()),
            ("two_level_tree", _tree_spec()),
        ):
            with self.subTest(shape=label):
                loaded = spec_mod.load_spec_dict(raw)
                self.assertEqual(loaded.shape, label)
                self.assertEqual(loaded.schema_version, 1)

    def test_schema_validation_rejects_malformed_specs(self) -> None:
        bad_cases = [
            ("bool_schema_version", _base_spec(schema_version=True)),
            ("wrong_schema_version", _base_spec(schema_version=2)),
            ("unknown_key", _base_spec(unexpected_extra_key="nope")),
            ("bad_lifecycle", _base_spec(lifecycle="production")),
            ("bad_shape", _base_spec(shape="free_chat")),
            ("parallel_with_one_q", _base_spec(shape="parallel_noul", aggregation="strict_and")),
            ("choice_with_noul_q", _base_spec(shape="choice", aggregation="single")),
            ("tree_missing_tree", _base_spec(shape="two_level_tree", aggregation="tree_route", questions=[], tree=None)),
            ("tree_node_missing_question", _base_spec(
                shape="two_level_tree", aggregation="tree_route", questions=[],
                tree={"root": "r", "nodes": {"r": {"branches": {"ok": {"terminal": "pass"}}}}},
            )),
            ("tree_node_empty_branches", _base_spec(
                shape="two_level_tree", aggregation="tree_route", questions=[],
                tree={"root": "r", "nodes": {"r": {"question": _base_spec()["questions"][0], "branches": {}}}},
            )),
            ("choice_missing_options", _base_spec(
                shape="choice", aggregation="single",
                questions=[{"id": "lane", "type": "choice", "instructions": "Pick the appropriate review lane."}],
            )),
            ("choice_single_option", _base_spec(
                shape="choice", aggregation="single",
                questions=[{"id": "lane", "type": "choice", "options": ["only_one"]}],
            )),
            ("duplicate_q_id", _base_spec(shape="parallel_noul", aggregation="strict_and", questions=[_base_spec()["questions"][0], _base_spec()["questions"][0]])),
            ("nan_value", _base_spec(policy={**_base_spec()["policy"], "weight": float("nan")})),
        ]
        for label, raw in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(spec_mod.SpecValidationError) as ctx:
                    spec_mod.load_spec_dict(raw)
                self.assertEqual(ctx.exception.exit_code, 2)

    def test_file_loader_reads_regular_json_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_path = Path(tmp) / "valid.json"
            real_path.write_text(json.dumps(_base_spec()), encoding="utf-8")
            loaded = spec_mod.load_spec_file(real_path)
            self.assertEqual(loaded.spec_id, "dm-contract-alignment-v1")

            link_path = Path(tmp) / "link.json"
            os.symlink(real_path, link_path)
            with self.assertRaises(spec_mod.SpecValidationError) as ctx:
                spec_mod.load_spec_file(link_path)
            self.assertEqual(ctx.exception.exit_code, 2)


class PrinciplesLintTests(unittest.TestCase):
    def _codes(self, raw: dict[str, Any]) -> tuple[set[int], set[str]]:
        rep = principles_lint.lint_spec(spec_mod.load_spec_dict(raw))
        return {v.principle for v in rep.violations}, {v.code for v in rep.violations}

    def test_clean_specs_pass_all_eleven_principles(self) -> None:
        parallel = _base_spec(
            spec_id="dm-parallel-pass",
            shape="parallel_noul",
            aggregation="strict_and",
            questions=[
                _base_spec()["questions"][0],
                {**_base_spec()["questions"][0], "id": "respects_scope"},
            ],
        )
        for label, raw in (
            ("single_noul", _base_spec()),
            ("parallel_noul", parallel),
            ("choice", _choice_spec()),
            ("score", _score_spec()),
            ("two_level_tree", _tree_spec()),
            ("experimental_no_controls", _base_spec(lifecycle="experimental", control_refs=[])),
        ):
            with self.subTest(spec=label):
                rep = principles_lint.lint_spec(spec_mod.load_spec_dict(raw))
                self.assertTrue(rep.passed, msg=f"unexpected violations: {rep.violations}")

    def test_p1_deterministic_first(self) -> None:
        ps, codes = self._codes(_base_spec(deterministic_preconditions=[]))
        self.assertIn(1, ps)
        self.assertIn("p1_missing_preconditions", codes)

        ps, codes = self._codes(_base_spec(why_not_deterministic="   "))
        self.assertIn(1, ps)
        self.assertIn("p1_missing_rationale", codes)

        for bad_instr in (
            "Did the unit tests pass on this pull request?",
            "Was Cargo.lock edited in this pull request diff?",
            "Does the file exist in the repository root?",
            "Was the command exit code zero after running?",
            "Did compilation succeeded without any compiler errors?",
        ):
            raw = _base_spec()
            raw["questions"][0]["instructions"] = bad_instr
            ps, codes = self._codes(raw)
            self.assertIn(1, ps, msg=bad_instr)
            self.assertIn("p1_deterministic_question", codes, msg=bad_instr)

    def test_p2_stateless_classifier(self) -> None:
        for bad_instr in (
            "Remember our prior verdict and confirm whether this PR matches it.",
            "Based on the previous turn, classify whether the diff is safe.",
            "Compare against the previous call to check if the author listened.",
            "Plan a migration across five modules for this database refactor.",
            "Produce a multi-step plan to split this pull request safely.",
        ):
            raw = _base_spec()
            raw["questions"][0]["instructions"] = bad_instr
            ps, codes = self._codes(raw)
            self.assertIn(2, ps, msg=bad_instr)
            self.assertIn("p2_stateful_or_planning", codes, msg=bad_instr)

    def test_p3_typed_harness(self) -> None:
        raw = _base_spec()
        raw["questions"][0]["verdict_map"]["true"] = "auto_merge_now"
        ps, codes = self._codes(raw)
        self.assertIn(3, ps)
        self.assertIn("p3_invalid_verdict_key", codes)

        for bad_cmd in ("bash -c 'cargo test'", "run $(rm -rf /tmp/foo)", "os.system('echo hi')"):
            raw2 = _base_spec()
            raw2["short_circuit_when"] = [{"condition": bad_cmd, "verdict": "block"}]
            ps, codes = self._codes(raw2)
            self.assertIn(3, ps, msg=bad_cmd)
            self.assertIn("p3_shell_or_exec_template", codes, msg=bad_cmd)

        raw3 = _base_spec()
        raw3["short_circuit_when"] = [{"shell_cmd": "echo hi", "verdict": "block"}]
        ps, codes = self._codes(raw3)
        self.assertIn("p3_shell_or_exec_template", codes)

        # Policy prose mentioning eval() or subprocess.run() does NOT false-positive on P3.
        prose_ok = _base_spec()
        prose_ok["policy"]["rubric"] = "Block diffs that introduce dynamic eval() or shell subprocess.run() calls outside sandboxes."
        prose_ok["policy"]["negative_example"] = "Diff adds subprocess.run(['sh', '-c', user_input]) to a parser."
        prose_ok["why_not_deterministic"] = "Static grep for eval() or subprocess.run() cannot distinguish safe test mocks from production bypasses."
        rep_prose = principles_lint.lint_spec(spec_mod.load_spec_dict(prose_ok))
        self.assertTrue(rep_prose.passed, msg=f"unexpected P3 false positive: {rep_prose.violations}")

        # Malformed verdict_map and short_circuit_when fail closed with p3_invalid_verdict_key.
        bad_vm = _base_spec()
        bad_vm["questions"][0]["verdict_map"] = ["pass", "block"]
        _, codes = self._codes(bad_vm)
        self.assertIn("p3_invalid_verdict_key", codes)

        bad_pol_vm = _base_spec()
        bad_pol_vm["policy"]["verdict_map"] = "pass"
        _, codes = self._codes(bad_pol_vm)
        self.assertIn("p3_invalid_verdict_key", codes)

        for bad_sc in (["raw_string_rule"], [{"condition": "missing_verdict_key"}]):
            r_sc = _base_spec(short_circuit_when=bad_sc)
            _, codes = self._codes(r_sc)
            self.assertIn("p3_invalid_verdict_key", codes, msg=str(bad_sc))

    def test_p4_pruned_state_and_option_hygiene(self) -> None:
        raw = _base_spec()
        raw["state_slice"]["include"] = []
        _, codes = self._codes(raw)
        self.assertIn("p4_missing_state_include", codes)

        for raw_dump in ("raw_repo", "raw_ci_log", "full_webhook", " raw_repo ", "RAW_CI_LOG"):
            r = _base_spec()
            r["state_slice"]["include"] = ["diff", raw_dump]
            ps, codes = self._codes(r)
            self.assertIn(4, ps, msg=raw_dump)
            self.assertIn("p4_raw_dump_in_state", codes, msg=raw_dump)

        for bad_budget in (0, 16001, True, "8000"):
            r = _base_spec()
            r["state_slice"]["max_packet_tokens"] = bad_budget
            _, codes = self._codes(r)
            self.assertIn("p4_invalid_token_budget", codes)

        for bad_opt in ("opt_1", "id_42", "a"):
            c = _choice_spec()
            c["questions"][0]["options"] = {
                bad_opt: "First option description here",
                "logic_change": "Second option description here",
                "uncertain": "Insufficient context to decide",
            }
            _, codes = self._codes(c)
            self.assertIn("p4_opaque_option_key", codes, msg=bad_opt)

        c_dis = _choice_spec()
        c_dis["questions"][0]["options"] = {
            "docs_update": {"label": "Documentation update only", "enabled": False},
            "logic_change": {"label": "Application logic change", "enabled": True},
            "uncertain": {"label": "Insufficient diff context", "enabled": True},
        }
        _, codes = self._codes(c_dis)
        self.assertIn("p4_disabled_option", codes)

    def test_p5_explicit_domain_rules_and_leak_guard(self) -> None:
        r_empty = _base_spec()
        r_empty["policy"]["rubric"] = ""
        _, codes = self._codes(r_empty)
        self.assertIn("p5_missing_rubric", codes)

        r_long = _base_spec()
        r_long["policy"]["rubric"] = " ".join(["word"] * 501)
        _, codes = self._codes(r_long)
        self.assertIn("p5_rubric_too_long", codes)

        r_ex = _base_spec()
        r_ex["policy"]["positive_example"] = ""
        r_ex["policy"]["negative_example"] = ""
        _, codes = self._codes(r_ex)
        self.assertIn("p5_missing_positive_example", codes)
        self.assertIn("p5_missing_negative_example", codes)

        for leak in ("See controls.json for truth", "Check .judge-dev/notes.md", "Matches PR #90 style", "Fixes issue #79"):
            r_leak = _base_spec()
            r_leak["policy"]["rubric"] = f"Check diff alignment. {leak}"
            ps, codes = self._codes(r_leak)
            self.assertIn(5, ps, msg=leak)
            self.assertIn("p5_fixture_or_repo_leak", codes, msg=leak)

    def test_p6_phase_scoped(self) -> None:
        for bad_phase in ("", "all_phases", "ci_triage"):
            ps, codes = self._codes(_base_spec(phase=bad_phase))
            self.assertIn(6, ps)
            self.assertIn("p6_invalid_phase", codes)

    def test_p7_coarse_to_fine_tree_and_option_cap(self) -> None:
        # Depth > 3
        deep = _tree_spec()
        deep["tree"]["max_depth"] = 4
        ps, codes = self._codes(deep)
        self.assertIn(7, ps)
        self.assertIn("p7_tree_too_deep", codes)

        # Actual depth > 3 even when max_depth is omitted
        deep_actual = _tree_spec()
        deep_actual["tree"].pop("max_depth", None)
        extra_q = _base_spec()["questions"][0]
        deep_actual["tree"]["nodes"]["fine_api_check"]["branches"]["true"] = "level3"
        deep_actual["tree"]["nodes"]["level3"] = {
            "question": {**extra_q, "id": "level3"},
            "branches": {"next": "level4", "done": {"terminal": "pass"}},
        }
        deep_actual["tree"]["nodes"]["level4"] = {
            "question": {**extra_q, "id": "level4"},
            "branches": {"done": {"terminal": "pass"}},
        }
        _, codes = self._codes(deep_actual)
        self.assertIn("p7_tree_too_deep", codes)

        # Declared max_depth mismatch (max_depth=1 but actual depth=2)
        depth_mismatch = _tree_spec()
        depth_mismatch["tree"]["max_depth"] = 1
        _, codes = self._codes(depth_mismatch)
        self.assertIn("p7_tree_too_deep", codes)

        # Bad branch target shapes (extra keys on terminal or non-str/non-terminal dict)
        for bad_target in ({"terminal": "pass", "extra": 1}, {"foo": "bar"}, 42):
            bt = _tree_spec()
            bt["tree"]["nodes"]["coarse_intent"]["branches"]["scoped_fix"] = bad_target
            _, codes = self._codes(bt)
            self.assertIn("p7_invalid_branch_target", codes, msg=str(bad_target))

        # Unreachable node & disconnected cycle
        unreach = _tree_spec()
        unreach["tree"]["nodes"]["orphan_a"] = {
            "question": {**extra_q, "id": "orphan_a"},
            "branches": {"loop": "orphan_b", "done": {"terminal": "pass"}},
        }
        unreach["tree"]["nodes"]["orphan_b"] = {
            "question": {**extra_q, "id": "orphan_b"},
            "branches": {"loop": "orphan_a", "done": {"terminal": "block"}},
        }
        _, codes = self._codes(unreach)
        self.assertIn("p7_unreachable_tree_node", codes)

        # Questionless tree node caught directly in principles_lint too
        base_tree = spec_mod.load_spec_dict(_tree_spec())
        mutated_tree = dataclasses.replace(
            base_tree,
            tree={"root": "coarse_intent", "nodes": {"coarse_intent": {"branches": {"ok": {"terminal": "pass"}}}}},
        )
        rep_qless = principles_lint.lint_spec(mutated_tree)
        self.assertIn("p7_invalid_tree_node", {v.code for v in rep_qless.violations})

        # Cycle in tree
        cyc = _tree_spec()
        cyc["tree"]["nodes"]["fine_api_check"]["branches"]["true"] = "coarse_intent"
        _, codes = self._codes(cyc)
        self.assertIn("p7_tree_too_deep", codes)

        # Non-root node missing terminal exit
        no_exit = _tree_spec()
        no_exit["tree"]["nodes"]["fine_api_check"]["branches"] = {"true": "coarse_intent"}
        _, codes = self._codes(no_exit)
        self.assertIn("p7_missing_terminal_exit", codes)

        # Flat choice > 8 options
        many = _choice_spec()
        many["questions"][0]["options"] = {
            **{f"lane_kind_{i}": f"Review lane category number {i}" for i in range(8)},
            "uncertain": "Insufficient diff context available",
        }
        _, codes = self._codes(many)
        self.assertIn("p7_too_many_options", codes)

    def test_p8_parallel_orthogonal_primitives(self) -> None:
        # Cross-product option
        cp = _choice_spec()
        cp["questions"][0]["options"] = {
            "docs_and_low_risk": "Documentation update with low risk",
            "logic_change": "Logic change requiring normal review",
            "uncertain": "Insufficient diff context available",
        }
        _, codes = self._codes(cp)
        self.assertIn("p8_cross_product_option", codes)

        # Binary choice
        for pair in ({"yes": "Matches contract", "no": "Violates contract"}, {"true": "Matches contract", "false": "Violates contract"}):
            bc = _choice_spec()
            bc["questions"][0]["options"] = pair
            _, codes = self._codes(bc)
            self.assertIn("p8_binary_choice_use_noul", codes)

        # Numeric string choice
        nc = _choice_spec()
        nc["questions"][0]["options"] = {"1": "Low risk level", "2": "Mid risk level", "3": "High risk level", "uncertain": "Unclear risk"}
        _, codes = self._codes(nc)
        self.assertIn("p8_numeric_choice_use_score", codes)

        # Incomplete instructions
        short_q = _base_spec()
        short_q["questions"][0]["instructions"] = "matches_contract"
        _, codes = self._codes(short_q)
        self.assertIn("p8_incomplete_instructions", codes)

        # Missing true_means / false_means
        no_sem = _base_spec()
        no_sem["questions"][0]["true_means"] = ""
        _, codes = self._codes(no_sem)
        self.assertIn("p8_missing_noul_semantics", codes)

        # Score with < 2 levels
        sc = _score_spec()
        sc["questions"][0]["levels"] = ["only_one"]
        _, codes = self._codes(sc)
        self.assertIn("p8_insufficient_score_levels", codes)

        # Degenerate choice (< 2 options in linter, or only escape-hatch options)
        only_esc = _choice_spec()
        only_esc["questions"][0]["options"] = {
            "uncertain": "Insufficient diff context to classify",
            "needs_more_info": "Missing details required to decide",
        }
        _, codes = self._codes(only_esc)
        self.assertIn("p6_single_option_choice", codes)

        base_choice = spec_mod.load_spec_dict(_choice_spec())
        one_opt_spec = dataclasses.replace(
            base_choice,
            questions=({**base_choice.questions[0], "options": {"uncertain": "Only one option"}},),
        )
        rep_one = principles_lint.lint_spec(one_opt_spec)
        self.assertIn("p8_degenerate_choice", {v.code for v in rep_one.violations})

    def test_p9_confidence_bands_and_escape_hatch(self) -> None:
        for bad_th in (
            {"block_max": 0.50, "pass_min": 0.50},
            {"block_max": 0.80, "pass_min": 0.20},
            {"block_max": 0.0, "pass_min": 0.9},
            {"cutoff": 0.50},
            {"min_prob": 0.50},
            {},
            None,
        ):
            r = _base_spec()
            if bad_th is None:
                r["questions"][0].pop("thresholds")
            else:
                r["questions"][0]["thresholds"] = bad_th
            ps, codes = self._codes(r)
            self.assertIn(9, ps, msg=str(bad_th))
            self.assertIn("p9_invalid_confidence_bands", codes, msg=str(bad_th))

        # Unexpected / empty thresholds on choice, score, and policy also fail P9.
        for bad_th in ({"min_prob": 0.50}, {}):
            c_th = _choice_spec()
            c_th["questions"][0]["thresholds"] = bad_th
            _, codes = self._codes(c_th)
            self.assertIn("p9_invalid_confidence_bands", codes, msg=str(bad_th))

            s_th = _score_spec()
            s_th["questions"][0]["thresholds"] = bad_th
            _, codes = self._codes(s_th)
            self.assertIn("p9_invalid_confidence_bands", codes, msg=str(bad_th))

            p_th = _base_spec()
            p_th["policy"]["thresholds"] = bad_th
            _, codes = self._codes(p_th)
            self.assertIn("p9_invalid_confidence_bands", codes, msg=str(bad_th))

        no_esc = _choice_spec()
        no_esc["questions"][0]["options"] = {
            "docs_update": "Documentation prose update only",
            "logic_change": "Application logic update only",
        }
        _, codes = self._codes(no_esc)
        self.assertIn("p9_missing_escape_hatch", codes)

    def test_p10_untrusted_fencing_and_anti_bias(self) -> None:
        # Untrusted field not fenced (including uppercase / whitespace variants)
        for bad_inc in ("commit_messages", "PR_BODY", " pr_title "):
            r = _base_spec()
            r["state_slice"]["include"] = ["diff", bad_inc]
            r["state_slice"]["untrusted_fields"] = []
            ps, codes = self._codes(r)
            self.assertIn(10, ps, msg=bad_inc)
            self.assertIn("p10_unfenced_untrusted_field", codes, msg=bad_inc)

        # Case/whitespace-normalized fencing passes cleanly.
        fenced_ok = _base_spec()
        fenced_ok["state_slice"]["include"] = ["diff", " PR_BODY "]
        fenced_ok["state_slice"]["untrusted_fields"] = ["pr_body"]
        self.assertTrue(principles_lint.lint_spec(spec_mod.load_spec_dict(fenced_ok)).passed)

        # Loaded emotional option names
        for loaded in ("hack", "clean_safe", "sloppy", "risky_hack", "good_change", "bad_change"):
            c = _choice_spec()
            c["questions"][0]["options"] = {
                loaded: "Code change matching this category",
                "logic_change": "Application logic change with tests",
                "uncertain": "Insufficient diff context available",
            }
            _, codes = self._codes(c)
            self.assertIn("p10_loaded_option_name", codes, msg=loaded)

        # Length imbalance (> 3.0 ratio)
        imb = _choice_spec()
        imb["questions"][0]["options"] = {
            "docs_update": "Docs",
            "logic_change": "Substantial behavioral modification touching multiple core subsystems and external invariants",
            "uncertain": "Unclear diff",
        }
        _, codes = self._codes(imb)
        self.assertIn("p10_option_length_imbalance", codes)

        # Missing shuffle_invariance_required
        noshuf = _choice_spec()
        noshuf["questions"][0]["shuffle_invariance_required"] = False
        _, codes = self._codes(noshuf)
        self.assertIn("p10_missing_shuffle_invariance", codes)

    def test_p11_pinned_model_and_golden_controls(self) -> None:
        for bad_model in ("latest", "", "glide_v2"):
            ps, codes = self._codes(_base_spec(calibrated_model=bad_model))
            self.assertIn(11, ps, msg=bad_model)
            self.assertIn("p11_unpinned_model", codes, msg=bad_model)

        for lc in ("shadow", "blocking"):
            ps, codes = self._codes(_base_spec(lifecycle=lc, control_refs=[]))
            self.assertIn(11, ps)
            self.assertIn("p11_missing_control_refs", codes)

    def test_cli_exit_codes(self) -> None:
        cli = str(DM_DIR / "principles_lint.py")
        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty"
            empty_dir.mkdir()
            r_empty = subprocess.run([sys.executable, "-B", cli, "--dir", str(empty_dir)], capture_output=True, text=True, check=False)
            self.assertEqual(r_empty.returncode, 0, msg=r_empty.stdout + r_empty.stderr)

            r_req = subprocess.run([sys.executable, "-B", cli, "--dir", str(empty_dir), "--require-specs"], capture_output=True, text=True, check=False)
            self.assertEqual(r_req.returncode, 1)

            (empty_dir / "good.json").write_text(json.dumps(_base_spec()), encoding="utf-8")
            r_pass = subprocess.run([sys.executable, "-B", cli, "--dir", str(empty_dir)], capture_output=True, text=True, check=False)
            self.assertEqual(r_pass.returncode, 0, msg=r_pass.stdout)
            self.assertTrue(json.loads(r_pass.stdout)["ok"])

            (empty_dir / "bad.json").write_text(json.dumps(_base_spec(calibrated_model="latest")), encoding="utf-8")
            r_fail = subprocess.run([sys.executable, "-B", cli, "--dir", str(empty_dir)], capture_output=True, text=True, check=False)
            self.assertEqual(r_fail.returncode, 1)
            out = json.loads(r_fail.stdout)
            self.assertFalse(out["ok"])
            self.assertEqual(out["failed"], 1)


class TelemetryWriterTests(unittest.TestCase):
    def test_all_five_streams_append_only_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "telemetry"
            writer = telemetry.TelemetryWriter(tdir)
            self.assertEqual(stat.S_IMODE(os.stat(tdir).st_mode), 0o700)

            r1 = writer.record_run(
                run_id="run-1", repo="org/bouncer", pr_number=42, base_sha="aaa", head_sha="bbb",
                candidate_tree="ccc", judge_git_sha="ddd", slicing_spec_id="bouncer-pr-packet-v1",
                slicing_spec_hash="e" * 64, packet_hash="f" * 64, raw_diff_bytes=2048, packet_bytes=1024,
                packet_tokens_est=256, was_truncated=False, dropped_file_count=1, fallback_reason=None,
                files_changed=3, lines_added=40, lines_deleted=12, author_kind="human",
                deterministic_checks_status="passed",
            )
            r2 = writer.record_run(
                run_id="run-2", repo="org/bouncer", pr_number=43, base_sha="a1", head_sha="b1",
                candidate_tree="c1", judge_git_sha="d1", slicing_spec_id="bouncer-pr-packet-v1",
                slicing_spec_hash="e" * 64, packet_hash="1" * 64, raw_diff_bytes=500, packet_bytes=400,
                packet_tokens_est=100, was_truncated=False, dropped_file_count=0, fallback_reason=None,
                files_changed=1, lines_added=5, lines_deleted=2, author_kind="agent",
                deterministic_checks_status="passed",
            )
            self.assertEqual(r1["schema_version"], 1)
            self.assertEqual(r2["run_id"], "run-2")

            inf = writer.record_inference(
                prediction_id="pred-1", run_id="run-1", packet_hash="f" * 64, spec_id="dm-v1",
                question_spec_hash="2" * 64, question_id="matches_contract", question_type="noul",
                serving_model_id="glide_ro27", retention_header="not-stored", request_id="req-1",
                probs={"true": 0.8, "false": 0.2}, execution_mode="shadow",
                thresholds_applied={"block_max": 0.15, "pass_min": 0.85}, hardened_decision="unsure",
                abstained=True, latency_ms=142.5, http_status=200, retry_count=0,
                input_tokens=310, cost_microcents=12,
            )
            self.assertAlmostEqual(inf["entropy"], -(0.8 * math.log2(0.8) + 0.2 * math.log2(0.2)), places=9)
            self.assertAlmostEqual(inf["margin"], 0.6, places=9)
            self.assertNotIn("expected_level", inf)

            inf_score = writer.record_inference(
                prediction_id="pred-2", run_id="run-1", packet_hash="f" * 64, spec_id="dm-score-v1",
                question_spec_hash="5" * 64, question_id="blast_radius", question_type="score",
                serving_model_id="glide_ro27", retention_header="not-stored", request_id="req-2",
                probs={"low": 0.2, "medium": 0.5, "high": 0.3}, execution_mode="shadow",
                thresholds_applied={}, hardened_decision="pass", abstained=False, latency_ms=95.0,
                http_status=200, retry_count=0, input_tokens=200, cost_microcents=8,
                score_levels=("low", "medium", "high"),
            )
            self.assertAlmostEqual(inf_score["expected_level"], 1.1, places=9)
            self.assertAlmostEqual(inf_score["std_dev"], 0.7, places=9)

            writer.record_control(
                control_event_id="ctrl-1", prediction_id="pred-1", baseline_prediction_id="pred-0",
                run_id="run-1", control_kind="option_shuffle", perturbation_spec_hash="3" * 64,
                expected_relation="invariant", delta_prob_l1=0.02, decision_flipped=False,
                relation_satisfied=True,
            )
            writer.record_outcome(
                outcome_id="out-1", prediction_id="pred-1", repo="org/bouncer", pr_number=42,
                head_sha="bbb", label_source="maintainer_review", label_value="pass",
                label_reliability=1.0, reason_code="clean_merge",
            )
            writer.record_candidate(
                candidate_id="cand-1", spec_id="dm-v2", question_spec_hash="4" * 64,
                parent_spec_hashes=["2" * 64], generator_model="human", mutation_operator="rubric_tighten",
                niche="semantic_diff_alignment", principles_lint_passed=True,
                lifecycle_transition="experimental->shadow", reason="golden_set_passed",
            )

            for stream, expected_lines in (("runs", 2), ("inferences", 2), ("controls", 1), ("outcomes", 1), ("candidates", 1)):
                p = tdir / f"{stream}.jsonl"
                self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
                lines = p.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(lines), expected_lines)
                for ln in lines:
                    obj = json.loads(ln)
                    self.assertEqual(obj["schema_version"], 1)
                    self.assertEqual(obj["stream"], stream)

    def test_prob_stats_math_for_noul_choice_and_score(self) -> None:
        # 50/50 binary -> entropy 1.0, margin 0.0
        s_even = telemetry.compute_prob_stats({"true": 0.5, "false": 0.5}, question_type="noul")
        self.assertAlmostEqual(s_even["entropy"], 1.0, places=9)
        self.assertAlmostEqual(s_even["margin"], 0.0, places=9)

        # Deterministic -> entropy 0.0 (positive zero), margin 1.0
        s_det = telemetry.compute_prob_stats({"true": 1.0, "false": 0.0}, question_type="noul")
        self.assertEqual(s_det["entropy"], 0.0)
        self.assertFalse(math.copysign(1.0, s_det["entropy"]) < 0)
        self.assertAlmostEqual(s_det["margin"], 1.0, places=9)

        # Score with named ordered levels: E[X]=0*0.2 + 1*0.5 + 2*0.3 = 1.1, Var = 0.49, SD = 0.7
        s_score = telemetry.compute_prob_stats({"low": 0.2, "medium": 0.5, "high": 0.3}, question_type="score")
        self.assertAlmostEqual(s_score["expected_level"], 1.1, places=9)
        self.assertAlmostEqual(s_score["std_dev"], 0.7, places=9)
        self.assertAlmostEqual(s_score["margin"], 0.2, places=9)

        # Score with numeric string keys: E[X]=1*0.2 + 2*0.5 + 3*0.3 = 2.1, SD = 0.7
        s_num = telemetry.compute_prob_stats({"1": 0.2, "2": 0.5, "3": 0.3}, question_type="score")
        self.assertAlmostEqual(s_num["expected_level"], 2.1, places=9)
        self.assertAlmostEqual(s_num["std_dev"], 0.7, places=9)

        # Choice distribution (3 options) & 1-element distribution
        s_choice = telemetry.compute_prob_stats({"docs_update": 0.6, "logic_change": 0.3, "uncertain": 0.1}, question_type="choice")
        expected_h = -(0.6 * math.log2(0.6) + 0.3 * math.log2(0.3) + 0.1 * math.log2(0.1))
        self.assertAlmostEqual(s_choice["entropy"], expected_h, places=9)
        self.assertAlmostEqual(s_choice["margin"], 0.3, places=9)
        self.assertNotIn("expected_level", s_choice)

        s_single = telemetry.compute_prob_stats({"only": 1.0}, question_type="choice")
        self.assertEqual(s_single["entropy"], 0.0)
        self.assertAlmostEqual(s_single["margin"], 1.0, places=9)

        # Duplicate score_levels rejected
        with self.assertRaises(telemetry.TelemetryError):
            telemetry.compute_prob_stats({"low": 0.5, "high": 0.5}, question_type="score", score_levels=("low", "low", "high"))

        # Invalid distributions rejected
        for bad in ({}, {"a": -0.1, "b": 1.1}, {"a": 0.3, "b": 0.3}, {"a": float("nan"), "b": 1.0}):
            with self.assertRaises(telemetry.TelemetryError):
                telemetry.compute_prob_stats(bad, question_type="noul")

    def test_refuses_symlinks_for_dir_and_stream_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = Path(tmp) / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(telemetry.TelemetryError):
                telemetry.TelemetryWriter(link_dir)
            with self.assertRaises(telemetry.TelemetryError):
                telemetry.TelemetryWriter(link_dir / "nested_child")
            existing_sub = real_dir / "existing_sub"
            existing_sub.mkdir(mode=0o700)
            with self.assertRaises(telemetry.TelemetryError):
                telemetry.TelemetryWriter(link_dir / "existing_sub")

            writer = telemetry.TelemetryWriter(real_dir)
            decoy = Path(tmp) / "decoy.txt"
            decoy.write_text("untouched", encoding="utf-8")
            os.symlink(decoy, real_dir / "runs.jsonl")
            with self.assertRaises(telemetry.TelemetryError):
                writer.write_record("runs", {"run_id": "r1"})
            self.assertEqual(decoy.read_text(encoding="utf-8"), "untouched")

    def test_rejects_forbidden_keys_and_secrets_before_writing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel"
            writer = telemetry.TelemetryWriter(tdir)

            for key in ("raw_diff", "diff_text", "api_key", "FASTINO_API_KEY", "secret", "prompt_text"):
                with self.subTest(forbidden_key=key):
                    with self.assertRaises(telemetry.TelemetryError):
                        writer.write_record("runs", {"run_id": "r-bad", "nested": {key: "nope"}})
                    self.assertFalse((tdir / "runs.jsonl").exists())

            # Dynamically constructed synthetic secrets so gitleaks stays clean.
            synthetic_secrets = (
                "fast_" + "sk_" + "unit_secret_9876",
                "gh" + "p_" + "A" * 36,
                "AK" + "IA" + "IOSFODNN7EXAMPLE",
            )
            for secret_val in synthetic_secrets:
                with self.subTest(secret=secret_val[:6]):
                    with self.assertRaises(privacy.PrivacyBlockError) as ctx:
                        writer.write_record("outcomes", {"outcome_id": "o1", "reason_code": f"leaked {secret_val}"})
                    self.assertEqual(ctx.exception.exit_code, 3)
                    self.assertFalse((tdir / "outcomes.jsonl").exists())

            # Restricted term policy scan also blocks before disk write.
            custom_policy = Path(tmp) / "restricted.json"
            custom_policy.write_text(json.dumps({"schema_version": 1, "terms": ["Project Topaz"]}), encoding="utf-8")
            writer_pol = telemetry.TelemetryWriter(Path(tmp) / "tel_pol", policy_path=custom_policy)
            with self.assertRaises(privacy.PrivacyBlockError) as ctx:
                writer_pol.write_record("outcomes", {"outcome_id": "o2", "reason_code": "mentions Project Topaz"})
            self.assertEqual(ctx.exception.error_code, "restricted_content")
            self.assertFalse((Path(tmp) / "tel_pol" / "outcomes.jsonl").exists())

            # Envelope fields cannot be spoofed via write_record, and extra cannot overwrite core/reserved fields.
            rec = writer.write_record("candidates", {"candidate_id": "c-ok", "schema_version": 999, "stream": "runs"})
            self.assertEqual(rec["schema_version"], 1)
            self.assertEqual(rec["stream"], "candidates")

            for protected_key in ("entropy", "margin", "probs", "retention_header", "schema_version", "stream", "recorded_at"):
                with self.subTest(overwrite=protected_key):
                    with self.assertRaises(telemetry.TelemetryError):
                        writer.record_inference(
                            prediction_id="pred-x", run_id="run-x", packet_hash="a" * 64, spec_id="dm-v1",
                            question_spec_hash="b" * 64, question_id="q1", question_type="noul",
                            serving_model_id="glide_ro27", retention_header="not-stored", request_id="req-x",
                            probs={"true": 0.9, "false": 0.1}, execution_mode="shadow",
                            thresholds_applied={"block_max": 0.15, "pass_min": 0.85}, hardened_decision="pass",
                            abstained=False, latency_ms=50.0, http_status=200, retry_count=0,
                            input_tokens=100, cost_microcents=4, extra={protected_key: "spoofed"},
                        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
