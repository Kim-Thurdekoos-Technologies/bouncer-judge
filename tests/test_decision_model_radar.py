#!/usr/bin/env python3
"""Offline unit tests for hard_case_radar.py (#109)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
RADAR_SCRIPT = DM_DIR / "hard_case_radar.py"
sys.path.insert(0, str(DM_DIR))

import arena  # noqa: E402
import arena_loop  # noqa: E402
import calibration  # noqa: E402
import hard_case_radar as radar  # noqa: E402
import telemetry  # noqa: E402


def _run_cli(args: list[str], *, env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, "-B", str(RADAR_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=run_env,
        cwd=str(REPO_ROOT),
    )


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for rec in records:
            handle.write(json.dumps(rec, sort_keys=True) + "\n")


def _sample_tuning_streams(base_dir: Path) -> Path:
    """Create canonical tuning-only telemetry streams covering all 4 fragility tiers + healthy case."""
    writer = telemetry.TelemetryWriter(base_dir)
    common_inf = dict(
        run_id="run-radar-1",
        spec_id="mutant-triage-v1",
        question_spec_hash="hash-spec-1",
        question_id="classify_surviving_mutant",
        question_type="choice",
        serving_model_id="glide_ro27",
        retention_header="not-stored",
        execution_mode="calibration_offline",
        thresholds_applied={"block_max": 0.15, "pass_min": 0.85},
        latency_ms=10.0,
        http_status=200,
        retry_count=0,
        input_tokens=100,
        cost_microcents=10,
    )
    # 1. Permutation flip case (canonical + shuffled)
    writer.record_inference(
        prediction_id="cal:case-flip:canonical", packet_hash="pkt-flip", request_id="req-1",
        probs={"real_gap": 0.60, "equivalent_mutant": 0.35, "uncertain": 0.05},
        hardened_decision="block", abstained=False,
        extra={"case_id": "case-flip", "category": "mutant-triage", "split": "tuning", "tier": "public", "kind": "pos", "expected_band": "block", "expected_choice": "real_gap", "predicted_band": "block", "predicted_choice": "real_gap", "variant": "canonical"},
        **common_inf,
    )
    writer.record_inference(
        prediction_id="cal:case-flip:shuffled", packet_hash="pkt-flip-s", request_id="req-1s",
        probs={"real_gap": 0.30, "equivalent_mutant": 0.65, "uncertain": 0.05},
        hardened_decision="pass", abstained=False,
        extra={"case_id": "case-flip", "category": "mutant-triage", "split": "tuning", "tier": "public", "kind": "pos", "expected_band": "block", "expected_choice": "real_gap", "predicted_band": "pass", "predicted_choice": "equivalent_mutant", "variant": "shuffled"},
        **common_inf,
    )
    # Two duplicate control events for case-flip to prove deduplication & max delta_prob_l1 merge
    writer.record_control(
        control_event_id="shuffle:case-flip:1", prediction_id="cal:case-flip:shuffled", baseline_prediction_id="cal:case-flip:canonical",
        run_id="run-radar-1", control_kind="option_order_shuffle", perturbation_spec_hash="p1", expected_relation="invariant",
        delta_prob_l1=0.12, decision_flipped=True, relation_satisfied=False,
        extra={"case_id": "case-flip", "category": "mutant-triage", "split": "tuning", "tier": "public", "shuffled_band": "pass", "shuffled_choice": "equivalent_mutant", "permutations_tested": 2, "flipped_permutations": 1},
    )
    writer.record_control(
        control_event_id="shuffle:case-flip:2", prediction_id="cal:case-flip:shuffled", baseline_prediction_id="cal:case-flip:canonical",
        run_id="run-radar-1", control_kind="option_order_shuffle", perturbation_spec_hash="p2", expected_relation="invariant",
        delta_prob_l1=0.28, decision_flipped=False, relation_satisfied=True,
        extra={"case_id": "case-flip", "category": "mutant-triage", "split": "tuning", "tier": "public", "shuffled_band": "block", "shuffled_choice": "real_gap", "permutations_tested": 2, "flipped_permutations": 0},
    )

    # 2. High L1 shift without flip
    writer.record_inference(
        prediction_id="cal:case-high-l1:canonical", packet_hash="pkt-l1", request_id="req-2",
        probs={"real_gap": 0.90, "equivalent_mutant": 0.08, "uncertain": 0.02},
        hardened_decision="block", abstained=False,
        extra={"case_id": "case-high-l1", "category": "mutant-triage", "split": "tuning", "tier": "public", "expected_band": "block", "predicted_band": "block", "predicted_choice": "real_gap", "variant": "canonical"},
        **common_inf,
    )
    writer.record_control(
        control_event_id="shuffle:case-high-l1", prediction_id="cal:case-high-l1:shuffled", baseline_prediction_id="cal:case-high-l1:canonical",
        run_id="run-radar-1", control_kind="option_order_shuffle", perturbation_spec_hash="p3", expected_relation="invariant",
        delta_prob_l1=0.45, decision_flipped=False, relation_satisfied=True,
        extra={"case_id": "case-high-l1", "category": "mutant-triage", "split": "tuning", "tier": "public", "shuffled_band": "block", "shuffled_choice": "real_gap"},
    )

    # 3. Human override disagreement (no flip, low L1)
    writer.record_inference(
        prediction_id="cal:case-override:canonical", packet_hash="pkt-ovr", request_id="req-3",
        probs={"real_gap": 0.92, "equivalent_mutant": 0.06, "uncertain": 0.02},
        hardened_decision="block", abstained=False,
        extra={"case_id": "case-override", "category": "mutant-triage", "split": "tuning", "tier": "public", "expected_band": "block", "predicted_band": "block", "predicted_choice": "real_gap", "variant": "canonical"},
        **common_inf,
    )
    writer.record_outcome(
        outcome_id="out-ovr-1", prediction_id="cal:case-override:canonical", repo="org/repo", pr_number=42,
        head_sha="a" * 40, label_source="human_override", label_value="pass", label_reliability=0.95, reason_code="false_positive_confirmed",
    )

    # 4. Low-margin / uncertain under-calibrated case
    writer.record_inference(
        prediction_id="cal:case-low-margin:canonical", packet_hash="pkt-low", request_id="req-4",
        probs={"real_gap": 0.48, "equivalent_mutant": 0.44, "uncertain": 0.08},
        hardened_decision="unsure", abstained=True,
        extra={"case_id": "case-low-margin", "category": "mutant-triage", "split": "tuning", "tier": "public", "expected_band": "block", "predicted_band": "unsure", "predicted_choice": "real_gap", "variant": "canonical"},
        **common_inf,
    )

    # 5. Healthy benign case (human outcome agrees; low L1; high margin)
    writer.record_inference(
        prediction_id="cal:case-healthy:canonical", packet_hash="pkt-ok", request_id="req-5",
        probs={"real_gap": 0.96, "equivalent_mutant": 0.03, "uncertain": 0.01},
        hardened_decision="block", abstained=False,
        extra={"case_id": "case-healthy", "category": "mutant-triage", "split": "tuning", "tier": "public", "expected_band": "block", "predicted_band": "block", "predicted_choice": "real_gap", "variant": "canonical"},
        **common_inf,
    )
    writer.record_control(
        control_event_id="shuffle:case-healthy", prediction_id="cal:case-healthy:shuffled", baseline_prediction_id="cal:case-healthy:canonical",
        run_id="run-radar-1", control_kind="option_order_shuffle", perturbation_spec_hash="p5", expected_relation="invariant",
        delta_prob_l1=0.02, decision_flipped=False, relation_satisfied=True,
        extra={"case_id": "case-healthy", "category": "mutant-triage", "split": "tuning", "tier": "public", "shuffled_band": "block", "shuffled_choice": "real_gap"},
    )
    writer.record_outcome(
        outcome_id="out-ok-1", prediction_id="cal:case-healthy:canonical", repo="org/repo", pr_number=43,
        head_sha="b" * 40, label_source="human_review", label_value="block", label_reliability=1.0, reason_code="confirmed",
    )
    return base_dir


class HardCaseRadarTests(unittest.TestCase):
    def test_fragility_score_strict_tier_hierarchy(self) -> None:
        s_flip_min = radar.compute_fragility_score(decision_flipped=True, delta_prob_l1=0.0)
        s_l1_max = radar.compute_fragility_score(
            decision_flipped=False, delta_prob_l1=2.0, human_override=True, label_reliability=1.0,
            margin=0.0, uncertain_undercalibrated=True,
        )
        s_l1_min = radar.compute_fragility_score(delta_prob_l1=0.20)
        s_ovr_max = radar.compute_fragility_score(
            delta_prob_l1=0.199, human_override=True, label_reliability=1.0, margin=0.0, uncertain_undercalibrated=True,
        )
        s_ovr_min = radar.compute_fragility_score(human_override=True, label_reliability=0.0)
        s_low_max = radar.compute_fragility_score(delta_prob_l1=0.199, margin=0.0, uncertain_undercalibrated=True)
        s_low_min = radar.compute_fragility_score(margin=0.25)
        s_healthy = radar.compute_fragility_score(delta_prob_l1=0.05, margin=0.80)

        self.assertGreater(s_flip_min, s_l1_max)
        self.assertGreater(s_l1_min, s_ovr_max)
        self.assertGreater(s_ovr_min, s_low_max)
        self.assertGreater(s_low_min, s_healthy)

        # Mapping form matches keyword form
        self.assertEqual(
            radar.compute_fragility_score({"decision_flipped": True, "delta_prob_l1": 0.30, "permutations_tested": 2, "flipped_permutations": 1}),
            radar.compute_fragility_score(decision_flipped=True, delta_prob_l1=0.30, permutations_tested=2, flipped_permutations=1),
        )
        # Invalid inputs fail closed with RadarInputError (exit 2)
        for bad in ({"delta_prob_l1": -0.1}, {"delta_prob_l1": 2.5}, {"delta_prob_l1": float("nan")}, {"delta_prob_l1": True}, {"delta_prob_l1": False}, {"margin": 1.2}):
            with self.assertRaises(radar.RadarInputError) as ctx:
                radar.compute_fragility_score(bad)
            self.assertEqual(ctx.exception.exit_code, 2)

    def test_stream_joins_deduplication_and_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = _sample_tuning_streams(Path(tmp) / "telemetry")
            streams = radar.load_telemetry_streams(tdir)
            pack = radar.build_nomination_pack(streams, min_l1_shift=0.20, top_k=10)

            self.assertEqual(pack["review_status"], "pending_human_review")
            self.assertIs(pack["auto_committed"], False)
            # 5 distinct canonical cases (shuffled inference did NOT spawn a 6th!)
            self.assertEqual(pack["total_events_scanned"], 5)
            # 4 hard cases matched (case-healthy excluded even though it had a confirming outcome)
            self.assertEqual(pack["total_candidates_matched"], 4)
            ids = [n["case_id"] for n in pack["nominations"]]
            self.assertEqual(ids, ["case-flip", "case-high-l1", "case-override", "case-low-margin"])

            flip_nom = pack["nominations"][0]
            self.assertTrue(flip_nom["decision_flipped"])
            self.assertAlmostEqual(flip_nom["delta_prob_l1"], 0.28, places=6)
            self.assertEqual(flip_nom["observation_count"], 3)  # 1 canonical inference + 2 controls
            self.assertEqual(flip_nom["sources"], ["controls", "inferences"])
            self.assertEqual(flip_nom["review_status"], "pending_human_review")
            self.assertIs(flip_nom["auto_committed"], False)

            ovr_nom = pack["nominations"][2]
            self.assertTrue(ovr_nom["human_override"])
            self.assertEqual(ovr_nom["human_label"], "pass")
            self.assertIn("human_override_disagreement", ovr_nom["reasons"])

            low_nom = pack["nominations"][3]
            self.assertIn("low_margin", low_nom["reasons"])
            self.assertIn("uncertain_undercalibrated", low_nom["reasons"])

            # top-k truncation
            pack_top2 = radar.build_nomination_pack(streams, min_l1_shift=0.20, top_k=2)
            self.assertEqual(len(pack_top2["nominations"]), 2)
            self.assertEqual(pack_top2["total_candidates_matched"], 4)

    def test_tuning_arena_bundle_and_three_tier_firewall_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = _sample_tuning_streams(Path(tmp) / "telemetry")
            streams = radar.load_telemetry_streams(tdir)
            bundle = radar.build_tuning_arena_diagnostics(streams, min_l1_shift=0.20, top_k=10)
            self.assertEqual(bundle["split"], "tuning")
            self.assertEqual(bundle["tier"], "public")
            self.assertEqual([d["case_id"] for d in bundle["diagnostics"]], ["case-flip", "case-high-l1", "case-override", "case-low-margin"])
            arena.assert_no_forbidden_split_metadata(bundle)
            arena_loop.assert_diagnostic_cases_allowed(bundle["diagnostics"])

            # Direct firewall refusals (held_out, private_lockbox, is_private, source_split, unspecified, merge-laundering)
            bad_cases: list[list[dict[str, Any]]] = [
                [{"case_id": "ho-1", "split": "held_out", "tier": "public", "delta_prob_l1": 0.0}],
                [{"case_id": "pl-1", "split": "tuning", "tier": "private_lockbox", "delta_prob_l1": 0.4}],
                [{"case_id": "ip-1", "split": "tuning", "tier": "public", "is_private": True, "delta_prob_l1": 0.4}],
                [{"case_id": "ss-1", "split": "tuning", "tier": "public", "source_split": "held_out", "delta_prob_l1": 0.4}],
                [{"case_id": "ns-1", "tier": "public", "delta_prob_l1": 0.4}],
                [
                    {"case_id": "launder-1", "split": "tuning", "tier": "public", "delta_prob_l1": 0.4},
                    {"case_id": "launder-1", "split": "held_out", "tier": "public", "delta_prob_l1": 0.1},
                ],
                [
                    {"case_id": "launder-2", "split": "tuning", "tier": "public", "source_split": "tuning", "delta_prob_l1": 0.05},
                    {"case_id": "launder-2", "split": "tuning", "tier": "public", "source_split": "held_out", "delta_prob_l1": 0.85, "decision_flipped": True},
                ],
                [
                    {"case_id": "launder-3", "split": "tuning", "tier": "public", "delta_prob_l1": 0.05},
                    {"case_id": "launder-3", "split": "tuning", "tier": "public", "meta": {"split": "held_out"}, "delta_prob_l1": 0.85},
                ],
            ]
            for payload in bad_cases:
                with self.assertRaises(radar.RadarPolicyError) as ctx:
                    radar.build_tuning_arena_diagnostics(payload)
                self.assertEqual(ctx.exception.exit_code, 3)

            # Malformed CalibrationReport fields fail closed with RadarInputError (exit 2)
            for bad_rep in (
                {"case_summaries": "corrupt", "tuning_sensitivity_radar": []},
                {"case_summaries": [123], "tuning_sensitivity_radar": []},
                {"case_summaries": [], "tuning_sensitivity_radar": [], "private_count": "bad"},
            ):
                with self.assertRaises(radar.RadarInputError) as ctx:
                    radar.build_tuning_arena_diagnostics(None, calibration_report=bad_rep)
                self.assertEqual(ctx.exception.exit_code, 2)

            # CalibrationReport with held_out or private_count > 0 refused on Arena export (exit 3), allowed on nomination pack
            ho_report = {
                "public_count": 1, "private_count": 0, "tuning_sensitivity_radar": [],
                "case_summaries": [{"case_id": "ho-rep", "category": "mutant-triage", "split": "held_out", "tier": "public", "shuffle_flipped": True, "shuffle_delta_l1": 0.5}],
            }
            nom = radar.build_nomination_pack(None, calibration_report=ho_report)
            self.assertEqual(nom["nominations"][0]["suggested_target_tier"], "tier2_private_lockbox")
            with self.assertRaises(radar.RadarPolicyError) as ctx:
                radar.build_tuning_arena_diagnostics(None, calibration_report=ho_report)
            self.assertEqual(ctx.exception.exit_code, 3)

            priv_report = {"public_count": 1, "private_count": 2, "tuning_sensitivity_radar": [], "case_summaries": []}
            with self.assertRaises(radar.RadarPolicyError) as ctx:
                radar.build_tuning_arena_diagnostics(None, calibration_report=priv_report)
            self.assertEqual(ctx.exception.exit_code, 3)

    def test_cli_refuses_held_out_and_private_lockbox_arena_export_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tel"
            _write_jsonl(tdir / "controls.jsonl", [
                {"control_event_id": "c1", "prediction_id": "p1s", "baseline_prediction_id": "p1", "delta_prob_l1": 0.4, "decision_flipped": True, "case_id": "ho-cli", "split": "held_out", "tier": "public"},
            ])
            out_arena = Path(tmp) / "out" / "arena.json"
            proc = _run_cli(["--telemetry-dir", str(tdir), "--out-arena-diagnostics", str(out_arena)])
            self.assertEqual(proc.returncode, 3)
            self.assertFalse(out_arena.exists())

            # private_lockbox also exits 3 and writes nothing
            tdir2 = Path(tmp) / "tel2"
            _write_jsonl(tdir2 / "controls.jsonl", [
                {"control_event_id": "c2", "prediction_id": "p2s", "baseline_prediction_id": "p2", "delta_prob_l1": 0.4, "decision_flipped": True, "case_id": "pl-cli", "split": "tuning", "tier": "private_lockbox"},
            ])
            proc2 = _run_cli(["--telemetry-dir", str(tdir2), "--out-arena-diagnostics", str(out_arena)])
            self.assertEqual(proc2.returncode, 3)
            self.assertFalse(out_arena.exists())

            # Nomination pack alone succeeds on held_out (pending human review, mode 0600)
            out_nom = Path(tmp) / "out_nom" / "nominations.json"
            proc3 = _run_cli(["--telemetry-dir", str(tdir), "--out-nominations", str(out_nom)])
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            self.assertEqual(stat.S_IMODE(out_nom.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_nom.parent.stat().st_mode), 0o700)
            loaded = json.loads(out_nom.read_text(encoding="utf-8"))
            self.assertEqual(loaded["review_status"], "pending_human_review")
            self.assertIs(loaded["auto_committed"], False)

    def test_symlink_refusals_on_inputs_and_outputs_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_tel = _sample_tuning_streams(root / "real_tel")
            sym_tel = root / "sym_tel"
            sym_tel.symlink_to(real_tel)

            # Symlinked telemetry dir
            proc = _run_cli(["--telemetry-dir", str(sym_tel)])
            self.assertEqual(proc.returncode, 3)

            # Symlinked stream file inside real telemetry dir
            tel_bad_file = root / "tel_bad_file"
            tel_bad_file.mkdir()
            (tel_bad_file / "controls.jsonl").symlink_to(real_tel / "controls.jsonl")
            proc_file = _run_cli(["--telemetry-dir", str(tel_bad_file)])
            self.assertEqual(proc_file.returncode, 3)

            # Symlinked optional outcomes.jsonl also refused
            tel_bad_out = root / "tel_bad_out"
            tel_bad_out.mkdir()
            (tel_bad_out / "controls.jsonl").write_text((real_tel / "controls.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
            (tel_bad_out / "outcomes.jsonl").symlink_to(real_tel / "outcomes.jsonl")
            proc_out = _run_cli(["--telemetry-dir", str(tel_bad_out)])
            self.assertEqual(proc_out.returncode, 3)

            # Symlinked calibration report
            rep = root / "report.json"
            rep.write_text(json.dumps({"tuning_sensitivity_radar": [], "case_summaries": []}), encoding="utf-8")
            sym_rep = root / "sym_report.json"
            sym_rep.symlink_to(rep)
            proc_rep = _run_cli(["--calibration-report", str(sym_rep)])
            self.assertEqual(proc_rep.returncode, 3)

            # Symlinked output file target
            decoy = root / "decoy.json"
            decoy.write_text("KEEP", encoding="utf-8")
            out_dir = root / "out"
            out_dir.mkdir()
            sym_out = out_dir / "nom.json"
            sym_out.symlink_to(decoy)
            proc_w = _run_cli(["--telemetry-dir", str(real_tel), "--out-nominations", str(sym_out)])
            self.assertEqual(proc_w.returncode, 3)
            self.assertEqual(decoy.read_text(encoding="utf-8"), "KEEP")

            # Symlinked output parent dir
            sym_parent = root / "sym_out_dir"
            sym_parent.symlink_to(out_dir)
            proc_wp = _run_cli(["--telemetry-dir", str(real_tel), "--out-nominations", str(sym_parent / "nom2.json")])
            self.assertEqual(proc_wp.returncode, 3)

    def test_forbidden_keys_local_real_and_privacy_scan_refusals_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Forbidden telemetry keys + patch + local_real data_tier
            for bad_key in ("raw_diff", "diff_text", "api_key", "fastino_api_key", "secret", "prompt_text", "patch"):
                tdir = root / f"fk_{bad_key}"
                _write_jsonl(tdir / "controls.jsonl", [
                    {"control_event_id": "c1", "delta_prob_l1": 0.4, "decision_flipped": True, "nested": {bad_key.upper(): "leak"}},
                ])
                proc = _run_cli(["--telemetry-dir", str(tdir)])
                self.assertEqual(proc.returncode, 3, f"expected exit 3 for forbidden key {bad_key}")

            tdir_lr = root / "local_real"
            _write_jsonl(tdir_lr / "inferences.jsonl", [
                {"prediction_id": "p1", "case_id": "c1", "data_tier": "local_real", "abstained": True},
            ])
            self.assertEqual(_run_cli(["--telemetry-dir", str(tdir_lr)]).returncode, 3)

            # Secret inside normal string value blocked by privacy.scan_outbound_bytes BEFORE writing file
            fake_secret = "fast_" + "sk_" + "radar_privacy_block_001"
            tdir_sec = root / "secret_val"
            _write_jsonl(tdir_sec / "controls.jsonl", [
                {"control_event_id": "c1", "case_id": fake_secret, "split": "tuning", "tier": "public", "delta_prob_l1": 0.5, "decision_flipped": True},
            ])
            out_file = root / "never_created" / "nom.json"
            proc_sec = _run_cli(["--telemetry-dir", str(tdir_sec), "--out-nominations", str(out_file)])
            self.assertEqual(proc_sec.returncode, 3)
            self.assertFalse(out_file.exists())

    def test_control_bank_and_private_lockbox_write_refusals_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = _sample_tuning_streams(root / "tel")
            fake_home = root / "home"
            fake_lockbox = fake_home / ".config" / "bouncer-judge" / "private-eval"
            fake_lockbox.mkdir(parents=True, mode=0o700)
            custom_priv = root / "custom-lockbox"
            custom_priv.mkdir(mode=0o700)

            # 1. Direct repo evals/controls/
            target_controls = REPO_ROOT / "evals" / "controls" / "should-never-exist.json"
            proc1 = _run_cli(["--telemetry-dir", str(tdir), "--out-nominations", str(target_controls)])
            self.assertEqual(proc1.returncode, 3)
            self.assertFalse(target_controls.exists())

            # 2. Relative traversal into evals/controls/
            proc2 = _run_cli(["--telemetry-dir", str(tdir), "--out-arena-diagnostics", "evals/controls/../controls/sneaky.json"])
            self.assertEqual(proc2.returncode, 3)
            self.assertFalse((REPO_ROOT / "evals" / "controls" / "sneaky.json").exists())

            # 3. Default ~/.config/bouncer-judge/private-eval/
            target_home_lb = fake_lockbox / "nom.json"
            proc3 = _run_cli(
                ["--telemetry-dir", str(tdir), "--out-nominations", str(target_home_lb)],
                env={"HOME": str(fake_home)},
            )
            self.assertEqual(proc3.returncode, 3)
            self.assertFalse(target_home_lb.exists())

            # 4. Explicit --private-dir
            target_custom_lb = custom_priv / "sub" / "nom.json"
            proc4 = _run_cli(["--telemetry-dir", str(tdir), "--private-dir", str(custom_priv), "--out-nominations", str(target_custom_lb)])
            self.assertEqual(proc4.returncode, 3)
            self.assertFalse(target_custom_lb.exists())

    def test_cli_end_to_end_outputs_0600_self_test_and_calibration_integration(self) -> None:
        # --self-test passes cleanly
        st = _run_cli(["--self-test"])
        self.assertEqual(st.returncode, 0, st.stderr)
        self.assertTrue(json.loads(st.stdout)["ok"])

        # Missing input or empty-string CLI path flags exit 2
        self.assertEqual(_run_cli([]).returncode, 2)
        self.assertEqual(_run_cli(["--telemetry-dir", ""]).returncode, 2)
        self.assertEqual(_run_cli(["--telemetry-dir", str(REPO_ROOT), "--out-arena-diagnostics", ""]).returncode, 2)
        self.assertEqual(_run_cli(["--telemetry-dir", str(REPO_ROOT), "--private-dir", ""]).returncode, 2)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = _sample_tuning_streams(root / "tel")
            # Tuning-only calibration report merged with telemetry
            rep_path = root / "cal_report.json"
            rep_path.write_text(json.dumps({
                "public_count": 1, "private_count": 0,
                "tuning_sensitivity_radar": [
                    {"case_id": "case-flip", "category": "mutant-triage", "split": "tuning", "tier": "public", "delta_prob_l1": 0.35, "decision_flipped": True, "permutations_tested": 3, "flipped_permutations": 2},
                ],
                "case_summaries": [],
            }), encoding="utf-8")

            out_nom = root / "artifacts" / "nominations.json"
            out_arena = root / "artifacts" / "arena_diag.json"
            priv_dir = root / "lockbox"
            priv_dir.mkdir(mode=0o700)

            proc = _run_cli([
                "--telemetry-dir", str(tdir),
                "--calibration-report", str(rep_path),
                "--min-l1-shift", "0.20",
                "--top-k", "3",
                "--private-dir", str(priv_dir),
                "--out-nominations", str(out_nom),
                "--out-arena-diagnostics", str(out_arena),
            ])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["nominations_count"], 3)
            self.assertEqual(summary["arena_diagnostics_count"], 3)

            self.assertEqual(stat.S_IMODE(out_nom.parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(out_nom.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(out_arena.stat().st_mode), 0o600)

            nom_data = json.loads(out_nom.read_text(encoding="utf-8"))
            arena_data = json.loads(out_arena.read_text(encoding="utf-8"))
            self.assertEqual(nom_data["review_status"], "pending_human_review")
            self.assertIs(nom_data["auto_committed"], False)
            # Deduplicated case-flip absorbed max delta_prob_l1=0.35 from calibration_report
            self.assertEqual(nom_data["nominations"][0]["case_id"], "case-flip")
            self.assertAlmostEqual(nom_data["nominations"][0]["delta_prob_l1"], 0.35, places=6)
            self.assertEqual(arena_data["split"], "tuning")
            self.assertEqual(arena_data["tier"], "public")
            arena_loop.assert_diagnostic_cases_allowed(arena_data["diagnostics"])

            # Verify live offline calibration.py telemetry output is cleanly consumable
            cal_tel = root / "cal_tel"
            cal_report = calibration.evaluate_calibration(mode="offline", telemetry=telemetry.TelemetryWriter(cal_tel))
            cal_streams = radar.load_telemetry_streams(cal_tel)
            cal_nom = radar.build_nomination_pack(cal_streams, calibration_report=cal_report.to_dict())
            self.assertEqual(cal_nom["review_status"], "pending_human_review")
            self.assertIs(cal_nom["auto_committed"], False)
            # Real calibration bank has held_out cases, so Arena export MUST fail closed (exit 3)
            with self.assertRaises(radar.RadarPolicyError) as ctx:
                radar.build_tuning_arena_diagnostics(cal_streams, calibration_report=cal_report.to_dict())
            self.assertEqual(ctx.exception.exit_code, 3)


if __name__ == "__main__":
    unittest.main()
