#!/usr/bin/env python3
"""Offline unit tests for ArenaBackend protocol, CLI adapters, Role 6, and FrontierApiBackend (#97)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
DM_DIR = REPO_ROOT / "actions" / "decision-model"
if str(DM_DIR) not in sys.path:
    sys.path.insert(0, str(DM_DIR))

import arena  # noqa: E402
import arena_backends as backends  # noqa: E402
import privacy  # noqa: E402

SIMPLE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["answer"],
    "properties": {"answer": {"type": "string", "minLength": 1}},
}


def _local_env() -> dict[str, str]:
    return {
        arena.URL_ENV_VAR: "http://127.0.0.1:8080",
        arena.MODEL_ENV_VAR: "qwen4-32b-instruct",
        arena.API_KEY_ENV_VAR: "_".join(["arena", "unit", "stub", "tok"]),
    }


def _sample_spec(spec_id: str = "critique-target-v1") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "spec_id": spec_id,
        "category_slot": "scope-discipline",
        "lifecycle": "experimental",
        "calibrated_model": arena.PINNED_SERVING_MODEL,
        "phase": "post_deterministic_ci",
        "deterministic_preconditions": ["deterministic_ci_checks_green"],
        "why_not_deterministic": "Requires semantic alignment check.",
        "short_circuit_when": [{"condition": "deterministic_prerequisites_failed", "verdict": "block"}],
        "state_slice": {"include": ["policy", "diff_summary", "pr_title"], "untrusted_fields": ["pr_title"], "max_packet_tokens": 4000},
        "policy": {
            "rubric": "Block unrelated edits outside stated PR scope.",
            "positive_example": "PR edits only parser.rs.",
            "negative_example": "PR also edits CI workflow.",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        },
        "shape": "single_noul",
        "questions": [{
            "id": "within_scope",
            "type": "noul",
            "instructions": "Are all changed hunks within scope?",
            "true_means": "in scope",
            "false_means": "scope creep",
            "thresholds": {"block_max": 0.15, "pass_min": 0.85},
        }],
        "tree": None,
        "aggregation": "single",
        "lineage": {},
        "control_refs": [],
    }


def _chat_http_resp(obj: dict[str, Any]) -> arena.ArenaTransportResponse:
    body = json.dumps({"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(obj, sort_keys=True)}}]}).encode("utf-8")
    return arena.ArenaTransportResponse(status=200, headers=(), body=body)


class TestProtocolAndFirewalls(unittest.TestCase):
    def test_protocol_conformance_and_properties(self) -> None:
        local = arena.LocalOpenAIBackend(env=_local_env(), transport=lambda *a: _chat_http_resp({"answer": "ok"}))
        self.assertIsInstance(local, arena.ArenaBackend)
        self.assertEqual(local.provider_kind, "local_openai")
        self.assertEqual(local.model_id, "qwen4-32b-instruct")
        self.assertEqual(local.allowed_data_tiers, frozenset({arena.DATA_TIER_LOCAL_REAL, arena.DATA_TIER_EXTERNAL_SANITIZED}))

        facade = arena.LocalArenaClient(env=_local_env(), transport=lambda *a: _chat_http_resp({"answer": "ok"}))
        self.assertIsInstance(facade, arena.ArenaBackend)
        self.assertIsInstance(facade.backend, arena.LocalOpenAIBackend)
        self.assertIsInstance(facade.runner, arena.ArenaRoleRunner)
        self.assertEqual(facade.model, "qwen4-32b-instruct")
        self.assertEqual(facade.api_base, "http://127.0.0.1:8080/v1")
        self.assertIsNone(facade.proxy_url)

        for cli in ("agy", "claude", "codex"):
            be = backends.CliArenaBackend(cli, model="frontier-x")
            self.assertIsInstance(be, arena.ArenaBackend)
            self.assertEqual(be.provider_kind, f"cli:{cli}")
            self.assertEqual(be.model_id, f"{cli}:frontier-x")
            self.assertEqual(be.allowed_data_tiers, frozenset({arena.DATA_TIER_EXTERNAL_SANITIZED}))
            self.assertEqual(backends.CliArenaBackend(cli).model_id, cli)

        for prov in ("anthropic", "openai", "gemini"):
            api = backends.FrontierApiBackend(provider=prov, model="m-1")
            self.assertIsInstance(api, arena.ArenaBackend)
            self.assertEqual(api.provider_kind, f"api:{prov}")
            self.assertEqual(api.model_id, f"{prov}:m-1")
            self.assertEqual(api.allowed_data_tiers, frozenset({arena.DATA_TIER_EXTERNAL_SANITIZED}))

    def test_validate_data_tier_and_local_refuses_held_out(self) -> None:
        self.assertEqual(arena.validate_data_tier(arena.DATA_TIER_LOCAL_REAL, arena.VALID_DATA_TIERS), arena.DATA_TIER_LOCAL_REAL)
        self.assertEqual(arena.validate_data_tier(arena.DATA_TIER_EXTERNAL_SANITIZED, {arena.DATA_TIER_EXTERNAL_SANITIZED}), arena.DATA_TIER_EXTERNAL_SANITIZED)

        for bad in ("", " ", "held_out", "HELD_OUT", "private_lockbox", "private", "lockbox", "unknown", " local_real ", None, 123):
            with self.assertRaises(arena.ArenaPolicyError) as ctx:
                arena.validate_data_tier(bad, arena.VALID_DATA_TIERS)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.exit_code, 3)
            self.assertEqual(ctx.exception.error_code, "disallowed_data_tier")

        # Even if caller erroneously puts held_out in allowed_data_tiers, validate_data_tier still fails closed
        with self.assertRaises(arena.ArenaPolicyError) as ctx_force:
            arena.validate_data_tier("held_out", frozenset({"held_out"}))
        self.assertEqual(ctx_force.exception.error_code, "disallowed_data_tier")

        called = False

        def _never_called(*args: Any) -> arena.ArenaTransportResponse:
            nonlocal called
            called = True
            return _chat_http_resp({"answer": "ok"})

        local = arena.LocalOpenAIBackend(env=_local_env(), transport=_never_called)
        for bad_tier in (arena.DATA_TIER_HELD_OUT, arena.DATA_TIER_PRIVATE_LOCKBOX):
            with self.assertRaises(arena.ArenaPolicyError) as ctx_l:
                local.chat_json(
                    system_prompt="s", user_prompt="u", schema_name="t",
                    json_schema=SIMPLE_SCHEMA, temperature=0.0, data_tier=bad_tier,
                )
            self.assertEqual(ctx_l.exception.exit_code, 3)
            self.assertEqual(ctx_l.exception.error_code, "disallowed_data_tier")
        self.assertFalse(called)

    def test_assert_no_forbidden_split_metadata(self) -> None:
        # Allowed diagnostic splits and falsy private flags pass
        arena.assert_no_forbidden_split_metadata([
            {"split": "tuning", "is_private": False, "nested": {"source_split": "sparring", "data_tier": "external_sanitized"}},
            {"split": "synthetic", "lockbox": False, "tier": "sanitized_public"},
        ])

        bad_payloads = [
            {"split": "held_out"},
            {"split": "HELD_OUT"},
            {"split": "private"},
            {"split": "private_lockbox"},
            {"split": "lockbox"},
            {"split": "test"},
            {"split": None},
            {"split": 42},
            {"source_split": "eval"},
            {"nested": [{"tier": "my_private_pool"}]},
            {"nested": [{"source_tier": "lockbox_v1"}]},
            {"data_tier": "private_lockbox"},
            {"is_private": True},
            {"private_lockbox": 1},
            {"lockbox": "yes"},
        ]
        for payload in bad_payloads:
            with self.assertRaises(arena.ArenaPolicyError) as ctx:
                arena.assert_no_forbidden_split_metadata(payload)
            self.assertEqual(ctx.exception.exit_code, 3)
            self.assertEqual(ctx.exception.error_code, "forbidden_split", f"payload={payload!r}")


class TestArenaRoleRunnerAndRole6(unittest.TestCase):
    def test_role1_dead_ends_summary_optional_and_firewalled(self) -> None:
        captured: list[dict[str, Any]] = []

        def _transport(m: str, u: str, b: bytes | None, h: Mapping[str, str], t: float) -> arena.ArenaTransportResponse:
            captured.append(json.loads(b.decode("utf-8")) if b else {})
            return _chat_http_resp({"candidates": [_sample_spec("alien-1")]})

        runner = arena.ArenaRoleRunner(arena.LocalOpenAIBackend(env=_local_env(), transport=_transport))
        self.assertEqual(runner.provider_kind, "local_openai")
        self.assertEqual(runner.model_id, "qwen4-32b-instruct")

        # Without dead_ends_summary -> exact legacy user_prompt keys
        runner.generate_alien_questions(failure_mode="scope", pr_context_summary="ctx", count=1)
        prompt_no_de = json.loads(captured[0]["messages"][1]["content"])
        self.assertEqual(set(prompt_no_de.keys()), {"failure_mode", "pr_context_summary", "count"})

        # With allowed dead_ends_summary -> included in prompt
        runner.generate_alien_questions(
            failure_mode="scope", pr_context_summary="ctx", count=1,
            dead_ends_summary=[{"spec_id": "old-1", "split": "tuning", "reason": "high fp"}],
        )
        prompt_with_de = json.loads(captured[1]["messages"][1]["content"])
        self.assertIn("dead_ends_summary", prompt_with_de)
        self.assertEqual(prompt_with_de["dead_ends_summary"][0]["spec_id"], "old-1")

        # Forbidden split inside dead_ends_summary -> refused BEFORE backend call
        calls_before = len(captured)
        with self.assertRaises(arena.ArenaPolicyError) as ctx:
            runner.generate_alien_questions(
                failure_mode="scope", pr_context_summary="ctx", count=1,
                dead_ends_summary=[{"spec_id": "old-2", "split": "held_out"}],
            )
        self.assertEqual(ctx.exception.error_code, "forbidden_split")
        self.assertEqual(len(captured), calls_before)

    def test_role6_critique_and_refine_happy_path_and_firewalls(self) -> None:
        refined = _sample_spec("critique-refined-v2")
        response_obj = {
            "critique_summary": "Rubric missed multi-file test edits.",
            "failure_root_causes": ["Overly broad phrasing on test helpers"],
            "refined_spec": refined,
            "expected_fix_hypothesis": "Explicitly allow sibling unit test files.",
        }
        calls: list[dict[str, Any]] = []

        def _transport(m: str, u: str, b: bytes | None, h: Mapping[str, str], t: float) -> arena.ArenaTransportResponse:
            calls.append(json.loads(b.decode("utf-8")) if b else {})
            return _chat_http_resp(response_obj)

        cli = arena.LocalArenaClient(env=_local_env(), transport=_transport)
        out = cli.critique_and_refine_spec(
            target_spec=_sample_spec(),
            error_diagnostics=[
                {"case_id": "t1", "split": "tuning", "error": "false_positive"},
                {"case_id": "s1", "split": "synthetic", "error": "false_negative"},
                {"case_id": "sp1", "split": "sparring", "error": "prompt_injection"},
            ],
            dead_ends_summary=[{"spec_id": "dead-1", "split": "tuning", "note": "too strict"}],
        )
        self.assertEqual(out["refined_spec"]["spec_id"], "critique-refined-v2")
        self.assertEqual(calls[0]["response_format"]["json_schema"]["name"], "critique_and_refine_spec")
        self.assertEqual(calls[0]["temperature"], 0.6)

        # Reject empty error_diagnostics or non-mappings
        for bad_diag in ([], "not-a-list", ["not-a-mapping"]):
            with self.assertRaises(ValueError):
                cli.critique_and_refine_spec(target_spec=_sample_spec(), error_diagnostics=bad_diag)  # type: ignore[arg-type]

        # Hard refusal of missing split, held_out, private, private_lockbox, nested forbidden split
        calls_before = len(calls)
        bad_diag_sets = [
            [{"case_id": "c1", "error": "fp"}],  # missing split
            [{"case_id": "c1", "split": "held_out"}],
            [{"case_id": "c1", "split": "private"}],
            [{"case_id": "c1", "split": "private_lockbox"}],
            [{"case_id": "c1", "split": "lockbox"}],
            [{"case_id": "c1", "split": "tuning", "meta": {"source_split": "held_out"}}],
            [{"case_id": "c1", "split": "tuning", "is_private": True}],
        ]
        for diags in bad_diag_sets:
            with self.assertRaises(arena.ArenaPolicyError) as ctx:
                cli.critique_and_refine_spec(target_spec=_sample_spec(), error_diagnostics=diags)
            self.assertEqual(ctx.exception.exit_code, 3)
            self.assertEqual(ctx.exception.error_code, "forbidden_split")
        # Also forbidden metadata inside dead_ends_summary
        with self.assertRaises(arena.ArenaPolicyError) as ctx_de:
            cli.critique_and_refine_spec(
                target_spec=_sample_spec(),
                error_diagnostics=[{"case_id": "c1", "split": "tuning"}],
                dead_ends_summary=[{"meta": {"tier": "private_lockbox"}}],
            )
        self.assertEqual(ctx_de.exception.error_code, "forbidden_split")
        self.assertEqual(len(calls), calls_before)

        # Reject empty refined_spec with schema_violation
        empty_resp = {**response_obj, "refined_spec": {}}
        cli_empty = arena.LocalArenaClient(env=_local_env(), transport=lambda *a: _chat_http_resp(empty_resp))
        with self.assertRaises(arena.ArenaResponseError) as ctx_empty:
            cli_empty.critique_and_refine_spec(
                target_spec=_sample_spec(),
                error_diagnostics=[{"case_id": "c1", "split": "tuning"}],
            )
        self.assertEqual(ctx_empty.exception.exit_code, 4)
        self.assertEqual(ctx_empty.exception.error_code, "schema_violation")

        # Role 6 via ArenaRoleRunner + CliArenaBackend refuses data_tier="local_real" before spawn
        cli_spawned = False

        def _cli_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal cli_spawned
            cli_spawned = True
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"status": "SUCCESS", "structured_output": response_obj}), stderr="",
            )

        cli_runner = arena.ArenaRoleRunner(backends.CliArenaBackend("agy", runner=_cli_runner, which_fn=lambda _: "/opt/bin/agy"))
        with self.assertRaises(arena.ArenaPolicyError) as ctx_dt:
            cli_runner.critique_and_refine_spec(
                target_spec=_sample_spec(),
                error_diagnostics=[{"case_id": "c1", "split": "tuning"}],
                data_tier=arena.DATA_TIER_LOCAL_REAL,
            )
        self.assertEqual(ctx_dt.exception.error_code, "disallowed_data_tier")
        self.assertFalse(cli_spawned)

        # Role 6 via ArenaRoleRunner + CliArenaBackend succeeds on external_sanitized
        cli_out = cli_runner.critique_and_refine_spec(
            target_spec=_sample_spec(),
            error_diagnostics=[{"case_id": "c1", "split": "tuning"}],
            data_tier=arena.DATA_TIER_EXTERNAL_SANITIZED,
        )
        self.assertTrue(cli_spawned)
        self.assertEqual(cli_out["refined_spec"]["spec_id"], "critique-refined-v2")


class TestCliArenaBackend(unittest.TestCase):
    def test_constructor_validation_and_flag_injection_refusal(self) -> None:
        with self.assertRaises(arena.ArenaPolicyError) as ctx:
            backends.CliArenaBackend("bash")
        self.assertEqual(ctx.exception.exit_code, 3)
        self.assertEqual(ctx.exception.error_code, "unsupported_cli")

        for bad_opt in ("-p", "--model", "", "has space", "bad\nline", "bad\x00nul", "bad\ttab"):
            with self.assertRaises(arena.ArenaPolicyError) as ctx_m:
                backends.CliArenaBackend("agy", model=bad_opt)
            self.assertEqual(ctx_m.exception.error_code, "invalid_cli_option")
            with self.assertRaises(arena.ArenaPolicyError) as ctx_e:
                backends.CliArenaBackend("claude", effort=bad_opt)
            self.assertEqual(ctx_e.exception.error_code, "invalid_cli_option")

        for bad_t in (0, -5.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                backends.CliArenaBackend("agy", timeout_seconds=bad_t)  # type: ignore[arg-type]

    def test_healthcheck_resolution_and_missing_binary(self) -> None:
        be = backends.CliArenaBackend("codex", model="gpt-5", which_fn=lambda name: f"/usr/local/bin/{name}")
        res = be.healthcheck()
        self.assertEqual(res, {"ok": True, "provider_kind": "cli:codex", "cli": "codex", "binary": "/usr/local/bin/codex", "model_id": "codex:gpt-5"})

        be_missing = backends.CliArenaBackend("agy", which_fn=lambda _: None)
        with self.assertRaises(arena.ArenaResponseError) as ctx:
            be_missing.healthcheck()
        self.assertEqual(ctx.exception.exit_code, 4)
        self.assertEqual(ctx.exception.error_code, "cli_not_found")

    def test_agy_argv_temp_permissions_cleanup_and_parsing(self) -> None:
        observed: dict[str, Any] = {}

        def _fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            observed["argv"] = list(argv)
            observed["kwargs"] = dict(kwargs)
            cwd = kwargs["cwd"]
            observed["cwd_entries"] = os.listdir(cwd)
            observed["cwd_mode"] = stat.S_IMODE(os.stat(cwd).st_mode)
            schema_idx = argv.index("--json-schema") + 1
            schema_path = argv[schema_idx]
            observed["schema_path"] = schema_path
            observed["schema_mode"] = stat.S_IMODE(os.stat(schema_path).st_mode)
            observed["schema_content"] = json.loads(Path(schema_path).read_text(encoding="utf-8"))
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"status": "SUCCESS", "structured_output": {"answer": "from-structured"}, "response": "ignored prose"}), stderr="",
            )

        be = backends.CliArenaBackend(
            "agy", model="gemini-pro", effort="high", timeout_seconds=89.2,
            runner=_fake_runner, which_fn=lambda _: "/opt/bin/agy",
        )
        out = be.chat_json(system_prompt="Be strict.", user_prompt="Check item.", schema_name="ans", json_schema=SIMPLE_SCHEMA, temperature=0.2)
        self.assertEqual(out, {"answer": "from-structured"})

        argv = observed["argv"]
        self.assertEqual(argv[0], "/opt/bin/agy")
        self.assertEqual(argv[-2], "-p")  # -p <prompt> MUST be last
        self.assertIn("Be strict.", argv[-1])
        self.assertIn("Check item.", argv[-1])
        for flag_pair in (
            ("--output-format", "json"),
            ("--print-timeout", "90s"),
            ("--model", "gemini-pro"),
            ("--effort", "high"),
        ):
            idx = argv.index(flag_pair[0])
            self.assertEqual(argv[idx + 1], flag_pair[1])
        self.assertIn("--disable-slash-commands", argv)
        self.assertIn("--sandbox", argv)
        self.assertIsNone(observed["kwargs"]["input"])
        self.assertIs(observed["kwargs"]["shell"], False)
        self.assertEqual(observed["cwd_entries"], [])
        self.assertEqual(observed["cwd_mode"], 0o700)
        self.assertEqual(observed["schema_mode"], 0o600)
        self.assertEqual(observed["schema_content"], SIMPLE_SCHEMA)
        # Cleaned up unconditionally
        self.assertFalse(os.path.exists(observed["kwargs"]["cwd"]))
        self.assertFalse(os.path.exists(observed["schema_path"]))

        # Fallback to json.loads(response) when structured_output is absent
        be_fb = backends.CliArenaBackend(
            "agy",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"status": "SUCCESS", "response": '{"answer":"from-response"}'}), stderr=""),
            which_fn=lambda _: "/opt/bin/agy",
        )
        self.assertEqual(
            be_fb.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA),
            {"answer": "from-response"},
        )

        # status != SUCCESS fails closed and cleans up temp dir
        failed_cwd: list[str] = []

        def _fail_agy(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            failed_cwd.append(kwargs["cwd"])
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps({"status": "ERROR", "error": "429 Too Many Requests"}), stderr="")

        be_err = backends.CliArenaBackend("agy", runner=_fail_agy, which_fn=lambda _: "/opt/bin/agy")
        with self.assertRaises(arena.ArenaResponseError) as ctx_err:
            be_err.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_err.exception.error_code, "rate_limit")
        self.assertFalse(os.path.exists(failed_cwd[0]))

    def test_claude_argv_stdin_and_envelope_parsing(self) -> None:
        observed: dict[str, Any] = {}

        def _fake_claude(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            observed["argv"] = list(argv)
            observed["kwargs"] = dict(kwargs)
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"is_error": False, "structured_output": {"answer": "claude-struct"}}), stderr="",
            )

        be = backends.CliArenaBackend(
            "claude", model="sonnet", effort="medium",
            runner=_fake_claude, which_fn=lambda _: "/usr/bin/claude",
        )
        out = be.chat_json(system_prompt="sys-claude", user_prompt="usr-claude", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(out, {"answer": "claude-struct"})

        argv = observed["argv"]
        self.assertEqual(argv[:4], ["/usr/bin/claude", "-p", "--output-format", "json"])
        self.assertEqual(argv[argv.index("--system-prompt") + 1], "sys-claude")
        self.assertEqual(argv[argv.index("--tools") + 1], "")
        self.assertEqual(json.loads(argv[argv.index("--json-schema") + 1]), SIMPLE_SCHEMA)
        self.assertIn("--disable-slash-commands", argv)
        self.assertIn("--no-session-persistence", argv)
        self.assertIn("--strict-mcp-config", argv)
        self.assertEqual(argv[argv.index("--model") + 1], "sonnet")
        self.assertEqual(argv[argv.index("--effort") + 1], "medium")
        self.assertEqual(observed["kwargs"]["input"], "usr-claude")
        self.assertIs(observed["kwargs"]["shell"], False)
        self.assertFalse(os.path.exists(observed["kwargs"]["cwd"]))

        # Fallback to result (JSON string and dict)
        for result_val in ('{"answer":"from-str"}', {"answer": "from-dict"}):
            be_r = backends.CliArenaBackend(
                "claude",
                runner=lambda a, rv=result_val, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"is_error": False, "result": rv}), stderr=""),
                which_fn=lambda _: "/usr/bin/claude",
            )
            res = be_r.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
            self.assertTrue(res["answer"].startswith("from-"))

        # is_error=True or missing is_error fails closed
        for bad_env, want_code in (
            ({"is_error": True, "result": "401 unauthorized login required"}, "auth_error"),
            ({"structured_output": {"answer": "missing-is-error"}}, "cli_error"),
        ):
            be_bad = backends.CliArenaBackend(
                "claude",
                runner=lambda a, ev=bad_env, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps(ev), stderr=""),
                which_fn=lambda _: "/usr/bin/claude",
            )
            with self.assertRaises(arena.ArenaResponseError) as ctx_b:
                be_bad.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
            self.assertEqual(ctx_b.exception.error_code, want_code)

    def test_codex_argv_output_file_permissions_and_symlink_refusal(self) -> None:
        observed: dict[str, Any] = {}

        def _fake_codex(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            observed["argv"] = list(argv)
            observed["kwargs"] = dict(kwargs)
            out_path = argv[argv.index("-o") + 1]
            schema_path = argv[argv.index("--output-schema") + 1]
            observed["out_mode"] = stat.S_IMODE(os.stat(out_path).st_mode)
            observed["schema_mode"] = stat.S_IMODE(os.stat(schema_path).st_mode)
            observed["out_path"] = out_path
            Path(out_path).write_text(json.dumps({"answer": "codex-ok"}), encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="done", stderr="")

        be = backends.CliArenaBackend("codex", model="gpt-5-codex", runner=_fake_codex, which_fn=lambda _: "/usr/bin/codex")
        out = be.chat_json(system_prompt="sys-c", user_prompt="usr-c", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(out, {"answer": "codex-ok"})

        argv = observed["argv"]
        self.assertEqual(argv[:2], ["/usr/bin/codex", "exec"])
        self.assertEqual(argv[-1], "-")
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
        self.assertEqual(argv[argv.index("--color") + 1], "never")
        self.assertEqual(argv[argv.index("-C") + 1], observed["kwargs"]["cwd"])
        self.assertEqual(argv[argv.index("-m") + 1], "gpt-5-codex")
        self.assertIn("--ephemeral", argv)
        self.assertIn("--skip-git-repo-check", argv)
        self.assertIn("sys-c", observed["kwargs"]["input"])
        self.assertIn("usr-c", observed["kwargs"]["input"])
        self.assertIs(observed["kwargs"]["shell"], False)
        self.assertEqual(observed["out_mode"], 0o600)
        self.assertEqual(observed["schema_mode"], 0o600)
        self.assertFalse(os.path.exists(observed["out_path"]))

        # Symlink replacement on codex output file refused
        def _symlink_codex(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            out_path = argv[argv.index("-o") + 1]
            os.unlink(out_path)
            os.symlink("/etc/hosts", out_path)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        be_sym = backends.CliArenaBackend("codex", runner=_symlink_codex, which_fn=lambda _: "/usr/bin/codex")
        with self.assertRaises(arena.ArenaResponseError) as ctx_sym:
            be_sym.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_sym.exception.error_code, "invalid_response")

    def test_privacy_and_data_tier_refuse_before_spawn(self) -> None:
        spawned = False
        which_called = False

        def _never_which(name: str) -> str:
            nonlocal which_called
            which_called = True
            return f"/usr/bin/{name}"

        def _never_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal spawned
            spawned = True
            raise AssertionError("subprocess must not spawn")

        be = backends.CliArenaBackend("claude", extra_restricted_terms=("PROPRIETARY_CODENAME",), runner=_never_run, which_fn=_never_which)

        for bad_tier in (arena.DATA_TIER_LOCAL_REAL, arena.DATA_TIER_HELD_OUT, arena.DATA_TIER_PRIVATE_LOCKBOX):
            with self.assertRaises(arena.ArenaPolicyError) as ctx:
                be.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA, data_tier=bad_tier)
            self.assertEqual(ctx.exception.exit_code, 3)
            self.assertEqual(ctx.exception.error_code, "disallowed_data_tier")

        fake_fastino = "fast" + "_sk_" + "unit_test_secret_1234"
        fake_gh = "ghp" + "_" + "A" * 20
        for bad_user in (f"leak {fake_fastino}", f"tok {fake_gh}", "contains CUI marker", "mentions PROPRIETARY_CODENAME"):
            with self.assertRaises(privacy.PrivacyBlockError) as ctx_p:
                be.chat_json(system_prompt="s", user_prompt=bad_user, schema_name="ans", json_schema=SIMPLE_SCHEMA)
            self.assertEqual(ctx_p.exception.exit_code, 3)

        self.assertFalse(which_called)
        self.assertFalse(spawned)

    def test_think_leakage_nonfinite_schema_and_error_classification(self) -> None:
        # <think> leakage across agy, claude, codex
        be_agy_think = backends.CliArenaBackend(
            "agy",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"status": "SUCCESS", "response": '<think>chain</think>{"answer":"ok"}'}), stderr=""),
            which_fn=lambda _: "/opt/bin/agy",
        )
        with self.assertRaises(arena.ArenaResponseError) as ctx_t1:
            be_agy_think.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_t1.exception.error_code, "think_leakage")

        be_claude_think = backends.CliArenaBackend(
            "claude",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"is_error": False, "result": '{"answer":"bad \\u003cthink\\u003e"}'}), stderr=""),
            which_fn=lambda _: "/usr/bin/claude",
        )
        with self.assertRaises(arena.ArenaResponseError) as ctx_t2:
            be_claude_think.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_t2.exception.error_code, "think_leakage")

        def _codex_think(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            Path(argv[argv.index("-o") + 1]).write_text('{"answer":"oops </THINK>"}', encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        be_codex_think = backends.CliArenaBackend("codex", runner=_codex_think, which_fn=lambda _: "/usr/bin/codex")
        with self.assertRaises(arena.ArenaResponseError) as ctx_t3:
            be_codex_think.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_t3.exception.error_code, "think_leakage")

        # Non-finite JSON and non-dict JSON rejected
        num_schema = {"type": "object", "required": ["n"], "properties": {"n": {"type": "number"}}}
        be_nf = backends.CliArenaBackend(
            "agy",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout='{"status":"SUCCESS","structured_output":{"n":NaN}}', stderr=""),
            which_fn=lambda _: "/opt/bin/agy",
        )
        with self.assertRaises(arena.ArenaResponseError) as ctx_nf:
            be_nf.chat_json(system_prompt="s", user_prompt="u", schema_name="n", json_schema=num_schema)
        self.assertEqual(ctx_nf.exception.error_code, "invalid_response")

        be_arr = backends.CliArenaBackend(
            "claude",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"is_error": False, "result": '["not_dict"]'}), stderr=""),
            which_fn=lambda _: "/usr/bin/claude",
        )
        with self.assertRaises(arena.ArenaResponseError) as ctx_arr:
            be_arr.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_arr.exception.error_code, "invalid_response")

        # Schema violation rejected
        be_sv = backends.CliArenaBackend(
            "claude",
            runner=lambda a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps({"is_error": False, "structured_output": {"wrong": "x"}}), stderr=""),
            which_fn=lambda _: "/usr/bin/claude",
        )
        with self.assertRaises(arena.ArenaResponseError) as ctx_sv:
            be_sv.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_sv.exception.error_code, "schema_violation")

        # Transient error classification & no raw prompt/secret echo in error message
        secret_stderr_marker = "NEVER_ECHO_THIS_DETAIL"
        cases = [
            (FileNotFoundError("no bin"), "cli_not_found"),
            (subprocess.TimeoutExpired(cmd=["agy"], timeout=5), "timeout"),
            (OSError("exec fail"), "cli_error"),
        ]
        for exc_obj, want in cases:
            def _raise(a: Any, e: BaseException = exc_obj, **kw: Any) -> subprocess.CompletedProcess[str]:
                raise e
            be_x = backends.CliArenaBackend("agy", runner=_raise, which_fn=lambda _: "/opt/bin/agy")
            with self.assertRaises(arena.ArenaResponseError) as ctx_x:
                be_x.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
            self.assertEqual(ctx_x.exception.error_code, want)

        for stderr_text, want in (
            (f"HTTP 429 rate limit exceeded {secret_stderr_marker}", "rate_limit"),
            (f"401 Unauthorized not logged in {secret_stderr_marker}", "auth_error"),
            (f"operation timed out {secret_stderr_marker}", "timeout"),
            (f"unexpected crash {secret_stderr_marker}", "cli_error"),
        ):
            be_c = backends.CliArenaBackend(
                "codex",
                runner=lambda a, st=stderr_text, **kw: subprocess.CompletedProcess(a, 1, stdout="", stderr=st),
                which_fn=lambda _: "/usr/bin/codex",
            )
            with self.assertRaises(arena.ArenaResponseError) as ctx_c:
                be_c.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
            self.assertEqual(ctx_c.exception.error_code, want)
            self.assertNotIn(secret_stderr_marker, str(ctx_c.exception))


class TestFrontierApiBackend(unittest.TestCase):
    def test_validation_data_tier_and_not_configured(self) -> None:
        with self.assertRaises(arena.ArenaPolicyError) as ctx_p:
            backends.FrontierApiBackend(provider="unknown", model="x")
        self.assertEqual(ctx_p.exception.exit_code, 3)
        self.assertEqual(ctx_p.exception.error_code, "unsupported_api_provider")

        with self.assertRaises(arena.ArenaPolicyError) as ctx_m:
            backends.FrontierApiBackend(provider="anthropic", model="  ")
        self.assertEqual(ctx_m.exception.error_code, "invalid_model")

        api = backends.FrontierApiBackend(provider="openai", model="gpt-5")
        with self.assertRaises(arena.ArenaPolicyError) as ctx_hc:
            api.healthcheck()
        self.assertEqual(ctx_hc.exception.exit_code, 3)
        self.assertEqual(ctx_hc.exception.error_code, "api_backend_not_configured")

        for bad_tier in (arena.DATA_TIER_LOCAL_REAL, arena.DATA_TIER_HELD_OUT, arena.DATA_TIER_PRIVATE_LOCKBOX):
            with self.assertRaises(arena.ArenaPolicyError) as ctx_dt:
                api.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA, data_tier=bad_tier)
            self.assertEqual(ctx_dt.exception.exit_code, 3)
            self.assertEqual(ctx_dt.exception.error_code, "disallowed_data_tier")

        with self.assertRaises(arena.ArenaPolicyError) as ctx_nc:
            api.chat_json(system_prompt="s", user_prompt="u", schema_name="ans", json_schema=SIMPLE_SCHEMA)
        self.assertEqual(ctx_nc.exception.exit_code, 3)
        self.assertEqual(ctx_nc.exception.error_code, "api_backend_not_configured")


if __name__ == "__main__":
    unittest.main(verbosity=2)
