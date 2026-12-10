"""External CLI and direct-API ArenaBackend adapters with strict privacy firewalls (#97)."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

try:
    from . import arena, privacy
except ImportError:  # pragma: no cover - direct sys.path / CLI invocation
    import arena  # type: ignore[no-redef]
    import privacy  # type: ignore[no-redef]

SUPPORTED_CLIS = frozenset({"agy", "claude", "codex"})
ALLOWED_CLI_BINARIES = {"agy": "agy", "claude": "claude", "codex": "codex"}
SUPPORTED_API_PROVIDERS = frozenset({"anthropic", "openai", "gemini"})
DEFAULT_CLI_TIMEOUT_SECONDS = 180.0

_TIMEOUT_RE = re.compile(r"(?i)\b(?:timed?\s*out|deadline\s+exceeded|print-timeout)\b")
_RATE_LIMIT_RE = re.compile(r"(?i)(?:\brate[\s_-]?limit|\btoo\s+many\s+requests\b|\bhttp\s*429\b|\b429\b|\bquota\s+exceeded\b|\bresource_exhausted\b|\boverloaded\b)")
_AUTH_ERROR_RE = re.compile(
    r"(?i)(?:\bunauthorized\b|\bunauthenticated\b|\bauthentication\b|\bnot\s+authenticated\b|\bnot\s+logged\s+in\b|"
    r"\blogin\s+required\b|\binvalid[\s_-]?api[\s_-]?key\b|\bmissing[\s_-]?api[\s_-]?key\b|\bauth[\s_-]?(?:error|failed|failure|required)\b|"
    r"\b401\b|\b403\b|\bforbidden\b|\bpermission\s+denied\b)"
)


def _validate_cli_option(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value.startswith("-") or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise arena.ArenaPolicyError(f"invalid CLI option {name!r}", error_code="invalid_cli_option")
    return value


def _classify_cli_error(*parts: Any) -> str:
    text = "\n".join(str(p) for p in parts if p)
    if _TIMEOUT_RE.search(text):
        return "timeout"
    if _RATE_LIMIT_RE.search(text):
        return "rate_limit"
    if _AUTH_ERROR_RE.search(text):
        return "auth_error"
    return "cli_error"


def _write_secure_file(path: str, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(content)
    finally:
        if fd >= 0:
            os.close(fd)


def _read_regular_file(path: str) -> str:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise arena.ArenaResponseError("CLI output file missing", error_code="invalid_response") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise arena.ArenaResponseError("CLI output file must be a regular non-symlink file", error_code="invalid_response")
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise arena.ArenaResponseError("CLI output file is not a regular file", error_code="invalid_response")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read()
    except arena.ArenaResponseError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise arena.ArenaResponseError("failed reading CLI output file", error_code="invalid_response") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_json_object_text(raw_text: str, *, cli: str) -> dict[str, Any]:
    if arena._has_think_tag(raw_text):
        raise arena.ArenaResponseError(f"CLI {cli!r} leaked <think> tag", error_code="think_leakage")
    if not raw_text.strip():
        raise arena.ArenaResponseError(f"CLI {cli!r} returned empty JSON payload", error_code="invalid_response")
    try:
        parsed = json.loads(raw_text, parse_constant=arena._reject_non_finite_json)
    except (json.JSONDecodeError, ValueError) as exc:
        raise arena.ArenaResponseError(f"CLI {cli!r} returned invalid JSON", error_code="invalid_response") from exc
    if not isinstance(parsed, dict):
        raise arena.ArenaResponseError(f"CLI {cli!r} response must be a JSON object", error_code="invalid_response")
    return parsed


class CliArenaBackend:
    """Headless CLI ArenaBackend for agy, claude, and codex over sanitized external data only."""

    def __init__(
        self, cli: str, *, model: str | None = None, effort: str | None = None,
        timeout_seconds: float = DEFAULT_CLI_TIMEOUT_SECONDS, policy_path: Path | None = None,
        extra_restricted_terms: Sequence[str] = (),
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
    ) -> None:
        if not isinstance(cli, str) or cli not in SUPPORTED_CLIS:
            raise arena.ArenaPolicyError(f"unsupported CLI backend {cli!r}", error_code="unsupported_cli")
        if not arena._is_finite_num(timeout_seconds) or float(timeout_seconds) <= 0.0:
            raise ValueError("timeout_seconds must be a finite positive number")
        self.cli, self.model, self.effort = cli, _validate_cli_option(model, "model"), _validate_cli_option(effort, "effort")
        self._timeout, self._policy_path, self._extra_restricted_terms = float(timeout_seconds), policy_path, tuple(extra_restricted_terms)
        self._runner = subprocess.run if runner is None else runner
        self._which = shutil.which if which_fn is None else which_fn

    @property
    def provider_kind(self) -> str: return f"cli:{self.cli}"
    @property
    def model_id(self) -> str: return f"{self.cli}:{self.model}" if self.model else self.cli
    @property
    def allowed_data_tiers(self) -> frozenset[str]: return frozenset({arena.DATA_TIER_EXTERNAL_SANITIZED})

    def _resolve_binary(self) -> str:
        resolved = self._which(ALLOWED_CLI_BINARIES[self.cli])
        if not isinstance(resolved, str) or not resolved.strip():
            raise arena.ArenaResponseError(f"CLI {self.cli!r} not found", error_code="cli_not_found")
        return resolved

    def healthcheck(self) -> dict[str, Any]:
        return {"ok": True, "provider_kind": self.provider_kind, "cli": self.cli, "binary": self._resolve_binary(), "model_id": self.model_id}

    def _build_invocation(
        self, bin_path: str, *, system_prompt: str, user_prompt: str, combined_prompt: str,
        schema_json_str: str, schema_file: str, out_file: str, empty_tmp_dir: str,
    ) -> tuple[list[str], str | None]:
        opt_m = ["--model", self.model] if self.model else []
        opt_e = ["--effort", self.effort] if self.effort else []
        if self.cli == "agy":
            return [bin_path, "--output-format", "json", "--json-schema", schema_file, "--disable-slash-commands",
                    "--sandbox", "--print-timeout", f"{int(math.ceil(self._timeout))}s", *opt_m, *opt_e, "-p", combined_prompt], None
        if self.cli == "claude":
            return [bin_path, "-p", "--output-format", "json", "--json-schema", schema_json_str,
                    "--system-prompt", system_prompt, "--tools", "", "--disable-slash-commands",
                    "--no-session-persistence", "--strict-mcp-config", *opt_m, *opt_e], user_prompt
        return [bin_path, "exec", "--output-schema", schema_file, "-o", out_file, "--ephemeral", "--sandbox", "read-only",
                "--skip-git-repo-check", "--color", "never", "-C", empty_tmp_dir, *(["-m", self.model] if self.model else []), "-"], combined_prompt

    def _parse_cli_output(self, proc: subprocess.CompletedProcess[str], out_file: str) -> dict[str, Any]:
        stdout, stderr = proc.stdout or "", proc.stderr or ""
        if self.cli == "codex":
            if proc.returncode != 0:
                code = _classify_cli_error(stderr, stdout)
                raise arena.ArenaResponseError(f"CLI 'codex' failed ({code}, exit {proc.returncode})", error_code=code)
            return _parse_json_object_text(_read_regular_file(out_file), cli="codex")

        try:
            env = json.loads(stdout, parse_constant=arena._reject_non_finite_json) if stdout.strip() else None
        except (json.JSONDecodeError, ValueError):
            env = None
        if not isinstance(env, dict):
            if proc.returncode != 0:
                code = _classify_cli_error(stderr, stdout)
                raise arena.ArenaResponseError(f"CLI {self.cli!r} failed ({code}, exit {proc.returncode})", error_code=code)
            if arena._has_think_tag(stdout):
                raise arena.ArenaResponseError(f"CLI {self.cli!r} leaked <think> tag", error_code="think_leakage")
            raise arena.ArenaResponseError(f"CLI {self.cli!r} returned invalid JSON envelope", error_code="invalid_response")

        is_ok = (env.get("status") == "SUCCESS") if self.cli == "agy" else (env.get("is_error") is False)
        fallback_key = "response" if self.cli == "agy" else "result"
        if not is_ok or proc.returncode != 0:
            code = _classify_cli_error(stderr, env.get("error"), env.get("message"), env.get("subtype"), env.get(fallback_key))
            raise arena.ArenaResponseError(f"CLI {self.cli!r} failed ({code}, exit {proc.returncode})", error_code=code)
        raw_fallback = env.get(fallback_key)
        if isinstance(raw_fallback, str) and arena._has_think_tag(raw_fallback):
            raise arena.ArenaResponseError(f"CLI {self.cli!r} leaked <think> tag", error_code="think_leakage")
        structured = env.get("structured_output")
        if isinstance(structured, dict):
            return structured
        if structured is not None:
            raise arena.ArenaResponseError(f"CLI {self.cli!r} structured_output must be a JSON object", error_code="invalid_response")
        if self.cli == "claude" and isinstance(raw_fallback, dict):
            return raw_fallback
        if isinstance(raw_fallback, str):
            return _parse_json_object_text(raw_fallback, cli=self.cli)
        raise arena.ArenaResponseError(f"CLI {self.cli!r} envelope missing structured_output/{fallback_key}", error_code="invalid_response")

    def chat_json(
        self, *, system_prompt: str, user_prompt: str, schema_name: str, json_schema: Mapping[str, Any],
        temperature: float = 0.0, max_tokens: int = 4096, seed: Optional[int] = None,
        data_tier: str = arena.DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        arena.validate_data_tier(data_tier, self.allowed_data_tiers)
        if not isinstance(system_prompt, str) or not isinstance(user_prompt, str) or not isinstance(schema_name, str):
            raise ValueError("system_prompt, user_prompt, and schema_name must be strings")
        if not isinstance(json_schema, Mapping):
            raise ValueError("json_schema must be a mapping")
        if not arena._is_finite_num(temperature):
            raise ValueError("temperature must be finite")
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
            raise ValueError("seed must be an integer")

        schema_dict = dict(json_schema)
        schema_json_str = json.dumps(schema_dict, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        combined_prompt = f"System instructions:\n{system_prompt}\n\nUser request:\n{user_prompt}"
        outbound_bytes = json.dumps(
            {"schema_name": schema_name, "system_prompt": system_prompt, "user_prompt": user_prompt, "json_schema": schema_dict},
            sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
        delivered_prompt = user_prompt if self.cli == "claude" else combined_prompt
        for blob in (outbound_bytes, delivered_prompt.encode("utf-8"), schema_json_str.encode("utf-8")):
            privacy.scan_outbound_bytes(blob, policy_path=self._policy_path, extra_restricted_terms=self._extra_restricted_terms)

        bin_path = self._resolve_binary()
        tmp_root = tempfile.mkdtemp(prefix=f"bouncer-arena-{self.cli}-")
        try:
            os.chmod(tmp_root, 0o700)
            empty_tmp_dir = os.path.join(tmp_root, "cwd")
            os.mkdir(empty_tmp_dir, 0o700)
            os.chmod(empty_tmp_dir, 0o700)
            schema_file, out_file = os.path.join(tmp_root, "schema.json"), os.path.join(tmp_root, "output.json")
            _write_secure_file(schema_file, schema_json_str)
            if self.cli == "codex":
                _write_secure_file(out_file, "")
            argv, stdin_text = self._build_invocation(
                bin_path, system_prompt=system_prompt, user_prompt=user_prompt, combined_prompt=combined_prompt,
                schema_json_str=schema_json_str, schema_file=schema_file, out_file=out_file, empty_tmp_dir=empty_tmp_dir,
            )
            try:
                proc = self._runner(
                    argv, input=stdin_text, capture_output=True, text=True,
                    timeout=self._timeout, cwd=empty_tmp_dir, shell=False, check=False,
                )
            except FileNotFoundError as exc:
                raise arena.ArenaResponseError(f"CLI {self.cli!r} not found", error_code="cli_not_found") from exc
            except (subprocess.TimeoutExpired, TimeoutError) as exc:
                raise arena.ArenaResponseError(f"CLI {self.cli!r} timed out", error_code="timeout") from exc
            except OSError as exc:
                raise arena.ArenaResponseError(f"CLI {self.cli!r} execution failed", error_code="cli_error") from exc
            parsed = self._parse_cli_output(proc, out_file)
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)

        if not isinstance(parsed, dict):
            raise arena.ArenaResponseError(f"CLI {self.cli!r} response must be a JSON object", error_code="invalid_response")
        if arena._has_think_tag(parsed):
            raise arena.ArenaResponseError(f"CLI {self.cli!r} leaked <think> tag", error_code="think_leakage")
        arena._validate_against_schema(parsed, json_schema)
        return parsed


class FrontierApiBackend:
    """Future direct HTTPS provider contract (anthropic, openai, gemini) over sanitized data only."""

    def __init__(
        self, *, provider: str, model: str, api_base: str | None = None,
        api_key_env: str | None = None, timeout_seconds: float = 120.0,
    ) -> None:
        if not isinstance(provider, str) or provider not in SUPPORTED_API_PROVIDERS:
            raise arena.ArenaPolicyError(f"unsupported API provider {provider!r}", error_code="unsupported_api_provider")
        if not isinstance(model, str) or not model.strip():
            raise arena.ArenaPolicyError("model must be a non-empty string", error_code="invalid_model")
        if not arena._is_finite_num(timeout_seconds) or float(timeout_seconds) <= 0.0:
            raise ValueError("timeout_seconds must be a finite positive number")
        self.provider, self.model, self.api_base, self.api_key_env, self.timeout_seconds = provider, model.strip(), api_base, api_key_env, float(timeout_seconds)

    @property
    def provider_kind(self) -> str: return f"api:{self.provider}"
    @property
    def model_id(self) -> str: return f"{self.provider}:{self.model}"
    @property
    def allowed_data_tiers(self) -> frozenset[str]: return frozenset({arena.DATA_TIER_EXTERNAL_SANITIZED})

    def healthcheck(self) -> dict[str, Any]:
        raise arena.ArenaPolicyError(f"direct API backend {self.provider!r} is not configured", error_code="api_backend_not_configured")

    def chat_json(
        self, *, system_prompt: str, user_prompt: str, schema_name: str, json_schema: Mapping[str, Any],
        temperature: float = 0.0, max_tokens: int = 4096, seed: Optional[int] = None,
        data_tier: str = arena.DATA_TIER_EXTERNAL_SANITIZED,
    ) -> dict[str, Any]:
        arena.validate_data_tier(data_tier, self.allowed_data_tiers)
        raise arena.ArenaPolicyError(f"direct API backend {self.provider!r} is not configured", error_code="api_backend_not_configured")
