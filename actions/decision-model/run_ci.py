#!/usr/bin/env python3
"""Privileged CI Check-Run runner for Fastino GLiDE decision-model checks (#82)."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, Union

HERE = Path(__file__).resolve().parent
SLICE_GATE_DIR = HERE.parent / "slice-gate"
for _p in (str(HERE), str(SLICE_GATE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from . import checks as checks_mod, client as client_mod, mutant_triage as mutant_triage_mod, principles_lint as lint_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod
except ImportError:  # pragma: no cover - direct script/sys.path execution
    import checks as checks_mod, client as client_mod, mutant_triage as mutant_triage_mod, principles_lint as lint_mod, privacy as privacy_mod, spec as spec_mod, telemetry as telemetry_mod  # type: ignore[no-redef]

from public_log import ALWAYS_FORBIDDEN_MARKERS, PublicLogError, assert_public_payload_isolated  # noqa: E402

RULESET_B_CHECK_NAMES: tuple[str, ...] = (
    "decision-model / promise-match",
    "decision-model / scope-discipline",
    "decision-model / pr-description-match",
    "decision-model / mutant-triage",
)
SHADOW_CHECK_NAME = "decision-model / shadow"
GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
GITHUB_TOKEN_ENV_VAR = "GITHUB_TOKEN"
RETENTION_HARD_STOP_NOTICE = checks_mod.RETENTION_HARD_STOP_DIAGNOSTIC

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SAFE_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SAFE_ERR_RE = re.compile(r"^[a-z0-9_:-]{1,64}$")
_SLICE_PATH_RE = re.compile(r"^issues/[a-z0-9][a-z0-9-]*/[0-9]{2}-[a-z0-9][a-z0-9-]*\.md$")
_DIFF_LEAK_RE = re.compile(r"(?:diff --git |(?:^|\n|\\n)(?:@@ -\d+|\+\+\+ b/|--- a/))")
_ALLOWED_BANDS = frozenset({"pass", "block", "unsure", "neutral"})
_ALLOWED_RETENTION = frozenset({"not-stored", "zero", "stored", "unconfirmed", "n/a", "none"})

PathLike = Union[str, Path]
GithubTransportFn = Callable[[str, bytes, Mapping[str, str], float], client_mod.TransportResponse]
GithubGetTransportFn = Callable[[str, Mapping[str, str], float], client_mod.TransportResponse]


class PublicIsolationError(ValueError):
    exit_code: int = 3


class GithubPublishError(RuntimeError):
    exit_code: int = 4

    def __init__(self, message: str, *, error_code: str, http_status: int | None = None, exit_code: int = 4) -> None:
        self.error_code, self.http_status, self.exit_code = error_code, http_status, exit_code
        super().__init__(message)


def _san_tree(val: str) -> str:
    s = str(val or "").strip()
    return s.lower() if _SAFE_HEX_RE.fullmatch(s) else "unknown"


def _san_token(val: str, default: str = "none") -> str:
    s = str(val or "").strip()
    return s if _SAFE_TOKEN_RE.fullmatch(s) else default


def _san_retention(val: str, *, short_circuited: bool = False, hard_stop: bool = False) -> str:
    s = str(val or "").strip().lower()
    if s in ("not-stored", "zero"):
        return s
    if short_circuited:
        return "n/a"
    return "stored" if s == "stored" else ("unconfirmed" if hard_stop else "none")


def _fmt_opt_float(val: Any) -> str:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return "none"
    fv = float(val)
    return f"{fv:.4f}" if math.isfinite(fv) else "none"


def _mutant_triage_consensus_details(
    mutant_res: mutant_triage_mod.MutantTriageResult | None,
    *,
    hard_stop: bool = False,
) -> tuple[tuple[str, ...], str]:
    """Build strictly scalar, public-isolated mutant-triage consensus lines and notice."""
    max_l1_val: Any = mutant_res.thresholds.max_l1_shift if mutant_res is not None else None
    mode, evaluated, flips, l1_exceeded = "none", 0, 0, 0
    max_delta_str, rev_req_id, notice = "none", "none", ""

    if hard_stop:
        notice = RETENTION_HARD_STOP_NOTICE
    elif mutant_res is not None and mutant_res.short_circuited:
        mode = "short_circuit"
        notice = (
            "zero surviving mutants; deterministic short-circuit"
            if not mutant_res.mutants
            else "deterministic pre-filter short-circuit"
        )
    elif mutant_res is not None and mutant_res.mutants:
        mutants = [
            m for m in mutant_res.mutants
            if getattr(m, "decision_source", "glide_choice") != "deterministic_prefilter"
        ]
        mode = "dual_order" if any(bool(m.reversed_option_order) for m in mutants) else "single_order"
        evaluated = len(mutants)
        flips = sum(1 for m in mutants if m.decision_flipped)
        l1_exceeded = sum(1 for m in mutants if m.l1_shift_exceeded)
        deltas = [
            float(m.delta_prob_l1) for m in mutants
            if m.delta_prob_l1 is not None and not isinstance(m.delta_prob_l1, bool) and math.isfinite(float(m.delta_prob_l1))
        ]
        if deltas:
            max_delta_str = f"{max(deltas):.4f}"
        verdict_caps = [
            float(m.max_l1_shift) for m in mutants
            if m.max_l1_shift is not None and not isinstance(m.max_l1_shift, bool) and math.isfinite(float(m.max_l1_shift))
        ]
        if verdict_caps:
            max_l1_val = verdict_caps[-1]
        rev_req_raw = next((m.reversed_request_id for m in reversed(mutants) if m.reversed_request_id), "")
        rev_req_id = _san_token(rev_req_raw, default="none")
        if mutant_res.band == "unsure" and mutant_res.error_code is None:
            forced_flip = any(
                m.consensus_reason == "order_disagreement" or (m.consensus_reason == "low_confidence" and m.decision_flipped)
                for m in mutants
            )
            forced_l1 = any(m.consensus_reason == "l1_shift_exceeded" for m in mutants)
            if forced_flip and forced_l1:
                notice = "dual-order perturbation-consistency gate forced unsure (order flip and L1 shift exceeded)"
            elif forced_flip:
                notice = "dual-order perturbation-consistency gate forced unsure (order flip detected)"
            elif forced_l1:
                notice = "dual-order perturbation-consistency gate forced unsure (L1 probability shift exceeded max_l1_shift)"

    extra = (
        f"consensus_mode: {mode}",
        f"mutants_evaluated: {evaluated}",
        f"order_flips: {flips}",
        f"l1_shift_exceeded: {l1_exceeded}",
        f"max_delta_prob_l1: {max_delta_str}",
        f"max_l1_shift: {_fmt_opt_float(max_l1_val)}",
        f"reversed_request_id: {rev_req_id}",
    )
    return extra, notice


def assert_check_run_public_isolated(
    payload: Mapping[str, Any], *, private_markers: Sequence[str] = (), policy_path: Path | None = None
) -> None:
    """Verify public Check Run JSON leaks zero secrets, raw diffs, or private control markers."""
    try:
        serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise PublicIsolationError("check-run payload is not JSON-serializable") from exc
    try:
        assert_public_payload_isolated(serialized, private_markers=tuple(private_markers))
    except PublicLogError as exc:
        raise PublicIsolationError(str(exc)) from exc
    try:
        privacy_mod.scan_outbound_bytes(serialized.encode("utf-8"), policy_path=policy_path)
    except privacy_mod.PrivacyBlockError as exc:
        raise PublicIsolationError(f"public check-run failed secret/restricted scan: {exc.error_code}") from exc
    if _DIFF_LEAK_RE.search(serialized):
        raise PublicIsolationError("public check-run payload leaked raw diff markers")
    for marker in ALWAYS_FORBIDDEN_MARKERS:
        if marker in serialized:
            raise PublicIsolationError(f"public check-run payload leaked forbidden marker ({marker!r})")


def _build_check_run(
    *, name: str, head_sha: str, conclusion: str, candidate_tree: str, serving_model: str,
    confidence_band: str, retention_header: str, request_id: str, error_code: str | None,
    spec_id: str, notice: str = "", extra_lines: Sequence[str] = (),
    private_markers: Sequence[str] = (), policy_path: Path | None = None,
) -> dict[str, Any]:
    band = confidence_band.strip().lower() if isinstance(confidence_band, str) and confidence_band.strip().lower() in _ALLOWED_BANDS else "unsure"
    raw_err = str(error_code or "").strip().lower()
    err = raw_err if _SAFE_ERR_RE.fullmatch(raw_err) else "none"
    ret = retention_header if retention_header in _ALLOWED_RETENTION else "none"
    if notice == RETENTION_HARD_STOP_NOTICE:
        title = f"{name}: {RETENTION_HARD_STOP_NOTICE}"
    elif conclusion == "success":
        title = f"{name}: pass ({band})"
    elif conclusion == "neutral":
        title = f"{name}: non-blocking shadow ({band})"
    else:
        title = f"{name}: fail-closed ({err if err != 'none' else band})"

    lines = [
        f"check: {name}", f"conclusion: {conclusion}", f"candidate_tree: {_san_tree(candidate_tree)}",
        f"serving_model: {_san_token(serving_model)}", f"confidence_band: {band}",
        f"retention_header: {ret}", f"request_id: {_san_token(request_id)}",
        f"error_code: {err}", f"spec_id: {_san_token(spec_id, 'unknown')}",
    ]
    if notice:
        lines.append(f"notice: {notice}")
    lines.extend(extra_lines)
    payload: dict[str, Any] = {
        "name": name, "head_sha": head_sha.lower() if _SHA40_RE.fullmatch(head_sha) else "",
        "status": "completed", "conclusion": conclusion, "output": {"title": title, "summary": "\n".join(lines)},
    }
    assert_check_run_public_isolated(payload, private_markers=private_markers, policy_path=policy_path)
    return payload


def _read_regular_text(path: PathLike, *, max_bytes: int = 2_000_000) -> str:
    p = Path(path)
    st = os.lstat(p)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"path must be a regular non-symlink file: {p}")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_bytes:
            raise ValueError(f"file is non-regular or exceeds {max_bytes} bytes: {p}")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _normalize_evidence(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, Mapping):
        return None
    out = dict(raw)
    if "checks_passed" not in out or "slice_verdict_passed" not in out:
        passed = str(out.get("overall_status", "")).strip().upper() == "PASS"
        out.setdefault("checks_passed", passed)
        out.setdefault("slice_verdict_passed", passed)
    return out


def _parse_unified_diff(text: str) -> dict[str, str]:
    files: dict[str, list[str]] = {}
    cur: str | None = None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.+) b/(.+)$", line)
            cur = m.group(2).strip() if m else None
            if cur:
                files.setdefault(cur, []).append(line)
        elif cur is not None:
            files[cur].append(line)
    return {k: "\n".join(v) for k, v in files.items()}


def _parse_done_when_criteria(markdown: str) -> list[str]:
    in_sec, out = False, []
    for raw_line in markdown.splitlines():
        s = raw_line.strip()
        if re.match(r"^##\s+", s):
            in_sec = s.lower() == "## done when"
            continue
        if in_sec:
            m = re.match(r"^[-*]\s+(.+)$", s)
            if m and not (m.group(1).strip().startswith("`") and m.group(1).strip().endswith("`") and m.group(1).count("`") == 2):
                out.append(m.group(1).strip())
    return out


def _git_readonly(repo_dir: Path, args: Sequence[str]) -> str:
    cmd = ["git", "-C", str(repo_dir), "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
    return proc.stdout if proc.returncode == 0 else ""


def _validate_repo_and_sha(repository: str, head_sha: str) -> tuple[str, str]:
    repo, sha = str(repository or "").strip(), str(head_sha or "").strip()
    if not _REPO_RE.fullmatch(repo) or ".." in repo.split("/"):
        raise GithubPublishError(f"invalid repository identifier: {repo!r}", error_code="invalid_repository", exit_code=2)
    if not _SHA40_RE.fullmatch(sha):
        raise GithubPublishError(f"invalid 40-hex head_sha: {sha!r}", error_code="invalid_head_sha", exit_code=2)
    return repo, sha.lower()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise GithubPublishError(f"GitHub API HTTP {code} redirect refused", error_code="redirect_refused", http_status=code)


def _github_urllib_transport(url: str, body: bytes, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    try:
        with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            if 300 <= status < 400:
                raise GithubPublishError(f"GitHub API HTTP {status} redirect refused", error_code="redirect_refused", http_status=status)
            return client_mod.TransportResponse(status=status, headers=tuple(resp.headers.items()), body=resp.read())
    except GithubPublishError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise GithubPublishError(f"GitHub API HTTP {exc.code} redirect refused", error_code="redirect_refused", http_status=exc.code) from exc
        return client_mod.TransportResponse(status=int(exc.code), headers=tuple(exc.headers.items()) if exc.headers else (), body=exc.read() or b"")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GithubPublishError("GitHub Checks API transport failed", error_code="github_transport_error") from exc


def _github_urllib_get_transport(url: str, headers: Mapping[str, str], timeout: float) -> client_mod.TransportResponse:
    req = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            if 300 <= status < 400:
                raise GithubPublishError(f"GitHub API HTTP {status} redirect refused", error_code="redirect_refused", http_status=status)
            return client_mod.TransportResponse(status=status, headers=tuple(resp.headers.items()), body=resp.read())
    except GithubPublishError:
        raise
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            raise GithubPublishError(f"GitHub API HTTP {exc.code} redirect refused", error_code="redirect_refused", http_status=exc.code) from exc
        return client_mod.TransportResponse(status=int(exc.code), headers=tuple(exc.headers.items()) if exc.headers else (), body=exc.read() or b"")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GithubPublishError("GitHub API GET transport failed", error_code="github_transport_error") from exc


def _fetch_commit_pr_metadata(
    repository: str,
    head_sha: str,
    *,
    env: Mapping[str, str] | None = None,
    transport: GithubGetTransportFn | None = None,
    timeout_seconds: float = 15.0,
) -> tuple[str, str, int] | None:
    """Resolve PR (title, body, number) for a commit SHA on merge_group events without following redirects."""
    try:
        repo, sha = _validate_repo_and_sha(repository, head_sha)
    except GithubPublishError:
        return None
    raw_tok = (os.environ if env is None else env).get(GITHUB_TOKEN_ENV_VAR, "")
    token = raw_tok.strip() if isinstance(raw_tok, str) else ""
    if not token:
        return None
    url = f"{GITHUB_API_BASE}/repos/{repo}/commits/{sha}/pulls"
    headers = {
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION, "User-Agent": "bouncer-judge-decision-model",
    }
    fetch = transport or _github_urllib_get_transport
    try:
        resp = fetch(url, headers, float(timeout_seconds))
    except GithubPublishError as exc:
        if exc.error_code == "redirect_refused":
            raise
        return None
    if 300 <= resp.status < 400:
        raise GithubPublishError(f"GitHub API HTTP {resp.status} redirect refused", error_code="redirect_refused", http_status=resp.status)
    if not (200 <= resp.status < 300):
        return None
    try:
        data = json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, list) or not data or not isinstance(data[0], Mapping):
        return None
    first = data[0]
    try:
        pr_num = int(first.get("number") or 0)
    except (TypeError, ValueError):
        pr_num = 0
    return str(first.get("title") or ""), str(first.get("body") or ""), pr_num


def publish_check_runs(
    *, repository: str, head_sha: str, check_runs: Sequence[Mapping[str, Any]],
    env: Mapping[str, str] | None = None, transport: GithubTransportFn | None = None,
    timeout_seconds: float = 20.0, private_markers: Sequence[str] = (), policy_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Publish Check Run payloads to GitHub Checks API fail-closed without following redirects."""
    repo, sha = _validate_repo_and_sha(repository, head_sha)
    raw_tok = (os.environ if env is None else env).get(GITHUB_TOKEN_ENV_VAR, "")
    token = raw_tok.strip() if isinstance(raw_tok, str) else ""
    if not token:
        raise GithubPublishError(f"{GITHUB_TOKEN_ENV_VAR} missing from environment", error_code="missing_github_token", exit_code=3)

    url = f"{GITHUB_API_BASE}/repos/{repo}/check-runs"
    headers = {
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION, "Content-Type": "application/json",
        "User-Agent": "bouncer-judge-decision-model",
    }
    send, published = (transport or _github_urllib_transport), []
    for item in check_runs:
        body_obj = {**dict(item), "head_sha": sha}
        assert_check_run_public_isolated(body_obj, private_markers=private_markers, policy_path=policy_path)
        body_bytes = json.dumps(body_obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        resp = send(url, body_bytes, headers, float(timeout_seconds))
        if 300 <= resp.status < 400:
            raise GithubPublishError(f"GitHub API HTTP {resp.status} redirect refused", error_code="redirect_refused", http_status=resp.status)
        if not (200 <= resp.status < 300):
            raise GithubPublishError(f"GitHub Checks API returned HTTP {resp.status}", error_code="github_api_error", http_status=resp.status)
        published.append({"name": str(body_obj.get("name", "")), "conclusion": str(body_obj.get("conclusion", "")), "http_status": resp.status})
    return published


def _run_shadow_cohort(
    *, shadow_spec_paths: Sequence[PathLike], glide_client: client_mod.FastinoClient,
    deterministic_evidence: Mapping[str, Any] | None, slice_contract: str, done_when_criteria: Sequence[str],
    diff_files: checks_mod.DiffFilesLike, pr_title: str, pr_body: str, commit_messages: Sequence[str],
    surviving_mutants: Sequence[Mapping[str, Any]], private_markers: Sequence[str],
    thresholds_path: Union[PathLike, None], telemetry: telemetry_mod.TelemetryWriter | None,
    run_context: Mapping[str, Any] | None, head_sha: str, candidate_tree: str,
    prior_retention_hard_stop: bool, policy_path: Path | None,
) -> tuple[dict[str, Any], bool]:
    """Evaluate optional shadow/experimental specs without ever blocking Ruleset B."""
    if prior_retention_hard_stop or not shadow_spec_paths:
        return (
            _build_check_run(
                name=SHADOW_CHECK_NAME, head_sha=head_sha, conclusion="neutral", candidate_tree=candidate_tree,
                serving_model="none", confidence_band="neutral",
                retention_header="unconfirmed" if prior_retention_hard_stop else "n/a",
                request_id="none", error_code="retention_unconfirmed" if prior_retention_hard_stop else None,
                spec_id="shadow-cohort",
                notice=RETENTION_HARD_STOP_NOTICE if prior_retention_hard_stop else "no shadow specs configured",
                extra_lines=("shadow_specs_evaluated: 0", "shadow_errors: 0"),
                private_markers=private_markers, policy_path=policy_path,
            ),
            prior_retention_hard_stop,
        )

    evaluated, errors, hard_stop = 0, 0, False
    last_model, last_ret, last_req, last_err = "none", "n/a", "none", None
    for raw_path in shadow_spec_paths:
        try:
            qspec = spec_mod.load_spec_file(raw_path)
            if not lint_mod.lint_spec(qspec).passed:
                errors, last_err = errors + 1, "spec_lint_failed"
                continue
            if qspec.shape == "choice":
                res = mutant_triage_mod.evaluate_mutant_triage(
                    glide_client=glide_client, deterministic_evidence=deterministic_evidence,
                    surviving_mutants=surviving_mutants, private_markers=private_markers,
                    thresholds_path=thresholds_path, spec_path=raw_path, telemetry=telemetry,
                    run_context=run_context, execution_mode="shadow",
                )
                evaluated += 1
                last_model, last_ret = (res.serving_model or last_model), (res.retention or last_ret)
                if res.exit_code == 5:
                    hard_stop, errors, last_err = True, errors + 1, res.error_code or "retention_unconfirmed"
                    break
                if res.error_code:
                    errors, last_err = errors + 1, res.error_code
            elif qspec.shape == "two_level_tree" and qspec.category_slot == mutant_triage_mod.CATEGORY_SLOT:
                res_t = mutant_triage_mod.evaluate_mutant_tree(
                    glide_client=glide_client, deterministic_evidence=deterministic_evidence,
                    surviving_mutants=surviving_mutants, private_markers=private_markers,
                    thresholds_path=thresholds_path, spec_path=raw_path, telemetry=telemetry,
                    run_context=run_context, execution_mode="shadow",
                )
                evaluated += 1
                last_model, last_ret = (res_t.serving_model or last_model), (res_t.retention or last_ret)
                t_req = next((m.request_id for m in reversed(res_t.mutants) if m.request_id), "")
                if t_req:
                    last_req = t_req
                if res_t.exit_code == 5:
                    hard_stop, errors, last_err = True, errors + 1, res_t.error_code or "retention_unconfirmed"
                    break
                if res_t.error_code:
                    errors, last_err = errors + 1, res_t.error_code
            elif qspec.shape in ("single_noul", "parallel_noul", "per_item_noul") and qspec.category_slot in checks_mod.CATEGORY_SLOTS:
                res_n = checks_mod.evaluate_noul_suite(
                    glide_client=glide_client, slice_contract=slice_contract, done_when_criteria=done_when_criteria,
                    deterministic_evidence=deterministic_evidence, diff_files=diff_files, pr_title=pr_title,
                    pr_body=pr_body, commit_messages=commit_messages, private_markers=private_markers,
                    thresholds_path=thresholds_path, spec_paths={qspec.category_slot: raw_path},
                    categories=(qspec.category_slot,),
                    telemetry=telemetry, run_context=run_context, execution_mode="shadow",
                )
                evaluated += 1
                last_model, last_ret, last_req = (res_n.serving_model or last_model), (res_n.retention or last_ret), (res_n.request_id or last_req)
                if res_n.exit_code == 5:
                    hard_stop, errors, last_err = True, errors + 1, res_n.error_code or "retention_unconfirmed"
                    break
                if res_n.error_code:
                    errors, last_err = errors + 1, res_n.error_code
            else:
                errors, last_err = errors + 1, "unsupported_shadow_shape"
        except (spec_mod.SpecValidationError, client_mod.DecisionModelError, ValueError):
            errors, last_err = errors + 1, "shadow_spec_error"

    conclusion = "success" if (evaluated > 0 and errors == 0 and not hard_stop) else "neutral"
    return (
        _build_check_run(
            name=SHADOW_CHECK_NAME, head_sha=head_sha, conclusion=conclusion, candidate_tree=candidate_tree,
            serving_model=last_model, confidence_band="pass" if conclusion == "success" else "neutral",
            retention_header=_san_retention(last_ret, short_circuited=(evaluated == 0), hard_stop=hard_stop),
            request_id=last_req, error_code=last_err, spec_id="shadow-cohort",
            notice=RETENTION_HARD_STOP_NOTICE if hard_stop else "non-blocking shadow telemetry cohort",
            extra_lines=(f"shadow_specs_evaluated: {evaluated}", f"shadow_errors: {errors}"),
            private_markers=private_markers, policy_path=policy_path,
        ),
        hard_stop,
    )


def _write_check_runs_file(out_dir: PathLike, artifact: Mapping[str, Any], *, private_markers: Sequence[str], policy_path: Path | None) -> None:
    out_path = Path(out_dir)
    if os.path.lexists(out_path) and os.path.islink(out_path):
        raise PublicIsolationError("output_dir must not be a symlink")
    out_path.mkdir(parents=True, exist_ok=True)
    assert_check_run_public_isolated(artifact, private_markers=private_markers, policy_path=policy_path)
    out_file = out_path / "check-runs.json"
    if os.path.lexists(out_file) and os.path.islink(out_file):
        raise PublicIsolationError("check-runs.json must not be a symlink")
    data = (json.dumps(artifact, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PublicIsolationError("check-runs.json must be a regular file")
        view, off = memoryview(data), 0
        while off < len(view):
            n = os.write(fd, view[off:])
            if n <= 0:
                raise PublicIsolationError("short write to check-runs.json")
            off += n
    finally:
        os.close(fd)


def run_ci_checks(
    *, glide_client: client_mod.FastinoClient, slice_contract: str, done_when_criteria: Sequence[str],
    deterministic_evidence: Mapping[str, Any] | None, diff_files: checks_mod.DiffFilesLike,
    surviving_mutants: Sequence[Mapping[str, Any]] = (), pr_title: str = "", pr_body: str = "",
    commit_messages: Sequence[str] = (), private_markers: Sequence[str] = (),
    thresholds_path: Union[PathLike, None] = None, specs_dir: Union[PathLike, None] = None,
    mutant_spec_path: Union[PathLike, None] = None, shadow_spec_paths: Sequence[PathLike] = (),
    telemetry_dir: Union[PathLike, None] = None, output_dir: Union[PathLike, None] = None,
    repository: str = "", head_sha: str = "", run_context: Mapping[str, Any] | None = None,
    publish_github: bool = False, github_env: Mapping[str, str] | None = None,
    github_transport: GithubTransportFn | None = None, policy_path: Path | None = None,
) -> dict[str, Any]:
    """Run all decision-model checks fail-closed and emit isolated Check Run payloads."""
    telemetry = telemetry_mod.TelemetryWriter(telemetry_dir, policy_path=policy_path) if telemetry_dir else None
    noul_res = checks_mod.evaluate_noul_suite(
        glide_client=glide_client, slice_contract=slice_contract, done_when_criteria=done_when_criteria,
        deterministic_evidence=deterministic_evidence, diff_files=diff_files, pr_title=pr_title,
        pr_body=pr_body, commit_messages=commit_messages, private_markers=private_markers,
        thresholds_path=thresholds_path, specs_dir=specs_dir, telemetry=telemetry,
        run_context=run_context, execution_mode="blocking",
    )

    retention_hard_stop = noul_res.exit_code == 5
    candidate_tree = noul_res.candidate_tree or (str(deterministic_evidence.get("candidate_tree", "")).strip() if isinstance(deterministic_evidence, Mapping) else "")
    noul_ok_meta = (noul_res.retention in client_mod.ALLOWED_RETENTION_VALUES) and (noul_res.serving_model == client_mod.PINNED_SERVING_MODEL)

    check_runs: list[dict[str, Any]] = []
    for slot in checks_mod.CATEGORY_SLOTS:
        cv = noul_res.categories[slot]
        is_pass = (not retention_hard_stop) and noul_res.exit_code in (0, 1) and noul_ok_meta and cv.band == "pass" and cv.check_conclusion == "success" and cv.error_code is None
        check_runs.append(_build_check_run(
            name=f"{checks_mod.CHECK_NAME_PREFIX}{slot}", head_sha=head_sha, conclusion="success" if is_pass else "failure",
            candidate_tree=candidate_tree, serving_model=cv.serving_model or noul_res.serving_model,
            confidence_band=cv.band, retention_header=_san_retention(noul_res.retention, hard_stop=retention_hard_stop),
            request_id=cv.request_id or noul_res.request_id, error_code=cv.error_code or (noul_res.error_code if not is_pass else None),
            spec_id=cv.spec_id, notice=RETENTION_HARD_STOP_NOTICE if retention_hard_stop else "",
            private_markers=private_markers, policy_path=policy_path,
        ))

    mutant_res: mutant_triage_mod.MutantTriageResult | None = None
    if retention_hard_stop:
        mt_extra, mt_notice = _mutant_triage_consensus_details(None, hard_stop=True)
        check_runs.append(_build_check_run(
            name=mutant_triage_mod.CHECK_NAME, head_sha=head_sha, conclusion="failure",
            candidate_tree=candidate_tree, serving_model="none", confidence_band="unsure",
            retention_header="unconfirmed", request_id=noul_res.request_id,
            error_code=noul_res.error_code or "retention_unconfirmed", spec_id="mutant-triage",
            notice=mt_notice, extra_lines=mt_extra, private_markers=private_markers, policy_path=policy_path,
        ))
    else:
        mutant_res = mutant_triage_mod.evaluate_mutant_triage(
            glide_client=glide_client, deterministic_evidence=deterministic_evidence,
            surviving_mutants=surviving_mutants, private_markers=private_markers,
            thresholds_path=thresholds_path, spec_path=mutant_spec_path, telemetry=telemetry,
            run_context=run_context, execution_mode="blocking",
        )
        m_hs = mutant_res.exit_code == 5
        retention_hard_stop = retention_hard_stop or m_hs
        m_meta_ok = (mutant_res.retention in client_mod.ALLOWED_RETENTION_VALUES) and (mutant_res.serving_model == client_mod.PINNED_SERVING_MODEL)
        m_pass = (not m_hs) and mutant_res.ok and mutant_res.band == "pass" and mutant_res.check_conclusion == "success" and mutant_res.error_code is None and (mutant_res.short_circuited or m_meta_ok)
        m_req_id = next((m.request_id for m in reversed(mutant_res.mutants) if m.request_id), "none")
        mt_extra, mt_notice = _mutant_triage_consensus_details(mutant_res, hard_stop=m_hs)
        check_runs.append(_build_check_run(
            name=mutant_triage_mod.CHECK_NAME, head_sha=head_sha, conclusion="success" if m_pass else "failure",
            candidate_tree=candidate_tree or mutant_res.candidate_tree,
            serving_model="short-circuit" if mutant_res.short_circuited else mutant_res.serving_model,
            confidence_band=mutant_res.band,
            retention_header=_san_retention(mutant_res.retention, short_circuited=mutant_res.short_circuited, hard_stop=m_hs),
            request_id=m_req_id,
            error_code=mutant_res.error_code, spec_id=mutant_res.spec_id,
            notice=mt_notice, extra_lines=mt_extra,
            private_markers=private_markers, policy_path=policy_path,
        ))

    shadow_run, shadow_hs = _run_shadow_cohort(
        shadow_spec_paths=shadow_spec_paths, glide_client=glide_client, deterministic_evidence=deterministic_evidence,
        slice_contract=slice_contract, done_when_criteria=done_when_criteria, diff_files=diff_files,
        pr_title=pr_title, pr_body=pr_body, commit_messages=commit_messages, surviving_mutants=surviving_mutants,
        private_markers=private_markers, thresholds_path=thresholds_path, telemetry=telemetry,
        run_context=run_context, head_sha=head_sha, candidate_tree=candidate_tree,
        prior_retention_hard_stop=retention_hard_stop, policy_path=policy_path,
    )
    retention_hard_stop = retention_hard_stop or shadow_hs
    check_runs.append(shadow_run)

    ruleset_b_passed = all(cr["conclusion"] == "success" for cr in check_runs[:4])
    codes = [noul_res.exit_code] + ([mutant_res.exit_code] if mutant_res is not None else [])
    exit_code = 5 if (retention_hard_stop or 5 in codes) else (0 if ruleset_b_passed else (max(c for c in codes if c != 0) if any(c != 0 for c in codes) else 1))

    if output_dir is not None:
        _write_check_runs_file(output_dir, {"schema_version": 1, "ruleset_b_passed": ruleset_b_passed, "check_runs": check_runs}, private_markers=private_markers, policy_path=policy_path)

    published = publish_check_runs(repository=repository, head_sha=head_sha, check_runs=check_runs, env=github_env, transport=github_transport, private_markers=private_markers, policy_path=policy_path) if publish_github else []
    return {
        "ok": ruleset_b_passed, "exit_code": exit_code, "ruleset_b_passed": ruleset_b_passed,
        "retention_hard_stop": retention_hard_stop, "check_runs": check_runs, "published": published,
        "noul_result": noul_res.to_dict(), "mutant_result": mutant_res.to_dict() if mutant_res is not None else None,
    }


def _load_cli_inputs(
    args: argparse.Namespace,
    *,
    repo_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    github_get_transport: GithubGetTransportFn | None = None,
) -> dict[str, Any]:
    env_map = os.environ if env is None else env
    cwd = repo_dir if repo_dir is not None else Path.cwd()
    event_data: dict[str, Any] = {}
    ev_path = args.event_json or env_map.get("GITHUB_EVENT_PATH", "")
    if ev_path and os.path.lexists(ev_path):
        try:
            parsed = json.loads(_read_regular_text(ev_path))
            event_data = parsed if isinstance(parsed, dict) else {}
        except (OSError, ValueError, json.JSONDecodeError):
            event_data = {}

    pr_obj = event_data.get("pull_request") if isinstance(event_data.get("pull_request"), dict) else {}
    mg_obj = event_data.get("merge_group") if isinstance(event_data.get("merge_group"), dict) else {}
    repo_obj = event_data.get("repository") if isinstance(event_data.get("repository"), dict) else {}
    pr_head = pr_obj.get("head") if isinstance(pr_obj.get("head"), dict) else {}
    pr_base = pr_obj.get("base") if isinstance(pr_obj.get("base"), dict) else {}

    repo = args.repository or env_map.get("GITHUB_REPOSITORY", "") or str(repo_obj.get("full_name") or "")
    head_sha = args.head_sha or str(pr_head.get("sha") or "") or str(mg_obj.get("head_sha") or "") or env_map.get("GITHUB_SHA", "")
    base_sha = args.base_sha or str(pr_base.get("sha") or "") or str(mg_obj.get("base_sha") or "")
    try:
        pr_number = int(args.pr_number or pr_obj.get("number") or 0)
    except ValueError:
        pr_number = 0

    evidence: dict[str, Any] | None = None
    if args.evidence_file:
        try:
            evidence = _normalize_evidence(json.loads(_read_regular_text(args.evidence_file)))
        except (OSError, ValueError, json.JSONDecodeError):
            evidence = None

    commit_messages: list[str] = []
    if _SHA40_RE.fullmatch(base_sha) and _SHA40_RE.fullmatch(head_sha):
        commit_messages = [m.strip() for m in _git_readonly(cwd, ["log", "--format=%B%x1e", f"{base_sha}..{head_sha}"]).split("\x1e") if m.strip()]
    diff_files: dict[str, str] = {}
    if args.diff_file:
        raw_d = _read_regular_text(args.diff_file)
        try:
            pd = json.loads(raw_d)
        except json.JSONDecodeError:
            pd = None
        if isinstance(pd, dict):
            diff_files = {str(k): str(v) for k, v in pd.items()}
        elif isinstance(pd, list):
            diff_files = {str(e["path"]): str(e.get("patch", "")) for e in pd if isinstance(e, Mapping) and "path" in e}
        else:
            diff_files = _parse_unified_diff(raw_d)
    elif _SHA40_RE.fullmatch(base_sha) and _SHA40_RE.fullmatch(head_sha):
        diff_files = _parse_unified_diff(_git_readonly(cwd, ["diff", "--no-ext-diff", "--no-textconv", "--unified=3", f"{base_sha}...{head_sha}"]))

    if pr_obj:
        pr_title = str(pr_obj.get("title") or "")
        pr_body = str(pr_obj.get("body") or "")
    else:
        fetched = _fetch_commit_pr_metadata(repo, head_sha, env=env_map, transport=github_get_transport)
        if fetched is not None:
            pr_title, pr_body, fetched_num = fetched
            if pr_number == 0 and fetched_num > 0:
                pr_number = fetched_num
        elif commit_messages:
            first_lines = [ln.strip() for ln in commit_messages[0].splitlines() if ln.strip()]
            pr_title = first_lines[0] if first_lines else ""
            pr_body = "\n\n".join(commit_messages)
        else:
            pr_title, pr_body = "", ""

    slice_contract, done_when = "", []
    if args.contract_file:
        raw_c = _read_regular_text(args.contract_file)
        try:
            pc = json.loads(raw_c)
        except json.JSONDecodeError:
            pc = None
        if isinstance(pc, dict):
            slice_contract = str(pc.get("slice_contract") or "")
            done_when = [str(x) for x in pc.get("done_when_criteria", [])] if isinstance(pc.get("done_when_criteria"), list) else []
        else:
            slice_contract, done_when = raw_c, _parse_done_when_criteria(raw_c)
    elif _SHA40_RE.fullmatch(base_sha):
        m_slice = re.search(r"(?im)^Closes-slice:\s*(\S+)\s*$", "\n".join(commit_messages + [pr_body]))
        if m_slice and _SLICE_PATH_RE.fullmatch(m_slice.group(1)):
            slice_contract = _git_readonly(cwd, ["show", f"{base_sha}:{m_slice.group(1)}"])
            done_when = _parse_done_when_criteria(slice_contract)

    mutants: list[dict[str, Any]] = []
    if args.mutants_file:
        pm = json.loads(_read_regular_text(args.mutants_file))
        raw_m = pm if isinstance(pm, list) else (pm.get("surviving_mutants", []) if isinstance(pm, dict) else [])
        mutants = [dict(x) for x in raw_m if isinstance(x, Mapping)]

    return {
        "repository": repo, "head_sha": head_sha, "base_sha": base_sha, "pr_number": pr_number,
        "pr_title": pr_title, "pr_body": pr_body,
        "evidence": evidence, "diff_files": diff_files, "commit_messages": commit_messages,
        "slice_contract": slice_contract, "done_when_criteria": done_when, "mutants": mutants,
    }


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Privileged CI Check-Run runner for decision-model checks (#82).")
    for flag, env_key in (
        ("--evidence-file", "DM_EVIDENCE_FILE"), ("--event-json", "DM_EVENT_JSON"), ("--diff-file", "DM_DIFF_FILE"),
        ("--contract-file", "DM_CONTRACT_FILE"), ("--mutants-file", "DM_MUTANTS_FILE"), ("--output-dir", "DM_OUTPUT_DIR"),
        ("--telemetry-dir", "DM_TELEMETRY_DIR"), ("--repository", "DM_REPOSITORY"), ("--head-sha", "DM_HEAD_SHA"),
        ("--base-sha", "DM_BASE_SHA"), ("--pr-number", "DM_PR_NUMBER"),
    ):
        p.add_argument(flag, default=os.environ.get(env_key, ""))
    p.add_argument("--shadow-spec", action="append", default=[])
    p.add_argument("--publish-github", action="store_true", default=(os.environ.get("DM_PUBLISH_GITHUB", "").lower() in ("1", "true", "yes")))
    p.add_argument("--fail-on-red", action="store_true", default=(os.environ.get("DM_FAIL_ON_RED", "").lower() in ("1", "true", "yes")))
    return p.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        ctx = _load_cli_inputs(args)
        report = run_ci_checks(
            glide_client=client_mod.FastinoClient(), slice_contract=ctx["slice_contract"],
            done_when_criteria=ctx["done_when_criteria"], deterministic_evidence=ctx["evidence"],
            diff_files=ctx["diff_files"], surviving_mutants=ctx["mutants"], pr_title=ctx["pr_title"],
            pr_body=ctx["pr_body"], commit_messages=ctx["commit_messages"], shadow_spec_paths=args.shadow_spec,
            telemetry_dir=args.telemetry_dir or None, output_dir=args.output_dir or None,
            repository=ctx["repository"], head_sha=ctx["head_sha"],
            run_context={"run_id": os.environ.get("GITHUB_RUN_ID", ""), "repo": ctx["repository"] or "unknown", "pr_number": ctx["pr_number"], "base_sha": ctx["base_sha"], "head_sha": ctx["head_sha"], "judge_git_sha": os.environ.get("GITHUB_ACTION_REF", "")},
            publish_github=bool(args.publish_github),
        )
    except PublicIsolationError as exc:
        print(json.dumps({"ok": False, "error": "public_isolation_error"}), file=sys.stderr)
        return exc.exit_code
    except GithubPublishError as exc:
        print(json.dumps({"ok": False, "error": exc.error_code, "http_status": exc.http_status}), file=sys.stderr)
        return exc.exit_code
    except (OSError, ValueError, json.JSONDecodeError):
        print(json.dumps({"ok": False, "error": "invalid_input"}), file=sys.stderr)
        return 2

    summary = {"ok": report["ruleset_b_passed"], "check_runs": report["check_runs"], "published": report["published"]}
    assert_check_run_public_isolated(summary)
    print(json.dumps(summary, sort_keys=True))
    return 0 if (args.publish_github and not args.fail_on_red) else int(report["exit_code"])


if __name__ == "__main__":
    raise SystemExit(main())
