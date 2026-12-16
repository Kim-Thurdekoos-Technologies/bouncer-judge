#!/usr/bin/env python3
"""Issue #46: Isolated whole-engine grade worker for bouncer-judge.

Verifies candidate git tree provenance before and after execution, runs cargo-nextest
under a strictly allowlisted environment (zero judge secrets or GitHub/Actions tokens),
evaluates `actions/engine-grade` against the verified judge-owned register and baseline,
and writes a single tree-hash-bound canonical artifact JSON outside the checkout.
"""

from __future__ import annotations

import argparse
import errno
import hmac
import json
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from mapper import DEFAULT_SCAN_DIRS, MapperError, map_candidate_checkout  # noqa: E402
from register import (  # noqa: E402
    DEFAULT_REGISTER_PATH,
    SHA256_BARE_RE,
    RegisterError,
    _validate_raw_path,
    compute_sha256,
    load_register,
)
from report import (  # noqa: E402
    DEFAULT_BASELINE_PATH,
    VALID_MODES,
    ReportError,
    _normalize_output_path,
    _reject_non_regular_existing,
    _sanitize_text,
    _write_regular_file_no_symlinks,
    evaluate_report,
    load_baseline,
    validate_baseline_against_register,
)

ARTIFACT_SCHEMA = "bouncer-judge.engine-grade-artifact.v1"
ARTIFACT_SCHEMA_VERSION = 1
ARTIFACT_FILENAME = "engine-grade-artifact.json"
ALLOWED_EXECUTION_SOURCES = frozenset({"cargo-nextest", "precomputed-nextest"})
ALLOWED_NEXTEST_EXIT_CODES = frozenset({0, 100})
DEFAULT_TIMEOUT_SECONDS = 900
MAX_NEXTEST_OUTPUT_BYTES = 64 * 1024 * 1024

HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
RUN_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")

ALLOWED_ENV_KEYS = frozenset({
    "AR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_JOBS",
    "CARGO_HOME",
    "CARGO_INCREMENTAL",
    "CARGO_NET_OFFLINE",
    "CARGO_TARGET_DIR",
    "CARGO_TERM_COLOR",
    "CC",
    "CXX",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOGNAME",
    "NEXTEST_COLOR",
    "NO_COLOR",
    "PATH",
    "PKG_CONFIG",
    "PKG_CONFIG_PATH",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUST_BACKTRACE",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "TERM",
    "TZ",
    "USER",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
})
FORBIDDEN_EXACT_ENV = frozenset({
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_OUTPUT",
    "GITHUB_ENV",
    "GITHUB_PATH",
    "GITHUB_STEP_SUMMARY",
    "FASTINO_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "RUSTC_WRAPPER",
})
FORBIDDEN_ENV_PREFIXES = (
    "GITHUB_",
    "ACTIONS_",
    "RUNNER_",
    "JUDGE_",
    "VERDICT_STORE",
    "NEGATIVE_CONTROL",
    "MODEL_API_KEY",
    "FASTINO_",
    "AWS_",
    "SECRET_",
    "EG_",
)
FORBIDDEN_ENV_SUBSTRINGS = ("TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY", "API_KEY")
GIT_ENV_KEYS = frozenset({"HOME", "LANG", "LC_ALL", "LOGNAME", "PATH", "TZ", "USER"})
PROTECTED_PATH_SEGMENTS = frozenset({"verdict-store", "private-controls"})


class EngineGradeCIError(ValueError):
    """Fail-closed CI gate error carrying a fixed, non-sensitive reason code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def validate_hex40(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not HEX40_RE.fullmatch(value):
        raise EngineGradeCIError("invalid_input", f"{label} must be a 40-char lowercase hex SHA")
    return value


def validate_sha256(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not SHA256_BARE_RE.fullmatch(value):
        raise EngineGradeCIError("invalid_input", f"{label} must be a 64-char lowercase hex SHA-256")
    return value


def validate_run_id(value: str) -> str:
    if not isinstance(value, str) or not RUN_ID_RE.fullmatch(value):
        raise EngineGradeCIError("invalid_input", "run_id must match [A-Za-z0-9._-]{1,64}")
    return value


def validate_run_attempt(value: Any) -> int:
    if isinstance(value, str):
        if not re.fullmatch(r"[1-9][0-9]{0,9}", value):
            raise EngineGradeCIError("invalid_input", "run_attempt must be a positive integer")
        return int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise EngineGradeCIError("invalid_input", "run_attempt must be a positive integer")
    return value


def compute_artifact_binding(payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest over the artifact payload excluding binding_sha256."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return compute_sha256(encoded)


def append_regular_file_no_symlinks(path: str | Path, content: bytes, *, label: str) -> None:
    """Append bytes to a regular file without traversing or opening symlinks or non-regular files."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if not o_nofollow or not o_directory:
        raise EngineGradeCIError("io_error", "platform lacks O_NOFOLLOW/O_DIRECTORY")
    try:
        target, parts = _normalize_output_path(path, label=label)
    except ReportError as exc:
        raise EngineGradeCIError("invalid_input", str(exc)) from exc

    cur_fd = -1
    file_fd = -1
    try:
        cur_fd = os.open("/", os.O_RDONLY | o_directory)
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        filename = parts[-1]
        _reject_non_regular_existing(cur_fd, filename, label=label, display=target)
        file_fd = os.open(filename, os.O_WRONLY | os.O_APPEND | os.O_CREAT | o_nofollow | o_nonblock, 0o644, dir_fd=cur_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise EngineGradeCIError("io_error", f"{label} is not a regular file")
        view = memoryview(content)
        while view:
            written = os.write(file_fd, view)
            view = view[written:]
    except EngineGradeCIError:
        raise
    except ReportError as exc:
        raise EngineGradeCIError("io_error", str(exc)) from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
            raise EngineGradeCIError("io_error", f"{label} traverses a symlink") from exc
        raise EngineGradeCIError("io_error", f"cannot append {label}: {exc.strerror or type(exc).__name__}") from exc
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if cur_fd >= 0:
            os.close(cur_fd)


def assert_isolated_env(env: Mapping[str, str]) -> None:
    """Fail closed if any privileged or secret-shaped environment variable is exposed."""
    leaked: list[str] = []
    for key in env:
        upper = key.upper()
        if (
            upper in FORBIDDEN_EXACT_ENV
            or any(upper.startswith(p) for p in FORBIDDEN_ENV_PREFIXES)
            or any(sub in upper for sub in FORBIDDEN_ENV_SUBSTRINGS)
        ):
            leaked.append(key)
    if leaked:
        raise EngineGradeCIError("isolation_error", f"worker environment exposes forbidden keys: {sorted(leaked)}")


def build_stripped_env(base_env: Mapping[str, str] | None = None, *, tmpdir: str | Path | None = None) -> dict[str, str]:
    """Construct a strictly allowlisted environment for untrusted candidate execution."""
    src = base_env if base_env is not None else os.environ
    clean: dict[str, str] = {}
    for key in sorted(ALLOWED_ENV_KEYS):
        val = src.get(key)
        if isinstance(val, str) and "\x00" not in val:
            clean[key] = val
    if tmpdir is not None:
        clean["TMPDIR"] = os.fspath(tmpdir)
    clean["CARGO_TERM_COLOR"] = "never"
    clean["NEXTEST_COLOR"] = "never"
    clean["NO_COLOR"] = "1"
    clean["BOUNCER_JUDGE_ISOLATED_WORKER"] = "1"
    assert_isolated_env(clean)
    return clean


def _safe_git_env(base_env: Mapping[str, str] | None = None, *, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    src = base_env if base_env is not None else os.environ
    env = {k: src[k] for k in sorted(GIT_ENV_KEYS) if k in src and isinstance(src[k], str) and "\x00" not in src[k]}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


def _git(repo: Path, args: Sequence[str], *, env: Mapping[str, str], label: str) -> str:
    cmd = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.sshCommand=/bin/false", *args]
    try:
        proc = subprocess.run(cmd, cwd=os.fspath(repo), env=dict(env), capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EngineGradeCIError("provenance_mismatch", f"git failed during {label}") from exc
    if proc.returncode != 0:
        raise EngineGradeCIError("provenance_mismatch", f"git exited {proc.returncode} during {label}")
    return proc.stdout


def _check_no_symlink_ancestors(path: Path, *, label: str) -> None:
    cur = Path("/")
    for part in path.parts[1:]:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise EngineGradeCIError("invalid_input", f"cannot inspect {label}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise EngineGradeCIError("invalid_input", f"{label} traverses a symlink")


def validate_output_dir(output_dir: str | Path, *, candidate_dir: Path) -> Path:
    try:
        raw_out = _validate_raw_path(output_dir, label="output-dir", allow_trailing_slash=True)
    except RegisterError as exc:
        raise EngineGradeCIError("invalid_input", str(exc)) from exc
    full_out = raw_out if raw_out.is_absolute() else (Path(os.getcwd()) / raw_out)
    if ".." in full_out.parts:
        raise EngineGradeCIError("invalid_input", "output-dir must not contain '..' segments")
    _check_no_symlink_ancestors(full_out, label="output-dir")
    if full_out.exists() and not full_out.is_dir():
        raise EngineGradeCIError("invalid_input", "output-dir must be a directory")
    real_out = os.path.realpath(full_out)
    real_cand = os.path.realpath(candidate_dir)
    if os.path.commonpath([real_cand, real_out]) == real_cand:
        raise EngineGradeCIError("invalid_input", "output-dir must reside outside candidate checkout")
    for seg in (*full_out.parts, *Path(real_out).parts):
        if seg.lower() in PROTECTED_PATH_SEGMENTS:
            raise EngineGradeCIError("isolation_error", "output-dir points to a protected path")
    return full_out


def verify_clean_candidate_tree(
    candidate_dir: str | Path,
    expected_tree: str,
    *,
    expected_head_sha: str = "",
    phase: str,
    base_env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Verify HEAD^{tree}, optional HEAD commit, clean status, and live write-tree match expected_tree."""
    expected = validate_hex40(expected_tree, label="expected-tree")
    exp_head = validate_hex40(expected_head_sha, label="head-sha") if expected_head_sha else ""
    try:
        raw_cand = _validate_raw_path(candidate_dir, label="candidate-dir", allow_trailing_slash=True)
    except RegisterError as exc:
        raise EngineGradeCIError("invalid_input", str(exc)) from exc
    full_cand = raw_cand if raw_cand.is_absolute() else (Path(os.getcwd()) / raw_cand)
    _check_no_symlink_ancestors(full_cand, label="candidate-dir")
    if not full_cand.is_dir():
        raise EngineGradeCIError("invalid_input", "candidate-dir is not a directory")

    git_env = _safe_git_env(base_env)
    top = _git(full_cand, ["rev-parse", "--show-toplevel"], env=git_env, label=f"{phase} toplevel").strip()
    if os.path.realpath(top) != os.path.realpath(full_cand):
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] candidate-dir is not the git repository root")

    head_tree = _git(full_cand, ["rev-parse", "--verify", "HEAD^{tree}"], env=git_env, label=f"{phase} HEAD tree").strip()
    if not HEX40_RE.fullmatch(head_tree) or not hmac.compare_digest(head_tree, expected):
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] HEAD tree does not match expected candidate-tree")

    head_sha = _git(full_cand, ["rev-parse", "--verify", "HEAD^{commit}"], env=git_env, label=f"{phase} HEAD commit").strip()
    if not HEX40_RE.fullmatch(head_sha):
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] invalid HEAD commit SHA")
    if exp_head and not hmac.compare_digest(head_sha, exp_head):
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] HEAD commit does not match expected head-sha")

    dirty = _git(full_cand, ["status", "--porcelain", "--untracked-files=all"], env=git_env, label=f"{phase} git status")
    if dirty:
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] candidate working tree is dirty")

    with tempfile.TemporaryDirectory(prefix="eg-index-") as idx_dir:
        idx_env = _safe_git_env(base_env, extra={"GIT_INDEX_FILE": os.path.join(idx_dir, "index")})
        _git(full_cand, ["add", "-A"], env=idx_env, label=f"{phase} git add -A")
        live_tree = _git(full_cand, ["write-tree"], env=idx_env, label=f"{phase} git write-tree").strip()
    if not HEX40_RE.fullmatch(live_tree) or not hmac.compare_digest(live_tree, expected):
        raise EngineGradeCIError("provenance_mismatch", f"[{phase}] working tree hash does not match expected candidate-tree")
    return head_tree, head_sha


def _kill_proc_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    proc.wait()


def _run_capture_bounded(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    stdout_path: Path,
    max_bytes: int,
    timeout_seconds: int,
    label: str,
) -> tuple[int, int]:
    """Run subprocess with bounded stdout file capture and deadline; discard stderr to avoid leaks/deadlocks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow, 0o600)
    total = 0
    proc: subprocess.Popen[bytes] | None = None
    sel = selectors.DefaultSelector()
    try:
        try:
            proc = subprocess.Popen(
                list(cmd),
                cwd=os.fspath(cwd),
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            raise EngineGradeCIError("nextest_exec_error", f"failed to launch {label}") from exc
        assert proc.stdout is not None
        os.set_blocking(proc.stdout.fileno(), False)
        sel.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout_seconds
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_proc_group(proc)
                raise EngineGradeCIError("nextest_exec_error", f"{label} timed out after {timeout_seconds}s")
            events = sel.select(timeout=min(remaining, 1.0))
            for key, _ in events:
                try:
                    chunk = os.read(key.fileobj.fileno(), 65536)  # type: ignore[union-attr]
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > max_bytes:
                    _kill_proc_group(proc)
                    raise EngineGradeCIError("nextest_exec_error", f"{label} stdout exceeded {max_bytes} bytes")
                view = memoryview(chunk)
                while view:
                    written = os.write(out_fd, view)
                    view = view[written:]
        remaining = max(0.0, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            _kill_proc_group(proc)
            raise EngineGradeCIError("nextest_exec_error", f"{label} timed out after {timeout_seconds}s") from exc
        return rc, total
    finally:
        sel.close()
        os.close(out_fd)
        if proc is not None:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.poll() is None:
                _kill_proc_group(proc)


def _run_cargo_nextest(
    candidate_dir: Path,
    *,
    work_dir: Path,
    child_env: Mapping[str, str],
    timeout_seconds: int,
) -> tuple[Path, Path, int]:
    lock_path = candidate_dir / "Cargo.lock"
    try:
        st = os.lstat(lock_path)
    except OSError as exc:
        raise EngineGradeCIError("nextest_exec_error", "missing Cargo.lock in candidate checkout") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise EngineGradeCIError("nextest_exec_error", "Cargo.lock must be a regular non-symlink file")
    if shutil.which("cargo", path=child_env.get("PATH")) is None:
        raise EngineGradeCIError("nextest_exec_error", "cargo is not available on PATH")

    list_path = work_dir / "nextest-list.json"
    run_path = work_dir / "nextest-run.jsonl"
    list_rc, _ = _run_capture_bounded(
        ["cargo", "nextest", "list", "--workspace", "--locked", "--message-format", "json"],
        cwd=candidate_dir,
        env=child_env,
        stdout_path=list_path,
        max_bytes=MAX_NEXTEST_OUTPUT_BYTES,
        timeout_seconds=timeout_seconds,
        label="cargo nextest list",
    )
    if list_rc != 0:
        raise EngineGradeCIError("nextest_exec_error", f"cargo nextest list exited {list_rc}")

    run_env = dict(child_env)
    run_env["NEXTEST_EXPERIMENTAL_LIBTEST_JSON"] = "1"
    run_rc, run_bytes = _run_capture_bounded(
        [
            "cargo",
            "nextest",
            "run",
            "--workspace",
            "--locked",
            "--no-fail-fast",
            "--retries",
            "0",
            "--no-tests=pass",
            "--message-format",
            "libtest-json-plus",
        ],
        cwd=candidate_dir,
        env=run_env,
        stdout_path=run_path,
        max_bytes=MAX_NEXTEST_OUTPUT_BYTES,
        timeout_seconds=timeout_seconds,
        label="cargo nextest run",
    )
    if run_rc not in ALLOWED_NEXTEST_EXIT_CODES:
        raise EngineGradeCIError("nextest_exec_error", f"cargo nextest run exited {run_rc}")
    if run_rc == 100 and run_bytes == 0:
        raise EngineGradeCIError("nextest_exec_error", "cargo nextest run exited 100 without JSON output")
    return run_path, list_path, run_rc


def collect_engine_grade(
    *,
    candidate_dir: str | Path,
    output_dir: str | Path,
    expected_tree: str,
    run_id: str,
    run_attempt: int | str = 1,
    expected_head_sha: str = "",
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    lock_path: str | Path | None = None,
    register_root: str | Path | None = None,
    baseline_path: str | Path = DEFAULT_BASELINE_PATH,
    baseline_root: str | Path | None = None,
    mode: str | None = None,
    nextest_json_path: str | Path | None = None,
    nextest_list_path: str | Path | None = None,
    nextest_exit_code: int | None = None,
    scan_dirs: Sequence[str] = DEFAULT_SCAN_DIRS,
    base_env: Mapping[str, str] | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Run the isolated engine-grade worker and write a tree-hash-bound grade artifact."""
    exp_tree = validate_hex40(expected_tree, label="expected-tree")
    exp_head = validate_hex40(expected_head_sha, label="head-sha") if expected_head_sha else ""
    safe_run_id = validate_run_id(run_id)
    attempt = validate_run_attempt(run_attempt)
    if mode is not None and (not isinstance(mode, str) or mode not in VALID_MODES):
        raise EngineGradeCIError("invalid_input", f"invalid mode {mode!r}")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or timeout_seconds < 1:
        raise EngineGradeCIError("invalid_input", "timeout-seconds must be a positive integer")
    if nextest_json_path is None:
        if nextest_list_path is not None:
            raise EngineGradeCIError("invalid_input", "--nextest-list-json requires --nextest-json")
        if nextest_exit_code is not None:
            raise EngineGradeCIError("invalid_input", "--nextest-exit-code requires --nextest-json")
    else:
        rc_val = 0 if nextest_exit_code is None else nextest_exit_code
        if isinstance(rc_val, bool) or not isinstance(rc_val, int) or rc_val not in ALLOWED_NEXTEST_EXIT_CODES:
            raise EngineGradeCIError("invalid_input", "nextest-exit-code must be 0 or 100")

    try:
        raw_cand = _validate_raw_path(candidate_dir, label="candidate-dir", allow_trailing_slash=True)
    except RegisterError as exc:
        raise EngineGradeCIError("invalid_input", str(exc)) from exc
    cand_path = raw_cand if raw_cand.is_absolute() else (Path(os.getcwd()) / raw_cand)
    out_dir = validate_output_dir(output_dir, candidate_dir=cand_path)

    try:
        register = load_register(register_path, lock_path=lock_path, root_dir=register_root)
    except RegisterError as exc:
        raise EngineGradeCIError("register_integrity_error", str(exc)) from exc
    try:
        baseline = load_baseline(baseline_path, root_dir=baseline_root)
        validate_baseline_against_register(baseline, register)
    except ReportError as exc:
        raise EngineGradeCIError("baseline_integrity_error", str(exc)) from exc

    verified_tree, head_sha = verify_clean_candidate_tree(
        cand_path, exp_tree, expected_head_sha=exp_head, phase="pre-engine-grade", base_env=base_env
    )

    with tempfile.TemporaryDirectory(prefix="eg-work-") as work_str, tempfile.TemporaryDirectory(prefix="eg-tmp-") as child_tmp:
        os.chmod(work_str, 0o700)
        os.chmod(child_tmp, 0o700)
        if nextest_json_path is None:
            child_env = build_stripped_env(base_env, tmpdir=child_tmp)
            run_path, list_path, exec_rc = _run_cargo_nextest(
                cand_path, work_dir=Path(work_str), child_env=child_env, timeout_seconds=timeout_seconds
            )
            exec_source = "cargo-nextest"
            list_arg: str | Path | None = list_path
        else:
            run_path = Path(nextest_json_path)
            list_arg = nextest_list_path
            exec_rc = 0 if nextest_exit_code is None else nextest_exit_code
            exec_source = "precomputed-nextest"

        verify_clean_candidate_tree(
            cand_path, verified_tree, expected_head_sha=head_sha, phase="post-engine-grade", base_env=base_env
        )

        try:
            mapping = map_candidate_checkout(
                cand_path, run_path, register=register, nextest_list_path=list_arg, scan_dirs=scan_dirs
            )
            grade_report = evaluate_report(register, mapping, baseline, mode=mode)
        except MapperError as exc:
            raise EngineGradeCIError("mapping_error", str(exc)) from exc
        except (RegisterError, ReportError) as exc:
            raise EngineGradeCIError("report_error", str(exc)) from exc

    payload: dict[str, Any] = {
        "artifact_schema": ARTIFACT_SCHEMA,
        "execution": {"nextest_exit_code": exec_rc, "source": exec_source},
        "mapping": mapping.to_dict(),
        "provenance": {
            "candidate_tree": verified_tree,
            "head_sha": head_sha,
            "run_attempt": attempt,
            "run_id": safe_run_id,
        },
        "register": {
            "register_version": register.register_version,
            "schema_version": register.schema_version,
            "sha256": register.sha256,
        },
        "report": grade_report.to_dict(),
        "schema_version": ARTIFACT_SCHEMA_VERSION,
    }
    artifact: dict[str, Any] = {**payload, "binding_sha256": compute_artifact_binding(payload)}
    artifact_bytes = (json.dumps(artifact, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    artifact_sha256 = compute_sha256(artifact_bytes)

    artifact_path = out_dir / ARTIFACT_FILENAME
    try:
        _write_regular_file_no_symlinks(artifact_path, artifact_bytes, label="engine-grade artifact")
    except ReportError as exc:
        raise EngineGradeCIError("io_error", str(exc)) from exc

    return {
        "artifact": artifact,
        "artifact_path": str(artifact_path),
        "artifact_sha256": artifact_sha256,
        "candidate_tree": verified_tree,
        "gate_passed": grade_report.gate.passed,
        "head_sha": head_sha,
        "nextest_exit_code": exec_rc,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated whole-engine grade worker.")
    parser.add_argument("--candidate-dir", default=".", help="Candidate repository root checkout.")
    parser.add_argument("--output-dir", required=True, help="Output directory outside checkout.")
    parser.add_argument("--expected-tree", required=True, help="40-hex candidate git tree hash from outer-gate.")
    parser.add_argument("--head-sha", default="", help="Optional 40-hex expected HEAD commit SHA.")
    parser.add_argument("--run-id", required=True, help="Authoritative GitHub Actions run ID.")
    parser.add_argument("--run-attempt", default="1", help="Authoritative GitHub Actions run attempt.")
    parser.add_argument("--register", default=str(DEFAULT_REGISTER_PATH), help="Path to requirements.json.")
    parser.add_argument("--lock", default=None, help="Path to requirements.sha256 lockfile.")
    parser.add_argument("--register-root", default=None, help="Optional root boundary for register symlink checks.")
    parser.add_argument("--baseline", default=str(DEFAULT_BASELINE_PATH), help="Path to baseline.json.")
    parser.add_argument("--baseline-root", default=None, help="Optional root boundary for baseline symlink checks.")
    parser.add_argument("--mode", choices=sorted(VALID_MODES), default=None, help="Optional gate mode override.")
    parser.add_argument("--nextest-json", default=None, help="Optional precomputed nextest libtest-json[-plus] path.")
    parser.add_argument("--nextest-list-json", default=None, help="Optional precomputed nextest list JSON path.")
    parser.add_argument("--nextest-exit-code", type=int, default=None, help="Exit code (0 or 100) for --nextest-json.")
    parser.add_argument("--timeout-seconds", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Per-command timeout.")
    parser.add_argument("--github-output", default="", help="Optional GITHUB_OUTPUT file path.")
    args = parser.parse_args(argv)

    try:
        res = collect_engine_grade(
            candidate_dir=args.candidate_dir,
            output_dir=args.output_dir,
            expected_tree=args.expected_tree,
            expected_head_sha=args.head_sha,
            run_id=args.run_id,
            run_attempt=args.run_attempt,
            register_path=args.register,
            lock_path=args.lock,
            register_root=args.register_root,
            baseline_path=args.baseline,
            baseline_root=args.baseline_root,
            mode=args.mode,
            nextest_json_path=args.nextest_json,
            nextest_list_path=args.nextest_list_json,
            nextest_exit_code=args.nextest_exit_code,
            timeout_seconds=args.timeout_seconds,
        )
        if args.github_output:
            sha = validate_sha256(res["artifact_sha256"], label="artifact-sha256")
            tree = validate_hex40(res["candidate_tree"], label="candidate-tree")
            lines = f"artifact-sha256={sha}\ncandidate-tree={tree}\n".encode("ascii")
            append_regular_file_no_symlinks(args.github_output, lines, label="github-output")
    except EngineGradeCIError as exc:
        safe_msg = _sanitize_text(str(exc))[:512]
        print(f"engine-grade-worker: FAIL reason={exc.code}: {safe_msg}", file=sys.stderr)
        return 2

    gate_label = "PASS" if res["gate_passed"] else "FAIL"
    print(
        f"engine-grade-worker: status=COLLECTED tree={res['candidate_tree']} "
        f"artifact_sha256={res['artifact_sha256'][:12]} gate={gate_label} nextest_rc={res['nextest_exit_code']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
