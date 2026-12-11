#!/usr/bin/env python3
"""Slice #54: Judge-owned frozen requirements register schema, hash lock, and parser.

Stdlib-only, fail-closed loader and validator for `actions/engine-grade/policy/requirements.json`
and its SHA-256 lockfile (`requirements.sha256`). Rejects symlinks on the policy file, lockfile,
and any ancestor directory, verifies the raw-bytes SHA-256 digest before parsing, sorts records
deterministically by ID, and separates `deferred` requirements from automatic pass/fail gates.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

SCHEMA_VERSION = 1
VALID_KINDS = frozenset({"automatic", "human_signoff", "deferred"})
REQUIRED_REQ_FIELDS = frozenset({"id", "title", "kind", "milestone"})
OPTIONAL_REQ_FIELDS = frozenset({"reviewer", "description", "notes"})
ALLOWED_REQ_FIELDS = REQUIRED_REQ_FIELDS | OPTIONAL_REQ_FIELDS
ALLOWED_TOP_KEYS = frozenset({"schema_version", "register_version", "requirements", "description"})
MAX_REGISTER_BYTES = 4 * 1024 * 1024
MAX_LOCKFILE_BYTES = 4096

REQ_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_BARE_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_PREFIXED_RE = re.compile(r"^sha256:([0-9a-f]{64})$")
SHA256_SUM_RE = re.compile(r"^([0-9a-f]{64})  ([^\s/\\]+)$")

DEFAULT_POLICY_DIR = Path(__file__).resolve().parent / "policy"
DEFAULT_REGISTER_PATH = DEFAULT_POLICY_DIR / "requirements.json"
DEFAULT_LOCK_PATH = DEFAULT_POLICY_DIR / "requirements.sha256"


class RegisterError(ValueError):
    """Raised fail-closed when the requirements register or its lockfile is invalid."""


@dataclass(frozen=True)
class Requirement:
    id: str
    title: str
    kind: str
    milestone: str
    reviewer: str | None = None
    description: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "milestone": self.milestone,
            "title": self.title,
        }
        for key in ("reviewer", "description", "notes"):
            val = getattr(self, key)
            if val is not None:
                out[key] = val
        return out


@dataclass(frozen=True)
class AutomaticGateSummary:
    automatic_total: int
    automatic_passed: tuple[str, ...]
    automatic_unpassed: tuple[str, ...]
    deferred_ids: tuple[str, ...]
    ignored_non_automatic_passed: tuple[str, ...]
    all_automatic_passed: bool


@dataclass(frozen=True)
class RequirementsRegister:
    schema_version: int
    register_version: str
    sha256: str
    requirements: tuple[Requirement, ...]
    automatic: tuple[Requirement, ...]
    human_signoff: tuple[Requirement, ...]
    deferred: tuple[Requirement, ...]
    by_id: Mapping[str, Requirement]
    description: str | None = None

    @property
    def active(self) -> tuple[Requirement, ...]:
        """Non-deferred requirements (`automatic` + `human_signoff`), sorted by ID."""
        return tuple(req for req in self.requirements if req.kind != "deferred")

    def is_automatic_gated(self, req_id: str) -> bool:
        req = self.by_id.get(req_id)
        return req is not None and req.kind == "automatic"

    def counts(self) -> dict[str, int]:
        return {
            "automatic": len(self.automatic),
            "human_signoff": len(self.human_signoff),
            "deferred": len(self.deferred),
            "active": len(self.automatic) + len(self.human_signoff),
            "total": len(self.requirements),
        }

    def evaluate_automatic_gate(self, passed_ids: Iterable[str]) -> AutomaticGateSummary:
        """Compute automatic pass/fail counts with `deferred` and `human_signoff` excluded."""
        passed_set: set[str] = set()
        for raw_id in passed_ids:
            if not isinstance(raw_id, str) or raw_id not in self.by_id:
                raise RegisterError(f"unknown requirement id in automatic gate input: {raw_id!r}")
            passed_set.add(raw_id)
        auto_ids = {req.id for req in self.automatic}
        auto_passed = tuple(sorted(passed_set & auto_ids))
        auto_unpassed = tuple(sorted(auto_ids - passed_set))
        return AutomaticGateSummary(
            automatic_total=len(auto_ids),
            automatic_passed=auto_passed,
            automatic_unpassed=auto_unpassed,
            deferred_ids=tuple(req.id for req in self.deferred),
            ignored_non_automatic_passed=tuple(sorted(passed_set - auto_ids)),
            all_automatic_passed=len(auto_unpassed) == 0,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "counts": self.counts(),
            "deferred_ids": [req.id for req in self.deferred],
            "register_version": self.register_version,
            "requirements": [req.to_dict() for req in self.requirements],
            "schema_version": self.schema_version,
            "sha256": self.sha256,
        }
        if self.description is not None:
            out["description"] = self.description
        return out

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2) + "\n"


def compute_sha256(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _default_lock_path(register_path: Path) -> Path:
    return register_path.with_suffix(".sha256") if register_path.suffix == ".json" else Path(f"{register_path}.sha256")


def _validate_raw_path(raw_path: str | Path, *, label: str, allow_trailing_slash: bool = False) -> Path:
    raw_str = os.fspath(raw_path)
    if not raw_str or "\x00" in raw_str:
        raise RegisterError(f"{label} path is empty or contains NUL byte")
    if not allow_trailing_slash and raw_str.endswith("/") and raw_str != "/":
        raise RegisterError(f"{label} path refers to a directory, not a regular file: {raw_str}")
    if ".." in raw_str.split("/"):
        raise RegisterError(f"{label} path must not contain '..' traversal segments: {raw_str}")
    return Path(raw_str)


def _is_symlink_err(exc: OSError, *, dir_fd: int | None = None, name: str | Path) -> bool:
    if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)):
        return True
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False) if dir_fd is not None else os.lstat(name)
        return stat.S_ISLNK(st.st_mode)
    except OSError:
        return False


def _raise_open_error(exc: OSError, *, role: str, display: Path, is_dir: bool, dir_fd: int | None = None, name: str | Path) -> None:
    if _is_symlink_err(exc, dir_fd=dir_fd, name=name):
        raise RegisterError(f"{role} is a symlink: {display}") from exc
    if exc.errno == errno.ENOENT:
        raise RegisterError(f"{role} is missing: {display}") from exc
    if is_dir and exc.errno == errno.ENOTDIR:
        raise RegisterError(f"{role} is not a directory: {display}") from exc
    if not is_dir and exc.errno == errno.EISDIR:
        raise RegisterError(f"{role} is not a regular file: {display}") from exc
    raise RegisterError(f"{role} is unreadable ({display}): {exc.strerror}") from exc


def _read_regular_file_no_symlinks(
    path: str | Path,
    *,
    root_dir: str | Path | None = None,
    label: str = "file",
    max_bytes: int = MAX_REGISTER_BYTES,
) -> bytes:
    """Read a regular file atomically via dir_fd + O_NOFOLLOW, rejecting symlinks on file or ancestors."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_directory = getattr(os, "O_DIRECTORY", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)
    if not o_nofollow or not o_directory:
        raise RegisterError("platform lacks O_NOFOLLOW/O_DIRECTORY required for fail-closed symlink checks")

    target = _validate_raw_path(path, label=label)
    full_target = target if target.is_absolute() else (Path(os.getcwd()) / target)
    if ".." in full_target.parts:
        raise RegisterError(f"{label} path must not contain '..' traversal segments: {full_target}")

    cur_fd = -1
    file_fd = -1
    try:
        if root_dir is not None:
            root_path = _validate_raw_path(root_dir, label=f"{label} root directory", allow_trailing_slash=True)
            full_root = root_path if root_path.is_absolute() else (Path(os.getcwd()) / root_path)
            if ".." in full_root.parts:
                raise RegisterError(f"{label} root directory must not contain '..' traversal segments: {full_root}")
            try:
                rel = full_target.relative_to(full_root)
            except ValueError as exc:
                raise RegisterError(f"{label} path escapes root directory {root_path}: {target}") from exc
            parts = [p for p in rel.parts if p not in ("", ".")]
            if not parts:
                raise RegisterError(f"{label} path refers to a directory, not a regular file: {target}")
            try:
                cur_fd = os.open(root_path, os.O_RDONLY | o_directory | o_nofollow)
            except OSError as exc:
                _raise_open_error(exc, role=f"{label} root directory", display=root_path, is_dir=True, name=root_path)
            display_prefix = root_path
        else:
            parts = [p for p in full_target.parts[1:] if p not in ("", ".")]
            if not parts:
                raise RegisterError(f"{label} path refers to a directory, not a regular file: {target}")
            cur_fd = os.open("/", os.O_RDONLY | o_directory)
            display_prefix = Path("/")

        for part in parts[:-1]:
            display_prefix = display_prefix / part
            try:
                next_fd = os.open(part, os.O_RDONLY | o_directory | o_nofollow, dir_fd=cur_fd)
            except OSError as exc:
                _raise_open_error(
                    exc, role=f"{label} ancestor directory", display=display_prefix, is_dir=True, dir_fd=cur_fd, name=part
                )
            os.close(cur_fd)
            cur_fd = next_fd

        filename = parts[-1]
        display_file = display_prefix / filename
        try:
            file_fd = os.open(filename, os.O_RDONLY | o_nofollow | o_nonblock, dir_fd=cur_fd)
        except OSError as exc:
            _raise_open_error(exc, role=label, display=display_file, is_dir=False, dir_fd=cur_fd, name=filename)

        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise RegisterError(f"{label} is not a regular file: {display_file}")
        if st.st_size > max_bytes:
            raise RegisterError(f"{label} exceeds maximum size of {max_bytes} bytes: {display_file}")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RegisterError(f"{label} exceeds maximum size of {max_bytes} bytes: {display_file}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if cur_fd >= 0:
            os.close(cur_fd)


def parse_lockfile_text(text: str, *, expected_filename: str) -> str:
    """Parse a SHA-256 lockfile strictly (single-line hex, sha256:<hex>, or sha256sum format)."""
    if "\r" in text:
        raise RegisterError("requirements lockfile must use LF line endings without CR")
    line = text[:-1] if text.endswith("\n") else text
    if not line or "\n" in line:
        raise RegisterError("requirements lockfile must contain exactly one non-empty LF line")
    if SHA256_BARE_RE.fullmatch(line):
        return line
    if m := SHA256_PREFIXED_RE.fullmatch(line):
        return m.group(1)
    if m := SHA256_SUM_RE.fullmatch(line):
        digest, listed_name = m.group(1), m.group(2)
        if listed_name != expected_filename:
            raise RegisterError(f"requirements lockfile targets {listed_name!r}, expected {expected_filename!r}")
        return digest
    raise RegisterError(f"malformed SHA-256 lockfile entry: {line!r}")


def verify_register_lock(
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    *,
    lock_path: str | Path | None = None,
    root_dir: str | Path | None = None,
) -> tuple[bytes, str]:
    """Read register and lockfile without following symlinks and verify SHA-256 digest."""
    reg_path = _validate_raw_path(register_path, label="requirements register")
    resolved_lock = (
        _validate_raw_path(lock_path, label="requirements lockfile")
        if lock_path is not None
        else _default_lock_path(reg_path)
    )
    reg_bytes = _read_regular_file_no_symlinks(
        reg_path, root_dir=root_dir, label="requirements register", max_bytes=MAX_REGISTER_BYTES
    )
    lock_bytes = _read_regular_file_no_symlinks(
        resolved_lock, root_dir=root_dir, label="requirements lockfile", max_bytes=MAX_LOCKFILE_BYTES
    )
    try:
        lock_text = lock_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RegisterError(f"requirements lockfile is not valid UTF-8: {resolved_lock}") from exc
    expected_sha256 = parse_lockfile_text(lock_text, expected_filename=reg_path.name)
    actual_sha256 = compute_sha256(reg_bytes)
    if not hmac.compare_digest(actual_sha256, expected_sha256):
        raise RegisterError(
            f"requirements register SHA-256 mismatch for {reg_path}: expected {expected_sha256}, got {actual_sha256}"
        )
    return reg_bytes, actual_sha256


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise RegisterError(f"duplicate JSON key in requirements register: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise RegisterError(f"non-standard JSON constant not allowed in requirements register: {token!r}")


def _validate_str(value: Any, *, field_name: str, context: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise RegisterError(f"{context}: field {field_name!r} must be a non-empty trimmed string")
    if any(unicodedata.category(ch) in ("Cc", "Cs", "Zl", "Zp") for ch in value):
        raise RegisterError(
            f"{context}: field {field_name!r} must be a single line without control or surrogate chars"
        )
    return value


def _validate_opt_str(obj: Mapping[str, Any], *, field_name: str, context: str) -> str | None:
    return None if obj.get(field_name) is None else _validate_str(obj[field_name], field_name=field_name, context=context)


def parse_register_bytes(raw_bytes: bytes, *, expected_sha256: str | None = None) -> RequirementsRegister:
    """Parse and validate raw UTF-8 requirements register JSON bytes deterministically."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise RegisterError("requirements register input must be bytes")
    data_bytes = bytes(raw_bytes)
    actual_sha256 = compute_sha256(data_bytes)
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not SHA256_BARE_RE.fullmatch(expected_sha256):
            raise RegisterError(f"invalid expected_sha256 digest: {expected_sha256!r}")
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            raise RegisterError(
                f"requirements register SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
            )

    try:
        raw = json.loads(
            data_bytes.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except RegisterError:
        raise
    except UnicodeDecodeError as exc:
        raise RegisterError(f"requirements register is not valid UTF-8: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RegisterError(f"requirements register contains invalid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise RegisterError("requirements register top-level JSON value must be an object")
    if extra_top := sorted(set(raw.keys()) - ALLOWED_TOP_KEYS):
        raise RegisterError(f"requirements register has unknown top-level field(s): {', '.join(extra_top)}")

    schema_version = raw.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int) or schema_version != SCHEMA_VERSION:
        raise RegisterError(f"requirements register schema_version must be integer {SCHEMA_VERSION}, got {schema_version!r}")
    if "register_version" not in raw:
        raise RegisterError("requirements register is missing required field 'register_version'")
    register_version = _validate_str(raw["register_version"], field_name="register_version", context="requirements register")
    register_description = _validate_opt_str(raw, field_name="description", context="requirements register")

    raw_reqs = raw.get("requirements")
    if not isinstance(raw_reqs, list) or not raw_reqs:
        raise RegisterError("requirements register 'requirements' must be a non-empty list")

    parsed: list[Requirement] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_reqs):
        ctx = f"requirement[{idx}]"
        if not isinstance(item, dict):
            raise RegisterError(f"{ctx}: entry must be a JSON object")
        if extra := sorted(set(item.keys()) - ALLOWED_REQ_FIELDS):
            raise RegisterError(f"{ctx}: unknown field(s): {', '.join(extra)}")
        if missing := sorted(REQUIRED_REQ_FIELDS - set(item.keys())):
            raise RegisterError(f"{ctx}: missing required field(s): {', '.join(missing)}")

        req_id = _validate_str(item["id"], field_name="id", context=ctx)
        if not REQ_ID_RE.fullmatch(req_id) or ".." in req_id:
            raise RegisterError(f"{ctx}: invalid requirement id {req_id!r}")
        if req_id in seen_ids:
            raise RegisterError(f"duplicate requirement id: {req_id!r}")
        seen_ids.add(req_id)

        rctx = f"requirement {req_id!r}"
        kind = item["kind"]
        if not isinstance(kind, str) or kind not in VALID_KINDS:
            raise RegisterError(f"{rctx}: invalid kind {kind!r}; expected one of: {', '.join(sorted(VALID_KINDS))}")
        parsed.append(
            Requirement(
                id=req_id,
                title=_validate_str(item["title"], field_name="title", context=rctx),
                kind=kind,
                milestone=_validate_str(item["milestone"], field_name="milestone", context=rctx),
                reviewer=_validate_opt_str(item, field_name="reviewer", context=rctx),
                description=_validate_opt_str(item, field_name="description", context=rctx),
                notes=_validate_opt_str(item, field_name="notes", context=rctx),
            )
        )

    sorted_reqs = tuple(sorted(parsed, key=lambda r: r.id))
    return RequirementsRegister(
        schema_version=schema_version,
        register_version=register_version,
        sha256=actual_sha256,
        requirements=sorted_reqs,
        automatic=tuple(r for r in sorted_reqs if r.kind == "automatic"),
        human_signoff=tuple(r for r in sorted_reqs if r.kind == "human_signoff"),
        deferred=tuple(r for r in sorted_reqs if r.kind == "deferred"),
        by_id=MappingProxyType({r.id: r for r in sorted_reqs}),
        description=register_description,
    )


def load_register(
    register_path: str | Path = DEFAULT_REGISTER_PATH,
    *,
    lock_path: str | Path | None = None,
    root_dir: str | Path | None = None,
) -> RequirementsRegister:
    """Load, symlink-check, hash-verify, and deterministically parse a requirements register."""
    raw_bytes, verified_sha256 = verify_register_lock(register_path, lock_path=lock_path, root_dir=root_dir)
    return parse_register_bytes(raw_bytes, expected_sha256=verified_sha256)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify and parse the judge-owned requirements register.")
    parser.add_argument("--register", default=str(DEFAULT_REGISTER_PATH), help="Path to requirements.json.")
    parser.add_argument("--lock", default=None, help="Path to SHA-256 lockfile (default: sibling .sha256).")
    parser.add_argument("--root", default=None, help="Optional root directory boundary for symlink checks.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical deterministic JSON.")
    args = parser.parse_args(argv)
    try:
        reg = load_register(args.register, lock_path=args.lock, root_dir=args.root)
    except RegisterError as exc:
        print(f"engine-grade register: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        sys.stdout.write(reg.to_json())
    else:
        c = reg.counts()
        print(
            f"engine-grade register: OK ({reg.register_version}, sha256={reg.sha256[:12]}, "
            f"automatic={c['automatic']}, human_signoff={c['human_signoff']}, deferred={c['deferred']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
