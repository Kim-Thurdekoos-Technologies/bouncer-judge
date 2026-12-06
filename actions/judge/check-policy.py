#!/usr/bin/env python3
"""Verifies Cargo.toml lint/safety policy, crate lint inheritance, shadow configs, and ci.yml parity."""

from __future__ import annotations

import json
import os
import posixpath
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({".git", "target", ".bouncer-dev", ".claude"})
ALLOWED_ROOT_TABLES = frozenset({"workspace", "profile"})
FORBIDDEN_ANYWHERE_NAMES = frozenset(
    {".clippy.toml", ".rustfmt.toml", "typos.toml", ".typos.toml", "rust-toolchain"}
)
ROOT_ONLY_CONFIG_NAMES = frozenset({"clippy.toml", "rustfmt.toml"})
FORBIDDEN_EXACT_PATHS = frozenset({"CODEOWNERS", "docs/CODEOWNERS"})
FORBIDDEN_PACKAGE_FALSE_KEYS = ("autotests", "autolib", "autobins")
FORBIDDEN_TARGET_FALSE_KEYS = ("test", "doctest", "harness")


def fail(msg: str) -> None:
    print(f"judge: {msg}")


def _walk_repo_files() -> list[Path]:
    found: list[Path] = []
    for root, dirs, files in os.walk(".", topdown=True, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        root_path = Path(root)
        for name in sorted(files):
            rel = (root_path / name).as_posix()
            if rel.startswith("./"):
                rel = rel[2:]
            found.append(Path(rel))
    return found


def _check_profile_overflow_checks(node: Any, path: str) -> bool:
    ok = True
    if isinstance(node, dict):
        for key, val in node.items():
            sub = f"{path}.{key}"
            if key == "overflow-checks" and val is not True:
                fail(f"DIFFERENT  Cargo.toml  ({sub} is {val!r}, overflow-checks may never be disabled)")
                ok = False
            elif isinstance(val, dict):
                if not _check_profile_overflow_checks(val, sub):
                    ok = False
    return ok


def _check_dep_table_paths(
    deps: Any,
    *,
    manifest_label: str,
    manifest_dir: str,
    table_name: str,
    valid_members: set[str],
) -> bool:
    ok = True
    if not isinstance(deps, dict):
        return True
    for dep_name, spec in deps.items():
        if isinstance(spec, dict) and "path" in spec:
            raw_path = spec["path"]
            if not isinstance(raw_path, str) or raw_path.startswith("/"):
                fail(
                    f"DIFFERENT  {manifest_label}  ([{table_name}].{dep_name} has invalid path {raw_path!r})"
                )
                ok = False
                continue
            joined = posixpath.normpath(posixpath.join(manifest_dir, raw_path))
            parts = joined.split("/")
            if len(parts) != 2 or parts[0] != "crates" or parts[1] not in valid_members:
                fail(
                    f"DIFFERENT  {manifest_label}  ([{table_name}].{dep_name} path {raw_path!r} "
                    f"resolves to non-member {joined!r})"
                )
                ok = False
    return ok


def check_shadow_configs() -> bool:
    ok = True
    for rel in sorted(FORBIDDEN_EXACT_PATHS):
        p = Path(rel)
        if p.exists() or p.is_symlink():
            fail(f"UNKNOWN    {rel}  (shadow config file is not allowed)")
            ok = False

    for rel_file in _walk_repo_files():
        rel_str = rel_file.as_posix()
        name = rel_file.name
        if name in FORBIDDEN_ANYWHERE_NAMES:
            fail(f"UNKNOWN    {rel_str}  (shadow config file is not allowed)")
            ok = False
        elif name in ROOT_ONLY_CONFIG_NAMES and rel_str != name:
            fail(f"UNKNOWN    {rel_str}  (non-root shadow config file is not allowed)")
            ok = False

    if ok:
        print("judge: same       shadow-config check (none present)")
    return ok


def check_cargo_policy(judge_dir: Path) -> bool:
    ok = True
    policy_path = judge_dir / "policy" / "cargo-policy.json"
    policy = json.loads(policy_path.read_text(encoding="utf-8"))

    root_toml = Path("Cargo.toml")
    if root_toml.is_symlink() or not root_toml.is_file():
        fail("MISSING    Cargo.toml  (missing or symbolic link)")
        return False

    try:
        root_data = tomllib.loads(root_toml.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        fail(f"DIFFERENT  Cargo.toml  (invalid TOML: {exc})")
        return False

    # Keep root Cargo.toml a virtual workspace manifest (no [package], [patch], [replace], etc.).
    extra_root_keys = sorted(set(root_data.keys()) - ALLOWED_ROOT_TABLES)
    if extra_root_keys:
        fail(
            f"DIFFERENT  Cargo.toml  (root manifest must stay virtual; forbidden top-level tables: "
            f"{', '.join(extra_root_keys)})"
        )
        ok = False

    ws = root_data.get("workspace")
    if not isinstance(ws, dict):
        fail("DIFFERENT  Cargo.toml  (missing [workspace] table)")
        return False

    ws_root_policy = policy["workspace_root"]
    for key, want in ws_root_policy.items():
        got = ws.get(key)
        if got != want:
            fail(f"DIFFERENT  Cargo.toml  ([workspace].{key} is {got!r}, expected {want!r})")
            ok = False
    for forbidden_ws_key in ("exclude", "default-members"):
        if forbidden_ws_key in ws:
            fail(f"DIFFERENT  Cargo.toml  ([workspace].{forbidden_ws_key} is not allowed)")
            ok = False

    ws_pkg = ws.get("package")
    if not isinstance(ws_pkg, dict):
        fail("DIFFERENT  Cargo.toml  (missing [workspace.package] table)")
        ok = False
    else:
        for key, want in policy["workspace_package"].items():
            got = ws_pkg.get(key)
            if got != want:
                fail(f"DIFFERENT  Cargo.toml  ([workspace.package].{key} is {got!r}, expected {want!r})")
                ok = False

    ws_lints = ws.get("lints")
    if ws_lints != policy["workspace_lints"]:
        fail("DIFFERENT  Cargo.toml  ([workspace.lints] does not match judge policy)")
        ok = False

    profile_table = root_data.get("profile", {})
    profile_release = profile_table.get("release") if isinstance(profile_table, dict) else None
    if not isinstance(profile_release, dict):
        fail("DIFFERENT  Cargo.toml  (missing [profile.release] table)")
        ok = False
    else:
        for key, want in policy["profile_release"].items():
            got = profile_release.get(key)
            if got != want:
                fail(f"DIFFERENT  Cargo.toml  ([profile.release].{key} is {got!r}, expected {want!r})")
                ok = False
    if isinstance(profile_table, dict):
        if not _check_profile_overflow_checks(profile_table, "profile"):
            ok = False

    crates_dir = Path("crates")
    if crates_dir.is_symlink() or not crates_dir.is_dir():
        fail("MISSING    crates/  (missing workspace crates directory)")
        return False

    crate_manifests = sorted(crates_dir.glob("*/Cargo.toml"))
    if not crate_manifests:
        fail("MISSING    crates/*/Cargo.toml  (no member crate manifests found)")
        return False

    valid_members = {m.parent.name for m in crate_manifests if not m.parent.is_symlink()}

    # Reject any hidden Cargo.toml outside root Cargo.toml and crates/<member>/Cargo.toml.
    expected_manifests = {Path("Cargo.toml")} | set(crate_manifests)
    for rel_file in _walk_repo_files():
        if rel_file.name == "Cargo.toml" and rel_file not in expected_manifests:
            fail(f"UNKNOWN    {rel_file.as_posix()}  (non-member Cargo.toml is not allowed)")
            ok = False

    if not _check_dep_table_paths(
        ws.get("dependencies"),
        manifest_label="Cargo.toml",
        manifest_dir=".",
        table_name="workspace.dependencies",
        valid_members=valid_members,
    ):
        ok = False

    if ok:
        print("judge: same       Cargo.toml (virtual root, workspace lints, package & profile policy)")

    for manifest in crate_manifests:
        if manifest.is_symlink() or manifest.parent.is_symlink():
            fail(f"DIFFERENT  {manifest}  (symbolic link is not allowed)")
            ok = False
            continue
        try:
            crate_data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            fail(f"DIFFERENT  {manifest}  (invalid TOML: {exc})")
            ok = False
            continue

        crate_ok = True
        if crate_data.get("lints") != {"workspace": True}:
            fail(f"DIFFERENT  {manifest}  (must set [lints] workspace = true without overrides)")
            crate_ok = False
        pkg = crate_data.get("package")
        if not isinstance(pkg, dict):
            fail(f"DIFFERENT  {manifest}  (missing [package] table)")
            crate_ok = False
        else:
            for field in ("edition", "rust-version", "publish"):
                if pkg.get(field) != {"workspace": True}:
                    fail(f"DIFFERENT  {manifest}  (package.{field} must inherit workspace = true)")
                    crate_ok = False
            for flag in FORBIDDEN_PACKAGE_FALSE_KEYS:
                if flag in pkg and pkg[flag] is False:
                    fail(f"DIFFERENT  {manifest}  (package.{flag} = false is not allowed)")
                    crate_ok = False
        lib_tbl = crate_data.get("lib")
        if isinstance(lib_tbl, dict):
            for flag in FORBIDDEN_TARGET_FALSE_KEYS:
                if flag in lib_tbl and lib_tbl[flag] is False:
                    fail(f"DIFFERENT  {manifest}  ([lib].{flag} = false is not allowed)")
                    crate_ok = False
        for array_tbl in ("bin", "test"):
            entries = crate_data.get(array_tbl)
            if isinstance(entries, list):
                for idx, entry in enumerate(entries):
                    if isinstance(entry, dict):
                        for flag in FORBIDDEN_TARGET_FALSE_KEYS:
                            if flag in entry and entry[flag] is False:
                                fail(
                                    f"DIFFERENT  {manifest}  ([[{array_tbl}]][{idx}].{flag} = false is not allowed)"
                                )
                                crate_ok = False
        for forbidden_tbl in ("profile", "patch", "replace"):
            if forbidden_tbl in crate_data:
                fail(f"DIFFERENT  {manifest}  (member crate must not declare [{forbidden_tbl}])")
                crate_ok = False

        manifest_dir = manifest.parent.as_posix()
        for dep_tbl in ("dependencies", "dev-dependencies", "build-dependencies"):
            if not _check_dep_table_paths(
                crate_data.get(dep_tbl),
                manifest_label=manifest.as_posix(),
                manifest_dir=manifest_dir,
                table_name=dep_tbl,
                valid_members=valid_members,
            ):
                crate_ok = False
        targets = crate_data.get("target")
        if isinstance(targets, dict):
            for target_cfg, target_body in targets.items():
                if isinstance(target_body, dict):
                    for dep_tbl in ("dependencies", "dev-dependencies", "build-dependencies"):
                        if not _check_dep_table_paths(
                            target_body.get(dep_tbl),
                            manifest_label=manifest.as_posix(),
                            manifest_dir=manifest_dir,
                            table_name=f"target.{target_cfg}.{dep_tbl}",
                            valid_members=valid_members,
                        ):
                            crate_ok = False

        if crate_ok:
            print(f"judge: same       {manifest} (workspace lints inherited)")
        else:
            ok = False

    return ok


def check_caller_workflow(judge_dir: Path) -> bool:
    template_path = judge_dir / "templates" / "ci.yml.template"
    template = template_path.read_text(encoding="utf-8")
    marker = "__JUDGE_SHA__"
    if template.count(marker) != 1:
        fail("INTERNAL   ci.yml.template must contain exactly one __JUDGE_SHA__ marker")
        return False

    caller = Path(".github/workflows/ci.yml")
    if caller.is_symlink() or not caller.is_file():
        fail("MISSING    .github/workflows/ci.yml  (missing or symbolic link)")
        return False

    actual = caller.read_text(encoding="utf-8")
    prefix, suffix = template.split(marker, 1)
    pattern = re.compile(rf"\A{re.escape(prefix)}([0-9a-f]{{40}}){re.escape(suffix)}\Z")
    match = pattern.match(actual)
    if not match:
        fail("DIFFERENT  .github/workflows/ci.yml  (differs from judge caller template or pin is not a 40-char SHA)")
        return False

    pinned_sha = match.group(1)
    expected_sha = os.environ.get("EXPECTED_JUDGE_SHA", "").strip()
    if expected_sha and pinned_sha != expected_sha:
        fail(f"DIFFERENT  .github/workflows/ci.yml  (pinned SHA {pinned_sha} != expected {expected_sha})")
        return False

    print(f"judge: same       .github/workflows/ci.yml (pinned {pinned_sha[:7]})")
    return True


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: check-policy.py <judge-action-dir>", file=sys.stderr)
        return 64
    judge_dir = Path(sys.argv[1])
    shadow_ok = check_shadow_configs()
    cargo_ok = check_cargo_policy(judge_dir)
    caller_ok = check_caller_workflow(judge_dir)
    return 0 if (shadow_ok and cargo_ok and caller_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
