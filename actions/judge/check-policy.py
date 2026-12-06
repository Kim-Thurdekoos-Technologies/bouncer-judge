#!/usr/bin/env python3
"""Verifies Cargo.toml lint/safety policy, crate lint inheritance, and ci.yml caller parity."""

from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from pathlib import Path


def fail(msg: str) -> None:
    print(f"judge: {msg}")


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

    ws = root_data.get("workspace")
    if not isinstance(ws, dict):
        fail("DIFFERENT  Cargo.toml  (missing [workspace] table)")
        return False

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

    profile_release = root_data.get("profile", {}).get("release")
    if not isinstance(profile_release, dict):
        fail("DIFFERENT  Cargo.toml  (missing [profile.release] table)")
        ok = False
    else:
        for key, want in policy["profile_release"].items():
            got = profile_release.get(key)
            if got != want:
                fail(f"DIFFERENT  Cargo.toml  ([profile.release].{key} is {got!r}, expected {want!r})")
                ok = False

    if ok:
        print("judge: same       Cargo.toml (workspace lints, package & release policy)")

    crates_dir = Path("crates")
    if crates_dir.is_symlink() or not crates_dir.is_dir():
        fail("MISSING    crates/  (missing workspace crates directory)")
        return False

    crate_manifests = sorted(crates_dir.glob("*/Cargo.toml"))
    if not crate_manifests:
        fail("MISSING    crates/*/Cargo.toml  (no member crate manifests found)")
        return False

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
        if "profile" in crate_data:
            fail(f"DIFFERENT  {manifest}  (member crate must not override [profile])")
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
    cargo_ok = check_cargo_policy(judge_dir)
    caller_ok = check_caller_workflow(judge_dir)
    return 0 if (cargo_ok and caller_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
