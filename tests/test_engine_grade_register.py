#!/usr/bin/env python3
"""Unit tests for Slice #54: judge-owned frozen requirements register, hash lock, and parser."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_GRADE_DIR = REPO_ROOT / "actions" / "engine-grade"
sys.path.insert(0, str(ENGINE_GRADE_DIR))

from register import (  # noqa: E402
    DEFAULT_LOCK_PATH,
    DEFAULT_REGISTER_PATH,
    RegisterError,
    compute_sha256,
    load_register,
    main as register_main,
    parse_lockfile_text,
    parse_register_bytes,
    verify_register_lock,
)


def _payload(reqs: list[dict[str, Any]] | None = None, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": 1,
        "register_version": "test-v1",
        "requirements": reqs
        if reqs is not None
        else [
            {"id": "REQ-Z-002", "title": "Second automatic", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-D-001", "title": "Deferred item", "kind": "deferred", "milestone": "Stage 6", "notes": "Later"},
            {"id": "REQ-A-001", "title": "First automatic", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-H-001", "title": "Human gate", "kind": "human_signoff", "milestone": "Stage 5", "reviewer": "@athurdekoos"},
        ],
    }
    base.update(overrides)
    return base


def _write_locked(
    directory: Path,
    payload: dict[str, Any],
    *,
    filename: str = "requirements.json",
    lock_format: str = "sha256sum",
) -> tuple[Path, Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    reg_path = directory / filename
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    reg_path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    lock_path = directory / "requirements.sha256"
    lines = {"sha256sum": f"{digest}  {filename}\n", "bare": f"{digest}\n", "prefixed": f"sha256:{digest}\n"}
    lock_path.write_text(lines[lock_format], encoding="utf-8")
    return reg_path, lock_path, digest


class EngineGradeRegisterTests(unittest.TestCase):
    def test_starter_register_and_lockfile_load_cleanly(self) -> None:
        """engine_grade_gate::accepts_matching_register_hash"""
        reg = load_register(DEFAULT_REGISTER_PATH, lock_path=DEFAULT_LOCK_PATH)
        self.assertEqual(reg.schema_version, 1)
        self.assertEqual(reg.register_version, "0.1.0-starter")
        self.assertEqual(reg.sha256, compute_sha256(DEFAULT_REGISTER_PATH.read_bytes()))
        self.assertEqual([r.id for r in reg.requirements], ["REQ-AUTO-001", "REQ-AUTO-002", "REQ-DEFER-001", "REQ-HUMAN-001"])
        self.assertEqual([r.id for r in reg.automatic], ["REQ-AUTO-001", "REQ-AUTO-002"])
        self.assertEqual([r.id for r in reg.human_signoff], ["REQ-HUMAN-001"])
        self.assertEqual([r.id for r in reg.deferred], ["REQ-DEFER-001"])
        self.assertEqual([r.id for r in reg.active], ["REQ-AUTO-001", "REQ-AUTO-002", "REQ-HUMAN-001"])
        self.assertEqual(reg.counts(), {"automatic": 2, "human_signoff": 1, "deferred": 1, "active": 3, "total": 4})
        self.assertEqual(reg.to_json(), load_register().to_json())

    def test_deterministic_sorting_and_lock_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            for fmt in ("sha256sum", "bare", "prefixed"):
                reg_path, _, digest = _write_locked(base / fmt, _payload(), lock_format=fmt)
                reg = load_register(reg_path, root_dir=base)
                self.assertEqual(reg.sha256, digest)
                self.assertEqual([r.id for r in reg.requirements], ["REQ-A-001", "REQ-D-001", "REQ-H-001", "REQ-Z-002"])
                self.assertEqual([r.id for r in reg.automatic], ["REQ-A-001", "REQ-Z-002"])
                self.assertEqual([r.id for r in reg.deferred], ["REQ-D-001"])
                with self.assertRaises(TypeError):
                    reg.by_id["REQ-NEW"] = reg.requirements[0]  # type: ignore[index]

    def test_deferred_separation_never_inflates_or_gates_automatic(self) -> None:
        reg = parse_register_bytes(json.dumps(_payload()).encode("utf-8"))
        self.assertTrue(reg.is_automatic_gated("REQ-A-001"))
        self.assertFalse(reg.is_automatic_gated("REQ-D-001"))
        self.assertFalse(reg.is_automatic_gated("REQ-H-001"))

        partial = reg.evaluate_automatic_gate(["REQ-A-001", "REQ-D-001", "REQ-H-001"])
        self.assertEqual(partial.automatic_total, 2)
        self.assertEqual(partial.automatic_passed, ("REQ-A-001",))
        self.assertEqual(partial.automatic_unpassed, ("REQ-Z-002",))
        self.assertEqual(partial.deferred_ids, ("REQ-D-001",))
        self.assertEqual(partial.ignored_non_automatic_passed, ("REQ-D-001", "REQ-H-001"))
        self.assertFalse(partial.all_automatic_passed)

        empty = reg.evaluate_automatic_gate([])
        self.assertFalse(empty.all_automatic_passed)
        self.assertEqual(empty.automatic_passed, ())
        self.assertEqual(empty.automatic_unpassed, ("REQ-A-001", "REQ-Z-002"))

        complete = reg.evaluate_automatic_gate(["REQ-A-001", "REQ-Z-002"])
        self.assertTrue(complete.all_automatic_passed)
        self.assertEqual(complete.deferred_ids, ("REQ-D-001",))

        with self.assertRaises(RegisterError):
            reg.evaluate_automatic_gate(["REQ-DOES-NOT-EXIST"])

    def test_rejects_duplicates_malformed_fields_and_corrupt_json(self) -> None:
        dup_reqs = [
            {"id": "REQ-001", "title": "First", "kind": "automatic", "milestone": "Stage 5"},
            {"id": "REQ-001", "title": "Dup", "kind": "automatic", "milestone": "Stage 5"},
        ]
        with self.assertRaisesRegex(RegisterError, "duplicate requirement id"):
            parse_register_bytes(json.dumps(_payload(dup_reqs)).encode("utf-8"))

        dup_key = b'{"schema_version":1,"register_version":"v1","requirements":[{"id":"A","id":"B","title":"T","kind":"automatic","milestone":"M5"}]}'
        with self.assertRaisesRegex(RegisterError, "duplicate JSON key"):
            parse_register_bytes(dup_key)

        for field in ("id", "title", "kind", "milestone"):
            item = {"id": "REQ-001", "title": "T", "kind": "automatic", "milestone": "M5"}
            del item[field]
            with self.assertRaisesRegex(RegisterError, "missing required field"):
                parse_register_bytes(json.dumps(_payload([item])).encode("utf-8"))

        bad_cases = [
            (json.dumps(_payload([{"id": "REQ-1", "title": "T", "kind": "manual", "milestone": "M5"}])), "invalid kind"),
            (json.dumps(_payload([{"id": "REQ-1", "title": "T", "kind": "automatic", "milestone": "M5", "extra": 1}])), "unknown field"),
            (json.dumps(_payload(unexpected=True)), "unknown top-level"),
            (json.dumps(_payload(schema_version=True)), "schema_version"),
            (json.dumps(_payload(schema_version=2)), "schema_version"),
            (json.dumps(_payload([])), "non-empty list"),
            (json.dumps(_payload([{"id": "REQ/1", "title": "T", "kind": "automatic", "milestone": "M5"}])), "invalid requirement id"),
            (json.dumps(_payload([{"id": "REQ..1", "title": "T", "kind": "automatic", "milestone": "M5"}])), "invalid requirement id"),
            (json.dumps(_payload([{"id": "REQ-1", "title": "A\nB", "kind": "automatic", "milestone": "M5"}])), "single line"),
            (json.dumps(_payload([{"id": "REQ-1", "title": "A\x1b[31mB", "kind": "automatic", "milestone": "M5"}])), "control or surrogate"),
            (json.dumps(_payload([{"id": "REQ-1", "title": "A\u2028B", "kind": "automatic", "milestone": "M5"}])), "control or surrogate"),
            (json.dumps(_payload([{"id": "REQ-1", "title": "A\x85B", "kind": "automatic", "milestone": "M5"}])), "control or surrogate"),
        ]
        for text, pattern in bad_cases:
            with self.assertRaisesRegex(RegisterError, pattern):
                parse_register_bytes(text.encode("utf-8"))

        # Lone UTF-16 surrogate via JSON \uXXXX escape must fail closed with RegisterError.
        lone_surrogate = (
            b'{"schema_version":1,"register_version":"1.0\\ud800",'
            b'"requirements":[{"id":"REQ-1","title":"T","kind":"automatic","milestone":"M5"}]}'
        )
        with self.assertRaisesRegex(RegisterError, "control or surrogate"):
            parse_register_bytes(lone_surrogate)

        with self.assertRaisesRegex(RegisterError, "UTF-8"):
            parse_register_bytes(b"\xff\xfe")
        with self.assertRaisesRegex(RegisterError, "invalid JSON"):
            parse_register_bytes(b"{not-json")
        with self.assertRaisesRegex(RegisterError, "non-standard JSON"):
            parse_register_bytes(b'{"schema_version": NaN, "register_version": "v1", "requirements": []}')

    def test_rejects_digest_mismatch_and_malformed_lockfiles(self) -> None:
        """engine_grade_gate::rejects_altered_or_unauthorized_register"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            reg_path, lock_path, digest = _write_locked(base / "policy", _payload())
            tampered = _payload()
            tampered["requirements"][0]["title"] = "Tampered"
            reg_path.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RegisterError, "SHA-256 mismatch"):
                load_register(reg_path, lock_path=lock_path, root_dir=base)

            reg_path, lock_path, digest = _write_locked(base / "policy", _payload())
            wrong_hex = ("0" if digest[0] != "0" else "1") + digest[1:]
            lock_path.write_text(f"{wrong_hex}  requirements.json\n", encoding="utf-8")
            with self.assertRaisesRegex(RegisterError, "SHA-256 mismatch"):
                load_register(reg_path, lock_path=lock_path, root_dir=base)

            lock_path.write_text(f"{digest}  other.json\n", encoding="utf-8")
            with self.assertRaisesRegex(RegisterError, "targets 'other.json'"):
                load_register(reg_path, lock_path=lock_path, root_dir=base)

        for bad in ("", "\n", "abc\n", "A" * 64 + "\n", f"{'0' * 64}\n{'0' * 64}\n", f"{'0' * 64}  requirements.json\r\n"):
            with self.assertRaises(RegisterError):
                parse_lockfile_text(bad, expected_filename="requirements.json")

    def test_rejects_missing_files_symlinks_ancestors_and_nonregular_files(self) -> None:
        """engine_grade_gate::rejects_missing_or_symlinked_register"""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            real_dir = base / "real_policy"
            real_reg, real_lock, real_digest = _write_locked(real_dir, _payload())
            bare_lock = base / "bare.sha256"
            bare_lock.write_text(f"{real_digest}\n", encoding="utf-8")

            with self.assertRaisesRegex(RegisterError, "requirements register is missing"):
                load_register(real_dir / "missing.json", lock_path=bare_lock, root_dir=base)
            with self.assertRaisesRegex(RegisterError, "requirements lockfile is missing"):
                load_register(real_reg, lock_path=real_dir / "missing.sha256", root_dir=base)

            # Symlinked register, broken symlink, and symlinked lockfile.
            sym_dir = base / "sym"
            sym_dir.mkdir()
            sym_reg = sym_dir / "requirements.json"
            sym_reg.symlink_to(real_reg)
            sym_lock = sym_dir / "requirements.sha256"
            sym_lock.write_bytes(real_lock.read_bytes())
            with self.assertRaisesRegex(RegisterError, "symlink"):
                load_register(sym_reg, lock_path=sym_lock, root_dir=base)
            with self.assertRaisesRegex(RegisterError, "symlink"):
                load_register(sym_reg, lock_path=sym_lock)

            broken = sym_dir / "broken.json"
            broken.symlink_to(base / "no-such-file.json")
            with self.assertRaisesRegex(RegisterError, "symlink"):
                verify_register_lock(broken, lock_path=bare_lock, root_dir=base)

            linked_lock_dir = base / "sym_lock"
            linked_lock_dir.mkdir()
            copied_reg = linked_lock_dir / "requirements.json"
            copied_reg.write_bytes(real_reg.read_bytes())
            linked_lock = linked_lock_dir / "requirements.sha256"
            linked_lock.symlink_to(real_lock)
            with self.assertRaisesRegex(RegisterError, "symlink"):
                load_register(copied_reg, lock_path=linked_lock, root_dir=base)

            # Symlinked parent directory, higher ancestor, and root_dir (with trailing slash).
            sym_parent = base / "linked_policy"
            sym_parent.symlink_to(real_dir)
            with self.assertRaisesRegex(RegisterError, "ancestor directory is a symlink"):
                load_register(sym_parent / "requirements.json", root_dir=base)
            with self.assertRaisesRegex(RegisterError, "ancestor directory is a symlink"):
                load_register(sym_parent / "requirements.json")

            nested = base / "nested_real" / "sub" / "policy"
            _write_locked(nested, _payload())
            sym_top = base / "sym_top"
            sym_top.symlink_to(base / "nested_real")
            with self.assertRaisesRegex(RegisterError, "ancestor directory is a symlink"):
                load_register(sym_top / "sub" / "policy" / "requirements.json", root_dir=base)
            with self.assertRaisesRegex(RegisterError, "root directory is a symlink"):
                load_register(sym_parent / "requirements.json", root_dir=f"{sym_parent}/")

            # Path traversal, root escape, directory, and FIFO (must not block).
            with self.assertRaisesRegex(RegisterError, r"\.\."):
                load_register(f"{real_dir}/../real_policy/requirements.json", root_dir=base)
            outside_reg, outside_lock, _ = _write_locked(base / "outside", _payload())
            with self.assertRaisesRegex(RegisterError, "escapes root directory"):
                load_register(outside_reg, lock_path=outside_lock, root_dir=real_dir)
            with self.assertRaisesRegex(RegisterError, "not a regular file"):
                verify_register_lock(real_dir, lock_path=bare_lock, root_dir=base)
            fifo_path = sym_dir / "fifo.json"
            os.mkfifo(fifo_path)
            with self.assertRaisesRegex(RegisterError, "not a regular file"):
                verify_register_lock(fifo_path, lock_path=bare_lock, root_dir=base)

    def test_cli_outputs_deterministic_json_and_fails_closed(self) -> None:
        cmd = [sys.executable, "-B", str(ENGINE_GRADE_DIR / "register.py"), "--json"]
        p1 = subprocess.run(cmd, check=False, capture_output=True, text=True)
        p2 = subprocess.run(cmd, check=False, capture_output=True, text=True)
        self.assertEqual(p1.returncode, 0, p1.stderr)
        self.assertEqual(p1.stdout, p2.stdout)
        parsed = json.loads(p1.stdout)
        self.assertEqual(parsed["counts"]["deferred"], 1)
        self.assertEqual(parsed["deferred_ids"], ["REQ-DEFER-001"])
        self.assertEqual(register_main(["--register", str(REPO_ROOT / "nonexistent.json")]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
