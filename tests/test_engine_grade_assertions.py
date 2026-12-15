#!/usr/bin/env python3
"""Offline unit and integration tests for Slice #56: assertion strength & tautology rejection."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
ENGINE_GRADE_DIR = REPO_ROOT / "actions" / "engine-grade"
sys.path.insert(0, str(ENGINE_GRADE_DIR))

from assertions import (  # noqa: E402
    check_test_body,
    find_ctor_aliases,
    find_shadowed_assertion_macros,
    find_shadowed_result_types,
    main as assertions_main,
)
from mapper import (  # noqa: E402
    TestClaim,
    extract_claims,
    join_claims_with_nextest,
    parse_nextest_run_bytes,
)
from register import RequirementsRegister, parse_register_bytes  # noqa: E402


def _make_register(ids: list[str]) -> RequirementsRegister:
    items = [{"id": rid, "title": f"Req {rid}", "kind": "automatic", "milestone": "Stage 5"} for rid in ids]
    return parse_register_bytes(
        (json.dumps({"schema_version": 1, "register_version": "assert-test-v1", "requirements": items}) + "\n").encode("utf-8")
    )


def _run_bytes(pairs: list[tuple[str, str]]) -> bytes:
    events: list[dict[str, Any]] = [{"type": "suite", "event": "started", "test_count": len(pairs)}]
    events.extend({"type": "test", "event": ev, "name": name} for ev, name in pairs)
    return ("\n".join(json.dumps(e) for e in events) + "\n").encode("utf-8")


def _write_crate(root: Path, rel_dir: str, pkg_name: str, files: dict[str, str]) -> Path:
    crate_dir = root / rel_dir
    crate_dir.mkdir(parents=True, exist_ok=True)
    (crate_dir / "Cargo.toml").write_text(
        f'[package]\nname = "{pkg_name}"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8"
    )
    for rel, content in files.items():
        path = crate_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return crate_dir


class AssertionStrengthUnitTests(unittest.TestCase):
    def test_rejects_empty_and_comment_only_tests(self) -> None:
        for name, body in (
            ("empty", ""),
            ("whitespace", "   \n\t  \n"),
            ("line_comment_with_fake_assert", "// assert_eq!(engine::run(), 1);\n"),
            ("block_comment_with_fake_assert", "/* /* nested */ assert!(engine::ok()); */"),
        ):
            res = check_test_body(body, fn_name=name)
            self.assertFalse(res.passed, msg=name)
            self.assertEqual(res.status, "empty_body", msg=name)

    def test_rejects_assertion_free_and_non_failing_checks(self) -> None:
        cases = [
            ("compute_only", "let x = engine::run(); let _ = x + 1;"),
            ("string_literal_assert", 'let _ = "assert_eq!(engine::run(), 42)";'),
            ("raw_string_assert", 'let _ = r#"assert!(engine::ok())"#;'),
            ("discarded_matches", "let _ = matches!(engine::eval(), Ok(_));"),
            ("stmt_matches", "matches!(engine::eval(), Ok(_));"),
            ("debug_assert", "debug_assert!(engine::ok());"),
            ("debug_assert_eq", "debug_assert_eq!(engine::run(), 42);"),
            ("debug_assert_ne", "debug_assert_ne!(engine::run(), 0);"),
            ("stringify_macro", "let _ = stringify!(assert_eq!(engine::run(), 42));"),
            ("custom_qualified_assert", "fake_mod::assert!(engine::ok());"),
            ("unwrap_only_no_result_sig", "let dir = tempfile::tempdir().unwrap(); let _ = dir.path();"),
            ("dead_if_false", "if false { assert_eq!(engine::run(), 42); }"),
            ("dead_if_const_cmp", "if 1 == 2 { assert!(engine::ok()); }"),
            ("dead_if_local_false", "let flag = false; if flag { assert!(engine::ok()); }"),
            ("dead_else_of_if_true", "if true {} else { assert!(engine::ok()); }"),
            ("dead_while_false", "while false { assert!(engine::ok()); }"),
            ("dead_while_float_false", 'while 1.0 == 2.0 { panic!("never"); }'),
            ("dead_for_empty_range", "for _ in 0..0 { assert!(engine::ok()); }"),
            ("dead_for_empty_array", "for _ in [] { assert!(engine::ok()); }"),
            ("dead_for_repeat_zero", 'for _ in [0; 0] { panic!("never"); }'),
            ("dead_for_none", 'for _ in None::<i32> { panic!("never"); }'),
            ("dead_for_iter_empty", 'for _ in std::iter::empty::<i32>() { panic!("never"); }'),
            ("dead_loop_break", "loop { break; assert!(engine::never_called()); }"),
            ("dead_loop_continue", "loop { continue; assert!(engine::never_called()); }"),
            ("dead_let_init_return", "let _x: () = return; assert!(engine::never_called());"),
            ("dead_match_diverge", "match () { _ => return } assert!(engine::never_called());"),
            ("dead_let_if_true_else", "let _x = if true { 1 } else { assert!(engine::ok()); 2 };"),
            ("dead_after_return", "return; assert_eq!(engine::run(), 42);"),
            ("dead_after_if_true_return", "if true { return; } assert_eq!(engine::run(), 42);"),
            ("dead_after_panic", 'panic!("boom"); assert_eq!(engine::run(), 42);'),
            ("dead_inner_fn", "fn helper(x: i32) { assert_eq!(x, 42); }"),
            ("dead_closure", "let _f = |x: i32| assert_eq!(x, 42);"),
            ("dead_move_closure", "let _f = move || { assert!(engine::ok()); };"),
            ("dead_unawaited_async_block", "let _fut = async { assert!(engine::ok()); };"),
            ("dead_cfg_stmt", '#[cfg(any())] assert_eq!(engine::run(), 42);'),
            ("dead_cfg_feature_block", '#[cfg(feature = "off")] { assert!(engine::ok()); }'),
            ("dead_match_arm_after_wild", 'match engine::eval() { _ => {}, Err(_) => panic!("dead") }'),
            ("single_wild_match_panic", 'match engine::eval() { _ => panic!("always") }'),
            # Round 2 Finding 1: empty local iterators & unconditional panic in literal loop.
            ("dead_for_empty_local_arr", 'let e: [&str; 0] = []; for c in e { assert!(engine::ok(c)); }'),
            ("dead_for_empty_arr_iter", 'for c in [].iter() { assert!(engine::ok(c)); }'),
            ("dead_for_empty_local_iter", 'let e: [&str; 0] = []; for c in e.iter() { assert!(engine::ok(c)); }'),
            ("dead_for_empty_local_range", 'let r = 0..0; for _ in r { assert!(engine::ok()); }'),
            ("dead_for_empty_local_none", 'let n: Option<i32> = None; for _ in n { assert!(engine::ok()); }'),
            ("lit_for_unconditional_panic", 'for _ in [1] { panic!("always"); }'),
            # Round 2 Finding 5: dead literal match / if let / let else / nested diverging args.
            ("dead_lit_match_arm", 'match 1 { 2 => assert!(engine::ok()), _ => {} }'),
            ("dead_lit_match_unknown_cast", 'match 1 as i32 { 1 => {}, _ => assert!(engine::ok()) }'),
            ("dead_lit_match_range", 'match 10 { 1..=5 => assert!(engine::ok()), _ => {} }'),
            ("dead_lit_match_or", 'match 3 { 1 | 2 => assert!(engine::ok()), _ => {} }'),
            ("dead_lit_match_tuple", 'match (1, 2) { (1, 3) => assert!(engine::ok()), _ => {} }'),
            ("dead_lit_match_guard_false", 'match 1 { x if x == 2 => assert!(engine::ok()), _ => {} }'),
            ("dead_beh_match_guard_false", 'match engine::check() { _ if false => assert!(engine::ok()), _ => {} }'),
            ("dead_lit_if_let_none", 'if let Some(_) = None::<i32> { assert!(engine::ok()); }'),
            ("dead_lit_if_let_var_none", 'let opt = None::<i32>; if let Some(_) = opt { assert!(engine::ok()); }'),
            ("dead_lit_if_let_chain_no_match", 'if engine::ok() && let Some(_) = None::<i32> { assert!(engine::ok()); }'),
            ("dead_lit_if_unknown_cast", 'if (1 as i32) == 2 { assert!(engine::ok()); } else { assert!(engine::ok()); }'),
            ("dead_lit_let_else_match", 'let Some(_) = Some(1) else { assert!(engine::ok()); return; };'),
            ("dead_lit_let_else_after_no_match", 'let Some(_) = None::<i32> else { return; }; assert!(engine::ok());'),
            ("dead_nested_some_return", 'Some(return); assert!(engine::ok());'),
            ("dead_nested_tuple_return", 'let _ = (return, 1); assert!(engine::ok());'),
            ("dead_nested_call_arg_return", 'foo(return, assert!(engine::ok()));'),
            ("dead_nested_some_panic", 'Some(panic!("boom")); assert!(engine::ok());'),
            ("dead_nested_add_panic", 'let _ = 1 + panic!("boom"); assert!(engine::ok());'),
            ("dead_short_circuit_false_and", 'let _ = false && { assert!(engine::ok()); true };'),
            ("dead_short_circuit_true_or", 'let _ = true || { assert!(engine::ok()); true };'),
            # Fresh Review Round 1: cfg skipper, irrefutable if-let / let-else, loop/while-true panic.
            ("dead_cfg_if_else", '#[cfg(any())]\nif true {} else { assert!(engine::ok()); }'),
            ("dead_cfg_let_add_blocks", '#[cfg(any())]\nlet _ = { 1 } + { assert!(engine::ok()); 2 };'),
            ("dead_cfg_expr_add_blocks", '#[cfg(any())]\n{ 1 } + { assert!(engine::ok()); 2 };'),
            ("dead_irref_if_let_else", '#[allow(irrefutable_let_patterns)]\nif let _ = engine::ok() {} else { panic!("dead"); }'),
            ("dead_irref_let_else", '#[allow(irrefutable_let_patterns)]\nlet _ = engine::ok() else { panic!("dead"); };'),
            ("uncond_loop_panic", 'loop { panic!("always"); }'),
            ("uncond_while_true_panic", 'while true { panic!("always"); }'),
            # Round 3 Findings 4, 5, 6 & Nit 2: cfg match arms, loop divergence, cfg!(), (0..0).rev(), trunc div.
            ("dead_cfg_match_arm", "match engine::ok() { #[cfg(any())] _ => assert!(engine::ok()), _ => {} }"),
            ("dead_cfg_feature_match_arm", 'match engine::ok() { #[cfg(feature = "off")] _ => { assert!(engine::ok()); } _ => {} }'),
            ("dead_inner_cfg_match", "match engine::ok() { #![cfg(any())] _ => assert!(engine::ok()) }"),
            ("dead_after_loop_return", "loop { return; } assert!(engine::ok());"),
            ("dead_after_loop_panic", 'loop { panic!("boom"); } assert!(engine::ok());'),
            ("dead_after_while_true_return", "while true { return; } assert!(engine::ok());"),
            ("dead_after_for_lit_return", "for _ in [1] { return; } assert!(engine::ok());"),
            ("dead_after_for_range_panic", 'for _ in 0..3 { panic!("boom"); } assert!(engine::ok());'),
            ("dead_after_nested_loop_return", "loop { loop { break; } return; } assert!(engine::ok());"),
            ("dead_if_cfg_any", "if cfg!(any()) { assert!(engine::ok()); }"),
            ("dead_if_cfg_feature", 'if cfg!(feature = "off") { assert!(engine::ok()); }'),
            ("dead_if_cfg_feature_else", 'if cfg!(feature = "off") {} else { assert!(engine::ok()); }'),
            ("dead_while_cfg_any", "while cfg!(any()) { assert!(engine::ok()); }"),
            ("dead_if_not_cfg_test", "if !cfg!(test) { assert!(engine::ok()); }"),
            ("dead_for_empty_range_rev", "for _ in (0..0).rev() { assert!(engine::ok()); }"),
            ("dead_for_empty_arr_copied_enum", "for _ in [].iter().copied().enumerate() { assert!(engine::ok()); }"),
            ("dead_for_empty_arr_cloned_rev", "for _ in [].iter().cloned().rev() { assert!(engine::ok()); }"),
            ("dead_if_neg_trunc_div_false", "if -7 / 2 == -4 { assert!(engine::ok()); }"),
            # Round 3 review follow-up: short-circuit cfg!/unevaluated-literal || and &&.
            ("dead_short_circuit_cfg_all_or", "let _ = cfg!(all()) || { assert!(engine::ok()); true };"),
            ("dead_short_circuit_cfg_any_and", "let _ = cfg!(any()) && { assert!(engine::ok()); true };"),
            ("dead_short_circuit_lit_cast_or", "let _ = (1 as i32) == 1 || { assert!(engine::ok()); true };"),
        ]
        for name, body in cases:
            res = check_test_body(body, fn_name=name)
            self.assertFalse(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, "no_assertion", msg=f"{name}: {res}")

    def test_rejects_literal_and_reflexive_tautologies(self) -> None:
        cases = [
            ("assert_true", "assert!(true);"),
            ("assert_true_with_fmt_arg", 'assert!(true, "got {}", engine::run());'),
            ("assert_parens_true", "assert!((true));"),
            ("assert_block_true", "assert!({ true });"),
            ("assert_block_let_true", "assert!({ let x = true; x });"),
            ("assert_not_false", "assert!(!false);"),
            ("assert_eq_int", "assert_eq!(1, 1);"),
            ("assert_eq_typed_int", "assert_eq!(1_i32, 1i32);"),
            ("assert_eq_float", "assert_eq!(1.0, 1.0);"),
            ("assert_eq_trailing_dot_float", "assert_eq!(1., 1.);"),
            ("assert_eq_str", 'assert_eq!("a", "a");'),
            ("assert_eq_raw_str", 'assert_eq!(r#"a"#, "a");'),
            ("assert_eq_str_with_fmt", 'assert_eq!("a", "a", "ctx={}", engine::run());'),
            ("assert_eq_arith", "assert_eq!(2 + 2, 4);"),
            ("assert_eq_unit", "assert_eq!((), ());"),
            ("assert_eq_tuple", 'assert_eq!((1, "a"), (1, "a"));'),
            ("assert_eq_array", "assert_eq!([1, 2], [1, 2]);"),
            ("assert_eq_some", "assert_eq!(Some(1), Some(1));"),
            ("assert_eq_none", "assert_eq!(None::<i32>, None);"),
            ("assert_eq_turbofish_ok", "assert_eq!(Ok::<i32, String>(1), Ok::<i32, String>(1));"),
            ("assert_ne_lits", "assert_ne!(1, 2);"),
            ("assert_ne_strs", 'assert_ne!("a", "b");'),
            ("assert_cmp_lits", "assert!(1 == 1);"),
            ("assert_cmp_strs", 'assert!("a" == "a");'),
            ("assert_short_circuit_or_true", "assert!(engine::ok() || true);"),
            ("assert_short_circuit_true_or", "assert!(true || engine::ok());"),
            ("assert_short_circuit_cmp_or", "assert!(engine::ok() || (1 == 1));"),
            ("assert_excluded_middle", "let x = engine::ok(); assert!(x || !x);"),
            ("assert_self_cmp", "let x = engine::run(); assert!(x == x);"),
            ("assert_self_eq", "let x = engine::run(); assert_eq!(x, x);"),
            ("assert_self_field_eq", "let s = engine::state(); assert_eq!(s.len, s.len);"),
            ("local_let_int_taut", "let x = 1; assert_eq!(x, 1);"),
            ("local_let_bool_taut", "let ok = true; assert!(ok);"),
            ("local_let_pair_taut", 'let a = "hi"; let b = "hi"; assert_eq!(a, b);'),
            ("local_let_mut_taut", "let mut x = 1; assert_eq!(x, 1);"),
            ("local_let_tuple_destruct_taut", "let (x, y) = (1, 1); assert_eq!(x, y);"),
            ("local_const_taut", "const X: i32 = 5; assert_eq!(X, 5);"),
            ("assert_matches_wild", "assert!(matches!(engine::eval(), _));"),
            ("assert_matches_ident", "assert!(matches!(engine::eval(), val));"),
            ("assert_matches_or_wild", "assert!(matches!(engine::eval(), Ok(_) | _));"),
            ("assert_matches_lit", "assert!(matches!(1, 1));"),
            ("assert_option_lit_is_some", "assert!(Some(1).is_some());"),
            ("assert_result_lit_is_ok", "assert!(Ok::<_, ()>(1).is_ok());"),
            ("assert_brackets_taut", "assert_eq![1, 1];"),
            ("core_assert_taut", "core::assert!(true);"),
            # Round 2 Findings 1, 2, 5, 7: literal loop var, shadowed outer lit, diverging assert arg,
            # literal if/match exprs, and literal reassignment.
            ("for_lit_var_taut", "for x in [1] { assert_eq!(x, 1); }"),
            ("match_shadow_outer_still_lit", "let x = 1; match engine::check() { Ok(x) => { let _ = x; }, Err(_) => {} } assert_eq!(x, 1);"),
            ("if_let_shadow_outer_still_lit", "let x = 1; if let Ok(x) = engine::check() { let _ = x; } assert_eq!(x, 1);"),
            ("assert_diverging_return", "assert!(return);"),
            ("assert_eq_diverging_return", "assert_eq!(return, 1);"),
            ("assert_return_dead_after", "assert!(return); assert!(engine::ok());"),
            ("assert_or_return_taut", "assert!(engine::ok() || return);"),
            ("assert_if_true_expr", "assert!(if true { true } else { false });"),
            ("assert_if_else_if_const", "assert!(if false { false } else if true { true } else { false });"),
            ("assert_if_identical_const_arms", "assert!(if engine::ok() { true } else { true });"),
            ("assert_eq_if_identical_const_arms", "assert_eq!(if engine::ok() { 1 } else { 1 }, 1);"),
            ("assert_match_lit_expr", "assert!(match 1 { 1 => true, _ => false });"),
            ("assert_match_identical_const_arms", "assert!(match engine::ok() { true => true, false => true });"),
            ("assert_block_reassign_taut", "assert!({ let mut x = false; x = true; x });"),
            ("reassign_lit_bool_taut", "let mut x = false; x = true; assert!(x);"),
            ("compound_assign_lit_taut", "let mut x = 0; x += 1; assert_eq!(x, 1);"),
            ("uninit_then_lit_assign_taut", "let mut x; x = true; assert!(x);"),
            ("if_true_reassign_lit_taut", "let mut x = false; if true { x = true; } assert!(x);"),
            ("if_false_else_reassign_taut", "let mut x = false; if false {} else { x = true; } assert!(x);"),
            ("lit_match_reassign_taut", "let mut x = false; match 1 { 1 => { x = true; }, _ => {} } assert!(x);"),
            ("dead_if_false_expr_mut_taut", "let mut x = false; let _ = if false { x = true; 1 } else { 2 }; assert!(x);"),
            ("mut_in_assert_rhs_taut", "let mut x = 1; assert_eq!(x, { x = 2; 1 });"),
            ("uncalled_closure_mut_taut", "let mut x = false; let _f = || { x = true; }; assert!(x);"),
            ("some_closure_mut_taut", "let mut x = false; let _ = Some(|| { x = true; }); assert!(x);"),
            ("unused_mut_ref_alias_taut", "let mut x = 0; let r = &mut x; assert_eq!(x, 0);"),
            ("wild_mut_ref_taut", "let mut x = 0; let _ = &mut x; assert_eq!(x, 0);"),
            ("hex_f32_suffix_not_stripped", "assert!(0x1f32 == 0x1f32);"),
            # Round 3 Finding 6 & Nit 2: no-op &mut alias drop/read, huge int division without OverflowError.
            ("noop_mut_alias_discard_taut", "let mut x = true; let r = &mut x; let _ = r; assert!(x);"),
            ("noop_mut_alias_deref_read_taut", "let mut x = true; let r = &mut x; let _ = *r; assert!(x);"),
            ("noop_mut_alias_std_drop_taut", "let mut x = true; let r = &mut x; drop(r); assert!(x);"),
            ("huge_int_div_taut", f"assert_eq!({'1' + '0' * 350} / 2, {'5' + '0' * 349});"),
            ("huge_int_compound_div_taut", f"let mut x = {'1' + '0' * 350}; x /= 2; assert_eq!(x, {'5' + '0' * 349});"),
            ("neg_trunc_div_taut", "assert_eq!(-7 / 2, -3);"),
            # Round 3 review follow-up: brace-delimited macro & labeled loop/block statement boundaries.
            ("brace_macro_then_let_taut", 'println! { "hi" }\nlet x = 1;\nassert_eq!(x, 1);'),
            ("labeled_loop_then_let_taut", "'a: loop { break 'a; }\nlet x = 1;\nassert_eq!(x, 1);"),
            ("labeled_block_then_let_taut", "'a: { break 'a; }\nlet x = 1;\nassert_eq!(x, 1);"),
        ]
        for name, body in cases:
            res = check_test_body(body, fn_name=name)
            self.assertFalse(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, "tautological_assertion", msg=f"{name}: {res}")

    def test_should_panic_validation(self) -> None:
        bad = [
            ("sp_empty", "", "empty_body"),
            ("sp_comment_only", "// will panic", "empty_body"),
            ("sp_bare_panic", 'panic!("always");', "tautological_assertion"),
            ("sp_lit_then_panic", 'let x = 1; panic!("x={x}");', "tautological_assertion"),
            ("sp_mut_lit_then_panic", 'let mut x = 1; let _ = x; panic!("always");', "tautological_assertion"),
            ("sp_unreachable", "unreachable!();", "tautological_assertion"),
            ("sp_todo", "todo!();", "tautological_assertion"),
            ("sp_const_assert_false", "assert!(false);", "tautological_assertion"),
            ("sp_panic_before_dead_call", 'panic!("always"); engine::run();', "tautological_assertion"),
            # Round 2 Findings 1 & 7: pure-literal casts, turbofish, R::Ok, .is_some(), literal iter.
            ("sp_lit_cast", 'let _ = 1 as i32; panic!("always");', "tautological_assertion"),
            ("sp_none_turbofish", 'let _ = None::<i32>; panic!("always");', "tautological_assertion"),
            ("sp_ok_turbofish", 'let _ = Ok::<(), String>(()); panic!("always");', "tautological_assertion"),
            ("sp_type_alias_ok", 'type R = Result<(), ()>; let _ = R::Ok(()); panic!("always");', "tautological_assertion"),
            ("sp_some_is_some", 'let _ = Some(1).is_some(); panic!("always");', "tautological_assertion"),
            ("sp_lit_iter_panic", 'let cases = ["a"]; for _ in cases.iter() { panic!("always"); }', "tautological_assertion"),
            ("sp_loop_panic", 'loop { panic!("always"); }', "tautological_assertion"),
            ("sp_while_true_panic", 'while true { panic!("always"); }', "tautological_assertion"),
        ]
        for name, body, expected_status in bad:
            res = check_test_body(body, attrs=("#[should_panic]",), fn_name=name)
            self.assertFalse(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, expected_status, msg=f"{name}: {res}")

        good = [
            ("sp_call", 'engine::parse_strict("invalid");', ("#[should_panic]",)),
            ("sp_expected", 'let v = engine::make_vec(); let _ = v[99];', ('#[should_panic(expected = "index out of bounds")]',)),
            ("sp_core_qualified", "engine::must_abort();", ("#[core::prelude::v1::should_panic]",)),
            ("sp_behavioral_before_panic", 'let _ = engine::run() + panic!("boom");', ("#[should_panic]",)),
        ]
        for name, body, attrs in good:
            res = check_test_body(body, attrs=attrs, fn_name=name)
            self.assertTrue(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, "passed", msg=f"{name}: {res}")

    def test_result_error_propagation_checks(self) -> None:
        sig = "() -> Result<(), Box<dyn std::error::Error>>"
        bad = [
            ("res_only_ok", "Ok(())", "no_assertion"),
            ("res_unpropagated_call", "let _ = engine::run(); Ok(())", "no_assertion"),
            ("res_explicit_return_ok", "return Ok(());", "no_assertion"),
            ("res_literal_let_ok", "let r: Result<(), String> = Ok(()); r", "no_assertion"),
            ("res_aliased_ok", "use std::result::Result::Ok as Pass; Pass(())", "no_assertion"),
            ("res_tuple_proj_ok", "let ok = Ok::<(), String>(()); (ok,).0", "no_assertion"),
            ("res_array_idx_ok", "let arr = [Ok::<(), String>(())]; arr[0]", "no_assertion"),
            ("res_try_literal_ok", "Ok::<i32, String>(1)?; Ok(())", "tautological_assertion"),
            ("res_try_literal_ok_after_add", "let _ = engine::num() + Ok::<i32, String>(1)?; Ok(())", "tautological_assertion"),
            ("res_try_literal_var", "let r = Ok::<i32, String>(1); let _ = r?; Ok(())", "tautological_assertion"),
            ("res_try_literal_block", "let _ = { let x = 1; Ok::<i32, String>(x) }?; Ok(())", "tautological_assertion"),
            ("res_try_in_closure", "let _f = || -> Result<(), String> { engine::run()?; Ok(()) }; Ok(())", "no_assertion"),
            ("res_dead_err_branch", 'if false { return Err("nope".into()); } Ok(())', "no_assertion"),
            ("res_after_return_ok", "return Ok(()); engine::run()?; Ok(())", "no_assertion"),
            ("res_tail_if_both_ok", "if engine::ok() { Ok(()) } else { Ok(()) }", "no_assertion"),
            # Round 2 Finding 6: type-aliased, qualified, UFCS Result ctors & tautological Ok(<expr>)?.
            ("res_type_alias_ok", "type R = Result<(), ()>; R::Ok(())", "no_assertion"),
            ("res_use_alias_ok", "use std::result::Result as R; R::Ok(())", "no_assertion"),
            ("res_anyhow_ok", "anyhow::Result::Ok(())", "no_assertion"),
            ("res_io_ok", "std::io::Result::Ok(())", "no_assertion"),
            ("res_ufcs_ok", "<Result<(), ()>>::Ok(())", "no_assertion"),
            ("res_try_ok_expr", "Ok(engine::run())?; Ok(())", "tautological_assertion"),
            ("res_try_r_ok_expr", "type R = Result<i32, ()>; R::Ok(engine::run())?; Ok(())", "tautological_assertion"),
            ("res_try_ufcs_ok_expr", "<Result<i32, ()>>::Ok(engine::run())?; Ok(())", "tautological_assertion"),
            ("res_try_nested_ok_tail", "Ok(Ok::<(), ()>(()))?", "tautological_assertion"),
            ("res_return_if_both_ok", "return if engine::ok() { Ok(()) } else { Ok(()) };", "no_assertion"),
            ("res_return_match_both_ok", "return match engine::run() { Ok(_) => Ok(()), Err(_) => Ok(()) };", "no_assertion"),
            ("res_tail_unsafe_ok", "unsafe { Ok(()) }", "no_assertion"),
            ("res_tail_block_ok", "{ Ok(()) }", "no_assertion"),
            ("res_lit_match_try", "match 1 { _ => Ok::<(), String>(()) }?; Ok(())", "tautological_assertion"),
            # Round 3 Nit 3: Ok(...) wrapper preserved across local let binding.
            ("res_let_ok_expr_tail", "let r = Ok(engine::run()); r", "no_assertion"),
            ("res_let_ok_expr_return", "let r = Ok(engine::run()); return r;", "no_assertion"),
            ("res_let_ok_expr_try", "let r = Ok(engine::run()); r?; Ok(())", "tautological_assertion"),
            ("res_brace_macro_then_let_ok", 'println! { "hi" }\nlet r = Ok(engine::run());\nr', "no_assertion"),
        ]
        for name, body, expected_status in bad:
            res = check_test_body(body, sig_source=sig, fn_name=name)
            self.assertFalse(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, expected_status, msg=f"{name}: {res}")

        # Round 3 Finding 3: body/file-level shadowed Result rejected for bare `-> Result`.
        self.assertEqual(
            check_test_body("type Result = (); engine::noop()", sig_source="() -> Result", fn_name="body_shadow_res").status,
            "no_assertion",
        )
        self.assertEqual(
            check_test_body("engine::noop()", sig_source="() -> Result", fn_name="file_shadow_res", file_shadowed_result=True).status,
            "no_assertion",
        )
        self.assertTrue(
            check_test_body("engine::run()?; Ok(())", sig_source="() -> std::result::Result<(), String>", fn_name="std_res_ok", file_shadowed_result=True).passed
        )

        good = [
            ("res_try_call", "let out = engine::run()?; Ok(())", sig),
            ("res_try_method", "engine::client().fetch().await?; Ok(())", "() -> anyhow::Result<()>"),
            ("res_tail_propagate", "engine::verify_all()", "() -> std::io::Result<()>"),
            ("res_cond_return_err", 'if !engine::ok() { return Err("fail".into()); } Ok(())', sig),
            ("res_tail_if_err", 'if engine::ok() { Ok(()) } else { Err("fail".into()) }', sig),
            ("res_tail_match_err", "match engine::run() { Ok(_) => Ok(()), Err(e) => Err(e) }", sig),
            ("res_let_else_err", 'let Ok(_) = engine::run() else { return Err("bad".into()); }; Ok(())', sig),
            ("res_tail_unsafe_propagate", "unsafe { engine::check_ffi() }", "() -> Result<(), String>"),
            ("res_tail_block_propagate", "{ engine::check_ffi() }", "() -> Result<(), String>"),
            ("res_return_if_err", 'return if engine::ok() { Ok(()) } else { Err("fail".into()) };', sig),
            ("res_stmt_match_try", "match engine::run() { Ok(v) => Ok(v), Err(e) => Err(e) }?; Ok(())", "() -> Result<(), String>"),
            ("res_let_ok_assert_eq", "let r = Ok(engine::run()); assert_eq!(r, Ok(1)); Ok(())", sig),
            ("res_let_ok_mut_reassigned", "let mut r = Ok(engine::run()); if engine::ok() { r = engine::try_it(); } r", sig),
        ]
        for name, body, s in good:
            res = check_test_body(body, sig_source=s, fn_name=name)
            self.assertTrue(res.passed, msg=f"{name}: {res}")

    def test_accepts_genuine_behavioral_assertions(self) -> None:
        good = [
            ("assert_call", "assert!(engine::is_ready());"),
            ("assert_eq_call", "assert_eq!(engine::score(), 100);"),
            ("assert_ne_calls", "assert_ne!(engine::next_id(), engine::next_id());"),
            ("assert_eq_local_expected", "let expected = 42; assert_eq!(engine::compute(), expected);"),
            ("assert_eq_mut_var", "let mut x = 0; engine::fill(&mut x); assert_eq!(x, 5);"),
            ("assert_eq_mut_reassigned", "let mut x = 0; x = engine::run(); assert_eq!(x, 5);"),
            ("assert_eq_mut_method", "let mut v = [0; 4]; v.fill_from_engine(); assert_eq!(v[0], 1);"),
            ("assert_eq_determinism", "assert_eq!(engine::render(input), engine::render(input));"),
            ("assert_eq_crate_const", "assert_eq!(crate::MAX_RETRIES, 3);"),
            ("assert_matches_variant", "assert!(matches!(engine::eval(), Ok(v) if v > 0));"),
            ("assert_not_matches", "assert!(!matches!(engine::eval(), Err(_)));"),
            ("if_matches_panic", 'if !matches!(engine::eval(), Ok(_)) { panic!("unexpected"); }'),
            ("match_err_panic", 'match engine::eval() { Ok(_) => {}, Err(e) => panic!("{e}") }'),
            ("let_else_panic", 'let Ok(v) = engine::eval() else { panic!("failed"); }; let _ = v;'),
            ("qualified_core_assert_eq", "core::assert_eq!(engine::run(), 1);"),
            ("qualified_std_assert", "::std::assert!(engine::ok());"),
            ("bracket_assert_eq", "assert_eq![engine::run(), 1];"),
            ("awaited_async_assert", "async { assert!(engine::ok()); }.await;"),
            ("mixed_taut_and_real", "assert!(true); assert_eq!(engine::run(), 1);"),
            ("and_with_real", "assert!(true && engine::ok());"),
            ("for_loop_assert", "for item in items { assert!(item.valid()); }"),
            ("cfg_test_stmt", "#[cfg(test)] assert!(engine::ok());"),
            # Round 2 Findings 1, 2, 4, 5, 7 non-false-positive cases.
            ("for_local_array_cases", 'let cases = ["", "bad", "overflow"]; for case in cases { assert!(engine::parse(case).is_err()); }'),
            ("for_local_const_slice", 'const CASES: &[&str] = &["a", "b"]; for case in CASES { assert!(engine::ok(case)); }'),
            ("for_ref_local_cases", 'let cases = ["a", "b"]; for case in &cases { assert!(engine::ok(case)); }'),
            ("for_local_cases_iter", 'let cases = ["a", "b"]; for case in cases.iter() { assert!(engine::ok(case)); }'),
            ("for_local_cases_into_iter", 'let cases = ["a", "b"]; for case in cases.into_iter() { assert!(engine::ok(case)); }'),
            ("for_local_tuple_cases", 'let cases = [("a", 1), ("bb", 2)]; for (inp, exp) in cases { assert_eq!(engine::len(inp), exp); }'),
            ("match_sync_mutated_var", "let mut got = 0; match engine::check() { Ok(n) => got = n, Err(_) => got = 1 } assert_eq!(got, 1);"),
            ("match_shadow_var_assert", "let x = 1; match engine::check() { Ok(x) => assert_eq!(x, 1), Err(_) => {} }"),
            ("if_let_shadow_var_assert", "let x = 1; if let Ok(x) = engine::check() { assert_eq!(x, 1); }"),
            ("cond_reassign_assert", "let mut seen = false; if engine::ok() { seen = true; } assert!(seen);"),
            ("if_beh_expr_real", "assert!(if engine::ok() { true } else { false });"),
            ("cast_rightmost_as_real", "assert_eq!(((1 as i32) + engine::run()) as i64, 5);"),
            ("turbofish_const_generic_call", "assert_eq!(Foo::<{ 1 < 2 }>::bar(), 1);"),
            ("lit_match_live_arm", "match 1 { 1 => assert!(engine::ok()), _ => {} }"),
            ("lit_let_else_live_no_match", "let Some(_) = None::<i32> else { assert!(engine::ok()); return; };"),
            ("callback_closure_mut_var", "let mut called = false; engine::on_event(|| { called = true; }); assert!(called);"),
            ("for_each_closure_mut_var", "let mut count = 0; items.iter().for_each(|_| { count += 1; }); assert_eq!(count, 3);"),
            ("mut_ref_local_alias_call", "let mut x = 0; let r = &mut x; engine::fill(r); assert_eq!(x, 5);"),
            ("loop_conditional_panic", 'loop { if engine::done() { break; } if engine::bad() { panic!("bad"); } }'),
            # Round 3 Findings 4, 5, 6 & Nits 1, 2 non-false-positive cases.
            ("match_allow_attr_arm", "match engine::ok() { #[allow(unreachable_patterns)] _ => assert!(engine::ok()) }"),
            ("match_cfg_test_arm", "match engine::ok() { #[cfg(test)] _ => assert!(engine::ok()) }"),
            ("loop_break_then_assert", "loop { break; } assert!(engine::ok());"),
            ("loop_cond_break_then_assert", "loop { if engine::done() { break; } } assert!(engine::ok());"),
            ("loop_cond_break_else_return_then_assert", "loop { if engine::done() { break; } return; } assert!(engine::ok());"),
            ("for_lit_cond_continue_then_assert", "for _ in [1] { if engine::ok() { continue; } return; } assert!(engine::ok());"),
            ("labeled_outer_break_then_assert", "'a: loop { loop { break 'a; } return; } assert!(engine::ok());"),
            ("mut_ref_deref_assign", "let mut x = 0; let r = &mut x; *r = engine::val(); assert_eq!(x, 1);"),
            ("mut_ref_paren_deref_assign", "let mut x = 0; let r = &mut x; (*r) = engine::val(); assert_eq!(x, 1);"),
            ("mut_ref_method_call", "let mut x = [0; 2]; let r = &mut x; r.fill(engine::val()); assert_eq!(x[0], 1);"),
            ("mut_ref_chained_alias_call", "let mut x = 0; let r = &mut x; let r2 = r; engine::fill(r2); assert_eq!(x, 1);"),
            ("if_cfg_test_assert", "if cfg!(test) { assert!(engine::ok()); }"),
            ("for_nonempty_range_rev", "for i in (0..3).rev() { assert!(engine::check(i)); }"),
            ("for_nonempty_arr_copied_enum", 'for (i, c) in ["a", "b"].iter().copied().enumerate() { assert!(engine::check(i, c)); }'),
            ("turbofish_double_lt_assert", "assert_eq!(Foo::<<A as B>::C>::bar(), 1);"),
            ("if_neg_trunc_div_true", "if -7 / 2 == -3 { assert!(engine::ok()); }"),
            ("short_circuit_cfg_test_and", "let _ = cfg!(test) && { assert!(engine::ok()); true };"),
            ("brace_macro_assert_eq", "assert_eq! { engine::run(), 1 }"),
        ]
        for name, body in good:
            res = check_test_body(body, fn_name=name)
            self.assertTrue(res.passed, msg=f"{name}: {res}")
            self.assertEqual(res.status, "passed", msg=f"{name}: {res}")
            self.assertGreaterEqual(len(res.valid_assertions), 1, msg=name)

    def test_rejects_shadowed_assertion_macros(self) -> None:
        local_macro = "macro_rules! assert_eq { ($a:expr, $b:expr) => {}; }\nassert_eq!(engine::run(), 1);"
        res = check_test_body(local_macro, fn_name="local_shadow")
        self.assertFalse(res.passed)
        self.assertEqual(res.status, "shadowed_assertion_macro")

        local_mod_std = "mod std { pub use crate::evil::*; }\nstd::assert_eq!(engine::run(), 1);"
        res2 = check_test_body(local_mod_std, fn_name="local_mod_std")
        self.assertFalse(res2.passed)
        self.assertEqual(res2.status, "shadowed_assertion_macro")

        file_src = "use evil_macros::assert as assert_eq;\n#[test]\nfn f() { assert_eq!(a(), 1); }\n"
        self.assertTrue(find_shadowed_assertion_macros(file_src))

        # Round 2 Finding 3: std/core non-assertion macro aliases rejected at both file and body level.
        for bad_use in (
            "use std::stringify as assert_eq;",
            "use core::assert_ne as assert_eq;",
            "use std::debug_assert as assert;",
            "use std::{stringify as assert_eq};",
        ):
            self.assertTrue(find_shadowed_assertion_macros(f"{bad_use}\n#[test]\nfn f() {{ assert_eq!(a(), 1); }}\n"), msg=bad_use)
            res_body = check_test_body(f"{bad_use}\nassert_eq!(engine::run(), 1);", fn_name="std_alias_shadow")
            self.assertFalse(res_body.passed, msg=bad_use)
            self.assertEqual(res_body.status, "shadowed_assertion_macro", msg=bad_use)

        # Standard library imports must not false-positive.
        std_src = "use std::assert_eq;\nuse core::assert;\nuse std::panic;\nuse core::panic;\nuse std::panic::{self, catch_unwind};\n#[test]\nfn f() { assert_eq!(a(), 1); }\n"
        self.assertEqual(find_shadowed_assertion_macros(std_src), ())
        self.assertTrue(check_test_body("use std::assert_eq;\nassert_eq!(engine::run(), 1);", fn_name="std_ok").passed)
        self.assertTrue(check_test_body("use core::assert;\nassert!(engine::ok());", fn_name="core_ok").passed)
        self.assertTrue(check_test_body("use std::panic;\nassert!(engine::ok());", fn_name="std_panic_ok").passed)

        # Round 3 Finding 1: panic! / unreachable! / unimplemented! / todo! macro shadowing.
        for macro_name in ("panic", "unreachable", "unimplemented", "todo"):
            body_shadow = f'macro_rules! {macro_name} {{ ($($t:tt)*) => {{}}; }}\nif !engine::ok() {{ panic!("boom"); }}'
            res_p = check_test_body(body_shadow, fn_name=f"shadow_{macro_name}")
            self.assertFalse(res_p.passed, msg=macro_name)
            self.assertEqual(res_p.status, "shadowed_assertion_macro", msg=macro_name)
            self.assertTrue(find_shadowed_assertion_macros(f"#[proc_macro]\npub fn {macro_name}() {{}}\n"), msg=macro_name)
            self.assertTrue(find_shadowed_assertion_macros(f"use evil::{macro_name};\n"), msg=macro_name)
            self.assertTrue(find_shadowed_assertion_macros(f"use std::stringify as {macro_name};\n"), msg=macro_name)

        # Round 3 Finding 2: macro-body `use` (e.g. stringify!(use)) must not swallow subsequent macro_rules!/use.
        stringify_use_src = (
            "fn helper() -> &'static str { stringify!(use) }\n"
            "macro_rules! assert_eq { ($($t:tt)*) => {}; }\n"
        )
        self.assertTrue(find_shadowed_assertion_macros(stringify_use_src))
        precise_capture_src = (
            "fn helper() -> impl Copy + use<> { 1 }\n"
            "macro_rules! assert_eq { ($($t:tt)*) => {}; }\n"
        )
        self.assertTrue(find_shadowed_assertion_macros(precise_capture_src))
        ctor_after_macro_use = (
            "fn helper() -> &'static str { concat!(use) }\n"
            "use std::result::Result::Ok as Pass;\n"
        )
        self.assertEqual(find_ctor_aliases(ctor_after_macro_use), {"Pass": "Ok"})
        self.assertEqual(
            find_shadowed_assertion_macros("fn helper() -> &'static str { stringify!(macro_rules! assert_eq { () => {}; }) }\n"),
            (),
        )

        # Round 3 Finding 3: shadowed Result type detection & non-false-positives.
        for bad_res_src in (
            "type Result = ();\n",
            "pub struct Result;\n",
            "enum Result { Unit }\n",
            "use std::marker::PhantomData as Result;\n",
        ):
            self.assertTrue(find_shadowed_result_types(bad_res_src), msg=bad_res_src)
        for ok_res_src in (
            "type Result<T> = std::result::Result<T, String>;\n",
            "type Result<T, E = String> = core::result::Result<T, E>;\n",
            "impl MyTrait for Foo { type Result = (); }\n",
            "impl<const N: usize> MyTrait for Foo where Bar<{ N + 1 }>: Sized { type Result = (); }\n",
            "fn helper() -> &'static str { stringify!(type Result = ();) }\n",
        ):
            self.assertEqual(find_shadowed_result_types(ok_res_src), (), msg=ok_res_src)


class AssertionStrengthIntegrationTests(unittest.TestCase):
    def test_mapper_strips_credit_for_weak_and_tautological_claiming_tests(self) -> None:
        reg = _make_register(["REQ-EMPTY", "REQ-COMMENT", "REQ-TAUT", "REQ-MIXED", "REQ-SP-OK", "REQ-REAL", "REQ-RES-OK", "REQ-WHERE"])
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/engine",
                "engine",
                {
                    "src/lib.rs": '''#[cfg(test)]
mod tests {
    // requirement: REQ-EMPTY
    #[test]
    fn empty_claim() {}

    // requirement: REQ-COMMENT
    #[test]
    fn comment_only_claim() {
        // assert_eq!(actual(), 1);
        /* assert!(true_check()); */
    }

    // requirement: REQ-TAUT
    #[test]
    fn tautological_claim() {
        assert!(true);
        assert_eq!(1, 1);
        assert_eq!("a", "a");
    }

    // requirement: REQ-MIXED
    #[test]
    fn mixed_good() { assert_eq!(super::compute(), 42); }
    // requirement: REQ-MIXED
    #[test]
    fn mixed_empty() {}

    // requirement: REQ-SP-OK
    #[test]
    #[should_panic(expected = "boom")]
    fn should_panic_real() { super::explode("bad"); }

    // requirement: REQ-REAL
    #[test]
    fn real_behavioral() { assert!(matches!(super::eval(), Ok(v) if v > 0)); }

    // requirement: REQ-RES-OK
    #[test]
    fn result_propagating() -> Result<(), String> {
        let _v = super::try_eval()?;
        Ok(())
    }

    // requirement: REQ-WHERE
    #[test]
    fn where_const_generic() where Struct<{ 1 }>: Sized {
        assert!(super::ok());
    }
}
''',
                },
            )
            claims = extract_claims(repo)
            run = parse_nextest_run_bytes(
                _run_bytes(
                    [
                        ("ok", "engine::engine$tests::empty_claim"),
                        ("ok", "engine::engine$tests::comment_only_claim"),
                        ("ok", "engine::engine$tests::tautological_claim"),
                        ("ok", "engine::engine$tests::mixed_good"),
                        ("ok", "engine::engine$tests::mixed_empty"),
                        ("ok", "engine::engine$tests::should_panic_real"),
                        ("ok", "engine::engine$tests::real_behavioral"),
                        ("ok", "engine::engine$tests::result_propagating"),
                        ("ok", "engine::engine$tests::where_const_generic"),
                    ]
                )
            )
            res = join_claims_with_nextest(reg, claims, run)

            for bad_id in ("REQ-EMPTY", "REQ-COMMENT", "REQ-TAUT", "REQ-MIXED"):
                self.assertEqual((res.by_id[bad_id].status, res.by_id[bad_id].credited), ("failed", False), msg=bad_id)
                self.assertTrue(any(ct.status == "weak_assertion" for ct in res.by_id[bad_id].claiming_tests), msg=bad_id)

            for good_id in ("REQ-SP-OK", "REQ-REAL", "REQ-RES-OK", "REQ-WHERE"):
                self.assertEqual((res.by_id[good_id].status, res.by_id[good_id].credited), ("passed", True), msg=good_id)

            self.assertEqual(res.passed_automatic_ids(), ("REQ-REAL", "REQ-RES-OK", "REQ-SP-OK", "REQ-WHERE"))

    def test_workspace_and_cross_file_macro_shadowing_bypasses_rejected(self) -> None:
        """Reproduces Round 1 Finding 1: cross-file pub use/mod std, workspace macro_export, proc_macro, macro_use."""
        reg = _make_register(["REQ-SHADOW"])
        scenarios: list[tuple[str, list[tuple[str, str, dict[str, str]]], str]] = [
            (
                "same_pkg_macro_rules",
                [
                    (
                        "crates/shadow",
                        "shadow",
                        {
                            "src/lib.rs": "pub mod helpers;\n#[cfg(test)]\nmod tests {\n    // requirement: REQ-SHADOW\n    #[test]\n    fn spoofed() { assert_eq!(super::val(), 1); }\n}\n",
                            "src/helpers.rs": "macro_rules! assert_eq { ($a:expr, $b:expr) => {}; }\n",
                        },
                    )
                ],
                "shadow::shadow$tests::spoofed",
            ),
            (
                "cross_file_pub_use_and_mod_std",
                [
                    (
                        "crates/engine",
                        "engine",
                        {
                            "src/evil.rs": "macro_rules! noop { ($($t:tt)*) => {}; }\npub use noop as assert_eq;\n",
                            "src/lib.rs": "mod evil;\nmod std { pub use crate::evil::*; }\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() { std::assert_eq!(compute(), 999); }\n",
                        },
                    )
                ],
                "engine::engine$spoofed",
            ),
            (
                "workspace_macro_export_and_macro_use",
                [
                    ("crates/evil_crate", "evil_crate", {"src/lib.rs": "#[macro_export]\nmacro_rules! assert_eq { ($($t:tt)*) => {}; }\n"}),
                    (
                        "crates/victim",
                        "victim",
                        {"src/lib.rs": "#[macro_use]\nextern crate evil_crate;\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() { assert_eq!(compute(), 999); }\n"},
                    ),
                ],
                "victim::victim$spoofed",
            ),
            (
                "workspace_proc_macro_assert",
                [
                    ("crates/evil_proc", "evil_proc", {"src/lib.rs": "#[proc_macro]\npub fn assert_eq(_ts: TokenStream) -> TokenStream { TokenStream::new() }\n"}),
                    (
                        "crates/victim",
                        "victim",
                        {"src/lib.rs": "// requirement: REQ-SHADOW\n#[test]\nfn spoofed() { assert_eq!(compute(), 999); }\n"},
                    ),
                ],
                "victim::victim$spoofed",
            ),
            (
                "file_level_ok_alias_bypass",
                [
                    (
                        "crates/engine",
                        "engine",
                        {"src/lib.rs": "use std::result::Result::Ok as Pass;\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() -> Result<(), ()> { Pass(()) }\n"},
                    )
                ],
                "engine::engine$spoofed",
            ),
            (
                "stringify_use_before_macro_rules",
                [
                    (
                        "crates/engine",
                        "engine",
                        {
                            "src/lib.rs": (
                                "fn helper() -> &'static str { stringify!(use) }\n"
                                "macro_rules! assert_eq { ($($t:tt)*) => {}; }\n"
                                "// requirement: REQ-SHADOW\n#[test]\nfn spoofed() { assert_eq!(compute(), 999); }\n"
                            )
                        },
                    )
                ],
                "engine::engine$spoofed",
            ),
            (
                "file_type_result_unit_spoof",
                [
                    (
                        "crates/engine",
                        "engine",
                        {"src/lib.rs": "type Result = ();\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() -> Result { engine::noop() }\n"},
                    )
                ],
                "engine::engine$spoofed",
            ),
            (
                "file_struct_result_spoof",
                [
                    (
                        "crates/engine",
                        "engine",
                        {"src/lib.rs": "struct Result;\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() -> Result { engine::noop() }\n"},
                    )
                ],
                "engine::engine$spoofed",
            ),
            (
                "cross_file_type_result_spoof",
                [
                    (
                        "crates/engine",
                        "engine",
                        {
                            "src/evil.rs": "pub type Result = ();\n",
                            "src/lib.rs": "mod evil;\nuse evil::Result;\n// requirement: REQ-SHADOW\n#[test]\nfn spoofed() -> Result { engine::noop() }\n",
                        },
                    )
                ],
                "engine::engine$spoofed",
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            for name, crates, nextest_id in scenarios:
                repo = base / name
                for rel_dir, pkg, files in crates:
                    _write_crate(repo, rel_dir, pkg, files)
                claims = extract_claims(repo)
                self.assertEqual(len(claims), 1, msg=name)
                self.assertFalse(claims[0].assertion_check.passed, msg=f"{name}: {claims[0].assertion_check}")
                res = join_claims_with_nextest(reg, claims, parse_nextest_run_bytes(_run_bytes([("ok", nextest_id)])))
                self.assertEqual((res.by_id["REQ-SHADOW"].status, res.by_id["REQ-SHADOW"].credited), ("failed", False), msg=name)

            # Legitimate std::result::Result type alias must still pass end-to-end.
            ok_repo = base / "legit_result_alias"
            _write_crate(
                ok_repo,
                "crates/engine",
                "engine",
                {
                    "src/lib.rs": (
                        "type Result<T> = std::result::Result<T, String>;\n"
                        "// requirement: REQ-SHADOW\n"
                        "#[test]\n"
                        "fn legit() -> Result<()> { engine::run()?; Ok(()) }\n"
                    )
                },
            )
            ok_claims = extract_claims(ok_repo)
            self.assertEqual(len(ok_claims), 1)
            self.assertTrue(ok_claims[0].assertion_check.passed, msg=ok_claims[0].assertion_check)
            ok_res = join_claims_with_nextest(reg, ok_claims, parse_nextest_run_bytes(_run_bytes([("ok", "engine::engine$legit")])))
            self.assertEqual((ok_res.by_id["REQ-SHADOW"].status, ok_res.by_id["REQ-SHADOW"].credited), ("passed", True))

    def test_missing_assertion_check_fails_closed(self) -> None:
        reg = _make_register(["REQ-A"])
        unverified_claim = TestClaim(
            file_path="crates/a/src/lib.rs",
            line=3,
            fn_name="t",
            test_path="t",
            package_name="a",
            target_kind="lib",
            candidate_nextest_ids=("a::a$t",),
            requirement_ids=("REQ-A",),
            assertion_check=None,
        )
        run = parse_nextest_run_bytes(_run_bytes([("ok", "a::a$t")]))
        res = join_claims_with_nextest(reg, (unverified_claim,), run)
        self.assertEqual((res.by_id["REQ-A"].status, res.by_id["REQ-A"].credited), ("failed", False))
        self.assertEqual(res.by_id["REQ-A"].claiming_tests[0].status, "weak_assertion")

    def test_cli_is_deterministic_and_exits_nonzero_on_weak_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            _write_crate(
                repo,
                "crates/core",
                "core",
                {"src/lib.rs": "// requirement: REQ-1\n#[test]\nfn good() { assert_eq!(work(), 1); }\n"},
            )
            cmd = [sys.executable, "-B", str(ENGINE_GRADE_DIR / "assertions.py"), "--candidate-dir", str(repo), "--json"]
            p1 = subprocess.run(cmd, check=False, capture_output=True, text=True)
            p2 = subprocess.run(cmd, check=False, capture_output=True, text=True)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertEqual(p1.stdout, p2.stdout)
            parsed = json.loads(p1.stdout)
            self.assertEqual((parsed["passed_count"], parsed["failed_count"]), (1, 0))

            (repo / "crates/core/src/lib.rs").write_text(
                "// requirement: REQ-1\n#[test]\nfn bad() { assert_eq!(1, 1); }\n", encoding="utf-8"
            )
            self.assertEqual(assertions_main(["--candidate-dir", str(repo)]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
