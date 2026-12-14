import unittest

from varcha import (
    Operand, Profile, Status, Target, VarchaError, WasmCatch, WasmCatchKind,
    WasmDiagnostic, WasmModule, WasmReference, WasmValidationError,
    decode, wasm_throw, wasm_throw_ref, wasm_try_table,
)

DATA = bytes.fromhex("0061736d01000000010401600000030201000d030100000a0601040008000b")
K = WasmCatchKind


class WasmExceptions(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.WASM, "wasm-exceptions")

    def test_instruction_snapshot_and_edits(self):
        clauses = (WasmCatch(K.CATCH, 0, 0), WasmCatch(K.CATCH_REF, 128, 129),
                   WasmCatch(K.CATCH_ALL, 127), WasmCatch(K.CATCH_ALL_REF, 7))
        i = wasm_try_table(-64, iter(clauses))
        wire = bytes.fromhex("1f40040000000181018001027f0307")
        self.assertEqual(i.profile, self.p)
        self.assertEqual((i.bytes, i.advance), (b"", len(wire)))
        self.assertEqual(i.encode(), wire)
        self.assertEqual(i.wasm_catches(), clauses)
        self.assertEqual(i.format(), "try_table -64 (catch 0 0) (catch_ref 129 128) "
                         "(catch_all 127) (catch_all_ref 7)")
        self.assertEqual(decode(self.p, wire).wasm_catches(), clauses)
        edited = i.with_operand(1, Operand.raw(b"\x03\x00"))
        self.assertEqual(edited.wasm_catches(), (WasmCatch(K.CATCH_ALL_REF, 0),))
        self.assertEqual(edited.encode(), bytes.fromhex("1f40010300"))
        self.assertEqual(i.wasm_catches(), clauses)
        with self.assertRaises(VarchaError):
            edited.with_operand(1, Operand.raw(b"\x01")).wasm_catches()
        self.assertEqual(wasm_throw(129).encode(), b"\x08\x81\x01")
        self.assertEqual(wasm_throw_ref().encode(), b"\x0a")
        block = bytearray((0x64, WasmReference.EXNREF))
        empty = wasm_try_table(block, ())
        block.clear()
        self.assertEqual(empty.wasm_catches(), ())
        self.assertEqual(empty.encode(), b"\x1f\x64\x69\x00")

    def test_tag_edit_and_diagnostics(self):
        m = WasmModule.parse(DATA, self.p)
        m.validate()
        self.assertEqual(m.tag_types(), (0,))
        expanded = m.replace_tags_checked(0 for _ in range(130))
        self.assertEqual(expanded.tag_types(), (0,) * 130)
        table = wasm_try_table(-64, [WasmCatch(K.CATCH, 0, 129)])
        expr = table.encode() + wasm_throw(129).encode() + b"\x0b\x0b"
        edited = expanded.replace_checked(0, expr)
        edited.validate()
        operators = list(edited.bodies[0].instructions())
        self.assertEqual(operators[0].wasm_catches(), table.wasm_catches())
        self.assertEqual(operators[1].operands, (Operand.index(129),))
        self.assertEqual(m.data, DATA)
        for indices, diag in [
            ([1], WasmDiagnostic(1, 13, None, True)),
            ([], WasmDiagnostic(28, 10, 0, False)),
        ]:
            with self.assertRaises(WasmValidationError) as caught:
                m.replace_tags_checked(indices)
            self.assertEqual(caught.exception.diagnostic, diag)
            self.assertEqual(caught.exception.status, Status.RANGE)
        with self.assertRaises(WasmValidationError) as caught:
            m.replace_checked(0, expr)
        self.assertTrue(caught.exception.diagnostic.replacement)
        self.assertEqual(caught.exception.diagnostic.section, 10)
        self.assertEqual(m.tag_types(), (0,))

    def test_invalid_inputs(self):
        core = Profile.named(Target.WASM, "core")
        for build in (lambda: wasm_throw(0, core), lambda: wasm_throw_ref(core),
                      lambda: wasm_try_table(-64, (), core)):
            with self.assertRaises(VarchaError) as caught:
                build()
            self.assertEqual(caught.exception.status, Status.PROFILE)
        with self.assertRaises(VarchaError):
            WasmModule.parse(DATA, core)
        with self.assertRaises(VarchaError):
            wasm_throw_ref().wasm_catches()
        with self.assertRaises(ValueError):
            WasmCatch(K.CATCH_REF, 0)
        with self.assertRaises(ValueError):
            WasmCatch(K.CATCH_ALL, 0, 0)
        with self.assertRaises(OverflowError):
            WasmCatch(K.CATCH_ALL_REF, -1)
        with self.assertRaises(OverflowError):
            wasm_throw(1 << 32)
        with self.assertRaises(OverflowError):
            WasmModule.parse(DATA, self.p).replace_tags_checked([-1])
        with self.assertRaises(VarchaError):
            wasm_try_table(b"\x64\x68", ())
