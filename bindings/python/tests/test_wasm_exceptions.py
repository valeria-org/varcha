"""WebAssembly exception handling and GC helper tests."""
import unittest

import varcha as v


class WasmExceptionTests(unittest.TestCase):
    def test_throw_throw_ref_and_try_table(self):
        p = v.Profile.named(v.Target.WASM, "wasm-exceptions")
        thr = v.wasm_exception(p, 8, v.Operand.index(0))
        self.assertEqual(thr, bytes([0x08, 0x00]))
        tref = v.wasm_exception(p, 10)
        self.assertEqual(tref, bytes([0x0A]))
        tt = v.wasm_exception(p, 31, v.Operand.signed(-64), (
            v.WasmCatch(v.WasmCatchKind.CATCH, 0, 1),
            v.WasmCatch(v.WasmCatchKind.CATCH_ALL_REF, 0, 2),
        ))
        i = v.wasm_from_encoding(p, tt)
        clauses = v.wasm_catches(i)
        self.assertEqual(len(clauses), 2)
        self.assertEqual(clauses[0], v.WasmCatch(v.WasmCatchKind.CATCH, 0, 1))
        self.assertEqual(clauses[1], v.WasmCatch(v.WasmCatchKind.CATCH_ALL_REF, 0, 2))

    def test_gc_descriptors_and_ref_eq(self):
        gp = v.Profile.named(v.Target.WASM, "wasm-gc")
        op = v.wasm_gc(0)
        self.assertEqual(op.name, "struct.new")
        made = v.wasm_gc_make(gp, 0, v.WasmGcImmediate(v.WasmGcShape.TYPE, type_index=3))
        i = v.wasm_from_encoding(gp, made)
        imm = v.wasm_gc_immediate_of(i)
        self.assertEqual(imm.type_index, 3)
        self.assertEqual(v.wasm_ref_eq(gp), bytes([0xD3]))


if __name__ == "__main__":
    unittest.main()
