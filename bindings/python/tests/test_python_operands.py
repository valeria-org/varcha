"""CPython operand specs, compiler windows, stack I/O, and CpythonInst tests."""
import unittest

import varcha as v


class PythonOperandTests(unittest.TestCase):
    def test_specs_select_canonical_and_inst(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312")
        spec = v.python_operand_spec(p, 0x97)
        self.assertEqual(spec.kind, v.PythonOperandKind.IMMEDIATE)
        win = v.python_compiler_window(p, 0x97, 0)
        self.assertEqual((win.inputs, win.outputs), (0, 0))
        st = v.python_stack_io(p, 0x97, 0, -1)
        self.assertEqual((st.pop, st.push), (0, 0))
        sel = v.python_select(p, "RESUME", v.Operand.imm(0))
        canon = v.python_canonical(sel)
        self.assertEqual(canon.encode(0), bytes([0x97, 0x00]))
        rows = v.Decoder(p, bytes([0x97, 0x00, 0x79, 0x00]), 0).decode_cpython(4)
        self.assertEqual(len(rows), 2)
        self.assertEqual(v.CpythonInst.from_bits(rows[0].to_bits()), rows[0])
        self.assertEqual(rows[0].cache_bytes(), b"")
        self.assertEqual(rows[0].reconstruct_bytes(), bytes([0x97, 0x00]))
        self.assertEqual(rows[0].arg(), 0)
        self.assertIsNone(rows[0].target())
        self.assertEqual(v.CpythonInst.pack(rows[0].expand(p, bytes([0x97, 0x00]))), rows[0])


if __name__ == "__main__":
    unittest.main()
