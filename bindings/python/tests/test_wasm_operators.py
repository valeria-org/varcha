"""WebAssembly Core 3.0 operator catalog and 32-byte WasmInst tests."""
import unittest

import varcha as v


class WasmOperatorTests(unittest.TestCase):
    def test_operator_catalog_and_records(self):
        core = v.Profile.named(v.Target.WASM, "core")
        ops = v.wasm_operators(core)
        self.assertGreater(len(ops), 400)
        names = {op.name for op in ops}
        self.assertIn("i32.const", names)
        self.assertIn("br_table", names)
        dec = v.Decoder(core, bytes([0x41, 0x2A, 0x0B]), 0)
        rows = dec.decode_wasm(4)
        self.assertEqual(len(rows), 2)
        bits = rows[0].to_bits()
        self.assertEqual(v.WasmInst.from_bits(bits), rows[0])
        self.assertEqual(rows[0].mnemonic, "i32.const")
        self.assertEqual(rows[0].format(), "i32.const 42")
        self.assertEqual(rows[0].encode(0), bytes([0x41, 0x2A]))
        self.assertEqual(len(rows[0].operands), 1)
        self.assertEqual(v.WasmInst.pack(rows[0].expand(core, bytes([0x41, 0x2A]))), rows[0])


if __name__ == "__main__":
    unittest.main()
