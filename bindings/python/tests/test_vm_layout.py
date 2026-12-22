"""WebAssembly function body layout and reconstructed operator tests."""
import unittest

import varcha as v


class WasmLayoutTests(unittest.TestCase):
    def test_from_encoding_and_br_table(self):
        core = v.Profile.named(v.Target.WASM, "core")
        i = v.wasm_from_encoding(core, bytes([0x41, 0x2A]))
        self.assertEqual(i.format(), "i32.const 42")
        self.assertEqual(i.encode(0), bytes([0x41, 0x2A]))
        br = v.wasm_br_table(core, (2, 1, 0), 3)
        self.assertEqual(v.wasm_depths(br), (2, 1, 0, 3))
        edited = v.wasm_with_depths(br, (4, 5))
        self.assertEqual(v.wasm_depths(edited), (4, 5))
        labeled = v.wasm_with_labels(edited, (10, 20, 30, 40, 50, 60), (20, 10))
        self.assertEqual(len(v.wasm_depths(labeled)), 2)

    def test_remap_and_assembler(self):
        core = v.Profile.named(v.Target.WASM, "core")
        get = v.wasm_select(core, "local.get", v.Operand.index(2))
        remapped = v.wasm_remap(get, (v.WasmIndexEdit(v.WasmSpace.LOCAL, 2, 7),))
        self.assertEqual(remapped.operands[0].value, 7)
        asm = v.WasmAssembler(core)
        asm.instruction("local.get", v.Operand.index(0))
        asm.instruction("end")
        image = asm.assemble(0)
        self.assertEqual(image.data, bytes([0x20, 0x00, 0x0B]))


if __name__ == "__main__":
    unittest.main()
