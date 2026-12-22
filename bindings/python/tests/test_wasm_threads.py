"""WebAssembly threads (0xFE) and SIMD (0xFD) descriptor tests."""
import unittest

import varcha as v


class WasmThreadsTests(unittest.TestCase):
    def test_atomic_and_simd_tables(self):
        at = v.wasm_atomic(0x00)
        self.assertEqual(at.name, "memory.atomic.notify")
        self.assertEqual(at.kind, v.WasmAtomicKind.NOTIFY)
        fence = v.wasm_atomic(0x03)
        self.assertEqual(fence.kind, v.WasmAtomicKind.FENCE)
        self.assertEqual(fence.align, 255)
        simd = v.wasm_simd(0x00)
        self.assertEqual(simd.name, "v128.load")
        self.assertEqual(simd.shape, v.WasmSimdShape.MEMORY)

    def test_module_validation_and_replace(self):
        p = v.Profile.named(v.Target.WASM, "core")
        mod = bytes([
            0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x02, 0x01, 0x00,
            0x0A, 0x04, 0x01, 0x02, 0x00, 0x0B,
        ])
        parsed = v.wasm_read(p, mod)
        self.assertEqual(len(parsed.sections), 3)
        self.assertEqual(len(parsed.bodies), 1)
        v.wasm_check_body(p, mod, 0)
        self.assertIsNone(v.wasm_validate(p, mod))
        rebuilt = v.wasm_replace(p, mod, 0, bytes([0x01, 0x0B]), v.WasmCheck.TYPED)
        self.assertIsNone(v.wasm_validate(p, rebuilt))


if __name__ == "__main__":
    unittest.main()
