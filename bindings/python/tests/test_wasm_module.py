"""Wasm module framing, validation diagnostics, and checked replacements."""
import unittest

from varcha import (
    Decoder, Profile, Status, Target, VarchaError, WasmBody, WasmCheck, WasmSection,
    wasm_check_body, wasm_read, wasm_replace, wasm_validate,
)

HEADER = b"\0asm\x01\0\0\0"
SAMPLE = HEADER + bytes.fromhex("010401600000 0303020000 0a0902 02000b 0401017f0b 00030178ff")
MVP = Profile(Target.WASM, 1)


class WasmModules(unittest.TestCase):
    def test_sections_and_bodies(self):
        module = wasm_read(MVP, SAMPLE)
        self.assertEqual([s.id for s in module.sections], [1, 3, 10, 0])
        self.assertTrue(all(isinstance(s, WasmSection) for s in module.sections))
        self.assertEqual(len(module.bodies), 2)
        self.assertIsNone(wasm_validate(MVP, SAMPLE))
        self.assertIsNone(wasm_check_body(MVP, SAMPLE, 1))
        second = module.bodies[1]
        self.assertIsInstance(second, WasmBody)
        self.assertEqual((second.index, second.offset, second.len), (1, 25, 5))
        self.assertEqual((second.locals_offset, second.locals_len), (26, 3))
        self.assertEqual((second.expression_offset, second.expression_len), (29, 1))
        expr = SAMPLE[second.expression_offset:second.expression_offset + second.expression_len]
        self.assertEqual([i.mnemonic for i in Decoder(MVP, expr)], ["end"])

    def test_checked_edit_and_diagnostics(self):
        code = b"\x01" * 127 + b"\x20\x00\x1a\x0b"
        after = wasm_replace(MVP, SAMPLE, 1, code, WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(MVP, after))
        roundtrip = wasm_replace(MVP, after, 1, b"\x0b", WasmCheck.TYPED)
        self.assertEqual(roundtrip, SAMPLE)

        bad = b"\x41\x00\x0b"
        with self.assertRaises(VarchaError) as err:
            wasm_replace(MVP, SAMPLE, 0, bad, WasmCheck.TYPED)
        self.assertEqual(err.exception.status, Status.OPERAND)
        broken = wasm_replace(MVP, SAMPLE, 0, bad, WasmCheck.STRUCTURE)
        self.assertIsNone(wasm_check_body(MVP, broken, 0))
        d = wasm_validate(MVP, broken)
        self.assertIsNotNone(d)
        self.assertEqual((d.section, d.function, d.replacement), (10, 0, False))

    def test_profiles_and_simd_checks(self):
        empty = wasm_read(MVP, HEADER)
        self.assertEqual((empty.sections, empty.bodies), ((), ()))
        self.assertIsNone(wasm_validate(MVP, HEADER))
        with self.assertRaises(VarchaError) as err:
            wasm_check_body(MVP, HEADER, 0)
        self.assertEqual(err.exception.status, Status.RANGE)
        fixed = Profile.named(Target.WASM, "core")
        const = b"\xfd\x0c" + bytes(range(16))
        good = const * 2 + b"\xfd\x6e\x1a\x0b"
        updated = wasm_replace(fixed, SAMPLE, 0, good, WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(fixed, updated))
        relaxed_expr = const * 2 + b"\xfd\x80\x02\x1a\x0b"
        with self.assertRaises(VarchaError):
            wasm_replace(fixed, SAMPLE, 0, relaxed_expr, WasmCheck.TYPED)
        relaxed = Profile.named(Target.WASM, "relaxed-simd")
        ok = wasm_replace(relaxed, SAMPLE, 0, relaxed_expr, WasmCheck.TYPED)
        self.assertIsNone(wasm_validate(relaxed, ok))


if __name__ == "__main__":
    unittest.main()
