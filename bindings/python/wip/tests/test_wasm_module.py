import ctypes as C
import unittest
from dataclasses import FrozenInstanceError

from varcha import (
    Profile, Status, Target, VarchaError, WasmBody, WasmDiagnostic, WasmModule, WasmSection,
    WasmValidationError,
)

HEADER = b"\0asm\x01\0\0\0"
# () -> (), two functions. The second declares one local i32.
SAMPLE = HEADER + bytes.fromhex("010401600000 0303020000 0a0902 02000b 0401017f0b 00030178ff")
MVP = Profile(Target.WASM, 1)


class WasmModules(unittest.TestCase):
    def test_snapshot_sections_and_bodies(self):
        source = bytearray(SAMPLE)
        module = WasmModule.parse(memoryview(source))
        source[:] = bytes(len(source))
        self.assertEqual(module.data, SAMPLE)
        self.assertEqual(module.profile, MVP)
        self.assertEqual([s.id for s in module.sections], [1, 3, 10, 0])
        self.assertTrue(all(isinstance(s, WasmSection) for s in module.sections))
        self.assertEqual(b"".join(s.data for s in module.sections), SAMPLE[8:])
        self.assertEqual(module.sections[-1].payload, b"\x01x\xff")
        self.assertEqual(module.sections[2].payload, b"\x02" + b"".join(b.data for b in module.bodies))
        self.assertEqual(len(module.bodies), 2)
        self.assertIsNone(module.validate())
        self.assertIsNone(module.check_body(1))
        second = module.bodies[1]
        del module
        self.assertIsInstance(second, WasmBody)
        self.assertEqual((second.index, second.offset, second.length), (1, 25, 5))
        self.assertEqual((second.locals_offset, second.locals), (26, b"\x01\x01\x7f"))
        self.assertEqual((second.expression_offset, second.expression), (29, b"\x0b"))
        self.assertEqual([i.mnemonic for i in second.instructions()], ["end"])
        with self.assertRaises(FrozenInstanceError):
            second.index = 3

    def test_checked_edit_keeps_other_bodies_and_custom_data(self):
        before = WasmModule.parse(SAMPLE)
        code = bytearray(b"\x01" * 127 + b"\x20\x00\x1a\x0b")
        after = before.replace_checked(1, code)
        self.assertEqual(len(after.data), len(SAMPLE) + len(code) - 1 + 2)
        self.assertEqual(after.bodies[0].data, before.bodies[0].data)
        self.assertEqual(after.bodies[0].offset, before.bodies[0].offset + 1)
        self.assertEqual(after.bodies[1].locals, before.bodies[1].locals)
        self.assertEqual(after.bodies[1].expression, code)
        self.assertEqual(after.sections[-1].data, before.sections[-1].data)
        code[-1] = 0
        self.assertEqual(after.bodies[1].expression[-1], 11)
        after.validate()
        instructions = list(after.bodies[1].instructions())
        self.assertEqual([(i.ip, i.mnemonic) for i in instructions[-3:]],
                         [(127, "local.get"), (129, "drop"), (130, "end")])
        self.assertEqual(after.replace_checked(1, b"\x0b").data, SAMPLE)
        self.assertEqual(before.data, SAMPLE)

    def test_replacement_and_original_diagnostics(self):
        m = WasmModule.parse(SAMPLE)
        bad = b"\x41\x00\x0b"
        with self.assertRaises(WasmValidationError) as err:
            m.replace_checked(0, bad)
        self.assertEqual(err.exception.status, Status.OPERAND)
        self.assertEqual(err.exception.diagnostic, WasmDiagnostic(2, 10, 0, True))
        self.assertIn("replacement byte 2", str(err.exception))
        broken = m.replace_expression(0, bad)
        broken.check_body(0)
        where = WasmDiagnostic(broken.bodies[0].expression_offset + 2, 10, 0, False)
        for validate in (broken.validate, lambda: broken.replace_checked(1, b"\x0b")):
            with self.assertRaises(WasmValidationError) as err:
                validate()
            self.assertEqual(err.exception.diagnostic, where)
            self.assertEqual(err.exception.offset, where.offset)
        self.assertEqual(broken.replace_checked(0, b"\x0b").data, SAMPLE)
        with self.assertRaises(WasmValidationError) as err:
            m.replace_checked(1, b"\x0c\x01\x0b")
        self.assertEqual(err.exception.status, Status.RANGE)
        self.assertEqual(err.exception.diagnostic, WasmDiagnostic(0, 10, 1, True))
        with self.assertRaises(WasmValidationError) as err:
            m.replace_checked(1, b"")
        self.assertEqual(err.exception.status, Status.TRUNCATED)
        self.assertTrue(err.exception.diagnostic.replacement)
        with self.assertRaises(VarchaError):
            m.replace_expression(1, b"\x0c\x01\x0b")
        with self.assertRaises(WasmValidationError) as err:
            WasmModule.parse(HEADER + b"\x08\x01\x00").validate()
        self.assertEqual(err.exception.diagnostic, WasmDiagnostic(10, 8, None, False))

    def test_profiles_and_boundaries(self):
        empty = WasmModule.parse(HEADER)
        self.assertEqual((empty.sections, empty.bodies), ((), ()))
        empty.validate()
        with self.assertRaises(VarchaError) as err:
            empty.check_body(0)
        self.assertEqual(err.exception.status, Status.RANGE)
        for n in (-1, 1 << 32):
            with self.assertRaises(OverflowError):
                empty.replace_checked(n, b"\x0b")
        with self.assertRaises(VarchaError):
            WasmModule.parse(HEADER[:-1])
        with self.assertRaises(TypeError):
            WasmModule.parse(HEADER, Target.WASM)
        with self.assertRaises(VarchaError) as err:
            WasmModule.parse(HEADER, Profile.default(Target.EVM))
        self.assertEqual(err.exception.status, Status.PROFILE)
        newer = WasmModule.parse(SAMPLE, Profile.named(Target.WASM, "core"))
        simd = newer.replace_expression(0, b"\xfd\x0c" + bytes(16) + b"\x1a\x0b")
        simd.check_body(0)
        self.assertEqual(next(simd.bodies[0].instructions()).mnemonic, "v128.const")
        simd.validate()
        self.assertEqual(simd.replace_checked(0, b"\x0b"), newer)
        with self.assertRaises(WasmValidationError) as err:
            simd.replace_checked(0, b"\xfd\x0c" + bytes(16) + b"\x0b")
        self.assertEqual(err.exception.status, Status.OPERAND)
        self.assertTrue(err.exception.diagnostic.replacement)

    def test_simd_type_and_feature_checks(self):
        fixed = WasmModule.parse(SAMPLE, Profile.named(Target.WASM, "core"))
        const = b"\xfd\x0c" + bytes(range(16))
        # i8x16.add takes two v128 operands. Structural framing permits an i32.
        bad = const + b"\x41\x00\xfd\x6e\x1a\x0b"
        untyped = fixed.replace_expression(0, bad)
        untyped.check_body(0)
        with self.assertRaises(WasmValidationError) as err:
            untyped.validate()
        self.assertEqual(err.exception.status, Status.OPERAND)
        self.assertFalse(err.exception.diagnostic.replacement)
        good = const * 2 + b"\xfd\x6e\x1a\x0b"
        fixed.replace_checked(0, good).validate()
        # i8x16.relaxed_swizzle is enabled only with the relaxed SIMD option.
        expr = const * 2 + b"\xfd\x80\x02\x1a\x0b"
        with self.assertRaises(VarchaError):
            fixed.replace_checked(0, expr)
        relaxed = WasmModule.parse(SAMPLE, Profile.named(Target.WASM, "relaxed-simd"))
        relaxed.replace_checked(0, expr).validate()

    def test_deep_function_retries_scratch(self):
        nested = b"\x02\x40" * 5000 + b"\x0b" * 5001
        updated = WasmModule.parse(SAMPLE).replace_checked(0, nested)
        updated.validate()
        updated.check_body(0)
        self.assertEqual(updated.bodies[0].expression, nested)

    def test_raw_queries_and_disjoint_output_guards(self):
        from varcha import _abi as abi, _vmabi as vm, _wasm as raw
        lib = abi.lib()
        p = MVP._raw()
        buffers = abi.Buffers()
        source = vm.span(SAMPLE, buffers)
        view = raw._Module()
        read = lib.va_wasm_read
        self.assertEqual(read(p, source, view, None, 0, None, 0), Status.ARGUMENT)
        view.size = C.sizeof(view)
        self.assertEqual(read(p, source, view, None, 1, None, 0), Status.ARGUMENT)
        sections = (raw._Section * 4)()
        bodies = (raw._Body * 2)()
        sections[0].offset = bodies[0].offset = 123
        self.assertEqual(read(p, source, view, sections, 4, bodies, 1), Status.CAPACITY)
        self.assertEqual((view.sections, view.bodies), (4, 2))
        self.assertEqual((sections[0].offset, bodies[0].offset), (123, 123))
        self.assertEqual(lib.va_wasm_validate(p, source, None), Status.OK)
        needed = abi.Size()
        diagnostic = raw._Diagnostic(valid=1)
        output = (abi.U8 * len(SAMPLE))(*([0xa5] * len(SAMPLE)))
        expr = vm.span(b"\x01\x0b", buffers)
        args = (p, source, 0, expr)
        target = (output, len(output), needed, diagnostic)
        self.assertEqual(lib.va_wasm_replace(*args, 3, *target), Status.ARGUMENT)
        core = Profile.named(Target.WASM, "core")._raw()
        self.assertEqual(lib.va_wasm_replace(core, source, 0, expr, 1, *target), Status.PROFILE)
        self.assertEqual(lib.va_wasm_replace(core, source, 0, expr, 2, *target), Status.CAPACITY)
        self.assertEqual(lib.va_wasm_replace(*args, 2, *target), Status.CAPACITY)
        self.assertEqual(lib.va_wasm_replace(*args, 1, *target), Status.CAPACITY)
        self.assertEqual(needed.value, len(SAMPLE) + 1)
        self.assertFalse(diagnostic.valid)
        self.assertEqual(bytes(output), b"\xa5" * len(SAMPLE))


if __name__ == "__main__":
    unittest.main()
