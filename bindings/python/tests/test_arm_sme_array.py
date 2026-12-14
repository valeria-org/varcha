"""ZA arithmetic discovery using typed arrangements and canonical operands."""
from collections import Counter
import ctypes as C
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi as abi, ArmSmeArrayShape as Shape


class SmeArray(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.default(v.Target.ARM)
        cls.stream = v.Profile.named(v.Target.ARM, "a64-sme2")
        cls.opts = v.profile_options(v.Target.ARM)
        cls.ext = v.profile_extensions(v.Target.ARM)

    def rejected(self, expected, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, expected)

    def test_all_selectors_profiles_and_checked_operands(self):
        forms = v.arm_sme_array_forms()
        self.assertEqual(len(forms), 328)
        self.assertEqual(len({f.name for f in forms.values()}), 39)
        self.assertEqual(Counter(f.shape for f in forms.values()),
                         {Shape.UNARY: 24, Shape.VECTOR: 107, Shape.GROUP: 84, Shape.INDEXED: 113})
        for code, f in forms.items():
            with self.subTest(code=f"{code:08x}"):
                self.assertEqual(f, v.arm_sme_array_from_code(code))
                self.assertEqual(f, v.arm_sme_array_select(
                    f.name.upper(), f.za_bits, f.source_bits, f.vgx, f.shape))
                raw = code.to_bytes(4, "little")
                off = v.decode(self.base, raw)
                self.assertFalse(off.available)
                self.assertEqual(off.replay(), raw)
                self.assertEqual(off.arm_sme_array_form(), f)
                self.rejected(v.Status.PROFILE, off.encode)
                info = off.arm_sme_info()
                self.assertEqual((info.za_bits, info.za_slices, info.vgx), (f.za_bits, f.slices, f.vgx))
                self.assertEqual(info.element_bits[2], f.source_bits)
                self.assertEqual(info.registers[2:4], (f.left_count, f.right_count))
                self.assertEqual((info.za_read, info.za_written), (0xffff, 0xffff))
                self.assertEqual(info.state_required, v.ArmSmeState.SM | v.ArmSmeState.ZA)
                p = replace(self.base, options=info.options, extensions=info.extensions)
                args = [v.arm_w(8), v.Operand.imm(0), v.arm_z(0)]
                if f.shape != Shape.UNARY:
                    args.append(v.arm_z(0))
                if f.shape == Shape.INDEXED:
                    args.append(v.Operand.imm(0))
                self.assertEqual(off.operands, tuple(args))
                self.rejected(v.Status.PROFILE, f.make, self.base, *args)
                built = f.make(p, *args, ip=4096)
                self.assertFalse(built.bytes)
                self.assertEqual(built.arm_sme_array_form(), f)
                self.assertEqual(built.encode(), raw)
                self.assertEqual(built.arm_sme_info(), info)
                if f.lanes:
                    self.assertIn(f.lanes, (2, 4, 8, 16))
                    top = f.make(p, *args[:-1], v.Operand.imm(f.lanes - 1))
                    self.assertEqual(v.decode(p, top.encode()).operands, top.operands)
                    self.rejected(v.Status.RANGE, f.make, p, *args[:-1], v.Operand.imm(f.lanes))
                else:
                    self.assertNotEqual(f.shape, Shape.INDEXED)
                if f.left_aligned:
                    self.rejected(v.Status.OPERAND, f.make, p, *args[:2], v.arm_z(1), *args[3:])
                if f.right_count > 1:
                    self.rejected(v.Status.OPERAND, f.make, p, *args[:3], v.arm_z(1))

    def test_llvm_examples(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
        for name, za, source, vgx, shape, w, offset, zn, zm, lane, word in (
            ("add", 32, 32, 2, Shape.UNARY, 11, 4, 12, None, None, "947da0c1"),
            ("smlall", 32, 8, 4, Shape.VECTOR, 8, 0, 1, 2, None, "200032c1"),
            ("fmlal", 16, 8, 4, Shape.VECTOR, 11, 6, 31, 15, None, "e76b3fc1"),
            ("fmla", 32, 32, 2, Shape.GROUP, 9, 5, 10, 10, None, "4539aac1"),
            ("fdot", 16, 8, 4, Shape.GROUP, 10, 7, 20, 28, None, "a752bdc1"),
            ("smlall", 32, 8, 0, Shape.INDEXED, 10, 12, 23, 15, 15, "e3de0fc1"),
            ("fvdott", 32, 8, 4, Shape.INDEXED, 10, 7, 22, 15, 2, "d74edfc1"),
            ("sdot", 64, 16, 4, Shape.INDEXED, 10, 7, 20, 15, 1, "8fc6dfc1"),
        ):
            f = v.arm_sme_array_select(name, za, source, vgx, shape)
            args = [v.arm_w(w), v.Operand.imm(offset), v.arm_z(zn)]
            if zm is not None:
                args.append(v.arm_z(zm))
            if lane is not None:
                args.append(v.Operand.imm(lane))
            info = v.decode(self.base, bytes.fromhex(word)).arm_sme_info()
            p = replace(self.base, options=info.options, extensions=info.extensions)
            i = f.make(p, *args)
            self.assertEqual(i.encode().hex(), word)
            self.assertEqual(i, v.arm_sme_make(p, f.code, *args))
            if name == "fmlal":
                self.assertEqual(info.vector_read, 0x80008007)
            if name == "fvdott":
                self.assertEqual((f.left_count, f.vgx, f.lanes), (2, 4, 4))

    def test_feature_alternative_and_bad_edits(self):
        f = v.arm_sme_array_select("FADD", 16, 16, 2, Shape.UNARY)
        args = v.arm_w(8), v.Operand.imm(0), v.arm_z(0)
        self.rejected(v.Status.PROFILE, f.make, self.stream, *args)
        primary = replace(self.stream, options=self.stream.options | self.opts["sme-f16f16"])
        alt = replace(self.stream, extensions=self.ext["sme-f8f16"])
        for p in (primary, alt):
            self.assertEqual(f.make(p, *args).encode().hex(), "001ca4c1")
        item = v.decode(alt, bytes.fromhex("001ca4c1"))
        self.rejected(v.Status.OPERAND, item.with_operand(2, v.arm_z(1)).arm_sme_array_form)
        self.rejected(v.Status.OPERAND, replace(f, vgx=4).make, alt, *args)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sme_array_from_code, f.code | 1)
        self.rejected(v.Status.OPERAND, f.make, alt, v.arm_w(12), *args[1:])
        self.assertIsNone(v.decode(alt, bytes.fromhex("1f2003d5")).arm_sme_array_form())
        self.assertIsNone(v.decode(alt, bytes.fromhex("200402a1")).arm_sme_array_form())
        self.assertIsNone(v.decode(alt, bytes.fromhex("ebe026c1")).arm_sme_array_form())

    def test_native_boundaries(self):
        for name, za, source, vgx, shape in (
            ("smlall", 32, 8, 1, Shape.INDEXED), ("smlall", 32, 8, 2, Shape.UNARY),
            ("fvdott", 32, 8, 2, Shape.INDEXED), ("fvdott", 32, 16, 4, Shape.INDEXED),
            ("fadd\0", 16, 16, 2, Shape.UNARY),
        ):
            self.rejected(v.Status.UNSUPPORTED, v.arm_sme_array_select, name, za, source, vgx, shape)
        self.rejected(v.Status.OPERAND, v.arm_sme_array_select, "fadd", 16, 16, 2, 4)
        for args in ((65552, 16, 2, 0), (16, 65552, 2, 0), (16, 16, 258, 0), (16, 16, 2, 256)):
            with self.assertRaises(OverflowError):
                v.arm_sme_array_select("fadd", *args)
        dll = abi.lib()
        self.assertEqual(C.sizeof(abi.ArmSmeArrayForm), 32)
        form = abi.ArmSmeArrayForm(code=123)
        view = abi.Instruction(size=C.sizeof(abi.Instruction) - 1)
        self.assertEqual(dll.va_arm_sme_array_at(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_array_from_code(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_array_select(abi.Name(), 16, 16, 2, 0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_array_query(view, form), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_array_at(328, form), v.Status.END)
        self.assertEqual(form.code, 123)


if __name__ == "__main__":
    unittest.main()
