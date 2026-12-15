"""ZA tile selection, memory operands and operand templates."""
from collections import Counter
import ctypes as C
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi as abi, ArmSmeTileShape as Shape, ArmSmeOrientation as Axis


class SmeTile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.default(v.Target.ARM)
        cls.stream = v.Profile.named(v.Target.ARM, "a64-sme2")

    def rejected(self, expected, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, expected)

    def test_all_selectors_profiles_and_templates(self):
        forms = v.arm_sme_tile_forms()
        self.assertEqual(len(forms), 110)
        self.assertEqual(len({f.name for f in forms.values()}), 16)
        self.assertEqual(Counter(f.shape for f in forms.values()), {
            Shape.ADD: 4, Shape.LOAD: 11, Shape.STORE: 11, Shape.TO_ZA: 28, Shape.FROM_ZA: 56})
        for code, f in forms.items():
            with self.subTest(code=f"{code:08x}"):
                self.assertEqual(v.arm_sme_tile_from_code(code), f)
                name = "MOVA" if f.name == "mov" else f.name.upper()
                self.assertEqual(v.arm_sme_tile_select(name, f.za_bits, f.orientation, f.count, f.shape), f)
                raw = code.to_bytes(4, "little")
                off = v.decode(self.base, raw)
                self.assertFalse(off.available)
                self.assertEqual(off.replay(), raw)
                self.assertEqual(off.arm_sme_tile_form(), f)
                self.rejected(v.Status.PROFILE, off.encode)
                self.rejected(v.Status.PROFILE, f.make, self.base, *off.operands)
                example = f.example()
                self.assertTrue(example.available)
                self.assertFalse(example.bytes)
                self.assertEqual(example.encode(), raw)
                self.assertEqual(example.arm_sme_tile_form(), f)
                self.assertEqual(example.operands, off.operands)
                info = off.arm_sme_info()
                self.assertEqual((info.za_bits, info.orientation), (f.za_bits, f.orientation))
                p = replace(self.base, options=info.options, extensions=info.extensions)
                self.assertEqual(f.make(p, *example.operands).encode(), raw)
                if f.name == "movaz":
                    self.rejected(v.Status.PROFILE, f.make, self.stream, *example.operands)

    def test_llvm_tiles_and_groups(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
        za, w, z, p, imm = v.arm_sme_tile, v.arm_w, v.arm_z, v.arm_p, v.Operand.imm
        for word, name, bits, axis, count, shape, args in (
            ("a469d0c0", "addha", 64, Axis.NONE, 1, Shape.ADD, (za(4), p(2), p(3), z(13))),
            ("2004c3c0", "mov", 128, Axis.HORIZONTAL, 1, Shape.FROM_ZA, (z(0), p(1), za(1), w(12), imm(0))),
            ("ac69c0c0", "mov", 64, Axis.HORIZONTAL, 1, Shape.TO_ZA, (za(6), w(15), imm(0), p(2), z(13))),
            ("c7c204c0", "MOVA", 8, Axis.VERTICAL, 2, Shape.TO_ZA, (za(0), w(14), imm(14), z(22))),
            ("2006c6c0", "movaz", 64, Axis.HORIZONTAL, 4, Shape.FROM_ZA, (z(0), za(1), w(12), imm(0))),
            ("846904c0", "mov", 64, Axis.NONE, 2, Shape.TO_ZA, (w(11), imm(4), z(12))),
            ("ac6806c0", "mov", 64, Axis.NONE, 2, Shape.FROM_ZA, (z(12), w(11), imm(5))),
            ("ac6a06c0", "movaz", 64, Axis.NONE, 2, Shape.FROM_ZA, (z(12), w(11), imm(5))),
            ("efff9fe0", "ld1w", 32, Axis.VERTICAL, 1, Shape.LOAD, (
                za(3), w(15), imm(3), p(7), v.Operand.mem(v.Memory(base=64, index=63, scale=4, width=32)))),
            ("a13296e0", "ld1w", 32, Axis.HORIZONTAL, 1, Shape.LOAD, (
                za(0), w(13), imm(1), p(4), v.Operand.mem(v.Memory(base=53, index=54, scale=4, width=32)))),
            ("ac6925e0", "st1b", 8, Axis.HORIZONTAL, 1, Shape.STORE, (
                za(0), w(15), imm(12), p(2), v.Operand.mem(v.Memory(base=45, index=37, scale=1, width=8)))),
        ):
            f = v.arm_sme_tile_select(name, bits, axis, count, shape)
            made = f.make(f.example().profile, *args, ip=4096)
            self.assertEqual(made.encode().hex(), word)
            self.assertEqual(made.arm_sme_tile_form(), f)

    def test_whole_row_tied_offset(self):
        for name, shape, word in (("ldr", Shape.LOAD, "ac6100e1"), ("str", Shape.STORE, "ac6120e1")):
            f = v.arm_sme_tile_select(name, 0, Axis.HORIZONTAL, 1, shape)
            args = (v.Operand.reg(v.ArmSmeRegister.ZA), v.arm_w(15), v.Operand.imm(12),
                    v.Operand.mem(v.Memory(base=45, displacement=12)))
            i = f.make(self.stream, *args)
            self.assertEqual(i.encode().hex(), word)
            self.assertEqual(i.arm_sme_info(256).byte_offset, 384)
            self.rejected(v.Status.OPERAND, f.make, self.stream, *args[:2], v.Operand.imm(0), args[3])
            self.rejected(v.Status.OPERAND, i.with_operand(3, f.example().operands[3]).arm_sme_tile_form)

    def test_wrong_shapes_and_edits(self):
        f = v.arm_sme_tile_select("mov", 8, Axis.VERTICAL, 2, Shape.TO_ZA)
        i = v.decode(self.stream, bytes.fromhex("c7c204c0"))
        self.rejected(v.Status.ALIGNMENT, i.with_operand(2, v.Operand.imm(1)).arm_sme_tile_form)
        self.rejected(v.Status.RANGE, i.with_operand(2, v.Operand.imm(16)).arm_sme_tile_form)
        self.rejected(v.Status.OPERAND, i.with_operand(3, v.arm_z(1)).arm_sme_tile_form)
        self.rejected(v.Status.OPERAND, replace(f, count=4).make, self.stream, *i.operands)
        self.rejected(v.Status.OPERAND, replace(f, count=4).example)
        for args in (("mov", 8, Axis.NONE, 2, Shape.TO_ZA), ("movaz", 8, Axis.VERTICAL, 2, Shape.TO_ZA),
                     ("ldr", 8, Axis.HORIZONTAL, 1, Shape.LOAD), ("ldr", 0, Axis.NONE, 1, Shape.LOAD),
                     ("ld1w", 32, Axis.VERTICAL, 1, Shape.STORE), ("mov\0", 8, Axis.VERTICAL, 2, Shape.TO_ZA)):
            self.rejected(v.Status.UNSUPPORTED, v.arm_sme_tile_select, *args)
        for code in (f.code | 0x2000, 0xe11f8000, 0xd503201f):
            self.rejected(v.Status.UNSUPPORTED, v.arm_sme_tile_from_code, code)
            self.rejected(v.Status.UNSUPPORTED, v.arm_sme_tile_example, code)
        for word in ("1f2003d5", "200032c1", "200402a1"):
            self.assertIsNone(v.decode(self.stream, bytes.fromhex(word)).arm_sme_tile_form())

    def test_native_boundaries(self):
        for args in ((8, 3, 2, 3), (8, 2, 2, 5)):
            self.rejected(v.Status.OPERAND, v.arm_sme_tile_select, "mov", *args)
        for args in ((65544, 2, 2, 3), (8, 258, 2, 3), (8, 2, 258, 3), (8, 2, 2, 259)):
            with self.assertRaises(OverflowError):
                v.arm_sme_tile_select("mov", *args)
        dll = abi.lib()
        self.assertEqual(C.sizeof(abi.ArmSmeTileForm), 32)
        form = abi.ArmSmeTileForm(code=123)
        view = abi.Instruction(size=C.sizeof(abi.Instruction) - 1, code=789)
        self.assertEqual(dll.va_arm_sme_tile_at(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_tile_from_code(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_tile_select(abi.Name(), 8, 2, 2, 3, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_tile_query(view, form), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_tile_example(0xc0048000, view), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_tile_at(110, form), v.Status.END)
        self.assertEqual((view.code, form.code), (789, 123))


if __name__ == "__main__":
    unittest.main()
