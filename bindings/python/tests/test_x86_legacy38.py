"""Implicit register access, including checked construction and edited operands."""
import unittest
from dataclasses import replace

from varcha import (
    Operand, Profile, Status, Target, VarchaError, X86Legacy38Implicit,
    decode, x86_gpr, x86_mm, x86_select, x86_tmm,
)


class Legacy38Tests(unittest.TestCase):
    def test_key_locker_and_implicit_xmm0(self):
        for wire, eax, read, write in (
            ("f30f38dcd3", True, 1, 0),     # LOADIWKEY with register ModRM
            ("f30f38fad3", False, 1, 0x77),
            ("f30f38fbd3", False, 3, 0x7f),
            ("f30f38d800", False, 255, 255),
            ("f30f38d808", False, 255, 255),
            ("f30f38d810", False, 255, 255),
            ("f30f38d818", False, 255, 255),
            ("660f3810c1", False, 1, 0),
            ("660f3814c1", False, 1, 0),
            ("660f3815c1", False, 1, 0),
            ("0f38cbd3", False, 1, 0),
        ):
            with self.subTest(wire=wire):
                i = decode(Target.X86, bytes.fromhex(wire))
                self.assertEqual(i.x86_legacy38_implicit(), X86Legacy38Implicit(eax, read, write))
        for wire in ("90", "f30f38dc13", "660f38dcc1"):
            with self.subTest(wire=wire):
                self.assertIsNone(decode(Target.X86, bytes.fromhex(wire)).x86_legacy38_implicit())
        self.assertIsNone(decode(Target.ARM, bytes.fromhex("1f2003d5")).x86_legacy38_implicit())

    def test_edited_and_unavailable(self):
        regs = x86_gpr(2, 32), x86_gpr(3, 32)
        a = x86_select("encodekey128", *regs)
        b = x86_select("encodekey256", *regs)
        self.assertEqual(a.x86_legacy38_implicit(), X86Legacy38Implicit(False, 1, 0x77))
        self.assertEqual(decode(Target.X86, a.encode()).edit(code=b.code).x86_legacy38_implicit(),
                         X86Legacy38Implicit(False, 3, 0x7f))
        with self.assertRaises(VarchaError):
            a.with_operand(1, x86_tmm(2)).x86_legacy38_implicit()
        disabled = replace(Profile.named(Target.X86, "x86-64"), extensions=0)
        decoded = decode(disabled, a.encode())
        self.assertFalse(decoded.available)
        self.assertEqual(decoded.x86_legacy38_implicit(), a.x86_legacy38_implicit())

    def test_tile_registers(self):
        for index in range(8):
            self.assertEqual(x86_tmm(index), Operand.reg(261 + index))
            self.assertNotEqual(x86_mm(index), x86_tmm(index))
        for index in (8, 255):
            with self.assertRaises(VarchaError) as caught:
                x86_tmm(index)
            self.assertEqual(caught.exception.status, Status.OPERAND)
        for index in (-1, 256):
            with self.assertRaises(OverflowError):
                x86_tmm(index)
