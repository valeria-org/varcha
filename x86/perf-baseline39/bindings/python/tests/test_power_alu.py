"""Checked Power integer arithmetic, bit operations and XER masks."""
import unittest

from varcha import (
    Operand, PowerXer as X, Profile, Target, VarchaError, decode,
    power_alu_examples, power_alu_make, power_alu_select,
)


class TestPowerALU(unittest.TestCase):
    def test_examples_are_buildable(self):
        forms = power_alu_examples()
        self.assertEqual(len(forms), 180)
        for code, i in forms.items():
            with self.subTest(op=i.mnemonic):
                self.assertEqual(i.code, code)
                self.assertEqual(power_alu_select(i.mnemonic.upper()), code)
                j = power_alu_make(code, *i.operands, profile=i.profile)
                self.assertEqual(j.encode(), code.to_bytes(4, "big"))
                self.assertEqual(i.power_alu_info(), j.power_alu_info())
                self.assertIsNotNone(i.power_alu_info())
                self.assertEqual(i.power_alu_info(),
                                 decode(i.profile, j.encode()).power_alu_info())
                self.assertTrue(j.format())
        with self.assertRaises(VarchaError):
            power_alu_select("add.z")

    def test_implicit_masks(self):
        made = power_alu_make(power_alu_select("subfzeo."), Operand.reg(9), Operand.reg(20))
        self.assertEqual(made.encode(), bytes.fromhex("7d340591"))
        x = made.power_alu_info()
        self.assertEqual(x.xer_read, X.SO | X.CA)
        self.assertEqual(x.xer_written, X.SO | X.CA | X.OV | X.CA32 | X.OV32)
        self.assertTrue(x.record and x.overflow_enabled)
        self.assertFalse(x.may_be_undefined)
        self.assertEqual(made.with_operand(0, Operand.reg(0)).power_alu_info(), x)
        p = Profile.named(Target.POWER, "power8")
        i = decode(p, bytes.fromhex("7d9eaf17"))
        self.assertEqual(i.power_alu_info().xer_written, X.SO | X.OV)
        self.assertTrue(i.power_alu_info().may_be_undefined)
        self.assertEqual(i.power_alu_info().result_undefined, 0xffffffff00000000)
        self.assertEqual(i.effects.undefined_flags, 0xe0000000)
        self.assertIsNone(decode(p, bytes.fromhex("4e800020")).power_alu_info())

    def test_constraints_and_targets(self):
        p = Profile.named(Target.POWER, "power10")
        for selector in (1, 2, 3):
            with self.assertRaises(VarchaError):
                power_alu_make(power_alu_select("addex"), Operand.reg(3), Operand.reg(4),
                               Operand.reg(5), Operand.imm(selector))
            i = decode(p, (0x7c642954 | (selector << 9)).to_bytes(4, "big"))
            self.assertFalse(i.available)
            self.assertIsNone(i.power_alu_info())
        code = power_alu_select("addpcis")
        with self.assertRaises(VarchaError):
            power_alu_make(code, Operand.reg(3), Operand.target(4),
                           profile=Profile.named(Target.POWER, "power8"))
        i = power_alu_make(code, Operand.reg(3), Operand.target(0x1004), ip=0x1000)
        self.assertEqual(i.encode(), bytes.fromhex("4c600004"))
        self.assertEqual(i.encode(ip=0x11000), bytes.fromhex("4c7fffc5"))
        with self.assertRaises(VarchaError):
            i.encode(ip=0x1004)
