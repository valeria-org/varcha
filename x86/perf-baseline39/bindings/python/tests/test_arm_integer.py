"""Checked assembly, typed immediate ranges and A64 profile gates."""
import unittest
from dataclasses import replace

import varcha as v


class IntegerForms(unittest.TestCase):
    def setUp(self):
        self.forms = v.arm_integer_forms()
        self.base = v.Profile.named(v.Target.ARM, "a64")
        self.opts = v.profile_options(v.Target.ARM)

    def test_hint_selectors(self):
        for k in range(128):
            h = v.arm_hint_make(self.base, k, ip=0x1000)
            raw = (0xd503201f | k << 5).to_bytes(4, "little")
            i = v.decode(self.base, raw)
            self.assertEqual(h.encode(), raw)
            self.assertFalse(h.bytes)
            self.assertEqual(h.format(), i.format())
        self.assertEqual(v.arm_hint_make(self.base, 34).format(), "bti c")
        with self.assertRaises(v.VarchaError) as err:
            v.arm_hint_make(self.base, 128)
        self.assertEqual(err.exception.status, v.Status.RANGE)

    def test_inventory(self):
        self.assertEqual(len(self.forms), 74)
        options = self.opts["cssc"] | self.opts["flagm2"] | self.opts["cpa"]
        p = replace(self.base, options=options)
        for code, f in self.forms.items():
            raw = code.to_bytes(4, "little")
            i = v.decode(p, raw)
            self.assertEqual((i.mnemonic, i.code), (f.name, code))
            made = f.make(p, *i.operands, condition=0 if f.conditional else None)
            self.assertEqual(made.encode(), raw)
            self.assertFalse(made.bytes)
            self.assertEqual((made.effects, made.format()), (i.effects, i.format()))
            self.assertEqual(v.decode(self.base, raw).available, not f.feature)

    def test_checked_pointers(self):
        p = replace(self.base, options=self.opts["cpa"])
        subpt = self.forms[0xda002000]
        sp, zr, x1 = map(v.Operand.reg, (64, 63, 33))
        i = subpt.make(p, sp, sp, zr, v.Operand.imm(7))
        self.assertEqual(i.format(), "subpt sp, sp, xzr, lsl #7")
        self.assertEqual(i.encode().hex(), "ff3f1fda")
        for a, b, c in ((zr, sp, x1), (sp, zr, x1), (sp, sp, sp)):
            with self.assertRaises(v.VarchaError) as err:
                subpt.make(p, a, b, c, v.Operand.imm(0))
            self.assertEqual(err.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as err:
            subpt.make(p, x1, x1, x1, v.Operand.imm(8))
        self.assertEqual(err.exception.status, v.Status.RANGE)
        mul = self.forms[0x9b600000]
        self.assertEqual(mul.make(p, zr, zr, zr, zr).encode().hex(), "ff7f7f9b")
        with self.assertRaises(v.VarchaError):
            mul.make(p, x1, x1, x1, sp)

    def test_signed_unsigned(self):
        a, b = v.Operand.reg(0), v.Operand.reg(1)
        p = replace(self.base, options=self.opts["cssc"])
        smax = self.forms[0x11c00000]
        umax = self.forms[0x11c40000]
        self.assertEqual(smax.make(p, a, b, v.Operand.signed(-128)).format(), "smax w0, w1, #-128")
        self.assertEqual(umax.make(p, a, b, v.Operand.imm(255)).format(), "umax w0, w1, #255")
        for form, arg in ((smax, v.Operand.signed(128)), (umax, v.Operand.imm(256))):
            with self.assertRaises(v.VarchaError) as err:
                form.make(p, a, b, arg)
            self.assertEqual(err.exception.status, v.Status.RANGE)

    def test_conditional_and_layout(self):
        csel = self.forms[0x9a800000]
        args = tuple(v.Operand.reg(n) for n in (32, 33, 34))
        a = csel.make(self.base, *args, condition=0)
        self.assertEqual(a.format(), "csel x0, x1, x2, eq")
        trap = self.forms[0].make(self.base, v.Operand.imm(511))
        self.assertEqual(v.assemble([v.Block(32, (a, trap))]).data, a.encode() + trap.encode())
        for cond in (16, None):
            with self.assertRaises(v.VarchaError):
                csel.make(self.base, *args, condition=cond)
