"""T32 shifted-register arithmetic, predication and checked assembly."""
from dataclasses import replace
import unittest

import varcha as v

reg = v.Operand.reg
imm = v.Operand.imm


class ThumbShift(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32-m")
        self.forms = v.arm_thumb_shift_forms()

    def test_inventory(self):
        self.assertEqual(len(self.forms), 28)
        self.assertEqual(len({f.code for f in self.forms.values()}), 28)
        big = replace(self.p, options=self.p.options | v.profile_options(v.Target.ARM)["big-endian"])
        for name, form in self.forms.items():
            self.assertEqual(name, form.name)
            args = [reg(1), reg(2)]
            if name.split(".")[0] not in ("mov", "movs", "mvn", "mvns", "tst", "teq", "cmn", "cmp"):
                args.append(reg(3))
            for p in (self.p, big):
                for it in (0, 0x18):
                    for shift in ([], [imm(0), imm(31)], [imm(1), imm(32)], [imm(3), imm(0)]):
                        at = v.Cursor(0x1002, it)
                        made = form.make(p, *args, *shift, origin=at)
                        self.assertFalse(made.bytes)
                        self.assertEqual(made.advance, 4)
                        raw = made.encode()
                        found, after = v.step(p, raw, at)
                        self.assertEqual(after.a, 0)
                        self.assertEqual(found.operands, tuple(args + shift))
                        self.assertEqual(found.code, form.code)
                        self.assertEqual(found.effects, made.effects)
                        self.assertEqual(found.format(), made.format())
                        if it:
                            self.assertTrue(found.effects.read & 4)
                            with self.assertRaises(v.VarchaError) as cm:
                                made.encode(0x4002)
                            self.assertEqual(cm.exception.status, v.Status.CONTEXT)
                        else:
                            self.assertEqual(made.encode(0x4002), raw)

    def test_edits_and_sp(self):
        code = self.forms["adds.w"].code
        i = v.arm_thumb_shift_make(self.p, code, reg(13), reg(13), reg(10), imm(0), imm(3))
        self.assertEqual(i.encode().hex(), "1debca0d")
        self.assertEqual(i.format(), "adds.w sp, sp, r10, lsl #3")
        self.assertEqual(i.with_operand(4, imm(1)).encode().hex(), "1deb4a0d")
        for slot, operand in [(0, reg(15)), (1, reg(0)), (2, reg(13)), (3, imm(1)),
                              (4, imm(4)), (4, reg(1)), (4, imm(0xffffffffffffffff))]:
            with self.assertRaises(v.VarchaError):
                i.with_operand(slot, operand).encode()
        mov = self.forms["mov.w"]
        self.assertEqual(mov.make(self.p, reg(2), reg(13)).format(), "mov.w r2, sp")
        self.assertEqual(mov.make(self.p, reg(13), reg(3)).format(), "mov.w sp, r3")
        for args in [(reg(13), reg(13)), (reg(13), reg(2), imm(3), imm(0)),
                     (reg(2), reg(13), imm(0), imm(1)), (reg(1), reg(2), imm(3)),
                     (reg(1), reg(2), imm(1), imm(0)), (reg(1), reg(2), imm(2), imm(33))]:
            with self.assertRaises(v.VarchaError):
                mov.make(self.p, *args)
        rrx = self.forms["movs.w"].make(self.p, reg(1), reg(2), imm(3), imm(0))
        self.assertEqual(rrx.format(), "rrxs r1, r2")
        self.assertEqual((rrx.effects.read, rrx.effects.written), (2, 14))
        with self.assertRaises(v.VarchaError):
            mov.make(v.Profile(v.Target.ARM, 32), reg(1), reg(2))
