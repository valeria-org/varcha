"""Thumb short instructions and the profile without the Main Extension."""
from dataclasses import replace
import unittest

import varcha as v

reg = v.Operand.reg
imm = v.Operand.imm
target = v.Operand.target


class Thumb16(unittest.TestCase):
    def setUp(self):
        opt = v.profile_extensions_hi(v.Target.ARM)
        self.a = v.Profile.named(v.Target.ARM, "t32")
        self.m = v.Profile.named(v.Target.ARM, "t32-m")
        self.secure = replace(self.m, extensions_hi=opt["v8.1m"] | opt["m-security"])
        self.base = replace(self.m, extensions_hi=opt["m-baseline"])

    def test_inventory(self):
        be = v.profile_options(v.Target.ARM)["big-endian"]
        for p, count in ((self.a, 84), (self.m, 80), (self.secure, 82), (self.base, 79)):
            for profile in (p, replace(p, options=p.options | be)):
                forms = v.arm_thumb16_examples(profile)
                self.assertEqual(len(forms), count)
                for key, example in forms.items():
                    branch = key == 0xd000
                    copy = v.arm_thumb16_make(profile, key, *example.operands, condition=0 if branch else 14)
                    self.assertEqual(copy.bytes, b"")
                    self.assertEqual(copy.advance, 2)
                    self.assertEqual(copy.encode(), example.encode())
                    self.assertEqual(v.decode(profile, copy.encode()).effects, copy.effects)
                    self.assertEqual(copy.format(), example.format())
        self.assertNotIn(0xbf01, v.arm_thumb16_examples(self.base))
        with self.assertRaises(v.VarchaError):
            v.arm_thumb16_examples(v.Profile.named(v.Target.ARM, "a32"))

    def test_selection_and_checks(self):
        for profile in (self.m, self.base):
            branch = v.arm_thumb16_make(profile, 0xd000, target(0x100a), condition=1, origin=v.Cursor(0x1000))
            self.assertEqual(branch.format(), "bne 0x100a")
            self.assertEqual(branch.encode(), bytes.fromhex("03d1"))
            self.assertEqual(branch.encode(0x1004), bytes.fromhex("01d1"))
            self.assertEqual(branch.with_operand(0, target(0x1008)).format(), "bne 0x1008")
            self.assertEqual(branch.render(symbols={0x100a: "next"}).text, "bne next")
            self.assertEqual(v.arm_thumb16_make(profile, 0xbf60, imm(5)).format(), "hint #5")
            for key, args in (
                (0xd000, (target(6),)), (0x4780, (reg(13),)), (0x4500, (reg(1), reg(2))),
                (0x4400, (reg(1), reg(13), reg(2))), (0xb400, (imm(0),)),
                (0x2000, (reg(9), imm(0))), (0x0000, (reg(1), reg(2), imm(0))),
            ):
                with self.assertRaises(v.VarchaError):
                    v.arm_thumb16_make(profile, key, *args)
        add = v.arm_thumb16_make(self.base, 0x4400, reg(2), reg(13), reg(2))
        self.assertEqual(add.format(), "add r2, sp, r2")
        self.assertEqual(add.effects.reads, 6)
        with self.assertRaises(v.VarchaError):
            add.with_operand(2, reg(3)).encode()

    def test_predicates(self):
        it = v.arm_thumb16_make(self.m, 0xbf01, imm(14), imm(4))
        self.assertEqual(it.format(), "itt al")
        seq = list(v.Decoder(self.m, it.encode() + bytes.fromhex("0320 0421")))
        self.assertEqual([x.format() for x in seq], ["itt al", "mov r0, #3", "mov r1, #4"])
        self.assertEqual(seq[1].effects.written, 0)
        bkpt = v.arm_thumb16_make(self.m, 0xbe00, imm(3), origin=v.Cursor(a=4))
        self.assertEqual(bkpt.format(), "bkpt #3")
        self.assertEqual(bkpt.effects.read, 0)
        self.assertEqual(bkpt.encode(), bytes.fromhex("03be"))
        for cond, mask in ((14, 3), (15, 8), (1, 0)):
            with self.assertRaises(v.VarchaError):
                v.arm_thumb16_make(self.m, 0xbf01, imm(cond), imm(mask))
        with self.assertRaises(v.VarchaError):
            v.arm_thumb16_make(self.base, 0xbf01, imm(1), imm(8))
        with self.assertRaises(v.VarchaError):
            v.arm_thumb16_make(self.base, 0x2000, reg(0), imm(3), origin=v.Cursor(a=8))

    def test_baseline_width_and_status(self):
        for blob in ("00f004f8", "4df6be24", "bff35f8f", "91fbf2f0", "eff31082"):
            raw = bytes.fromhex(blob)
            self.assertEqual(v.decode(self.base, raw).encode(), raw)
        for blob in ("aff30080", "00f00080", "4ff00100", "42f009c0"):
            with self.assertRaises(v.VarchaError) as err:
                v.decode(self.base, bytes.fromhex(blob))
            self.assertEqual(err.exception.status, v.Status.PROFILE)
        unavailable = v.decode(self.base, bytes.fromhex("eff31182"))
        self.assertFalse(unavailable.available)
        self.assertEqual(unavailable.replay(), bytes.fromhex("eff31182"))
        with self.assertRaises(v.VarchaError):
            unavailable.encode()
