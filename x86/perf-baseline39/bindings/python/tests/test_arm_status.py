"""AArch32 status-register selection and profile-sensitive effects."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import ArmStatusAction as Action, ArmStatusBank as Bank

reg = v.Operand.reg
imm = v.Operand.imm


class ArmStatus(unittest.TestCase):
    def setUp(self):
        self.arm = v.Profile.named(v.Target.ARM, "a32")
        self.thumb = v.Profile.named(v.Target.ARM, "t32")
        self.mainline = v.Profile.named(v.Target.ARM, "t32-m")
        self.dsp = v.Profile.named(v.Target.ARM, "t32-dsp")

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_all_forms(self):
        be = v.profile_options(v.Target.ARM)["big-endian"]
        full = replace(self.dsp, extensions_hi=2 | 4 | 8)
        for base, total in ((self.arm, 128), (self.thumb, 98), (full, 90)):
            forms = v.arm_status_forms(base)
            self.assertEqual(len(forms), total)
            cc, at = (1, v.Cursor(4)) if base == self.arm else (14, v.Cursor(2, 0x18))
            for p in (base, replace(base, options=base.options | be)):
                for key, op in forms.items():
                    with self.subTest(p=p, key=key):
                        self.assertEqual(key, op.code)
                        val = imm(0x80000000) if op.action == Action.IMMEDIATE else reg(2)
                        made = op.make(p, val, condition=cc, origin=at)
                        self.assertEqual(made.arm_status_info(), op)
                        self.assertFalse(made.bytes)
                        self.assertTrue(made.effects.read & 4)
                        decoded, after = v.step(p, made.encode(), at)
                        self.assertEqual(after.a, 0)
                        self.assertEqual(decoded.arm_status_info(), op)
                        self.assertEqual(decoded.effects, made.effects)
                        self.assertEqual(decoded.operands, made.operands)
                        self.assertEqual(decoded.format(), made.format())
                        self.assertIn(op.name, made.format())
                        copy = v.arm_status_make(p, key, *decoded.operands, condition=cc, origin=at)
                        self.assertEqual(copy.encode(), made.encode())

    def test_distinct_profiles_and_checked_edits(self):
        b = bytes.fromhex("eff30084")
        a = v.decode(self.thumb, b)
        m = v.decode(self.mainline, b)
        self.assertEqual(a.code, m.code)
        self.assertEqual(a.arm_status_info().bank, Bank.CURRENT)
        self.assertEqual(m.arm_status_info().bank, Bank.MAINLINE)
        self.assertEqual((a.effects.read, m.effects.read), (511, 31))
        self.assertNotEqual(a.operands[1], m.operands[1])
        self.rejected(v.Status.OPERAND, m.arm_status_info().make, self.thumb, reg(2))
        self.rejected(v.Status.PROFILE, v.arm_status_forms, v.Profile.named(v.Target.ARM, "a64"))
        self.rejected(v.Status.OPERAND, m.with_operand(0, reg(13)).encode)
        self.rejected(v.Status.OPERAND, m.with_operand(1, a.operands[1]).arm_status_info)
        self.rejected(v.Status.CONTEXT, m.arm_status_info().make, self.mainline, reg(2), condition=3)
        bank = v.decode(self.thumb, bytes.fromhex("e2f32084"))
        self.assertEqual(bank.format(), "mrs r4, r10_usr")
        self.assertEqual(bank.arm_status_info().selector, 2)
        self.assertEqual(bank.arm_status_info().bank, Bank.BANKED)
        self.assertEqual(bank.with_operand(0, reg(5)).encode().hex(), "e2f32085")
        self.assertIsNone(v.decode(self.arm, bytes.fromhex("0000a0e1")).arm_status_info())

    def test_immediate_and_feature_checks(self):
        zero = v.decode(self.arm, bytes.fromhex("00ff2ce3"))
        self.assertEqual(zero.operands[1], imm(0))
        self.assertEqual(zero.encode().hex(), "00ff2ce3")
        self.assertEqual(zero.with_operand(1, imm(1)).encode().hex(), "01f02ce3")
        self.rejected(v.Status.RANGE, zero.arm_status_info().make, self.arm, imm(0x12345678))
        forms = v.arm_status_forms(self.mainline)
        self.assertEqual(sum(f.requires_dsp for f in forms.values()), 8)
        m = v.decode(self.mainline, bytes.fromhex("82f30084"))
        self.assertFalse(m.available)
        op = m.arm_status_info()
        self.assertEqual(op.name, "apsr_g")
        self.assertTrue(op.requires_dsp)
        self.assertEqual(op.mask, 1)
        self.rejected(v.Status.PROFILE, op.make, self.mainline, reg(2))
        self.assertEqual(op.make(self.dsp, reg(2)).effects.written, 0x1e0)

    def test_security_and_pacbti(self):
        forms = v.arm_status_forms(self.mainline)
        self.assertEqual(sum(f.requires_security for f in forms.values()), 34)
        self.assertEqual(sum(f.requires_pacbti for f in forms.values()), 32)
        features = v.profile_extensions_hi(v.Target.ARM)
        for word, name, need in [
                ("eff38883", "msp_ns", features["m-security"]),
                ("eff32083", "pac_key_p_0", features["m-pacbti"]),
                ("81f3a188", "pac_key_p_1_ns", features["m-security"] | features["m-pacbti"])]:
            data = bytes.fromhex(word)
            for flags in (0, 4, 8, 12):
                p = replace(self.mainline, extensions_hi=flags | features["v8.1m"])
                i = v.decode(p, data)
                self.assertEqual(i.arm_status_info().name, name)
                self.assertEqual(i.available, flags & need == need)
                if i.available:
                    self.assertEqual(v.arm_status_make(p, i.code, *i.operands).encode(), data)
                else:
                    self.rejected(v.Status.PROFILE, i.encode)
                    self.assertEqual(i.replay(), data)
