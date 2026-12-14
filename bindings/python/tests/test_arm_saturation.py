"""A64 saturation has independent, cumulative FPSR state."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
imm = v.Operand.imm


class Saturation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.rdm = v.profile_options(v.Target.ARM)["rdm"]

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_accumulation_and_high_half(self):
        src = (F.V4S.reg(0), F.V8H.reg(1), F.V8H.reg(2), imm(7))
        i = v.arm_saturation_make(self.base, 0x4f403000, *src, ip=4)
        self.assertFalse(i.bytes)
        self.assertEqual(i.encode().hex(), "2038724f")
        self.assertEqual(i.format(), "sqdmlal2 v0.4s, v1.8h, v2.h[7]")
        self.assertEqual(int(v.ArmFpsr.QC), 1 << 27)
        info = v.ArmSaturation(0, True, v.ArmVectorEffects(7, 1, 0, 0), v.ArmFpsr.QC,
                               16, 32, 4, 4, 0, 7, True)
        for original in (i, v.decode(self.base, i.encode())):
            self.assertEqual(original.arm_saturation(), info)
            self.assertEqual(original.arm_vector_effects(), info.registers)
            self.assertIsNone(original.arm_fp_status())
            edit = original.with_operand(3, imm(1))
            self.assertEqual(edit.arm_saturation(), replace(info, indexed_lane=1))
            self.assertEqual(original.arm_saturation(), info)
        narrow = v.arm_saturation_make(self.base, 0x6f109400, F.V8H.reg(0), F.V4S.reg(1), imm(16))
        self.assertEqual(narrow.arm_saturation(),
                         v.ArmSaturation(0, True, v.ArmVectorEffects(3, 1, 0, 0),
                                         v.ArmFpsr(0), 32, 16, 4, 0, 4, None, False))
        self.assertEqual(narrow.with_operand(2, imm(15)).arm_saturation().fpsr_may_set, v.ArmFpsr.QC)

    def test_aliases_and_profiles(self):
        same = v.decode(self.base, bytes.fromhex("202c212e"))  # UQSUB V0.8B,V1.8B,V1.8B
        self.assertEqual(same.arm_saturation().fpsr_may_set, 0)
        self.assertEqual(same.with_operand(2, F.V8B.reg(3)).arm_saturation().fpsr_may_set,
                         v.ArmFpsr.QC)
        raw = bytes.fromhex("20d8a26f")
        item = v.decode(self.base, raw)
        s = item.arm_saturation()
        self.assertFalse(s.available)
        self.assertEqual((s.feature, s.fpsr_may_set, s.indexed_lane), (self.rdm, v.ArmFpsr.QC, 3))
        self.assertEqual(item.replay(), raw)
        self.rejected(v.Status.PROFILE, item.encode)
        self.rejected(v.Status.PROFILE, v.arm_saturation_make, self.base, item.code, *item.operands)
        full = replace(self.base, options=self.rdm)
        self.assertEqual(v.arm_saturation_make(full, item.code, *item.operands).arm_saturation(),
                         replace(s, available=True))

    def test_rejections(self):
        item = v.decode(self.base, bytes.fromhex("2038724f"))
        self.assertIsNone(v.decode(self.base, bytes.fromhex("2054224e")).arm_saturation())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_saturation())
        for code in (0x4e205400, 0x4f723820):
            self.rejected(v.Status.UNSUPPORTED, v.arm_saturation_make, self.base, code, *item.operands)
        for lane in (8, 255):
            self.rejected(v.Status.RANGE, v.arm_saturation_make, self.base, item.code,
                          *item.operands[:3], imm(lane))
        self.rejected(v.Status.OPERAND, v.arm_saturation_make, self.base, item.code,
                      F.S.reg(0), *item.operands[1:])
        self.rejected(v.Status.OPERAND, v.arm_saturation_make, self.base, item.code,
                      *item.operands, imm(0))
        with self.assertRaises(OverflowError):
            v.arm_saturation_make(self.base, 1 << 32)
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, item.arm_saturation)
            self.rejected(v.Status.UNSUPPORTED, v.arm_saturation_make, self.base, item.code)
