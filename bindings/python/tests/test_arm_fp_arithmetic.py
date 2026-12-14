"""Advanced SIMD FP arithmetic and possible cumulative exceptions."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
L = v.ArmFpLayout
S = v.ArmFpsr
imm = v.Operand.imm


class FpArithmetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.features = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_merge_and_comparisons(self):
        item = v.arm_simd_make(self.base, 0x5e20e400, F.S.reg(0), F.S.reg(1), F.S.reg(2))
        self.assertFalse(item.bytes)
        self.assertEqual(item.format(), "fcmeq s0, s1, s2")
        self.assertEqual(item.encode().hex(), "20e4225e")
        status = v.ArmFpStatus(0, True, v.ArmFpcrRead.ALWAYS, S.IOC | S.IDC, 2)
        info = v.ArmFpArithmetic(status, v.ArmVectorEffects(6, 1, 0, 0), L.ELEMENTWISE,
                                 32, 1, 1, None, False, False)
        for original in (item, v.decode(self.base, item.encode())):
            self.assertEqual(original.arm_fp_arithmetic(), info)
            self.assertEqual(original.arm_vector_effects(), info.registers)
            self.assertIsNone(original.arm_saturation())
            self.assertIsNone(original.arm_fp_status())
            self.assertIsNone(original.arm_fp_conversion())
            edit = original.with_operand(2, F.S.reg(7))
            self.assertEqual(edit.arm_fp_arithmetic().registers.vector_read, 130)
            self.assertEqual(original.arm_fp_arithmetic(), info)
        zero = v.decode(self.base, bytes.fromhex("20d8a05e")).arm_fp_arithmetic()
        self.assertTrue(zero.compare_zero)
        self.assertIsNone(zero.status.merge_operand)
        self.assertEqual(zero.registers.vector_read, 2)
        mul = v.decode(self.base, bytes.fromhex("20dc225e")).arm_fp_arithmetic()
        self.assertEqual(mul.status.merge_operand, 1)

    def test_lane_and_profiles(self):
        raw = bytes.fromhex("2018325f")
        item = v.decode(self.base, raw)
        required = self.features["fp16"]
        s = item.arm_fp_arithmetic()
        self.assertFalse(s.status.available)
        self.assertEqual(s.status.options, required)
        self.assertEqual(s.status.fpsr_may_set, S.IOC | S.OFC | S.UFC | S.IXC)
        self.assertTrue(s.accumulator)
        self.assertEqual((s.indexed_lane, s.status.merge_operand, s.registers.vector_read), (7, 0, 7))
        self.assertEqual(item.replay(), raw)
        self.rejected(v.Status.PROFILE, item.encode)
        self.rejected(v.Status.PROFILE, v.arm_simd_make, self.base, item.code, *item.operands)
        full = replace(self.base, options=required)
        built = v.arm_simd_make(full, item.code, *item.operands)
        self.assertEqual(built.arm_fp_arithmetic(), replace(s, status=replace(s.status, available=True)))
        self.assertEqual(built.encode(), raw)
        self.assertEqual(built.with_operand(3, imm(4)).arm_fp_arithmetic().indexed_lane, 4)
        pair = v.decode(self.base, bytes.fromhex("20c8707e")).arm_fp_arithmetic()
        self.assertEqual((pair.layout, pair.source_lanes, pair.result_lanes), (L.PAIRWISE, 2, 1))
        across = v.decode(full, bytes.fromhex("20f8304e")).arm_fp_arithmetic()
        self.assertEqual((across.layout, across.result_lanes, across.source_lanes), (L.ACROSS, 1, 8))
        self.assertIsNone(across.status.merge_operand)

    def test_rejections(self):
        item = v.decode(self.base, bytes.fromhex("20e4225e"))
        self.assertIsNone(v.decode(self.base, bytes.fromhex("2068617e")).arm_fp_arithmetic())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_arithmetic())
        self.rejected(v.Status.OPERAND, lambda: item.with_operand(2, F.D.reg(2)).arm_fp_arithmetic())
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, item.arm_fp_arithmetic)
