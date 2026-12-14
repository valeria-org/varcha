"""Advanced SIMD FP rounding and possible cumulative exceptions."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
R = v.ArmFpRounding
S = v.ArmFpsr
imm = v.Operand.imm


class FpConversion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.features = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_scale_and_scalar_merge(self):
        required = self.features["fp16"]
        profile = replace(self.base, options=required)
        item = v.arm_fp_conversion_make(profile, 0x5f10e400, F.H.reg(0), F.H.reg(1), imm(15), ip=4)
        self.assertFalse(item.bytes)
        self.assertEqual(item.format(), "scvtf h0, h1, #15")
        self.assertEqual(item.encode().hex(), "20e4115f")
        status = v.ArmFpStatus(required, True, v.ArmFpcrRead.ALWAYS, S.IXC | S.UFC, 0)
        info = v.ArmFpConversion(status, v.ArmVectorEffects(2, 1, 0, 0), R.FPCR, 16, 16, 1,
                                 0, 0, None, False, 15, 0)
        for original in (item, v.decode(profile, item.encode())):
            self.assertEqual(original.arm_fp_conversion(), info)
            self.assertEqual(original.arm_vector_effects(), info.registers)
            self.assertIsNone(original.arm_saturation())
            self.assertIsNone(original.arm_fp_status())
            edit = original.with_operand(2, imm(14))
            changed = replace(info, scale=14, status=replace(status, fpsr_may_set=S.IXC))
            self.assertEqual(edit.arm_fp_conversion(), changed)
            self.assertEqual(original.arm_fp_conversion(), info)

    def test_widening_and_profiles(self):
        raw = bytes.fromhex("20c8b26f")
        item = v.decode(self.base, raw)
        required = self.features["fhm"]
        s = item.arm_fp_conversion()
        self.assertFalse(s.status.available)
        self.assertEqual(s.status.feature, required)
        self.assertEqual(s.status.fpsr_may_set, S.IOC | S.IDC | S.OFC | S.UFC | S.IXC)
        self.assertTrue(s.accumulator)
        self.assertEqual((s.indexed_lane, s.source_start, s.registers.vector_read), (7, 4, 7))
        self.assertEqual(item.replay(), raw)
        self.rejected(v.Status.PROFILE, item.encode)
        self.rejected(v.Status.PROFILE, v.arm_fp_conversion_make, self.base, item.code, *item.operands)
        full = replace(self.base, options=required)
        built = v.arm_fp_conversion_make(full, item.code, *item.operands)
        self.assertEqual(built.arm_fp_conversion(), replace(s, status=replace(s.status, available=True)))
        self.assertEqual(built.encode(), raw)
        narrow = v.decode(self.base, bytes.fromhex("2068a14e")).arm_fp_conversion()
        self.assertIsNone(narrow.status.merge_operand)
        self.assertEqual((narrow.result_start, narrow.rounding, narrow.registers.vector_read),
                         (4, R.BFLOAT, 3))
        odd = v.decode(self.base, bytes.fromhex("2068617e")).arm_fp_conversion()
        self.assertEqual((odd.rounding, odd.status.merge_operand), (R.ODD, 0))
        ranged = v.decode(self.base, bytes.fromhex("20e8212e")).arm_fp_conversion()
        self.assertEqual((ranged.integer_limit, ranged.status.feature), (32, self.features["frintts"]))

    def test_rejections(self):
        item = v.decode(self.base, bytes.fromhex("2078214e"))
        self.assertIsNone(v.decode(self.base, bytes.fromhex("200c224e")).arm_fp_conversion())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_conversion())
        make = v.arm_fp_conversion_make
        for code in (0x4e220c00, 0x4e217820):
            self.rejected(v.Status.UNSUPPORTED, make, self.base, code, *item.operands)
        self.rejected(v.Status.OPERAND, make, self.base, item.code, F.H.reg(0), F.H.reg(1))
        self.rejected(v.Status.OPERAND, make, self.base, item.code, *item.operands, imm(0))
        for val in (17, 255):
            self.rejected(v.Status.RANGE, make, replace(self.base, options=self.features["fp16"]),
                          0x5f10e400, F.H.reg(0), F.H.reg(1), imm(val))
        with self.assertRaises(OverflowError):
            make(self.base, 1 << 32)
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, item.arm_fp_conversion)
            self.rejected(v.Status.UNSUPPORTED, make, self.base, item.code)
