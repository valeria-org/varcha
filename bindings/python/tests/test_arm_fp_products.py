"""Advanced SIMD BF16 and complex arithmetic and possible cumulative exceptions."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
L = v.ArmFpLaneInputs
S = v.ArmFpsr
imm = v.Operand.imm


class FpProducts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.features = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_products(self):
        required = self.features["bf16"]
        full = replace(self.base, options=required)
        item = v.arm_simd_make(full, 0x6e40ec00, F.V4S.reg(0), F.V8H.reg(1), F.V8H.reg(2))
        self.assertFalse(item.bytes)
        self.assertEqual(item.format(), "bfmmla v0.4s, v1.8h, v2.8h")
        self.assertEqual(item.encode().hex(), "20ec426e")
        status = v.ArmFpStatus(required, True, v.ArmFpcrRead.ALWAYS, S(0), None)
        info = v.ArmFpBf16(status, v.ArmVectorEffects(7, 1, 0, 0), v.ArmBf16Op.MATRIX,
                           4, None, (L(1, 15, 15), L(2, 15, 240), L(4, 240, 15), L(8, 240, 240)))
        for original in (item, v.decode(full, item.encode())):
            self.assertEqual(original.arm_fp_bf16(), info)
            self.assertEqual(original.arm_vector_effects(), info.registers)
            self.assertIsNone(original.arm_fp_complex())
            self.assertIsNone(original.arm_fp_arithmetic())
            self.assertIsNone(original.arm_fp_conversion())
        dot = v.decode(full, bytes.fromhex("20f0620f"))
        self.assertEqual(dot.arm_fp_bf16().inputs, (L(1, 3, 12), L(2, 12, 12)))
        self.assertEqual(dot.with_operand(3, imm(3)).arm_fp_bf16().inputs[0], L(1, 3, 192))
        top = v.decode(full, bytes.fromhex("20f0d24f")).arm_fp_bf16()
        self.assertEqual(top.operation, v.ArmBf16Op.TOP)
        self.assertEqual(top.inputs[3], L(8, 128, 2))
        self.assertEqual(top.status.fpsr_may_set, S.IOC | S.IDC | S.OFC | S.UFC | S.IXC)

    def test_complex(self):
        raw = bytes.fromhex("2078826f")
        item = v.decode(self.base, raw)
        required = self.features["fcma"]
        s = item.arm_fp_complex()
        self.assertFalse(s.status.available)
        self.assertEqual(s.status.feature, required)
        self.assertEqual(s.status.fpsr_may_set, S.IOC | S.IDC | S.OFC | S.UFC | S.IXC)
        self.assertTrue(s.accumulator)
        self.assertEqual((s.indexed_lane, s.rotation, s.registers.vector_read), (1, 270, 7))
        self.assertEqual(s.inputs, (L(1, 2, 8), L(2, 2, 4), L(4, 8, 8), L(8, 8, 4)))
        self.assertEqual(item.replay(), raw)
        self.rejected(v.Status.PROFILE, item.encode)
        self.rejected(v.Status.PROFILE, v.arm_simd_make, self.base, item.code, *item.operands)
        full = replace(self.base, options=required)
        built = v.arm_simd_make(full, item.code, *item.operands)
        self.assertEqual(built.arm_fp_complex(), replace(s, status=replace(s.status, available=True)))
        self.assertEqual(built.encode(), raw)
        self.assertEqual(built.with_operand(4, imm(0)).arm_fp_complex().inputs[0], L(1, 1, 4))
        add = v.decode(full, bytes.fromhex("20e4422e")).arm_fp_complex()
        self.assertFalse(add.status.available)
        self.assertFalse(add.accumulator)
        self.assertEqual(add.inputs[0], L(0, 1, 2))
        self.assertEqual(add.status.feature, required | self.features["fp16"])

    def test_rejections(self):
        full = replace(self.base, options=self.features["fcma"] | self.features["bf16"])
        item = v.decode(full, bytes.fromhex("2078826f"))
        dot = v.decode(full, bytes.fromhex("20f0620f"))
        self.assertIsNone(dot.arm_fp_complex())
        self.assertIsNone(item.arm_fp_bf16())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_bf16())
        self.rejected(v.Status.RANGE, lambda: item.with_operand(4, imm(45)).arm_fp_complex())
        self.rejected(v.Status.RANGE, lambda: dot.with_operand(3, imm(4)).arm_fp_bf16())
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, item.arm_fp_complex)
            self.rejected(v.Status.UNSUPPORTED, dot.arm_fp_bf16)
