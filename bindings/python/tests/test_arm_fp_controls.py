"""Advanced SIMD mixed FP, immediate and scalar controls."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

M = v.ArmFpmr
R = v.ArmFpcrRead
S = v.ArmFpsr


class FpControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.features = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_separate_fields(self):
        required = self.features["fp8"]
        raw = bytes.fromhex("2078e12e")
        item = v.decode(self.base, raw)
        s = v.ArmFpControls(required, 0, False, R.ALWAYS, M.F8S2 | M.LSCALE2, S.IOC, None)
        self.assertEqual(item.arm_fp_controls(), s)
        self.assertEqual(item.replay(), raw)
        self.rejected(v.Status.PROFILE, item.encode)
        full = replace(self.base, options=required)
        built = v.arm_simd_make(full, item.code, *item.operands)
        self.assertEqual(built.arm_fp_controls(), replace(s, available=True))
        self.assertEqual(built.encode(), raw)
        narrow = v.decode(full, bytes.fromhex("20f4424e")).arm_fp_controls()
        self.assertEqual(narrow.fpmr_read, M.F8D | M.OSC | (31 << 24))
        self.assertEqual(narrow.fpsr_may_set, S.IOC | S.OFC | S.UFC | S.IXC)
        low = v.decode(full, bytes.fromhex("2078212e")).arm_fp_controls()
        self.assertEqual(low.fpmr_read, M.F8S1 | (15 << 16))

    def test_half_products(self):
        extensions = v.profile_extensions(v.Target.ARM)
        half = S.IOC | S.OFC | S.UFC | S.IXC
        single = half | S.IDC
        for word, feature, mask in (
            ("20ecc24e", "f16mm", half),
            ("20ec424e", "f16f32mm", single),
            ("20fc820e", "f16f32dot", single),
            ("2098624f", "f16f32dot", single),
        ):
            raw = bytes.fromhex(word)
            required = extensions[feature]
            full = replace(self.base, extensions=required)
            decoded = v.decode(self.base, raw)
            expected = v.ArmFpControls(0, required, False, R.ALWAYS, M(0), mask, None)
            self.assertEqual(decoded.arm_fp_controls(), expected)
            self.rejected(v.Status.PROFILE, decoded.encode)
            built = v.arm_simd_make(full, decoded.code, *decoded.operands)
            self.assertEqual(built.arm_fp_controls(), replace(expected, available=True))
            self.assertEqual(built.encode(), raw)

    def test_zero(self):
        immediate = v.decode(self.base, bytes.fromhex("00f4000f")).arm_fp_controls()
        self.assertEqual(immediate, v.ArmFpControls(0, 0, True, R.NONE, M(0), S(0), None))
        dot = v.decode(self.base, bytes.fromhex("20007f4f")).arm_fp_controls()
        self.assertFalse(dot.available)
        self.assertEqual(dot.fpmr_read, M.F8S1 | M.F8S2 | M.OSM | (15 << 16))
        self.assertEqual(dot.fpsr_may_set, S(0))

    def test_scalar_and_vector(self):
        op = v.decode(self.base, bytes.fromhex("2a04621e"))
        self.assertEqual(op.arm_fp_controls().fpcr_read, R.CONDITIONAL)
        for nzcv in range(16):
            expected = op.arm_fp_status(nzcv)
            actual = op.arm_fp_controls(nzcv)
            self.assertEqual(actual.fpsr_may_set, expected.fpsr_may_set)
            self.assertEqual(actual.fpcr_read, expected.fpcr_read)
        mul = v.decode(self.base, bytes.fromhex("20dc225e"))
        self.assertEqual(mul.arm_fp_controls().merge_operand, 1)
        self.assertEqual(mul.arm_fp_controls().fpsr_may_set,
                         mul.arm_fp_arithmetic().status.fpsr_may_set)

    def test_rejections(self):
        item = v.decode(self.base, bytes.fromhex("00f4000f"))
        self.assertIsNone(v.decode(self.base, bytes.fromhex("200c224e")).arm_fp_controls())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_controls())
        with self.assertRaises((ValueError, OverflowError)):
            item.arm_fp_controls(16)
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, item.arm_fp_controls)
