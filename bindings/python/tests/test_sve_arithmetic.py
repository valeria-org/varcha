"""Check the exact SVE arithmetic selector through the public package."""
from collections import Counter
import unittest

import varcha as v

S = v.ArmSveArithmeticShape
P = v.ArmSvePolicy
z, p, imm = v.arm_z, v.arm_p, v.Operand.imm


class Arithmetic(unittest.TestCase):
    def test_examples(self):
        forms = v.arm_sve_arithmetic_examples()
        self.assertEqual(len(forms), 309)
        shapes = Counter()
        for code, example in forms.items():
            with self.subTest(code=hex(code)):
                f = v.arm_sve_arithmetic_info(code)
                shapes[f.shape] += 1
                self.assertIsNone(v.arm_sve_arithmetic_info(code | 1))
                self.assertEqual(f.tied, f.shape in (S.TIED, S.WIDE, S.IMMEDIATE))
                self.assertEqual(f.policy, example.arm_sve_info().policy)
                self.assertEqual(f.element_bits, example.arm_sve_info().element_bits[0])
                selected = v.arm_sve_arithmetic_select(example.mnemonic.upper(), f.element_bits, f.shape)
                self.assertEqual(selected, code)
                result = v.arm_sve_make(example.profile, selected, *example.operands)
                self.assertEqual(result.encode(), code.to_bytes(4, "little"))
                self.assertEqual(result.arm_sve_info(), example.arm_sve_info())
        self.assertEqual(shapes, {S.TIED: 242, S.WIDE: 9, S.IMMEDIATE: 36,
                                  S.MULTIPLY: 16, S.INDEPENDENT: 6})

    def test_operands(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+sve2 -show-encoding.
        profile = v.Profile.named(v.Target.ARM, "a64-sve2")
        for name, bits, shape, policy, args, expected in (
                ("add", 32, S.TIED, P.MERGE, (z(7), p(5), z(7), z(10)), "47158004"),
                ("lsl", 32, S.TIED, P.MERGE, (z(7), p(5), z(7), z(10)), "47959304"),
                ("lsl", 32, S.WIDE, P.MERGE, (z(7), p(5), z(7), z(10)), "47959b04"),
                ("lsl", 32, S.IMMEDIATE, P.MERGE, (z(7), p(5), z(7), imm(31)), "e7974304"),
                ("asr", 64, S.IMMEDIATE, P.MERGE, (z(7), p(5), z(7), imm(64)), "07948004"),
                ("mla", 32, S.MULTIPLY, P.MERGE, (z(7), p(5), z(8), z(10)), "07558a04"),
                ("mad", 32, S.MULTIPLY, P.MERGE, (z(7), p(5), z(8), z(10)), "47d58804"),
                ("sel", 32, S.INDEPENDENT, P.SELECT, (z(7), p(15), z(8), z(10)), "07fdaa05"),
                ("histcnt", 32, S.INDEPENDENT, P.ZERO, (z(7), p(5), z(8), z(10)), "07d5aa45"),
                ("clasta", 32, S.TIED, P.FILTER, (z(7), p(5), z(7), z(10)), "4795a805")):
            form = v.arm_sve_arithmetic_select(name, bits, shape)
            result = v.arm_sve_make(profile, form, *args, ip=0x40)
            self.assertEqual(result.encode(), bytes.fromhex(expected))
            self.assertEqual(result.arm_sve_info().policy, policy)
            self.assertEqual(v.arm_sve_arithmetic_info(form).policy, policy)
            self.assertEqual(result.ip, 0x40)

    def test_invalid_requests(self):
        for name, bits, shape, status in (
                ("lsl", 64, S.WIDE, v.Status.UNSUPPORTED),
                ("lsl", 32, 255, v.Status.OPERAND),
                ("lsl", 128, S.TIED, v.Status.UNSUPPORTED),
                ("add", 32, S.MULTIPLY, v.Status.UNSUPPORTED),
                ("add\0", 32, S.TIED, v.Status.UNSUPPORTED)):
            with self.assertRaises(v.VarchaError) as err:
                v.arm_sve_arithmetic_select(name, bits, shape)
            self.assertEqual(err.exception.status, status)
        self.assertIsNone(v.arm_sve_arithmetic_info(v.ArmSveKind.PTRUE.form(32)))
        profile = v.Profile.named(v.Target.ARM, "a64-sve")
        code = v.arm_sve_arithmetic_select("lsl", 32, S.IMMEDIATE)
        for args in ((z(0), p(1), z(1), imm(3)), (z(0), p(1), z(0), imm(32)),
                     (z(0), p(8), z(0), imm(3)), (z(0), p(1), z(0), z(3))):
            with self.assertRaises(v.VarchaError):
                v.arm_sve_make(profile, code, *args)
