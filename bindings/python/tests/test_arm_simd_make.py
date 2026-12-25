"""A64 canonical numeric assembly from typed operands, with no source bytes."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
imm, reg = v.Operand.imm, v.Operand.reg


def mem(**fields):
    return v.Operand.mem(v.Memory(**fields))


class SimdAssembly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        cls.crypto = v.Profile.named(v.Target.ARM, "a64-crypto-ext")
        cls.options = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def check(self, fn, profile, code, args, word, text):
        item = fn(profile, code, *args, ip=0x1000)
        data = word.to_bytes(4, "little")
        self.assertEqual((item.bytes, item.ip, item.advance), (b"", 0x1000, 4))
        self.assertEqual((item.code, item.operands), (code, args))
        self.assertTrue(item.available)
        self.assertEqual(item.format(), text)
        self.assertEqual(item.render().text, text)
        self.assertEqual(item.encode(), data)
        decoded = v.decode(profile, data, ip=0x1000)
        self.assertEqual(item.effects, decoded.effects)
        self.assertEqual(item.modifiers, decoded.modifiers)
        self.assertEqual(item.arm_vector_effects(), decoded.arm_vector_effects())
        self.rejected(v.Status.CONTEXT, item.replay)
        return item

    def test_arithmetic_lanes_and_wrapping_table(self):
        args = tuple(F.V4S.reg(k) for k in range(3))
        make = v.arm_simd_make
        add = self.check(make, self.base, 0x4ea08400, args,
                         0x4ea28420, "add v0.4s, v1.4s, v2.4s")
        self.assertEqual(add.arm_vector_effects(), v.ArmVectorEffects(6, 1, 0, 0))
        self.rejected(v.Status.OPERAND, make, self.base, add.code, *([F.V2S.reg(1)] * 3))
        self.rejected(v.Status.OPERAND, make, self.base, 0x4ea28420, *args)
        fma = self.check(make, self.base, 0x4f801000, (*args, imm(3)),
                         0x4fa21820, "fmla v0.4s, v1.4s, v2.s[3]")
        self.assertEqual(fma.arm_vector_effects(), v.ArmVectorEffects(7, 1, 0, 0))
        self.rejected(v.Status.RANGE, make, self.base, fma.code, *args, imm(4))
        table = self.check(make, self.base, 0x4e000000,
                           (F.V16B.reg(0), F.V16B.reg(31), imm(2), F.V16B.reg(1)),
                           0x4e0123e0, "tbl v0.16b, {v31.16b, v0.16b}, v1.16b")
        self.assertEqual(table.arm_vector_effects().vector_read, 0x80000003)
        dot = self.check(make, replace(self.base, options=self.options["dotprod"]),
                         0x4e809400, (args[0], F.V16B.reg(1), F.V16B.reg(2)),
                         0x4e829420, "sdot v0.4s, v1.16b, v2.16b")
        self.rejected(v.Status.PROFILE, make, self.base, dot.code, *dot.operands)
        no_simd = replace(self.base, options=self.options["no-asimd"])
        self.rejected(v.Status.PROFILE, make, no_simd, add.code, *args)

    def test_structures_addressing_and_literal(self):
        make = v.arm_simd_make
        first = F.V16B.reg(31)
        load = self.check(make, self.base, 0x4cc0a000,
                          (first, imm(2), mem(base=35, displacement=32, width=256)),
                          0x4cdfa07f, "ld1 {v31.16b, v0.16b}, [x3], #32")
        self.assertEqual(load.arm_vector_effects(), v.ArmVectorEffects(0, 0x80000001, 8, 8))
        self.assertEqual(load.arm_load_info().read_bytes, 32)
        store = self.check(make, self.base, 0x4c80a000,
                           (first, imm(2), mem(base=35, index=36, scale=1, width=256)),
                           0x4c84a07f, "st1 {v31.16b, v0.16b}, [x3], x4")
        self.assertEqual(store.arm_vector_effects(), v.ArmVectorEffects(0x80000001, 0, 24, 8))
        lane = self.check(make, self.base, 0x0d404000,
                          (F.V8H.reg(31), imm(1), mem(base=35, width=16), imm(5)),
                          0x4d40487f, "ld1 {v31.h}[5], [x3]")
        self.assertEqual(lane.arm_vector_effects().vector_read, 1 << 31)
        self.check(make, self.base, 0xadc00000,
                   (F.Q.reg(0), F.Q.reg(1), mem(base=64, displacement=32, width=128)),
                   0xadc107e0, "ldp q0, q1, [sp, #32]!")
        self.check(make, self.base, 0x3ce0d800,
                   (F.Q.reg(1), mem(base=34, index=3, scale=16, width=128)),
                   0x3ce3d841, "ldr q1, [x2, w3, sxtw #4]")
        literal = self.check(make, self.base, 0x9c000000,
                             (F.Q.reg(0), mem(base=66, width=128, target=0x1010)),
                             0x9c000080, "ldr q0, 0x1010")
        self.assertEqual(literal.encode(0x1004), bytes.fromhex("6000009c"))
        self.rejected(v.Status.RANGE, literal.encode, 0x200000)
        self.rejected(v.Status.PROFILE, make, replace(self.base, options=self.options["no-fp"]),
                      literal.code, *literal.operands)
        self.rejected(v.Status.OPERAND, make, self.base, 0xadc00000,
                      F.Q.reg(0), F.Q.reg(0), mem(base=64, displacement=32, width=128))

    def test_crypto_and_crc(self):
        cases = [
            (0x4e284800, (F.V16B.reg(0), F.V16B.reg(1)),
             0x4e284820, "aese v0.16b, v1.16b"),
            (0x4ee0e000, (F.V1Q.reg(0), F.V2D.reg(1), F.V2D.reg(2)),
             0x4ee2e020, "pmull2 v0.1q, v1.2d, v2.2d"),
            (0xce800000, (F.V2D.reg(0), F.V2D.reg(1), F.V2D.reg(2), imm(37)),
             0xce829420, "xar v0.2d, v1.2d, v2.2d, #37"),
            (0xce408800, (F.V4S.reg(0), F.V4S.reg(1), F.V4S.reg(2), imm(3)),
             0xce42b820, "sm3tt2a v0.4s, v1.4s, v2.s[3]"),
        ]
        for code, args, word, text in cases:
            for fn in (v.arm_crypto_make, v.arm_simd_make):
                with self.subTest(operation=text, fn=fn.__name__):
                    self.check(fn, self.crypto, code, args, word, text)
                    self.rejected(v.Status.PROFILE, fn, self.base, code, *args)
        self.rejected(v.Status.RANGE, v.arm_crypto_make, self.crypto, 0xce408800,
                      F.V4S.reg(0), F.V4S.reg(1), F.V4S.reg(2), imm(4))
        self.rejected(v.Status.RANGE, v.arm_crypto_make, self.crypto, 0xce800000,
                      F.V2D.reg(0), F.V2D.reg(1), F.V2D.reg(2), imm(64))
        crc = replace(self.base, options=self.options["crc32"] | self.options["no-fp"])
        item = self.check(v.arm_crypto_make, crc, 0x1ac04800, (reg(0), reg(1), reg(2)),
                          0x1ac24820, "crc32w w0, w1, w2")
        self.assertIsNone(item.arm_vector_effects())
        self.rejected(v.Status.OPERAND, v.arm_simd_make, crc, item.code, *item.operands)
        self.rejected(v.Status.UNSUPPORTED, v.arm_crypto_make, crc, 0x1ac24820, *item.operands)
        self.rejected(v.Status.UNSUPPORTED, v.arm_crypto_make, self.crypto, 0x4ea08400)

    def test_canonical_copy_bits_and_errors(self):
        # The decoder retains the ignored bits for replay and edits.
        for raw, canonical in (("200c030e", "200c010e"), ("200c026e", "2004026e")):
            decoded = v.decode(self.base, bytes.fromhex(raw))
            self.assertNotEqual(decoded.modifiers, 0)
            self.assertEqual(decoded.encode(), bytes.fromhex(raw))
            made = v.arm_simd_make(self.base, decoded.code, *decoded.operands)
            self.assertEqual(made.modifiers, 0)
            self.assertEqual(made.encode(), bytes.fromhex(canonical))
            self.assertEqual(made.format(), decoded.format())
            self.rejected(v.Status.OPERAND, replace(made, modifiers=decoded.modifiers).arm_fp_info)
        for fn in (v.arm_simd_make, v.arm_crypto_make):
            with self.assertRaises(OverflowError):
                fn(self.base, 1 << 32)
            self.rejected(v.Status.OPERAND, fn, self.base, 0x4e284800, *([reg(1)] * 6))
            self.rejected(v.Status.UNSUPPORTED, fn, v.Profile.default(v.Target.X86), 0x4e284800)
            with patch("varcha._abi.lib", return_value=object()):
                self.rejected(v.Status.UNSUPPORTED, fn, self.base, 0x4e284800)
