"""Indexed SVE permutations and mask immediates through the public package."""

from dataclasses import replace
import unittest

import varcha as v

S = v.ArmSvePermShape
imm = v.Operand.imm


class SvePermutations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64-sve")
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.full = replace(v.Profile.named(v.Target.ARM, "a64-sve2"),
                           extensions=cls.ext["sve2p1"])

    def test_examples(self):
        forms = v.arm_sve_perm_examples()
        self.assertEqual(len(forms), 90)
        for key, i in forms.items():
            with self.subTest(key=hex(key)):
                f = v.arm_sve_perm_info(key)
                self.assertEqual(v.arm_sve_perm_select(i.mnemonic.upper(), f.element_bits,
                                                       f.shape), key)
                self.assertIsNone(v.arm_sve_perm_info(key | 1))
                built = v.arm_sve_make(i.profile, key, *i.operands, ip=4)
                self.assertEqual(built.encode(), key.to_bytes(4, "little"))
                self.assertEqual(built.arm_sve_info(f.minimum_vl_bits), i.arm_sve_info())
                self.assertEqual(v.decode(i.profile, built.encode()).operands, i.operands)
        for shape in [S.PLAIN, 255]:
            with self.assertRaises(v.VarchaError):
                v.arm_sve_perm_select("pmov", 8, shape)

    def test_alternative_and_length(self):
        op = v.arm_sve_perm_select("trn2", 128)
        f = v.arm_sve_perm_info(op)
        self.assertEqual(f.alternative_extensions, self.ext["sve-perm256"])
        self.assertEqual(f.minimum_vl_bits, 256)
        raw = bytes.fromhex("9f1cbe05")
        self.assertFalse(v.decode(self.full, raw).available)
        p = replace(self.base, extensions=f.alternative_extensions)
        i = v.arm_sve_make(p, op, v.arm_z(31), v.arm_z(4), v.arm_z(30))
        self.assertEqual(i.encode(), raw)
        self.assertEqual(i.arm_sve_info(256).vector_read, (1 << 30) | 16)
        with self.assertRaises(v.VarchaError):
            i.arm_sve_info(128)
        self.assertFalse(v.decode(p, bytes.fromhex("41e4e464")).available)

    def test_wrap_and_predicate_insert(self):
        op = v.arm_sve_perm_select("splice", 64, S.CONSTRUCTIVE)
        i = v.arm_sve_make(self.full, op, v.arm_z(13), v.arm_p(6), v.arm_z(31), imm(2))
        self.assertEqual(i.format(), "splice z13.d, p6, {z31.d, z0.d}")
        self.assertEqual(i.encode(), bytes.fromhex("ed9bed05"))
        self.assertEqual(i.arm_sve_info().vector_read, 0x80000001)
        self.assertEqual(i.arm_sve_info().vector_written, 1 << 13)
        with self.assertRaises(v.VarchaError):
            i.with_operand(3, imm(1)).encode()
        move = v.arm_sve_perm_select("pmov", 64, S.TO_VECTOR)
        i = v.arm_sve_make(self.full, move, v.arm_z(28), v.arm_p(14), imm(0))
        self.assertEqual(i.arm_sve_info().vector_read, 0)
        edited = i.with_operand(2, imm(7))
        self.assertEqual(edited.format(), "pmov z28[7], p14.d")
        self.assertEqual(edited.arm_sve_info().vector_read, 1 << 28)
        self.assertEqual(edited.encode(), bytes.fromhex("dc39ef05"))
        with self.assertRaises(v.VarchaError):
            i.with_operand(2, imm(8)).encode()

    def test_masks_and_vector_adr(self):
        op = v.arm_sve_perm_select("orr", 16)
        i = v.arm_sve_make(self.base, op, v.arm_z(2), v.arm_z(2), imm(0xf0ff))
        self.assertEqual(i.encode(), bytes.fromhex("62250005"))
        self.assertEqual(i.format(), "orr z2.h, z2.h, #0xf0ff")
        for slot, operand in [(1, v.arm_z(1)), (2, imm(0x5555)), (2, imm(0xffff))]:
            with self.assertRaises(v.VarchaError):
                i.with_operand(slot, operand).encode()
        op = v.arm_sve_perm_select("adr", 64, S.UXTW)
        i = v.arm_sve_make(self.base, op, v.arm_z(3), v.arm_z(29), v.arm_z(31), imm(3))
        self.assertEqual(i.encode(0x4000), bytes.fromhex("a3af7f04"))
        self.assertEqual(i.format(), "adr z3.d, [z29.d, z31.d, uxtw #3]")
        m = i.arm_sve_info(512)
        self.assertEqual(m.address, v.ArmSveAddress.NONE)
        self.assertIsNone(m.transfer_bytes)
        self.assertEqual((m.extend, m.address_bits, m.immediate_shift),
                         (v.ArmSveExtend.UXTW, 64, 3))
