"""Check A64 scalable views through the installed engine."""
from dataclasses import replace
import unittest

from varcha import (ArmSveAddress, ArmSveExtend, ArmSveKind, ArmSvePolicy, Operand, Profile, Status, Target,
                    VarchaError, arm_p, arm_sve_make, arm_z, decode, profile_extensions, profile_options)


class Scalable(unittest.TestCase):
    def setUp(self):
        self.base = Profile.named(Target.ARM, "a64-sve")
        self.full = Profile.named(Target.ARM, "a64-sve2")

    def test_feature_and_arrangement(self):
        raw = bytes.fromhex("5f04c345")
        basic = decode(self.base, raw)
        self.assertFalse(basic.available)
        m = basic.arm_sve_info()
        self.assertEqual(m.element_bits, (64, 32, 32, 0))
        self.assertEqual(m.feature, profile_options(Target.ARM)["sve2"])
        self.assertEqual(m.vector_written, 1 << 31)
        self.assertEqual(m.vector_read, 12)
        self.assertEqual(m.address, ArmSveAddress.NONE)
        self.assertIsNone(m.footprint)
        self.assertEqual(basic.replay(), raw)
        with self.assertRaises(VarchaError) as err:
            arm_sve_make(self.base, basic.code, *basic.operands)
        self.assertEqual(err.exception.status, Status.PROFILE)
        op = ArmSveKind.SADDLT.form(64)
        self.assertEqual(op, basic.code)
        i = arm_sve_make(self.full, op, arm_z(31), arm_z(2), arm_z(3), ip=0x1000)
        self.assertEqual(i.ip, 0x1000)
        self.assertEqual(i.encode(), raw)
        self.assertEqual(i.arm_sve_info(), m)
        self.assertEqual(i.format(), "saddlt z31.d, z2.s, z3.s")
        self.assertIsNone(decode(self.full, bytes.fromhex("1f2003d5")).arm_sve_info())

    def test_streaming_fexpa(self):
        sme2 = Profile.named(Target.ARM, "a64-sme2")
        bit = profile_extensions(Target.ARM)["ssve-fexpa"]
        self.assertEqual(bit, 1 << 62)
        streaming = replace(sme2, extensions=bit)
        with self.assertRaises(VarchaError) as err:
            ArmSveKind.FEXPA.form(8)
        self.assertEqual(err.exception.status, Status.OPERAND)
        for width, raw in [(16, "3fb86004"), (32, "3fb8a004"), (64, "3fb8e004")]:
            word = bytes.fromhex(raw)
            op = ArmSveKind.FEXPA.form(width)
            disabled = decode(sme2, word)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.code, op)
            self.assertEqual(disabled.replay(), word)
            info = disabled.arm_sve_info()
            self.assertEqual((info.feature, info.extensions), (self.base.options, 0))
            self.assertEqual((info.streaming_feature, info.streaming_extensions),
                             (sme2.options, bit))
            with self.assertRaises(VarchaError) as err:
                arm_sve_make(sme2, op, arm_z(31), arm_z(1))
            self.assertEqual(err.exception.status, Status.PROFILE)
            for profile in (streaming, self.base, self.full):
                self.assertEqual(decode(profile, word).encode(), word)
                self.assertEqual(arm_sve_make(profile, op, arm_z(31), arm_z(1)).encode(), word)

    def test_matrix_features_and_rotation(self):
        opts = profile_options(Target.ARM)
        for raw, feature in [("41e4a464", "f32mm"), ("41e4e464", "f64mm"), ("e3a88a64", "bf16")]:
            word = bytes.fromhex(raw)
            i = decode(self.full, word)
            self.assertFalse(i.available)
            self.assertEqual(i.arm_sve_info().feature, opts["sve"] | opts[feature])
            p = replace(self.full, options=opts["sve2"] | opts[feature])
            self.assertEqual(arm_sve_make(p, i.code, *i.operands).encode(), word)
        i = decode(self.base, bytes.fromhex("207c8264"))
        self.assertEqual(len(i.operands), 5)
        self.assertEqual(i.operands[-1].value, 270)
        self.assertEqual(arm_sve_make(self.base, i.code, *i.operands).encode(), i.replay())

    def test_scattered_addresses(self):
        i = decode(self.full, bytes.fromhex("e624e8c4"))
        detail = i.arm_sve_info(512)
        self.assertEqual(detail.address, ArmSveAddress.VECTOR_OFFSET)
        self.assertEqual(detail.extend, ArmSveExtend.SXTW)
        self.assertTrue(detail.signed_load and detail.first_fault)
        self.assertEqual((detail.address_bits, detail.memory_bits), (64, 16))
        self.assertIsNone(detail.footprint)
        self.assertIsNone(detail.byte_offset)
        self.assertEqual(detail.transfer_bytes, 16)
        self.assertIsNone(i.arm_sve_info().transfer_bytes)
        self.assertEqual(arm_sve_make(self.full, i.code, *i.operands).encode(), i.replay())
        nt = decode(self.full, bytes.fromhex("61a80485")).arm_sve_info(128)
        self.assertEqual(nt.address, ArmSveAddress.VECTOR_SCALAR)
        self.assertTrue(nt.non_temporal)
        self.assertEqual(nt.transfer_bytes, 16)

    def test_memory(self):
        group = decode(self.full, bytes.fromhex("3ef1f8e4"))
        for vl in range(128, 2049, 128):
            s = group.arm_sve_info(vl)
            self.assertEqual(s.address, ArmSveAddress.SCALED)
            self.assertEqual(s.vector_read, 0xc0000003)
            self.assertEqual(s.registers, 4)
            self.assertEqual(s.footprint, vl // 2)
            self.assertEqual(s.transfer_bytes, s.footprint)
            self.assertEqual(s.byte_offset, -4 * vl)
        self.assertIsNone(group.arm_sve_info().byte_offset)
        self.assertEqual(arm_sve_make(self.full, group.code, *group.operands).encode(), group.replay())
        for vl in [1, 127, 129, 2176]:
            with self.assertRaises(VarchaError) as err:
                group.arm_sve_info(vl)
            self.assertEqual(err.exception.status, Status.OPERAND)
        whole = decode(self.full, bytes.fromhex("ef03a085")).arm_sve_info(256)
        self.assertEqual((whole.footprint, whole.byte_offset), (4, -1024))
        first = decode(self.full, bytes.fromhex("9f7d62a5")).arm_sve_info(128)
        self.assertTrue(first.ffr_read and first.ffr_written and first.first_fault)
        self.assertEqual(first.address, ArmSveAddress.SCALAR)
        self.assertIsNone(first.byte_offset)
        self.assertEqual(first.gpr_read, (1 << 12) | 4)

    def test_explicit_predicate_policies(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+sve -show-encoding.
        merge, zero = ArmSvePolicy.MERGE, ArmSvePolicy.ZERO
        for kind, policy, expected in (
                (ArmSveKind.BRKA_MERGE, merge, "567c1025"),
                (ArmSveKind.BRKA_ZERO, zero, "467c1025"),
                (ArmSveKind.BRKB_MERGE, merge, "567c9025"),
                (ArmSveKind.BRKB_ZERO, zero, "467c9025")):
            item = arm_sve_make(self.base, kind.form(8), arm_p(6), arm_p(15), arm_p(2))
            self.assertEqual(item.encode(), bytes.fromhex(expected))
            info = item.arm_sve_info()
            self.assertEqual(info.policy, policy)
            self.assertEqual(info.predicate_read, 0x8044 if policy == merge else 0x8004)
            self.assertEqual(info.predicate_written, 1 << 6)
            for width in (0, 16, 32, 64):
                with self.assertRaises(VarchaError) as err:
                    kind.form(width)
                self.assertEqual(err.exception.status, Status.OPERAND)

    def test_predicated_signed_immediate(self):
        merge, zero = ArmSvePolicy.MERGE, ArmSvePolicy.ZERO
        for kind, size, policy, expected in (
                (ArmSveKind.CPY_IMM_ZERO_LSL8, 64, zero, "283fd905"),
                (ArmSveKind.CPY_IMM_MERGE_LSL8, 16, merge, "287f5905"),
                (ArmSveKind.CPY_IMM_ZERO, 32, zero, "281f9905"),
                (ArmSveKind.CPY_IMM_MERGE, 8, merge, "285f1905")):
            item = arm_sve_make(self.base, kind.form(size), arm_z(8), arm_p(9), Operand.signed(-7))
            self.assertEqual(item.encode(), bytes.fromhex(expected))
            info = item.arm_sve_info()
            self.assertEqual(info.policy, policy)
            self.assertEqual(info.vector_read, 256 if policy == merge else 0)
            self.assertEqual(info.vector_written, 256)
            for bad in (-129, 128, -1792):
                with self.assertRaises(VarchaError):
                    arm_sve_make(self.base, kind.form(size), arm_z(8), arm_p(9), Operand.signed(bad))
        for kind in (ArmSveKind.CPY_IMM_ZERO_LSL8, ArmSveKind.CPY_IMM_MERGE_LSL8):
            with self.assertRaises(VarchaError) as err:
                kind.form(8)
            self.assertEqual(err.exception.status, Status.OPERAND)

    def test_predicates_and_ties(self):
        code = ArmSveKind.ADD_MERGE.form(32)
        z, p, a = arm_z(7), arm_p(5), arm_z(10)
        i = arm_sve_make(self.base, code, z, p, z, a)
        self.assertEqual(i.encode(), bytes.fromhex("47158004"))
        m = i.arm_sve_info()
        self.assertEqual((m.policy, m.predicate_read), (ArmSvePolicy.MERGE, 32))
        self.assertEqual(m.vector_read, 128 | 1024)
        edited = replace(i, operands=(z, arm_p(7), z, arm_z(13)))
        self.assertEqual(edited.arm_sve_info().vector_read, 128 | 8192)
        for args in [(z, p, a, a), (z, arm_p(8), z, a), (z, p, a), (z, p, z, a, z, a)]:
            with self.assertRaises(VarchaError):
                arm_sve_make(self.base, code, *args)
        for select in [lambda: arm_p(16), lambda: arm_z(32), lambda: ArmSveKind.SADDLT.form(8)]:
            with self.assertRaises(VarchaError):
                select()
