"""Armv8-R AArch32 DDI0568A.b Part D and EL-dependent ordering."""

from dataclasses import replace
import unittest

import varcha as v


class ArmRProfile(unittest.TestCase):
    def setUp(self):
        opts = v.profile_extensions_hi(v.Target.ARM)
        self.r = opts["r-profile"]
        self.single = opts["r-sp-only"]
        self.a = v.Profile.named(v.Target.ARM, "a32-r")
        self.t = v.Profile.named(v.Target.ARM, "t32-r")

    def rejected(self, status, f, *args):
        with self.assertRaises(v.VarchaError) as err:
            f(*args)
        self.assertEqual(err.exception.status, status)

    def test_profiles_and_alias(self):
        for p, count, little, big in [(self.a, 30, "4cf07ff5", "f57ff04c"),
                                      (self.t, 42, "bff34c8f", "f3bf8f4c")]:
            self.assertEqual((p.extensions_hi, len(v.arm_control32_forms(p))), (self.r, count))
            for order, expected in enumerate([little, big]):
                q = replace(p, options=order)
                alias = v.arm_control32_named(q, "DFB")
                self.assertEqual(v.arm_control32_from_code(q, alias.code), alias)
                self.assertEqual(alias.allows_predicate, q.mode == 16)
                i = alias.make(q)
                self.assertEqual(i.encode().hex(), expected)
                decoded = v.decode(q, i.encode())
                self.assertEqual(decoded.replay(), i.encode())
                for item in (i, decoded):
                    self.assertEqual(item.arm_control32_form(), v.arm_control32_named(q, "dsb", 1))
                    self.assertEqual(item.operands, (v.Operand.imm(12),))
                    self.assertEqual(item.format(), "dfb")
                    self.assertEqual(item.render(aliases=False).text, "dsb #12")
                    self.assertEqual(item.arm_r_barrier(2, 0, False),
                                     v.ArmRBarrier(v.ArmRBarrierKind.DFB, 12, False, False,
                                                   v.ArmRDomain.SY, v.ArmRAccess.ALL,
                                                   v.ArmRScope.ALL_LEVELS))
                    self.assertEqual(item.arm_r_barrier(1, 3, True).scope, v.ArmRScope.SAME_VMID)
                    self.rejected(v.Status.RANGE, item.arm_r_barrier, 3, 0, True)
                    self.rejected(v.Status.RANGE, item.arm_r_barrier, 2, 4, True)
                    self.rejected(v.Status.OPERAND, item.arm_r_barrier, 2, 0, 2)
                    changed = item.with_operand(0, v.Operand.imm(4))
                    self.assertEqual(changed.format(), "dsb #4")
                    self.assertTrue(changed.arm_r_barrier(0, 0, True).reserved_option)
                    self.assertNotEqual(changed.encode(), decoded.replay())
                    self.rejected(v.Status.OPERAND, item.with_operand(0, v.Operand.imm(16)).encode)
                original = v.decode(replace(q, extensions_hi=0), i.encode())
                self.assertEqual(original.format(), "dsb #12")
                self.rejected(v.Status.PROFILE, original.arm_r_barrier, 2, 0, True)
        pred = v.arm_control32_named(self.t, "dfb").make(self.t, origin=v.Cursor(2, 8))
        self.assertEqual(pred.format(), "dfbeq")
        self.assertEqual(pred.encode().hex(), "bff34c8f")

    def test_optional_domains_and_el(self):
        dmb = v.arm_control32_named(self.a, "dmb", 1).make(self.a, v.Operand.imm(5))
        self.assertEqual(dmb.format(), "dmb nshld")
        for bsu, domain in enumerate([v.ArmRDomain.NSH, v.ArmRDomain.ISH,
                                      v.ArmRDomain.OSH, v.ArmRDomain.SY]):
            for el in [0, 1, 2]:
                b = dmb.arm_r_barrier(el, bsu, True)
                self.assertTrue(b.optional)
                self.assertFalse(b.reserved_option)
                self.assertEqual(b.domain, domain if el < 2 else v.ArmRDomain.NSH)
                self.assertEqual(b.access, v.ArmRAccess.READS)
                self.assertEqual(b.scope, v.ArmRScope.SAME_VMID if el < 2 else v.ArmRScope.EL2)
                b = dmb.arm_r_barrier(el, bsu, False)
                self.assertEqual((b.domain, b.access), (v.ArmRDomain.SY, v.ArmRAccess.ALL))
        self.assertIsNone(v.decode(self.a, bytes.fromhex("720040e1")).arm_r_barrier(2, 0, True))

    def test_unused_preserves_operands(self):
        for p, sample, name in [(self.a, "790060e1", "smc #9"), (self.t, "f9f70080", "smc #9"),
                                (self.t, "8ff70380", "dcps3")]:
            data = bytes.fromhex(sample)
            i = v.decode(p, data)
            self.assertFalse(i.available)
            self.assertEqual(i.format(), name)
            self.assertEqual(i.replay(), data)
            f = i.arm_control32_form()
            self.assertFalse(f.available)
            self.rejected(v.Status.PROFILE, f.make, p, *i.operands)
            self.rejected(v.Status.PROFILE, i.encode)
            self.assertEqual(v.decode(replace(p, extensions_hi=0), data).encode(), data)

    def test_disabled_crc_and_banked_selectors(self):
        for p, crc, sp_hyp in [(self.a, "4c4008e1", "00330fe1"), (self.t, "c8fa8cf4", "eff33083")]:
            for sample in [crc, sp_hyp]:
                raw = bytes.fromhex(sample)
                i = v.decode(p, raw)
                self.assertFalse(i.available)
                self.assertTrue(i.operands)
                self.assertEqual(i.replay(), raw)
                self.rejected(v.Status.PROFILE, i.encode)
                if sample == sp_hyp:
                    status = i.arm_status_info()
                    self.assertEqual(status.selector, 31)
                    self.rejected(v.Status.PROFILE, status.make, p, v.Operand.reg(3))
                else:
                    enabled = replace(p, options=v.profile_options(v.Target.ARM)["crc32"])
                    self.assertEqual(v.decode(enabled, raw).encode(), raw)

    def test_d16_and_reserved_combinations(self):
        for p in (self.a, self.t):
            sp = replace(p, extensions_hi=self.r | self.single)
            for word, available in [(0xee310b02, False), (0xee321a03, True),
                                    (0xed91fb03, True), (0xedd10b03, False)]:
                data = word.to_bytes(4, "little")
                if p.mode == 16:
                    data = data[2:] + data[:2]
                self.assertTrue(v.decode(p, data).available)
                i = v.decode(sp, data)
                self.assertEqual(i.available, available)
                self.assertEqual(i.replay(), data)
                if available:
                    self.assertEqual(i.encode(), data)
                else:
                    self.rejected(v.Status.PROFILE, i.encode)
        for bad in [replace(self.a, extensions_hi=self.single),
                    replace(self.a, mode=64), replace(self.t, options=2)]:
            self.rejected(v.Status.PROFILE, v.decode, bad, bytes(4))
