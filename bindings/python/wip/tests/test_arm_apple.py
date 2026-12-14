"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import unittest
from varcha import (
    ArmAmxAccess, ArmAmxBank, ArmAmxEffects, ArmAmxTransfer, ArmSystemRegister,
    Operand, Profile, Status, Target, VarchaError, decode, profile_options,
)


class TestAppleArm(unittest.TestCase):
    def test_selectors(self):
        raw = bytes.fromhex("00 f0 39 d5")
        plain = decode(Target.ARM, raw)
        m1 = decode(self.p, raw)
        self.assertEqual(plain.operands, m1.operands)
        self.assertEqual(plain.format(), "mrs x0, s3_1_c15_c0_0")
        self.assertEqual(m1.format(), "mrs x0, pmcr0_el1")
        self.assertEqual(m1.render(aliases=False).text, plain.format())
        self.assertEqual(m1.encode(), raw)
        reg_id = m1.operands[1].value
        self.assertIsNone(ArmSystemRegister.from_id(reg_id).name)
        reg = ArmSystemRegister.from_id(reg_id, profile=m1.profile)
        self.assertEqual(reg.name, "pmcr0_el1")
        self.assertEqual(reg, ArmSystemRegister.from_fields(3, 1, 15, 0, 0, profile=self.p))
        self.assertEqual(ArmSystemRegister.from_fields(
            3, 4, 15, 5, 0, read=False, profile=self.p).name, "amx_ctx_el1")
        self.assertIsNone(m1.arm_amx_effects())
        self.assertIsNone(m1.arm_amx_transfer(0))
        for bad in (Profile.default(Target.X86), Profile(Target.ARM, 32),
                    Profile(Target.ARM, 64, profile_options(Target.ARM)['m-profile']),
                    Profile(Target.ARM, 64, extensions=1 << 63)):
            with self.assertRaises(VarchaError) as err:
                ArmSystemRegister.from_id(reg_id, profile=bad)
            self.assertEqual(err.exception.status, Status.PROFILE)
