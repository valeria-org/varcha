"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import unittest
from varcha import (
    ARM_ATOMIC_SBO, ArmAtomicInfo, ArmAtomicOperation as Op, ArmAtomicOrder as Order,
    Decoder, Instruction, Operand, Profile, Status, Target, VarchaError, decode, profile_options,
)


class TestArmAtomic(unittest.TestCase):
    def test_aarch32_pairs_and_profiles(self):
        expected = ArmAtomicInfo(Op.LOAD_EXCLUSIVE, Order.ACQUIRE, Order.ACQUIRE,
                                 32, 2, False, False, 0)
        arm, thumb = Profile(Target.ARM, 32), Profile(Target.ARM, 16)
        a = decode(arm, bytes.fromhex("9f2eb411"))
        self.assertEqual(a.arm_atomic_info(), expected)
        self.assertEqual(a.format(), "ldaexdne r2, r3, [r4]")
        self.assertEqual(a.effects.read, 4)
        self.assertEqual(a.operands[2].value.width, 64)
        with self.assertRaises(VarchaError):
            a.with_operand(1, Operand.reg(11)).encode()
        data = bytes.fromhex("d4e8ff3b")
        t = decode(thumb, data)
        self.assertEqual(t.arm_atomic_info(), expected)
        self.assertEqual(t.format(), "ldaexd r3, r11, [r4]")
        self.assertEqual(t.encode(), data)
        unavailable = decode(Profile(Target.ARM, 16, self.bits["m-profile"]), data)
        self.assertFalse(unavailable.available)
        self.assertEqual(unavailable.arm_atomic_info(), expected)
        self.assertEqual(unavailable.replay(), data)
        with self.assertRaises(VarchaError) as err:
            unavailable.encode()
        self.assertEqual(err.exception.status, Status.PROFILE)

    def test_thumb_predicate_state(self):
        data = bytes.fromhex("0cbf 5de8ff1f c2e8d97f")
        it, load, store = Decoder(Profile(Target.ARM, 16), data)
        self.assertIsNone(it.arm_atomic_info())
        self.assertEqual(load.format(), "ldrexeq r1, [sp, #1020]")
        self.assertEqual(store.format(), "stlexhne r9, r7, [r2]")
        self.assertEqual(load.arm_atomic_info().order, Order.RELAXED)
        self.assertEqual(store.arm_atomic_info().order, Order.RELEASE)
        self.assertTrue(store.arm_atomic_info().conditional_write)
        self.assertEqual((load.effects.read, store.effects.read), (4, 4))
        self.assertEqual(it.encode() + load.encode() + store.encode(), data)
