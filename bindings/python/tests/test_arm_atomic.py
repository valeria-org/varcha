"""Arm ordering, operands, availability and exact replay through the C ABI."""
import unittest

from varcha import (
    ARM_ATOMIC_SBO, ArmAtomicInfo, ArmAtomicOperation as Op, ArmAtomicOrder as Order,
    Decoder, Instruction, Operand, Profile, Status, Target, VarchaError, decode, profile_options,
)


class TestArmAtomic(unittest.TestCase):
    def setUp(self):
        self.full = Profile.named(Target.ARM, "a64-atomics")
        self.bits = profile_options(Target.ARM)

    def test_feature_gates_and_exact_replay(self):
        for raw, text, feature, op, order, bits, count, conditional in (
                ("06fd6448", "caspal x4, x5, x6, x7, [x8]", "lse",
                 Op.COMPARE_SWAP, Order.ACQ_REL, 64, 2, True),
                ("e380e519", "swppal x3, x5, [x7]", "lse128",
                 Op.SWAP, Order.ACQ_REL, 64, 2, False),
                ("857c9f48", "stllrh w5, [x4]", "lor",
                 Op.STORE, Order.LIMITED_RELEASE, 16, 1, False),
                ("83c0bff8", "ldapr x3, [x4]", "lrcpc",
                 Op.LOAD, Order.ACQUIRE_PC, 64, 1, False),
                ("85308199", "ldapursw x5, [x4, #19]", "lrcpc2",
                 Op.LOAD_SIGNED_DOUBLE, Order.ACQUIRE_PC, 32, 1, False)):
            data = bytes.fromhex(raw)
            expected = ArmAtomicInfo(op, order, order, bits, count, conditional, False,
                                     self.bits[feature])
            disabled = decode(Target.ARM, data)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.arm_atomic_info(), expected)
            self.assertEqual(disabled.replay(), data)
            with self.assertRaises(VarchaError) as err:
                disabled.encode()
            self.assertEqual(err.exception.status, Status.PROFILE)
            i = decode(self.full, data)
            self.assertTrue(i.available)
            self.assertEqual(i.arm_atomic_info(), expected)
            self.assertEqual(i.format(), text)
            self.assertEqual(i.encode(0x200), data)

    def test_exclusives_and_non_atomic(self):
        pair = decode(Target.ARM, bytes.fromhex("e59822c8"))
        self.assertEqual(pair.arm_atomic_info(), ArmAtomicInfo(
            Op.STORE_EXCLUSIVE, Order.RELEASE, Order.RELEASE, 64, 2, True, False, 0))
        self.assertEqual((pair.effects.reads, pair.effects.writes), (6, 9))
        self.assertIsNone(decode(Target.ARM, bytes.fromhex("1f2003d5")).arm_atomic_info())
        self.assertIsNone(decode(Target.X86, b"\x90").arm_atomic_info())

    def test_ordered_loads_keep_acquire_when_discarded(self):
        for raw, order in [
            ("5ffcdfc8", Order.ACQUIRE), ("5ffc5f08", Order.ACQUIRE),
            ("5f7cdf48", Order.LIMITED_ACQUIRE), ("5fc0bff8", Order.ACQUIRE_PC),
            ("5f008099", Order.ACQUIRE_PC),
        ]:
            i = decode(self.full, bytes.fromhex(raw))
            e = i.arm_atomic_info()
            self.assertEqual((e.order, e.effective_order), (order, order))
            self.assertEqual(i.with_operand(0, Operand.reg(i.operands[0].value - 1))
                             .arm_atomic_info().effective_order, order)

    def test_alias_and_order_after_edit(self):
        alias = decode(self.full, bytes.fromhex("ff036378"))
        self.assertEqual(alias.format(), "staddlh w3, [sp]")
        self.assertEqual(alias.render(aliases=False).text, "ldaddlh w3, wzr, [sp]")
        self.assertEqual(alias.arm_atomic_info().operation, Op.ADD)
        discard = decode(self.full, bytes.fromhex("ff03e3f8"))
        self.assertEqual(discard.format(), "ldaddal x3, xzr, [sp]")
        self.assertEqual(discard.arm_atomic_info().order, Order.ACQ_REL)
        self.assertEqual(discard.arm_atomic_info().effective_order, Order.RELEASE)
        keep = discard.with_operand(1, Operand.reg(34))
        self.assertEqual(keep.arm_atomic_info().effective_order, Order.ACQ_REL)

    def test_constrained_structures(self):
        for raw, modifiers in (("830040c8", ARM_ATOMIC_SBO), ("407c00c8", 0)):
            data = bytes.fromhex(raw)
            i = decode(Target.ARM, data)
            self.assertFalse(i.available)
            self.assertTrue(i.arm_atomic_info().constrained)
            self.assertEqual(i.modifiers, modifiers)
            self.assertEqual(i.replay(), data)
            with self.assertRaises(VarchaError) as err:
                i.encode()
            self.assertEqual(err.exception.status, Status.PROFILE)
        original = decode(Target.ARM, bytes.fromhex("830040c8"))
        repaired = Instruction.build(original.profile, original.code, *original.operands)
        self.assertEqual(repaired.encode(), bytes.fromhex("837c5fc8"))
        self.assertFalse(repaired.arm_atomic_info().constrained)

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
