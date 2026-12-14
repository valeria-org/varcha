"""A64 ordered pairs, writeback and floating-point transfers."""
from dataclasses import replace
import unittest

import varcha as v


class Ordered(unittest.TestCase):
    def setUp(self):
        self.base = v.Profile.named(v.Target.ARM, "a64")
        self.p = replace(self.base, extensions=v.profile_extensions(v.Target.ARM)["lrcpc3"])

    def test_examples(self):
        examples = v.arm_ordered_examples()
        self.assertEqual(len(examples), 27)
        for code, example in examples.items():
            with self.subTest(code=hex(code)):
                p = example.profile
                self.assertFalse(example.bytes)
                explicit = v.arm_ordered_make(p, code, *example.operands)
                i = v.decode(p, example.encode())
                self.assertEqual(i.bytes, explicit.encode(0x1000))
                self.assertEqual(i.format(), explicit.format())
                self.assertEqual(i.arm_ordered_info(), explicit.arm_ordered_info())
                disabled = v.decode(self.base, i.bytes)
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_ordered_info(), i.arm_ordered_info())
                with self.assertRaises(v.VarchaError) as err:
                    v.arm_ordered_make(self.base, code, *example.operands)
                self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_lscp(self):
        p = replace(self.base, extensions=v.profile_extensions(v.Target.ARM)["lscp"])
        order = v.ArmAtomicOrder
        for word, mnemonic, mode in [
            ("e05b01d9", "stlp", order.RELEASE),
            ("e05b41d9", "ldap", order.ACQUIRE),
            ("e07b41d9", "ldapp", order.ACQUIRE_PC),
        ]:
            with self.subTest(mnemonic=mnemonic):
                raw = bytes.fromhex(word)
                i = v.decode(p, raw)
                self.assertTrue(i.available)
                self.assertFalse(v.decode(self.p, raw).available)
                self.assertEqual(i.format(), f"{mnemonic} x0, x1, [sp]")
                e = i.arm_ordered_info()
                self.assertEqual((e.order, e.effective_order), (mode, mode))
                self.assertEqual((e.elements, e.element_bits), (2, 64))
                self.assertFalse(e.tagchecked or e.writeback)
                self.assertEqual(v.arm_ordered_make(p, i.code, *i.operands).encode(), raw)
        dup = v.decode(p, bytes.fromhex("e05b40d9"))
        self.assertTrue(dup.arm_ordered_info().constrained)
        self.assertFalse(dup.available)

    def test_registers(self):
        i = v.decode(self.p, bytes.fromhex("e00b41d9"))
        self.assertEqual(i.format(), "ldiapp x0, x1, [sp], #16")
        e = i.arm_ordered_info()
        self.assertEqual(e.order, v.ArmAtomicOrder.ACQUIRE_PC)
        self.assertEqual((e.elements, e.element_bits, e.writeback), (2, 64, True))
        self.assertEqual((e.gpr_read, e.gpr_written), (1 << 31, 1 << 31 | 3))
        self.assertTrue(e.tagchecked)
        conflict = v.decode(self.p, bytes.fromhex("200841d9"))
        self.assertFalse(conflict.available)
        self.assertTrue(conflict.arm_ordered_info().constrained)
        with self.assertRaises(v.VarchaError) as err:
            v.arm_ordered_make(self.p, conflict.code, *conflict.operands)
        self.assertEqual(err.exception.status, v.Status.OPERAND)
        discarded = v.decode(self.p, bytes.fromhex("3f08c099"))
        self.assertEqual(discarded.arm_ordered_info().effective_order, v.ArmAtomicOrder.ACQUIRE_PC)
        self.assertEqual(discarded.arm_ordered_info().gpr_written, 2)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("1f2003d5")).arm_ordered_info())

    def test_vector_and_lane(self):
        i = v.decode(self.p, bytes.fromhex("2084414d"))
        e = i.arm_ordered_info()
        self.assertEqual((e.vector_read, e.vector_written), (1, 1))
        args = i.operands[:3]
        lower = v.arm_ordered_make(self.p, i.code, *args, v.Operand.imm(0))
        self.assertEqual(lower.encode().hex(), "2084410d")
        with self.assertRaises(v.VarchaError):
            v.arm_ordered_make(self.p, i.code, *args, v.Operand.imm(2))
        q = v.decode(self.p, bytes.fromhex("e00bd01d"))
        self.assertEqual(q.format(), "ldapur q0, [sp, #-256]")
        self.assertEqual(q.arm_ordered_info().element_bits, 128)
        self.assertFalse(q.arm_ordered_info().tagchecked)
