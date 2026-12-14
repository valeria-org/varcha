"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

from dataclasses import replace
import unittest
import varcha as v


class MemoryTagging(unittest.TestCase):
    def test_pair_and_checked_edits(self):
        f = v.arm_mte_select(Op.STGP, Mode.PRE_INDEX)
        mem = v.arm_mte_memory(f.code, 64, 32)
        item = f.make(self.single, reg(32), reg(33), mem)
        self.assertEqual(item.format(), "stgp x0, x1, [sp, #32]!")
        self.assertEqual(item.encode().hex(), "e0078169")
        self.assertEqual(item.arm_mte_info(), v.ArmMteInfo(
            f, 0x80000003, 0x80000000, Tags.STORE_ADDRESS, Block.ONE, Data.PAIR,
            False, False, False, 1, 16))
        for original in (item, item.normalized()):
            edit = original.with_operand(2, f.memory(36, -1024))
            self.assertEqual(edit.format(), "stgp x0, x1, [x4, #-1024]!")
            self.assertEqual((edit.arm_mte_info().gpr_read, edit.arm_mte_info().gpr_written), (19, 16))
            self.assertEqual(edit.normalized().arm_mte_info(), edit.arm_mte_info())
            for wrong in (replace(mem.value, width=128), replace(mem.value, target=0),
                          replace(mem.value, base=63), replace(mem.value, index=32)):
                bad = original.with_operand(2, v.Operand.mem(wrong))
                self.rejected(v.Status.OPERAND, bad.encode)
                self.rejected(v.Status.OPERAND, bad.arm_mte_info)
            self.rejected(v.Status.OPERAND, original.edit(modifiers=0).arm_mte_info)
        self.rejected(v.Status.RANGE, f.memory, 64, 1024)
        self.rejected(v.Status.ALIGNMENT, f.memory, 64, -17)
        self.rejected(v.Status.OPERAND, f.memory, 63, 0)
        self.rejected(v.Status.OPERAND, v.arm_mte_select(Op.STGM).memory, 33, 16)
        self.rejected(v.Status.OPERAND, v.arm_mte_select(Op.GMI).memory, 33)
        self.rejected(v.Status.OPERAND, v.arm_mte_select, Op.STGP)
        self.rejected(v.Status.OPERAND, v.arm_mte_select, Op.LDG, Mode.POST_INDEX)
        self.rejected(v.Status.UNSUPPORTED, v.arm_mte_from_code, f.code | 1)
        self.rejected(v.Status.PROFILE, f.make, v.Profile.named(v.Target.ARM, "a32"), *item.operands)
        with self.assertRaises(OverflowError):
            f.memory(64, 1 << 64)
        with self.assertRaises(OverflowError):
            v.arm_mte_select(257)
