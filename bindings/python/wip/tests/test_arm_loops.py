"""Thumb low-overhead loops and deferred branch metadata in the installed ABI."""
import unittest
from dataclasses import replace

import varcha as v


class TestLoops(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32-mve")
        self.base = replace(self.p, options=2, extensions_hi=v.profile_extensions_hi(v.Target.ARM)["v8.1m"])

    def test_inventory(self):
        forms = v.arm_loop_examples()
        self.assertEqual(len(forms), 19)
        count = 0
        for key, example in forms.items():
            built = v.arm_loop_make(self.p, key, *example.operands)
            seen = v.decode(self.p, built.encode())
            self.assertEqual(seen.code, key)
            self.assertEqual(seen.format(), example.format())
            self.assertEqual(seen.replay(), example.encode())
            info = seen.arm_loop_info()
            self.assertEqual(info, built.arm_loop_info())
            self.assertFalse(info.constrained)
            base = v.decode(self.base, built.encode())
            self.assertEqual(base.available, not info.needs_mve)
            self.assertEqual(base.arm_loop_info(), info)
            if info.needs_mve:
                count += 1
                with self.assertRaises(v.VarchaError):
                    v.arm_loop_make(self.base, key, *example.operands)
            else:
                self.assertEqual(base.encode(), built.encode())
        self.assertEqual(count, 10)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("00bf")).arm_loop_info())

    def test_tail_and_conditional_writes(self):
        lr = v.Operand.reg(14)
        wls = v.arm_loop_make(self.p, 0xf020c001, lr, v.Operand.reg(2), v.Operand.target(12))
        self.assertEqual(wls.encode(), bytes.fromhex("22f005c0"))
        x = wls.arm_loop_info()
        self.assertEqual((x.gpr_read, x.gpr_written, x.conditional_gpr_write), (4, 1 << 14, 1 << 14))
        self.assertEqual((x.element_bits, x.ltpsize_write, x.conditional_ltpsize_write), (32, 2, True))
        self.assertEqual(wls.with_operand(1, lr).arm_loop_info().gpr_read, 1 << 14)
        for args in [(0, v.Operand.reg(0)), (1, v.Operand.reg(13)), (2, v.Operand.target(11))]:
            with self.assertRaises(v.VarchaError):
                wls.with_operand(*args).arm_loop_info()
        tail = v.arm_loop_make(self.p, 0xf00fe001, origin=v.Cursor(a=8))
        self.assertEqual(tail.format(), "lctpeq")
        self.assertEqual(tail.arm_loop_info().cache, v.ArmLoopCache.CLEAR_LOOP)
        self.assertTrue(tail.arm_loop_info().conditional_ltpsize_write)
        self.assertEqual(tail.arm_loop_info().ltpsize_write, 4)
        with self.assertRaises(v.VarchaError):
            v.arm_loop_make(self.p, wls.code, *wls.operands, origin=v.Cursor(a=8))

    def test_deferred_branch(self):
        i = v.decode(self.p, bytes.fromhex("00f109e0"))
        self.assertEqual(i.flow, v.Flow.NEXT)
        self.assertEqual(i.arm_loop_info().cache, v.ArmLoopCache.FUTURE)
        self.assertTrue(i.arm_loop_info().cache_read)
        r = i.render(symbols={8: "fallback", 20: "jump", 10: "skip"})
        self.assertEqual(r.text, "bfcsel fallback, jump, skip, eq")
        self.assertEqual([t.operand for t in r.tokens if t.role == v.TokenRole.SYMBOL], [0, 1, 2])
        self.assertEqual(r.tokens[-1].role, v.TokenRole.KEYWORD)
        self.assertEqual(r.tokens[-1].operand, 3)
        for idx, operand in [(0, v.Operand.target(4)), (2, v.Operand.target(14)), (3, v.Operand.imm(14))]:
            with self.assertRaises(v.VarchaError):
                i.with_operand(idx, operand).arm_loop_info()
        bfx = v.decode(self.p, bytes.fromhex("62f101e0"))
        self.assertTrue(bfx.arm_loop_info().set_bti)
        self.assertFalse(bfx.with_operand(1, v.Operand.reg(14)).arm_loop_info().set_bti)
        link = v.decode(self.p, bytes.fromhex("72f101e0")).arm_loop_info()
        self.assertEqual((link.gpr_read, link.gpr_written, link.link_bytes), (4, 0, 2))

    def test_constrained(self):
        for hexbytes in ("4df001c0", "0ff001e8", "00f003e8"):
            i = v.decode(self.p, bytes.fromhex(hexbytes))
            self.assertFalse(i.available)
            if hexbytes == "00f003e8":
                self.assertIsNone(i.arm_loop_info())
                self.assertTrue(i.arm_mve_info().constrained)
            else:
                self.assertTrue(i.arm_loop_info().constrained)
            self.assertEqual(i.replay(), bytes.fromhex(hexbytes))
            with self.assertRaises(v.VarchaError):
                i.encode()
        i = v.decode(self.p, bytes.fromhex("4df001c0"))
        with self.assertRaises(v.VarchaError):
            i.with_operand(1, v.Operand.reg(3)).arm_loop_info()
