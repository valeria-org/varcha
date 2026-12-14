"""A64 Read-Check-Write transfers, profile gates and discarded updates."""
import unittest

import varcha as v


class ReadCheckWrite(unittest.TestCase):
    def test_examples(self):
        base = v.Profile.named(v.Target.ARM, "a64")
        examples = v.arm_rcw_examples()
        self.assertEqual(len(examples), 64)
        combinations = set()
        for code, example in examples.items():
            with self.subTest(code=hex(code)):
                p = example.profile
                info = example.arm_rcw_info()
                self.assertEqual(info.extensions, p.extensions)
                combinations.add((info.operation, info.order, info.elements, info.soft))
                self.assertTrue(info.tagchecked and info.conditional_write)
                self.assertFalse(info.constrained)
                self.assertEqual(info.element_bits, 64)
                self.assertFalse(example.bytes)
                explicit = v.arm_rcw_make(p, code, *example.operands)
                regs = v.arm_rcw_registers(p, code, 0, 2, 4)
                self.assertEqual(explicit.encode(), regs.encode())
                i = v.decode(p, example.encode())
                self.assertEqual(i.bytes, regs.encode())
                self.assertEqual(i.format(), explicit.format())
                self.assertEqual(i.arm_rcw_info(), info)
                disabled = v.decode(base, i.bytes)
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_rcw_info(), info)
                with self.assertRaises(v.VarchaError) as err:
                    v.arm_rcw_registers(base, code, 0, 2, 4)
                self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertEqual(len(combinations), 64)

    def test_paired_cas(self):
        f = v.arm_rcw_examples()[0x19e00c00]
        i = v.arm_rcw_registers(f.profile, f.code, 30, 4, 31, ip=0x1000)
        self.assertEqual(i.format(), "rcwcaspal x30, xzr, x4, x5, [sp]")
        self.assertEqual(i.encode(0x2000).hex(), "e40ffe19")
        e = i.arm_rcw_info()
        self.assertEqual(e.operation, v.ArmAtomicOperation.COMPARE_SWAP)
        self.assertEqual(e.order, v.ArmAtomicOrder.ACQ_REL)
        self.assertEqual((e.gpr_read, e.gpr_written), (0xc0000030, 1 << 30))
        self.assertFalse(e.tagchecked)
        for args in ((1, 2, 4), (0, 31, 4), (0, 2, 32)):
            with self.assertRaises(v.VarchaError):
                v.arm_rcw_registers(f.profile, f.code, *args)
        with self.assertRaises(OverflowError):
            v.arm_rcw_registers(f.profile, f.code, 256, 2, 4)
        bad = list(i.operands)
        bad[1] = v.Operand.reg(62)
        with self.assertRaises(v.VarchaError):
            v.arm_rcw_make(f.profile, f.code, *bad)

    def test_suppressed_acquire_and_overlap(self):
        f = v.arm_rcw_examples()[0x38e09000]
        i = v.arm_rcw_registers(f.profile, f.code, 1, 31, 2)
        e = i.arm_rcw_info()
        self.assertEqual(e.operation, v.ArmAtomicOperation.CLEAR)
        self.assertEqual(e.order, v.ArmAtomicOrder.ACQ_REL)
        self.assertEqual(e.effective_order, v.ArmAtomicOrder.RELEASE)
        self.assertEqual(e.gpr_written, 0)
        f = v.arm_rcw_examples()[0x19209000]
        bad = v.decode(f.profile, bytes.fromhex("80902019"))
        self.assertFalse(bad.available)
        self.assertTrue(bad.arm_rcw_info().constrained)
        with self.assertRaises(v.VarchaError):
            v.arm_rcw_registers(f.profile, f.code, 0, 0, 4)
        self.assertIsNone(v.decode(f.profile, bytes.fromhex("1f2003d5")).arm_rcw_info())
