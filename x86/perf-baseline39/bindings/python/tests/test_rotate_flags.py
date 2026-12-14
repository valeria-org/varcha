"""Original operand, incoming carry and model-specific OF dependencies."""
import unittest

import varcha as v

P = v.X86CPU.INTEL_13900P
E = v.X86CPU.INTEL_13900E
OF = 1 << 11


def decode(raw):
    return v.decode(v.Profile.named(v.Target.X86, "x86-64"), bytes.fromhex(raw))


class RotateFlags(unittest.TestCase):
    def test_partial_and_complete(self):
        for raw in ("c0d802", "c0dc02", "40c0df02", "41c0df02"):
            i = decode(raw)
            self.assertEqual(i.effects.undefined_flags, OF)
            for cpu, mask in ((P, 128), (E, 1), (v.X86CPU.RYZEN_3900X, 1)):
                o = i.x86_observe(cpu)
                self.assertEqual((o.overflow_operand_mask, o.overflow_carry, o.overflow_invert),
                                 (mask, True, False))
                self.assertEqual(o, i.x86_observe(cpu, result=0xff))
                part = i.x86_observe(cpu, operand=mask)
                self.assertEqual((part.overflow_operand_mask, part.overflow_carry, part.overflow_invert),
                                 (0, True, True))
                part = i.x86_observe(cpu, prior=OF | 1)
                self.assertEqual((part.overflow_operand_mask, part.overflow_carry, part.overflow_invert),
                                 (mask, False, True))
                for value in (0, 1, 128, 255):
                    for carry in (0, 1):
                        o = i.x86_observe(cpu, prior=OF | carry, operand=0xab00 | value)
                        result = OF if bool(mask & value) ^ bool(carry) else 0
                        self.assertEqual((o.set, o.cleared), (result, OF ^ result))
                        self.assertEqual((o.overflow_operand_mask, o.overflow_carry, o.overflow_invert),
                                         (0, False, False))
            self.assertEqual(i.effects.undefined_flags, OF)

    def test_preservation_and_exclusions(self):
        i = decode("c0c002")
        self.assertEqual(i.x86_observe(P).from_prior, OF)
        self.assertEqual(i.x86_observe(P, prior=OF).set, OF)
        self.assertEqual(i.x86_observe(E).overflow_operand_mask, 0x60)
        self.assertEqual(i.x86_observe(E, operand=0x40).set, OF)
        self.assertIsNone(i.x86_observe(v.X86CPU.ARCHITECTURAL))
        for raw in ("c0d009", "c0c001", "c0c020", "66d3c0", "d200", "66c0c002", "c00002"):
            self.assertIsNone(decode(raw).x86_observe(E, cl=2, operand=1, prior=1))

    def test_variable_counts_and_register_overlap(self):
        rol = decode("d2c0")
        self.assertIsNone(rol.x86_observe(P))
        self.assertEqual(rol.x86_observe(P, cl=2).overflow_operand_mask, 0xc0)
        self.assertEqual(rol.x86_observe(E, cl=2).overflow_operand_mask, 0x60)
        self.assertEqual(rol.x86_observe(P, cl=2, operand=0x80, prior=0).set, OF)
        self.assertIsNone(decode("d2d8").x86_observe(E, cl=2))
        self.assertIsNotNone(decode("d2dc").x86_observe(E, cl=2))
        self.assertIsNone(decode("48d3d8").x86_observe(v.X86CPU.RYZEN_7700X, cl=2))
        self.assertIsNotNone(decode("48d3d9").x86_observe(v.X86CPU.RYZEN_7700X, cl=2))
        # ROR RCX, CL uses the known low byte of RCX. The E-core
        # expression selects bits 2 and 1, already known for CL=3.
        i = decode("48d3c9")
        self.assertEqual(i.x86_observe(E, cl=3).set, OF)
        part = i.x86_observe(P, cl=3)
        self.assertEqual((part.overflow_operand_mask, part.overflow_invert), (1 << 63, True))
        self.assertEqual(i.x86_observe(P, cl=3, operand=(1 << 63) | 3).cleared, OF)

    def test_wide_operands(self):
        for prefix, high in (("", 31), ("41", 31), ("48", 63), ("49", 63)):
            i = decode(prefix + "c1df02")
            self.assertEqual(i.x86_observe(P).overflow_operand_mask, 1 << high)
            self.assertEqual(i.x86_observe(E).overflow_operand_mask, 1)
            for cpu in (P, E):
                rule = i.x86_observe(cpu)
                self.assertTrue(rule.overflow_carry)
                self.assertEqual(i.x86_observe(cpu, prior=1, operand=rule.overflow_operand_mask).cleared, OF)
                self.assertEqual(i.x86_observe(cpu, prior=0, operand=rule.overflow_operand_mask).set, OF)
            left = decode(prefix + "c1c702")
            self.assertEqual(left.x86_observe(P).from_prior, OF)
            self.assertEqual(left.x86_observe(E).overflow_operand_mask, 3 << (high - 2))
            self.assertEqual(left.x86_observe(E, operand=1 << (high - 1)).set, OF)
        i = decode("49d3df")
        self.assertIsNone(i.x86_observe(E))
        self.assertEqual(i.x86_observe(E, cl=2, prior=1, operand=1).cleared, OF)
        for raw in ("66c1df02", "6748c1df02", "64c1d802", "6749d3df", "48c1df41"):
            self.assertIsNone(decode(raw).x86_observe(E, cl=2, prior=1, operand=1))
