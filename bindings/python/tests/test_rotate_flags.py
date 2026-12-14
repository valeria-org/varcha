"""Original operand, incoming carry and model-specific OF dependencies."""
import unittest

import varcha as v

P = v.X86CPU.INTEL_13900P
E = v.X86CPU.INTEL_13900E
OF = 1 << 11


def decode(raw):
    return v.decode(v.Profile.named(v.Target.X86, "x86-64"), bytes.fromhex(raw))


class RotateFlags(unittest.TestCase):
    def test_immediate_shifts(self):
        for raw in ("c0e402", "c03002", "41c0f002"):
            i = decode(raw)  # AH, [rax] or R8B
            self.assertTrue(i.effects.undefined_flags & OF)
            for cpu, mask in ((E, 0x60), (P, 0xc0), (v.X86CPU.RYZEN_3900X, 0x60)):
                o = i.x86_observe(cpu)
                self.assertEqual((o.overflow_operand_mask, o.overflow_carry, o.overflow_invert),
                                 (mask, False, False))
                for value in (0x20, 0x40, 0x80, 0xff):
                    resolved = i.x86_observe(cpu, operand=value, prior=OF | 1)
                    self.assertEqual(resolved.overflow_operand_mask, 0)
                    self.assertEqual(bool(resolved.set & OF), bool((value & mask).bit_count() & 1))
                    self.assertEqual((resolved.set | resolved.cleared) & OF, OF)
        shr = decode("49c128ff")  # SHR qword [r8], 255
        self.assertEqual(shr.x86_observe(P).overflow_operand_mask, 1 << 63)
        self.assertTrue(shr.x86_observe(P, operand=1 << 63).set & OF)
        self.assertTrue(shr.x86_observe(E, operand=1 << 63).cleared & OF)
        self.assertEqual(decode("c0e008").x86_observe(E).overflow_operand_mask, 1)

    def test_cl_shifts(self):
        for cpu, mask in ((E, 0x60), (P, 0xc0)):
            for raw in ("d2e5", "d221"):  # CH and byte [rcx]
                i = decode(raw)
                self.assertEqual(i.x86_observe(cpu).guard_mask, 31)
                self.assertIsNone(i.x86_observe(cpu, cl=32))
                self.assertEqual(i.x86_observe(cpu, cl=2).overflow_operand_mask, mask)
                self.assertEqual(bool(i.x86_observe(cpu, cl=2, operand=0x20).set & OF), cpu == E)
            i = decode("d2e9")  # SHR CL, CL
            self.assertTrue(i.x86_observe(cpu, cl=8).cleared & 1)
            o = i.x86_observe(cpu, cl=0x88)
            self.assertEqual(o.overflow_operand_mask, 0)
            self.assertTrue(o.set & 1)
            self.assertEqual(bool(o.set & OF), cpu == P)
        # SHL ECX, CL uses ECX bits 8 and 7. Bit 7 is supplied by CL.
        o = decode("d3e1").x86_observe(E, cl=0x98)
        self.assertEqual((o.overflow_operand_mask, o.overflow_invert), (256, True))

    def test_outgoing_shift_carry(self):
        for raw, cl, mask in (("c0e408", None, 1), ("d2f5", 8, 1),
                              ("c02988", None, 128), ("d229", 0x88, 128)):
            i = decode(raw)
            for cpu in (P, E, v.X86CPU.RYZEN_3900X):
                o = i.x86_observe(cpu, cl=cl)
                self.assertEqual(o.carry_operand_mask, mask)
                self.assertFalse((o.set | o.cleared) & 1)
                self.assertFalse(o.overflow_carry)
                for value in (0, 1, 128, 255, 0x1ff):
                    resolved = i.x86_observe(cpu, cl=cl, operand=value, prior=1)
                    self.assertEqual(resolved.carry_operand_mask, 0)
                    self.assertEqual(bool(resolved.set & 1), bool(value & mask))
                    self.assertEqual(bool(resolved.cleared & 1), not value & mask)
        # CL supplies its own bit 7. A contradictory operand cannot overwrite it.
        o = decode("d2e9").x86_observe(P, cl=0x88, operand=0)
        self.assertEqual((o.carry_operand_mask, o.set), (0, OF | 1))
        self.assertEqual(decode("c0e809").x86_observe(P).cleared, 17)
        self.assertEqual(decode("c0d802").x86_observe(P).carry_operand_mask, 0)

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
        for raw in ("c0d009", "c0c001", "c0c020", "66d3c0", "d24000", "66c0c002", "c0400002"):
            self.assertIsNone(decode(raw).x86_observe(E, cl=2, operand=1, prior=1))

    def test_direct_memory_immediate(self):
        for raw, high in (("c00002", 7), ("41c10702", 31), ("49c10102", 63)):
            i = decode(raw)
            self.assertEqual(i.effects.undefined_flags, OF)
            # P-core register ROL preserves OF. Memory ROL uses the
            # original two highest bits, even when prior OF is supplied.
            self.assertEqual(i.x86_observe(P).from_prior, 0)
            self.assertEqual(i.x86_observe(P).overflow_operand_mask, 3 << (high - 1))
            self.assertEqual(i.x86_observe(E).overflow_operand_mask, 3 << (high - 2))
            self.assertEqual(i.x86_observe(P, prior=0, operand=1 << high).set, OF)
            self.assertEqual(i.x86_observe(E, prior=OF, operand=1 << high).cleared, OF)
        rcr = decode("49c11f02")
        self.assertTrue(rcr.x86_observe(P).overflow_carry)
        self.assertEqual(rcr.x86_observe(P, prior=1, operand=1).set, OF)
        self.assertEqual(rcr.x86_observe(E, prior=1, operand=1).cleared, OF)
        for raw in ("64c00002", "67c00002", "c0042002", "c11001", "66c10002", "49d35f00"):
            self.assertIsNone(decode(raw).x86_observe(P, cl=2, operand=1, prior=1))

    def test_memory_by_cl(self):
        # ROR dword [rcx], cl reads the count from CL and the operand
        # from memory. CL alone cannot resolve the low bits of that data.
        i = decode("d309")
        self.assertIsNone(i.x86_observe(E))
        self.assertEqual(i.x86_observe(E, cl=2).overflow_operand_mask, 3)
        self.assertEqual(i.x86_observe(P, cl=2).overflow_operand_mask, 0x80000001)
        self.assertEqual(i.x86_observe(E, cl=34, operand=2).set, OF)
        self.assertEqual(i.x86_observe(P, cl=34, operand=2).cleared, OF)
        r = v.X86CPU.RYZEN_7700X
        self.assertIsNone(decode("41d318").x86_observe(r, cl=2, operand=1, prior=1))
        for raw in ("d319", "49d318"):
            o = decode(raw).x86_observe(r, cl=2)
            self.assertEqual((o.overflow_operand_mask, o.overflow_carry), (1, True))
        self.assertEqual(decode("d218").x86_observe(E, cl=2, operand=1, prior=1).cleared, OF)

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
