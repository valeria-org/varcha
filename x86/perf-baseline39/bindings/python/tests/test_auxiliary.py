"""Check model-specific AF without changing the architectural result."""
import unittest

import varcha as v


class AuxiliaryCarry(unittest.TestCase):
    def setUp(self):
        self.profile = v.Profile.named(v.Target.X86, "x86-64")

    def observe(self, hex_bytes, cpu, cl=None):
        ins = v.decode(self.profile, bytes.fromhex(hex_bytes))
        self.assertEqual(ins.effects.undefined_flags & 16, 16)
        obs = ins.x86_observe(cpu, cl=cl)
        self.assertEqual(ins.effects.undefined_flags & 16, 16)
        return obs

    def test_shift_alias_and_count(self):
        for cpu, expected in ((v.X86CPU.RYZEN_7700X, (16, 0)),
                              (v.X86CPU.XEON_SILVER_4110, (0, 16))):
            for raw, mask in (("d0f0", 0), ("d2f4", 31), ("49d3f7", 63)):
                obs = self.observe(raw, cpu)
                self.assertEqual((obs.set, obs.cleared), expected)
                self.assertEqual(obs.guard_mask, mask)
                self.assertEqual(obs.source, "backends/x86/FLAGS.md")
                if mask:
                    self.assertIsNone(self.observe(raw, cpu, mask + 1))
                    self.assertEqual(self.observe(raw, cpu, mask + 2).guard_mask, 0)

    def test_direct_memory(self):
        for model in (v.X86CPU.RYZEN_7700X, v.X86CPU.XEON_SILVER_4110):
            self.assertIsNone(self.observe("48d320", model, 3))
            self.assertEqual(self.observe("48d328", model).guard_mask, 63)
            self.assertEqual(self.observe("48d130", model).source, "backends/x86/FLAGS.md")
        for model in (v.X86CPU.RYZEN_3900X, v.X86CPU.INTEL_13900E):
            obs = self.observe("c03009", model)
            self.assertEqual(obs.cleared & 2049, 2049)
        self.assertIsNone(self.observe("c0700109", v.X86CPU.RYZEN_3900X))

    def test_model_and_operand_specific_holes(self):
        xeon = v.X86CPU.XEON_SILVER_4110
        ryzen = v.X86CPU.RYZEN_7700X
        for model, gap, covered in ((xeon, "d2f0", "d2f4"), (xeon, "d3e2", "d3e1"),
                                    (ryzen, "48d3f1", "48d3f2"), (ryzen, "4d0bc1", "4d09c8")):
            for cl in (None, 5):
                self.assertIsNone(self.observe(gap, model, cl))
                self.assertIsNotNone(self.observe(covered, model, cl))
                self.assertIsNotNone(self.observe(gap, v.X86CPU.INTEL_13900E, cl))
