"""Separate decoded facts, optional execution state and conditional faults."""
import unittest

import varcha as v


class Privilege(unittest.TestCase):
    def test_context(self):
        ud, gp = v.X86Fault.INVALID_OPCODE, v.X86Fault.GENERAL_PROTECTION
        p = v.Profile.named(v.Target.X86, "x86-64")

        def check(data, cpl, ring, fault, **state):
            i = v.decode(p, bytes.fromhex(data))
            d = i.x86_diagnostics(cpl, **state)
            self.assertEqual((d.requires_ring0, d.fault), (ring, fault), (data, cpl, state))
            self.assertEqual(i.replay(), bytes.fromhex(data))

        for cpl in (None, 0, 1, 2, 3):
            for raw in ("0f01c8", "0f01c9"):
                check(raw, cpl, False, None)
                check(raw, cpl, False, None, monitor_user=True)
                check(raw, cpl, True, ud if cpl else None, monitor_user=False)
            check("0f01c0", cpl, True, ud if cpl else None)
            check("0f01c1", cpl, True, gp if cpl else None, vmx=v.X86VmxState.ROOT)
            check("0f01c1", cpl, False, ud, vmx=v.X86VmxState.OUTSIDE)
            check("0f01c1", cpl, False, None, vmx=v.X86VmxState.NON_ROOT)
            check("0faa", cpl, False, None)
            check("0faa", cpl, False, ud, in_smm=False)
            check("0faa", cpl, True, gp if cpl else None, in_smm=True, rsm_cpl0_only=True)
            check("0faa", cpl, True, None, rsm_cpl0_only=True)

        monitor = v.decode(p, bytes.fromhex("0f01c8"))
        with self.assertRaises(TypeError):
            monitor.x86_diagnostics(1, monitor_user=2)
        with self.assertRaises(ValueError):
            monitor.x86_diagnostics(1, vmx=5)
