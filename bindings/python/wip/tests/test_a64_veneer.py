"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import unittest
import varcha as v


class Veneers(unittest.TestCase):
    def test_cross_mode_policy_rejection(self):
        p = v.Profile.named(v.Target.ARM, "t32")
        thumb = v.decode(p, bytes.fromhex("00e0"))
        self.rejected(v.Status.PROFILE, thumb, BASE+8, Policy.A64_VENEER_IP0)
        p = v.Profile.named(v.Target.X86, "x86-64")
        with self.assertRaises(v.VarchaError) as err:
            v.assemble([v.Block(0, (v.decode(p, b"\x90"),))], branches=Policy.A64_BTI_IP1)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
