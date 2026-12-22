"""LuaJIT snapshot patch inspection and recovery validation tests."""
import unittest

import varcha as v


class JitSnapshotTests(unittest.TestCase):
    def test_patch_and_snapshot_validation(self):
        p = v.Profile.named(v.Target.LUA, "luajit21")
        info = v.jit_patch(p, 0x00000000)
        self.assertEqual(info.kind, v.JitPatchKind.PLAIN)
        self.assertEqual(info.trace, 0)
        with self.assertRaises(v.VarchaError):
            v.jit_recover_snapshot(p, False, b"")


if __name__ == "__main__":
    unittest.main()
