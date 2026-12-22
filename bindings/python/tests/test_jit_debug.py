"""LuaJIT debug rejection and record descriptor tests."""
import unittest

import varcha as v


class JitDebugTests(unittest.TestCase):
    def test_verify_and_debug_reject_invalid_dump(self):
        bad = bytes([0x1B, 0x4C, 0x4A, 0x02, 0x00, 0x00])
        with self.assertRaises(v.VarchaError):
            v.jit_verify(bad, 0)
        with self.assertRaises(v.VarchaError):
            v.jit_debug_locals(bad, 0)
        with self.assertRaises(v.VarchaError):
            v.jit_read(bad, 0)


if __name__ == "__main__":
    unittest.main()
