"""CPython baseline splice and table remap tests."""
import unittest

import varcha as v


class PythonSpliceTests(unittest.TestCase):
    def test_splice_and_remap(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312")
        src = v.PythonCode(p, bytes([0x97, 0x00, 0x09, 0x00, 0x79, 0x00]))
        code, exc, loc = v.python_splice(src, 2, 4, bytes([0x09, 0x00, 0x09, 0x00]))
        self.assertEqual(code, bytes([0x97, 0x00, 0x09, 0x00, 0x09, 0x00, 0x79, 0x00]))
        self.assertEqual(exc, b"")
        self.assertEqual(loc, b"")
        re_exc, re_loc = v.python_remap(src, src.code, ((0, 0), (6, 6)))
        self.assertEqual(re_exc, b"")
        self.assertEqual(re_loc, b"")


if __name__ == "__main__":
    unittest.main()
