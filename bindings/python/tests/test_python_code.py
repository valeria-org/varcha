"""CPython code-object metadata, .pyc rejection, and stack analysis tests."""
import unittest

import varcha as v


class PythonCodeTests(unittest.TestCase):
    def test_read_stack_and_pyc_error(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312")
        raw = bytes([0x97, 0x00, 0x79, 0x00])
        code = v.PythonCode(p, raw)
        handlers, positions, count = v.python_read(code)
        self.assertEqual(handlers, ())
        self.assertEqual(positions, ())
        self.assertEqual(count, 2)
        stack = v.python_analyze_stack(code, 4)
        self.assertGreaterEqual(stack.reachable, 1)
        self.assertLessEqual(stack.max_stack, 4)
        with self.assertRaises(v.VarchaError):
            v.python_pyc_header(raw)
        with self.assertRaises(v.VarchaError):
            v.python_pyc_codes(raw)


if __name__ == "__main__":
    unittest.main()
