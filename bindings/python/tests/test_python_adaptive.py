"""CPython adaptive opcode metadata and deoptimization tests."""
import unittest

import varcha as v


class PythonAdaptiveTests(unittest.TestCase):
    def test_adaptive_opcode_and_deoptimize_stream(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312-adaptive")
        info = v.python_opcode_info(p, 0x97)
        self.assertEqual(info.name, "RESUME")
        self.assertEqual(info.baseline, 0x97)
        base = v.python_deoptimize_stream(p, bytes([0x97, 0x00, 0x79, 0x00]), 0)
        self.assertEqual(base, bytes([0x97, 0x00, 0x79, 0x00]))
        p311 = v.Profile.named(v.Target.CPYTHON, "cpython311-adaptive")
        self.assertEqual(v.python_opcode_info(p311, 0x97).name, "RESUME")


if __name__ == "__main__":
    unittest.main()
