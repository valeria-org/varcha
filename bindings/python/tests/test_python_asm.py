"""CPython baseline instruction construction and assembler tests."""
import unittest

import varcha as v


class PythonAsmTests(unittest.TestCase):
    def test_make_compare_load_attr_and_assembler(self):
        p = v.Profile.named(v.Target.CPYTHON, "cpython312")
        resume = v.python_make(p, 0x97, v.PythonArgKind.OPARG, 0)
        self.assertEqual(resume.encode(0), bytes([0x97, 0x00]))
        cmp_i = v.python_compare(p, v.PythonComparison.LT)
        self.assertGreater(len(cmp_i.encode(0)), 0)
        attr = v.python_load_attr(p, 2, method=True, receiver=v.PythonReceiver.OBJECT)
        self.assertGreater(len(attr.encode(0)), 0)
        asm = v.CPythonAssembler(p)
        asm.instruction("RESUME", v.Operand.imm(0))
        asm.instruction("RETURN_CONST", v.Operand.index(0))
        image = asm.assemble(0)
        self.assertEqual(len(image.data), 4)


if __name__ == "__main__":
    unittest.main()
