"""Per-form x86 metadata through the native ABI."""
import unittest

import varcha as v


class X86OpInfoTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.X86)

    def decode(self, text):
        return v.decode(self.p, bytes.fromhex(text))

    def test_evex_record_and_notation(self):
        i = self.decode("62f27d4850c1")
        info = i.x86_op_info()
        self.assertIsInstance(info, v.X86OpInfo)
        self.assertEqual((info.code, info.mnemonic, info.mode), (i.code, "vpdpbusd", 64))
        self.assertEqual((info.encoding, info.map, info.prefix, info.opcode),
                         (v.X86Encoding.EVEX, v.X86OpcodeMap.MAP0F38, v.X86MandatoryPrefix.P66, 0x50))
        self.assertEqual((info.w, info.l), (v.X86WBit.W0, v.X86VectorLength.L512))
        self.assertEqual((info.group, info.rm_group, info.modrm), (None, None, None))
        self.assertEqual((info.memory_bits, info.broadcast_bits), (512, 32))
        self.assertTrue(info.mode16 and info.mode32 and info.mode64)
        self.assertEqual(info.flags, v.X86OpFlags.BROADCAST | v.X86OpFlags.MASK | v.X86OpFlags.ZEROING)
        zmm = v.X86RegisterClass.ZMM
        self.assertEqual(info.operands, (
            v.X86OpOperand(v.X86OperandKind.REGISTER, zmm, v.X86Field.REG),
            v.X86OpOperand(v.X86OperandKind.REGISTER, zmm, v.X86Field.VVVV),
            v.X86OpOperand(v.X86OperandKind.REGISTER_OR_MEMORY, zmm, v.X86Field.RM),
        ))
        self.assertEqual(info.op_code_string(), "EVEX.512.66.0F38.W0 50 /r")
        self.assertEqual(info.instruction_string(), "VPDPBUSD zmm1 {k1}{z}, zmm2, zmm3/m512/m32bcst")
        self.assertEqual(v.x86_op_info(self.p, i.code), info)
        self.assertEqual(v.x86_form_name(self.p, i.code, i.modifiers), "vpdpbusd")
        groups = info.cpuid()
        self.assertEqual(len(groups), 2)
        self.assertEqual(groups[0], (v.X86CpuidTest(7, 0, "ecx", 1 << 11, 1 << 11, False),))

    def test_query_context(self):
        # The register source of VBROADCASTSS needs AVX2, the memory source AVX.
        reg = self.decode("c4e27d18c1").x86_op_info()
        mem = self.decode("c4e27d1800").x86_op_info()
        self.assertEqual(reg.code, mem.code)
        self.assertEqual((reg.shape, mem.shape), (v.X86OperandShape.REGISTER, v.X86OperandShape.MEMORY))
        self.assertEqual(reg.cpuid()[0][0].mask, 1 << 5)
        self.assertEqual(mem.cpuid()[0][0].mask, 1 << 28)
        self.assertEqual(reg.op_code_string(), mem.op_code_string())
        # 67h selects JECXZ in long mode.
        short = self.decode("67e300").x86_op_info()
        self.assertEqual(short.address_size, 32)
        self.assertEqual(short.operands, (v.X86OpOperand(v.X86OperandKind.RELATIVE, width=8),))
        self.assertTrue(short.op_code_string().startswith("a32 "))
        self.assertTrue(v.x86_op_info(self.p, short.code).op_code_string().startswith("a64 "))
        fixed = self.decode("0f01c8").x86_op_info()
        self.assertEqual((fixed.group, fixed.rm_group, fixed.modrm), (1, 0, 0xc8))
        shift = self.decode("d1e0").x86_op_info()
        self.assertEqual((shift.group, shift.operand_size), (4, 32))
        self.assertEqual(shift.operands[1].kind, v.X86OperandKind.ONE)
        lock = self.decode("f0480fb10b").x86_op_info()
        self.assertTrue(lock.flags & v.X86OpFlags.LOCK)

    def test_representative_and_errors(self):
        code = self.decode("c4e27d1800").code
        rep = v.x86_representative(self.p, code, v.X86OperandShape.MEMORY)
        self.assertEqual(rep.code, code)
        self.assertEqual(v.decode(self.p, rep.encode()).code, code)
        with self.assertRaises(v.VarchaError) as caught:
            v.x86_op_info(self.p, 0xFFFFFFFF)
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)
        self.assertIsNone(v.x86_form_name(self.p, 0xFFFFFFFF))
        with self.assertRaises(v.VarchaError) as caught:
            v.x86_forms(v.Target.ARM)
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)
        arm = v.decode(v.Profile.default(v.Target.ARM), bytes.fromhex("1f2003d5"))
        self.assertIsNone(arm.x86_op_info())

    def test_forms_enumeration(self):
        forms = v.x86_forms(self.p)
        self.assertIs(v.x86_forms(self.p), forms)
        self.assertGreater(len(forms), 7000)
        self.assertEqual(len(set(forms)), len(forms))
        self.assertIn(self.decode("62f27d4850c1").code, forms)
        # Every listed form has metadata. Sample a spread of the catalog.
        for code in forms[::997]:
            info = v.x86_op_info(self.p, code)
            self.assertEqual(info.code, code)
            self.assertTrue(info.mode64)
            self.assertTrue(info.op_code_string())


if __name__ == "__main__":
    unittest.main()
