"""Checked MASM byte directives through the installed C ABI, without executing code."""
import unittest

import varcha as v


class MasmListings(unittest.TestCase):
    def assert_directive(self, i, data):
        result = i.render(v.Syntax.MASM)
        self.assertEqual(result.text, i.format(v.Syntax.MASM))
        fields, comment = result.text.split(" ; ")
        self.assertEqual(fields, "db " + ", ".join(f"0{b:02x}h" for b in data))
        self.assertEqual([t.operand for t in result.tokens if t.role == v.TokenRole.BYTES],
                         [None] * len(data))
        self.assertEqual([t.text for t in result.tokens if t.role == v.TokenRole.MNEMONIC],
                         [i.mnemonic])
        self.assertEqual("".join(t.text for t in result.tokens), result.text)
        self.assertEqual(result.tokens[0].role, v.TokenRole.KEYWORD)
        return comment

    def test_pinned_conversion_shapes_and_safe_neighbors(self):
        for raw, suffix in (
                ("62f57d081d5001", "xmmword ptr [rax + 10h]"),
                ("62f57d281d5001", "ymmword ptr [rax + 20h]"),
                ("62f57d481d5001", "zmmword ptr [rax + 40h]"),
                ("62f5ce087bd3", "xmm6, rbx"),
                ("62f5ce087b5001", "qword ptr [rax + 8]"),
                ("62f1fd9b5a5001", "qword bcst [rax + 8]{1to2}"),
                ("62f1fdbb5a5001", "qword bcst [rax + 8]{1to4}")):
            data = bytes.fromhex(raw)
            i = v.decode(v.Target.X86, data)
            self.assertTrue(self.assert_directive(i, data).endswith(suffix))
            self.assertEqual(i.replay(), data)
            for style in (v.Syntax.GAS, v.Syntax.INTEL, v.Syntax.NASM, v.Syntax.FAST):
                self.assertNotIn(";", i.format(style))
        for raw in ("62f54e087bd3", "62f1ce087bd3", "62f57d081d10", "62f57d081d5040"):
            i = v.decode(v.Target.X86, bytes.fromhex(raw))
            self.assertTrue(i.format(v.Syntax.MASM).startswith("vcvt"))

    def test_edits_construction_and_resolution(self):
        i = v.decode(v.Target.X86, bytes.fromhex("62f5ce087bd3"))
        edited = i.with_operand(2, v.x86_gpr(0, 64))
        self.assertTrue(self.assert_directive(edited, bytes.fromhex("62f5ce087bd0")).endswith("rax"))
        built = v.x86_select_vector(i.mnemonic, *i.operands)
        self.assertEqual(built.format(v.Syntax.MASM), "{unsupported} vcvtusi2sh xmm2, xmm6, rbx")
        self.assert_directive(built.normalized(), i.replay())
        ref = v.decode(v.Target.X86, bytes.fromhex("62f5ce087b1510000000"), 4096)
        result = ref.render(v.Syntax.MASM, symbols={0x101a: "πValue"})
        self.assertEqual(result.text, "{unsupported} vcvtusi2sh xmm2, xmm6, qword ptr [πValue]")
        self.assertEqual([(t.text, t.operand) for t in result.tokens if t.role == v.TokenRole.SYMBOL],
                         [("πValue", 2)])
        self.assertFalse(any(t.role == v.TokenRole.BYTES for t in result.tokens))

    def test_prefetch_address_and_mask(self):
        for field, op in ((1, "gatherpf0"), (2, "gatherpf1"), (5, "scatterpf0"), (6, "scatterpf1")):
            for opcode, index in ((0xc6, "d"), (0xc7, "q")):
                for pp, element, size, amount in ((0x7d, "ps", "dword", 4), (0xfd, "pd", "qword", 8)):
                    data = bytes((0x62, 0xf2, pp, 0x4b, opcode, 0x44 + 8 * field, 0xa1, 1))
                    i = v.decode(v.Target.X86, data)
                    name = "v" + op + index + element
                    vsib = "ymm4" if index + element == "dpd" else "zmm4"
                    intel = f"{name} {size} ptr [rcx + {vsib}*4 + {amount}]{{k3}}"
                    self.assertEqual(i.format(v.Syntax.INTEL), intel)
                    self.assertEqual(i.format(v.Syntax.MASM), intel)
                    gas = i.render(v.Syntax.GAS)
                    self.assertEqual(gas.text, f"{name} {amount}(%rcx,%{vsib},4){{%k3}}")
                    self.assertEqual([(t.text, t.operand) for t in gas.tokens if t.role == v.TokenRole.REGISTER],
                                     [("%rcx", 0), ("%" + vsib, 0), ("%k3", 0)])
                    self.assertEqual(i.encode(), data)
