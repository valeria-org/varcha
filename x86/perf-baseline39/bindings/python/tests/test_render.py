import ctypes as C
import unittest

from varcha import (decode, Target, Radix, TokenRole, Symbol, Status, Syntax, VarchaError)
from varcha import _abi as abi


class SemanticRendering(unittest.TestCase):
    def test_symbol_utf8_and_reordered_operands(self):
        i = decode(Target.X86, bytes.fromhex("488b052d120000"), 4096)
        name = {8756: Symbol("πVar", -12)}
        result = i.render(Syntax.GAS, radix=Radix.HEX, symbols=name,
                          uppercase_mnemonics=True, uppercase_registers=True)
        self.assertEqual(result.text, "MOVQ πVar-0xc(%RIP), %RAX")
        self.assertEqual([(t.text, t.operand) for t in result.tokens if t.role == TokenRole.REGISTER],
                         [("%RIP", 1), ("%RAX", 0)])
        self.assertEqual([(t.text, t.operand, t.offset) for t in result.tokens if t.role == TokenRole.SYMBOL],
                         [("πVar", 1, 5)])
        self.assertEqual(result.tokens[3].offset, 10)
        self.assertIn("[rel πVar-12]", i.render(Syntax.NASM, symbols=name).text)
        self.assertIn("[πVar-0ch]", i.render(Syntax.MASM, symbols=name, radix=Radix.HEX).text)
        self.assertIn("[rip + πVar-12]", i.render(Syntax.INTEL, symbols=name).text)
        self.assertEqual(i.format(), "mov rax, qword ptr [rip + 0x122d]")

    def test_plain_integers_are_not_references(self):
        i = decode(Target.X86, bytes.fromhex("83c00c"))
        self.assertEqual(i.render(radix=Radix.DECIMAL, symbols={12: "name"}).text, "add eax, 12")
        self.assertEqual(i.render(Syntax.MASM).text, "add eax, 0ch")
        self.assertEqual(i.render(tokens=False).tokens, ())
        i = decode(Target.EVM, bytes.fromhex("61ab"))
        result = i.render(radix=Radix.DECIMAL, symbols={0xab00: "name"})
        self.assertEqual(result.text, "PUSH2 0xab00")
        self.assertEqual(result.tokens[-1].role, TokenRole.BYTES)

    def test_switch_and_aliases(self):
        i = decode(Target.CIL, bytes.fromhex("45020000000000000001000000"))
        result = i.render(symbols={13: "a", 14: Symbol("x", 4)})
        self.assertEqual(result.text, "switch (a, x+4)")
        self.assertEqual([t.operand for t in result.tokens if t.role == TokenRole.SYMBOL], [0, 0])
        i = decode(Target.POWER, bytes.fromhex("3860000c"))
        self.assertEqual(i.render().tokens[-1].operand, 2)
        self.assertEqual(i.render(aliases=False).text, "addi r3, 0, 12")
        self.assertEqual(i.render(radix=Radix.HEX).text, "li r3, 0xc")
        self.assertEqual(decode(Target.ARM, bytes.fromhex("c0035fd6")).render(aliases=False).text, "ret x30")

    def test_invalid_requests(self):
        i = decode(Target.X86, bytes.fromhex("eb00"))
        with self.assertRaises(VarchaError) as err:
            i.render(symbols={2: ""})
        self.assertEqual(err.exception.status, Status.ARGUMENT)
        with self.assertRaises(OverflowError):
            i.render(symbols={2: Symbol("x", 1 << 63)})
        buffers = abi.Buffers()
        view = i._raw(buffers)
        opts = abi.FormatOptions()
        counts = abi.RenderCounts()
        render = abi.lib().va_render
        self.assertEqual(render(view, opts, None, 0, None, 0, counts), Status.ARGUMENT)
        opts.size = C.sizeof(opts)
        name = abi.AddressName(2, 0, abi.Span(buffers.address(b"\xff"), 1))
        opts.names = C.pointer(name)
        opts.name_count = 1
        self.assertEqual(render(view, opts, None, 0, None, 0, counts), Status.INVALID)
        self.assertEqual((counts.bytes, counts.tokens), (0, 0))

    def test_operand_subfields(self):
        i = decode(Target.ARM, bytes.fromhex("c2241a6e"))
        indexes = [(t.text, t.operand) for t in i.render().tokens if t.role == TokenRole.INDEX]
        self.assertEqual(indexes, [("6", 2), ("2", 3)])
        i = decode(Target.ARM, bytes.fromhex("200c028b"))
        result = i.render(radix=Radix.HEX)
        self.assertEqual(result.text, "add x0, x1, x2, lsl #0x3")
        self.assertEqual((result.tokens[-1].role, result.tokens[-1].operand), (TokenRole.IMMEDIATE, 4))
        arm = decode(Target.ARM, bytes.fromhex("01000014"), 4096)
        self.assertEqual(arm.format(Syntax.MASM), "b 0x1004")
        il = decode(Target.CIL, bytes.fromhex("fe12024a"))
        self.assertEqual(il.render(radix=Radix.DECIMAL).text, "unaligned. 2 ldind.i4")
