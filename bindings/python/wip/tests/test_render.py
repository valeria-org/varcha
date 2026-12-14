"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import ctypes as C
import unittest
from varcha import (decode, Target, Radix, TokenRole, Symbol, Status, Syntax, VarchaError)
from varcha import _abi as abi


class SemanticRendering(unittest.TestCase):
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
