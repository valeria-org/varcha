import unittest

from varcha import (CilMethod, CilSignature, CilStack, CilToken, CilTokenKind, Instruction, Operand,
                    Status, Target, VarchaError, decode)


class CilMetadataTests(unittest.TestCase):
    def test_signature_projection(self):
        for blob, expected in [
            ("000001", CilSignature(0)),
            ("00010808", CilSignature(1, returns_value=True)),
            ("200001", CilSignature(0, has_this=True)),
            ("60010808", CilSignature(1, True, True, True)),
        ]:
            self.assertEqual(CilSignature.parse(bytes.fromhex(blob)), expected)
        for blob in ["", "0000", "00000100", "400001", "070108"]:
            with self.assertRaises(VarchaError):
                CilSignature.parse(bytes.fromhex(blob))

    def test_grouped_tokens_and_context(self):
        def read(text):
            return decode(Target.CIL, bytes.fromhex(text))

        call = read("fe1601000002 6f0100000a")
        self.assertEqual(call.cil_tokens(), (
            CilToken(0x02000001, CilTokenKind.TYPE), CilToken(0x0a000001, CilTokenKind.METHOD)))
        self.assertIsNone(call.cil_effects().pop)
        callee = CilSignature(1, has_this=True)
        for i, pop, push in [(call, 2, 0), (read("2901000011"), 3, 0),
                             (read("7301000006"), 1, 1)]:
            fx = i.cil_effects(callee)
            self.assertEqual((fx.pop, fx.push), (pop, push))
        self.assertEqual(read("2901000011").cil_tokens(),
                         (CilToken(0x11000001, CilTokenKind.SIGNATURE),))
        self.assertIsNone(read("2a").cil_effects().pop)
        self.assertEqual(read("2a").cil_effects(owner=CilSignature(0, returns_value=True)).pop, 1)
        self.assertEqual(read("de00").cil_effects(height=7).pop, 7)
        with self.assertRaises(VarchaError):
            decode(Target.X86, b"\x90").cil_tokens()

    def test_method_stack(self):
        method = CilMethod.parse(bytes.fromhex("22 17 2801000006 26 2a"))
        self.assertEqual(method.tokens(), (CilToken(0x06000001, CilTokenKind.METHOD),))
        owner = CilSignature(0)
        with self.assertRaises(VarchaError) as error:
            method.analyze_stack(owner)
        self.assertEqual(error.exception.status, Status.CONTEXT)
        sig = CilSignature(1, returns_value=True)
        result = method.analyze_stack(owner, {0x06000001: sig})
        self.assertEqual(result, CilStack(1, ((0, 0), (1, 1), (6, 1), (7, 0))))
        self.assertIsNone(result.height(2))
        self.assertEqual(result.height(6), 1)
        self.assertIsNone(result.height(8))
        dead = CilMethod.parse(bytes.fromhex("12 2b01 00 2a"))
        self.assertEqual(dead.tokens(), ())
        self.assertEqual(dead.analyze_stack(owner), CilStack(0, ((0, 0), (3, 0))))
        with self.assertRaises(VarchaError):
            method.analyze_stack(owner, {0x06000001: CilSignature(2, returns_value=True)})

    def test_tokens_after_operand_edits(self):
        instruction = decode(Target.CIL, bytes.fromhex("2801000006"))
        operand = Operand.index(0x06000002)
        for sample in [instruction.with_operand(0, operand),
                       Instruction.build(Target.CIL, 0x28, operand)]:
            self.assertEqual(sample.cil_tokens(), (CilToken(operand.value, CilTokenKind.METHOD),))
            self.assertEqual(sample.cil_effects(CilSignature(1)).pop, 1)
        self.assertEqual(instruction.cil_tokens()[0].value, 0x06000001)
