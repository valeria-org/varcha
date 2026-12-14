import unittest

from varcha import (EvmAssembler, FieldKind, Profile, Status, Target, VarchaError, decode,
                    evm_address, evm_is_jumpdest, evm_opcode, evm_push, evm_simple, presets)


class EvmConstruction(unittest.TestCase):
    def test_stack_values(self):
        for name, profile in presets(Target.EVM).items():
            with self.subTest(fork=name):
                self.assertEqual(evm_opcode(0x80, profile).depth, 1)
                self.assertEqual(evm_opcode(0x9f, profile).depth, 17)
                self.assertIsNone(evm_opcode(0x0c, profile))
                self.assertEqual(evm_simple(0xfe, profile).encode(), b"\xfe")
                zero = b"\x5f" if profile.mode >= 7 else b"\x60\0"
                self.assertEqual(evm_push(0, profile).encode(), zero)
                self.assertEqual(evm_push(bytes(32), profile, minimal=True).encode(), zero)
                self.assertEqual(evm_push(bytes(32), profile).encode(), b"\x7f" + bytes(32))
                self.assertEqual(evm_push((1 << 256) - 1, profile).evm_value(), (1 << 256) - 1)
                self.assertEqual(decode(profile, bytes.fromhex("6212")).evm_value(), 0x120000)
        with self.assertRaises(OverflowError):
            evm_push(1 << 256)
        with self.assertRaises(VarchaError):
            evm_push(bytes(33))
        with self.assertRaises(VarchaError):
            evm_push(b"", Profile.named(Target.EVM, "frontier"))
        with self.assertRaises(VarchaError):
            evm_simple(0).evm_value()

    def test_scoped_labels(self):
        a = EvmAssembler()
        start = a.label()
        a.jumpdest(start)
        a.dup(16)
        a.swap(16)
        a.push_label(start)
        r = a.assemble()
        self.assertEqual(r.data, bytes.fromhex("5b8f9f5f"))
        self.assertEqual((r.fixups[0].kind, r.fixups[0].length), (FieldKind.BIG_ENDIAN, 0))
        self.assertTrue(evm_is_jumpdest(r.data, 0))
        self.assertFalse(evm_is_jumpdest(bytes.fromhex("615b5b5b"), 2))
        self.assertTrue(evm_is_jumpdest(bytes.fromhex("615b5b5b"), 3))
        b = EvmAssembler()
        end = b.label()
        b.push_label(end)
        b.data(bytes(254))
        b.jumpdest(end)
        self.assertEqual(b.assemble().data[:3], b"\x61\x01\x01")
        fixed = EvmAssembler()
        fixed.push_label(end, width=1)
        with self.assertRaises(VarchaError) as err:
            fixed.assemble(symbols={end: 256})
        self.assertEqual(err.exception.status, Status.RANGE)
        with self.assertRaises(VarchaError):
            b.emit(decode(Target.X86, b"\x90"))

    def test_literal_and_explicit_symbol(self):
        data = bytearray(b"\0\x04")
        literal = evm_push(data)
        data.clear()
        labels = {4: "entry"}
        self.assertEqual(literal.render(symbols=labels).text, "PUSH2 0x0004")
        self.assertEqual(evm_address(4).render(symbols=labels).text, "PUSH1 entry")
        self.assertEqual(evm_address(4, width=2).render(symbols=labels).text, "PUSH2 entry")
        self.assertEqual(evm_address(4, width=32).encode(), b"\x7f" + bytes(31) + b"\x04")
        self.assertEqual(evm_address(0).format(), "PUSH0")
