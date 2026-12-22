"""Legacy EVM opcode, push/value, select, assembler, and EvmInst tests."""
import unittest

import varcha as v


class EvmTests(unittest.TestCase):
    def test_opcode_push_select_and_inst(self):
        p = v.Profile.named(v.Target.EVM, "cancun")
        op = v.evm_opcode(p, 0x01)
        self.assertEqual(op.name, "ADD")
        self.assertTrue(op.available)
        self.assertEqual((op.pop, op.push), (2, 1))
        push = v.evm_push(p, bytes([0x00, 0x04]), minimal=True)
        self.assertEqual(v.evm_value(push), bytes(31) + bytes([0x04]))
        sel = v.evm_select(p, "add")
        self.assertEqual(sel.encode(0), bytes([0x01]))
        code = bytes([0x60, 0x04, 0x56, 0x00, 0x5B, 0x00])
        rows = v.Decoder(p, code, 0).decode_evm(8)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0].push_value(), bytes(31) + bytes([0x04]))
        self.assertFalse(rows[0].is_short)
        self.assertEqual(v.EvmInst.from_bits(rows[0].to_bits()), rows[0])
        self.assertEqual(rows[0].format(), "PUSH1 0x04")
        self.assertEqual(rows[0].encode(0), bytes([0x60, 0x04]))
        self.assertEqual(v.EvmInst.pack(rows[0].expand(p, code[:2])), rows[0])


if __name__ == "__main__":
    unittest.main()
