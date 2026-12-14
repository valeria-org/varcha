"""Packed x86 records through the native ABI."""
import unittest

from varcha import Decoder, Kind, NeedMore, Status, Target, VarchaError, X86Inst

# mov rax,[rip+0x10]; add eax,ebx; ret 8
STREAM = bytes([0x48, 0x8B, 0x05, 0x10, 0, 0, 0, 0x01, 0xD8, 0xC2, 0x08, 0x00])


class X86InstTests(unittest.TestCase):
    def test_records_match_full_instructions(self):
        records = Decoder(Target.X86, STREAM, 0x1000).decode_x86()
        full = list(Decoder(Target.X86, STREAM, 0x1000))
        self.assertEqual(len(records), 3)
        for r, i in zip(records, full, strict=True):
            self.assertIsInstance(r, X86Inst)
            self.assertEqual((r.ip, r.len, r.code, r.modifiers), (i.ip, len(i.bytes), i.code, i.modifiers))
            self.assertEqual(r.mnemonic, i.mnemonic)
            self.assertEqual(r.operands, i.operands)
            self.assertEqual(r.operand_count, len(i.operands))
            data = STREAM[r.ip - 0x1000:][:r.len]
            expanded = r.expand(Target.X86, data)
            self.assertEqual(expanded.effects, i.effects)
            self.assertEqual(expanded.operands, i.operands)
        self.assertEqual(records[0].operands[1].kind, Kind.MEM)
        self.assertEqual(records[0].operands[1].value.target, 0x1017)

    def test_partial_input_and_target_checks(self):
        d = Decoder(Target.X86, STREAM[:10], 0x1000, final_input=False)
        with self.assertRaises(NeedMore) as caught:
            d.decode_x86()
        self.assertEqual(len(caught.exception.partial), 2)
        self.assertEqual(d.position, 9)
        with self.assertRaises(VarchaError) as caught:
            Decoder(Target.ARM, bytes(8)).decode_x86()
        self.assertEqual(caught.exception.status, Status.UNSUPPORTED)


if __name__ == "__main__":
    unittest.main()
