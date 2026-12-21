"""Owned A64 records through the native ABI."""
import unittest

from varcha import ArmInst, Decoder, Flow, Kind, NeedMore, Profile, Status, Target, VarchaError

# add x0,x1,#1; b.eq +8; ret
WORDS = bytes([0x20, 0x04, 0x00, 0x91, 0x40, 0x00, 0x00, 0x54, 0xC0, 0x03, 0x5F, 0xD6])


class ArmInstTests(unittest.TestCase):
    def test_records_match_full_instructions(self):
        records = Decoder(Target.ARM, WORDS, 0x4000).decode_arm()
        full = list(Decoder(Target.ARM, WORDS, 0x4000))
        self.assertEqual(len(records), 3)
        for r, i in zip(records, full, strict=True):
            self.assertIsInstance(r, ArmInst)
            self.assertEqual((r.ip, r.len, r.code, r.modifiers), (i.ip, 4, i.code, i.modifiers))
            self.assertEqual(r.word, int.from_bytes(i.bytes, "little"))
            self.assertEqual(r.mnemonic, i.mnemonic)
            self.assertEqual(r.operands, i.operands)
            expanded = r.expand(Target.ARM, r.word.to_bytes(4, "little"))
            self.assertEqual(expanded.effects, i.effects)
        self.assertEqual(records[1].flow, Flow.CONDITIONAL)
        self.assertEqual(records[1].operands[0].kind, Kind.TARGET)
        self.assertEqual(records[1].operands[0].value, 0x400C)

    def test_format_without_expansion(self):
        # The three words above, MRS X0, MIDR_EL1 and an SVE ADD.
        words = WORDS + bytes.fromhex("000038d5") + bytes.fromhex("00002004")
        records = Decoder(Target.ARM, words, 0x4000).decode_arm()
        full = list(Decoder(Target.ARM, words, 0x4000))
        self.assertEqual(len(records), 5)
        for r, i in zip(records, full, strict=True):
            self.assertEqual(r.format(Target.ARM), i.format())
            word = r.word.to_bytes(4, "little")
            self.assertEqual(r.format(Target.ARM), r.expand(Target.ARM, word).format())
        self.assertEqual(records[0].format(Target.ARM), "add x0, x1, #1")
        self.assertEqual(records[3].format(Target.ARM), "mrs x0, midr_el1")
        with self.assertRaises(VarchaError) as caught:
            records[0].format(Target.X86)
        self.assertEqual(caught.exception.status, Status.PROFILE)

    def test_partial_input_and_target_checks(self):
        d = Decoder(Target.ARM, WORDS[:10], 0x4000, final_input=False)
        with self.assertRaises(NeedMore) as caught:
            d.decode_arm()
        self.assertEqual(len(caught.exception.partial), 2)
        with self.assertRaises(VarchaError) as caught:
            Decoder(Target.X86, bytes(8)).decode_arm()
        self.assertEqual(caught.exception.status, Status.UNSUPPORTED)

    def test_a32_t32_and_thumb16_records(self):
        a32 = Profile.named(Target.ARM, "a32")
        t32 = Profile.named(Target.ARM, "t32")
        a32_bytes = bytes.fromhex("010081e2")  # add r0, r1, #1
        a32_recs = Decoder(a32, a32_bytes, 0x1000).decode_arm()
        self.assertEqual(len(a32_recs), 1)
        self.assertEqual(a32_recs[0].len, 4)
        a32_full = a32_recs[0].expand(a32, a32_bytes)
        self.assertEqual(a32_recs[0].format(a32), a32_full.format())
        self.assertEqual(a32_full.arm_pack(), a32_recs[0])
        with self.assertRaises(VarchaError) as caught:
            a32_recs[0].format(t32)
        self.assertEqual(caught.exception.status, Status.PROFILE)

        # movs r0, #1 (2B); bx lr (2B); add.w r0, r1, #1 (4B)
        th_bytes = bytes.fromhex("0120704701f10100")
        th_recs = Decoder(t32, th_bytes, 0x2000).decode_arm()
        self.assertEqual([r.len for r in th_recs], [2, 2, 4])
        off = 0
        for r in th_recs:
            chunk = th_bytes[off:off + r.len]
            full = r.expand(t32, chunk)
            self.assertEqual(full.len, r.len)
            self.assertEqual(r.format(t32), full.format())
            self.assertEqual(full.arm_pack(), r)
            off += r.len


if __name__ == "__main__":
    unittest.main()
