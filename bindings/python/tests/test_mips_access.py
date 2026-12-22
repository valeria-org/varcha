"""Independent SDK probes for standard MIPS scalar footprints and edits."""

from dataclasses import replace
import unittest

from varcha import (
    Memory, MipsStandardAccess, Operand, Profile, Status, Target, VarchaError, decode,
    mips_standard_make,
)


class MipsAccessTests(unittest.TestCase):
    def test_links_and_aliases(self):
        for endian, order in enumerate(("little", "big")):
            p = Profile.named(Target.MIPS, "mips32r2")
            p = replace(p, options=p.options | endian)
            for word, read, written in (
                (0x00801809, 16, 8),              # jalr $3, $4
                (0x00801c09, 16, 8),              # jalr.hb $3, $4
                (0x03e00009, 1 << 31, 0),         # jalr $0, $31
                (0x04930014, 16, 1 << 31),        # bgezall $4, address
                (0x0c000080, 0, 1 << 31),         # jal
                (0x74000080, 0, 1 << 31),         # jalx
            ):
                i = decode(p, word.to_bytes(4, order))
                a = i.mips_standard_effects()
                self.assertIsInstance(a, MipsStandardAccess)
                self.assertEqual((a.gpr_read, a.gpr_written), (read, written))
                self.assertFalse(a.memory_bits or a.partial or a.unpredictable)
                self.assertIsNone(i.mips_micro_effects())
                self.assertEqual(mips_standard_make(
                    i.code, *i.operands, profile=p).mips_standard_effects(), a)
            bad = decode(p, (0x00802009).to_bytes(4, order))
            self.assertTrue(bad.mips_standard_effects().unpredictable)
            self.assertEqual(bad.replay(), (0x00802009).to_bytes(4, order))
            with self.assertRaises(VarchaError) as caught:
                bad.encode()
            self.assertEqual(caught.exception.status, Status.OPERAND)

    def test_memory_and_checked_edits(self):
        p = Profile.named(Target.MIPS, "mips64r2")
        i = decode(p, bytes.fromhex("88 ff 83 68"))  # ldl $3, -120($4)
        a = i.mips_standard_effects()
        self.assertEqual(a, MipsStandardAccess(24, 8, 0, 64, 64, 1, True, False, True, False))
        changed = i.with_operand(0, Operand.reg(8)).with_operand(
            1, Operand.mem(Memory(base=0, width=64, displacement=24)))
        self.assertEqual(changed.mips_standard_effects(),
                         replace(a, gpr_read=256, gpr_written=256))
        self.assertEqual(changed.encode(), bytes.fromhex("18 00 08 68"))
        with self.assertRaises(VarchaError) as caught:
            changed.replay()
        self.assertEqual(caught.exception.status, Status.CONTEXT)
        self.assertEqual(i.replay(), bytes.fromhex("88 ff 83 68"))
        for wrong in (Memory(width=32), Memory(width=64, displacement=32768)):
            with self.assertRaises(VarchaError):
                i.with_operand(1, Operand.mem(wrong)).mips_standard_effects()
        with self.assertRaises(VarchaError):
            i.with_operand(0, Operand.reg(32)).mips_standard_effects()

    def test_reservations_profiles_and_hints(self):
        p = Profile.named(Target.MIPS, "mips64r6")
        # SCDP reads both data registers plus the base and only returns
        # success in the first register. A zero field still names a data GPR.
        raw = bytes.fromhex("67 30 80 7c")
        i = decode(p, raw)
        a = i.mips_standard_effects()
        self.assertEqual(a, MipsStandardAccess(80, 0, 65, 128, 64, 2, False, True, False, False))
        disabled = decode(replace(p, options=p.options | 2048), raw)
        self.assertFalse(disabled.available)
        self.assertEqual(disabled.mips_standard_effects(), a)
        with self.assertRaises(VarchaError):
            disabled.encode()
        hint = decode(Profile.named(Target.MIPS, "mips32r2"), bytes.fromhex("00 00 81 cc"))
        self.assertEqual(hint.mips_standard_effects(),
                         MipsStandardAccess(16, 0, 0, 0, 0, 0, False, False, False, False))
        micro = decode(Profile.named(Target.MIPS, "micromips64r6"),
                       bytes.fromhex("64 60 60 d0"))
        self.assertIsNone(micro.mips_standard_effects())
        self.assertEqual(micro.mips_micro_effects().register_mask, 72)
