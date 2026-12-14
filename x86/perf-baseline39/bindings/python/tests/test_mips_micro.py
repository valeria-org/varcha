"""Checked microMIPS reconstruction, implicit registers and data operands."""
from dataclasses import replace
import unittest

from varcha import (
    Memory, MipsBank, MipsPcRelative as Pc, Operand, Profile, Status, Target, VarchaError,
    decode, mips_micro_make, mips_micro_multiple, mips_standard_make, profile_options,
)


class MicroTests(unittest.TestCase):
    def test_lists_pairs_and_edits(self):
        p = Profile.named(Target.MIPS, "micromips64r6")
        i = mips_micro_multiple(0x20005000, 0x80030000, 6, -12, profile=p)
        self.assertEqual(i.format(), "lwm32 $16, $17, $31, -12($6)")
        self.assertEqual(i.encode(), bytes.fromhex("46 22 f4 5f"))
        effects = i.mips_micro_effects()
        self.assertEqual((effects.gpr_read, effects.gpr_written, effects.memory_bits),
                         (64, 0x80030000, 96))
        self.assertEqual(effects, decode(p, i.encode()).mips_micro_effects())
        self.assertTrue(effects.memory_read)
        self.assertEqual(effects.count, 3)
        new = i.with_operand(1, Operand.mem(Memory(base=4, displacement=4, width=96)))
        self.assertEqual(new.mips_micro_effects().gpr_read, 16)
        self.assertEqual(new.encode(), bytes.fromhex("44 22 04 50"))
        for bad in (0x80010000, 1, 0x8000, 0x10002):
            with self.assertRaises(VarchaError):
                i.with_operand(0, Operand.imm(bad)).mips_micro_effects()
        with self.assertRaises(VarchaError):
            mips_micro_multiple(i.code, 0x80030000, 16, -12, profile=p)
        with self.assertRaises(ValueError):
            mips_micro_multiple(i.code, 0x80030000, 6, 65536, profile=p)
        with self.assertRaises(VarchaError):
            mips_standard_make(i.code, *i.operands, profile=p)
        j = decode(p, bytes.fromhex("e6 20 88 1f"))
        self.assertEqual(j.format(), "lwp $7, -120($6)")
        self.assertEqual(j.mips_micro_effects().register_mask, 0x180)
        edited = j.with_operand(0, Operand.reg(8))
        self.assertEqual(edited.mips_micro_effects().register_mask, 0x300)
        with self.assertRaises(VarchaError):
            j.with_operand(0, Operand.reg(6)).mips_micro_effects()
        bad = bytes.fromhex("e6 23 88 1f")
        j = decode(p, bad)
        self.assertTrue(j.mips_micro_effects().unpredictable)
        self.assertEqual(j.replay(), bad)
        with self.assertRaises(VarchaError):
            j.encode()

    def test_features(self):
        flags = profile_options(Target.MIPS)
        self.assertEqual((flags["xpa"], flags["tlbinv"]), (1 << 19, 1 << 20))
        p = Profile.named(Target.MIPS, "micromips32")
        for bit, word, text in (
                ("xpa", "e4 00 f4 18", "mfhc0 $7, $4, 3"),
                ("tlbinv", "00 00 7c 43", "tlbinv"),
                ("llb", "01 00 7c f3", "eretnc"),
                ("cop2", "e4 00 3c 9d", "mthc2 $7, $4"),
                ("eva", "e6 60 88 65", "lwle $7, -120($6)")):
            data = bytes.fromhex(word)
            j = decode(p, data)
            self.assertFalse(j.available)
            self.assertEqual(j.format(), text)
            self.assertEqual(j.replay(), data)
            self.assertEqual(j.mips_micro_effects().partial, bit == "eva")
            with self.assertRaises(VarchaError) as err:
                mips_micro_make(j.code, *j.operands, profile=p)
            self.assertEqual(err.exception.status, Status.PROFILE)
            enabled = replace(p, options=p.options | flags[bit])
            made = mips_micro_make(j.code, *j.operands, profile=enabled)
            self.assertTrue(made.available)
            self.assertEqual(made.profile, enabled)
            self.assertEqual(made.encode(), data)
            if bit == "cop2":
                self.assertEqual(made.operands[1], Operand.reg(MipsBank.CP2.id(4)))
                with self.assertRaises(VarchaError):
                    made.with_operand(1, Operand.reg(MipsBank.CP0.id(4))).encode()

    def test_narrow_fp_and_pcrel(self):
        p = Profile.named(Target.MIPS, "micromips32-fp64")
        for wire in ("2a 45", "c4 54 30 11", "00 4c", "04 45", "21 4c"):
            raw = bytes.fromhex(wire)
            i = decode(p, raw)
            made = mips_micro_make(i.code, *i.operands, profile=p)
            self.assertEqual(made.encode(), raw)
            self.assertEqual(made.mips_micro_effects(), i.mips_micro_effects())
        self.assertEqual(mips_micro_multiple(0x45000000, 0x80070000, 29, 40,
                                             profile=p).encode(), bytes.fromhex("2a 45"))
        self.assertEqual(Pc.ADDIUPC.build(2, 0x1008, profile=p, ip=0x1006).encode(),
                         bytes.fromhex("00 79 01 00"))
        p = Profile.named(Target.MIPS, "micromips64r6")
        i = Pc.LDPC.build(7, 0x1008, profile=p, ip=0x1006)
        self.assertEqual(i.encode(), bytes.fromhex("f8 78 01 00"))
        self.assertEqual(i.encode(0x1008), bytes.fromhex("f8 78 00 00"))
        self.assertEqual(i.mips_micro_effects().memory_bits, 64)
        self.assertEqual(i.mips_micro_effects().gpr_read, 0)
