"""Decimal, binary quad and Book I control instructions across Power presets."""
import unittest
from collections import Counter

from varcha import (
    Memory, Operand, PowerExtendedFamily as Family, PowerSpecial as S,
    Profile, Target, VarchaError, decode, power_extended_examples,
    power_extended_make as make, power_extended_select as select,
)


class TestPowerExtended(unittest.TestCase):
    def test_examples(self):
        forms = power_extended_examples()
        self.assertEqual(len(forms), 156)
        counts = Counter()
        for code, example in forms.items():
            with self.subTest(op=example.mnemonic):
                self.assertEqual(select(example.mnemonic.upper()), code)
                i = make(code, *example.operands, profile=example.profile)
                self.assertEqual(i.encode(), example.encode())
                m = i.power_extended_info()
                counts[m.family] += 1
                self.assertEqual(m, decode(i.profile, i.encode()).power_extended_info())
                self.assertTrue(i.format())
        self.assertEqual(counts, {Family.DECIMAL: 92, Family.BINARY_QUAD: 50, Family.CONTROL: 14})
        with self.assertRaises(VarchaError):
            select("daddqo")

    def test_banks_and_rounding(self):
        d = make(select("daddq."), Operand.reg(94), Operand.reg(68), Operand.reg(70))
        self.assertEqual(d.encode().hex(), "ffc43005")
        self.assertEqual(d.format(), "daddq. f30, f4, f6")
        m = d.power_extended_info()
        self.assertEqual(m.pair_operands, 7)
        self.assertEqual((m.fpr_read, m.fpr_written), (0xf0, 3 << 30))
        self.assertEqual(d.power_fp_effects().fpr_read, 0xf0)
        self.assertEqual(d.with_operand(1, Operand.reg(64)).power_extended_info().fpr_read, 0xc3)
        with self.assertRaises(VarchaError):
            d.with_operand(0, Operand.reg(95)).encode()
        with self.assertRaises(VarchaError):
            make(select("daddq."), Operand.reg(65), Operand.reg(68), Operand.reg(70))
        q = make(select("xsmaddqpo"), Operand.reg(99), Operand.reg(103), Operand.reg(105))
        self.assertEqual(q.encode().hex(), "fc674b09")
        m = q.power_extended_info()
        self.assertTrue(m.round_to_odd)
        self.assertEqual((m.vsr_read, m.vsr_written), (0x288 << 32, 8 << 32))
        self.assertEqual(q.power_vector_effects().vsr_read, m.vsr_read)
        self.assertEqual(m.fpscr_read & 3, 0)
        self.assertEqual(q.effects.reads, 7)
        q = make(select("dcffixqq"), Operand.reg(66), Operand.reg(103))
        self.assertEqual(q.power_vector_effects().vsr_read, 1 << 39)
        self.assertEqual(q.power_fp_effects().fpr_written, 12)
        with self.assertRaises(VarchaError):
            make(q.code, *q.operands, profile=Profile.named(Target.POWER, "power9"))
        with self.assertRaises(VarchaError):
            make(select("xsrqpi"), Operand.imm(0), Operand.reg(96), Operand.reg(97), Operand.imm(1))

    def test_control_and_suffix(self):
        i = make(select("bctarl"), Operand.imm(0), Operand.imm(31), Operand.imm(2))
        m = i.power_extended_info()
        self.assertTrue(m.reserved_hint)
        self.assertEqual((m.special_read, m.special_written), (S.TAR | S.CTR, S.LR | S.CTR))
        self.assertEqual(i.effects.read, 1)
        p = make(select("pnop"), Operand.imm(0x60000000), ip=56)
        self.assertEqual(p.encode(64).hex(), "0700000060000000")
        self.assertEqual(p.format(), "pnop")
        with self.assertRaises(VarchaError):
            p.encode(60)
        with self.assertRaises(VarchaError):
            p.with_operand(0, Operand.imm(0x48000000)).encode()
        scv = make(select("scv"), Operand.imm(127)).power_extended_info()
        self.assertEqual(scv.special_written, S.MSR | S.CTR | S.LR)
        self.assertEqual(scv.ctr_undefined, 0x783f0000)
        h = make(select("hashst"), Operand.reg(31),
                 Operand.mem(Memory(base=3, width=64, displacement=-512)))
        self.assertEqual(h.encode().hex(), "7c03fda4")
        self.assertEqual(h.power_integer_effects().gpr_read, 0x80000008)
        self.assertEqual(h.power_extended_info().special_read, S.HASHKEYR)
        for word in ("44000062", "fc401a0a", "0700000048000000"):
            bad = decode(p.profile, bytes.fromhex(word))
            self.assertFalse(bad.available)
            self.assertIsNone(bad.power_extended_info())
            with self.assertRaises(VarchaError):
                bad.encode()
        self.assertIsNone(decode(p.profile, bytes.fromhex("60000000")).power_extended_info())
