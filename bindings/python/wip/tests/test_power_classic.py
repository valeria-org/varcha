"""Classic scalar selectors, POWER10 R bits and direct/indirect branch conditions."""
import unittest
from varcha import (
    Flow, Memory, Operand as O, PowerDestination as D, PowerPrediction as P, Profile,
    Target, VarchaError, decode, power_classic_examples, power_classic_make as make,
    power_classic_select as select, power_extended_make, power_extended_select,
)


class TestClassic(unittest.TestCase):
    def test_examples(self):
        forms = power_classic_examples()
        self.assertEqual(len(forms), 76)
        for code, example in forms.items():
            r = bool(code & 1 and example.advance == 8)
            with self.subTest(op=example.mnemonic, r=r):
                self.assertEqual(select(example.mnemonic.upper(), prefix_relative=r), code)
                i = make(code, *example.operands, profile=example.profile)
                d = decode(i.profile, i.encode())
                self.assertEqual(i.encode(), example.encode())
                self.assertEqual(d.format(), i.format())
                self.assertEqual(d.effects, i.effects)
                self.assertEqual(d.power_branch_info(), i.power_branch_info())
                self.assertEqual(d.power_integer_effects(), i.power_integer_effects())
                self.assertEqual(d.power_fp_effects(), i.power_fp_effects())
        with self.assertRaises(VarchaError):
            select("b", prefix_relative=True)
        with self.assertRaises(TypeError):
            select("b", prefix_relative=1)
        with self.assertRaises(VarchaError):
            select("blr")

    def test_prediction_and_link(self):
        p = Profile.named(Target.POWER, "ppc32")
        i = make(select("bcl"), O.imm(11), O.imm(31), O.target(8), ip=0xfffffffc, profile=p)
        m = i.power_branch_info()
        self.assertEqual(m.link_address, 0)
        self.assertEqual(m.destination, D.RELATIVE)
        self.assertEqual((m.cr_set, m.ctr_zero, m.bh), (True, True, None))
        self.assertEqual(m.prediction, P.NONE)
        self.assertFalse(m.reserved_hint)
        self.assertEqual(i.effects.read, 1)
        i = make(select("bclr"), O.imm(20), O.imm(0), O.imm(0))
        self.assertEqual(i.flow, Flow.RETURN)
        self.assertTrue(i.power_branch_info().return_hint)
        j = i.with_operand(2, O.imm(1)).normalized()
        self.assertEqual(j.flow, Flow.INDIRECT)
        self.assertFalse(j.power_branch_info().return_hint)
        self.assertFalse(j.power_branch_info().reserved_hint)
        self.assertTrue(i.with_operand(2, O.imm(2)).power_branch_info().reserved_hint)
        with self.assertRaises(VarchaError):
            make(select("bcctr"), O.imm(0), O.imm(0), O.imm(0))
        m = power_extended_make(power_extended_select("bctar"), O.imm(6), O.imm(0),
                                O.imm(1)).power_branch_info()
        self.assertEqual((m.destination, m.prediction), (D.TARGET_REGISTER, P.LIKELY_NOT_TAKEN))
        self.assertTrue(m.reserved_hint)
        self.assertIsNone(m.link_address)

    def test_prefixed_storage(self):
        addr = O.mem(Memory(base=32, target=0x1004, width=128))
        code = select("plq", prefix_relative=True)
        i = make(code, O.reg(4), addr, ip=0x1000)
        self.assertEqual(i.encode().hex(), "04100000e0800004")
        self.assertEqual(i.power_integer_effects().gpr_written, 0x30)
        self.assertEqual(i.encode(0x1008).hex(), "0413ffffe080fffc")
        self.assertEqual(i.normalized(0x1008).operands, i.operands)
        with self.assertRaises(VarchaError):
            make(code, O.reg(0), addr)
        with self.assertRaises(VarchaError):
            make(code, O.reg(4), addr, ip=60)
        with self.assertRaises(VarchaError):
            make(select("plq"), O.reg(4), addr)
        with self.assertRaises(VarchaError):
            make(code, O.reg(4), addr, profile=Profile.named(Target.POWER, "power9"))
        with self.assertRaises(VarchaError):
            make(code, O.reg(4), O.mem(Memory(base=32, target=1, width=64)))
