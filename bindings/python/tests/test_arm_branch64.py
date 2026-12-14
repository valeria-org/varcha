"""Checked A64 branch creation and form identity across the native ABI."""
import unittest
import varcha as v


class Branch64(unittest.TestCase):
    def setUp(self):
        opts = v.profile_options(v.Target.ARM)
        self.p = v.Profile(v.Target.ARM, 64, opts["hbc"] | opts["cmpbr"])

    def test_examples(self):
        forms = v.arm_branch64_forms()
        self.assertEqual(len(forms), 51)
        self.assertEqual(sum(f.uses_condition for f in forms.values()), 2)
        self.assertEqual(sum(f.compare_bits is not None for f in forms.values()), 36)
        for code, f in forms.items():
            with self.subTest(code=hex(code)):
                data = code.to_bytes(4, "little")
                i = v.decode(self.p, data)
                self.assertEqual(i.mnemonic, f.name)
                made = f.make(self.p, *i.operands, condition=0 if f.uses_condition else None)
                self.assertFalse(made.bytes)
                self.assertEqual(made.format(), i.format())
                self.assertEqual(made.encode(), data)
                self.assertEqual(made.effects, i.effects)
                if f.feature:
                    p = v.Profile(v.Target.ARM, 64)
                    disabled = v.decode(p, data)
                    self.assertFalse(disabled.available)
                    self.assertEqual(disabled.replay(), data)
                    with self.assertRaises(v.VarchaError) as err:
                        f.make(p, *i.operands, condition=0 if f.uses_condition else None)
                    self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_aliases_and_range(self):
        op = v.Operand
        for name, lhs, rhs, text, data in [
            ("cbge", 32, op.imm(64), "cbgt x0, #63, 0x8", "40801ff5"),
            ("cble", 1, op.signed(-1), "cblt w1, #0, 0x8", "41002075"),
            ("cbblo", 1, op.reg(2), "cbbhi w2, w1, 0x8", "42804174"),
        ]:
            i = v.arm_compare_branch(self.p, name, lhs, rhs, 8)
            self.assertEqual(i.format(), text)
            self.assertEqual(i.encode().hex(), data)
            self.assertEqual(i.encode(8)[0] & 0xE0, 0)
            with self.assertRaises(v.VarchaError) as err:
                i.encode(1036)
            self.assertEqual(err.exception.status, v.Status.RANGE)
        for rhs in (op.reg(32), op.imm(0), op.signed(-1), op.imm(65)):
            with self.assertRaises(v.VarchaError):
                v.arm_compare_branch(self.p, "cbge", 1, rhs, 0)
        f = v.arm_branch64_forms()[0x54000010]
        j = f.make(self.p, op.target(0x24), condition=2)
        self.assertEqual(j.format(), "bc.hs 0x24")
        self.assertEqual(j.encode().hex(), "32010054")
        with self.assertRaises(v.VarchaError):
            f.make(self.p, op.target(0x24))
