"""AArch32 CP14 and CP15 construction, permissions and relative addressing."""
import unittest
import varcha as v

idx, imm, reg = v.Operand.index, v.Operand.imm, v.Operand.reg


class Coprocessor(unittest.TestCase):
    def test_examples(self):
        for mode in (32, 16):
            examples = v.arm_coprocessor_examples(mode)
            self.assertEqual(len(examples), 13)
            for code, sample in examples.items():
                with self.subTest(mode=mode, code=hex(code)):
                    self.assertFalse(sample.bytes)
                    i = v.arm_coprocessor_make(sample.profile, code, *sample.operands)
                    original = v.decode(sample.profile, i.encode())
                    self.assertEqual(sample.encode(), original.bytes)
                    self.assertEqual(i.effects, original.effects)
                    self.assertEqual(i.operands, original.operands)
                    self.assertEqual(i.format(), original.format())
        with self.assertRaises(v.VarchaError):
            v.arm_coprocessor_examples(64)

    def test_predicates_and_selectors(self):
        p = v.Profile.named(v.Target.ARM, "a32")
        args = idx(14), imm(2), reg(3), idx(0x45), imm(6)
        i = v.arm_coprocessor_make(p, 0x0e000e10, *args, condition=1)
        self.assertEqual(i.encode().hex(), "d53e441e")
        self.assertEqual(i.format(), "mcrne p14, #2, r3, c4, c5, #6")
        t = v.Profile.named(v.Target.ARM, "t32")
        j = v.arm_coprocessor_make(t, 0xee000e10, *args, origin=v.Cursor(2, 0x18))
        self.assertEqual(j.format(), i.format())
        self.assertEqual(j.encode().hex(), "44eed53e")
        for bad in [(idx(13), *args[1:]), (*args[:3], idx(256), args[4]),
                    (*args[:2], reg(15), *args[3:]), (*args[:-1], imm(8))]:
            with self.assertRaises(v.VarchaError):
                v.arm_coprocessor_make(p, 0x0e000e10, *bad)
        with self.assertRaises(v.VarchaError):
            v.arm_coprocessor_make(v.Profile.named(v.Target.ARM, "t32-m"), 0xee000e10, *args)

    def test_literal_and_unindexed(self):
        p = v.Profile.named(v.Target.ARM, "a32")
        a = v.Operand.mem(v.Memory(base=15, width=32, target=0x1008))
        i = v.arm_coprocessor_make(p, 0x0d1f5e00, idx(14), idx(5), a, origin=v.Cursor(0x1000))
        self.assertEqual(i.encode(0x1010).hex(), "045e1fed")
        j = v.arm_coprocessor_make(p, 0x0c905e00, idx(14), idx(5), a, imm(255),
                                  origin=v.Cursor(0x1000))
        self.assertEqual(j.format(), "ldc p14, c5, [pc], {255}")
        with self.assertRaises(v.VarchaError) as err:
            j.encode(0x1010)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
