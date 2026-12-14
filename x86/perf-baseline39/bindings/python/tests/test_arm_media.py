"""A32 and T32 media construction, DSP selection and predicate state."""
import unittest
import varcha as v


class MediaForms(unittest.TestCase):
    def setUp(self):
        self.forms = v.arm_media_forms()
        self.regs = tuple(v.Operand.reg(r) for r in (1, 2, 3))
        self.a32 = v.Profile.named(v.Target.ARM, "a32")
        self.base = v.Profile.named(v.Target.ARM, "t32-m")
        self.dsp = v.Profile.named(v.Target.ARM, "t32-dsp")

    def test_inventory(self):
        self.assertEqual(len(self.forms), 123)
        self.assertEqual(sum(f.a32_code is not None for f in self.forms.values()), 115)
        self.assertEqual(sum(f.requires_dsp for f in self.forms.values()), 90)
        self.assertEqual(len({f.t32_code for f in self.forms.values()}), 123)
        f = self.forms["sadd16"]
        self.assertEqual(f.make(self.dsp, *self.regs).encode().hex(), "92fa03f1")
        self.assertFalse(v.decode(self.base, bytes.fromhex("92fa03f1")).available)
        with self.assertRaises(v.VarchaError) as err:
            f.make(self.base, *self.regs)
        self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        with self.assertRaises(v.VarchaError):
            f.make(self.a32, *self.regs, condition=15)
        with self.assertRaises(v.VarchaError):
            f.make(self.dsp, *self.regs, condition=0)
        with self.assertRaises(v.VarchaError):
            f.make(self.a32, *self.regs, origin=v.Cursor(a=8))

    def test_predication(self):
        f = self.forms["sadd16"]
        i = f.make(self.a32, *self.regs, condition=1)
        self.assertEqual(i.format(), "sadd16ne r1, r2, r3")
        self.assertEqual(i.encode().hex(), "131f1216")
        self.assertFalse(i.bytes)
        self.assertEqual((i.effects.read, i.effects.written), (4, 480))
        it = v.decode(self.dsp, bytes.fromhex("08bf"))
        t = f.make(self.dsp, *self.regs, origin=v.Cursor(2, 8))
        self.assertEqual(t.format(), "sadd16eq r1, r2, r3")
        self.assertEqual(t.effects, i.effects)
        self.assertEqual(t.encode().hex(), "92fa03f1")
        with self.assertRaises(v.VarchaError) as err:
            t.encode(6)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        self.assertEqual(v.assemble([v.Block(32, (it, t))]).data.hex(), "08bf92fa03f1")
        plain = self.forms["qadd"].make(self.a32, *self.regs)
        self.assertEqual((plain.effects.read, plain.effects.written), (16, 16))
