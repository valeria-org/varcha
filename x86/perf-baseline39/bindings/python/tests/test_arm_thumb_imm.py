"""Wide Thumb integer immediate construction and checked relocation."""
from dataclasses import replace
import unittest

import varcha as v

reg = v.Operand.reg
imm = v.Operand.imm
target = v.Operand.target


class ThumbImmediate(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32")
        self.forms = v.arm_thumb_imm_forms()

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_selectors_and_predication(self):
        self.assertEqual(len(self.forms), 33)
        self.assertEqual(len({f.code for f in self.forms.values()}), 33)
        big = replace(self.p, options=v.profile_options(v.Target.ARM)["big-endian"])
        for name, form in self.forms.items():
            self.assertEqual(name, form.name)
            op = name.split(".")[0]
            args = [reg(1), reg(2), imm(32)]
            if op in ("tst", "teq", "cmn", "cmp", "mov", "movs", "mvn", "mvns", "movw", "movt"):
                args = [reg(1), imm(32)]
            if op == "adr":
                args = [reg(1), target(0x20)]
            for p in (self.p, big):
                for it in (0, 0x18):
                    with self.subTest(name=name, endian=p.options, it=it):
                        at = v.Cursor(2, it)
                        made = form.make(p, *args, origin=at)
                        self.assertFalse(made.bytes)
                        self.assertEqual(made.advance, 4)
                        self.assertEqual(made.origin, at)
                        raw = made.encode()
                        self.assertEqual(len(raw), 4)
                        decoded, after = v.step(p, raw, at)
                        self.assertEqual(after.a, 0)
                        self.assertEqual(decoded.code, form.code)
                        self.assertEqual(decoded.operands, tuple(args))
                        self.assertEqual(decoded.effects, made.effects)
                        self.assertEqual(decoded.format(), made.format())
                        if it:
                            self.assertTrue(made.effects.read & 4)
                            self.rejected(v.Status.CONTEXT, made.encode, 4)

    def test_adr_relocation_and_wrap(self):
        adr = self.forms["adr.w"]
        i = adr.make(self.p, reg(3), target(0x1210), origin=v.Cursor(0x1002))
        self.assertEqual(i.encode().hex(), "0ff20c23")
        self.assertEqual(i.encode(0x1110).hex(), "0ff2fc03")
        for ip in [0x1002, 0x1110, 0x13fe]:
            moved = v.decode(self.p, i.encode(ip), ip)
            self.assertEqual(moved.operands, i.operands)
        wrap = adr.make(self.p, reg(3), target(1), origin=v.Cursor(0xfffffffe))
        self.assertEqual(wrap.normalized().operands, wrap.operands)
        self.rejected(v.Status.RANGE, i.encode, 0)
        self.rejected(v.Status.RANGE, adr.make, self.p, reg(3), target(1 << 32))
        self.rejected(v.Status.OPERAND, adr.make, self.p, reg(3), imm(4))
        self.rejected(v.Status.OPERAND, self.forms["movw"].make, self.p, reg(3), target(4))

    def test_constants_and_carry(self):
        mov = self.forms["movs.w"]
        for value, code, set_bit, cleared in (
            (0xff00ff, "5ff0ff12", 0, 0),
            (0x80000000, "5ff00042", 2, 0),
            (0x100, "5ff48072", 0, 2),
        ):
            i = mov.make(self.p, reg(2), imm(value))
            self.assertEqual(i.encode().hex(), code)
            self.assertEqual((i.effects.written, i.effects.set, i.effects.cleared),
                             (12, set_bit, cleared))
        addw = self.forms["addw"]
        plain = addw.make(self.p, reg(1), reg(2), imm(4095))
        self.assertEqual(plain.encode().hex(), "02f6ff71")
        self.rejected(v.Status.RANGE, plain.with_operand(2, imm(4096)).encode)
        self.rejected(v.Status.RANGE, self.forms["add.w"].make, self.p, reg(1), reg(2), imm(4095))
        self.rejected(v.Status.RANGE, mov.make, self.p, reg(2), imm(0x1234))
        movt = self.forms["movt"]
        upper = v.arm_thumb_imm_make(self.p, movt.code, reg(4), imm(0xbeef), origin=v.Cursor(2, 0x18))
        self.assertEqual(upper.format(), "movtne r4, #48879")
        self.assertEqual(upper.encode().hex(), "cbf6ef64")
        self.assertEqual((upper.effects.reads, upper.effects.writes), (1, 1))
        self.rejected(v.Status.RANGE, movt.make, self.p, reg(2), imm(65536))
        self.rejected(v.Status.OPERAND, movt.make, self.p, reg(15), imm(0))

    def test_invalid_states(self):
        movw = self.forms["movw"]
        for mode in [32, 64]:
            self.rejected(v.Status.PROFILE, movw.make, v.Profile(v.Target.ARM, mode), reg(3), imm(0))
        self.rejected(v.Status.ALIGNMENT, movw.make, self.p, reg(3), imm(0), origin=v.Cursor(1))
        self.assertEqual(movw.make(self.p, reg(3), imm(0), origin=v.Cursor(0, 0xe8)).format(), "movw r3, #0")
        for at in (v.Cursor(0, 0xec), v.Cursor(0, 8, 8), v.Cursor(0, 0, 8)):
            self.rejected(v.Status.CONTEXT, movw.make, self.p, reg(3), imm(0), origin=at)
        self.rejected(v.Status.UNSUPPORTED, v.arm_thumb_imm_make, self.p, 0, reg(0), imm(0))
        m = v.Profile.named(v.Target.ARM, "t32-m")
        self.assertEqual(movw.make(m, reg(3), imm(0)).encode(), movw.make(self.p, reg(3), imm(0)).encode())
        self.assertEqual(movw.make(self.p, reg(13), imm(0)).format(), "movw sp, #0")
        with self.assertRaises(v.VarchaError):
            movw.make(m, reg(13), imm(0))
