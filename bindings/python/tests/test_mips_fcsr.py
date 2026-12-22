"""Architectural FCSR fields and disabled FP records on both instruction encodings."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import MipsFpException as E, MipsFpRounding as R, MipsFcsrField as F


class MipsFcsr(unittest.TestCase):
    def setUp(self):
        self.opts = v.profile_options(v.Target.MIPS)

    def rejected(self, status, func, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            func(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    @staticmethod
    def variants(standard, micro):
        for name, word in [("mips32r2", standard), ("micromips32", micro)]:
            p = v.Profile.named(v.Target.MIPS, name)
            data = word.to_bytes(4, "big")
            little = data[::-1] if name.startswith("mips") else data[1::-1] + data[:1:-1]
            make = v.mips_standard_make if name.startswith("mips") else v.mips_micro_make
            yield p, little, make
            yield replace(p, options=p.options | 1), data, make

    def test_arithmetic_and_control_registers(self):
        for p, data, make in self.variants(0x46062080, 0x54C41030):
            i = v.decode(p, data)
            self.assertEqual(i.format(), "add.s $f2, $f4, $f6")
            status = i.mips_fcsr_effects()
            self.assertEqual(status.exceptions, E.INEXACT | E.OVERFLOW | E.UNDERFLOW | E.INVALID)
            self.assertEqual(status.conditional, 0x5c)
            self.assertEqual(status.read & F.RM, F.RM)
            self.assertEqual(status.written, F.CAUSE)
            self.assertEqual(status.rounding, R.CURRENT)
            self.assertEqual(make(i.code, *i.operands, profile=p).mips_fcsr_effects(), status)
            disabled = v.decode(replace(p, options=p.options | self.opts["no-fpu"]), data)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.mips_fcsr_effects(), status)
            self.assertEqual(disabled.replay(), data)
            self.rejected(v.Status.PROFILE, disabled.encode)
        for selector, mask, read in [
                (25, F.FCC, 0),
                (26, F.CAUSE | F.FLAGS, F.ENABLES),
                (28, F.FS | F.RM | F.ENABLES, F.CAUSE),
                (31, F.FCC | F.FS | F.CAUSE | F.ENABLES | F.FLAGS | F.RM, 0)]:
            for p, data, _ in self.variants(0x44C20000 | selector << 11, 0x5440183B | selector << 16):
                f = v.decode(p, data).mips_fcsr_effects()
                self.assertEqual((f.written, f.read), (mask, read))
                self.assertEqual(f.conditional, F.IMPLEMENTATION if selector == 31 else 0)
                self.assertEqual((f.rounding, f.exceptions), (R.NONE, 0))
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").mips_fcsr_effects())
        self.assertIsNone(v.decode(v.Target.MIPS, bytes(4)).mips_fcsr_effects())

    def test_disabled_wide_and_paired(self):
        for std, micro, feature, name in [
                (0x460020A5, 0x5444013B, ["fp64"], "cvt.l.s"),
                (0x46C62080, 0x54C41230, ["fp64", "paired-single"], "add.ps"),
                (0x44420800, 0x5441103B, ["ufr"], "cfc1")]:
            for p, raw, make in self.variants(std, micro):
                i = v.decode(p, raw)
                self.assertFalse(i.available)
                self.assertEqual(i.replay(), raw)
                self.assertEqual(i.mnemonic, name)
                self.rejected(v.Status.PROFILE, i.encode)
                self.rejected(v.Status.PROFILE, make, i.code, *i.operands, profile=p)
                q = replace(p, options=p.options | sum(self.opts[n] for n in feature))
                j = v.decode(q, raw)
                self.assertTrue(j.available)
                self.assertEqual(i.operands, j.operands)
                self.assertEqual(i.mips_fcsr_effects(), j.mips_fcsr_effects())
                self.assertEqual(i.mips_fp_effects(), j.mips_fp_effects())
                self.assertEqual(make(i.code, *i.operands, profile=q).encode(), raw)
        for p, raw, make in self.variants(0x46262080, 0x54C41130):
            narrow = replace(p, options=p.options | self.opts["r6"] | self.opts["fp32"])
            i = v.decode(narrow, raw)
            self.assertFalse(i.available)
            for operand in i.operands:
                self.assertEqual(v.MipsFpRegister.from_id(operand.value).kind, v.MipsFpKind.DOUBLE)
            self.rejected(v.Status.PROFILE, make, i.code, *i.operands, profile=narrow)
            self.rejected(v.Status.UNSUPPORTED, v.MipsFpRegister.fpr, narrow, 2, 64)

    def test_reserved_and_wrong_release(self):
        for p, raw, _ in self.variants(0x44421000, 0x5442103B):
            self.rejected(v.Status.UNSUPPORTED, v.decode, p, raw)
            self.rejected(v.Status.TRUNCATED, v.decode, p, raw[:3])
        for p, raw, _ in self.variants(0x4442C800, 0x5459103B):
            self.assertEqual(v.decode(p, raw).mips_fcsr_effects().read, F.FCC)
            r6 = replace(p, options=p.options | self.opts["r6"])
            self.rejected(v.Status.UNSUPPORTED, v.decode, r6, raw)
        for p, raw, _ in self.variants(0x462620C0, 0x54C41930):
            self.rejected(v.Status.INVALID, v.decode, p, raw)
