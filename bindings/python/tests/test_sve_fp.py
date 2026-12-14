"""SVE floating-point form discovery, construction and metadata across ABI 4."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import ArmSveFpField as F, ArmSvePolicy as Policy


class SveFp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64-sve2")
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.opts = v.profile_options(v.Target.ARM)
        cls.catalog = v.arm_sve_fp_forms()

    def rejected(self, expected, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, expected)

    def test_catalogue(self):
        self.assertEqual(len(self.catalog), 330)
        self.assertEqual(len({f.name for f in self.catalog.values()}), 105)
        self.assertEqual(sum(f.reads_fpmr for f in self.catalog.values()), 30)
        for code, f in self.catalog.items():
            with self.subTest(code=f"{code:08x}"):
                self.assertEqual(v.arm_sve_fp_from_code(code), f)
                raw = code.to_bytes(4, "little")
                p = replace(self.base, options=f.options, extensions=f.extensions)
                i = v.decode(p, raw)
                self.assertTrue(i.available)
                self.assertEqual(i.arm_sve_fp_form(), f)
                self.assertEqual(len(f.fields), len(i.operands))
                self.assertEqual(f.policy, i.arm_sve_info().policy)
                self.assertEqual((f.reads, f.writes), (i.effects.reads, i.effects.writes))
                for n, kind in enumerate(f.fields):
                    if kind in (F.Z, F.PAIR, F.PREDICATE, F.VECTOR128, F.SCALAR):
                        self.assertEqual(f.element_bits[n], i.arm_sve_info().element_bits[n])
                args = [90 if kind == F.DEGREES and f.name == "fcadd" else 0
                        for kind in f.fields]
                # Encoded zero can select 0.5 or 1.0 instead of 0.0.
                for k, kind in enumerate(f.fields):
                    if kind == F.FLOAT_BITS:
                        args[k] = i.operands[k].value
                b = f.make(p, *args, ip=4096)
                self.assertEqual(b.encode(ip=8192), raw)
                self.assertEqual(b.arm_sve_fp_form(), f)
                self.assertEqual(b.arm_sve_info(), i.arm_sve_info())
                self.assertEqual((b.operands, b.effects), (i.operands, i.effects))
                self.assertEqual(v.arm_sve_make(p, code, *i.operands).encode(), raw)
                if f.streaming_options:
                    q = replace(p, options=f.streaming_options, extensions=f.streaming_extensions)
                    self.assertEqual(v.arm_sve_fp_make(q, code, *args).encode(), raw)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sve_fp_from_code, 0x6588a000)

    def test_pair_and_predicated_top(self):
        p = replace(self.base, options=self.opts["sve2"] | self.opts["fp8"])
        f = self.catalog[0x650a3c00]
        self.assertEqual(f.fields, (F.Z, F.PAIR))
        self.assertEqual(f.element_bits, (8, 32))
        raw = bytes.fromhex("c33f0a65")
        unavailable = v.decode(self.base, raw)
        self.assertFalse(unavailable.available)
        self.assertEqual(unavailable.arm_sve_fp_form(), f)
        self.assertEqual(unavailable.replay(), raw)
        self.rejected(v.Status.PROFILE, f.make, self.base, 3, 30)
        i = f.make(p, 3, 30)
        self.assertEqual(i.format(), "fcvtnt z3.b, {z30.s, z31.s}")
        self.assertEqual(i.arm_sve_info().vector_read, 0xc0000008)
        self.rejected(v.Status.OPERAND, f.make, p, 3, 31)
        self.rejected(v.Status.OPERAND, f.make, p, 3, 30, 31)
        self.rejected(v.Status.OPERAND, replace(f, lanes=2).make, p, 3, 30)
        edited = replace(i, operands=(v.arm_z(8), v.arm_z(6)))
        self.assertEqual(edited.arm_sve_info().vector_read, 0x1c0)
        self.assertEqual(edited.arm_sve_fp_form(), f)
        self.assertEqual(edited.encode(), bytes.fromhex("c83c0a65"))
        q = replace(self.base, extensions=self.ext["sve2p2"])
        for code, registers in ((0x6480a000, 768), (0x6481a000, 256)):
            b = self.catalog[code].make(q, 9, 7, 8)
            self.assertEqual(b.arm_sve_info().policy, Policy.ZERO)
            self.assertEqual(b.arm_sve_info().vector_read, registers)

    def test_lanes_and_streaming(self):
        f = self.catalog[0x6420c000]
        self.assertEqual(f.fields, (F.Z, F.Z, F.Z, F.LANE))
        self.assertEqual(f.lanes, 16)
        self.assertTrue(f.reads_fpmr)
        for name in ("ssve-fp8fma", "ssve-fp8dot4", "ssve-fp8dot2"):
            q = replace(self.base, options=self.opts["sme2"], extensions=self.ext[name])
            b = f.make(q, 31, 30, 7, 15)
            self.assertEqual(b.encode(), bytes.fromhex("dfcf3f64"))
            self.assertEqual(b.format(), "fmlallbb z31.s, z30.b, z7.b[15]")
            self.rejected(v.Status.RANGE, f.make, q, 31, 30, 7, 16)
            self.rejected(v.Status.RANGE, f.make, q, 31, 30, 8, 15)
        for key, name in ((0x64e0e000, "sve-b16mm"), (0x6420e400, "sve-f16f32mm")):
            self.assertEqual(self.catalog[key].extensions, self.ext[name])

    def test_reduction(self):
        p = replace(self.base, extensions=self.ext["sve2p1"])
        f = self.catalog[0x6490a000]
        self.assertEqual(f.fields, (F.VECTOR128, F.PREDICATE, F.Z))
        b = f.make(p, 31, 7, 9)
        self.assertEqual(b.format(), "faddqv v31.4s, p7, z9.s")
        self.assertEqual(b.arm_sve_info().vector_written, 1 << 31)
        self.assertEqual(b.arm_sve_info().predicate_read, 128)
        self.rejected(v.Status.RANGE, f.make, p, 31, 8, 9)
