"""SME group construction, SVL and feature boundaries through the installed ABI."""
import ctypes as C
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi as abi


class SmeGroups(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64-sme2")
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.opts = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_za_half_add_sub_feature_selection(self):
        half = self.base.options | self.opts["sme-f16f16"]
        fp8 = self.ext["sme-f8f16"]
        alt = replace(self.base, extensions=fp8)
        both = replace(alt, options=half)
        for raw in ("001ca4c1", "081ca4c1", "877fa5c1", "8f7fa5c1"):
            word = bytes.fromhex(raw)
            disabled = v.decode(self.base, word)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.replay(), word)
            self.rejected(v.Status.PROFILE, disabled.encode)
            self.rejected(v.Status.PROFILE, v.arm_sme_make, self.base, disabled.code,
                          *disabled.operands)
            current = v.decode(alt, word)
            meta = current.arm_sme_info()
            self.assertEqual((meta.options, meta.extensions), (alt.options, fp8))
            self.assertEqual(current.encode(), word)
            self.assertEqual(v.arm_sme_make(alt, disabled.code, *disabled.operands).encode(), word)
            primary = v.decode(both, word).arm_sme_info()
            self.assertEqual((primary.options, primary.extensions), (half, 0))
            self.assertEqual(primary, disabled.arm_sme_info())

    def test_movaz_zero_and_minimum_svl(self):
        for bit, name in enumerate(("sme2p1", "sme2p2", "sme2p3", "sme-lutv2"), 34):
            self.assertEqual(self.ext[name], 1 << bit)
        raw = bytes.fromhex("fce6c6c0")
        off = v.decode(self.base, raw)
        self.assertFalse(off.available)
        self.assertEqual(off.replay(), raw)
        self.rejected(v.Status.PROFILE, off.encode)
        m = off.arm_sme_info(128)
        self.assertEqual(m.minimum_svl, 256)
        self.assertEqual(m, off.arm_sme_info())
        self.assertEqual((m.options, m.extensions), (self.opts["sme2"], self.ext["sme2p1"]))
        self.assertEqual((m.za_read, m.za_written, m.orientation),
                         (0x8080, 0x8080, v.ArmSmeOrientation.VERTICAL))
        args = v.arm_z(28), v.arm_sme_tile(7), v.Operand.reg(15), v.Operand.imm(0)
        self.rejected(v.Status.PROFILE, v.arm_sme_make, self.base, off.code, *args)
        for key in ("sme2p1", "sme2p2", "sme2p3"):
            p = replace(self.base, extensions=self.ext[key])
            i = v.arm_sme_make(p, 0xc0c68600, *args, ip=4096)
            self.assertEqual(i.encode(ip=8192), raw)
            self.assertEqual(i.format(), "movaz {z28.d - z31.d}, za7v.d[w15, 0:3]")
            self.assertEqual(i.arm_sme_info(), m)
            self.rejected(v.Status.CONTEXT, i.arm_sme_transition, v.ArmSmeState.SM)
            self.assertEqual(i.arm_sme_transition(3).state, 3)
            edited = i.with_operand(1, v.arm_sme_tile(4))
            self.assertEqual(edited.arm_sme_info().za_written, 0x1010)
            self.assertEqual(edited.encode().hex(), "9ce6c6c0")
            self.rejected(v.Status.OPERAND, i.with_operand(0, v.arm_z(29)).arm_sme_info)
            zero = v.decode(p, bytes.fromhex("01a00fc0")).arm_sme_info()
            self.assertEqual((zero.minimum_svl, zero.za_slices, zero.vgx), (128, 4, 4))
            self.assertEqual((zero.za_read, zero.za_written), (0, 0xffff))

    def test_vector_lookup_state_and_offset(self):
        p = replace(self.base, extensions=self.ext["sme2p3"])
        raw = bytes.fromhex("f3ff68c1")
        i = v.arm_sme_make(p, 0xc120fc00, v.arm_z(19), v.arm_z(31), v.arm_z(8), v.Operand.imm(1))
        self.assertEqual(i.encode(), raw)
        m = i.arm_sme_info()
        self.assertEqual((m.zt0_read, m.state_required, m.minimum_svl), (False, v.ArmSmeState.SM, 128))
        self.assertEqual((m.vector_read, m.vector_written), (0x80000301, 0x88880000))
        self.assertEqual((m.stride[0], m.registers[1:3]), (4, (2, 2)))
        self.rejected(v.Status.RANGE, i.with_operand(3, v.Operand.imm(2)).encode)
        self.assertFalse(v.decode(replace(p, extensions=self.ext["sme2p2"]), raw).available)
        by_table = v.decode(p, bytes.fromhex("81039ac0"))
        self.assertEqual(by_table.format(), "luti6 {z1.b, z5.b, z9.b, z13.b}, zt0, {z7 - z9}")
        self.assertTrue(by_table.arm_sme_info().zt0_read)
        self.rejected(v.Status.CONTEXT, by_table.arm_sme_transition, 1)
        p = replace(self.base, extensions=self.ext["sme-lutv2"])
        first = v.arm_sme_make(p, 0xc04f03e0, v.Operand.reg(v.ArmSmeRegister.ZT0),
                               v.Operand.imm(0), v.arm_z(12))
        self.assertFalse(first.arm_sme_info().zt0_read)
        self.assertEqual(first.effects.reads, 4)
        later = first.with_operand(1, v.Operand.imm(2))
        self.assertTrue(later.arm_sme_info().zt0_read)
        self.assertEqual(later.normalized().effects.reads, 5)
        self.assertEqual(later.encode().hex(), "ec234fc0")
        self.assertEqual(later.format(), "movt zt0[2, mul vl], z12")
        strided = bytes.fromhex("d3039bc0")
        self.assertFalse(v.decode(p, strided).available)
        m = v.decode(replace(p, extensions=p.extensions | self.ext["sme2p1"]), strided).arm_sme_info()
        self.assertEqual(m.extensions, self.ext["sme-lutv2"] | self.ext["sme2p1"])

    def test_grouped_fp8_arithmetic(self):
        for raw, option, extra, text in (
            ("dc4fdcc1", None, "sme-f8f32", "fvdott za.s[w10, 4, vgx4], {z30.b, z31.b}, z12.b[3]"),
            ("e70b38c1", None, "sme-f8f16", "fmlal za.h[w8, 6:7, vgx4], {z31.b, z0.b, z1.b, z2.b}, z8.b"),
            ("ebe026c1", "fp8", None, "f1cvtl {z10.h, z11.h}, z7.b"),
            ("4bb1a8c1", "faminmax", None, "famin {z10.s, z11.s}, {z10.s, z11.s}, {z8.s, z9.s}"),
            ("9ca9efc1", "fp8", None, "fscale {z28.d - z31.d}, {z28.d - z31.d}, z15.d"),
            ("1ceaa3c1", None, "sme2p2", "fmul {z28.s - z31.s}, {z16.s - z19.s}, z1.s"),
        ):
            with self.subTest(raw=raw):
                p = replace(self.base, options=self.base.options | self.opts.get(option, 0),
                            extensions=self.ext.get(extra, 0))
                i = v.decode(p, bytes.fromhex(raw))
                self.assertTrue(i.available)
                self.assertEqual(i.format(), text)
                self.assertIsNone(i.arm_sme_outer_form())
                self.assertEqual((i.arm_sme_info().options, i.arm_sme_info().extensions),
                                 (p.options, p.extensions))
                self.assertEqual(v.arm_sme_make(p, i.code, *i.operands).encode().hex(), raw)
                if i.mnemonic == "fvdott":
                    self.assertEqual((i.arm_sme_info().vgx, i.arm_sme_info().registers[2]), (4, 2))
                if i.mnemonic == "famin":
                    self.rejected(v.Status.OPERAND, i.with_operand(1, v.arm_z(8)).encode)

    def test_minimum_query_is_additive(self):
        self.assertEqual((C.sizeof(abi.ArmSmeInfo), C.sizeof(abi.ArmSmeInfoEx)), (80, 88))
        query = abi.lib().va_arm_sme_minimum_svl
        buffers = abi.Buffers()
        source = v.decode(self.base, bytes.fromhex("fce6c6c0"))._raw(buffers)
        out = abi.U16()
        self.assertEqual(query(source, out), v.Status.OK)
        self.assertEqual(out.value, 256)
        self.assertEqual(query(None, out), v.Status.ARGUMENT)
        self.assertEqual(query(source, None), v.Status.ARGUMENT)
        source.size -= 1
        self.assertEqual(query(source, out), v.Status.ARGUMENT)
        hint = v.decode(self.base, bytes.fromhex("1f2003d5"))._raw(buffers)
        self.assertEqual(query(hint, out), v.Status.UNSUPPORTED)
        self.assertEqual(out.value, 256)
