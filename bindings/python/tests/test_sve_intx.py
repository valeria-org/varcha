"""A64 SVE indexed integers, optional groups and paired narrowing."""
import unittest
from dataclasses import replace

import varcha as v


class SveIntegers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64-sve2")
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.opts = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_templates(self):
        forms = v.arm_sve_intx_examples()
        self.assertEqual(len(forms), 441)
        for key, i in forms.items():
            with self.subTest(key=hex(key)):
                m = i.arm_sve_info()
                self.assertEqual(i.bytes, b"")
                self.assertEqual((m.feature, m.extensions), (i.profile.options, i.profile.extensions))
                self.assertEqual(v.arm_sve_intx_select(i.mnemonic.upper(), *m.element_bits[:2],
                                                       indexed="[" in i.format()), key)
                j = v.arm_sve_make(i.profile, key, *i.operands, ip=4)
                self.assertEqual(j.arm_sve_info(), m)
                self.assertEqual(j.encode(8), key.to_bytes(4, "little"))
                self.assertEqual(v.decode(i.profile, j.encode()).operands, i.operands)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sve_intx_select, "sdot", 32, 32)
        self.rejected(v.Status.OPERAND, v.arm_sve_intx_select, "sdot", 32, 16, indexed=2)

    def test_indexed(self):
        code = v.arm_sve_intx_select("sqrdcmlah", 16, 16, indexed=True)
        args = v.arm_z(3), v.arm_z(31), v.arm_z(7), v.Operand.imm(3), v.Operand.imm(270)
        i = v.arm_sve_make(self.base, code, *args)
        self.assertEqual(i.encode().hex(), "e37fbf44")
        self.assertEqual(i.format(), "sqrdcmlah z3.h, z31.h, z7.h[3], #270")
        self.assertEqual(i.arm_sve_info().vector_read, 0x80000088)
        self.rejected(v.Status.RANGE, i.with_operand(3, v.Operand.imm(4)).encode)
        self.rejected(v.Status.RANGE, i.with_operand(2, v.arm_z(8)).encode)
        self.rejected(v.Status.OPERAND, i.with_operand(4, v.Operand.imm(45)).encode)
        self.assertEqual(i.with_operand(4, v.Operand.imm(90)).encode().hex(), "e377bf44")

    def test_pair(self):
        code = v.arm_sve_intx_select("sqrshrn", 8, 16)
        args = v.arm_z(0), v.arm_z(30), v.Operand.imm(2), v.Operand.imm(8)
        self.rejected(v.Status.PROFILE, v.arm_sve_make, self.base, code, *args)
        p = replace(self.base, extensions=self.ext["sve2p3"])
        i = v.arm_sve_make(p, code, *args)
        self.assertEqual(i.encode().hex(), "c02ba845")
        self.assertEqual(i.format(), "sqrshrn z0.b, {z30.h, z31.h}, #8")
        self.assertEqual(i.arm_sve_info().vector_read, 0xc0000000)
        self.rejected(v.Status.OPERAND, i.with_operand(1, v.arm_z(31)).encode)
        self.rejected(v.Status.OPERAND, i.with_operand(2, v.Operand.imm(1)).encode)
        self.rejected(v.Status.RANGE, i.with_operand(3, v.Operand.imm(0)).encode)
        self.assertEqual(i.with_operand(1, v.arm_z(2)).arm_sve_info().vector_read, 12)

    def test_profile_paths(self):
        for raw, primary, alt in [("01680245", "sve-pmull128", "ssve-aes"),
                                  ("3fb0c345", "sve-bitperm", "ssve-bitperm")]:
            data = bytes.fromhex(raw)
            disabled = v.decode(self.base, data)
            self.assertFalse(disabled.available)
            self.rejected(v.Status.PROFILE, disabled.encode)
            info = disabled.arm_sve_info()
            self.assertEqual(info.extensions, self.ext[primary])
            self.assertEqual(info.streaming_feature, self.opts["sme2"])
            self.assertTrue(info.streaming_extensions & self.ext[alt])
            p = v.Profile(v.Target.ARM, 64, info.streaming_feature, info.streaming_extensions)
            self.assertEqual(v.decode(p, data).encode(), data)
        p = replace(self.base, extensions=self.ext["sve-aes"])
        self.assertFalse(v.decode(p, bytes.fromhex("01680245")).available)
