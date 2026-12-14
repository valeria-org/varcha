"""A64 transfer templates, indexed operands and PC-relative literals."""
from dataclasses import replace
import unittest

import varcha as v


class LoadForms(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")

    def test_constrained(self):
        for word in (0x38c00400, 0xb8800c00, 0x68c00420, 0x69400020, 0xa8400020):
            data = word.to_bytes(4, "little")
            i = v.decode(self.p, data)
            self.assertFalse(i.available)
            self.assertTrue(i.arm_load_info().constrained)
            self.assertEqual(i.replay(), data)
            with self.assertRaises(v.VarchaError) as err:
                i.encode()
            self.assertEqual(err.exception.status, v.Status.PROFILE)
            with self.assertRaises(v.VarchaError):
                v.arm_load_make(self.p, i.code, *i.operands)
        # ZR and SP use the same encoded number for distinct registers.
        i = v.decode(self.p, bytes.fromhex("ff0f40f8"))
        self.assertTrue(i.available)
        self.assertFalse(i.arm_load_info().constrained)

    def test_examples(self):
        examples = v.arm_load_examples()
        self.assertEqual(len(examples), 209)
        for code, example in examples.items():
            with self.subTest(code=hex(code)):
                self.assertFalse(example.bytes)
                made = v.arm_load_make(example.profile, code, *example.operands)
                i = v.decode(example.profile, example.encode())
                self.assertEqual(v.decode(self.p, example.encode()).available, example.profile == self.p)
                self.assertEqual(made.encode(), i.bytes)
                self.assertEqual((i.code, i.operands), (code, example.operands))
                self.assertEqual(made.format(), i.format())
                self.assertIsNotNone(made.arm_load_info())
                self.assertEqual(made.arm_load_info(), i.arm_load_info())
                self.assertEqual(made.arm_load_info(), example.arm_load_info())

    def test_ls64_and_guarded_stores(self):
        ext = v.profile_extensions(v.Target.ARM)
        p = replace(self.p, extensions=ext["ls64-accdata"])
        i = v.decode(p, bytes.fromhex("d6d23ff8"))
        self.assertEqual(i.format(), "ld64b x22, [x22]")
        self.assertEqual(i.arm_load_info(), v.ArmLoadInfo(1 << 22, 255 << 22, 64, 0, False))
        mem = v.Operand.mem(v.Memory(base=64, width=512))
        status = v.arm_load_make(p, 0xf820a000, v.Operand.reg(63), v.Operand.reg(32), mem)
        self.assertEqual(status.format(), "st64bv0 xzr, x0, [sp]")
        self.assertEqual(status.arm_load_info(), v.ArmLoadInfo(0x800000ff, 0, 0, 64, False))
        for value in (33, 56, 63, 64):
            with self.assertRaises(v.VarchaError):
                v.arm_load_make(p, 0xf83fd000, v.Operand.reg(value), mem)
        gcs = replace(self.p, extensions=ext["gcs"])
        j = v.decode(gcs, bytes.fromhex("ff1f1fd9"))
        self.assertEqual(j.format(), "gcssttr xzr, [sp]")
        self.assertEqual(j.arm_load_info(), v.ArmLoadInfo(1 << 31, 0, 0, 8, False))

    def test_range_prefetch(self):
        p = replace(self.p, extensions=v.profile_extensions(v.Target.ARM)["rprfm"])
        i = v.arm_load_make(p, 0xf8a04818, v.Operand.imm(0), v.Operand.reg(34),
                            v.Operand.mem(v.Memory(base=33)))
        self.assertEqual(i.encode().hex(), "3848a2f8")
        self.assertEqual(i.format(), "rprfm pldkeep, x2, [x1]")
        self.assertEqual(i.arm_load_info(), v.ArmLoadInfo(6, 0, 0, 0, True))
        nop = v.decode(self.p, i.encode())
        self.assertTrue(nop.available)
        self.assertEqual(nop.arm_load_info(), v.ArmLoadInfo(0, 0, 0, 0, False))
        self.assertEqual(nop.encode(), i.encode())

    def test_indexed(self):
        m = v.Memory(base=39, index=0, scale=2, width=16)
        def make(addr, code=0x78e0d800):
            return v.arm_load_make(self.p, code, v.Operand.reg(8), v.Operand.mem(addr))
        i = make(m)
        self.assertEqual(i.format(), "ldrsh w8, [x7, w0, sxtw #1]")
        self.assertEqual(i.encode().hex(), "e8d8e078")
        self.assertEqual(i.arm_load_info(), v.ArmLoadInfo(129, 256, 2, 0, False))
        for bad in (replace(m, target=0), replace(m, index=32), replace(m, scale=1)):
            with self.assertRaises(v.VarchaError):
                make(bad)
        with self.assertRaises(v.VarchaError) as err:
            make(m, i.code | 1)
        self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("1f2003d5")).arm_load_info())

    def test_literal_and_writeback(self):
        addr = v.Memory(base=66, target=0x1008, width=64)
        i = v.arm_load_make(self.p, 0x58000000, v.Operand.reg(32), v.Operand.mem(addr), ip=0x1000)
        self.assertEqual(i.encode().hex(), "40000058")
        self.assertEqual(i.encode(0x1004).hex(), "20000058")
        self.assertEqual(i.arm_load_info(), v.ArmLoadInfo(0, 1, 8, 0, False))
        h = v.arm_load_make(self.p, 0xd8000000, v.Operand.imm(0),
                            v.Operand.mem(replace(addr, width=0)), ip=0x1000)
        self.assertEqual(h.arm_load_info(), v.ArmLoadInfo(0, 0, 0, 0, True))
        pair = v.decode(self.p, bytes.fromhex("ff03e068"))
        self.assertEqual(pair.arm_load_info(), v.ArmLoadInfo(1 << 31, 1 << 31 | 1, 8, 0, False))
