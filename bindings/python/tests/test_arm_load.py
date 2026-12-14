"""A64 transfer templates, indexed operands and PC-relative literals."""
from dataclasses import replace
import unittest

import varcha as v


class LoadForms(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")

    def test_constrained_pair_and_authenticated_load(self):
        p = replace(self.p, options=v.profile_options(v.Target.ARM)["pauth"])
        for word, mnemonic, size in ((0xADE00000, "ldp", 32),
                                     (0xF8200C00, "ldraa", 8)):
            data = word.to_bytes(4, "little")
            for profile in (self.p, p):
                i = v.decode(profile, data)
                self.assertFalse(i.available)
                self.assertEqual(i.mnemonic, mnemonic)
                self.assertEqual(i.replay(), data)
                self.assertEqual(i.arm_load_info(), v.ArmLoadInfo(1, 1, size, 0, False, True))
                if size == 32:
                    self.assertEqual(i.arm_vector_effects().vector_written, 1)
                else:
                    self.assertEqual(i.arm_pauth_info().read_bytes, size)
                    with self.assertRaises(v.VarchaError) as err:
                        v.arm_pauth_make(p, i.code, *i.operands)
                    self.assertEqual(err.exception.status, v.Status.OPERAND)
                with self.assertRaises(v.VarchaError) as err:
                    i.encode()
                self.assertEqual(err.exception.status, v.Status.PROFILE)
                with self.assertRaises(v.VarchaError) as err:
                    replace(i, available=True).encode()
                expected = v.Status.PROFILE if size == 8 and profile == self.p else v.Status.OPERAND
                self.assertEqual(err.exception.status, expected)

    def test_constrained(self):
        for word in (0x38c00400, 0xb8800c00, 0x68c00420, 0x69400020, 0xa8400020):
            data = word.to_bytes(4, "little")
            i = v.decode(self.p, data)
            self.assertFalse(i.available)
            self.assertTrue(i.arm_load_info().constrained)
            with self.assertRaises(v.VarchaError) as err:
                i.arm_load_address(0)
            self.assertEqual(err.exception.status, v.Status.PROFILE)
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

    def test_address(self):
        for op, item in v.arm_load_examples().items():
            with self.subTest(op=hex(op)):
                value = item.arm_load_address(42, 0)
                data = v.decode(item.profile, item.encode())
                self.assertEqual(value, data.arm_load_address(42, 0))
                self.assertEqual(value is None, op == 0xf8a04818)
        literal = v.decode(self.p, bytes.fromhex("40000058"), ip=0x1000)
        self.assertEqual(literal.arm_load_address(), v.ArmLoadAddress(0x1008))
        pair = v.decode(self.p, bytes.fromhex("ff03e068"))
        self.assertEqual(pair.arm_load_address(0x100), v.ArmLoadAddress(0x100, (64, 0)))
        indexed = v.decode(self.p, bytes.fromhex("e8d8e078"))
        self.assertEqual(indexed.arm_load_address(base=1, index=0xffffffff),
                         v.ArmLoadAddress(2**64 - 1))
        with self.assertRaises(v.VarchaError) as err:
            indexed.arm_load_address(0)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        for bad in (-1, 2**64):
            with self.assertRaises(OverflowError):
                indexed.arm_load_address(1, bad)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("1f2003d5")).arm_load_address())

    def test_fp_simd_addresses(self):
        def read(hex_bytes):
            return v.decode(self.p, bytes.fromhex(hex_bytes), ip=0x1000)

        self.assertEqual(read("02fcff9c").arm_load_address(), v.ArmLoadAddress(0xf80))
        self.assertEqual(read("e2dbe03c").arm_load_address(16, 0xffffffff), v.ArmLoadAddress(0))
        pair = read("228c9f6c")
        self.assertEqual(pair.arm_load_info(), v.ArmLoadInfo(2, 2, 0, 16, False))
        self.assertEqual(pair.arm_load_address(1), v.ArmLoadAddress(1, (33, 505)))
        for data, count in (("ff5bff4d", 4), ("ffefff4d", 32)):
            item = read(data)
            self.assertEqual(item.arm_load_info().read_bytes, count)
            self.assertEqual(item.arm_load_address(16), v.ArmLoadAddress(16, (64, 16 + count)))
        item = read("3f20c04c")
        self.assertEqual(item.arm_load_info(), v.ArmLoadInfo(3, 2, 64, 0, False))
        self.assertEqual(item.arm_load_address(1, 2**64 - 1), v.ArmLoadAddress(1, (33, 0)))
        with self.assertRaises(v.VarchaError) as err:
            item.arm_load_address(16)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        with self.assertRaises(v.VarchaError) as err:
            read("0000e0ad").arm_load_address(0)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertIsNone(read("200420f8").arm_load_address(0))

    def test_single_base_extensions(self):
        for catalog in (v.arm_lsui_examples, v.arm_rcw_examples,
                        v.arm_fpatomic_examples, v.arm_ordered_examples):
            for example in catalog().values():
                with self.subTest(catalog=catalog.__name__, code=hex(example.code)):
                    info = example.arm_load_info()
                    self.assertFalse(info.constrained or info.prefetch)
                    self.assertGreater(info.read_bytes + info.written_bytes, 0)
                    raw = example.encode()
                    decoded = v.decode(example.profile, raw)
                    self.assertEqual(decoded.arm_load_info(), info)
                    self.assertEqual(decoded.arm_load_address(1024), example.arm_load_address(1024))
                    inactive = v.decode(self.p, raw)
                    self.assertEqual(inactive.arm_load_info(), info)
                    with self.assertRaises(v.VarchaError) as err:
                        inactive.arm_load_address(1024)
                    self.assertEqual(err.exception.status, v.Status.PROFILE)

        enabled = v.Profile.named(v.Target.ARM, "a64-atomics")
        item = v.decode(enabled, bytes.fromhex("24fc6208"))  # CASPAL W2,W3,W4,W5,[X1]
        self.assertEqual(item.arm_load_info(), v.ArmLoadInfo(62, 12, 8, 8, False))
        self.assertEqual(item.arm_load_address(1024), v.ArmLoadAddress(1024))
        item = v.decode(self.p, bytes.fromhex("221422c8"))  # STXP W2,X2,X5,[X1]
        self.assertTrue(item.arm_load_info().constrained)
        with self.assertRaises(v.VarchaError) as err:
            item.arm_load_address(1024)
        self.assertEqual(err.exception.status, v.Status.PROFILE)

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
        self.assertEqual(i.arm_load_address(1), v.ArmLoadAddress(1))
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
