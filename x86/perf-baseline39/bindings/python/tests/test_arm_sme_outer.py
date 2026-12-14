"""Exercise the additive ABI 4 SME metadata and ZA outer-product catalog."""
from collections import Counter
import ctypes as C
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi as abi, ArmSmeOuterArgs as Args, ArmSmeOuterLayout as Layout


class SmeOuter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = v.Profile.named(v.Target.ARM, "a64-sme2")
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.opts = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_catalog(self):
        forms = v.arm_sme_outer_forms()
        self.assertEqual(Counter(f.layout for f in forms.values()),
                         {Layout.PREDICATED: 36, Layout.QUARTER: 136, Layout.SPARSE: 13})
        self.assertEqual(sum(bool(f.extensions) for f in forms.values()), 151)
        for code, f in forms.items():
            with self.subTest(code=f"{code:08x}"):
                self.assertEqual(f, v.arm_sme_outer_from_code(code))
                p = replace(self.p, options=f.feature, extensions=f.extensions)
                args = {Layout.PREDICATED: Args.predicated(0, 0, 0, 0, 0),
                        Layout.QUARTER: Args.quarter(0, 0, 16),
                        Layout.SPARSE: Args.sparse(0, 0, 0, 20, 0)}[f.layout]
                i = f.make(p, args, ip=0x1000)
                raw = code.to_bytes(4, "little")
                self.assertEqual(i.encode(ip=0x2000), raw)
                self.assertEqual(i.arm_sme_outer_form(), f)
                j = v.decode(p, raw)
                self.assertTrue(j.available)
                self.assertEqual(j.arm_sme_outer_form(), f)
                self.assertEqual((j.mnemonic, j.operands, j.effects), (f.name, i.operands, i.effects))
                meta = i.arm_sme_info()
                self.assertEqual((meta.feature, meta.extensions), (f.feature, f.extensions))
                self.assertEqual((meta.state_required, meta.za_bits), (3, f.tile_bits))
                self.assertEqual(v.arm_sme_make(p, code, *i.operands).encode(), raw)
                if f.extensions:
                    off = v.decode(self.p, raw)
                    self.assertFalse(off.available)
                    self.assertEqual(off.arm_sme_info(), meta)
                    self.assertEqual(off.arm_sme_outer_form(), f)
                    self.assertEqual(off.replay(), raw)
                    self.rejected(v.Status.PROFILE, f.make, self.p, args)
                    self.rejected(v.Status.PROFILE, off.encode)

    def test_pair_banks_and_abi(self):
        bits = [self.ext[n] for n in ("sme-mop4", "sme-f8f32", "sme-f8f16", "sme-tmop")]
        self.assertEqual(bits, [1 << n for n in range(16, 20)])
        self.assertEqual((C.sizeof(abi.ArmSmeInfo), abi.ArmSmeInfoEx.extensions.offset,
                          C.sizeof(abi.ArmSmeInfoEx), C.sizeof(abi.ArmSmeOuterArgs)), (80, 80, 88, 8))
        p = replace(self.p, extensions=bits[0])
        raw = bytes.fromhex("c3031e80")
        i = v.decode(p, raw)
        f = i.arm_sme_outer_form()
        self.assertEqual((f.name, f.tile_bits, f.source_bits, f.left_count, f.right_count),
                         ("fmop4a", 32, 32, 2, 2))
        self.assertEqual(i.arm_sme_info().vector_read, 0xc000c000)
        self.assertEqual(i.arm_sme_info().za_read, 0x8888)
        pair = Args.quarter(3, 14, 30)
        self.assertEqual(v.arm_sme_outer_make(p, f.code, pair).encode(), raw)
        j = i.with_operand(1, v.arm_z(2))
        self.assertEqual(j.arm_sme_info().vector_read, 0xc000000c)
        self.assertEqual(j.arm_sme_outer_form(), f)
        self.assertEqual(j.encode(), f.make(p, replace(pair, zn=2)).encode())
        self.rejected(v.Status.OPERAND, i.with_operand(1, v.arm_z(3)).arm_sme_outer_form)
        self.rejected(v.Status.OPERAND, replace(f, source_bits=8).make, p, pair)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sme_outer_from_code, f.code | 1)
        for args in (replace(pair, pn=1), replace(pair, zk=20), replace(pair, za=4),
                     replace(pair, zm=14), replace(pair, zn=16), replace(pair, zm=31),
                     Args.predicated(0, 0, 0, 0, 0), replace(pair, layout=3)):
            self.rejected(v.Status.OPERAND, f.make, p, args)
        for n in (-1, 256):
            with self.assertRaises(OverflowError):
                f.make(p, replace(pair, zm=n))
        buffers = abi.Buffers()
        source = i._raw(buffers)
        old, new = abi.ArmSmeInfo(), abi.ArmSmeInfoEx()
        dll = abi.lib()
        self.assertEqual(dll.va_arm_sme_query(source, 0, old), v.Status.OK)
        self.assertEqual(dll.va_arm_sme_query_ex(source, 0, new), v.Status.OK)
        self.assertEqual(bytes(old), bytes(new.info))
        self.assertEqual(new.extensions, bits[0])
        self.assertEqual(dll.va_arm_sme_outer_at(0, None), v.Status.ARGUMENT)
        source.size -= 1
        self.assertEqual(dll.va_arm_sme_query_ex(source, 0, new), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_outer_query(source, abi.ArmSmeOuterForm()), v.Status.ARGUMENT)
        self.assertEqual(new.info.za_read, 0x8888)

    def test_sparse_and_predicated(self):
        p = replace(self.p, extensions=self.ext["sme-tmop"])
        f = v.arm_sme_outer_from_code(0x80400000)
        args = Args.sparse(3, 2, 7, 30, 2)
        i = f.make(p, args)
        self.assertEqual(i.encode().hex(), "63184780")
        self.assertEqual(i.arm_sme_info().vector_read, 0x4000008c)
        for other in (replace(args, zn=31), replace(args, zk=24), replace(args, pn=1)):
            self.rejected(v.Status.OPERAND, f.make, p, other)
        self.rejected(v.Status.RANGE, f.make, p, replace(args, index=4))
        h = v.arm_sme_outer_from_code(0x80a00008)
        s = v.arm_sme_outer_from_code(0x80a00000)
        p = replace(self.p, extensions=self.ext["sme-f8f16"])
        args = Args.predicated(1, 13, 11, 5, 2)
        i = h.make(p, args)
        self.assertEqual(i.encode().hex(), "a955ab80")
        self.assertEqual(i.arm_sme_info().predicate_read, 0x24)
        self.assertEqual(s.make(p, args).arm_sme_info().extensions, self.ext["sme-f8f32"])
        self.rejected(v.Status.PROFILE, h.make, replace(p, extensions=s.extensions), args)
        self.rejected(v.Status.OPERAND, s.make, p, replace(args, pm=8))
        self.assertIsNone(v.decode(p, bytes.fromhex("1f2003d5")).arm_sme_outer_form())
        self.assertIsNone(v.arm_sme_make(p, v.ArmSmeOp.SMSTOP, v.Operand.imm(3)).arm_sme_outer_form())
