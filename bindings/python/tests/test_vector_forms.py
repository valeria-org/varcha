"""Independent encoding examples from Intel XED, GNU gas and LLVM MC."""
from dataclasses import replace
import unittest

from varcha import (BsrAccess, ButterflyControl, EvexOptions, EvexRounding, Profile,
                    Status, Target, VarchaError, X86Fault, decode, profile_extensions_2, profile_options,
                    x86_bsr0, x86_tmm, x86_vector_forms, x86_vector_info, x86_xmm,
                    x86_ymm, x86_zmm)


class VectorFormTests(unittest.TestCase):
    def setUp(self):
        self.p = Profile.default(Target.X86)

    def test_reserved_ymm_sae(self):
        for mode, a, mr, dst, src in ((32, 0xf5, 0xd3, 2, 3), (64, 0xa5, 0xf7, 22, 23)):
            p = replace(self.p, mode=mode)
            strict = replace(p, options=p.options | profile_options(Target.X86)["strict-encoding"])
            for op, name in ((0x6c, "vcvttps2uqqs"), (0x6d, "vcvttps2qqs")):
                for d in (0x18, 0x9f):
                    data = bytes((0x62, a, 0x79, d, op, mr))
                    i = decode(p, data + b"\x90")
                    self.assertEqual((i.mnemonic, i.replay()), (name, data))
                    self.assertEqual(i.operands, (x86_ymm(dst), x86_xmm(src)))
                    self.assertFalse(i.available)
                    self.assertTrue(i.x86_diagnostics().invalid_operand)
                    self.assertEqual(i.x86_diagnostics().fault, X86Fault.INVALID_OPCODE)
                    info = x86_vector_info(i)
                    self.assertEqual(info.form.bits, 256)
                    self.assertEqual(info.options, EvexOptions(mask=d & 7, zeroing=bool(d & 128),
                                                               rounding=EvexRounding.SAE))
                    with self.assertRaises(VarchaError) as error:
                        decode(strict, data)
                    self.assertEqual(error.exception.status,
                                     Status.INVALID if mode == 64 else Status.UNSUPPORTED)
                    with self.assertRaises(VarchaError) as error:
                        i.encode()
                    self.assertEqual(error.exception.status, Status.PROFILE)
                    with self.assertRaises(VarchaError) as error:
                        info.form.build(*i.operands, profile=p, options=info.options)
                    self.assertEqual(error.exception.status, Status.INVALID)

    def test_inventory_and_copy_direction(self):
        forms = x86_vector_forms()
        self.assertEqual(len(forms), 504)
        self.assertEqual(len({f.code for f in forms}), 504)
        self.assertEqual(len({f.name for f in forms}), 195)
        self.assertIsNone(x86_vector_info(decode(self.p, b"\x90")))
        for mnemonic, forward, reverse in (("vmovd", "62f17e087eca", "62f17d08d6d1"),
                                            ("vmovw", "62f57e086eca", "62f57e087ed1")):
            copies = x86_vector_forms(mnemonic, 128)
            self.assertEqual(len(copies), 2)
            args = x86_xmm(1), x86_xmm(2)
            encodings = {f.build(*args).encode().hex() for f in copies}
            self.assertEqual(encodings, {forward, reverse})

    def test_masks_and_rounding(self):
        f, = x86_vector_forms("VCOMXSH", 128)
        opts = EvexOptions(rounding=EvexRounding.SAE)
        item = f.build(x86_xmm(2), x86_xmm(3), options=opts)
        self.assertEqual(item.encode().hex(), "62f57e182fd3")
        self.assertEqual(x86_vector_info(item).options, opts)
        self.assertEqual(f.avx10_version, 2)
        for opts in (EvexOptions(mask=8), EvexOptions(zeroing=True), EvexOptions(rounding=7),
                     EvexOptions(mask=1, zeroing=2), EvexOptions(rounding=EvexRounding.NEAREST)):
            with self.assertRaises(VarchaError):
                f.build(x86_xmm(2), x86_xmm(3), options=opts)
        for reg in (x86_xmm, x86_ymm):
            with self.assertRaises(VarchaError):
                reg(32)
        f, = x86_vector_forms("vcvt2ps2phx", 256)
        self.assertEqual(f.build(x86_ymm(2), x86_ymm(3), x86_ymm(4)).encode().hex(), "62f2652867d4")

    def test_butterfly_and_scale_groups(self):
        f, = x86_vector_forms("vpmldsabflydq", 128)
        item = f.build(x86_xmm(30), x86_xmm(29), x86_xmm(28), 0x7b)
        self.assertEqual(item.encode().hex(), "62039500dcf47b")
        self.assertEqual(x86_vector_info(item).butterfly, ButterflyControl(3, 2, True, 3))
        f, = x86_vector_forms("bsrmovf")
        item = f.build(x86_bsr0(), x86_zmm(1), x86_zmm(2))
        self.assertEqual(item.encode().hex(), "62f6f44895c2")
        self.assertEqual(x86_vector_info(item).bsr_access, BsrAccess.WRITE_FULL)
        f, = x86_vector_forms("top8fmxbf4ps")
        item = f.build(x86_tmm(3), x86_zmm(29), x86_zmm(28), 0x7b)
        self.assertEqual(item.encode().hex(), "62931e408cdd7b")
        v = x86_vector_info(item)
        self.assertEqual(v.bsr_access, BsrAccess.READ_GROUPS)
        self.assertEqual((v.scale_groups, v.scale_format, v.reserved_scale), ((3, 3), "E5M3", 32))

    def test_ace_pair_and_profile(self):
        data = bytes.fromhex("62929f7048da")
        i = decode(self.p, data)
        v = x86_vector_info(i)
        self.assertEqual(v.options.rounding, EvexRounding.TOWARD_ZERO)
        self.assertEqual(v.source_pair, (x86_zmm(26).value, x86_zmm(27).value))
        self.assertEqual((v.mxcsr_read, v.mxcsr_written), (0x8040, 0))
        self.assertEqual(v.form.build(*i.operands, options=v.options).encode(), data)
        bit = profile_extensions_2(Target.X86)["ace-op-fp64"]
        off = replace(self.p, extensions_2=self.p.extensions_2 & ~bit)
        other = decode(off, data)
        self.assertFalse(other.available)
        self.assertEqual(x86_vector_info(other), v)
        with self.assertRaises(VarchaError) as err:
            v.form.build(*i.operands, profile=off)
        self.assertEqual(err.exception.status, Status.PROFILE)
        with self.assertRaises(VarchaError):
            v.form.build(x86_tmm(3), x86_zmm(27), x86_zmm(28))
