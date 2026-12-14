"""Direct CPUID columns for x86 encodings."""
from dataclasses import replace
import unittest

import varcha as v


class Cpuid(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.X86)

    def test_promoted_mask(self):
        raw = bytes.fromhex("62f17d0890cc")
        groups = v.decode(self.p, raw).x86_cpuid()
        self.assertEqual(tuple(map(len, groups)), (2, 3))
        (apx, dq), (same, enabled, version) = groups
        self.assertEqual(apx, same)
        self.assertEqual(apx, v.X86CpuidTest(7, 1, "edx", 1 << 21, 1 << 21, False))
        self.assertEqual(dq, v.X86CpuidTest(7, 0, "ebx", 1 << 17, 1 << 17, False))
        self.assertTrue(enabled.matches(1 << 19))
        self.assertEqual(version, v.X86CpuidTest(0x24, 0, "ebx", 255, 1, True))
        self.assertFalse(version.matches(256))
        self.assertTrue(version.matches(258))
        with self.assertRaises(OverflowError):
            version.matches(1 << 32)
        opts = v.profile_options(v.Target.X86)
        avx10 = v.profile_extensions_hi(v.Target.X86)["avx10"]
        for options, hi, active in ((opts["apx"], avx10, True), (opts["apx"], 0, False),
                                    (0, avx10, False)):
            i = v.decode(replace(self.p, options=options, extensions_hi=hi), raw)
            self.assertEqual(i.x86_cpuid(), groups)
            self.assertEqual(i.available, active)

    def test_vectors_and_scalars_in_all_modes(self):
        avx10 = v.profile_extensions_hi(v.Target.X86)["avx10"]
        for mode in (16, 32, 64):
            p = replace(self.p, mode=mode, options=0, extensions_hi=avx10)
            inst = v.decode(p, bytes.fromhex("62d24e0b525001"))
            self.assertTrue(inst.available)
            (bf16, vl), (enabled, version) = inst.x86_cpuid()
            self.assertEqual(bf16, v.X86CpuidTest(7, 1, "eax", 32, 32, False))
            self.assertEqual(vl, v.X86CpuidTest(7, 0, "ebx", 1 << 31, 1 << 31, False))
            self.assertTrue(enabled.matches(1 << 19) and version.matches(2))
            self.assertFalse(version.matches(256))
            disabled = v.decode(replace(p, extensions_hi=0), inst.bytes)
            self.assertFalse(disabled.available)
            self.assertEqual(disabled.x86_cpuid(), inst.x86_cpuid())
            (popcnt,), = v.decode(p, bytes.fromhex("f30fb8c1")).x86_cpuid()
            self.assertEqual(popcnt, v.X86CpuidTest(1, 0, "ecx", 1 << 23, 1 << 23, False))

    def test_prefetch_enumeration_is_vendor_specific(self):
        raw = bytes.fromhex("0f0d08")
        inst = v.decode(self.p, raw)
        self.assertEqual(inst.x86_cpuid(), inst.x86_cpuid("Intel"))
        amd = inst.x86_cpuid("AMD")
        self.assertEqual([len(g) for g in amd], [1, 1, 1])
        self.assertEqual([(t.register, t.mask) for t, in amd],
                         [("ecx", 1 << 8), ("edx", 1 << 29), ("edx", 1 << 31)])
        self.assertEqual(len(inst.x86_cpuid("intel")), 1)
        self.assertIsNone(v.decode(self.p, b"\xf0" + raw).x86_cpuid("AMD"))
        wt = v.decode(self.p, bytes.fromhex("0f0d10"))
        self.assertIsNone(wt.x86_cpuid("AMD"))
        self.assertEqual(wt.mnemonic, "prefetchwt1")
        with self.assertRaises(ValueError):
            inst.x86_cpuid("other")
        with self.assertRaises(TypeError):
            inst.x86_cpuid(2)

    def test_rex2_requires_apx_in_every_group(self):
        for raw, groups in (("d50001c1", (1,)), ("d58058c1", (2,)),
                            ("d580d4c1", (3,)), ("d58001d6", (2, 2))):
            i = v.decode(self.p, bytes.fromhex(raw))
            reqs = i.x86_cpuid()
            self.assertEqual(tuple(map(len, reqs)), groups)
            for apx, *_ in reqs:
                self.assertEqual((apx.leaf, apx.subleaf, apx.register, apx.mask),
                                 (7, 1, "edx", 1 << 21))
        self.assertIsNone(v.decode(self.p, bytes.fromhex("f0d50001c1")).x86_cpuid())

    def test_feature_groups(self):
        for raw, count in (("62e4fc14030d00000000", 2), ("62f47c0888c0", 3), ("62ccfc08f0f8", 1)):
            i = v.decode(self.p, bytes.fromhex(raw))
            group, = i.x86_cpuid()
            self.assertEqual(len(group), count)
        self.assertIsNone(v.decode(self.p, b"\x90").x86_cpuid())
        self.assertIsNone(v.decode(self.p, bytes.fromhex("f00f0d08")).x86_cpuid())
