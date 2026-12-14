"""SVE transfer shapes, access metadata and checked edits."""

from dataclasses import replace
import unittest

import varcha as v

A = v.ArmSveAddress
X = v.ArmSveExtend


class SveTransfers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64-sve")
        cls.opts = v.profile_options(v.Target.ARM)
        cls.ext = v.profile_extensions(v.Target.ARM)
        cls.full = v.Profile(v.Target.ARM, 64, cls.opts["sve2"] | cls.opts["f64mm"],
                             cls.ext["sve2p1"])

    def rejected(self, expected, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_catalog(self):
        forms = v.arm_sve_transfer_examples()
        self.assertEqual(len(forms), 427)
        for key, i in forms.items():
            with self.subTest(key=hex(key)):
                self.assertEqual(i.bytes, b"")
                m = i.arm_sve_info(256)
                self.assertEqual((i.profile.options, i.profile.extensions), (m.feature, m.extensions))
                addr = i.operands[-1].value
                predicate = i.operands[0] == v.arm_p(0)
                self.assertEqual(v.arm_sve_transfer_select(
                    i.mnemonic.upper(), m.element_bits[0], m.address, address_bits=m.address_bits,
                    extend=m.extend, scale=addr.scale, predicate=predicate), key)
                new = v.arm_sve_memory(key, addr.base, addr.index, addr.displacement)
                self.assertEqual(new, i.operands[-1])
                pg = 0 if m.policy != v.ArmSvePolicy.NONE else None
                fresh = v.arm_sve_transfer_build(self.full, key, 0, pg, new)
                self.assertEqual(fresh.operands, i.operands)
                self.assertEqual(fresh.arm_sve_info(256), m)
                self.assertEqual(fresh.encode(0x1000), i.encode())
                self.assertEqual(v.decode(v.Target.ARM, i.encode()).arm_sve_info(256), m)

    def test_replicate(self):
        code = v.arm_sve_transfer_select("ld1roh", 16, A.IMMEDIATE)
        mem = v.arm_sve_memory(code, 33, displacement=-256)
        i = v.arm_sve_transfer_build(self.full, code, 0, 2, mem)
        self.assertEqual(i.encode().hex(), "2028a8a4")
        self.assertEqual(i.format(), "ld1roh {z0.h}, p2/z, [x1, #-256]")
        self.assertEqual(i.arm_sve_info().replicate_bytes, 32)
        self.assertEqual(i.arm_sve_info(512).footprint, 32)
        self.rejected(v.Status.OPERAND, i.arm_sve_info, 128)
        self.rejected(v.Status.PROFILE, v.arm_sve_transfer_build, self.base, code, 0, 2, mem)
        self.rejected(v.Status.ALIGNMENT, v.arm_sve_memory, code, 33, 0, 16)
        self.rejected(v.Status.RANGE, v.arm_sve_memory, code, 33, 0, 256)
        edited = i.with_operand(2, v.arm_sve_memory(code, 64, displacement=224))
        self.assertEqual(edited.arm_sve_info().gpr_read, 1 << 31)
        self.assertEqual(edited.arm_sve_info(1024).transfer_bytes, 32)

    def test_quadword_lists(self):
        code = v.arm_sve_transfer_select("ld4q", 128, A.SCALED)
        mem = v.arm_sve_memory(code, 64, displacement=-32)
        i = v.arm_sve_transfer_build(self.full, code, 30, 7, mem)
        self.assertEqual(i.encode().hex(), "feff98a5")
        m = i.arm_sve_info(384)
        self.assertEqual((m.vector_written, m.registers, m.transfer_bytes), (0xc0000003, 4, 192))
        self.assertEqual((m.memory_bits, m.byte_offset), (128, -1536))
        self.assertEqual(m.extensions, self.ext["sve2p1"])
        self.assertEqual((m.streaming_feature, m.streaming_extensions),
                         (self.opts["sme2"], self.ext["sme2p1"]))
        for p in (replace(self.full, extensions=self.ext["sve2p3"]),
                  v.Profile(v.Target.ARM, 64, m.streaming_feature, m.streaming_extensions)):
            self.assertTrue(v.decode(p, i.encode()).available)
        self.rejected(v.Status.ALIGNMENT, v.arm_sve_memory, code, 64, 0, -31)
        self.rejected(v.Status.OPERAND, i.with_operand(1, v.Operand.imm(3)).encode)
        self.rejected(v.Status.OPERAND, v.arm_sve_transfer_build, self.full, code, 1, None, mem)
        self.rejected(v.Status.OPERAND, v.arm_sve_transfer_build, self.full, code, 1, 255, mem)

    def test_prefetch(self):
        code = v.arm_sve_transfer_select("prfw", 0, A.VECTOR_OFFSET, address_bits=64,
                                         extend=X.SXTW, scale=4)
        mem = v.arm_sve_memory(code, 61, 118)
        i = v.arm_sve_transfer_build(self.base, code, 9, 7, mem)
        self.assertEqual(i.encode().hex(), "a95f76c4")
        m = i.arm_sve_info(512)
        self.assertEqual((m.vector_read, m.gpr_read, m.prefetch), (1 << 22, 1 << 29, 9))
        self.assertEqual((m.transfer_bytes, m.footprint, m.registers), (0, None, 0))
        self.assertEqual(i.format(), "prfw pstl1strm, p7, [x29, z22.d, sxtw #2]")
        self.assertIn("#9", i.render(aliases=False).text)
        self.assertIn("#15", i.with_operand(0, v.Operand.imm(15)).format())
        self.rejected(v.Status.RANGE, i.with_operand(0, v.Operand.imm(16)).encode)
        self.rejected(v.Status.OPERAND, v.arm_sve_memory, code, 61, 32)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sve_transfer_select, "prfw", 32, A.SCALED)
        with self.assertRaises(OverflowError):
            v.arm_sve_transfer_build(self.base, code, 256, 7, mem)
