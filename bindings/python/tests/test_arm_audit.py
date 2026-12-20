"""A64 explicit addressing, effects coverage, scalable FP status and streaming legality."""
from dataclasses import replace
import struct
import unittest

import varcha as v


class ArmAddressingTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.ARM)

    def decode(self, word):
        return v.decode(self.p, struct.pack("<I", word))

    def test_reselect_decoded_addressing(self):
        cases = (
            (0xF8410C20, v.ArmAddressing.pre_index()),      # ldr x0, [x1, #16]!
            (0xF8410420, v.ArmAddressing.post_index()),     # ldr x0, [x1], #16
            (0x4CDF7000, v.ArmAddressing.post_index()),     # ld1 {v0.16b}, [x0], #16
            (0xF862F820, v.ArmAddressing.index(v.ArmExtend.SXTX, True)),
            (0x38627820, v.ArmAddressing.index(v.ArmExtend.LSL, True)),  # explicit lsl #0
        )
        for word, addressing in cases:
            i = self.decode(word)
            chosen = v.arm_select(i.mnemonic, *i.operands, profile=self.p, addressing=addressing)
            self.assertEqual(chosen.encode(), struct.pack("<I", word), hex(word))

            def attempt(**options):
                try:
                    return v.arm_select(i.mnemonic, *i.operands, profile=self.p, **options)
                except v.VarchaError as exc:
                    return exc.status
            # Plain addressing is the ordinary selector, which never adds writeback.
            same = attempt()
            self.assertEqual(attempt(addressing=v.ArmAddressing()), same)
            if isinstance(same, v.Instruction):
                self.assertNotEqual(same.encode(), struct.pack("<I", word), hex(word))

    def test_addressing_errors(self):
        i = self.decode(0xF9400820)  # ldr x0, [x1, #16]
        for name in ("ldur", "ldtr"):
            with self.assertRaises(v.VarchaError) as caught:
                v.arm_select(name, *i.operands, profile=self.p, addressing=v.ArmAddressing.pre_index())
            self.assertEqual(caught.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_select("ldr", *i.operands, profile=self.p,
                         addressing=v.ArmAddressing.index(v.ArmExtend.SXTW))
        self.assertEqual(caught.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_select("ldr", *i.operands, profile=self.p, condition=0,
                         addressing=v.ArmAddressing.post_index())
        self.assertEqual(caught.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_select("ldr", *i.operands, profile=self.p,
                         addressing=v.ArmAddressing(v.ArmAddressingKind.PRE_INDEX, v.ArmExtend.LSL))
        self.assertEqual(caught.exception.status, v.Status.OPERAND)
        asm = v.ArmAssembler(self.p)
        asm.instruction("ldr", *i.operands, addressing=v.ArmAddressing.post_index())
        self.assertEqual(asm.assemble().data, struct.pack("<I", 0xF8410420))


class ArmEffectsTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.ARM)

    def decode(self, word):
        return v.decode(self.p, struct.pack("<I", word))

    def test_audit(self):
        nop = self.decode(0xD503201F).arm_audit()
        self.assertTrue(nop.complete)
        self.assertTrue(all(nop.get(c).kind == v.ArmCoverageKind.NONE for c in v.ArmEffectCategory))
        fadd = self.decode(0x4E20D400).arm_audit()
        self.assertEqual(fadd.registers, v.ArmCoverage(v.ArmCoverageKind.KNOWN, v.ArmEffectSource.SIMD))
        self.assertEqual(fadd.fp_status.source, v.ArmEffectSource.FP_CONTROLS)
        self.assertEqual(fadd.matrix.source, v.ArmEffectSource.STREAMING)
        scalar = self.decode(0x5E21B800).arm_audit()  # fcvtms s0, s0
        self.assertEqual(scalar.matrix, v.ArmCoverage(v.ArmCoverageKind.KNOWN,
                                                      v.ArmEffectSource.STREAMING))
        self.assertTrue(scalar.complete)
        sme = self.decode(0x80800000).arm_audit()  # fmopa za0.s
        self.assertEqual(sme.fp_status.source, v.ArmEffectSource.SME_FP_CONTROLS)
        bf16 = self.decode(0x81800000).arm_audit()  # bfmopa
        self.assertEqual(bf16.fp_status.source, v.ArmEffectSource.SME_FP_CONTROLS)
        bfscale = self.decode(0x65098000).arm_audit()  # bfscale z0.h, p0/m, z0.h, z0.h
        self.assertEqual(bfscale.get(v.ArmEffectCategory.FP_STATUS).source,
                         v.ArmEffectSource.SVE_FP_CONTROLS)
        self.assertTrue(bfscale.complete)
        x86 = v.decode(v.Profile.default(v.Target.X86), b"\x90")
        self.assertIsNone(x86.arm_audit())

    def test_scalable_fp_controls_and_streaming(self):
        frintp = self.decode(0x65C1A000)  # frintp z0.d, p0/m, z0.d
        c = frintp.arm_sve_fp_controls()
        self.assertEqual(c.fpcr_read, v.ArmFpcrRead.ALWAYS)
        self.assertEqual(c.fpsr_may_set, v.ArmFpsr.IOC | v.ArmFpsr.IDC)
        self.assertIsNone(c.merge_operand)
        self.assertIsNone(frintp.arm_sme_fp_controls())
        fp8 = self.decode(0x80A00000).arm_sme_fp_controls()  # FP8 fmopa
        self.assertEqual(fp8.fpsr_may_set, v.ArmFpsr(0))
        self.assertTrue(fp8.fpmr_read & v.ArmFpmr.F8S1)
        # SME instructions that write ZA set no FPSR flag.
        self.assertEqual(self.decode(0x81800000).arm_sme_fp_controls().fpsr_may_set, v.ArmFpsr(0))
        self.assertEqual(self.decode(0x80800000).arm_sme_fp_controls().fpsr_may_set, v.ArmFpsr(0))
        bf16_all = (v.ArmFpsr.IOC | v.ArmFpsr.IDC | v.ArmFpsr.OFC
                    | v.ArmFpsr.UFC | v.ArmFpsr.IXC)
        bfadd = self.decode(0x65000000).arm_sve_fp_controls()  # bfadd z0.h, z0.h, z0.h
        self.assertEqual(bfadd.fpsr_may_set, bf16_all)
        self.assertEqual(self.decode(0x65098000).arm_sve_fp_controls().fpsr_may_set, bf16_all)
        self.assertEqual(self.decode(0x65098000).arm_sve_fp_controls().fpmr_read, v.ArmFpmr(0))
        self.assertEqual(self.decode(0xC120A180).arm_sme_fp_controls().fpsr_may_set, bf16_all)
        self.assertEqual(self.decode(0xC120A180).arm_sme_fp_controls().fpmr_read, v.ArmFpmr(0))
        bfmmla = self.decode(0x64E0E000).arm_sve_fp_controls()  # non-widening bfmmla .h
        self.assertEqual(bfmmla.fpsr_may_set, bf16_all)
        self.assertEqual(bfmmla.fpmr_read, v.ArmFpmr(0))
        bf8_flags = v.ArmFpsr.IOC | v.ArmFpsr.OFC | v.ArmFpsr.UFC | v.ArmFpsr.IXC
        bf8_fpmr = v.ArmFpmr.NSCALE | v.ArmFpmr.OSC | v.ArmFpmr.OSM | v.ArmFpmr.F8D
        for word, fn in ((0xC164E000, "arm_sme_fp_controls"), (0x650A3800, "arm_sve_fp_controls")):
            ctrl = getattr(self.decode(word), fn)()
            self.assertEqual(ctrl.fpcr_read, v.ArmFpcrRead.ALWAYS)
            self.assertEqual(ctrl.fpsr_may_set, bf8_flags)
            self.assertEqual(ctrl.fpmr_read, bf8_fpmr)
        self.assertEqual(self.decode(0x651AA000).arm_sve_fp_controls().fpsr_may_set,  # flogb .h
                         v.ArmFpsr.IOC)
        self.assertEqual(self.decode(0x4E20D400).arm_streaming(), v.ArmStreaming.REQUIRES_FA64)
        self.assertEqual(self.decode(0x1E202800).arm_streaming(), v.ArmStreaming.LEGAL)
        self.assertEqual(self.decode(0x0E012C00).arm_streaming(), v.ArmStreaming.LEGAL)  # smov b[0]
        self.assertEqual(self.decode(0x0E032C00).arm_streaming(), v.ArmStreaming.REQUIRES_FA64)
        self.assertEqual(self.decode(0x5E20DC00).arm_streaming(), v.ArmStreaming.LEGAL)  # fmulx s
        # Arm 2025-12/2026-03 ASL gates these 36 forms on FEAT_SME_FA64 or FEAT_FPRCVT.
        self.assertEqual(v.ArmStreaming.REQUIRES_FA64_OR_FPRCVT, 3)
        for word in (0x5E21D800, 0x5E21B800):  # scvtf s0, s0; fcvtms s0, s0
            inst = self.decode(word)
            self.assertEqual(inst.arm_streaming(), v.ArmStreaming.REQUIRES_FA64_OR_FPRCVT)
            audit = inst.arm_audit()
            self.assertTrue(audit.complete)
            self.assertEqual(audit.matrix.source, v.ArmEffectSource.STREAMING)
        self.assertEqual(self.decode(0x1E7E0000).arm_streaming(),  # fjcvtzs
                         v.ArmStreaming.REQUIRES_FA64)
        self.assertEqual(self.decode(0x3C200000).arm_streaming(), v.ArmStreaming.LEGAL)  # ldbfadd
        self.assertEqual(self.decode(0x3C200000).arm_audit().matrix.kind, v.ArmCoverageKind.NONE)
        self.assertEqual(self.decode(0x1E740000).arm_streaming(), v.ArmStreaming.LEGAL)  # fcvtms fprcvt
        self.assertEqual(self.decode(0xECC00001).arm_streaming(), v.ArmStreaming.LEGAL)  # ldtp fpsimd
        self.assertEqual(self.decode(0x1D400800).arm_streaming(),  # ldapur fpsimd
                         v.ArmStreaming.REQUIRES_FA64)
        self.assertEqual(self.decode(0x0D418400).arm_streaming(),  # ldap1 advsimd
                         v.ArmStreaming.REQUIRES_FA64)
        self.assertIsNone(self.decode(0xD503201F).arm_streaming())

    def test_chkfeat_and_amx_vendor_gap(self):
        chkfeat = self.decode(0xD503251F)
        info = chkfeat.arm_scalar64_info()
        self.assertEqual((info.x_read, info.x_written), (1 << 16, 1 << 16))
        self.assertEqual(chkfeat.arm_audit().registers.gap, v.ArmEffectGap.HINT)
        self.assertEqual(v.ArmEffectGap.VENDOR, 4)
        self.assertEqual(v.ArmEffectGap.UNCLASSIFIED, 5)
        amx = v.decode(v.Profile.named(v.Target.ARM, "apple-m1-max"),
                       struct.pack("<I", 0x00201140))
        self.assertEqual(amx.arm_audit().fp_status.gap, v.ArmEffectGap.VENDOR)

    def test_arm_pack(self):
        inst = self.decode(0x91000420)  # add x0, x1, #1
        packed = inst.arm_pack()
        self.assertEqual((packed.word, packed.code, packed.available), (0x91000420, inst.code, True))
        self.assertEqual(packed.format(self.p), "add x0, x1, #1")
        ops = list(inst.operands)
        ops[2] = v.Operand.imm(2)
        edited = replace(inst, operands=tuple(ops))
        repacked = edited.arm_pack()
        self.assertEqual(repacked.word, 0x91000820)
        self.assertEqual(repacked.format(self.p), "add x0, x1, #2")
        nop = v.decode(v.Profile.default(v.Target.X86), b"\x90")
        with self.assertRaises(v.VarchaError) as caught:
            nop.arm_pack()
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)

    def test_unallocated_pstate(self):
        i = self.decode(0xD501449F)
        self.assertEqual((i.code, i.available, i.flow), (v.ARM_UNALLOCATED_PSTATE, False, v.Flow.TRAP))
        self.assertEqual(i.format(), "msr s0_1_c4_c4_4, xzr")
        self.assertEqual([op.value for op in i.operands], [1, 4, 4, 63])
        audit = i.arm_audit()
        self.assertEqual(audit.registers.gap, v.ArmEffectGap.EXCEPTION)
        self.assertEqual(audit.memory.kind, v.ArmCoverageKind.NONE)
        with self.assertRaises(v.VarchaError) as caught:
            i.encode()
        self.assertEqual(caught.exception.status, v.Status.PROFILE)
        with self.assertRaises(v.VarchaError) as caught:
            replace(i, available=True).encode()
        self.assertEqual(caught.exception.status, v.Status.INVALID)


if __name__ == "__main__":
    unittest.main()
