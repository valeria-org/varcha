"""Apple A64 aliases and packed AMX descriptors using no native instructions."""
import unittest

from varcha import (
    ArmAmxAccess, ArmAmxBank, ArmAmxEffects, ArmAmxTransfer, ArmSystemRegister,
    Operand, Profile, Status, Target, VarchaError, decode, profile_options,
)


class TestAppleArm(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.ARM, "apple-m1-max")

    def test_compiler_and_vendor_options(self):
        cpu = Profile.named(Target.ARM, "apple-m1-llvm")
        self.assertFalse(cpu.options & self.p.options)
        combined = Profile(cpu.target, cpu.mode, cpu.options | self.p.options, cpu.extensions)
        for word, standard, vendor in (
                ("2000c1da", True, False),    # PACIA
                ("3f4103d5", True, False),    # MSR SSBS
                ("20122000", False, True),    # AMXSET
                ("e0e31825", False, False)):  # PTRUE
            raw = bytes.fromhex(word)
            for p, expected in ((cpu, standard), (self.p, vendor), (combined, standard or vendor)):
                with self.subTest(word=word, profile=p):
                    i = decode(p, raw)
                    self.assertEqual(i.available, expected)
                    self.assertEqual(i.replay(), raw)
                    if expected:
                        self.assertEqual(i.encode(), raw)
                    else:
                        with self.assertRaises(VarchaError) as err:
                            i.encode()
                        self.assertEqual(err.exception.status, Status.PROFILE)

    def test_directional_aliases(self):
        for op1, crm, op2, alias, write_name in (
            (3, 0, 0, "lsu_err_sts", False), (3, 2, 0, "e_lsu_err_sts", False),
            (3, 8, 0, "l2c_err_sts", True), (3, 9, 0, "l2c_err_adr", False),
            (3, 10, 0, "l2c_err_inf", False), (4, 0, 0, "fed_err_sts", False),
            (4, 0, 2, "e_fed_err_sts", False), (5, 6, 0, "acc_ovrd", True),
            (6, 0, 0, "mmu_err_sts", False), (6, 2, 0, "e_mmu_err_sts", False),
        ):
            for read in (False, True):
                with self.subTest(alias=alias, read=read):
                    named = read or write_name
                    reg = ArmSystemRegister.from_fields(3, op1, 15, crm, op2,
                                                       read=read, profile=self.p)
                    self.assertEqual(reg.name, alias if named else None)
                    if named:
                        self.assertEqual(ArmSystemRegister.from_name(
                            self.p, alias.upper(), read=read), reg)
                    else:
                        with self.assertRaises(VarchaError) as err:
                            ArmSystemRegister.from_name(self.p, alias, read=False)
                        self.assertEqual(err.exception.status, Status.OPERAND)
                    word = (0xd5300000 if read else 0xd5100000) | (reg.id << 5) | 9
                    raw = word.to_bytes(4, "little")
                    vendor = decode(self.p, raw)
                    generic = decode(Target.ARM, raw)
                    self.assertEqual(vendor.encode(), raw)
                    self.assertEqual(vendor.render(aliases=False).text, generic.format())
                    self.assertEqual(vendor.format() != generic.format(), named)

    def test_selectors(self):
        raw = bytes.fromhex("00 f0 39 d5")
        plain = decode(Target.ARM, raw)
        m1 = decode(self.p, raw)
        self.assertEqual(plain.operands, m1.operands)
        self.assertEqual(plain.format(), "mrs x0, s3_1_c15_c0_0")
        self.assertEqual(m1.format(), "mrs x0, pmcr0_el1")
        self.assertEqual(m1.render(aliases=False).text, plain.format())
        self.assertEqual(m1.encode(), raw)
        reg_id = m1.operands[1].value
        self.assertIsNone(ArmSystemRegister.from_id(reg_id).name)
        reg = ArmSystemRegister.from_id(reg_id, profile=m1.profile)
        self.assertEqual(reg.name, "pmcr0_el1")
        self.assertEqual(reg, ArmSystemRegister.from_fields(3, 1, 15, 0, 0, profile=self.p))
        self.assertEqual(ArmSystemRegister.from_fields(
            3, 4, 15, 5, 0, read=False, profile=self.p).name, "amx_ctx_el1")
        self.assertIsNone(m1.arm_amx_effects())
        self.assertIsNone(m1.arm_amx_transfer(0))
        with self.assertRaises(VarchaError) as err:
            ArmSystemRegister.from_id(reg_id, profile=Profile.default(Target.X86))
        self.assertEqual(err.exception.status, Status.UNSUPPORTED)
        for bad in (Profile(Target.ARM, 32),
                    Profile(Target.ARM, 64, 1 << 1),
                    Profile(Target.ARM, 64, extensions=1 << 63)):
            with self.assertRaises(VarchaError) as err:
                ArmSystemRegister.from_id(reg_id, profile=bad)
            self.assertEqual(err.exception.status, Status.PROFILE)

    def test_separate_options(self):
        flags = profile_options(Target.ARM)
        self.assertEqual(self.p.options, flags["apple-m1-sys"] | flags["apple-amx"])
        raw = bytes.fromhex("83 11 20 00")
        for p in (Target.ARM, Profile(Target.ARM, 64, flags["apple-m1-sys"])):
            i = decode(p, raw)
            self.assertFalse(i.available)
            self.assertEqual(i.format(), "amxfma32 x3")
            self.assertEqual(i.arm_amx_effects().writes, ArmAmxBank.Z)
            with self.assertRaises(VarchaError) as err:
                i.encode()
            self.assertEqual(err.exception.status, Status.PROFILE)
        i = decode(Profile(Target.ARM, 64, flags["apple-amx"]), raw)
        self.assertTrue(i.available)
        self.assertEqual(i.encode(0x1000), raw)
        self.assertIsNone(i.arm_vector_effects())
        self.assertIsNone(i.arm_amx_transfer(0))
        self.assertEqual(i.with_operand(0, Operand.reg(63)).format(), "amxfma32 xzr")
        with self.assertRaises(VarchaError):
            i.with_operand(0, Operand.reg(64)).encode()

    def test_amx_banks(self):
        all_banks = ArmAmxBank.X | ArmAmxBank.Y | ArmAmxBank.Z
        for raw, text, expected in (
                ("20122000", "amxset", ArmAmxEffects(0, all_banks, 0, None)),
                ("21122000", "amxclr", ArmAmxEffects(0, 0, all_banks, None)),
                ("83112000", "amxfma32 x3", ArmAmxEffects(all_banks, ArmAmxBank.Z, 0, None)),
                ("00102000", "amxldx x0", ArmAmxEffects(0, ArmAmxBank.X, 0, ArmAmxAccess.LOAD)),
                ("f1102000", "amxstzi x17", ArmAmxEffects(ArmAmxBank.Z, 0, 0, ArmAmxAccess.STORE))):
            i = decode(self.p, bytes.fromhex(raw))
            self.assertEqual(i.format(), text)
            self.assertEqual(i.arm_amx_effects(), expected)
            self.assertEqual(i.encode(), bytes.fromhex(raw))

    def test_memory_descriptor(self):
        pair = decode(self.p, bytes.fromhex("07 10 20 00"))
        self.assertEqual(pair.arm_amx_transfer(0xff00_0000_0000_4080),
                         ArmAmxTransfer(0x4080, 128, ArmAmxAccess.LOAD, ArmAmxBank.X, 7, 0, None))
        zero = pair.with_operand(0, Operand.reg(63))
        self.assertEqual(zero.arm_amx_transfer((1 << 64) - 1),
                         ArmAmxTransfer(0, 64, ArmAmxAccess.LOAD, ArmAmxBank.X, 0, None, None))
        interleaved = decode(self.p, bytes.fromhex("e1 10 20 00"))
        self.assertEqual(interleaved.arm_amx_transfer(0xc300_0000_0000_0123),
                         ArmAmxTransfer(0x123, 64, ArmAmxAccess.STORE, ArmAmxBank.Z, 2, 3, 1))
        for value in (-1, 1 << 64):
            with self.assertRaises(OverflowError):
                pair.arm_amx_transfer(value)
