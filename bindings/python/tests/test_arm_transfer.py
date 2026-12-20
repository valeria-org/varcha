"""AArch32 transfer effects, checked edits and table-branch resolution."""
import unittest

from varcha import (
    ARM_BANKED_SP, ARM_EXCEPTION_RETURN, ARM_UNPRIVILEGED, ARM_USER_BANK,
    ArmTransferAddress as Address, ArmTransferInfo, Decoder, Flow, Operand,
    Profile, Status, Target, VarchaError, decode, profile_options,
)

ARM = Profile(Target.ARM, 32)
THUMB = Profile(Target.ARM, 16)


class ArmTransferTests(unittest.TestCase):
    def test_stack_and_register_list_edits(self):
        stack = decode(THUMB, bytes.fromhex("03b5"))
        self.assertEqual(stack.arm_transfer_info(), ArmTransferInfo(
            Address.DECREMENT_BEFORE, 13, None, False, 0x6003, 0x2000, 0, 0, 0,
            False, False, 12, -12, -12))
        smaller = stack.with_operand(0, Operand.imm(0x4002))
        self.assertEqual(smaller.arm_transfer_info().writeback, -8)
        self.assertEqual(smaller.encode(), bytes.fromhex("02b5"))
        for invalid in [0, 0x100, 0x8001]:
            with self.assertRaises(VarchaError):
                stack.with_operand(0, Operand.imm(invalid)).arm_transfer_info()
        self.assertEqual(stack.replay(), bytes.fromhex("03b5"))
        unknown = decode(THUMB, bytes.fromhex("0ac3"))
        self.assertEqual(unknown.arm_transfer_info().unknown_store, 8)
        self.assertEqual(unknown.with_operand(1, Operand.imm(24)).arm_transfer_info().unknown_store, 0)

    def test_user_registers_and_return(self):
        user = decode(ARM, bytes.fromhex("0260d3e8"))
        self.assertTrue(user.modifiers & ARM_USER_BANK)
        self.assertEqual(user.arm_transfer_info().user_written, 0x6002)
        self.assertEqual(user.with_operand(0, Operand.reg(8)).arm_transfer_info().gpr_read, 0x100)
        with self.assertRaises(VarchaError):
            user.with_operand(1, Operand.imm(0x8002)).encode()
        returning = decode(ARM, bytes.fromhex("0680f408"))
        self.assertTrue(returning.modifiers & ARM_EXCEPTION_RETURN)
        self.assertEqual(returning.flow, Flow.RETURN)
        self.assertEqual(returning.effects.written, 15)
        self.assertTrue(returning.arm_transfer_info().reads_spsr)
        self.assertEqual(returning.arm_transfer_info().gpr_written, 0x8016)
        save = decode(THUMB, bytes.fromhex("2de813c0"))
        self.assertEqual(save.modifiers & ARM_BANKED_SP, ARM_BANKED_SP)
        self.assertEqual(save.arm_transfer_info().banked_sp, 19)
        self.assertEqual(save.with_operand(1, Operand.imm(18)).arm_transfer_info().banked_sp, 18)
        with self.assertRaises(VarchaError):
            save.with_operand(1, Operand.imm(26)).arm_transfer_info()
        profile = Profile(Target.ARM, 16, profile_options(Target.ARM)["m-profile"])
        disabled = decode(profile, save.bytes)
        self.assertFalse(disabled.available)
        self.assertEqual(disabled.arm_transfer_info(), save.arm_transfer_info())
        self.assertEqual(disabled.replay(), save.bytes)
        with self.assertRaises(VarchaError) as err:
            disabled.encode()
        self.assertEqual(err.exception.status, Status.PROFILE)
        it, restores = Decoder(THUMB, bytes.fromhex("08bf b3e900c0"))
        self.assertIsNone(it.arm_transfer_info())
        self.assertEqual(restores.format(), "rfeiaeq r3!")
        self.assertTrue(restores.arm_transfer_info().restores_cpsr)
        self.assertFalse(restores.arm_transfer_info().reads_spsr)

    def test_dynamic_target_and_width(self):
        b = decode(THUMB, bytes.fromhex("dfe803f0"), 0x1002)
        self.assertEqual(b.arm_table_target(255), 0x1204)
        self.assertEqual(b.flow, Flow.INDIRECT)
        self.assertIsNone(b.arm_transfer_info())
        with self.assertRaises(VarchaError) as err:
            b.arm_table_target(256)
        self.assertEqual(err.exception.status, Status.RANGE)
        for bad in [-1, 65536]:
            with self.assertRaises(OverflowError):
                b.arm_table_target(bad)
        half = decode(THUMB, bytes.fromhex("d4e813f0"), 0xfffffffe)
        self.assertEqual(half.arm_table_target(65535), 0x20000)
        with self.assertRaises(VarchaError):
            half.encode(0x4000)
        t = decode(THUMB, bytes.fromhex("56f8ff1e"))
        self.assertTrue(t.modifiers & ARM_UNPRIVILEGED)
        for other in [t, decode(Target.X86, b"\x90")]:
            self.assertIsNone(other.arm_table_target(1))
            self.assertIsNone(other.arm_transfer_info())
