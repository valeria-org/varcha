"""M-profile system selectors, context frames and exact list reconstruction."""
from dataclasses import replace
import unittest

import varcha as v


class TestMstate(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32-mve")
        self.ext = v.profile_extensions_hi(v.Target.ARM)
        self.secure = replace(self.p, extensions_hi=self.ext["m-security"])

    def test_inventory(self):
        forms = v.arm_mstate_examples()
        self.assertEqual(len(forms), 90)
        for key, example in forms.items():
            built = v.arm_mstate_make(example.profile, key, *example.operands)
            seen = v.decode(built.profile, built.encode())
            self.assertEqual(seen.code, key)
            self.assertEqual(seen.operands, built.operands)
            self.assertEqual(seen.arm_mstate_info(), example.arm_mstate_info())
            self.assertEqual(seen.format(), example.format())
        self.assertIsNone(v.decode(self.p, bytes.fromhex("00bf")).arm_mstate_info())

    def test_core_and_context(self):
        i = v.decode(self.p, bytes.fromhex("f1ee10fa"))
        self.assertIsNotNone(i.arm_vfp_info())
        self.assertEqual(i.arm_mstate_info().fpscr_read, 0xF0000000)
        i = v.decode(self.p, bytes.fromhex("fdee101a"))
        x = i.arm_mstate_info()
        self.assertEqual((x.register, x.vpr_read, x.gpr_written), (v.ArmMstateRegister.P0, 65535, 2))
        slot = v.arm_mstate_make(self.p, i.code, v.Operand.reg(2), v.Operand.index(x.register),
                                origin=v.Cursor(a=8))
        self.assertEqual(slot.format(), "vmrseq r2, p0")
        self.assertEqual(slot.encode(), bytes.fromhex("fdee102a"))
        with self.assertRaises(v.VarchaError):
            i.with_operand(0, v.Operand.reg(13)).encode()
        with self.assertRaises(v.VarchaError):
            i.with_operand(1, v.Operand.index(v.ArmMstateRegister.VPR)).arm_mstate_info()
        i = v.decode(self.p, bytes.fromhex("3dec800a"))
        self.assertFalse(i.available)
        self.assertTrue(i.arm_mstate_info().secure_only)
        with self.assertRaises(v.VarchaError):
            i.encode()
        frame = v.arm_mstate_make(self.secure, i.code, *i.operands)
        x = frame.arm_mstate_info()
        self.assertEqual((x.memory_read, x.memory_bytes, x.context_dependent), (True, 264, True))
        self.assertEqual(frame.encode(), i.replay())
        no_bank = replace(self.secure, options=self.secure.options & ~v.profile_options(v.Target.ARM)["mve"],
                          extensions_hi=self.ext["m-security"] | self.ext["v8.1m"])
        x = v.decode(no_bank, frame.encode()).arm_mstate_info()
        self.assertTrue(x.inactive_nop)
        self.assertEqual((x.s_written, x.memory_bytes), (0, 0))

    def test_offset_and_lists(self):
        i = v.decode(self.secure, bytes.fromhex("2bedff4f"))
        self.assertEqual(i.format(), "vstr fpscr_nzcvqc, [r11, #-508]!")
        x = i.arm_mstate_info()
        self.assertEqual((x.fpscr_read, x.gpr_written, x.memory_bytes), (0xF8000000, 1 << 11, 4))
        for d in (4, -1, -512):
            with self.assertRaises(v.VarchaError):
                i.with_operand(1, v.Operand.mem(v.Memory(base=2, width=32, displacement=d))).encode()
        j = i.with_operand(1, v.Operand.mem(v.Memory(base=13, width=32, displacement=-4)))
        self.assertEqual(j.arm_mstate_info().gpr_written, 1 << 13)
        self.assertEqual(j.encode(), bytes.fromhex("2ded814f"))
        for raw in ("30ec802f", "dfec000a", "9fec000b"):
            i = v.decode(self.secure, bytes.fromhex(raw))
            self.assertEqual(v.arm_mstate_make(self.secure, i.code, *i.operands).encode(), i.replay())
        i = v.decode(self.secure, bytes.fromhex("dfec07fa"))
        self.assertEqual(i.format(), "vscclrm {s31, d16, d17, d18, vpr}")
        self.assertEqual(i.arm_mstate_info().s_written, 1 << 31)
        with self.assertRaises(v.VarchaError):
            i.with_operand(1, v.Operand.imm(6)).encode()
