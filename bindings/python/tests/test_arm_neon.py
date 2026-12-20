"""Cross-state Advanced SIMD data processing and physical register masks."""
from dataclasses import replace
import unittest

import varcha as v


class NeonForms(unittest.TestCase):
    def setUp(self):
        self.arm = v.Profile.named(v.Target.ARM, "a32")
        self.thumb = v.Profile.named(v.Target.ARM, "t32")
        self.options = v.profile_options(v.Target.ARM)

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_examples(self):
        arm = v.arm_neon_examples(32)
        thumb = v.arm_neon_examples(16)
        self.assertEqual((len(arm), len(thumb)), (1048, 1048))
        gated = allows_it = 0
        for code, a in arm.items():
            f = a.arm_neon_info()
            self.assertEqual(f.a32_code, code)
            self.assertEqual(f.undefined_registers, 0)
            gated += bool(f.options)
            allows_it += f.allows_it
            t = thumb[f.t32_code]
            self.assertEqual(a.operands, t.operands)
            for i, mode in ((a, 32), (t, 16)):
                with self.subTest(mode=mode, code=hex(i.code)):
                    self.assertFalse(i.bytes)
                    self.assertTrue(i.available)
                    self.assertEqual(i.profile.mode, mode)
                    self.assertEqual(f.options & ~i.profile.options, 0)
                    made = v.arm_neon_make(i.profile, i.code, *i.operands)
                    original = v.decode(i.profile, i.encode())
                    self.assertEqual(made.encode(), original.bytes)
                    self.assertEqual(made.effects, original.effects)
                    self.assertEqual(made.format(), original.format())
                    self.assertEqual(made.arm_neon_info(), f)
                    self.assertEqual(original.arm_neon_info(), f)
                    self.assertEqual(made.arm_vector_effects(), original.arm_vector_effects())
                    self.assertIsNone(original.arm_vfp_info())
        self.assertEqual((gated, allows_it), (172, 853))
        self.rejected(v.Status.PROFILE, v.arm_neon_examples, 64)

    def test_registers_modes_and_it(self):
        for bits in (32, 64):
            self.assertEqual(v.arm_neon_register(bits, 31), v.arm_vfp_register(bits, 31))
        for bits, idx in [(16, 0), (32, 32), (64, 32), (128, 16)]:
            self.rejected(v.Status.OPERAND, v.arm_neon_register, bits, idx)
        args = tuple(v.arm_neon_register(128, k) for k in range(3))
        arm = v.arm_neon_make(self.arm, 0xf2200840, *args)
        self.assertEqual(arm.format(), "vadd.i32 q0, q1, q2")
        self.assertEqual(arm.encode().hex(), "440822f2")
        self.assertEqual(arm.arm_vector_effects(), v.ArmVectorEffects(0x3c, 3, 0, 0))
        at = v.Cursor(2, 0x18)
        t = v.arm_neon_make(self.thumb, 0xef200840, *args, origin=at)
        self.assertEqual(t.format(), "vaddne.i32 q0, q1, q2")
        self.assertEqual(t.encode().hex(), "22ef4408")
        self.assertEqual(t.effects.read, 4)
        self.assertEqual(t.arm_neon_info(), arm.arm_neon_info())
        self.assertEqual(v.step(self.thumb, t.encode(), at)[1].a, 0)
        self.rejected(v.Status.CONTEXT, t.encode, 4)
        self.rejected(v.Status.CONTEXT, v.arm_neon_make, self.arm, arm.code, *args,
                      origin=v.Cursor(0, 8))
        self.rejected(v.Status.CONTEXT, v.arm_neon_make, self.thumb, t.code, *args,
                      origin=v.Cursor(0, 0, 8))
        self.rejected(v.Status.ALIGNMENT, v.arm_neon_make, self.arm, arm.code, *args,
                      origin=v.Cursor(2))
        for p, code in ((self.arm, t.code), (self.thumb, arm.code)):
            self.rejected(v.Status.UNSUPPORTED, v.arm_neon_make, p, code, *args)
        mve = v.Profile.named(v.Target.ARM, "t32-mve")
        self.rejected(v.Status.PROFILE, v.arm_neon_make, mve, t.code, *args)
        self.assertIsNone(v.decode(mve, t.encode()).arm_neon_info())
        self.assertIsNone(v.decode(self.arm, bytes.fromhex("000ab0ee")).arm_neon_info())

    def test_features_lane_rotation_and_qc(self):
        raw = bytes.fromhex("6e683efe")
        item = v.decode(self.arm, raw)
        f = item.arm_neon_info()
        self.assertFalse(item.available)
        self.assertFalse(f.allows_it)
        self.assertEqual(f.options, self.options["fcma"] | self.options["fp16"])
        for feature in (0, self.options["fcma"], self.options["fp16"]):
            p = replace(self.arm, options=feature)
            self.rejected(v.Status.PROFILE, v.arm_neon_make, p, f.a32_code, *item.operands)
        t = replace(self.thumb, options=f.options)
        a = replace(self.arm, options=f.options | self.options["big-endian"])
        made = v.arm_neon_make(a, f.a32_code, *item.operands)
        self.assertEqual(made.encode(), raw[::-1])
        self.assertEqual(made.format(), "vcmla.f16 q3, q7, d14[1], #270")
        self.rejected(v.Status.CONTEXT, v.arm_neon_make, t, f.t32_code, *item.operands,
                      origin=v.Cursor(2, 8))
        self.rejected(v.Status.RANGE, made.with_operand(3, v.Operand.imm(2)).encode)
        self.rejected(v.Status.RANGE, made.with_operand(4, v.Operand.imm(45)).encode)
        sat = v.decode(self.arm, bytes.fromhex("7018e0f3"))
        self.assertEqual((sat.effects.read, sat.effects.written), (v.ARM_FPSCR_QC,) * 2)

    def test_permutation_masks_constant_and_table_edits(self):
        for raw, bits, mask in [("8441b6f3", 64, 16), ("c441b6f3", 128, 48)]:
            same = v.decode(self.arm, bytes.fromhex(raw))
            self.assertEqual(same.arm_neon_info().undefined_registers, mask)
            self.assertEqual(same.arm_vector_effects().vector_written, mask)
            changed = same.with_operand(1, v.arm_neon_register(bits, 7))
            self.assertEqual(changed.arm_neon_info().undefined_registers, 0)
        fp = v.decode(self.arm, bytes.fromhex("542f87f2"))
        self.assertEqual(fp.arm_neon_info().immediate, 1.25)
        mask = v.decode(self.arm, bytes.fromhex("732e85f3"))
        self.assertIsNone(mask.arm_neon_info().immediate)
        self.assertEqual(mask.operands[1], v.Operand.imm(0xffff00ff0000ffff))
        table = v.decode(self.arm, bytes.fromhex("e55bbcf3"))
        self.assertEqual(table.arm_vector_effects(), v.ArmVectorEffects(0xf0200020, 0x20, 0, 0))
        self.rejected(v.Status.RANGE, table.with_operand(1, v.arm_neon_register(64, 29)).encode)
        self.rejected(v.Status.OPERAND, table.with_operand(0, v.arm_neon_register(128, 5)).encode)
        shorter = table.with_operand(2, v.Operand.imm(1))
        self.assertEqual(shorter.arm_vector_effects().vector_read, 0x10200020)
