"""Check both VFP execution states and M-profile register banks."""
import unittest
import varcha as v


class VfpForms(unittest.TestCase):
    def test_examples(self):
        for mode in (32, 16):
            examples = v.arm_vfp_examples(mode)
            self.assertEqual(len(examples), 240)
            for code, example in examples.items():
                with self.subTest(mode=mode, code=hex(code)):
                    self.assertFalse(example.bytes)
                    self.assertEqual(example.profile.mode, mode)
                    fresh = v.arm_vfp_make(example.profile, code, *example.operands)
                    original = v.decode(example.profile, example.encode())
                    self.assertEqual(fresh.encode(), original.bytes)
                    self.assertEqual(fresh.effects, original.effects)
                    self.assertEqual(fresh.format(), original.format())
                    self.assertIsNotNone(fresh.arm_vfp_info())
                    self.assertEqual(fresh.arm_vfp_info(), original.arm_vfp_info())
                    self.assertEqual(fresh.arm_vector_effects(), original.arm_vector_effects())
        with self.assertRaises(v.VarchaError) as err:
            v.arm_vfp_examples(64)
        self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_registers_and_modes(self):
        a = v.Profile.named(v.Target.ARM, "a32")
        t = v.Profile.named(v.Target.ARM, "t32-m-fp")
        d = v.Profile.named(v.Target.ARM, "t32-m-fp64")
        ops = [v.arm_vfp_register(32, k) for k in (0, 4, 1)]
        i = v.arm_vfp_make(a, 0x0e300a00, *ops, condition=1)
        self.assertEqual(i.format(), "vaddne.f32 s0, s4, s1")
        self.assertEqual(i.encode().hex(), "200a321e")
        self.assertEqual(i.arm_vector_effects(), v.ArmVectorEffects(5, 1, 0, 0))
        thumb = v.arm_vfp_make(t, 0xee300a00, *ops, origin=v.Cursor(2, 8))
        self.assertEqual(thumb.format(), "vaddeq.f32 s0, s4, s1")
        self.assertEqual(thumb.encode().hex(), "32ee200a")
        for p, code in ((a, 0xee300a00), (t, 0x0e300a00)):
            with self.assertRaises(v.VarchaError):
                v.arm_vfp_make(p, code, *ops)
        args = [v.arm_vfp_register(64, 0)] * 3
        self.assertEqual(v.arm_vfp_make(d, 0xee300b00, *args).encode().hex(), "30ee000b")
        with self.assertRaises(v.VarchaError) as err:
            v.arm_vfp_make(t, 0xee300b00, *args)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertEqual(v.arm_vfp_register(16, 1), v.arm_vfp_register(32, 1))
        for bits, idx in [(8, 0), (64, 32)]:
            with self.assertRaises(v.VarchaError):
                v.arm_vfp_register(bits, idx)

    def test_immediate_and_transfer(self):
        p = v.Profile.named(v.Target.ARM, "a32")
        imm = v.decode(p, bytes.fromhex("000ab0ee"))
        self.assertEqual(imm.arm_vfp_info(), v.ArmVfpInfo(0, True, 2.0, None))
        for raw, delta in [("020a90ec", 0), ("020ab0ec", 8), ("020a20ed", -8)]:
            i = v.decode(p, bytes.fromhex(raw))
            self.assertEqual(i.arm_vfp_info().writeback, delta)
        self.assertIsNone(v.decode(p, bytes.fromhex("131f12e6")).arm_vfp_info())
