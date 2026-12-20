"""Cross-state Advanced SIMD list geometry, post-index and IT checks."""
from collections import Counter
from dataclasses import replace
import unittest

import varcha as v
from varcha import ArmStructureForm as Form, ArmStructureKind as K, ArmStructureUpdate as U


class StructureTransfers(unittest.TestCase):
    def setUp(self):
        self.arm = v.Profile.named(v.Target.ARM, "a32")
        self.thumb = v.Profile.named(v.Target.ARM, "t32")

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_examples(self):
        a = v.arm_structure_examples(32)
        t = v.arm_structure_examples(16)
        self.assertEqual((len(a), len(t)), (978, 978))
        counts = Counter()
        for code, example in a.items():
            info = example.arm_structure_info()
            form = info.form
            counts[form.kind] += 1
            self.assertEqual((info.a32_code, form.code(32)), (code, code))
            self.assertEqual(form.code(16), info.t32_code)
            self.assertEqual(example.operands, t[info.t32_code].operands)
            self.assertEqual(info.transfer_bytes * 8, example.operands[2].value.width)
            for i in [example, t[info.t32_code]]:
                with self.subTest(code=hex(i.code)):
                    self.assertFalse(i.bytes)
                    self.assertTrue(i.available)
                    copy = v.arm_structure_make(i.profile, i.code, *i.operands)
                    decoded = v.decode(i.profile, i.encode())
                    self.assertEqual(copy.encode(), decoded.bytes)
                    self.assertEqual(copy.effects, decoded.effects)
                    self.assertEqual(copy.arm_structure_info(), info)
                    self.assertEqual(decoded.arm_structure_info(), info)
                    self.assertEqual(copy.arm_vector_effects(), decoded.arm_vector_effects())
                    self.assertEqual(copy.format(), decoded.format())
                    self.assertIsNone(decoded.arm_neon_info())
        self.assertEqual(counts, {K.MULTIPLE: 660, K.LANE: 192, K.REPLICATE: 126})
        self.rejected(v.Status.PROFILE, v.arm_structure_examples, 64)

    def test_lane_r0_and_it(self):
        form = Form(K.LANE, True, 4, 32, 4, stride=2, alignment_bits=128, update=U.REGISTER)
        at = v.Cursor(2, 0x18)
        t = form.make(self.thumb, 8, 1, index=0, lane=1, origin=at)
        self.assertEqual(t.encode().hex(), "a1f9e08b")
        self.assertEqual(t.format(), "vld4ne.32 {d8[1], d10[1], d12[1], d14[1]}, [r1:128], r0")
        self.assertEqual(t.arm_vector_effects(), v.ArmVectorEffects(0x5500, 0x5500, 3, 2))
        self.assertEqual(t.operands[2].value, v.Memory(base=1, index=0, scale=1, width=128))
        self.assertEqual(t.effects.read, 4)
        self.assertEqual(v.step(self.thumb, t.encode(), at)[1].a, 0)
        self.rejected(v.Status.CONTEXT, t.encode, 4)
        self.rejected(v.Status.CONTEXT, form.make, self.arm, 8, 1, index=0, lane=0,
                      origin=v.Cursor(0, 8))
        self.rejected(v.Status.CONTEXT, form.make, self.thumb, 8, 1, index=0, lane=0,
                      origin=v.Cursor(0, 0, 8))
        self.rejected(v.Status.UNSUPPORTED, v.arm_structure_make, self.arm, t.code, *t.operands)
        changed = t.with_operand(0, v.arm_neon_register(64, 25))
        self.assertEqual(changed.arm_structure_info().register_mask, 0xaa000000)
        self.rejected(v.Status.RANGE, form.make, self.arm, 26, 1, index=0, lane=1)
        self.rejected(v.Status.RANGE, form.make, self.arm, 8, 1, index=0, lane=2)
        self.rejected(v.Status.OPERAND, form.make, self.arm, 8, 1, index=0)
        for index in (None, 13, 15, 16):
            self.rejected(v.Status.OPERAND, v.arm_structure_memory, t.code, 1, index)

    def test_whole_or_replicated(self):
        a = Form(K.MULTIPLE, True, 2, 16, 4, alignment_bits=64, update=U.IMMEDIATE)
        whole = a.make(self.arm, 8, 1)
        self.assertEqual(whole.encode().hex(), "5d8321f4")
        self.assertEqual(whole.arm_structure_info().transfer_bytes, 32)
        self.assertEqual(whole.operands[2].value, v.Memory(base=1, width=256, displacement=32))
        self.assertEqual(whole.arm_vector_effects(), v.ArmVectorEffects(0, 0xf00, 2, 2))
        self.rejected(v.Status.OPERAND, a.make, self.arm, 8, 15)
        self.rejected(v.Status.OPERAND, a.make, self.arm, 8, 1, index=0)
        self.rejected(v.Status.OPERAND, a.make, self.arm, 8, 1, lane=0)
        self.rejected(v.Status.OPERAND, whole.with_operand(1, v.Operand.imm(3)).encode)
        b = Form(K.REPLICATE, True, 4, 32, 4, stride=2, alignment_bits=128)
        be = replace(self.arm, options=v.profile_options(v.Target.ARM)["big-endian"])
        replicate = b.make(be, 8, 1)
        self.assertEqual(replicate.encode().hex(), "f4a18fff")
        self.assertEqual(replicate.arm_structure_info().transfer_bytes, 16)
        self.assertEqual(replicate.arm_vector_effects(), v.ArmVectorEffects(0, 0x5500, 2, 0))
        single = Form(K.REPLICATE, True, 1, 16, 2).make(self.arm, 30, 2)
        self.assertEqual(single.arm_structure_info().transfer_bytes, 2)
        self.assertEqual(single.arm_structure_info().register_mask, 0xc0000000)
        for invalid in [replace(a, stride=2), replace(b, load=False),
                        replace(b, element_bits=64), replace(b, alignment_bits=256),
                        replace(b, kind=K.LANE, registers=3)]:
            self.rejected(v.Status.OPERAND, invalid.code, 32)

    def test_disabled_profiles_and_store(self):
        form = Form(K.LANE, False, 3, 16, 3, stride=2, update=U.REGISTER)
        i = form.make(self.arm, 25, 13, index=14, lane=3)
        self.assertEqual(i.encode().hex(), "ee96cdf4")
        self.assertEqual(i.arm_vector_effects(), v.ArmVectorEffects(0x2a000000, 0, 0x6000, 0x2000))
        for flag in ("no-fp", "no-asimd"):
            p = replace(self.arm, options=v.profile_options(v.Target.ARM)[flag])
            missing = v.decode(p, i.encode())
            self.assertFalse(missing.available)
            self.assertEqual(missing.arm_structure_info().form, form)
            self.rejected(v.Status.PROFILE, form.make, p, 25, 13, index=14, lane=3)
        m = v.Profile.named(v.Target.ARM, "t32-mve")
        self.rejected(v.Status.PROFILE, form.make, m, 25, 13, index=14, lane=3)
        self.assertIsNone(v.decode(self.arm, bytes.fromhex("440822f2")).arm_structure_info())
