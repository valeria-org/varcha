"""A64 mixed SIMD&FP selectors, effective fields and layout through ABI 4."""
from collections import Counter
import unittest

import varcha as v
from varcha import (ArmFpView as F, ArmMixedOperation as Op, ArmMixedShape as Shape,
                    ArmMixedDestination as Dest, ArmMixedRegisters as R, ArmMixedForm as Form)


class MixedTests(unittest.TestCase):
    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_views(self):
        for view in F:
            for index in range(32):
                r = view.reg(index)
                self.assertEqual(r, v.Operand.reg(192 + 32 * view + index))
                self.assertEqual(v.arm_fp_identify(r.value), (view, index))
        for bad in (0, 191, 672, 65535):
            self.rejected(v.Status.OPERAND, v.arm_fp_identify, bad)
        self.rejected(v.Status.OPERAND, F.H.reg, 32)
        self.rejected(v.Status.OPERAND, v.arm_fp_register, 15, 0)
        with self.assertRaises(OverflowError):
            F.H.reg(256)

    def test_catalog(self):
        forms = v.arm_mixed_forms()
        self.assertEqual(len(forms), 107)
        self.assertEqual({f.operation for f in forms.values()}, set(Op))
        opts = v.profile_options(v.Target.ARM)
        self.assertEqual(Counter(f.options for f in forms.values()), {
            0: 6, opts["fprcvt"]: 48, opts["lut"]: 4, opts["faminmax"]: 10,
            opts["fp8"]: 17, opts["fp8dot2"]: 4, opts["fp8dot4"]: 4,
            opts["fp8fma"]: 12, opts["f8f16mm"]: 1, opts["f8f32mm"]: 1,
        })
        for code, f in forms.items():
            with self.subTest(name=f.name, code=hex(code)):
                self.assertEqual(f.operation.name.lower(), f.name)
                self.assertEqual(Form.from_code(code), f)
                self.assertEqual(Form.select(f.operation, f.dst, f.src,
                                             indexed=f.shape == Shape.INDEXED), f)
                p = v.Profile(v.Target.ARM, 64, f.options, extensions=f.extensions)
                if f.shape == Shape.PAIR:
                    fields = R.pair(31, 1)
                elif f.shape == Shape.THREE:
                    fields = R.three(31, 1, 2)
                elif f.shape == Shape.INDEXED:
                    fields = R.indexed(31, 1, 8 * f.element_bytes - 1, 16 // f.element_bytes - 1)
                else:
                    fields = R.lookup(31, 1, 30, f.segments - 1)
                built = f.assemble(p, fields, ip=0x1000)
                self.assertEqual((built.code, built.advance, built.bytes), (code, 4, b""))
                self.assertEqual(built.arm_mixed_form(), f)
                data = built.encode(0x2000)
                decoded = v.decode(p, data, 0x2000)
                self.assertEqual(decoded.arm_mixed_form(), f)
                self.assertEqual(decoded.arm_vector_effects(), built.arm_vector_effects())
                self.assertEqual(decoded.effects, built.effects)
                self.assertEqual(decoded.operands, built.operands)
                self.assertEqual(decoded.format(), built.format())
                self.assertEqual(f.make(p, *decoded.operands).encode(), data)
                base = v.Profile(v.Target.ARM, 64)
                disabled = v.decode(base, data)
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_mixed_form(), f)
                self.rejected(v.Status.PROFILE, f.assemble, base, fields)
                self.rejected(v.Status.PROFILE, disabled.encode)
                self.rejected(v.Status.PROFILE, f.assemble, v.Profile(v.Target.ARM, 32), fields)
                self.rejected(v.Status.ALIGNMENT, f.assemble, p, fields, ip=2)

    def test_half_dot(self):
        f = Form.select(Op.FDOT, F.V2S, F.V4H, indexed=True)
        self.assertEqual(f.extensions, v.profile_extensions(v.Target.ARM)["f16f32dot"])
        self.assertEqual((f.options, f.element_bytes), (0, 4))
        self.assertTrue(f.uses_fpcr)
        self.assertFalse(f.uses_fpmr)
        p = v.Profile(v.Target.ARM, 64, extensions=f.extensions)
        i = f.assemble(p, R.indexed(0, 1, 31, 3))
        self.assertEqual(i.encode().hex(), "20987f0f")
        self.assertEqual(i.format(), "fdot v0.2s, v1.4h, v31.2h[3]")
        self.assertEqual(i.operands[2], F.V8H.reg(31))
        self.rejected(v.Status.RANGE, f.assemble, p, R.indexed(0, 1, 31, 4))

    def test_wrap_and_tokens(self):
        f = Form.select(Op.LUTI4, F.V8H, F.V8H)
        self.assertEqual((f.shape, f.segments, f.table_count), (Shape.LOOKUP, 4, 2))
        self.assertFalse(f.uses_fpcr or f.uses_fpmr)
        p = v.Profile(v.Target.ARM, 64, f.options)
        i = f.assemble(p, R.lookup(5, 31, 16, 3))
        self.assertEqual(i.encode().hex(), "e573504e")
        self.assertEqual(i.arm_vector_effects(), v.ArmVectorEffects(0x80010001, 32, 0, 0))
        self.assertEqual(i.operands, (F.V8H.reg(5), F.V8H.reg(31), v.Operand.imm(2),
                                      F.Q.reg(16), v.Operand.imm(3)))
        rendered = i.render()
        self.assertEqual(rendered.text, "luti4 v5.8h, {v31.8h, v0.8h}, v16[3]")
        self.assertEqual([(t.text, t.operand) for t in rendered.tokens
                          if t.role in (v.TokenRole.REGISTER, v.TokenRole.INDEX)],
                         [("v5.8h", 0), ("v31.8h", 1), ("v0.8h", 1), ("v16", 3), ("3", 4)])
        source = v.decode(p, i.encode(), 0x1000)
        edited = source.with_operand(3, F.Q.reg(17))
        self.assertEqual(edited.arm_vector_effects().vector_read, 0x80020001)
        self.assertEqual(edited.arm_mixed_form(), f)
        self.assertEqual(edited.bytes, source.replay())
        self.rejected(v.Status.CONTEXT, edited.replay)
        result = v.assemble([v.Block(0x2000, (i,)), v.Block(0x3000, (edited,))])
        self.assertEqual(result.data.hex(), "e573504ee573514e")
        self.assertEqual([m.source_len for m in result.mappings], [0, 4])
        self.rejected(v.Status.OPERAND, edited.with_operand(2, v.Operand.imm(1)).arm_mixed_form)
        self.rejected(v.Status.RANGE, f.assemble, p, R.lookup(5, 31, 16, 4))
        self.rejected(v.Status.OPERAND, f.assemble, p, R.indexed(5, 31, 16, 3))

    def test_effects_and_rejections(self):
        f = Form.select(Op.FDOT, F.V8H, F.V16B, indexed=True)
        self.assertEqual((f.element_bytes, f.destination), (2, Dest.ACCUMULATE))
        self.assertTrue(f.uses_fpcr and f.uses_fpmr)
        p = v.Profile(v.Target.ARM, 64, f.options)
        i = f.assemble(p, R.indexed(0, 1, 15, 7))
        self.assertEqual(i.encode().hex(), "20087f4f")
        self.assertEqual(i.format(), "fdot v0.8h, v1.16b, v15.2b[7]")
        self.assertEqual(i.arm_vector_effects().vector_read, 0x8003)
        self.rejected(v.Status.OPERAND, f.assemble, p, R.indexed(0, 1, 16, 0))
        self.rejected(v.Status.RANGE, f.assemble, p, R.indexed(0, 1, 15, 8))
        self.rejected(v.Status.OPERAND, f.make, p, *i.operands[:-1])
        self.rejected(v.Status.OPERAND, f.make, p, *i.operands, v.Operand.imm(0))
        self.rejected(v.Status.OPERAND, Form.select, Op.FDOT, F.V4S, F.V4H)
        self.rejected(v.Status.OPERAND, Form.select, Op.LUTI2, F.V8H, F.V8H, indexed=True)
        self.rejected(v.Status.UNSUPPORTED, Form.from_code, 0x4f7f0820)
        with self.assertRaises(OverflowError):
            f.assemble(p, R.indexed(0, 1, 256, 1))
        self.assertIsNone(v.decode(v.Target.ARM, bytes.fromhex("1f2003d5")).arm_mixed_form())
        f = Form.select(Op.FCVTNS, F.S, F.H)
        self.assertEqual(f.destination, Dest.MERGE_IF_ENABLED)
        self.assertTrue(f.uses_fpcr)
        self.assertFalse(f.uses_fpmr)
        p = v.Profile(v.Target.ARM, 64, f.options)
        scalar = f.make(p, F.S.reg(31), F.H.reg(2))
        self.assertEqual(scalar.arm_vector_effects().vector_read, 0x80000004)
        self.assertEqual(scalar.encode().hex(), "5f00ea1e")
        self.rejected(v.Status.OPERAND, f.assemble, p, R(Shape.PAIR, 31, 2, 1))
        self.rejected(v.Status.OPERAND, f.make, p, F.D.reg(31), F.H.reg(2))
        self.assertEqual(Form.select(Op.FCVTN2, F.V16B, F.V4S).destination, Dest.PRESERVE_LOW64)
        self.assertEqual(Form.select(Op.FCVTN, F.V16B, F.V8H).destination, Dest.REPLACE)
