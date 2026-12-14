"""A64 LSFE selectors, FP state and memory effects through the public package."""
from dataclasses import replace
import itertools
import unittest

import varcha as v
from varcha import (ArmAtomicOrder as Order, ArmFpAtomicOperation as Op,
                    ArmFpAtomicPrecision as Precision, ArmFpAtomicAccess as Access,
                    ArmFpView as F)


class FloatingAtomics(unittest.TestCase):
    def setUp(self):
        self.base = v.Profile.named(v.Target.ARM, "a64")
        bit = v.profile_extensions(v.Target.ARM)["lsfe"]
        self.assertEqual(bit, 1 << 24)
        self.p = replace(self.base, extensions=bit)

    def rejected(self, status, call, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            call(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_examples(self):
        examples = v.arm_fpatomic_examples()
        self.assertEqual(len(examples), 120)
        seen = set()
        for code, i in examples.items():
            with self.subTest(code=hex(code)):
                info = i.arm_fpatomic_info()
                fields = info.operation, info.precision, info.access
                seen.add(fields)
                self.assertEqual(v.arm_fpatomic_select(*fields), code)
                self.assertEqual((info.code, i.code, i.profile), (code, code, self.p))
                self.assertEqual((info.extensions, info.gpr_read, info.v_read),
                                 (self.p.extensions, 4, 1))
                self.assertEqual(info.returns_old, info.access not in (Access.STORE, Access.STORE_RELEASE))
                self.assertEqual(info.v_written, 2 if info.returns_old else 0)
                self.assertEqual(info.element_bits, (16, 16, 32, 64)[info.precision])
                self.assertTrue(info.tagchecked and info.reads_fpcr)
                self.assertFalse(info.writes_fpsr)
                self.assertEqual((i.effects.reads, i.effects.writes),
                                 (5, 6) if info.returns_old else (3, 2))
                self.assertEqual((i.bytes, i.advance), (b"", 4))
                self.rejected(v.Status.CONTEXT, i.replay)
                explicit = v.arm_fpatomic_make(self.p, code, *i.operands)
                target = 1 if info.returns_old else None
                rebuilt = v.arm_fpatomic_registers(self.p, code, 0, target, 2)
                self.assertEqual(explicit.encode(), i.encode())
                self.assertEqual(rebuilt.format(), i.format())
                self.assertEqual(rebuilt.encode(0x1000), i.encode())
                decoded = v.decode(self.p, i.encode())
                self.assertEqual(decoded.arm_fpatomic_info(), info)
                disabled = v.decode(self.base, i.encode())
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_fpatomic_info(), info)
                self.assertEqual(disabled.replay(), i.encode())
                self.rejected(v.Status.PROFILE, disabled.encode)
                self.rejected(v.Status.PROFILE, v.arm_fpatomic_make, self.base, code, *i.operands)
        self.assertEqual(seen, set(itertools.product(Op, Precision, Access)))

    def test_return_to_v31_and_edited_layout(self):
        code = v.arm_fpatomic_select(Op.ADD, Precision.F16, Access.LOAD_ACQUIRE)
        i = v.arm_fpatomic_registers(self.p, code, 0, 31, 2, ip=0x1000)
        self.assertEqual(i.format(), "ldfadda h0, h31, [x2]")
        self.assertEqual(i.encode().hex(), "5f00a07c")
        self.assertEqual(i.arm_fpatomic_info().order, Order.ACQUIRE)
        self.assertEqual(i.arm_vector_effects(), v.ArmVectorEffects(1, 1 << 31, 4, 0))
        self.assertEqual([(t.text, t.operand) for t in i.render().tokens
                          if t.role == v.TokenRole.REGISTER],
                         [("h0", 0), ("h31", 1), ("x2", 2)])
        src = v.decode(self.p, i.encode(), 0x1000)
        edited = src.with_operand(1, F.H.reg(30))
        self.assertEqual(edited.arm_fpatomic_info().v_written, 1 << 30)
        self.assertEqual(edited.bytes, src.replay())
        self.rejected(v.Status.CONTEXT, edited.replay)
        layout = v.assemble([v.Block(0x2000, (i,)), v.Block(0x3000, (edited,))])
        self.assertEqual(layout.data.hex(), "5f00a07c5e00a07c")
        self.assertEqual([m.source_len for m in layout.mappings], [0, 4])
        self.rejected(v.Status.OPERAND, edited.with_operand(1, F.S.reg(30)).arm_fpatomic_info)

    def test_store_and_rejections(self):
        code = v.arm_fpatomic_select(Op.MAX_NUM, Precision.BF16, Access.STORE_RELEASE)
        i = v.arm_fpatomic_registers(self.p, code, 31, None, 31)
        self.assertEqual(i.format(), "stbfmaxnml h31, [sp]")
        self.assertEqual(i.encode().hex(), "ffe37f3c")
        self.assertEqual(i.operands, (F.H.reg(31), v.Operand.mem(v.Memory(base=64, width=16))))
        info = i.arm_fpatomic_info()
        self.assertEqual((info.order, info.gpr_read, info.v_read), (Order.RELEASE, 1 << 31, 1 << 31))
        self.assertFalse(info.returns_old or info.tagchecked or info.v_written)
        for args in [(31, 31, 31), (0, 0, 1), (32, None, 0), (0, None, 32)]:
            self.rejected(v.Status.OPERAND, v.arm_fpatomic_registers, self.p, code, *args)
        for args in [(256, None, 0), (0, -1, 0), (0, None, 256)]:
            with self.assertRaises(OverflowError):
                v.arm_fpatomic_registers(self.p, code, *args)
        for fields in [(5, 0, 0), (0, 4, 0), (0, 0, 6)]:
            self.rejected(v.Status.OPERAND, v.arm_fpatomic_select, *fields)
        self.rejected(v.Status.UNSUPPORTED, v.arm_fpatomic_registers, self.p, code | 32, 0, None, 0)
        self.rejected(v.Status.ALIGNMENT, v.arm_fpatomic_make, self.p, code, *i.operands, ip=1)
        for bad in [v.Memory(base=63, width=16), v.Memory(base=64, width=32),
                    v.Memory(base=64, width=16, target=0), v.Memory(base=64, width=16, displacement=1)]:
            self.rejected(v.Status.OPERAND, v.arm_fpatomic_make, self.p, code,
                          F.H.reg(31), v.Operand.mem(bad))
        self.assertIsNone(v.decode(self.base, bytes.fromhex("1f2003d5")).arm_fpatomic_info())
