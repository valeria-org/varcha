"""Wide T32 single and paired memory requests and decoded register masks."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import ArmThumbMemAddress as A, ArmThumbMemKind as K, ArmThumbMemOp as Op
from varcha import ArmThumbMemStack as Stack


class ThumbMemory(unittest.TestCase):
    def setUp(self):
        self.main = v.Profile.named(v.Target.ARM, "t32-m")
        self.app = v.Profile.named(v.Target.ARM, "t32")

    def rejected(self, expected, method, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            method(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_inventory(self):
        endian = v.profile_options(v.Target.ARM)["big-endian"]
        for p in (self.main, self.app):
            keys = set()
            for kind in K:
                pair = kind in (K.LDRD, K.STRD)
                load = kind.name.startswith("LDR")
                op = Op(kind, 8, rt2=5 if pair else None, base=7)
                samples = [replace(op, address=mode, displacement=d)
                           for mode in (A.OFFSET, A.PRE, A.POST) for d in (-4, 4)]
                if not pair:
                    samples.append(replace(op, address=A.UNPRIVILEGED, displacement=255))
                    samples.append(replace(op, address=A.REGISTER, index=2, lsl=3))
                if load:
                    samples.append(replace(op, address=A.LITERAL, base=0, target=0x1000))
                for req in samples:
                    at = v.Cursor(0x1000)
                    i = req.make(p, origin=at)
                    self.assertFalse(i.bytes)
                    keys.add(i.code)
                    meta = i.arm_thumb_mem_info()
                    self.assertEqual(meta.op, req)
                    self.assertFalse(meta.constrained)
                    self.assertEqual(meta.load, load)
                    self.assertEqual(meta.signed_load, kind in (K.LDRSH, K.LDRSB))
                    self.assertEqual(meta.writeback, req.displacement if req.address in (A.PRE, A.POST) else None)
                    raw = i.encode()
                    flipped = v.arm_thumb_mem_make(replace(p, options=p.options | endian), req, origin=at)
                    self.assertEqual(flipped.encode(), raw[1::-1] + raw[3:1:-1])
                    j = v.decode(p, raw, at.ip)
                    self.assertEqual(j.arm_thumb_mem_info(), meta)
                    self.assertEqual(j.format(), i.format())
                    self.assertEqual(j.effects, i.effects)
                    self.assertEqual(j.replay(), raw)
            self.assertEqual(len(keys), 76)

    def test_masks_predication_and_edits(self):
        pop = Op(K.LDR, 15, A.POST, 13, 4)
        i = pop.make(self.main, origin=v.Cursor(2, 0x18))
        self.assertEqual(i.encode().hex(), "5df804fb")
        self.assertEqual(i.format(), "popne.w {pc}")
        self.assertEqual(i.render(aliases=False).text, "ldrne pc, [sp], #4")
        m = i.arm_thumb_mem_info()
        self.assertEqual((m.stack, m.gpr_read, m.gpr_written, m.writeback),
                         (Stack.POP, 0x2000, 0xa000, 4))
        self.rejected(v.Status.CONTEXT, i.encode, 4)
        self.rejected(v.Status.CONTEXT, pop.make, self.main, origin=v.Cursor(2, 4))
        push = Op(K.STR, 14, A.PRE, 13, -4).make(self.main)
        self.assertEqual(push.format(), "push.w {lr}")
        self.assertEqual(push.arm_thumb_mem_info().stack, Stack.PUSH)
        load = Op(K.LDRSH, 8, A.REGISTER, 7, index=5, lsl=3).make(self.main)
        self.assertEqual(load.arm_thumb_mem_info().gpr_read, 0xa0)
        edited = load.with_operand(3, v.Operand.imm(1))
        self.assertEqual(edited.encode().hex(), "37f91580")
        self.assertEqual(edited.arm_thumb_mem_info().op.lsl, 1)
        self.rejected(v.Status.OPERAND, load.with_operand(3, v.Operand.imm(4)).encode)
        self.rejected(v.Status.OPERAND, push.with_operand(0, v.Operand.reg(13)).encode)

    def test_constraints_and_displacement(self):
        op = Op(K.LDRD, 8, A.LITERAL, rt2=4, target=0x101c)
        at = v.Cursor(0x1000)
        i = op.make(self.main, origin=at)
        self.assertEqual(i.encode().hex(), "dfe90684")
        self.assertEqual(i.encode(0x1020).hex(), "5fe90284")
        self.rejected(v.Status.ALIGNMENT, i.encode, 0x1002)
        self.assertEqual(op.make(self.app, origin=v.Cursor(0x1002)).encode(), i.encode())
        self.rejected(v.Status.ALIGNMENT, replace(op, target=0x1001).make, self.main, origin=at)
        self.rejected(v.Status.RANGE, replace(op, target=0x2000).make, self.main, origin=at)
        self.rejected(v.Status.OPERAND, replace(op, rt2=8).make, self.main, origin=at)
        self.rejected(v.Status.OPERAND, Op(K.LDRB, 13, base=1).make, self.main)
        self.rejected(v.Status.OPERAND, Op(K.STR, 0, A.UNPRIVILEGED, index=2).make, self.app)
        self.rejected(v.Status.RANGE, Op(K.LDR, 0, A.PRE, 2, 256).make, self.main)
        self.rejected(v.Status.RANGE, Op(K.LDR, 0, A.UNPRIVILEGED, 2, -1).make, self.main)
        with self.assertRaises(ValueError):
            Op(K.STRD, 0).make(self.main)
        for raw in ("51f8041f", "11f804fe", "d2e90933", "dff803f0", "51f81d00"):
            i = v.decode(self.main, bytes.fromhex(raw))
            self.assertFalse(i.available)
            self.assertTrue(i.arm_thumb_mem_info().constrained)
            self.assertEqual(i.replay().hex(), raw)
            self.assertTrue(i.format())
            self.rejected(v.Status.PROFILE, i.encode)
        z = v.decode(self.main, bytes.fromhex("51f80009"))
        m = z.arm_thumb_mem_info()
        self.assertTrue(m.negative_zero)
        self.assertEqual(m.writeback, 0)
        self.assertEqual(z.encode().hex(), "51f80009")
        self.assertEqual(m.op.make(self.main).encode().hex(), "51f8000b")
        for raw in ("91f804f0", "0868"):
            self.assertIsNone(v.decode(self.main, bytes.fromhex(raw)).arm_thumb_mem_info())
