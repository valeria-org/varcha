"""Predicate state restoration, assembly and complete group edits."""
from dataclasses import replace
import unittest
import varcha as v

op = v.ArmBranch32
kind = v.ArmPredicateKind
imm, reg, target = v.Operand.imm, v.Operand.reg, v.Operand.target
pack = v.arm_predicate_encode_group


class TestArmPredication(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32")
        self.v = v.Profile.named(v.Target.ARM, "t32-mve")
        self.a = v.Profile.named(v.Target.ARM, "a32")

    def test_all_branch_forms(self):
        for form in op:
            p = self.p if form in (op.B_COND_W, op.B_W, op.BL_T, op.BLX_T, op.BXJ_T) else self.a
            arg = reg(4) if form in (op.BX, op.BXJ, op.BLX, op.BXJ_T) else target(0x108)
            cc = 1 if form == op.B_COND_W or p == self.a and form != op.BLX_IMM else 14
            i = v.arm_branch32_make(p, form, arg, condition=cc, origin=v.Cursor(0x100))
            decoded = v.decode(p, i.encode(), 0x100)
            self.assertEqual(i.format(), decoded.format())
            self.assertEqual((decoded.code, decoded.effects, decoded.operands), (form, i.effects, (arg,)))
            self.assertIsNone(i.arm_predicate())
        pc = v.arm_branch32_make(self.a, op.BX, reg(15))
        self.assertEqual(pc.encode(), bytes.fromhex("1fff2fe1"))
        with self.assertRaises(v.VarchaError):
            pc.encode(4)
        with self.assertRaises(v.VarchaError):
            v.arm_branch32_make(self.a, op.BLX, reg(15))

    def test_predicate_from_edit_requires_retag(self):
        i, slot = list(v.Decoder(self.p, bytes.fromhex("18bf 0120"), ip=0xfffffffe))
        self.assertEqual(i.arm_predicate(), v.ArmPredicateInfo(slot.origin, kind.IT, 1, 1, None, False))
        self.assertEqual(slot.origin, v.Cursor(0, 0x18, 0, 2))
        self.assertEqual(slot.arm_predicate().next, v.Cursor(2, 0, 0, 4))
        self.assertEqual(slot.arm_predicate().kind, kind.SCALAR)
        self.assertEqual(pack([i, slot]), bytes.fromhex("18bf 0120"))
        unpredicated = slot.with_arm_predicate()
        self.assertEqual(unpredicated.format(), "movs r0, #1")
        self.assertEqual(unpredicated.effects.written, 12)
        self.assertIsNone(unpredicated.arm_predicate())
        head = i.with_operand(0, imm(0))
        self.assertEqual(head.arm_predicate().next.a, 8)
        bad = replace(slot, origin=replace(slot.origin, a=8))
        for group in ([head, slot], [head, bad], [head], [slot, i], [head, unpredicated]):
            with self.assertRaises(v.VarchaError) as err:
                pack(group, 0)
            self.assertEqual(err.exception.status, v.Status.CONTEXT)
        with self.assertRaises(v.VarchaError):
            bad.encode()
        rebuilt = slot.with_operand(1, imm(7)).with_arm_predicate(it=8)
        self.assertEqual(rebuilt.effects.written, 0)
        self.assertEqual(rebuilt.effects.read, 4)
        self.assertEqual(rebuilt.format(), "moveq r0, #7")
        self.assertEqual(pack([head, rebuilt], 0x100), bytes.fromhex("08bf 0720"))
        with self.assertRaises(v.VarchaError):
            rebuilt.replay()

    def test_assembly_and_state(self):
        i = v.arm_thumb16_make(self.p, 0xbf01, imm(1), imm(8))
        b = v.arm_branch32_make(self.p, op.B_W, target(0x100), origin=i.arm_predicate().next)
        self.assertEqual(b.arm_predicate().condition, 1)
        self.assertEqual(b.format(), "bne.w 0x100")
        moved = list(v.Decoder(self.p, pack([i, b], 0x200), ip=0x200))
        self.assertEqual(moved[-1].operands, b.operands)
        with self.assertRaises(v.VarchaError):
            b.with_arm_predicate(0x14)
        with self.assertRaises(v.VarchaError):
            v.arm_branch32_make(self.p, op.B_COND_W, target(0x100), condition=1, origin=i.arm_predicate().next)

    def test_vpt_and_vpst(self):
        data = bytes.fromhex("41fe022f 02ef4628 12ff4628 24ef4868 01fe6f0f")
        items = list(v.Decoder(self.v, data))
        self.assertEqual(items[0].arm_predicate().kind, kind.VPT)
        self.assertEqual(pack(items, 0x200), data)
        self.assertTrue(items[1].arm_mve_info().p0_written)
        self.assertTrue(items[1].arm_predicate().invert_p0)
        self.assertFalse(items[2].arm_predicate().vector_then)
        head = v.arm_mve_make(self.v, 0xfe310f4d, imm(12))
        self.assertEqual(head.arm_predicate().kind, kind.VPST)
        after = head.arm_predicate().next
        a = items[1].with_arm_predicate(vpt=after.b)
        b = items[2].with_arm_predicate(vpt=a.arm_predicate().next.b)
        self.assertEqual(pack([head, a, b]), bytes.fromhex("71fe4d8f 02ef4628 12ff4628"))
        self.assertEqual(b.arm_predicate().next, v.Cursor(12, 0, 0, 12))
        for bad in (16, 17, 31, 32, 0x108):
            with self.assertRaises(v.VarchaError):
                a.with_arm_predicate(vpt=bad)
        unavailable = list(v.Decoder(self.v, bytes.fromhex("71fe4d0f 02ef440d")))
        self.assertFalse(unavailable[-1].available)
        self.assertEqual(unavailable[-1].arm_predicate().kind, kind.VECTOR)
        self.assertTrue(unavailable[-1].arm_predicate().vector_then)
        self.assertEqual(unavailable[-1].replay(), bytes.fromhex("02ef440d"))
        with self.assertRaises(v.VarchaError):
            pack(unavailable)

    def test_seek_batch_scan_and_resume_across_wrap(self):
        for profile, data, ip in (
            (self.p, bytes.fromhex("14bf 0846 41f23423"), 0xfffffffe),
            (self.v, bytes.fromhex("71fe4d8f 22ef4408 2aff4e48"), 0xfffffffa),
        ):
            stream = v.Decoder(profile, data, ip=ip)
            group = tuple(stream)
            self.assertEqual(len(group), 3)
            end = stream.cursor
            self.assertEqual(end, group[-1].arm_predicate().next)
            for i in group:
                stream.seek(i.origin.position)
                self.assertEqual(stream.cursor, i.origin)
                with self.assertRaises(v.VarchaError):
                    stream.seek(i.origin.position + 1)
                self.assertEqual(stream.cursor, i.origin)
                self.assertEqual(stream.batch(1), (i,))
                self.assertEqual(stream.cursor, i.arm_predicate().next)
                stream.seek(i.origin.position)
                self.assertEqual(stream.scan(1)[0].code, i.code)
                self.assertEqual(stream.cursor, i.arm_predicate().next)
            partial = v.Decoder(profile, data[:-1], ip=ip, final_input=False)
            with self.assertRaises(v.NeedMore) as err:
                partial.batch()
            self.assertEqual(err.exception.partial, group[:2])
            self.assertEqual(partial.cursor, group[-1].origin)
            partial.feed(data[-1:], final_input=True)
            self.assertEqual(partial.decode(), group[-1])
            self.assertEqual(partial.cursor, end)
