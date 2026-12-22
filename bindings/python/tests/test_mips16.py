"""MIPS16e exact forms, edits, transfers and source-free delay groups."""
from dataclasses import replace
import unittest

from varcha import (
    Block, Cursor, Decoder, Flow, Memory, Mips16Frame, Mips16Form as Form, Mips16Test as Test,
    Mips16Transfer, Operand, Profile, Status, Target, VarchaError, assemble, decode, mips16_branch,
    mips16_forms, mips16_jump, mips16_make, mips16_register_jump, mips16_stack, mips16_with_slot,
    profile_options,
)


class Mips16Tests(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.MIPS, "mips16")
        self.big = replace(self.p, options=self.p.options | profile_options(Target.MIPS)["big-endian"])

    def test_exact_construction_all_forms(self):
        catalog = mips16_forms()
        self.assertEqual(len(catalog), 66)
        self.assertEqual(set(Form), {item.form for item in catalog})
        self.assertEqual(sum(bool(x.extended_code) for x in catalog), 31)
        for item in catalog:
            self.assertEqual(item.size, 4 if item.form in (Form.JAL, Form.JALX) else 2)
            if item.extended_code is None:
                with self.assertRaises(VarchaError):
                    item.form.code(True)
            for extended in ([False, True] if item.extended_code else [False]):
                key = item.form.code(extended)
                words = [key >> 16, key & 65535] if key >> 16 else [key]
                for profile, order in [(self.p, "little"), (self.big, "big")]:
                    with self.subTest(form=item.form.name, extended=extended, order=order):
                        wire = b"".join(w.to_bytes(2, order) for w in words)
                        decoded = decode(profile, wire, 0x4000)
                        self.assertEqual(decoded.code, key)
                        self.assertEqual(decoded.mnemonic, item.name)
                        made = mips16_make(key, *decoded.operands, profile=profile, ip=decoded.ip)
                        self.assertEqual((made.len, made.advance), (0, len(wire)))
                        self.assertEqual(made.encode(), decoded.replay())
                        self.assertEqual(made.format(), decoded.format())
                        self.assertEqual(made.render().text, decoded.render().text)
                        self.assertEqual(made.effects, decoded.effects)
                        self.assertEqual(made.mips16_effects(), decoded.mips16_effects())
                        with self.assertRaises(VarchaError):
                            made.replay()

    def test_pc_slot_and_relocation(self):
        jump = mips16_jump(0x2000, ip=0x1000)
        pair = mips16_with_slot(jump, Form.ADDIU_PC, Operand.reg(2), Operand.target(0x1008))
        head, slot = pair
        self.assertEqual(head.flow, Flow.CALL)
        self.assertEqual(head.mips16_effects().link, 0x1007)
        self.assertEqual(slot.mips16_effects().slot_origin, 0x1000)
        self.assertEqual(slot.format(), "addiu $2, $pc, 0x1008")
        self.assertIn("literal", slot.render(symbols={0x1008: "literal"}).text)
        self.assertEqual(slot.ip, 0x1004)
        self.assertEqual(slot.encode(), bytes([2, 10]))
        assembled = assemble([Block(0x1004, pair)])
        self.assertEqual(assembled.data, bytes.fromhex("00180008010a"))
        self.assertEqual([x.group_len for x in assembled.mappings], [2, 2])
        self.assertTrue(all(x.source_ip is None and not x.source_len for x in assembled.mappings))
        a, b = Decoder(self.p, assembled.data, 0x1004)
        self.assertEqual(b.mips16_effects().slot_origin, a.ip)
        self.assertEqual(b.operands, slot.operands)
        copied = mips16_with_slot(a, b.code, *b.operands)
        self.assertEqual([i.len for i in copied], [0, 0])
        self.assertEqual(copied[1].mips16_effects(), b.mips16_effects())
        for wrong in [replace(slot, origin=Cursor(slot.ip)), replace(slot, modifiers=0)]:
            with self.assertRaises(VarchaError):
                wrong.mips16_effects()
            with self.assertRaises(VarchaError):
                wrong.format()
            with self.assertRaises(VarchaError):
                wrong.render()
        edited = b.with_operand(0, Operand.reg(6))
        self.assertEqual(edited.format(), "addiu $6, $pc, 0x1008")
        self.assertEqual(edited.render().text, edited.format())
        with self.assertRaises(VarchaError):
            slot.encode(0x1006)
        with self.assertRaises(VarchaError):
            assemble([Block(0x1000, (head,))])
        for bad in [Form.ADDIU_PC.code(True), Form.JRC_RA]:
            with self.assertRaises(VarchaError):
                mips16_with_slot(head, bad, *slot.operands)

    def test_frames_and_transfers(self):
        f = Mips16Frame(0x30, 128, 0xc0ff00c0)
        save = mips16_stack(f, extended=True)
        restore = mips16_stack(f, restore=True, extended=True, profile=self.big)
        self.assertEqual(save.encode(), bytes.fromhex("1af7f064"))
        self.assertEqual(restore.encode(), bytes.fromhex("f71a6470"))
        s, r = save.mips16_effects(), restore.mips16_effects()
        self.assertEqual(s.frame, f)
        self.assertEqual(r.frame, f)
        self.assertEqual((s.stack_adjustment, r.stack_adjustment), (-128, 128))
        self.assertEqual((s.memory_written, r.memory_read), (56, 48))
        self.assertEqual((s.gpr_read, r.gpr_written), (0xe0ff00f0, 0xe0ff00c0))
        self.assertEqual(s.transfers[:3], (Mips16Transfer(4, 0), Mips16Transfer(5, 4),
                                           Mips16Transfer(31, -4)))
        self.assertEqual(r.transfers, tuple(Mips16Transfer(t.reg, t.offset + 128)
                                            for t in s.transfers[2:]))
        self.assertEqual(mips16_stack(Mips16Frame(0, 0, 0), extended=True)
                         .mips16_effects().stack_adjustment, 0)
        self.assertEqual(mips16_stack(Mips16Frame(0, 128, 1 << 31)).encode(), bytes([192, 100]))
        for bad in [replace(f, arguments=0x20), replace(f, bytes=7), replace(f, registers=1 << 22)]:
            with self.assertRaises(VarchaError):
                mips16_stack(bad, extended=True)
        with self.assertRaises(OverflowError):
            mips16_stack(replace(f, registers=1 << 32), extended=True)

    def test_branches_and_jumps(self):
        self.assertEqual(mips16_branch(2).encode(), b"\x00\x10")
        self.assertEqual(mips16_branch(260, Test.ZERO, 2, extended=True).encode(),
                         bytes.fromhex("80f00022"))
        self.assertEqual(mips16_branch(0, Test.T_NONZERO).mips16_effects().gpr_read, 1 << 24)
        self.assertEqual(mips16_register_jump(31, no_delay=True).flow, Flow.RETURN)
        link = mips16_register_jump(2, link=True, no_delay=True).mips16_effects()
        self.assertTrue(link.mode_from_register)
        self.assertEqual(link.link, 3)
        exchange = mips16_jump(0, ip=0xffff_fffc, exchange=True).mips16_effects()
        self.assertTrue(exchange.exchange)
        self.assertEqual(exchange.link, 3)
        pair = mips16_with_slot(mips16_register_jump(31, ip=0xffff_fffe), Form.LW_PC,
                                Operand.reg(2), Operand.mem(Memory(width=32, target=0)))
        self.assertEqual(pair[1].ip, 0)
        self.assertEqual(pair[1].mips16_effects().slot_origin, 0xffff_fffe)
        self.assertEqual(pair[1].encode(), bytes.fromhex("01b2"))
        self.assertEqual(mips16_with_slot(mips16_register_jump(31), Form.MOVE_TO,
                                           Operand.reg(0), Operand.reg(16))[1].mips16_effects().slot_origin, 0)
        for call, status in [
            (lambda: mips16_branch(3), Status.ALIGNMENT),
            (lambda: mips16_branch(260, Test.ZERO, 2), Status.RANGE),
            (lambda: mips16_branch(0, Test.T_ZERO, 2), Status.OPERAND),
            (lambda: mips16_jump(0x10000000), Status.RANGE),
            (lambda: mips16_register_jump(31, link=True), Status.OPERAND),
        ]:
            with self.assertRaises(VarchaError) as caught:
                call()
            self.assertEqual(caught.exception.status, status)

    def test_effects_follow_effective_fields(self):
        cmp = decode(self.p, bytes.fromhex("6aea"))
        self.assertEqual(cmp.mips16_effects().gpr_written, 1 << 24)
        changed = cmp.with_operand(1, Operand.reg(6))
        self.assertEqual(changed.mips16_effects().gpr_read, (1 << 2) | (1 << 6))
        self.assertEqual(changed.bytes, cmp.replay())
        product = mips16_make(Form.MULT, Operand.reg(2), Operand.reg(3)).mips16_effects()
        self.assertTrue(product.hi_written and product.lo_written)
        self.assertIsNone(product.frame)
        li = mips16_make(Form.LI, Operand.reg(2), Operand.imm(1))
        wide = li.edit(code=Form.LI.code(True), operands=(Operand.reg(5), Operand.imm(0x1234)))
        self.assertEqual(wide.mips16_effects().gpr_written, 1 << 5)
        self.assertIsNone(decode(Target.MIPS, bytes(4)).mips16_effects())
        with self.assertRaises(VarchaError):
            changed.with_operand(1, Operand.reg(11)).mips16_effects()
        with self.assertRaises(VarchaError):
            mips16_make(Form.LI, Operand.reg(2), Operand.imm(2), Operand.imm(3))
        with self.assertRaises(VarchaError):
            mips16_make(Form.LI, Operand.reg(2), Operand.raw(b"abc"))
        with self.assertRaises(TypeError):
            mips16_jump(0, exchange=2)
        with self.assertRaises(OverflowError):
            mips16_make(1 << 32)
