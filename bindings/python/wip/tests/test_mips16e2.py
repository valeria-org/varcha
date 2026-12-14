"""MIPS16e2 assembly, inspection, profile selection and delayed boundaries."""
from dataclasses import replace
import unittest

from varcha import (
    Block, Memory, Mips16e2AddressUse as Address, Mips16e2Barrier as Barrier,
    Mips16e2Condition as Condition, Mips16e2Control as Control, Mips16e2Form as Form,
    Mips16e2Merge as Merge, Mips16e2Reservation as Reservation, Mips16Form as Base,
    Operand, Profile, Status, Target, VarchaError, assemble, decode, mips16_make,
    mips16_register_jump, mips16_with_slot, mips16e2_forms, profile_options,
)


class Mips16e2Tests(unittest.TestCase):
    def setUp(self):
        self.base = Profile.named(Target.MIPS, "mips16")
        self.p = Profile.named(Target.MIPS, "mips16e2")
        self.mt = Profile.named(Target.MIPS, "mips16e2-mt")
        options = profile_options(Target.MIPS)
        self.big_endian = options["big-endian"]
        self.assertEqual(self.p.options, self.base.options | options["mips16e2"])
        self.assertEqual(self.mt.options, self.p.options | options["mips16e2-mt"])

    def test_inventory_and_profiles(self):
        catalog = mips16e2_forms()
        self.assertEqual(len(catalog), 50)
        self.assertEqual(sum(f.requires_mt for f in catalog), 8)
        self.assertEqual(set(Form), {i.form for i in catalog})
        for item in catalog:
            f = item.form
            default = self.mt if item.requires_mt else self.p
            self.assertEqual(f.example().profile, default)
            for order, flag in [("big", self.big_endian), ("little", 0)]:
                p = replace(default, options=default.options | flag)
                wire = (f >> 16).to_bytes(2, order) + (f & 65535).to_bytes(2, order)
                with self.subTest(form=f, order=order):
                    decoded = decode(p, wire, 2)
                    example = f.example(p, ip=2)
                    made = f.make(*decoded.operands, profile=p, ip=2)
                    self.assertEqual(made, example)
                    self.assertEqual((made.len, made.advance, made.code), (0, 4, f))
                    self.assertEqual(made.mnemonic, item.name)
                    self.assertEqual(made.encode(), decoded.replay())
                    self.assertEqual(made.format(), decoded.format())
                    self.assertEqual(made.render().text, decoded.render().text)
                    self.assertEqual(made.mips16_effects(), decoded.mips16_effects())
                    self.assertEqual(made.mips16e2_effects(), decoded.mips16e2_effects())
                    self.assertIsNotNone(made.mips16e2_effects())
                    with self.assertRaises(VarchaError):
                        decode(replace(self.base, options=self.base.options | flag), wire)
                    with self.assertRaises(VarchaError):
                        f.make(*decoded.operands, profile=self.base)
                    if item.requires_mt:
                        with self.assertRaises(VarchaError):
                            f.example(self.p)
        self.assertIsNone(mips16_make(Base.LI, Operand.reg(2), Operand.imm(1),
                                      profile=self.mt).mips16e2_effects())

    def test_field_and_control_indices(self):
        x = Form.EXT.make(Operand.reg(2), Operand.reg(3), Operand.imm(0), Operand.imm(32))
        self.assertEqual(x.encode(), bytes.fromhex("3ff04833"))
        self.assertEqual(x.format(), "ext $2, $3, 0, 32")
        with self.assertRaises(VarchaError):
            x.with_operand(2, Operand.imm(1)).mips16e2_effects()
        clear = Form.INS_ZERO.make(Operand.reg(6), Operand.reg(0), Operand.imm(2), Operand.imm(17))
        self.assertEqual(clear.encode(), bytes.fromhex("92f0c430"))
        self.assertEqual(clear.mips16_effects().gpr_read, 1 << 6)
        cop = Form.MFC0.make(Operand.reg(7), Operand.index(13), Operand.imm(3))
        self.assertEqual(cop.encode(), bytes.fromhex("60f0ed67"))
        self.assertEqual(cop.format(), "mfc0 $7, $13, 3")
        c = cop.mips16e2_effects()
        self.assertEqual((c.control, c.register_id, c.select), (Control.READ_CP0, 13, 3))
        changed = cop.with_operand(2, Operand.imm(7))
        self.assertEqual(changed.mips16e2_effects().select, 7)
        hw = Form.RDHWR.make(Operand.reg(2), Operand.index(1)).mips16e2_effects()
        self.assertEqual((hw.control, hw.register_id, hw.select), (Control.READ_HWR, 1, None))
        with self.assertRaises(VarchaError):
            Form.MTC0.make(Operand.reg(2), Operand.reg(13), Operand.imm(3))
        for op, index, select in [(Form.DI, 12, 0), (Form.DMT, 1, 1), (Form.EVPE, 0, 1)]:
            control = op.make().mips16e2_effects()
            self.assertEqual((control.control, control.register_id, control.select),
                             (Control.UPDATE_CP0, index, select))

    def test_address_use_and_conditionals(self):
        mem = Operand.mem(Memory(base=3, width=32, displacement=-1))
        for order, expected in [(0, (4, 3, 2, 1)), (self.big_endian, (1, 2, 3, 4))]:
            p = replace(self.p, options=self.p.options | order)
            lw = Form.LWR.make(Operand.reg(2), mem, profile=p)
            d = lw.mips16e2_effects()
            self.assertEqual((d.merge, d.merge_bytes, d.minimum_read), (Merge.RIGHT, expected, 1))
            self.assertEqual(lw.mips16_effects().memory_read, 4)
            self.assertEqual(lw.mips16_effects().gpr_read, 12)
        sc = Form.SC.make(Operand.reg(2), mem)
        d = sc.mips16e2_effects()
        self.assertEqual(d.reservation, Reservation.STORE_CONDITIONAL)
        self.assertEqual((d.minimum_written, sc.mips16_effects().memory_written), (0, 4))
        move = Form.MOVTN_ZERO.make(Operand.reg(2), Operand.reg(0))
        c = move.mips16e2_effects()
        self.assertEqual((c.condition, c.condition_register, c.conditional_gpr), (Condition.NONZERO, 24, 4))
        self.assertEqual(move.mips16_effects().gpr_read, 1 << 24)
        pref = Form.PREF.make(Operand.imm(8), Operand.mem(Memory(base=3)))
        d = pref.mips16e2_effects()
        self.assertEqual((d.address_use, d.hint), (Address.PREFETCH, 8))
        self.assertEqual(pref.mips16_effects().memory_read, 0)
        sync = Form.SYNC.make(Operand.imm(0)).mips16e2_effects()
        self.assertEqual((sync.barrier, sync.sync_type), (Barrier.MEMORY, 0))

    def test_layout_and_rejections(self):
        load = Form.ADDIU_GP.make(Operand.reg(2), Operand.reg(28), Operand.signed(-32768))
        head = mips16_register_jump(31, profile=self.p)
        with self.assertRaises(VarchaError) as fail:
            mips16_with_slot(head, load.code, *load.operands)
        self.assertEqual(fail.exception.status, Status.CONTEXT)
        pair = mips16_with_slot(head, Base.MOVE_TO, Operand.reg(0), Operand.reg(16))
        layout = assemble([Block(0x1002, (load, *pair))])
        self.assertEqual(layout.data, bytes.fromhex("10f0200220e80065"))
        self.assertEqual([m.source_len for m in layout.mappings], [0, 0, 0])
        self.assertEqual(layout.mappings[1].group_len, 2)
        for reg in [0, 2, 29]:
            with self.assertRaises(VarchaError):
                load.with_operand(1, Operand.reg(reg)).encode()
        with self.assertRaises(VarchaError):
            Form.MOVZ_ZERO.make(Operand.reg(2), Operand.reg(16), Operand.reg(3))
        with self.assertRaises(VarchaError):
            Form.LL.make(Operand.reg(2), Operand.mem(Memory(base=3, width=32, displacement=256)))
