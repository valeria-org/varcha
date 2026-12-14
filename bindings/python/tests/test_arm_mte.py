"""A64 standalone memory tagging. Byte witnesses use LLVM MC 21.1.0."""

from dataclasses import replace
import unittest

import varcha as v

Op = v.ArmMteOperation
Mode = v.ArmMteAddress
Tags = v.ArmMteTags
Block = v.ArmMteBlock
Data = v.ArmMteDataWrite
reg, imm = v.Operand.reg, v.Operand.imm


class MemoryTagging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        features = v.profile_options(v.Target.ARM)
        cls.single = replace(cls.base, options=features["mte"])
        cls.full = replace(cls.base, options=features["mte2"])

    def rejected(self, expected, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_catalog_and_availability(self):
        forms = v.arm_mte_examples()
        self.assertEqual(len(forms), 25)
        base_count = 0
        for code, template in forms.items():
            with self.subTest(key=hex(code)):
                form = v.arm_mte_from_code(code)
                self.assertEqual(v.arm_mte_select(form.operation, form.address), form)
                self.assertEqual((form.name, form.code, form.feature),
                                 (form.operation.name.lower(), template.code, template.profile.options))
                self.assertFalse(template.bytes)
                self.assertEqual(template.advance, 4)
                info = template.arm_mte_info()
                self.assertEqual(info.form, form)
                self.assertEqual(info.privileged, form.operation in (Op.LDGM, Op.STGM, Op.STZGM))
                self.assertEqual(info.reads_exclude, form.operation in (Op.ADDG, Op.SUBG, Op.IRG))
                raw = template.encode()
                self.assertEqual(v.decode(self.single, raw).available, not info.privileged)
                base_count += not info.privileged
                disabled = v.decode(self.base, raw)
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_mte_info(), info)
                self.assertEqual(disabled.replay(), raw)
                self.rejected(v.Status.PROFILE, disabled.encode)
                self.rejected(v.Status.PROFILE, form.make, self.base, *template.operands)
                made = v.arm_mte_make(self.full, code, *disabled.operands, ip=0x1000)
                self.assertEqual(made.ip, 0x1000)
                self.assertEqual(made.encode(0x8000), raw)
                self.assertEqual(made.arm_mte_info(), info)
                self.assertEqual(made.format(), disabled.format())
                self.assertEqual(made.normalized().arm_mte_info(), info)
        self.assertEqual(base_count, 22)
        self.assertIsNone(v.decode(self.full, bytes.fromhex("1f2003d5")).arm_mte_info())

    def test_aliases_and_tag_arithmetic(self):
        irg = v.arm_mte_select(Op.IRG).make(self.single, reg(64), reg(64))
        self.assertEqual(irg.encode().hex(), "ff13df9a")
        self.assertEqual(irg.operands[2], reg(63))
        self.assertEqual(irg.format(), "irg sp, sp")
        self.assertEqual(irg.render(aliases=False).text, "irg sp, sp, xzr")
        cmpp = v.arm_mte_select(Op.SUBPS).make(self.single, reg(63), reg(33), reg(64))
        self.assertEqual(cmpp.encode().hex(), "3f00dfba")
        self.assertEqual(cmpp.format(), "cmpp x1, sp")
        self.assertEqual(cmpp.render(aliases=False).text, "subps xzr, x1, sp")
        self.assertEqual(cmpp.arm_mte_info().gpr_written, 0)
        self.assertNotEqual(cmpp.effects.written, 0)
        subg = v.arm_mte_select(Op.SUBG)
        self.assertEqual(subg.make(self.single, reg(64), reg(64), imm(1008), imm(15)).encode().hex(),
                         "ff3fbfd1")
        self.rejected(v.Status.ALIGNMENT, subg.make, self.full, reg(32), reg(33), imm(17), imm(0))
        self.rejected(v.Status.RANGE, subg.make, self.full, reg(32), reg(33), imm(16), imm(16))
        self.rejected(v.Status.OPERAND, subg.make, self.full, reg(63), reg(33), imm(16), imm(1))

    def test_data_and_tag_sizes(self):
        for op, mode, raw, tags, block, data, width, count, size, read, written in (
                (Op.LDG, Mode.OFFSET, "202060d9", Tags.LOAD, Block.ONE, Data.NONE, 0, 1, 0, 3, 1),
                (Op.STG, Mode.POST_INDEX, "202420d9", Tags.STORE, Block.ONE, Data.NONE, 0, 1, 0, 3, 2),
                (Op.STZG, Mode.OFFSET, "202860d9", Tags.STORE, Block.ONE, Data.ZERO, 128, 1, 16, 3, 0),
                (Op.ST2G, Mode.OFFSET, "2028a0d9", Tags.STORE, Block.TWO, Data.NONE, 0, 2, 0, 3, 0),
                (Op.STZ2G, Mode.PRE_INDEX, "202ce0d9", Tags.STORE, Block.TWO, Data.ZERO, 256, 2, 32, 3, 2),
                (Op.LDGM, Mode.NO_OFFSET, "2000e0d9", Tags.LOAD_PACKED, Block.GMID, Data.NONE,
                 0, None, 0, 2, 1),
                (Op.STGM, Mode.NO_OFFSET, "2000a0d9", Tags.STORE_PACKED, Block.GMID, Data.NONE,
                 0, None, 0, 3, 0),
                (Op.STZGM, Mode.NO_OFFSET, "200020d9", Tags.STORE_LOW_NIBBLE, Block.DCZID, Data.ZERO,
                 0, None, None, 3, 0)):
            with self.subTest(operation=op):
                form = v.arm_mte_select(op, mode)
                offset = 0 if count is None else 32
                mem = form.memory(33, offset)
                self.assertEqual(mem, v.Operand.mem(v.Memory(base=33, displacement=offset, width=width)))
                item = form.make(self.full, reg(32), mem)
                self.assertEqual(item.encode().hex(), raw)
                self.assertEqual(item.arm_mte_info(), v.ArmMteInfo(
                    form, read, written, tags, block, data, False, count is None, False, count, size))

    def test_pair_and_checked_edits(self):
        f = v.arm_mte_select(Op.STGP, Mode.PRE_INDEX)
        mem = v.arm_mte_memory(f.code, 64, 32)
        item = f.make(self.single, reg(32), reg(33), mem)
        self.assertEqual(item.format(), "stgp x0, x1, [sp, #32]!")
        self.assertEqual(item.encode().hex(), "e0078169")
        self.assertEqual(item.arm_mte_info(), v.ArmMteInfo(
            f, 0x80000003, 0x80000000, Tags.STORE_ADDRESS, Block.ONE, Data.PAIR,
            False, False, False, 1, 16))
        for original in (item, item.normalized()):
            edit = original.with_operand(2, f.memory(36, -1024))
            self.assertEqual(edit.format(), "stgp x0, x1, [x4, #-1024]!")
            self.assertEqual((edit.arm_mte_info().gpr_read, edit.arm_mte_info().gpr_written), (19, 16))
            self.assertEqual(edit.normalized().arm_mte_info(), edit.arm_mte_info())
            for wrong in (replace(mem.value, width=128), replace(mem.value, target=0),
                          replace(mem.value, base=63), replace(mem.value, index=32)):
                bad = original.with_operand(2, v.Operand.mem(wrong))
                self.rejected(v.Status.OPERAND, bad.encode)
                self.rejected(v.Status.OPERAND, bad.arm_mte_info)
            self.rejected(v.Status.OPERAND, original.edit(modifiers=0).arm_mte_info)
        self.rejected(v.Status.RANGE, f.memory, 64, 1024)
        self.rejected(v.Status.ALIGNMENT, f.memory, 64, -17)
        self.rejected(v.Status.OPERAND, f.memory, 63, 0)
        self.rejected(v.Status.OPERAND, v.arm_mte_select(Op.STGM).memory, 33, 16)
        self.rejected(v.Status.OPERAND, v.arm_mte_select(Op.GMI).memory, 33)
        self.rejected(v.Status.OPERAND, v.arm_mte_select, Op.STGP)
        self.rejected(v.Status.OPERAND, v.arm_mte_select, Op.LDG, Mode.POST_INDEX)
        self.rejected(v.Status.UNSUPPORTED, v.arm_mte_from_code, f.code | 1)
        self.rejected(v.Status.PROFILE, f.make, v.Profile(v.Target.ARM, 32), *item.operands)
        with self.assertRaises(OverflowError):
            f.memory(64, 1 << 64)
        with self.assertRaises(OverflowError):
            v.arm_mte_select(257)

    def test_transfer_addresses(self):
        def read(word):
            return v.decode(self.full, word.to_bytes(4, "little"))

        addr = v.ArmMteResolvedAddress
        self.assertEqual(read(0xd9602020).arm_mte_address(0x10f), addr(0x120, 1, 0, None))
        post = read(0xd9e02420)
        self.assertEqual(post.arm_mte_address(0x100), addr(0x100, 2, 32, (33, 0x120)))
        self.rejected(v.Status.CONTEXT, post.arm_mte_address, 0, 4)
        self.rejected(v.Status.ALIGNMENT, post.arm_mte_address, 0x10f)
        self.assertIsNone(read(0x91820420).arm_mte_address(0x100))
        self.assertIsNone(read(0xd503201f).arm_mte_address(0x100))
        pair = v.arm_mte_select(Op.STGP, Mode.PRE_INDEX)
        store = pair.make(self.single, reg(32), reg(33), pair.memory(64, -16))
        self.assertEqual(store.arm_mte_address(32), addr(16, 1, 16, (64, 16)))
        disabled = v.decode(self.base, store.encode())
        self.rejected(v.Status.PROFILE, disabled.arm_mte_address, 32)
        self.rejected(v.Status.PROFILE, replace(disabled, available=True).arm_mte_address, 32)
        with self.assertRaises(OverflowError):
            store.arm_mte_address(-1)

    def test_runtime_block_sizes(self):
        for word, maximum in ((0xd9e00020, 6), (0xd9a00020, 6), (0xd9200020, 9)):
            i = v.decode(self.full, word.to_bytes(4, "little"))
            self.assertIsNone(i.arm_mte_info().granules)
            self.rejected(v.Status.CONTEXT, i.arm_mte_address, 0x3fff)
            for bs in range(2, maximum + 1):
                size = 4 << bs
                actual = i.arm_mte_address(0x3fff, bs)
                expected_bytes = size if word == 0xd9200020 else 0
                self.assertEqual(actual, v.ArmMteResolvedAddress(
                    0x4000 - size, size // 16, expected_bytes, None))
            with self.assertRaises(OverflowError):
                i.arm_mte_address(0x3fff, 258)
            for bad in (0, 1, maximum + 1, 255):
                self.rejected(v.Status.RANGE, i.arm_mte_address, 0x3fff, bad)

    def test_constrained_and_reserved_fields(self):
        for prefix in (0x91820420, 0xd1820420):
            for op3 in (1, 2, 3):
                raw = (prefix | op3 << 14).to_bytes(4, "little")
                decoded = v.decode(self.full, raw)
                self.assertEqual(decoded.replay(), raw)
                self.assertFalse(decoded.available)
                self.assertEqual(decoded.modifiers, v.ARM_MTE_SBZ)
                self.assertTrue(decoded.arm_mte_info().constrained)
                # The shared encoder reports unavailable forms before checking operands.
                self.rejected(v.Status.PROFILE, decoded.encode)
                self.rejected(v.Status.OPERAND, replace(decoded, available=True).encode)
                fresh = v.arm_mte_make(self.full, decoded.code, *decoded.operands)
                self.assertFalse(fresh.arm_mte_info().constrained)
                self.assertEqual(fresh.encode(), prefix.to_bytes(4, "little"))
        self.rejected(v.Status.INVALID, v.decode, self.full, bytes.fromhex("201020d9"))
