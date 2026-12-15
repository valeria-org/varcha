"""A64 MOPS. LLVM MC 21.1.0 examples and the LLVM arm-mops-go.s SETGO witness."""
from dataclasses import replace
import unittest

import varcha as v

Op = v.ArmMopsOperation
Stage = v.ArmMopsStage
Access = v.ArmMopsAccess
Regs = v.ArmMopsRegisters
reg = v.Operand.reg
COPY = bytes.fromhex("4064011d 4064411d 4064811d")
GO = bytes.fromhex("4300df1d 4340df1d 4380df1d")


class MemoryOperations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a64 = v.Profile.named(v.Target.ARM, "a64")
        opts = v.profile_options(v.Target.ARM)
        ext = v.profile_extensions(v.Target.ARM)
        cls.mops = replace(cls.a64, extensions=ext["mops"])
        cls.tagged = replace(cls.mops, options=opts["mte"])
        cls.go = replace(cls.a64, extensions=ext["mops-go"])
        cls.full = replace(cls.go, options=opts["mte2"])

    def rejected(self, expected, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_examples(self):
        forms = v.arm_mops_examples()
        self.assertEqual(len(forms), 132)
        profiles = self.a64, self.mops, self.tagged, self.go, self.full
        totals = [0] * len(profiles)
        for code, example in forms.items():
            with self.subTest(key=hex(code)):
                f = v.arm_mops_from_code(code)
                self.assertEqual(v.arm_mops_named(f.name.upper()), f)
                self.assertEqual(v.arm_mops_select(f.operation, f.stage, f.read_access, f.write_access), f)
                self.assertEqual(example.profile, v.Profile(v.Target.ARM, 64, f.options, f.extensions))
                self.assertEqual((example.mnemonic, example.bytes, example.advance), (f.name, b"", 4))
                info = example.arm_mops_info()
                self.assertEqual(info.form, f)
                raw = example.encode()
                for n, p in enumerate(profiles):
                    item = v.decode(p, raw)
                    totals[n] += int(item.available)
                    self.assertEqual(item.arm_mops_info(), info)
                    self.assertEqual(item.replay(), raw)
                    if item.available:
                        made = f.build(p, info.registers, ip=0x1000)
                        self.assertEqual(made, v.arm_mops_make(p, code, *item.operands, ip=0x1000))
                        self.assertEqual(made.format(), item.format())
                        self.assertEqual(made.encode(), raw)
                        self.rejected(v.Status.CONTEXT, made.encode, 0x2000)
                    else:
                        self.rejected(v.Status.PROFILE, f.make, p, *item.operands)
                        self.rejected(v.Status.PROFILE, item.encode)
        self.assertEqual(totals, [0, 108, 120, 108, 132])
        self.assertIsNone(v.decode(self.a64, bytes.fromhex("1f2003d5")).arm_mops_info())

    def test_groups_and_layout(self):
        count = 0
        for example in v.arm_mops_examples().values():
            m = example.arm_mops_info()
            if m.form.stage != Stage.PROLOGUE:
                continue
            count += 1
            g = m.form.sequence(self.full, m.registers, ip=0x1000)
            raw = b"".join(i.encode() for i in g)
            self.assertEqual(v.arm_mops_encode_group(g), raw)
            self.assertEqual(len(raw), 12)
            for items in (g, v.arm_mops_decode_group(self.full, raw + b"extra", ip=0x1000)):
                v.arm_mops_check_group(iter(items))
                self.assertEqual(v.arm_mops_encode_group(iter(items), 0x2000), raw)
                block = v.assemble([v.Block(0x2000, items)])
                self.assertEqual(block.data, raw)
                for k, item in enumerate(items):
                    self.assertEqual(item.arm_mops_info().form, m.form.with_stage(Stage(k)))
                    self.assertEqual(item.origin, v.Cursor(0x1000 + 4*k, position=4*k))
                    record = block.mappings[k]
                    self.assertEqual((record.group_index, record.group_len, record.ip), (k, 3, 0x2000+4*k))
                    self.assertEqual(record.source_len, item.len)
                    self.assertEqual(record.source_ip, item.ip if item.len else None)
        self.assertEqual(count, 44)

    def test_effects(self):
        for raw, name, regs, read, pointers, mix in (
            (bytes.fromhex("b6051b19 b6055b19 b6059b19"), "cpyfp", Regs(22, 13, 27),
             0x08402000, 0x08400000, (True, True, False, 1)),
            (COPY, "cpyprtwn", Regs(0, 2, 1), 7, 3, (True, True, False, 1)),
            (bytes.fromhex("f234df19 f274df19 f2b4df19"), "setptn", Regs(18, 7, 31),
             0x40080, 0x40000, (False, True, False, 1)),
            (bytes.fromhex("c827d51d c867d51d c8a7d51d"), "setgpn", Regs(8, 30, 21),
             0x40200100, 0x100, (False, True, True, 16)),
            (GO, "setgop", Regs(3, 2), 12, 8, (False, False, True, 16)),
        ):
            f = v.arm_mops_named(name)
            group = v.arm_mops_decode_group(self.full, raw)
            self.assertEqual(v.arm_mops_encode_group(f.sequence(self.full, regs)), raw)
            for k, i in enumerate(group):
                expected = v.ArmMopsInfo(f.with_stage(Stage(k)), regs, read,
                                         pointers | (1 << regs.count), pointers if k else 0,
                                         *mix, False)
                self.assertEqual(i.arm_mops_info(), expected)
                carry = 10 if name == "cpyprtwn" else 2
                flags = (carry, 0, 0) if k else (0, carry, 15 ^ carry)
                fx = i.effects
                self.assertEqual((fx.read, fx.written, fx.cleared), flags)
                self.assertEqual((fx.reads, fx.writes),
                                 (6, 5) if mix[0] else (6, 3) if mix[1] else (2, 3))
                self.assertEqual(i.operands[0], v.Operand.mem(v.Memory(32 + regs.destination)))
        self.assertEqual(v.arm_mops_select(Op.COPY, Stage.PROLOGUE, Access.UNPRIVILEGED,
                                           Access.NON_TEMPORAL).code, 0x1d006400)

    def test_streaming(self):
        g = v.arm_mops_decode_group(v.Target.ARM, COPY, ip=0x1000)
        self.assertTrue(all(not i.available for i in g))
        v.arm_mops_check_group(g)
        self.rejected(v.Status.PROFILE, v.arm_mops_encode_group, g)
        self.assertEqual(b"".join(i.replay() for i in g), COPY)
        nop = v.decode(self.a64, bytes.fromhex("1f2003d5"))
        state = v.ArmMopsSequence().advance(nop)
        self.assertIsNone(state.next())
        for item, following in zip(g[:2], g[1:]):
            state = state.advance(item)
            self.rejected(v.Status.CONTEXT, state.finish)
            self.rejected(v.Status.CONTEXT, state.advance, nop)
            self.rejected(v.Status.CONTEXT, state.advance, item)
            self.assertEqual(state.next(), (following.ip, following.arm_mops_info().form))
        state = state.advance(g[2])
        self.assertIsNone(state.next())
        state.finish()
        self.assertIsNone(v.arm_mops_scan([nop, *g, nop, *g]))
        self.assertEqual(v.arm_mops_scan(g[:2], final_input=False), (0x1008, g[2].arm_mops_info().form))
        self.rejected(v.Status.CONTEXT, v.arm_mops_scan, g[:2])
        self.rejected(v.Status.CONTEXT, v.arm_mops_scan, g[1:])
        self.assertIsNone(v.arm_mops_scan([]))

    def test_edits(self):
        decoded = v.arm_mops_decode_group(self.full, COPY)
        made = v.arm_mops_named("cpyprtwn").sequence(self.full, Regs(0, 2, 1))
        for group in (decoded, made):
            changed = tuple(i.with_operand(2, reg(35)) for i in group)
            self.assertEqual(changed[0].arm_mops_info().gpr_written, 11)
            self.assertEqual(v.arm_mops_encode_group(changed, 0x3000).hex(), "6064011d6064411d6064811d")
            for bad in ((), group[:1], group[:2], group[1:], group * 2, reversed(group),
                        [group[0], changed[1], group[2]],
                        [group[0], replace(group[1], profile=self.mops), group[2]],
                        [group[0], replace(group[1], origin=v.Cursor(8)), group[2]],
                        [group[0], group[1].edit(code=v.arm_mops_named("cpym").code), group[2]]):
                bad = tuple(bad)
                self.rejected(v.Status.CONTEXT, v.arm_mops_check_group, bad)
                self.rejected(v.Status.CONTEXT, v.arm_mops_encode_group, bad)
            for invalid in (group[0].with_operand(2, reg(32)), group[0].edit(modifiers=0),
                            group[0].with_operand(0, v.Operand.mem(v.Memory(32, width=8)))):
                self.rejected(v.Status.OPERAND, invalid.arm_mops_info)
                self.rejected(v.Status.OPERAND, v.arm_mops_encode_group, (invalid, *group[1:]))
            self.rejected(v.Status.CONTEXT, v.assemble, [v.Block(0x3000, group[:2])])
            self.rejected(v.Status.CONTEXT, v.assemble, [v.Block(0x3000, group[1:])])

    def test_final_layout_rejects_branches_into_triplets(self):
        label = v.Label("external")
        call = v.arm_select("bl", v.Operand.target(0x2000), profile=self.full)
        source = v.Reference(call, 0, label)
        address = v.arm_select("adr", v.arm_x(4), v.Operand.target(0x2004), profile=self.full)
        for word in (COPY, bytes.fromhex("f234df19 f274df19 f2b4df19"),
                     bytes.fromhex("c827d51d c867d51d c8a7d51d"), GO):
            triplet = v.arm_mops_decode_group(self.full, word, ip=0x1000)
            blocks = [v.Block(0x2000, triplet), v.Block(0x3000, (address, source))]
            for target in (0x2000, 0x2004, 0x2008, 0x200c):
                with self.subTest(word=word.hex(), target=target):
                    if target in (0x2004, 0x2008):
                        with self.assertRaises(v.VarchaError) as err:
                            v.assemble(blocks, symbols={label: target})
                        self.assertEqual((err.exception.status, err.exception.statement),
                                         (v.Status.CONTEXT, 4))
                    else:
                        image = v.assemble(blocks, symbols={label: target})
                        self.assertEqual(image.data[:12], word)
                        self.assertEqual([m.group_index for m in image.mappings[:3]], [0, 1, 2])
                        self.assertEqual([r.target for r in image.fixups], [0x2004, target])

    def test_selection_and_checks(self):
        f = v.arm_mops_named("cpyfp")
        self.rejected(v.Status.UNSUPPORTED, v.arm_mops_named, "cpyf")
        self.rejected(v.Status.UNSUPPORTED, v.arm_mops_from_code, f.code | 1)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, Op.COPY, Stage.MAIN, None)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, Op.SET, Stage.MAIN, Access.NORMAL)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, 7, 0, 0)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, 1, 3, 0)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, 1, 1, 4)
        self.rejected(v.Status.OPERAND, v.arm_mops_select, 1, 1, 0, 255)
        self.rejected(v.Status.CONTEXT, f.with_stage(Stage.MAIN).sequence, self.full, Regs(0, 1, 2))
        for regs in (Regs(0, 1), Regs(0, 1, 31), Regs(2, 1, 2), Regs(0, 1, 0),
                     Regs(0, 31, 1), Regs(0, 0, 1), Regs(31, 2, 1), Regs(0, 2, 32)):
            self.rejected(v.Status.OPERAND, f.build, self.full, regs)
        go = v.arm_mops_named("setgop")
        for src in (0, 31, 255):
            self.rejected(v.Status.OPERAND, go.sequence, self.full, Regs(1, 2, src))
        self.rejected(v.Status.PROFILE, go.build, self.tagged, Regs(1, 2))
        self.rejected(v.Status.PROFILE, go.build, self.go, Regs(1, 2))
        with self.assertRaises(OverflowError):
            f.build(self.full, Regs(0, 2, 256))
        with self.assertRaises(OverflowError):
            v.arm_mops_select(256, Stage.MAIN, Access.NORMAL)

    def test_input_and_bounds(self):
        for n in range(12):
            with self.assertRaises(v.NeedMore) as err:
                v.arm_mops_decode_group(self.full, COPY[:n], final_input=False)
            self.assertEqual(err.exception.needed, 12 - n)
            self.rejected(v.Status.TRUNCATED, v.arm_mops_decode_group, self.full, COPY[:n])
        mutable = bytearray(COPY)
        g = v.arm_mops_decode_group(self.full, mutable)
        mutable.clear()
        self.assertEqual(v.arm_mops_encode_group(g), COPY)
        self.rejected(v.Status.ALIGNMENT, v.arm_mops_encode_group, g, 1)
        self.rejected(v.Status.OVERFLOW, v.arm_mops_encode_group, g, 2**64 - 4)
        self.rejected(v.Status.OVERFLOW, v.arm_mops_decode_group, self.full, COPY, 2**64 - 8)
        self.rejected(v.Status.CONTEXT, v.arm_mops_decode_group, self.full, COPY[:4]*3)

    def test_constrained(self):
        for raw, sbo in ((bytes.fromhex("40040019"), False), (bytes.fromhex("4300c01d"), True)):
            item = v.decode(self.full, raw)
            self.assertFalse(item.available)
            self.assertTrue(item.arm_mops_info().constrained)
            self.assertEqual(bool(item.modifiers & v.ARM_MOPS_SBO), sbo)
            self.assertEqual(item.replay(), raw)
            self.rejected(v.Status.OPERAND, v.arm_mops_decode_group, self.full, raw*3)
            self.rejected(v.Status.OPERAND, v.arm_mops_scan, [item], final_input=False)
