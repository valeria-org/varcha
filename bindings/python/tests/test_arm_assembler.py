"""A64 scalar selector, exact forms and typed block layout."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import arm_sp as sp, arm_w as w, arm_wsp as wsp, arm_x as x


class ArmSelection(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")

    def rejected(self, status, call, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.status, status)
        return caught.exception.statement

    def test_streaming_and_predicate_selection(self):
        opts = v.profile_options(v.Target.ARM)
        p = replace(self.p, options=self.p.options | opts["sve"] | opts["sme2"])
        p0, p1, p2 = (v.arm_p(i) for i in range(3))
        for word, mnemonic, args in [
            (0xd503477f, "smstart", ()),
            (0xd503447f, "smstop", (2,)),
            (0x047f5e01, "addspl", (x(1), sp(), v.Operand.signed(-16))),
            (0x04bf53e2, "rdvl", (x(2), v.Operand.signed(31))),
            (0x04a2f024, "sqincw", (x(4), w(4), 1, 3)),
            (0x04a0cbe9, "sqdecw", (v.arm_z(9),)),
            (0x25014640, "not", (p0, p1, p2)),
            (0x2519f00d, "rdffr", (v.arm_p(13),)),
        ]:
            with self.subTest(mnemonic=mnemonic):
                i = v.arm_select(mnemonic, *args, profile=p)
                self.assertEqual(i.encode(), word.to_bytes(4, "little"))
                self.assertEqual(v.arm_select(i.mnemonic, *i.operands, profile=p), i)
        for ambiguous in ("brka", "brkb", "mov"):
            self.rejected(v.Status.CONTEXT, v.arm_select, ambiguous, p0, p1, p2, profile=p)
        self.rejected(v.Status.PROFILE, v.arm_select, "setffr", profile=self.p)
        self.rejected(v.Status.OPERAND, v.arm_select, "smstop", 0, profile=p)

    def test_registers_and_shorthand(self):
        for index in range(32):
            self.assertEqual(w(index), v.Operand.reg(index))
            self.assertEqual(x(index), v.Operand.reg(index + 32))
        self.assertEqual((sp(), wsp()), (v.Operand.reg(64), v.Operand.reg(65)))
        for factory in (x, w):
            for bad in (-1, 32, 256, 1 << 64):
                with self.assertRaises(OverflowError):
                    factory(bad)
        for word, mnemonic, args, condition in [
            (0x910043ff, "ADD", (sp(), sp(), 16), None),
            (0x510043ff, "sub", (wsp(), wsp(), 16), None),
            (0x91400420, "add", (x(0), x(1), 4096), None),
            (0xab0303fe, "adds", (x(30), x(31), x(3)), None),
            (0x6b030041, "subs", (w(1), w(2), w(3)), None),
            (0xeb01001f, "cmp", (x(0), x(1)), None),
            (0x7100003f, "cmp", (w(1), 0), None),
            (0xd2a00041, "movz", (x(1), 2, 16), None),
            (0xd65f03c0, "RET", (), None),
            (0xd503201f, "nop", (), None),
            (0x540000a1, "b", (v.Operand.target(0x1014),), 1),
            (0x34000000, "cbz", (w(0), v.Operand.target(0x1000)), None),
            (0x37000042, "tbnz", (x(2), 0, v.Operand.target(0x1008)), None),
        ]:
            with self.subTest(mnemonic=mnemonic, args=args):
                selected = v.arm_select(mnemonic, *args, ip=0x1000, condition=condition)
                self.assertEqual((selected.ip, selected.bytes, selected.advance), (0x1000, b"", 4))
                self.assertEqual(selected.encode(), word.to_bytes(4, "little"))
        for cc in range(16):
            selected = v.arm_select("b", v.Operand.target(0x1004), ip=0x1000, condition=cc)
            self.assertEqual(selected.encode(), (0x54000020 | cc).to_bytes(4, "little"))

    def test_integer_aliases(self):
        for args, word in [
            ((w(1), v.Operand.signed(-1)), 0x12800001),
            ((w(1), 0xffffffff), 0x12800001),
            ((x(1), 0xffffffff), 0xb2407fe1),
            ((x(1), 0x00ff00ff00ff00ff), 0xb2009fe1),
            ((x(31), 0x1234000000000000), 0xd2e2469f),
            ((sp(), 1), 0xb24003ff),
            ((wsp(), w(0)), 0x1100001f),
            ((x(0), x(31)), 0xaa1f03e0),
        ]:
            with self.subTest(args=args):
                i = v.arm_select("MOV", *args)
                self.assertEqual((i.bytes, i.encode()), (b"", word.to_bytes(4, "little")))
        for dst, value in [(w(0), 1 << 32), (w(0), (1 << 64) - 1),
                           (w(0), v.Operand.signed(-(1 << 31) - 1)), (sp(), 0)]:
            self.rejected(v.Status.RANGE, v.arm_select, "mov", dst, value)
        for dst, source in [(sp(), x(31)), (w(31), wsp()), (x(31), 0x00ff00ff00ff00ff)]:
            self.rejected(v.Status.OPERAND, v.arm_select, "mov", dst, source)
        a = v.ArmAssembler(self.p)
        a.instruction("mov", x(1), sp())
        a.instruction("lsl", x(1), x(2), 63)
        a.instruction("cset", w(2), condition=1)
        checkpoint = a.block()
        self.assertEqual(self.rejected(v.Status.OPERAND, a.instruction, "cset", w(2), condition=14), 3)
        self.assertEqual(self.rejected(v.Status.CONTEXT, a.instruction, "cmp", w(1), w(2), 2, 3), 3)
        self.assertEqual(a.block(), checkpoint)
        self.assertEqual(a.assemble(0x1000).data, bytes.fromhex("e1030091 410041d3 e2079f1a"))

    def test_fixed_width_simd(self):
        f = v.ArmFpView
        d, n, m = (f.V4S.reg(i) for i in (1, 2, 3))
        cases = [
            ("add", (f.D.reg(1), f.D.reg(2), f.D.reg(3)), "4184e35e"),
            ("fadd", (d, n, m), "41d4234e"),
            ("fmov", (f.V2D.reg(1), f.D.constant(1.0)), "01f6036f"),
            ("movi", (f.V2D.reg(1), 0xff0000ff0000ffff), "61e6046f"),
            ("mov", (d, w(2), 2), "411c144e"),
            ("mov", (f.V8H.reg(1), f.V8H.reg(2), 2, 3), "41340a6e"),
            ("shl", (f.V16B.reg(1), f.V16B.reg(2), 7), "41540f4f"),
            ("uzp1", (d, n, m), "4118834e"),
            ("sxtl", (f.V8H.reg(1), f.V8B.reg(2)), "41a4080f"),
            ("orr", (x(1), x(2), x(3)), "410003aa"),
        ]
        a = v.ArmAssembler(self.p)
        for name, args, expected in cases:
            self.assertEqual(v.arm_select(name, *args).encode().hex(), expected)
            a.instruction(name, *args)
        checkpoint = a.block()
        for status, name, args in [
            (v.Status.CONTEXT, "movi", (f.V2S.reg(1), 18, 8)),
            (v.Status.OPERAND, "add", (d, n, w(3))),
            (v.Status.OPERAND, "shl", (x(1), x(2), 1)),
            (v.Status.RANGE, "mov", (d, w(2), 4)),
            (v.Status.UNSUPPORTED, "faddx", (d, n, m)),
        ]:
            self.assertEqual(self.rejected(status, a.instruction, name, *args), len(cases))
        self.assertEqual(a.block(), checkpoint)
        self.assertEqual(a.assemble(0x1000).data.hex(), "".join(item[2] for item in cases))
        fields = (f.V2S.reg(1), v.Operand.imm(18), v.Operand.imm(8))
        for code, expected in [(0x0f000400, "4126000f"), (0x0f00c400, "41c6000f")]:
            self.assertEqual(v.arm_simd_make(self.p, code, *fields).encode().hex(), expected)

    def test_match_exact_catalog(self):
        opts = v.profile_options(v.Target.ARM)
        p = replace(self.p, options=opts["hbc"] | opts["cmpbr"] | opts["cssc"]
                    | opts["flagm2"] | opts["cpa"])
        integer, branches = v.arm_integer_forms(), v.arm_branch64_forms()
        self.assertEqual((len(integer), len(branches)), (159, 51))
        for code, form in (*integer.items(), *branches.items()):
            with self.subTest(code=hex(code)):
                condition = 0 if (form.conditional if code in integer else form.uses_condition) else None
                word = code
                # With W registers, (0,0) can name either UXTB #0 or LSL #0.
                # Require the caller to choose, then try SXTW or LSL #8.
                if code & ~0x60200000 == 0x0b000000:
                    decoded = v.decode(p, code.to_bytes(4, "little"))
                    self.rejected(v.Status.CONTEXT, v.arm_select, form.name, *decoded.operands, profile=p)
                    self.assertEqual(form.make(p, *decoded.operands).encode(), decoded.bytes)
                    word |= 6 << 13 if code & (1 << 21) else 8 << 10
                decoded = v.decode(p, word.to_bytes(4, "little"))
                exact = form.make(p, *decoded.operands, condition=condition)
                selected = v.arm_select(form.name, *decoded.operands, condition=condition, profile=p)
                self.assertEqual(selected, exact)
                self.assertEqual(selected.encode(), decoded.bytes)

    def test_invalid_operands_and_profiles(self):
        for status, name, args, cc in [
            (v.Status.RANGE, "add", (x(0), x(1), 4097), None),
            (v.Status.OPERAND, "add", (x(31), x(0), 3), None),
            (v.Status.OPERAND, "add", (x(0), sp(), x(1)), None),
            (v.Status.OPERAND, "ret", (sp(),), None),
            (v.Status.OPERAND, "nop", (), 1),
            (v.Status.OPERAND, "b", (v.Operand.target(0),), 16),
            (v.Status.OPERAND, "b", (0,), None),
            (v.Status.OPERAND, "csel", (x(0), x(1), x(2)), None),
            (v.Status.OPERAND, "add", (x(0),) * 6, None),
            (v.Status.ALIGNMENT, "b", (v.Operand.target(2),), None),
            (v.Status.PROFILE, "bc", (v.Operand.target(0),), 0),
            (v.Status.UNSUPPORTED, "missing", (), None),
        ]:
            self.rejected(status, v.arm_select, name, *args, condition=cc, profile=self.p)
        self.rejected(v.Status.ALIGNMENT, v.arm_select, "ret", ip=1)
        self.rejected(v.Status.PROFILE, v.ArmAssembler, v.Profile.default(v.Target.X86))
        with self.assertRaises(OverflowError):
            v.arm_select("add", x(0), x(1), -1)
        with self.assertRaises(OverflowError):
            v.arm_select("nop", condition=256)

    def test_transfer_addresses(self):
        for name, args, data in [
            ("ldr", (x(0), v.Memory(base=33, width=64, displacement=7)), "207040f8"),
            ("stp", (v.Operand.reg(320), v.Operand.reg(321),
                     v.Memory(base=64, width=128, displacement=-32)), "e0073fad"),
            ("prfm", (0, v.Memory(base=33, scale=8)), "2058a0f8"),
            ("ldr", (v.Operand.reg(320), v.Memory(base=33, width=128, scale=16)), "2058e03c"),
            ("ldr", (x(0), v.Operand.mem(v.Memory(base=33, width=64, displacement=-8))), "20805ff8"),
            ("ldr", (x(0), v.Operand.target(0x100c)), "60000058"),
        ]:
            with self.subTest(name=name, args=args):
                i = v.arm_select(name, *args, ip=0x1000)
                self.assertEqual(i.encode(), bytes.fromhex(data))
                self.assertEqual(v.arm_select(i.mnemonic, *i.operands, ip=i.ip).encode(), i.encode())
        self.rejected(v.Status.OPERAND, v.arm_select, "ldr", x(0), v.Memory(base=33, width=32))
        self.rejected(v.Status.RANGE, v.arm_select, "ldr", x(0), v.Memory(base=33, width=64, displacement=-257))

    def test_literal_label(self):
        a = v.ArmAssembler(self.p)
        label = a.label()
        a.instruction("ldr", x(0), v.Memory(base=33, width=64, displacement=-8))
        a.branch("ldr", label, x(0))
        a.instruction("ret")
        a.bind(label)
        a.data(bytes(8))
        image = a.assemble(0x1000)
        self.assertEqual(image.data, bytes.fromhex("20805ff8 40000058 c0035fd6") + bytes(8))
        self.assertEqual(image.address(label), 0x100c)
        self.assertEqual([f.label for f in image.fixups], [label])

    def test_statement_errors_and_layout(self):
        a = v.ArmAssembler(self.p)
        end = a.label("done")
        a.instruction("add", x(0), x(1), 4096)
        checkpoint = a.block()
        for status, method, args in [
            (v.Status.RANGE, a.instruction, ("add", x(0), x(1), 4097)),
            (v.Status.OPERAND, a.branch, ("br", end)),
            (v.Status.OPERAND, a.branch, ("cbz", end)),
            (v.Status.PROFILE, a.emit, (v.x86_select("nop"),)),
            (v.Status.OPERAND, a.reference, (v.arm_select("nop", profile=self.p), 0, end)),
        ]:
            self.assertEqual(self.rejected(status, method, *args), 1)
        with self.assertRaises(TypeError):
            a.branch("b", "done")
        with self.assertRaises(TypeError):
            a.bind("done")
        self.assertEqual(a.block(), checkpoint)

        a.branch("b", end, condition=1)
        a.branch("cbz", end, w(2))
        a.branch("tbnz", end, x(3), 40)
        a.instruction("nop")
        first = a.block(0x1000)
        self.assertEqual(tuple(r.operand for r in first.items[1:4]), (0, 1, 2))
        self.assertEqual(self.rejected(v.Status.UNBOUND, a.assemble, 0x1000), 1)
        self.assertEqual(a.block(0x1000), first)
        a.bind(end)
        a.instruction("ret")
        image = a.assemble(0x1000)
        self.assertEqual(image.data, bytes.fromhex("20044091 81000054 62000034 430040b7 1f2003d5 c0035fd6"))
        self.assertEqual(image.address(end), 0x1014)
        self.assertEqual([f.label for f in image.fixups], [end] * 3)
        tail = v.ArmAssembler(self.p)
        tail.bind(end)
        tail.emit(v.arm_select("ret", profile=self.p))
        linked = v.assemble([first, tail.block(0x1014)])
        self.assertEqual(linked.data, image.data)

    def test_imported_targets_and_explicit_veneer(self):
        a = v.ArmAssembler(self.p)
        far = a.label()
        a.branch("b", far)
        imports = {far: 1 << 32}
        self.assertEqual(self.rejected(v.Status.RANGE, a.assemble, 0x1000, symbols=imports), 0)
        image = a.assemble(0x1000, symbols=imports, branches=v.BranchPolicy.A64_VENEER_IP0)
        self.assertEqual(image.parts[0].expansion, v.Expansion.A64_PAGE_IP0)
        self.assertEqual(image.fixups[0].target, imports[far])
        self.assertIs(image.fixups[0].label, far)


class Arm32Assembler(unittest.TestCase):
    def rejected(self, status, call, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.status, status)
        return caught.exception.statement

    def test_a32_block_assembly(self):
        p = v.Profile.named(v.Target.ARM, "a32")
        a = v.ArmAssembler(p)
        top = a.label("top")
        done = a.label("done")
        msg = a.label("msg")
        a.bind(top)
        a.branch32(v.ArmBranch32.B, done, condition=1)
        a.adr32(0, msg)
        a.branch32(v.ArmBranch32.BL, done)
        a.branch32(v.ArmBranch32.B, top)
        a.bind(done)
        a.bind(msg)
        a.data(b"\x01\x02\x03\x04")
        checkpoint = a.block()
        self.assertEqual(self.rejected(v.Status.PROFILE, a.adr32, 0, msg, wide=True), 8)
        self.assertEqual(self.rejected(v.Status.OPERAND, a.branch32, v.ArmBranch32.BX, done), 8)
        self.assertEqual(a.block(), checkpoint)

        image = a.assemble(0x1000)
        self.assertEqual(len(image.data), 20)
        decoded = list(v.Decoder(p, image.data[:16], ip=0x1000))
        self.assertEqual(decoded[0].operands[0].value, 0x1010)
        self.assertEqual(decoded[1].operands[1].value, 0x1010)
        self.assertEqual(decoded[2].operands[0].value, 0x1010)
        self.assertEqual(decoded[3].operands[0].value, 0x1000)

    def test_thumb_and_m_profile_relaxation(self):
        pad = bytes(2300)
        for name in ("t32", "t32-m"):
            with self.subTest(profile=name):
                p = v.Profile.named(v.Target.ARM, name)
                a = v.ArmAssembler(p)
                near = a.label("near")
                lit = a.label("lit")
                far = a.label("far")
                a.thumb16(0xBF00)  # nop
                a.thumb16(0x2000, w(0), v.Operand.imm(5))  # movs r0, #5
                a.thumb16_branch(0xB100, near, w(0))  # cbz
                a.thumb16_branch(0xB900, near, w(1))  # cbnz
                a.thumb16_branch(0x4800, lit, w(2))  # ldr literal
                bcond = v.arm_thumb16_make(p, 0xD000, v.Operand.target(4), condition=1)
                a.reference(bcond, 0, far)  # relaxes 2 -> 4
                a.thumb16_branch(0xE000, far)  # b: relaxes 2 -> 4
                a.adr32(3, far)  # narrow adr: relaxes 2 -> 4
                a.adr32(4, far, wide=True)  # direct adr.w
                a.branch32(v.ArmBranch32.BL_T, far)
                a.bind(near)
                a.align(4, 0)
                a.bind(lit)
                a.data(b"\x11\x22\x33\x44")
                a.data(pad)
                a.bind(far)
                a.thumb16(0xBF00)

                image = a.assemble(0x2000)
                near_ip = image.address(near)
                lit_ip = image.address(lit)
                far_ip = image.address(far)
                for idx in (5, 6, 7):
                    self.assertEqual(image.mappings[idx].length, 4)
                    self.assertTrue(image.mappings[idx].widened)
                decoded = list(v.Decoder(p, image.data[:image.mappings[10].offset], ip=0x2000))
                self.assertEqual(decoded[2].operands[1].value, near_ip)
                self.assertEqual(decoded[3].operands[1].value, near_ip)
                self.assertEqual(decoded[4].operands[1].value.target, lit_ip)
                self.assertEqual(decoded[5].operands[0].value, far_ip)
                self.assertEqual(decoded[6].operands[0].value, far_ip)
                self.assertEqual(decoded[7].operands[1].value, far_ip)
                self.assertEqual(decoded[8].operands[1].value, far_ip)
                self.assertEqual(decoded[9].operands[0].value, far_ip)

    def test_arm32_and_thumb_select_emit_and_literal(self):
        for name in ("a32", "t32", "t32-m"):
            with self.subTest(profile=name):
                p = v.Profile.named(v.Target.ARM, name)
                add = v.arm_select("add", w(0), w(1), 3, profile=p, ip=0x1000)
                self.assertEqual((add.bytes, add.effects.written, add.advance), (b"", 0, 4))
                self.assertEqual(len(add.encode()), 4)
                adds = v.arm_select("adds", w(0), w(1), 3, profile=p, ip=0x1000)
                self.assertNotEqual(adds.effects.written, 0)
                self.assertEqual(len(adds.encode()), 2 if p.mode == 16 else 4)
                beq = v.arm_select("b.eq", v.Operand.target(0x1010), profile=p, ip=0x1000)
                self.assertEqual(len(beq.encode()), 2 if p.mode == 16 else 4)
                self.rejected(
                    v.Status.OPERAND,
                    v.arm_select,
                    "b.eq",
                    v.Operand.target(0x1010),
                    profile=p,
                    condition=0,
                    ip=0x1000,
                )
                a = v.ArmAssembler(p)
                lit = a.label("lit")
                a.instruction("add", w(0), w(1), 3)
                a.instruction("adds", w(2), w(3), 3)
                a.branch("ldr", lit, w(4))
                a.align(4, 0)
                a.bind(lit)
                a.data(b"\x78\x56\x34\x12")
                image = a.assemble(0x1000)
                decoded = list(v.Decoder(p, image.data[:image.mappings[3].offset], ip=0x1000))
                self.assertEqual(decoded[0].effects.written, 0)
                self.assertNotEqual(decoded[1].effects.written, 0)
                self.assertEqual(decoded[2].operands[1].value.target, image.address(lit))


if __name__ == "__main__":
    unittest.main()
