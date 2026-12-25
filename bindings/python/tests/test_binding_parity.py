"""Rust capabilities added for binding parity: branch widths, packing,
A64 catalog lookups, conditions, modifier names and mapping offsets."""
import struct
import unittest

import varcha as v


class X86ParityTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.X86)

    def test_branch_widths(self):
        near = v.decode(self.p, bytes.fromhex("e900000000"), 0x1000)
        short = near.x86_shorten()
        self.assertEqual(short.bytes, near.bytes)
        self.assertEqual(short.encode(0x1000), bytes.fromhex("eb03"))
        self.assertEqual(short.x86_promote().code, near.code)
        self.assertIsNone(near.x86_promote())
        self.assertIsNone(v.decode(self.p, b"\x90").x86_shorten())
        load = v.decode(self.p, bytes.fromhex("488b0510000000"), 0x1000)
        eip = load.x86_set_relative_ip_width(32)
        self.assertTrue(v.X86Decoded(eip.modifiers) & v.X86Decoded.ADDRESS_OVERRIDE)
        self.assertEqual(eip.encode(0x1000)[0], 0x67)
        self.assertIsNone(load.x86_set_relative_ip_width(64))
        # The block layout keeps the decoded source span of an edited branch.
        layout = v.assemble([v.Block(0x1000, [short])])
        self.assertEqual(layout.data, bytes.fromhex("eb03"))
        self.assertEqual((layout.mappings[0].source_ip, layout.mappings[0].source_len), (0x1000, 5))

    def test_pack_and_modifier_names(self):
        i = v.decode(self.p, bytes.fromhex("f0480fb10b"))
        packed = i.x86_pack()
        self.assertEqual((packed.code, packed.len, packed.operands), (i.code, 5, i.operands))
        self.assertEqual(packed.mnemonic, i.mnemonic)
        self.assertTrue(v.X86Decoded(i.modifiers) & v.X86Decoded.LOCK)
        evex = v.decode(self.p, bytes.fromhex("62f17c4958c1"))
        self.assertTrue(v.X86Decoded(evex.modifiers) & v.X86Decoded.EVEX)
        self.assertEqual((evex.modifiers & v.X86Decoded.MASK) >> 16, 1)
        with self.assertRaises(v.VarchaError) as caught:
            v.decode(v.Profile.default(v.Target.ARM), bytes.fromhex("1f2003d5")).x86_pack()
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)


class ArmParityTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.ARM)

    def decode(self, word):
        return v.decode(self.p, struct.pack("<I", word))

    def test_catalog_lookups(self):
        forms = v.arm_crypto_forms()
        self.assertEqual(forms[0x4E284800], v.ArmCryptoForm("aese", 0x4E284800, 1 << 7))
        self.assertEqual(len(forms), len(set(f.name for f in forms.values())))
        aese = self.decode(0x4E284820)  # aese v0.16b, v1.16b
        self.assertEqual(aese.arm_crypto_form(), forms[0x4E284800])
        self.assertIsNone(v.arm_crypto_from_code(0x4E284820))
        crypto = v.Profile.named(v.Target.ARM, "a64-crypto")
        self.assertEqual(forms[0x4E284800].make(crypto, *aese.operands).encode(), aese.bytes)
        csel = self.decode(0x1A800020)  # csel w0, w1, w0, eq
        self.assertEqual(csel.arm_integer_form().name, "csel")
        self.assertEqual(csel.arm_condition(), 0)
        bne = self.decode(0x54000041)
        self.assertEqual((bne.arm_branch64_form().name, bne.arm_condition()), ("b", 1))
        example = bne.arm_branch64_form().example()
        self.assertEqual(example.code, bne.code)
        self.assertIsNone(self.decode(0xD503201F).arm_condition())
        self.assertIsNone(self.decode(0xD503201F).arm_integer_form())
        self.assertIsNone(v.decode(v.Profile.default(v.Target.X86), b"\x90").arm_condition())

    def test_hints_and_amx(self):
        self.assertEqual(v.arm_hint(17), v.ArmHint(17, "psb", "csync"))
        self.assertEqual(v.arm_hint(9), v.ArmHint(9, None, None))
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_hint(128)
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        self.assertEqual(self.decode(0xD503223F).arm_hint(), v.ArmHint(17, "psb", "csync"))
        self.assertEqual(self.decode(0xD503201F).arm_hint().name, "nop")
        self.assertIsNone(self.decode(0x52800000).arm_hint())
        apple = v.Profile.named(v.Target.ARM, "apple-m1-max")
        ldx = v.arm_amx_make(apple, v.ArmAmxOp.LDX, 3)
        self.assertEqual(ldx.encode(), bytes.fromhex("03102000"))
        self.assertEqual(v.decode(apple, ldx.encode()).arm_amx_operation(), v.ArmAmxOp.LDX)
        clr = v.arm_amx_make(apple, v.ArmAmxOp.CLR)
        self.assertEqual(clr.arm_amx_operation(), v.ArmAmxOp.CLR)
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_amx_make(self.p, v.ArmAmxOp.LDX, 3)
        self.assertEqual(caught.exception.status, v.Status.PROFILE)
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_amx_make(apple, v.ArmAmxOp.SET, 3)
        self.assertEqual(caught.exception.status, v.Status.OPERAND)
        self.assertIsNone(self.decode(0xD503201F).arm_amx_operation())

    def test_modifier_names(self):
        pre = self.decode(0xF8410C20)  # ldr x0, [x1, #16]!
        self.assertEqual(v.ArmDecoded(pre.modifiers) & (v.ArmDecoded.WRITEBACK | v.ArmDecoded.POST_INDEX),
                         v.ArmDecoded.WRITEBACK)
        post = self.decode(0xF8410420)
        self.assertTrue(v.ArmDecoded(post.modifiers) & v.ArmDecoded.POST_INDEX)
        bl = self.decode(0x94000000)
        self.assertTrue(v.ArmDecoded(bl.modifiers) & v.ArmDecoded.LINK)


class MapOffsetTests(unittest.TestCase):
    def test_relocated_boundaries(self):
        p = v.Profile.default(v.Target.X86)
        source = bytes.fromhex("90eb00c3")  # nop; jmp +0; ret
        layout = v.assemble([v.Block(0x2000, list(v.Decoder(p, source, 0x1000)))])
        self.assertEqual(layout.map_offset(0, 0x1000, 0x2000, 1), 1)
        self.assertEqual(layout.map_offset(0, 0x1000, 0x2000, 4), 4)
        self.assertEqual(layout.map_stream_offset(0, p, source, 0x1000, 0x2000, 3), 3)
        with self.assertRaises(v.VarchaError) as caught:
            layout.map_offset(0, 0x1000, 0x2000, 2)
        self.assertEqual(caught.exception.status, v.Status.CONTEXT)
        # A 16-bit stream that wraps at 64 KiB.
        p16 = v.Profile.named(v.Target.X86, "x86-16")
        wrap = bytes.fromhex("9090")
        moved = v.assemble([v.Block(0x100, list(v.Decoder(p16, wrap, 0xFFFF)))])
        self.assertEqual(moved.map_stream_offset(0, p16, wrap, 0xFFFF, 0x100, 1), 1)
        self.assertEqual(moved.map_stream_offset(0, p16, wrap, 0xFFFF, 0x100, 2), 2)


class TenTargetPackedParityTests(unittest.TestCase):
    def test_pack_decode_records_and_str_across_all_ten_targets(self):
        cases = [
            (v.Target.X86, "x86", v.X86Inst, v.Profile.default(v.Target.X86), bytes.fromhex("90"), True),
            (v.Target.ARM, "arm", v.ArmInst, v.Profile.default(v.Target.ARM), bytes.fromhex("1f2003d5"), False),
            (v.Target.MIPS, "mips", v.MipsInst, v.Profile.default(v.Target.MIPS), bytes.fromhex("00000000"), True),
            (v.Target.POWER, "power", v.PowerInst, v.Profile.default(v.Target.POWER), v.power_select(v.Profile.default(v.Target.POWER), "nop").encode(0x1000), True),
            (v.Target.EVM, "evm", v.EvmInst, v.Profile.default(v.Target.EVM), bytes.fromhex("00"), True),
            (v.Target.LUA, "lua", v.LuaInst, v.Profile.default(v.Target.LUA), bytes.fromhex("00000000"), True),
            (v.Target.CPYTHON, "cpython", v.CPythonInst, v.Profile.named(v.Target.CPYTHON, "cpython312"), bytes([0x97, 0x00]), True),
            (v.Target.WASM, "wasm", v.WasmInst, v.Profile.default(v.Target.WASM), bytes.fromhex("01"), True),
            (v.Target.CIL, "cil", v.CilInst, v.Profile.default(v.Target.CIL), bytes.fromhex("00"), True),
            (v.Target.RISCV, "riscv", v.RiscvInst, v.Profile.default(v.Target.RISCV), bytes.fromhex("13000000"), True),
        ]
        for target, tag, cls, profile, raw, has_plain_str in cases:
            with self.subTest(target=target.name):
                recs = v.Decoder(profile, raw, 0x1000).decode_records()
                self.assertEqual(len(recs), 1)
                self.assertIsInstance(recs[0], cls)
                inst = v.decode(profile, raw, 0x1000)
                self.assertEqual(cls.pack(inst), recs[0])
                self.assertEqual(getattr(inst, f"{tag}_pack")(), recs[0])
                self.assertEqual(inst.pack(), recs[0])
                if has_plain_str:
                    self.assertEqual(str(recs[0]), recs[0].format())
                    self.assertEqual(str(recs[0]), str(inst))


if __name__ == "__main__":
    unittest.main()
