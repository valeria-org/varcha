"""Standard MIPS32/64 typed assembly, PCREL, register banks and edits."""
from dataclasses import replace
import unittest

from varcha import (
    Cursor, Decoder, Label, Memory, MipsAssembler, MipsBank, MipsInst, MipsPcRelative as Pc,
    Operand, Profile, Status, Target, VarchaError, decode, mips_decode_state, mips_select,
    mips_standard_make, profile_options,
)


class StandardMipsTests(unittest.TestCase):
    def test_pcrel(self):
        for cpu in ("mips32r6", "mips64r6"):
            p = Profile.named(Target.MIPS, cpu)
            for form, addr in (
                (Pc.ADDIUPC, 0x2008), (Pc.AUIPC, 0x12004), (Pc.ALUIPC, 0x10000),
                (Pc.LWPC, 0x2008), (Pc.LWUPC, 0x2008), (Pc.LDPC, 0x2008),
            ):
                if p.mode == 32 and form in (Pc.LDPC, Pc.LWUPC):
                    with self.assertRaises(VarchaError):
                        form.build(7, addr, profile=p, ip=0x2004)
                    continue
                i = form.build(7, addr, profile=p, ip=0x2004)
                self.assertEqual((i.len, i.advance, i.code), (0, 4, form))
                self.assertEqual(i.format(), f"{form.name.lower()} $7, {addr:#x}")
                seen = decode(p, i.encode(), i.ip)
                self.assertEqual(i.operands, seen.operands)
                self.assertEqual(i.effects, seen.effects)
                self.assertEqual(i.render().text, seen.render().text)
                made = mips_standard_make(form, *seen.operands, profile=p, ip=i.ip)
                self.assertEqual(made.encode(), seen.replay())
                with self.assertRaises(VarchaError):
                    made.replay()
                with self.assertRaises(VarchaError):
                    form.build(7, addr + 1, profile=p, ip=i.ip)
        i = Pc.LDPC.build(7, 0xf88, profile=p, ip=0x1004)
        self.assertEqual(i.encode(0x1008), bytes.fromhex("f0 ff fb ec"))
        wrong = Operand.mem(Memory(target=0xf88, width=32))
        with self.assertRaises(VarchaError):
            i.with_operand(1, wrong).encode()

    def test_extended_option_bits(self):
        flags = profile_options(Target.MIPS)
        self.assertEqual((flags["cop2"], flags["llb"]), (1 << 17, 1 << 18))
        p = Profile.named(Target.MIPS, "mips32r5-ufr")
        data = bytes.fromhex("58 00 00 42")
        self.assertFalse(decode(p, data).available)
        p = replace(p, options=p.options | flags["llb"] | flags["cop2"])
        i = decode(p, data)
        self.assertTrue(i.available)
        self.assertEqual(i.profile.options, p.options)
        self.assertEqual(i.encode(), data)
        self.assertEqual(i.format(), "eretnc")
        self.assertTrue(decode(p, bytes.fromhex("ff 23 e7 48")).available)

    def test_system_and_cop2(self):
        for bank in MipsBank:
            count = 8 if bank == MipsBank.CP2_CONDITION else 32
            for index in range(count):
                self.assertEqual(MipsBank.register(bank.id(index)), (bank, index))
            with self.assertRaises(VarchaError):
                bank.id(count)
        p = Profile.named(Target.MIPS, "mips32r2")
        data = bytes.fromhex("ff 23 e7 48")
        i = decode(p, data)
        self.assertFalse(i.available)
        self.assertEqual(i.replay(), data)
        with self.assertRaises(VarchaError) as err:
            i.encode()
        self.assertEqual(err.exception.status, Status.PROFILE)
        p = replace(p, options=p.options | profile_options(Target.MIPS)["cop2"])
        j = mips_standard_make(i.code, *i.operands, profile=p)
        self.assertEqual(j.format(), "mthc2 $7, $4, 1023")
        self.assertEqual((j.effects.reads, j.effects.writes), (3, 2))
        self.assertEqual(j.encode(), data)
        self.assertEqual(j.with_operand(2, Operand.imm(3)).encode(), bytes.fromhex("03 20 e7 48"))
        with self.assertRaises(VarchaError):
            j.with_operand(1, Operand.reg(MipsBank.CP0.id(4))).encode()
        with self.assertRaises(VarchaError):
            mips_standard_make(i.code, *i.operands, Operand.imm(1), profile=p)
        with self.assertRaises(VarchaError):
            j.edit(modifiers=1).render()

    def test_mips_standard_family_reconstruction(self):
        p = Profile.named(Target.MIPS, "mips32r6")
        i = decode(p, bytes.fromhex("85 38 86 00"))
        self.assertEqual(i.format(), "lsa $7, $4, $6, 3")
        args = (*i.operands[:3], Operand.imm(1))
        j = mips_standard_make(i.code, *args, profile=p)
        self.assertEqual(j.encode(), bytes.fromhex("05 38 86 00"))
        for bad in (Operand.signed(3), Operand.imm(0), Operand.imm(5)):
            with self.assertRaises(VarchaError):
                j.with_operand(3, bad).encode()
        with self.assertRaises(VarchaError):
            mips_standard_make(i.code, *args, profile=Profile.named(Target.MIPS, "mips16"))

    def test_mips_inst_select_state_and_assembler(self):
        p = Profile.named(Target.MIPS, "mips32r2")
        stream = bytes.fromhex("00 00 00 08 01 00 42 24")
        cur = Cursor(0x1000)
        m0, cur = mips_decode_state(p, stream, cur)
        self.assertEqual(m0.next_ip, 0x1004)
        self.assertNotEqual(cur.a, 0)
        m1, cur = mips_decode_state(p, stream[4:], cur)
        self.assertNotEqual(m1.state[0], 0)
        self.assertEqual(m1.profile, p)
        self.assertEqual(m1.next_ip, 0x1008)
        self.assertEqual(m1.operand_count, 3)
        self.assertEqual(MipsInst.from_bits(m1.to_bits()), m1)
        self.assertTrue(m1.mnemonic)
        self.assertTrue(m1.format())
        self.assertEqual(m1.encode(), stream[4:])
        self.assertEqual(m1.expand(p, stream[4:]).origin.a, m1.state[0])
        self.assertEqual(m1.effects.writes, m1.expand(p, stream[4:]).effects.writes)
        batch = Decoder(p, stream, 0x1000).decode_mips()
        self.assertEqual(len(batch), 2)
        sel = mips_select(p, "addiu", Operand.reg(2), Operand.reg(3), Operand.signed(1), ip=0x1000)
        self.assertEqual(MipsInst.pack(sel).encode(), sel.encode())
        asm = MipsAssembler(p)
        done = Label(1)
        asm.instruction("addiu", Operand.reg(2), Operand.reg(3), Operand.signed(1))
        asm.bind(done)
        out = asm.assemble(0x1000)
        self.assertEqual(len(out.data), 4)
