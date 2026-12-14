from dataclasses import replace
import unittest

from varcha import (BranchPolicy, FieldKind, Memory, Operand, Profile, Status, Target, VarchaError,
                    Syntax, X86Assembler, X86Modifiers, decode, profile_extensions_hi, x86_gpr, x86_high8, x86_mnemonics, x86_select)


class ScalarSelector(unittest.TestCase):
    def test_primary_nop_and_exchange_prefixes(self):
        for mode in (16, 32, 64):
            p = Profile.named(Target.X86, f"x86-{mode}")
            old = replace(p, extensions_hi=p.extensions_hi | profile_extensions_hi(Target.X86)["no-pause"])
            self.assertEqual(x86_select("nop", profile=p, flags=X86Modifiers.REPNE).encode(), b"\xf2\x90")
            self.assertEqual(x86_select("nop", profile=old, flags=X86Modifiers.REP).encode(), b"\xf3\x90")
            with self.assertRaises(VarchaError) as alias:
                x86_select("nop", profile=p, flags=X86Modifiers.REP)
            self.assertEqual(alias.exception.status, Status.OPERAND)
        p = Profile.named(Target.X86, "x86-64")
        old = replace(p, extensions_hi=p.extensions_hi | profile_extensions_hi(Target.X86)["no-pause"])
        r8d, eax = x86_gpr(8, 32), x86_gpr(0, 32)
        raw = bytes.fromhex("f34790")
        self.assertEqual(decode(p, raw).mnemonic, "pause")
        i = decode(old, raw)
        self.assertEqual((i.mnemonic, i.operands, i.replay()), ("xchg", (r8d, eax), raw))
        chosen = x86_select("xchg", eax, r8d, profile=old, flags=X86Modifiers.REP)
        self.assertEqual((chosen.code, chosen.modifiers), (i.code, i.modifiers))
        self.assertEqual(chosen.encode(), bytes.fromhex("f34190"))
        self.assertEqual(chosen.encode(), i.exact().encode())
        self.assertEqual(x86_select("xchg", r8d, eax, profile=p).encode(), bytes.fromhex("4190"))
        with self.assertRaises(VarchaError) as alias:
            x86_select("xchg", r8d, eax, profile=p, flags=X86Modifiers.REP)
        self.assertEqual(alias.exception.status, Status.OPERAND)

    def test_rmpquery_and_rdpru_selectors(self):
        plain = bytes.fromhex("0f01fd")
        query = b"\xf3" + plain
        for mode in (16, 32, 64):
            p = Profile.named(Target.X86, f"x86-{mode}")
            self.assertEqual(x86_select("rdpru", profile=p).encode(), plain)
            self.assertEqual(decode(p, plain).mnemonic, "rdpru")
            for raw in ((query, b"\xf3\x4f" + plain) if mode == 64 else (query,)):
                i = decode(p, raw)
                self.assertEqual((i.mnemonic, i.available, i.replay()), ("rmpquery", mode == 64, raw))
                if mode == 64:
                    self.assertEqual(x86_select("rmpquery", profile=p).encode(), query)
                    self.assertEqual(i.exact().encode(), query)
                else:
                    for call in (i.encode, i.exact, lambda: x86_select("rmpquery", profile=p)):
                        with self.assertRaises(VarchaError) as error:
                            call()
                        self.assertEqual(error.exception.status, Status.PROFILE)

    def test_apx_absolute_label_and_zero_upper(self):
        a = X86Assembler()
        done = a.label()
        a.jmpabs(done)
        a.instruction("setge", x86_gpr(0, 8), flags=X86Modifiers.ZU)
        a.instruction("cfcmove", x86_gpr(19), x86_gpr(18))
        a.bind(done)
        a.ret()
        output = a.assemble(0x1122334455667788 - 23)
        self.assertEqual(output.data, bytes.fromhex(
            "d5 00 a1 88 77 66 55 44 33 22 11 62 f4 7f 18 4d c0 62 ec fc 0c 44 d3 c3"))
        f, = output.fixups
        self.assertEqual((f.kind, f.offset, f.length, f.base, f.address_bits, f.target),
                         (FieldKind.ABSOLUTE, 3, 8, 0, 0, 0x1122334455667788))
        self.assertIs(f.label, done)

    def test_high_bytes(self):
        for index in range(4):
            high = x86_high8(index)
            low = x86_gpr(index + 4, 8)
            self.assertNotEqual(high, low)
            raw = bytes([0xB4 + index, 0x5A])
            self.assertEqual(x86_select("mov", high, 0x5A).encode(), raw)
            self.assertEqual(x86_select("mov", low, 0x5A).encode(), b"\x40" + raw)
            with self.assertRaises(VarchaError) as err:
                x86_select("mov", low, high)
            self.assertEqual(err.exception.status, Status.OPERAND)
        with self.assertRaises(VarchaError) as err:
            x86_high8(4)
        self.assertEqual(err.exception.status, Status.OPERAND)

    def test_scoped_emission(self):
        names = x86_mnemonics()
        self.assertEqual(len(names), len(set(names)))
        self.assertIn("ccmpne", names)
        self.assertIn("cmovp", names)
        a = X86Assembler()
        done = a.label()
        rax, rcx, rbx, r18 = (x86_gpr(k) for k in (0, 1, 3, 18))
        a.instruction("ADD", r18, rax, rbx, flags=X86Modifiers.NF)
        with self.assertRaises(VarchaError) as err:
            a.instruction("mov", rcx, 1, flags=X86Modifiers.NF)
        self.assertEqual(err.exception.statement, 1)
        a.jz(done)
        a.mov(rcx, r18)
        a.bind(done)
        a.ret()
        output = a.assemble(0x1000)
        self.assertEqual(output.data, bytes.fromhex("62 f4 ec 14 01 d8 74 04 d5 48 89 d1 c3"))
        self.assertEqual(output.fixups[0].target, 0x100c)
        self.assertIs(output.fixups[0].label, done)
        self.assertTrue(all(m.source_ip is None for m in output.mappings))

    def test_pre_layout_and_replay(self):
        j = x86_select("jz", Operand.target(0x1000))
        self.assertIn("0x1000", str(j))
        self.assertEqual(j.mnemonic, "je")
        with self.assertRaises(VarchaError) as err:
            j.replay()
        self.assertEqual(err.exception.status, Status.CONTEXT)
        a = X86Assembler()
        a.emit(j)
        with self.assertRaises(VarchaError) as err:
            a.assemble(branches=BranchPolicy.EXACT)
        self.assertEqual(err.exception.status, Status.RANGE)
        self.assertTrue(a.assemble().mappings[0].widened)
        self.assertEqual(x86_select("jmp", Operand.target(16), flags=X86Modifiers.NEAR).encode(),
                         bytes.fromhex("e9 0b 00 00 00"))

    def test_control_widths_hints_and_address_overrides(self):
        f = X86Modifiers
        p = Profile.named(Target.X86, "x86-16")
        j = x86_select("je", Operand.target(16), profile=p, flags=f.BRANCH32 | f.HINT_TAKEN)
        self.assertEqual(j.encode(), bytes.fromhex("3e 66 74 0c"))
        j = x86_select("loop", Operand.target(16), profile=p, flags=f.BRANCH32 | f.ADDRESS_OVERRIDE)
        self.assertEqual(j.encode(), bytes.fromhex("66 67 e2 0c"))
        j = x86_select("jmp", x86_gpr(0), flags=f.NOTRACK | f.BRANCH64)
        self.assertEqual(j.encode(), bytes.fromhex("3e ff e0"))
        self.assertEqual(x86_select("xlatb", flags=f.GS).encode(), bytes.fromhex("65 d7"))
        self.assertEqual(x86_select("retf", flags=f.BRANCH64).encode(), bytes.fromhex("48 cb"))
        m = Memory(width=32, displacement=0xa55a1234)
        self.assertEqual(x86_select("add", m, x86_gpr(6, 32)).encode(), bytes.fromhex("67 01 34 25 34 12 5a a5"))
        ptr = Memory(width=48, base=x86_gpr(0, 32).value)
        load = x86_select("lgdt", ptr, profile=p, flags=f.OPERAND_OVERRIDE)
        self.assertEqual(load.encode(), bytes.fromhex("67 66 0f 01 10"))
        for bad in (f.HINT_TAKEN | f.HINT_NOT_TAKEN, f.BRANCH16 | f.BRANCH32, f.NOTRACK):
            with self.assertRaises(VarchaError):
                x86_select("je", Operand.target(16), profile=p, flags=bad)

    def test_scoped_profile(self):
        a = X86Assembler()
        other = decode(Target.ARM, bytes.fromhex("1f2003d5"))
        for call in (lambda: a.emit(other), lambda: a.reference(other, 0, a.label())):
            with self.assertRaises(VarchaError) as err:
                call()
            self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(a.assemble().data, b"")

    def test_immediates_and_options(self):
        rax, rcx = x86_gpr(0), x86_gpr(1)
        self.assertEqual(x86_select("mov", rax, -1).encode(), bytes.fromhex("48 c7 c0 ff ff ff ff"))
        self.assertEqual(len(x86_select("mov", rax, -1, flags=X86Modifiers.FULL_IMMEDIATE).encode()), 10)
        value = x86_select("add", Memory(base=rcx.value, width=64), 1, flags=X86Modifiers.LOCK)
        self.assertEqual(value.encode(), bytes.fromhex("f0 48 83 01 01"))
        self.assertEqual(value.code, decode(Target.X86, value.encode()).code)
        cc = x86_select("ccmpe", rax, rcx, flags=X86Modifiers.default_flags(0x40))
        self.assertEqual(cc.x86_conditional(0).effects.set, 0x40)
        for name in ("ccmpe","cteste"):
            for width in (8,16,32,64):
                dst = x86_gpr(0, width)
                self.assertEqual(x86_select(name, dst, (1 << width)-1).encode(),
                                 x86_select(name, dst, -1).encode())
        for f in (lambda: x86_select("invalid_name"), lambda: x86_select("mov", rax),
                  lambda: x86_select("add", rax, 1 << 31), lambda: x86_gpr(32),
                  lambda: x86_select("nop", profile=Profile.default(Target.ARM)),
                  lambda: X86Modifiers.default_flags(4)):
            with self.assertRaises(VarchaError):
                f()

    def test_unplaced_addresses(self):
        i = x86_select("mov", x86_gpr(0), Memory(width=64, target=0x1234, displacement=17))
        self.assertIn("[rel 0x1234]", i.format())
        self.assertIn("rel(0x1234)", i.format(Syntax.GAS))
        self.assertEqual(i.encode(0), bytes.fromhex("48 8b 05 2d 12 00 00"))
        self.assertIn("[rip + 0x122d]", str(decode(Target.X86, i.encode(0))))
