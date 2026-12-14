"""Named x87 and scalar assembly through the installed C ABI."""
from dataclasses import replace
import unittest

import varcha as v


class ExtraSelections(unittest.TestCase):
    def test_group_encoding_choices(self):
        names = v.x86_mnemonics()
        p = v.Profile.default(v.Target.X86)
        flags = v.X86Modifiers
        al = v.x86_gpr(0, 8)
        eax = v.x86_gpr(0, 32)
        cl = v.x86_gpr(1, 8)
        r16b = v.x86_gpr(16, 8)
        for group, op in enumerate(("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")):
            name = op + "_82"
            self.assertIn(name, names)
            for mode in (16, 32):
                i = v.x86_select(name, al, 0x5a, profile=replace(p, mode=mode))
                self.assertEqual(i.encode(), bytes((0x82, 0xc0 | group << 3, 0x5a)))
                self.assertEqual(i.mnemonic, op)
            with self.assertRaises(v.VarchaError) as err:
                v.x86_select(name, al, 0x5a)
            self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertIn("sal_r6", names)
        self.assertIn("test_r1", names)
        self.assertEqual(v.x86_select("test_r1", al, 1).encode().hex(), "f6c801")
        self.assertEqual(v.x86_select("sal", eax, 1).encode().hex(), "d1e0")
        self.assertEqual(v.x86_select("sal_r6", eax, 1).encode().hex(), "d1f0")
        self.assertEqual(v.x86_select("sal_r6", r16b, cl).encode().hex(), "d510d2f0")
        self.assertEqual(v.x86_select("sal_r6", r16b, cl, flags=flags.EVEX).encode().hex(), "62fc7c08d2f0")
        asm = v.X86Assembler()
        asm.instruction("shl", eax, 1, flags=flags.EVEX | flags.FULL_IMMEDIATE)
        self.assertEqual(asm.assemble().data.hex(), "62f47c08c1e001")
        # EVEX promotes any operation with an APX form, keeping its width and direction.
        promoted = v.x86_select("add", eax, v.x86_gpr(3, 32), flags=flags.EVEX)
        self.assertEqual(promoted.encode().hex(), "62f47c0801d8")
        self.assertEqual(v.x86_select_query(promoted), ("add", flags.EVEX))
        for op, args, options in (("test_r1", (v.x86_gpr(0, 8), 1), flags.EVEX),
                                  ("rcl", (eax, 1), flags.EVEX | flags.NF),
                                  ("sal_r6", (eax, cl), flags.FULL_IMMEDIATE)):
            with self.assertRaises(v.VarchaError):
                v.x86_select(op, *args, flags=options)

    def test_opcode_qualified_selectors(self):
        names = v.x86_mnemonics()
        p = v.Profile.default(v.Target.X86)
        hi = v.profile_extensions_hi(v.Target.X86)
        forced = replace(p, extensions_hi=p.extensions_hi | hi["force-reserved-nop"])
        flags = v.X86Modifiers
        eax, ebx = v.x86_gpr(0, 32), v.x86_gpr(3, 32)
        for byte in (0x0d, *range(0x18, 0x20)):
            name = f"reservednop_0f{byte:02x}"
            self.assertIn(name, names)
            built = v.x86_select(name, eax, ebx, profile=forced, flags=flags.REPNE)
            self.assertEqual(built.encode(), bytes((0xf2, 0x0f, byte, 0xd8)))
            self.assertEqual(built.mnemonic, "reservednop")
        native = v.x86_select("RESERVEDNOP_0F1F", eax, ebx, flags=flags.ADDRESS_OVERRIDE)
        self.assertEqual(native.encode().hex(), "670f1fd8")
        op = v.x86_select("reservednop_0f1c", v.Memory(base=v.x86_gpr(0).value, width=32),
                          eax, flags=flags.FS | flags.REPNE)
        self.assertEqual(op.encode().hex(), "64f20f1c00")
        legacy = replace(p, mode=32, extensions_hi=hi["cyrix-fpu"])
        for code in ("d9d7", "d9e2", "d9e7", "ded8", "deda", "dedc", "dedd", "dede"):
            name = f"undoc_{code}"
            self.assertIn(name, names)
            built = v.x86_select(name, profile=legacy)
            self.assertEqual(built.encode().hex(), code)
            self.assertEqual(built.mnemonic, "undoc")
        for name in ("reservednop", "undoc"):
            self.assertNotIn(name, names)
            with self.assertRaises(v.VarchaError) as err:
                v.x86_select(name)
            self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        with self.assertRaises(v.VarchaError):
            v.x86_select("reservednop_0f1f", eax, eax)
        with self.assertRaises(v.VarchaError):
            v.x86_select("undoc_d9d7")

    def test_stack_relative_names_and_emission(self):
        names = v.x86_mnemonics()
        self.assertEqual(len(names), 791)
        self.assertEqual(len(set(names)), len(names))
        for name in ("fld", "fnstsw", "frstpm", "faddp", "lfence", "hreset", "cpuid"):
            self.assertIn(name, names)
        self.assertEqual([v.x86_st(k).value for k in range(8)], list(range(237, 245)))
        with self.assertRaises(v.VarchaError) as err:
            v.x86_st(8)
        self.assertEqual(err.exception.status, v.Status.OPERAND)
        ins = v.x86_select("FSUBP", v.x86_st(3))
        self.assertEqual(ins.operands, (v.x86_st(3), v.x86_st(0)))
        self.assertEqual(ins.x87_stack(), v.X87StackEffect.POP)
        self.assertEqual(ins.encode(), bytes.fromhex("de eb"))
        self.assertEqual(ins.with_operand(0, v.x86_st(4)).encode(), bytes.fromhex("de ec"))
        a = v.X86Assembler()
        a.instruction("fwait")
        a.instruction("fninit")
        a.instruction("fld", v.Memory(base=v.x86_gpr(0).value, width=80), flags=v.X86Modifiers.FS)
        a.instruction("faddp")
        with self.assertRaises(v.VarchaError) as err:
            a.instruction("fadd", v.x86_st(2), v.x86_st(1))
        self.assertEqual(err.exception.statement, 4)
        self.assertEqual(a.assemble().data, bytes.fromhex("9b db e3 64 db 28 de c1"))

    def test_modes_and_restricted_features(self):
        p = v.Profile.named(v.Target.X86, "x86-32")
        self.assertEqual(v.x86_select("aad", profile=p).encode(), bytes.fromhex("d5 0a"))
        self.assertEqual(v.x86_select("int", 3).encode(), bytes.fromhex("cd 03"))
        self.assertEqual(v.x86_select("int3").encode(), bytes.fromhex("cc"))
        hi = v.profile_extensions_hi(v.Target.X86)
        old = replace(p, extensions_hi=p.extensions_hi | hi["old-fpu"])
        self.assertEqual(v.x86_select("fnstdw", profile=old).encode(), bytes.fromhex("df e1"))
        with self.assertRaises(v.VarchaError) as err:
            v.x86_select("fnstdw", profile=p)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
        with self.assertRaises(v.VarchaError) as err:
            v.x86_select("int", 256)
        self.assertEqual(err.exception.status, v.Status.RANGE)

    def test_segments_and_indirect_branches(self):
        flags = v.X86Modifiers
        memory = v.Memory(base=v.x86_gpr(0).value, width=64)
        for option, byte in ((flags.ES, 0x26), (flags.CS, 0x2e), (flags.SS, 0x36),
                             (flags.DS, 0x3e), (flags.FS, 0x64), (flags.GS, 0x65)):
            i = v.x86_select("fld", memory, flags=option)
            self.assertEqual(i.encode(), bytes((byte, 0xdd, 0)))
        for flag, name, arg in ((flags.FS | flags.GS, "fld", memory), (flags.DS, "call", memory),
                                (flags.CS, "je", v.Operand.target(0))):
            with self.assertRaises(v.VarchaError) as err:
                v.x86_select(name, arg, flags=flag)
            self.assertEqual(err.exception.status, v.Status.OPERAND)
        option = flags.default_flags(0x8c1) | flags.FS
        cc = v.x86_select("ccmpe", v.x86_gpr(0), memory, flags=option)
        self.assertEqual(cc.encode(), bytes.fromhex("64 62 f4 fc 04 3b 00"))
