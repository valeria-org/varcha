"""Named x87 and scalar assembly through the installed C ABI."""
from dataclasses import replace
import unittest

import varcha as v


class ExtraSelections(unittest.TestCase):
    def test_stack_relative_names_and_emission(self):
        names = v.x86_mnemonics()
        self.assertEqual(len(names), 764)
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
