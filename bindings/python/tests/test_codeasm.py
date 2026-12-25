"""Public typed selector aliases, exact-width constructors and empty layout records."""
import ctypes as C
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi as abi


class CodeAsmParity(unittest.TestCase):
    def assert_status(self, status, call, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            call(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_control_and_length(self):
        args = tuple(v.x86_xmm(i) for i in (2, 3, 4))
        for alias, base, imm in [
            ("vcmpeq_osps", "vcmpps", 16), ("vpcomgeud", "vpcomud", 3),
            ("vpclmullqhqdq", "vpclmulqdq", 16), ("cmpeqss", "cmpss", 0),
        ]:
            forms = v.x86_vector_candidates(alias.upper())
            self.assertTrue(forms)
            self.assertEqual(set(forms), set(v.x86_vector_candidates(base)))
            self.assertEqual(v.x86_vector_implicit_immediate(alias), imm)
            self.assertIsNone(v.x86_vector_implicit_immediate(base))
        self.assertEqual(v.x86_vector_candidates("unknown_alias"), ())
        self.assert_status(v.Status.UNSUPPORTED, v.x86_vector_implicit_immediate, "unknown_alias")
        self.assertIsNone(v.x86_vector_implicit_immediate("vpcmpeqb"))
        i = v.x86_select_vector("VCMPEQ_OSPS", *args)
        self.assertEqual(i.mnemonic, "vcmpps")
        self.assertEqual(i.operands, args + (v.Operand.imm(16),))
        self.assertEqual(i.encode().hex(), "c5e0c2d410")
        self.assertEqual(i.with_operand(3, v.Operand.imm(28)).encode().hex(), "c5e0c2d41c")
        self.assert_status(v.Status.OPERAND, v.x86_select_vector, "vcmpeq_osps", *args, 16)
        self.assertEqual(v.x86_select_vector("vcmpps", *args, -5).encode().hex(), "c5e0c2d4fb")
        self.assert_status(v.Status.RANGE, v.x86_select_vector, "vcmpps", *args, -129)
        self.assert_status(v.Status.PROFILE, v.x86_select_vector, "vcmpeq_osps", *args,
                           profile=v.Profile(v.Target.X86, 64))
        mem = v.Memory(base=v.x86_gpr(1).value, scale=1, width=64)
        options = v.VectorOptions(evex=v.EvexOptions(mask=1, broadcast=True))
        self.assert_status(v.Status.CONTEXT, v.x86_select_vector, "vcvtpd2ps", args[0], mem, options=options)
        for suffix, width, body in [("x", 128, "62f1fd195a11"), ("y", 256, "62f1fd395a11")]:
            name = "vcvtpd2ps" + suffix
            self.assertEqual({c.bits for c in v.x86_vector_candidates(name)}, {width})
            i = v.x86_select_vector(name, args[0], mem, options=options)
            self.assertEqual(i.encode().hex(), body)
            self.assertEqual(v.VectorOptions.of(i).bits, width)
            self.assert_status(v.Status.OPERAND, v.x86_select_vector, name, args[0], mem,
                               options=replace(options, bits=384 - width))

    def test_stack_width_selection(self):
        flags = v.X86Modifiers
        p = v.Profile.default(v.Target.X86)
        p16 = replace(p, mode=16)
        p32 = replace(p, mode=32)
        dword = v.x86_select("push", 0x3412A55A, profile=p16, flags=flags.STACK32)
        self.assertEqual(dword.encode().hex(), "66685aa51234")
        full = v.x86_select("push", -1, profile=p32, flags=flags.STACK16 | flags.FULL_IMMEDIATE)
        self.assertEqual(full.encode().hex(), "6668ffff")
        self.assert_status(v.Status.PROFILE, v.x86_select, "push", 1, flags=flags.STACK32)
        self.assert_status(v.Status.OPERAND, v.x86_select, "pop", v.x86_gpr(0), flags=flags.STACK16)
        self.assert_status(v.Status.OPERAND, v.x86_select, "leave", flags=flags.STACK16 | flags.STACK64)
        a = v.X86Assembler()
        a.instruction("push", 0xFFFF, flags=flags.STACK16)
        a.instruction("popf", flags=flags.STACK16)
        a.instruction("leave", flags=flags.STACK64)
        self.assertEqual(a.assemble(0).data.hex(), "666aff669dc9")

    def test_scalar_operands(self):
        p = v.Profile.default(v.Target.X86)
        p16 = replace(p, mode=16)
        p32 = replace(p, mode=32)
        self.assertEqual(v.x86_push_flags(16).encode(), b"\x66\x9c")
        self.assertEqual(v.x86_pop_flags(64).encode(), b"\x9d")
        self.assertEqual(v.x86_push_flags(32, profile=p16).encode(), b"\x66\x9c")
        self.assertEqual(v.x86_pop_flags(16, profile=p32).encode(), b"\x66\x9d")
        self.assertEqual(v.x86_retf(64).encode(), b"\x48\xcb")
        self.assertEqual(v.x86_retf(64, 0).encode(), b"\x48\xca\0\0")
        self.assertEqual(v.x86_retf(16, 65535, profile=p16).encode(), b"\xca\xff\xff")
        self.assert_status(v.Status.PROFILE, v.x86_push_flags, 32)
        self.assert_status(v.Status.PROFILE, v.x86_pop_flags, 64, profile=p32)
        self.assert_status(v.Status.UNSUPPORTED, v.x86_push_flags, 64, profile=v.Profile.default(v.Target.ARM))
        self.assert_status(v.Status.OPERAND, v.x86_pop_flags, 8)
        with self.assertRaises(OverflowError):
            v.x86_retf(64, 65536)
        eax, ebx = v.x86_gpr(0, 32), v.x86_gpr(3, 32)
        self.assertEqual(v.x86_select("cmovz", eax, ebx).encode().hex(), "0f44c3")
        m = v.Memory(displacement=0x1234, width=32)
        self.assertEqual(v.x86_mov_moffs(eax, m, 32).encode().hex(), "67a134120000")
        self.assertEqual(v.x86_mov_moffs(m, eax, 32, profile=p32).encode().hex(), "a334120000")
        self.assertEqual(v.x86_select("mov", eax, replace(m, displacement=0x80000000)).encode().hex(),
                         "a10000008000000000")
        self.assert_status(v.Status.OPERAND, v.x86_mov_moffs, ebx, m, 32)
        self.assert_status(v.Status.OPERAND, v.x86_mov_moffs, eax, replace(m, target=1), 32)
        self.assert_status(v.Status.OPERAND, v.x86_mov_moffs, eax, m, 16)
        self.assert_status(v.Status.PROFILE, v.x86_reserved_nop, 0x1f, eax, ebx)
        dialect = v.profile_extensions_1(v.Target.X86)["force-reserved-nop"]
        selected = replace(p, extensions_1=p.extensions_1 | dialect)
        for byte in (0x0d, *range(0x18, 0x20)):
            built = v.x86_reserved_nop(byte, eax, ebx, profile=selected)
            self.assertEqual(built.encode(), bytes((0x0f, byte, 0xd8)))
        self.assert_status(v.Status.OPERAND, v.x86_reserved_nop, 0x17, eax, ebx, profile=selected)
        self.assert_status(v.Status.OPERAND, v.x86_reserved_nop, 0x18, eax, m, profile=selected)

    def test_empty_and_boundaries(self):
        for mode in (16, 32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            a = v.X86Assembler(p)
            a.zero_bytes()
            one, two = a.label(), a.label()
            a.branch("je", one)
            a.branch("jz", two)
            a.bind(one)
            a.zero_bytes()
            a.bind(two)
            a.instruction("nop")
            a.zero_bytes()
            out = a.assemble(0x4000)
            self.assertEqual(out.data, b"\x74\x02\x74\x00\x90")
            self.assertEqual(out.address(one), out.address(two))
            self.assertEqual([x.length for x in out.mappings], [0, 2, 2, 0, 0, 0, 1, 0])
            self.assert_status(v.Status.UNSUPPORTED, v.x86_select, "zero_bytes", profile=p)

    def test_lookup_capacity_contract(self):
        dll = abi.lib()
        buffers = abi.Buffers()
        key = b"vcmpeqps"
        name = abi.Name(buffers.address(key), len(key))
        needed, control = abi.Size(), abi.U16(123)
        candidate = abi.VectorCandidate(code=1234)
        self.assertEqual(dll.va_x86_vector_lookup(name, candidate, 1, needed, control), v.Status.CAPACITY)
        self.assertEqual((candidate.code, needed.value, control.value), (1234, 5, 0))
        self.assertEqual(dll.va_x86_vector_lookup(name, None, 1, needed, control), v.Status.ARGUMENT)
        self.assertEqual(dll.va_x86_vector_lookup(name, None, 0, needed, None), v.Status.ARGUMENT)
        bad = abi.Instruction(size=C.sizeof(abi.Instruction) - 1, code=0x1234)
        p = v.Profile.default(v.Target.X86)._raw()
        self.assertEqual(dll.va_x86_retf(p, 64, None, bad), v.Status.ARGUMENT)
        self.assertEqual(bad.code, 0x1234)


if __name__ == "__main__":
    unittest.main()
