"""Absolute data addresses, address immediates and far-pointer offsets as
layout fields, and the data addresses of moved code, as described in
backends/x86/BLOCKS.md."""
from dataclasses import replace
import unittest

import varcha as v

F = v.X86AddressField
M = v.X86Modifiers
SELECTOR = 0x1234


def profile(mode):
    return replace(v.Profile.default(v.Target.X86), mode=mode)


def memory(width):
    return v.Memory(width=width)


class AddressOperandTests(unittest.TestCase):
    def test_fields_of_decoded_operands(self):
        p32, x = profile(32), profile(64)
        load = v.decode(p32, bytes.fromhex("a105104000"), 0x401000)
        self.assertEqual(load.x86_address_operand(1), v.X86Address(F.MEMORY, 0x401005))
        self.assertIsNone(load.x86_address_operand(0))
        self.assertIsNone(load.x86_address_operand(5))
        push = v.decode(p32, bytes.fromhex("6880ffffff"))
        self.assertEqual(push.x86_address_operand(0), v.X86Address(F.IMMEDIATE, 0xffffff80))
        far = v.decode(p32, bytes.fromhex("9a785634121234"))
        self.assertEqual(far.x86_address_operand(0), v.X86Address(F.FAR_OFFSET, 0x12345678))
        # A shift count byte is an immediate field, the implicit count of a
        # shift by one is not. Nor are a trailing control byte, based or
        # RIP-relative memory.
        self.assertEqual(v.decode(x, bytes.fromhex("c1e005")).x86_address_operand(1),
                         v.X86Address(F.IMMEDIATE, 5))
        for code, slot in (("d1e0", 1), ("660f3a08c100", 2), ("8b03", 1), ("8b0500000000", 1)):
            self.assertIsNone(v.decode(x, bytes.fromhex(code)).x86_address_operand(slot), code)
        nop = v.decode(v.Profile.default(v.Target.ARM), bytes.fromhex("1f2003d5"))
        self.assertIsNone(nop.x86_address_operand(0))

    def test_set_address_and_span(self):
        p32, x = profile(32), profile(64)
        load = v.decode(p32, bytes.fromhex("a105104000"), 0x401000)
        moved = load.x86_set_address(1, 0x500005)
        # An edit keeps its source span and origin.
        self.assertEqual((moved.bytes, moved.ip), (load.bytes, 0x401000))
        self.assertEqual(moved.x86_address_operand(1).address, 0x500005)
        wire, fields = moved.x86_encode_fields(0x401000)
        self.assertEqual(wire.hex(), "a105005000")
        self.assertEqual(moved.x86_address_span(fields, 1), (1, 4))
        self.assertIsNone(moved.x86_address_span(fields, 0))
        with self.assertRaises(TypeError):
            moved.x86_address_span((1, 4), 1)
        for operand, address, status in ((1, 1 << 32, v.Status.RANGE), (0, 0, v.Status.OPERAND)):
            with self.assertRaises(v.VarchaError) as caught:
                load.x86_set_address(operand, address)
            self.assertEqual(caught.exception.status, status)
        # A sign-extended byte holds the operand-size value.
        push = v.decode(p32, bytes.fromhex("6a00"))
        self.assertEqual(push.x86_set_address(0, 0xffffff80).encode().hex(), "6a80")
        with self.assertRaises(v.VarchaError) as caught:
            push.x86_set_address(0, 0x80)
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        # A far pointer keeps its selector, and its span is the offset.
        far = v.decode(p32, bytes.fromhex("ea000000003412")).x86_set_address(0, 0x401000)
        wire, fields = far.x86_encode_fields(0)
        self.assertEqual(wire.hex(), "ea001040003412")
        self.assertEqual(far.x86_address_span(fields, 0), (1, 4))
        # The span also comes from a field scan of the same bytes.
        [scanned] = v.Decoder(p32, wire).scan_x86_fields()
        self.assertEqual(far.x86_address_span(scanned, 0), (1, 4))
        # A 64-bit ModRM address must sign-extend from 32 bits, which the
        # encoder checks.
        wide = v.decode(x, bytes.fromhex("8b042500000000"))
        with self.assertRaises(v.VarchaError) as caught:
            wide.x86_set_address(1, 0x80000000).encode()
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        self.assertEqual(wide.x86_set_address(1, 0xffffffff80000000).encode().hex(),
                         "8b042500000080")


class EmitReferenceTests(unittest.TestCase):
    def bind(self, p, name, args, operand, kind, length, flags=M.NONE):
        """Bind the operand to a label on the NOP after it, through
        emit_reference and through a decoded copy moved to another base."""
        code = v.X86Assembler(p)
        label = code.label()
        code.emit_reference(name, *args, operand=operand, label=label, flags=flags)
        code.bind(label)
        code.instruction("nop")
        self.check(p, code.assemble(0x200), label, operand, kind, length)
        selected = code.block().items[0].instruction
        source = v.decode(p, selected.encode(0x1000), 0x1000)
        moved = v.X86Assembler(p)
        moved.reference(source, operand, label)
        moved.bind(label)
        moved.instruction("nop")
        out = moved.assemble(0x3000)
        self.assertEqual((out.mappings[0].source_ip, out.mappings[0].source_len),
                         (0x1000, len(source.bytes)))
        self.check(p, out, label, operand, kind, length)

    def check(self, p, out, label, operand, kind, length):
        [f] = out.fixups
        mask = (1 << p.mode) - 1
        self.assertEqual((f.kind, f.label, f.base, f.address_bits, f.length),
                         (v.FieldKind.ABSOLUTE, label, 0, 0, length))
        self.assertEqual(f.target, out.address(label) & mask)
        self.assertEqual(int.from_bytes(out.data[f.offset:f.offset + f.length], "little"),
                         f.target & ((1 << 8 * length) - 1))
        i = v.decode(p, out.data[:out.mappings[0].length], out.mappings[0].ip)
        self.assertEqual(i.x86_address_operand(operand), v.X86Address(kind, f.target))
        [fields] = v.Decoder(p, out.data[:out.mappings[0].length]).scan_x86_fields()
        self.assertEqual(i.x86_address_span(fields, operand), (f.offset, f.length))

    def test_each_kind_in_each_mode(self):
        p16, p32, x = profile(16), profile(32), profile(64)
        g = v.x86_gpr
        self.bind(p16, "mov", (g(3, 16), memory(16)), 1, F.MEMORY, 2)
        self.bind(p16, "mov", (g(0, 16), 0), 1, F.IMMEDIATE, 2)
        self.bind(p16, "ljmp", (SELECTOR << 16,), 0, F.FAR_OFFSET, 2, M.BRANCH16)
        self.bind(p32, "mov", (g(3, 32), memory(32)), 1, F.MEMORY, 4)
        self.bind(p32, "push", (0,), 0, F.IMMEDIATE, 4, M.FULL_IMMEDIATE)
        self.bind(p32, "lcall", (SELECTOR << 32,), 0, F.FAR_OFFSET, 4, M.BRANCH32)
        self.bind(x, "mov", (g(3, 32), memory(32)), 1, F.MEMORY, 4)
        self.bind(x, "mov", (g(0, 64), 0), 1, F.IMMEDIATE, 8, M.FULL_IMMEDIATE)
        self.bind(x, "mov", (g(0, 32), 0), 1, F.IMMEDIATE, 4)

    def test_moffs_and_refusals(self):
        x = profile(64)
        code = v.X86Assembler(x)
        label = code.label()
        code.reference(v.x86_mov_moffs(v.x86_gpr(0, 64), memory(64), 64, profile=x), 1, label)
        code.bind(label)
        out = code.assemble(0x7000_0000_0000)
        [f] = out.fixups
        self.assertEqual((f.kind, f.length, f.target), (v.FieldKind.ABSOLUTE, 8, 0x7000_0000_000a))
        # Registers hold no address, and long mode has no direct far pointer.
        with self.assertRaises(v.VarchaError) as caught:
            code.emit_reference("mov", v.x86_gpr(0, 32), v.x86_gpr(3, 32), operand=1, label=label)
        self.assertEqual((caught.exception.status, caught.exception.statement), (v.Status.OPERAND, 2))
        with self.assertRaises(v.VarchaError):
            code.emit_reference("ljmp", SELECTOR << 32, operand=0, label=label, flags=M.BRANCH32)
        with self.assertRaises(TypeError):
            code.emit_reference("mov", v.x86_gpr(0, 32), 0, operand=1, label=0)
        self.assertEqual(len(code.block().items), 2)
        # A 16-bit field takes only 16-bit addresses.
        p16 = profile(16)
        code = v.X86Assembler(p16)
        label = code.label()
        code.emit_reference("mov", v.x86_gpr(3, 16), memory(16), operand=1, label=label)
        with self.assertRaises(v.VarchaError) as caught:
            code.assemble(0x100, symbols={label: 0x10000})
        self.assertEqual((caught.exception.status, caught.exception.statement), (v.Status.RANGE, 0))
        self.assertEqual(code.assemble(0x100, symbols={label: 0xffff}).data.hex(), "8b1effff")


class MovedCodeTests(unittest.TestCase):
    """A data address that names a moved instruction start follows it and any
    other stays. Immediates and far pointers stay. No implicit move adds an
    absolute fixup."""

    def moved(self, p, code, ip, base):
        out = v.relocate([v.CodeBlock(p, bytes.fromhex(code), ip, base)])
        self.assertNotIn(v.FieldKind.ABSOLUTE, [f.kind for f in out.fixups])
        return out

    def check(self, p, code, ip, base, expected):
        self.assertEqual(self.moved(p, code, ip, base).data.hex(), expected, code)

    def test_absolute_addresses_in_each_mode(self):
        p16, p32, x = profile(16), profile(32), profile(64)
        # 16-bit code: only an explicit CS override addresses the code.
        self.check(p16, "2ea1040190", 0x100, 0x200, "2ea1040290")
        self.check(p16, "90a1040190", 0x100, 0x200, "90a1040190")
        self.check(p16, "b8030190", 0x100, 0x200, "b8030190")
        self.check(p16, "ea0501000090", 0x100, 0x200, "ea0501000090")
        # 32-bit code: CS, DS, ES and SS share the flat segment, FS and GS do not.
        self.check(p32, "a10510400090", 0x401000, 0x500000, "a10500500090")
        for segment in ("2e", "3e", "26", "36"):
            self.check(p32, segment + "a10610400090", 0x401000, 0x500000, segment + "a10600500090")
        for segment in ("64", "65"):
            self.check(p32, segment + "a10610400090", 0x401000, 0x500000, segment + "a10610400090")
        # Inside a moved instruction, an immediate or a far pointer: stays.
        self.check(p32, "a10210400090", 0x401000, 0x500000, "a10210400090")
        self.check(p32, "680510400090", 0x401000, 0x500000, "680510400090")
        self.check(p32, "ea071040000800" + "90", 0x401000, 0x500000, "ea07104000080090")
        # 64-bit code, and a sign-extended disp32 that cannot reach.
        self.check(x, "8b04250710000090", 0x1000, 0x2000, "8b04250720000090")
        self.check(x, "48b80a1000000000000090", 0x1000, 0x2000, "48b80a1000000000000090")
        with self.assertRaises(v.VarchaError) as caught:
            self.moved(x, "8b04250710000090", 0x1000, 1 << 32)
        self.assertEqual(caught.exception.status, v.Status.RANGE)

    def test_rip_relative_targets_follow(self):
        x = profile(64)
        # MOV EAX, [RIP-9] reads the NOP before a branch that widens, so its
        # displacement grows by the branch's three extra bytes.
        out = self.moved(x, "90eb7f8b05f7ffffff90", 0x1000, 0x2000)
        self.assertEqual(out.data.hex(), "90e97cf0ffff8b05f4ffffff90")
        [field] = [f for f in out.fixups if f.statement == 2]
        self.assertEqual((field.kind, field.target, field.label, field.offset, field.base),
                         (v.FieldKind.RELATIVE, 0x2000, None, 8, 0x200c))
        # Inside the load itself, or outside the moved code, the target stays.
        self.check(x, "8b05fdffffff90", 0x1000, 0x2000, "8b05fdefffff90")
        self.check(x, "8b05fa3f000090", 0x1000, 0x2000, "8b05fa2f000090")
        with self.assertRaises(v.VarchaError) as caught:
            self.moved(x, "8b05fa3f000090", 0x1000, 0x7000_0000_0000)
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        # EIP-relative targets follow modulo 2^32 and must stay below 4 GiB.
        self.check(x, "678b050000000090", 0x1000, 0x8000_0000, "678b050000000090")
        with self.assertRaises(v.VarchaError) as caught:
            self.moved(x, "678b050000000090", 0x1000, 1 << 32)
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        # LEA and a vector load follow the same rule.
        self.check(x, "488d050000000090", 0x1000, 0x7fff_0000, "488d050000000090")
        self.check(x, "0f10050000000090", 0x1000, 0x7fff_0000, "0f10050000000090")


if __name__ == "__main__":
    unittest.main()
