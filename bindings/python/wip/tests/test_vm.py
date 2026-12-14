import struct
import unittest

from varcha import CilClause, CilHandler, CilMethod, Profile, Status, Target, VarchaError
from varcha import LuaCapture, LuaChunk, LuaLocal
from varcha import JitChunk, JitFlags, JitProtoFlags


class JitChunks(unittest.TestCase):
    def test_stripped_chunks(self):
        for order in ("little", "big"):
            for mode in (210, 211):
                for fr2 in (False, True):
                    flags = 2 | int(order == "big") | (8 if fr2 else 0) | (16 if mode == 211 else 0)
                    record = bytes((0x82 if mode == 211 else 2, 0, 1, 0, 0, 0, 1))
                    ret = (0x1004b).to_bytes(4, order)
                    data = bytearray(b"\x1bLJ\2" + bytes((flags, 11)) + record + ret + bytes(1))
                    chunk = JitChunk.parse(data)
                    data.clear()
                    self.assertIsNone(chunk.source)
                    self.assertEqual(chunk.profile.mode, mode)
                    self.assertEqual(bool(chunk.flags & JitFlags.FR2), fr2)
                    p = chunk.prototype()
                    self.assertEqual(p.index, 0)
                    self.assertIsNone(p.parent)
                    self.assertEqual(p.lines, (None,))
                    self.assertTrue(p.flags & JitProtoFlags.VARARG)
                    self.assertEqual(p.instructions[0].format(), "RET0 R0, 1")
                    self.assertEqual(p.instructions[0].encode(), ret)
                    mov = (18).to_bytes(4, order)
                    edited = p.splice(0, 0, mov)
                    self.assertEqual(edited.prototype().code, mov + ret)
                    self.assertEqual(edited.prototype().splice(0, 4, b""), chunk)
                    with self.assertRaises(VarchaError):
                        p.splice(2, 4, b"")
                    with self.assertRaises(VarchaError):
                        chunk.prototype(1)

    def test_truncated_and_inconsistent_flags(self):
        data = bytes.fromhex("1b4c4a020a0b020001000000014b00010000")
        for length in range(len(data)):
            with self.assertRaises(VarchaError):
                JitChunk.parse(data[:length])
        for flags in (0x0e, 0x1a, 0x2a):
            with self.assertRaises(VarchaError):
                JitChunk.parse(data[:4] + bytes((flags,)) + data[5:])


def lua51(order):
    """Two prototypes with one stack capture and two strings including an embedded NUL."""
    def ints(*values):
        return struct.pack(order + "I" * len(values), *values)

    def text(data):
        return ints(len(data)+1) + data + bytes(1)

    def proto(child):
        code = (0x80001e,) if child else (36, 0, 0x80001e)
        prefix = (ints(0) if child else text(b"@test")) + ints(0, 0) + bytes((child, 0, 0, 2))
        constants = (ints(5) + b"\0\1\1\3" + struct.pack(order + "d", 2.5) +
                     b"\4" + text(b"") + b"\4" + text(b"a\0b"))
        children = ints(0) if child else ints(1) + proto(True)
        lines = ints(len(code), *range(10, 10 + len(code)))
        locals_ = ints(1) + text(b"var") + ints(0, len(code))
        names = ints(1) + text(b"x") if child else ints(0)
        return prefix + ints(len(code), *code) + constants + children + lines + locals_ + names

    return b"\x1bLua\x51\0" + bytes((order == "<", 4, 4, 4, 8, 0)) + proto(False)


class LuaChunks(unittest.TestCase):
    def test_grouped_bindings(self):
        for order in "<>":
            raw = bytearray(lua51(order))
            c = LuaChunk.parse(raw)
            raw.clear()
            self.assertEqual((c.profile.mode, c.prototype_count), (51, 2))
            p = c.prototype()
            self.assertEqual((p.children, p.parent, p.source), ((1,), None, b"@test"))
            self.assertEqual(p.constants, (None, True, 2.5, b"", b"a\0b"))
            self.assertEqual(p.locals, (LuaLocal(b"var", 0, 12),))
            self.assertEqual(p.lines, (10, 12))
            self.assertEqual([i.ip for i in p.instructions], [0, 8])
            self.assertEqual(p.instructions[0].encode(), p.code[:8])
            self.assertEqual(p.instructions[0].render().text, "CLOSURE R0, P0, [R0]")
            self.assertEqual(p.capture(0, site=0), LuaCapture(True, 0, 0))
            child = c.prototype(1)
            self.assertEqual((child.parent, child.source, child.upvalue_names), (0, b"@test", (b"x",)))
            with self.assertRaises(VarchaError):
                child.capture(0)
            self.assertEqual(p.splice(0, 12, p.code), c)
            with self.assertRaises(VarchaError):
                p.splice(4, 8, b"", drop_locations=True)
            with self.assertRaises(VarchaError):
                p.splice(8, 8, p.code[8:])
            edited = p.splice(8, 8, p.code[8:], drop_locations=True)
            self.assertEqual(edited.prototype().lines, (None, None, None))
            self.assertEqual(edited.prototype().locals, ())
            self.assertEqual(edited.prototype(1).lines, (10,))

    def test_ranges(self):
        data = lua51("<")
        for n in range(len(data)):
            with self.assertRaises(VarchaError):
                LuaChunk.parse(data[:n])
        chunk = LuaChunk.parse(data)
        with self.assertRaises(VarchaError):
            chunk.prototype(2)
        with self.assertRaises(OverflowError):
            chunk.prototype(-1)


class CilMethods(unittest.TestCase):
    def test_tiny(self):
        src = bytearray.fromhex("0e 2b00 2a ff")
        method = CilMethod.parse(src)
        src.clear()
        self.assertEqual((method.max_stack, method.fat, method.code_offset, method.sections),
                         (8, False, 1, ()))
        self.assertEqual(method.data, bytes.fromhex("0e 2b00 2a"))
        self.assertEqual([i.ip for i in method.instructions()], [0, 2])
        moved = method.replace_code(bytes.fromhex("2b00002a"), {0: 0, 2: 3}, remap_branches=True)
        self.assertEqual(moved.data, bytes.fromhex("12 2b01 00 2a"))
        self.assertEqual(moved.instruction_count, 3)
        larger = method.replace_code(bytes(63) + b"\x2a")
        self.assertTrue(larger.fat)
        self.assertEqual(larger.max_stack, 8)
        self.assertEqual(larger.code_offset, 12)
        with self.assertRaises(VarchaError) as err:
            method.replace_code(b"\x2b\xff")
        self.assertEqual(err.exception.status, Status.ALIGNMENT)
        with self.assertRaises(VarchaError):
            method.replace_code(method.code, {0: 0}, remap_branches=True)

    def test_sections(self):
        data = bytes.fromhex("1b300200 07000000 01000011 de0416fe11dc2a00 "
                             "81100000 01000000 02050001 02000000 411c0000")
        data += struct.pack("<6I", 0, 0, 2, 5, 2, 0x01000007)
        m = CilMethod.parse(data)
        self.assertEqual((m.max_stack, m.init_locals, m.local_signature), (2, True, 0x11000001))
        self.assertEqual([(s.offset, s.length, s.fat) for s in m.sections],
                         [(20, 16, False), (36, 28, True)])
        self.assertEqual(m.sections[0].clauses, (CilClause(0, 2, 5, 6, CilHandler.FILTER, 2),))
        new = m.replace_code(b"\0" + m.code, {i: i+1 for i in (0, 2, 5, 6, 7)},
                             remap_branches=True)
        self.assertEqual(new.sections[0].clauses, (CilClause(1, 3, 6, 7, CilHandler.FILTER, 3),))
        self.assertEqual(new.sections[1].clauses, (CilClause(1, 3, 6, 8, CilHandler.CATCH, 0x1000007),))
        for bad in (data[:-1], data[:28] + b"\x01" + data[29:]):
            with self.assertRaises(VarchaError):
                CilMethod.parse(bad)

    def test_dialects(self):
        data = bytes.fromhex("2e fe162b00001b283204000a")
        with self.assertRaises(VarchaError):
            CilMethod.parse(data)
        m = CilMethod.parse(data, Profile.named(Target.CIL, "dotnet-static-virtual"))
        self.assertEqual(m.instruction_count, 1)
        self.assertEqual(m.replace_code(m.code).data, data)
        data = bytes.fromhex("1a f02301020304")
        with self.assertRaises(VarchaError):
            CilMethod.parse(data, Profile.named(Target.CIL, "mono612"))
        self.assertEqual(CilMethod.parse(data, Profile.named(Target.CIL, "mono900")).instruction_count, 1)

    def test_switch(self):
        m = CilMethod.parse(bytes.fromhex("2a 45 01000000 00000000 2a"))
        edited = m.replace_code(m.code[:9] + bytes(3) + m.code[9:],
                                {0: 0, 9: 12}, remap_branches=True)
        self.assertEqual(edited.code[5:9], struct.pack("<i", 3))
        with self.assertRaises(VarchaError):
            m.replace_code(m.code, {0: 0, 9: 1}, remap_branches=True)
