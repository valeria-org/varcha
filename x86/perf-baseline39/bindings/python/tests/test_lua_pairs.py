"""Read-only expression and loop metadata. No test executes a Lua function."""
import os
from pathlib import Path
import struct
import unittest

from varcha import (Block, Instruction, LuaArithmetic, LuaChunk, LuaForLoop, LuaLocal, Operand,
                    Profile, Status, Target, VarchaError, assemble, decode)


def chunk54(words, order="<", stack=4, constants=b"\x80"):
    header = b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x08" + struct.pack(order + "qd", 0x5678, 370.5)
    frame = bytes((0, 0x80, 0x80, 0x80, 0, 0, stack, 0x80 + len(words)))
    code = struct.pack(order + str(len(words)) + "I", *words)
    return header + frame + code + constants + b"\x80" * 6


# FORPREP, ADDI -3, MMBINI +3 __sub, FORLOOP, RETURN0
NUMERIC = (74 | 2 << 15, 0x7C000095, 0x0782002F, 73 | 3 << 15, 71)


class LuaPairs(unittest.TestCase):
    def test_unplaced_branch_and_capture_payloads(self):
        for order, byte_order in ((0, "little"), (1, "big")):
            p = Profile(Target.LUA, 51, order)
            dest = 0x40000000
            branch = Instruction.build(p, (51 << 8) | 22, Operand.target(dest))
            self.assertFalse(branch.bytes)
            self.assertEqual(branch.render(symbols={dest: "loop"}).text, "JMP loop")
            with self.assertRaises(VarchaError) as err:
                branch.encode(0)
            self.assertEqual(err.exception.status, Status.RANGE)
            bindings = bytearray().join(n.to_bytes(4, byte_order) for n in (0, 4))
            closure = Instruction.build(p, (51 << 8) | 36, Operand.reg(0),
                                        Operand.index(0), Operand.raw(bindings))
            bindings.clear()
            self.assertEqual(str(closure), "CLOSURE R0, P0, [R0, U0]")
            snapshot = closure.normalized(dest)
            self.assertEqual(snapshot.replay(), closure.encode())
            self.assertEqual(snapshot.advance, 12)
            self.assertEqual(snapshot.effects.reads, 6)
            self.assertEqual(snapshot.operands, closure.operands)
            edited = snapshot.with_operand(0, Operand.reg(3))
            self.assertEqual(edited.render().text, "CLOSURE R3, P0, [R0, U0]")
            self.assertEqual(edited.normalized().replay(), edited.encode())
            with self.assertRaises(VarchaError):
                edited.replay()
            result = assemble([Block(dest - 4, (branch, closure))])
            self.assertEqual(result.data, branch.encode(dest - 4) + closure.encode())
            self.assertTrue(all(m.source_ip is None for m in result.mappings))
            self.assertEqual(decode(p, result.data, dest - 4).operands, branch.operands)
            with self.assertRaises(VarchaError):
                closure.with_operand(2, Operand.raw(b"\0")).render()

    def test_numeric_loop_and_subtraction(self):
        for order in ("<", ">"):
            source = bytearray(chunk54(NUMERIC, order))
            proto = LuaChunk.parse(source).prototype()
            source.clear()
            pair = LuaArithmetic(7, "__sub", 1, Operand.reg(0), Operand.signed(3))
            loop = LuaForLoop(54, 0, 4, 0, 0, 4, 12, 16)
            self.assertEqual(proto.arithmetic(loop.body), pair)
            self.assertEqual(proto.for_loop(loop.prep), loop)
            self.assertEqual(proto.for_loop(loop.step), loop)
            self.assertFalse(loop.generic)
            self.assertEqual(loop.registers, range(4))
            # The inserted MOVE becomes the first word on every iteration.
            after = proto.splice(4, 4, b"\x00" * 4).prototype()
            self.assertEqual(after.for_loop(16), LuaForLoop(54, 0, 4, 0, 0, 4, 16, 20))
            self.assertEqual(after.arithmetic(8), pair)
            self.assertEqual(proto.for_loop(0), loop)

    def test_source_order_and_signed_width(self):
        for order in ("<", ">"):
            # Both SHLI and ADDK flip their encoded operands on the slow path.
            pool = b"\x81\x03" + struct.pack(order + "q", 1000)
            proto = LuaChunk.parse(chunk54((0xFF0100A1, 0x10FF80AF, 22, 0x06008030,
                                            21, 0x0600002F, 71), order, constants=pool)).prototype()
            self.assertEqual(proto.arithmetic(0),
                             LuaArithmetic(16, "__shl", 1, Operand.signed(128), Operand.reg(1)))
            self.assertEqual(proto.arithmetic(8),
                             LuaArithmetic(6, "__add", 0, Operand.index(0), Operand.reg(0)))
            self.assertEqual(proto.constants[0], 1000)
            self.assertEqual(proto.arithmetic(16).right, Operand.signed(-127))

    def test_register_events(self):
        names = ("__add", "__sub", "__mul", "__mod", "__pow", "__div",
                 "__idiv", "__band", "__bor", "__bxor", "__shl", "__shr")
        for event, name in enumerate(names, 6):
            # R2 = R0 op R1. The MMBIN fallback has no destination field.
            words = (0x01000122 + event - 6, 0x0001002E | event << 24, 71)
            p = LuaChunk.parse(chunk54(words)).prototype()
            self.assertEqual(p.arithmetic(0),
                             LuaArithmetic(event, name, 2, Operand.reg(0), Operand.reg(1)))

    def test_generic_loop_and_frame(self):
        for order in ("<", ">"):
            words = (75, 76 | 2 << 24, 77 | 2 << 15, 71)
            p = LuaChunk.parse(chunk54(words, order, 7)).prototype()
            loop = p.for_loop(0)
            self.assertEqual(loop, LuaForLoop(54, 0, 7, 2, 0, 4, 4, 12))
            self.assertTrue(loop.generic)
            self.assertEqual(loop.registers, range(7))
            self.assertEqual(p.for_loop(4), loop)
            self.assertEqual(p.for_loop(8), loop)
            with self.assertRaises(VarchaError):
                LuaChunk.parse(chunk54(words, order, 6))

    def test_invalid_queries(self):
        p = LuaChunk.parse(chunk54(NUMERIC)).prototype()
        for query in (p.arithmetic, p.for_loop):
            for offset, status in ((1, Status.ALIGNMENT), (20, Status.RANGE), (16, Status.OPERAND)):
                with self.assertRaises(VarchaError) as err:
                    query(offset)
                self.assertEqual(err.exception.status, status)
            for offset in (-1, 1 << 64):
                with self.assertRaises(OverflowError):
                    query(offset)
        with self.assertRaises(VarchaError):
            p.arithmetic(8)  # fallback word
        words = list(NUMERIC)
        words[2] ^= 1 << 24  # the companion now claims addition
        with self.assertRaises(VarchaError):
            LuaChunk.parse(chunk54(words))

    def test_debug_splice_empty_body_and_local_visibility(self):
        for order in ("<", ">"):
            p = LuaChunk.parse(chunk54(NUMERIC, order)).prototype()
            self.assertEqual(p.word_lines(), ())
            local = LuaLocal(b"i", 4, 12)
            lines = (1, 200, 201, 202, 3)
            named = p.rewrite_with_debug(p.code, iter(lines), [local])
            q = named.prototype()
            self.assertEqual(q.word_lines(), lines)
            self.assertEqual(q.locals, (local,))
            empty = q.splice_with_debug(4, 12, b"", ()).prototype()
            self.assertEqual(empty.word_lines(), (1, 202, 3))
            self.assertEqual(empty.locals, (LuaLocal(b"i", 4, 4),))
            self.assertEqual(empty.for_loop(0).step, 4)
            restored = empty.splice_with_debug(4, 4, q.code[4:12], iter(lines[1:3]))
            self.assertEqual(restored, named)
            self.assertEqual(q.rewrite_with_debug(q.code, (), ()).prototype(), p)

    def test_physical_payload_and_binary_names(self):
        # NEWTABLE receives an EXTRAARG. word_lines retains the payload location.
        for order in ("<", ">"):
            p = LuaChunk.parse(chunk54((19, 82, 71), order)).prototype()
            locals_ = [LuaLocal(b"", 0, 12), LuaLocal(b"x\0y", 8, 12)]
            named = p.rewrite_with_debug(p.code, (9, 137, 8), iter(locals_)).prototype()
            self.assertEqual(named.word_lines(), (9, 137, 8))
            self.assertEqual(named.lines, (9, 8))
            self.assertEqual(named.locals, tuple(locals_))
            with self.assertRaises(VarchaError):
                named.splice_with_debug(4, 4, b"", ())
            with self.assertRaises(VarchaError):
                named.splice_with_debug(0, 8, p.code[:8], (9,))
            with self.assertRaises(VarchaError):
                named.splice_with_debug(0, 12, p.code[8:], (8,))

    def test_debug_rejects_bad_inputs(self):
        p = LuaChunk.parse(chunk54(NUMERIC)).prototype()
        for bad in ((-1,), (1 << 64,)):
            with self.assertRaises(OverflowError):
                p.rewrite_with_debug(p.code, bad, ())
        for table in ([LuaLocal(None, 0, 4)], [LuaLocal(b"x", 4, 3)],
                      [LuaLocal(b"x", 0, 24)], [LuaLocal(b"x", 2, 4)],
                      [LuaLocal(b"x", 8, 12), LuaLocal(b"y", 4, 12)]):
            with self.assertRaises(VarchaError):
                p.rewrite_with_debug(p.code, (), table)
        with self.assertRaises(VarchaError):
            p.rewrite_with_debug(p.code, (1, 2), ())
        with self.assertRaises(VarchaError):
            p.splice_with_debug(4, 4, bytes(4), (7,))  # stripped source
        self.assertEqual(p.splice_with_debug(4, 4, bytes(4), ()).prototype().word_lines(), ())

    @unittest.skipUnless(os.environ.get("VARCHA_LUA_FIXTURES"), "requires fLUA compiler fixtures")
    def test_compiler_listings(self):
        root = Path(os.environ["VARCHA_LUA_FIXTURES"])
        for mode in range(51, 55):
            for suffix in ("", "-stripped"):
                path = root / f"common{mode}{suffix}.luac"
                with self.subTest(path=path):
                    chunk = LuaChunk.parse(path.read_bytes())
                    for index in range(chunk.prototype_count):
                        proto = chunk.prototype(index)
                        lines = proto.word_lines()
                        self.assertEqual(len(lines), 0 if suffix else len(proto.code) // 4)
                        self.assertEqual(proto.rewrite_with_debug(proto.code, lines, proto.locals), chunk)
                        for item in proto.instructions:
                            snapshot = item.normalized()
                            self.assertEqual(snapshot.replay(), item.replay())
                            self.assertEqual(snapshot.operands, item.operands)
                            self.assertEqual(snapshot.effects, item.effects)
                            self.assertEqual(item.edit().render(), item.render())
                    p = chunk.prototype(1)
                    if mode == 54:
                        numeric = LuaForLoop(54, 2, 6, 0, 28, 32, 40, 44)
                        generic = LuaForLoop(54, 2, 9, 2, 56, 60, 88, 96)
                        for offset, register in ((8, 0), (32, 5), (80, 7)):
                            self.assertEqual(p.arithmetic(offset),
                                             LuaArithmetic(6, "__add", 1, Operand.reg(1),
                                                           Operand.reg(register)))
                    else:
                        base = 3 if mode == 51 else 2
                        numeric = LuaForLoop(mode, base, base + 4, 0, 20, 24, 28, 32)
                        generic = LuaForLoop(mode, base, base + 6, 2, 44, 48, 72, 80)
                        with self.assertRaises(VarchaError) as err:
                            p.arithmetic(0)
                        self.assertEqual(err.exception.status, Status.PROFILE)
                        with self.assertRaises(VarchaError):
                            p.for_loop(64)  # body JMP to step, not the setup
                    for loop in (numeric, generic):
                        self.assertEqual(p.for_loop(loop.prep), loop)
                        self.assertEqual(p.for_loop(loop.step), loop)
                    self.assertEqual(p.for_loop(generic.step + 4), generic)
