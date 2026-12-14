"""Public Wasm selector, operand roles and lexical labels."""
import ctypes as C
from dataclasses import FrozenInstanceError
import unittest

import varcha as v
from varcha import _abi as abi
from varcha import _wasm as wasm

O = v.Operand
A = v.WasmArgument
MVP = v.Profile(v.Target.WASM, 1)
DEFAULT = v.Profile(v.Target.WASM, 2)
FULL = v.Profile(v.Target.WASM, 2, 511)


class Operators(unittest.TestCase):
    def error(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_inventory(self):
        for p, n in [(MVP, 172), (DEFAULT, 437), (v.Profile(v.Target.WASM, 2, 503), 499),
                     (FULL, 566)]:
            ops = v.wasm_operators(p)
            self.assertEqual(len(ops), 566)
            self.assertEqual([o.code for o in ops], sorted(set(o.code for o in ops)))
            self.assertEqual(sum(o.available for o in ops), n)
        index = {o.code: o for o in ops}
        self.assertEqual(index[0x11].arguments, (A.TYPE, A.TABLE))
        self.assertEqual(index[0x28].max_align, 2)
        self.assertEqual(index[0xfd54].arguments, (A.ALIGNMENT, A.MEMORY, A.OFFSET, A.LANE))
        self.assertEqual((index[0xfd54].max_align, index[0xfd54].lanes), (0, 16))
        self.assertEqual(index[0xfb18].arguments, (A.CAST_FLAGS, A.DEPTH, A.HEAP, A.HEAP))
        self.assertIsNone(index[0xfb18].max_align)
        self.assertEqual(index[0xfd0100].mnemonic, "i8x16.relaxed_swizzle")
        with self.assertRaises(FrozenInstanceError):
            index[0x11].available = False
        self.error(v.Status.PROFILE, v.wasm_operators, v.Profile(v.Target.WASM, 1, 1))

    def test_selection_and_unavailability(self):
        self.assertEqual(v.wasm_select(MVP, "select").code, 27)
        self.assertEqual(v.wasm_select(DEFAULT, "select", O.raw(b"\x7f")).encode(), b"\x1c\x01\x7f")
        bad = [
            (v.Status.PROFILE, MVP, "select", O.raw(b"\x7f")),
            (v.Status.OPERAND, FULL, "select", O.raw(b"")),
            (v.Status.OPERAND, FULL, "select", O.raw(b"\x7e\x7f")),
            (v.Status.PROFILE, DEFAULT, "ref.null", O.index(3)),
            (v.Status.PROFILE, DEFAULT, "ref.test", O.index(3)),
            (v.Status.CONTEXT, FULL, "ref.test", O.index(3)),
            (v.Status.CONTEXT, FULL, "ref.cast", O.imm(0x70)),
            (v.Status.UNSUPPORTED, MVP, "i32.add\0"),
            (v.Status.OPERAND, MVP, "i32.add", O.index(3)),
            (v.Status.ALIGNMENT, FULL, "i64.load8_s", O.imm(2), O.index(0), O.imm(0)),
            (v.Status.RANGE, MVP, "i32.const", O.signed(1 << 31)),
            (v.Status.PROFILE, DEFAULT, "i32.load", O.imm(0), O.index(1), O.imm(3)),
        ]
        for status, *args in bad:
            self.error(status, v.wasm_select, *args)
        with self.assertRaises(TypeError):
            v.wasm_select(MVP, "br", 1)
        with self.assertRaises(OverflowError):
            v.wasm_select(MVP, "br", O.depth(1), code=-1)
        for code in (0xfb14, 0xfb15, 0xfb16, 0xfb17):
            op = next(o for o in v.wasm_operators(FULL) if o.code == code)
            i = op.select(O.index(128))
            self.assertEqual(i.encode(), bytes((251, code & 255, 128, 1)))
            self.assertEqual((i.effects.reads, i.effects.pop, i.effects.push), (1, 1, 1))
            self.assertEqual(i.render(), v.decode(FULL, i.encode()).render())
            self.error(v.Status.OPERAND, v.wasm_select, FULL, "nop", code=code)

    def test_structured_branch_scope(self):
        m = v.WasmModule.parse(bytes.fromhex("0061736d01000000 010401600000 03020100 0a040102000b"))
        table = v.wasm_select(MVP, "br_table", O.raw(b""), O.depth(0))
        resolved = table.with_wasm_labels([99, 40, 20], [40, 20, 99])
        self.assertEqual(resolved.wasm_depths(), (1, 0, 2))
        self.assertEqual(resolved.bytes, b"")
        self.assertEqual(resolved.effects.reads, 3)
        instructions = (v.wasm_select(MVP, "block", O.signed(-64)),
                        v.wasm_select(MVP, "loop", O.signed(-64)),
                        v.wasm_select(MVP, "i32.const", O.signed(2)),
                        resolved, *(v.wasm_select(MVP, "end") for _ in range(3)))
        wire = v.assemble([v.Block(0, instructions)]).data
        self.assertEqual(wire.hex(), "0240034041020e020100020b0b0b")
        m.replace_checked(0, wire).validate()
        self.error(v.Status.CONTEXT, table.with_wasm_labels, [], [5])
        self.error(v.Status.UNBOUND, table.with_wasm_labels, [3, 5], [6])
        self.error(v.Status.OPERAND, table.with_wasm_labels, [1], [])
        i = v.decode(MVP, b"\x0d\x80\0", ip=512)
        with self.assertRaises(OverflowError):
            i.with_wasm_labels([1 << 32], [0])
        self.assertEqual(i.with_wasm_labels([6, 8, 6], [6]).encode(), b"\x0d\0")
        edited = i.with_wasm_labels(range(129), [0])
        self.assertEqual((edited.ip, edited.bytes, edited.encode()), (512, i.bytes, b"\x0d\x80\x01"))
        self.error(v.Status.CONTEXT, edited.replay)

    def test_catch_and_cast_operands(self):
        src = bytearray(b"\0\x01\x01\x03\0")
        t = v.wasm_select(FULL, "try_table", O.raw(b"\x64\0"), O.raw(src))
        src.clear()
        t = t.with_wasm_labels([90, 91], [91, 90])
        self.assertEqual(t.encode().hex(), "1f6400020001000301")
        self.assertEqual(t.wasm_depths(), (0, 1))
        self.error(v.Status.OPERAND, t.with_wasm_labels, [90], [90])
        for name in ("br_on_cast", "br_on_cast_fail"):
            i = v.wasm_select(FULL, name, O.imm(1), O.depth(0), O.imm(0x6e), O.index(64))
            updated = i.with_wasm_labels([10, 11], [10]).wasm_remap({(v.WasmSpace.TYPE, 64): 2})
            self.assertEqual(updated.operands, (O.imm(1), O.depth(1), O.imm(0x6e), O.index(2)))

    def test_raw_capacity_and_ownership(self):
        buf = abi.Buffers()
        name = abi.Name(buf.address(b"v128.const"), 10)
        out = abi.Instruction(size=C.sizeof(abi.Instruction), code=77)
        n = abi.Size()
        arg = O.raw(bytes(range(16)))._raw(buf)
        scratch = (abi.U8 * 16)(*[89]*16)
        fn = abi.lib().va_wasm_select
        self.assertEqual(fn(FULL._raw(), name, -1, arg, 1, scratch, 15, n, out), v.Status.CAPACITY)
        self.assertEqual((n.value, out.code, bytes(scratch)), (16, 77, b"Y"*16))
        self.assertEqual(fn(FULL._raw(), name, -1, arg, 1, scratch, 16, n, out), v.Status.OK)
        self.assertEqual(out.operands[0].data, C.addressof(scratch))
        self.assertEqual(bytes(scratch), bytes(range(16)))
        self.assertEqual(fn(FULL._raw(), name, -1, None, 1, scratch, 16, n, out), v.Status.ARGUMENT)
        self.assertEqual(fn(FULL._raw(), name, -2, arg, 1, scratch, 16, n, out), v.Status.OPERAND)
        op = wasm._Operator(code=77)
        self.assertEqual(abi.lib().va_wasm_operators(FULL._raw(), op, 1, n), v.Status.CAPACITY)
        self.assertEqual((op.code, n.value), (77, 566))
