"""Typed construction, edge effects and complete code-object invariants."""
from dataclasses import replace
import dis
import opcode
import sys
import unittest

from varcha import (
    Operand, Profile, PythonCode, PythonComparison, PythonReceiver, Status, Target, VarchaError,
    decode, python_compare, python_load_attr, python_make, python_stack_io,
)

P311 = Profile(Target.CPYTHON, 311)
P312 = Profile(Target.CPYTHON, 312)
PINNED = sys.implementation.name == "cpython" and sys.version_info[:3] in ((3, 11, 9), (3, 12, 10))


class PythonAssembly(unittest.TestCase):
    def assert_status(self, status, fn, *args, **kwargs):
        with self.assertRaises(VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_typed_ops(self):
        for pred, packed in zip(PythonComparison, (2, 26, 40, 55, 68, 92), strict=True):
            self.assertEqual(python_compare(P311, pred).encode(), bytes([107, pred]) + bytes(4))
            self.assertEqual(python_compare(P312, pred).encode(), bytes([107, packed, 0, 0]))
        self.assertEqual(python_load_attr(P311, 7, method=True).code, 160)
        self.assertEqual(python_load_attr(P312, 7, method=True).encode(), bytes([106, 15]) + bytes(18))
        sup = python_load_attr(P312, 256, method=True, receiver=PythonReceiver.EXPLICIT_SUPER)
        self.assertEqual(sup.encode(), bytes([144, 4, 141, 3, 0, 0]))
        self.assertEqual((sup.opcode_offset, sup.advance), (2, 6))
        self.assertEqual((sup.effects.pop, sup.effects.push), (3, 2))
        self.assertEqual(sup.operands, (Operand.index(256), Operand.imm(1), Operand.imm(1)))
        self.assertEqual(sup.with_operand(2, Operand.imm(0)).encode(), bytes([144, 4, 141, 1, 0, 0]))
        self.assert_status(Status.OPERAND, sup.with_operand(1, Operand.imm(2)).format)
        self.assert_status(Status.UNSUPPORTED, python_load_attr, P311, 0,
                           receiver=PythonReceiver.IMPLICIT_SUPER)
        self.assert_status(Status.CONTEXT, python_make, replace(P311, options=1), 9)
        self.assert_status(Status.INVALID, python_make, P312, 17)
        self.assert_status(Status.OPERAND, python_make, P312, 9, 0)
        self.assert_status(Status.OPERAND, python_make, P312, 100)
        self.assert_status(Status.RANGE, python_make, P312, 100, 1 << 31)
        with self.assertRaises(ValueError):
            python_make(P312, 93, 1, target=6)
        with self.assertRaises(TypeError):
            python_load_attr(P312, 0, method=2)

    def test_jump_placement(self):
        jump = python_make(P312, 140, target=4096)
        self.assertEqual(jump.bytes, b"")
        self.assertEqual(jump.format(), "JUMP_BACKWARD 0x1000")
        self.assertEqual(jump.render(symbols={4096: "loop"}).text, "JUMP_BACKWARD loop")
        self.assert_status(Status.RANGE, jump.encode)
        self.assertEqual(jump.encode(8192), bytes([144, 8, 140, 2]))
        self.assert_status(Status.ALIGNMENT, python_make, P311, 110, target=7)
        for opcode in (93, 123):
            i = python_make(P312, opcode, target=516)
            self.assertEqual(i.encode(0), bytes([144, 0, opcode, 255, 0, 0]))
            self.assertEqual(i.encode(2), bytes([opcode, 255, 0, 0]))
            self.assertEqual(decode(P312, i.encode(2), 2).operands, i.operands)

    def test_stack_edges(self):
        self.assertIsNone(python_stack_io(P311, 93))
        self.assertEqual(python_stack_io(P311, 93, taken=True), (1, 0))
        self.assertEqual(python_stack_io(P311, 93, taken=False), (0, 1))
        self.assertEqual(python_stack_io(P312, 93, taken=True), (0, 1))
        self.assertEqual(python_stack_io(replace(P312, options=1), 168, taken=True), (1, 1))
        self.assertIsNone(python_stack_io(P312, 171, 65535))
        self.assert_status(Status.UNSUPPORTED, python_stack_io, P312, 254)
        self.assert_status(Status.PROFILE, python_stack_io, Profile.default(Target.EVM), 93)
        with self.assertRaises(TypeError):
            python_stack_io(P311, 93, taken=2)

    def test_complete_object_validation(self):
        for code, cleanup in ((93, 4), (123, 5)):
            src = PythonCode(P312, bytes([code, 1, 0, 0, 9, 0, cleanup, 0, 83, 0]), b"", b"", 3)
            self.assertEqual(src.read().instructions, 4)
            self.assert_status(Status.INVALID, src.remap, src.code[:6] + b"\x09\x00\x53\x00",
                               {0: 0, 10: 10})
            self.assert_status(Status.INVALID, replace(src, code=bytes([code, 0]) + src.code[2:]).read)
        for profile, fused in ((P311, 46), (P312, 88)):
            src = PythonCode(replace(profile, options=1), bytes([fused, 1, 83, 0]), b"", b"", 3)
            self.assert_status(Status.INVALID, src.deoptimize)

    @unittest.skipUnless(PINNED, "requires CPython 3.11.9 or 3.12.10")
    def test_installed_assembly_and_stack_transport(self):
        p = P311 if sys.version_info.minor == 11 else P312
        logical = effects = 0
        for name, op in dis.opmap.items():
            if op >= getattr(opcode, "MIN_INSTRUMENTED_OPCODE", 256):
                continue
            has_arg = op in opcode.hasarg if p == P312 else op >= 90
            for arg in (0, 1, 2, 3, 4, 7, 9, 15, 127, 255):
                for taken in (False, True):
                    pop, push = python_stack_io(p, op, arg, taken=taken)
                    self.assertEqual(push - pop,
                                     dis.stack_effect(op, arg if has_arg else None, jump=taken),
                                     (name, arg, taken))
                    effects += 1
            if name in ("CACHE", "EXTENDED_ARG", "RESERVED"):
                continue
            expected = bytes([op, 0]) + bytes(2 * dis._inline_cache_entries[op])
            i = (python_make(p, op, target=4096 + len(expected)) if op in dis.hasjrel
                 else python_make(p, op, 0 if has_arg else None))
            self.assertEqual(i.encode(4096), expected, name)
            self.assertEqual(i.mnemonic, name)
            self.assertEqual(i.operands, decode(p, expected, 4096).operands)
            logical += 1
        self.assertEqual((logical, effects), (108, 2200 if p == P311 else 2220))

    @unittest.skipUnless(PINNED, "requires CPython 3.11.9 or 3.12.10")
    def test_drop_complete_physical_runs(self):
        code = compile("x = 1\ny = 2\nz = x + y\n", "<positions>", "exec")
        src = PythonCode.from_code(code)
        runs = src.read().positions
        # Delete interior source-position runs with their words. Never run
        # the replacement code. Let CPython decode the rewritten line deltas.
        lo, hi = runs[1].start, runs[4].end
        offsets = {p: p - min(max(p - lo, 0), hi - lo) for p in range(0, len(src.code)+1, 2)}
        changed = src.remap(src.code[:lo] + src.code[hi:], offsets)
        copy = code.replace(co_code=changed.code, co_linetable=changed.locations)
        original = list(code.co_positions())
        self.assertEqual(list(copy.co_positions()), original[:lo//2] + original[hi//2:])
