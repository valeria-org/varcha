"""Inspect specialized snapshots without executing any of the inspected code."""
from dataclasses import replace
import dis
import opcode
import sys
import unittest

from varcha import (Cursor, Operand, Profile, PythonCacheField, PythonCode,
                    Status, Target, VarchaError, decode, python_deoptimize,
                    python_deoptimize_stream, python_opcode, step)


A311 = Profile(Target.CPYTHON, 311, 1)
A312 = Profile(Target.CPYTHON, 312, 1)
HOST_SUPPORTED = sys.implementation.name == "cpython" and sys.version_info[:2] in ((3, 11), (3, 12))


class AdaptiveCode(unittest.TestCase):
    def assert_status(self, status, fn, *args):
        with self.assertRaises(VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_physical_slots_and_cache_metadata(self):
        for p, count in ((A311, 181), (A312, 175)):
            self.assertEqual(p, Profile.named(Target.CPYTHON, f"cpython{p.mode}-adaptive"))
            known = [op for i in range(256) if (op := python_opcode(p, i))]
            self.assertEqual(len(known), count)
            for op in known:
                base = python_opcode(Profile(Target.CPYTHON, p.mode), op.baseline)
                self.assertEqual(op.baseline_name, base.name)
                self.assertEqual(op.fields, base.fields)
                self.assertEqual(op.cache_words, sum(f.words for f in op.fields))
        method = python_opcode(A311, 58)
        self.assertEqual((method.name, method.baseline, method.cache_words),
                         ("LOAD_METHOD_MODULE", 160, 10))
        self.assertEqual(method.fields[-1], PythonCacheField("descr", 4))
        self.assertEqual(python_opcode(A312, 58).baseline_name, "COMPARE_OP")
        self.assertIsNone(python_opcode(A312, 254))
        self.assertIsNone(python_opcode(Profile(Target.CPYTHON, 312), 58))
        self.assert_status(Status.PROFILE, python_opcode, Profile(Target.CPYTHON, 312, 7), 9)
        with self.assertRaises(OverflowError):
            python_opcode(A311, 256)

    def test_preserve_width_replay_and_edit_after_conversion(self):
        raw = bytes.fromhex("22 00 22 01 30 03 aa bb ff ff 22 00 00 02 00 05")
        original, _ = step(A311, raw, Cursor(0x1000, 0, 0, 10))
        self.assertEqual(original.replay(), raw)
        self.assertEqual(str(original), "LOAD_GLOBAL_BUILTIN NULL + #129")
        self.assert_status(Status.CONTEXT, original.encode)
        self.assert_status(Status.CONTEXT, original.encode, 0x1002)
        plain = python_deoptimize(original)
        self.assertEqual(plain.profile, Profile(Target.CPYTHON, 311))
        self.assertEqual(plain.origin, original.origin)
        self.assertEqual(plain.opcode_offset, 4)
        self.assertEqual(plain.replay(), bytes([144, 0, 144, 1, 116, 3]) + bytes(10))
        self.assertEqual(plain.encode(), python_deoptimize_stream(A311, raw, original.ip))
        self.assertEqual(plain.with_operand(0, Operand.index(0)).encode(),
                         bytes([144, 0, 144, 0, 116, 1]) + bytes(10))
        for stale in (original.with_operand(0, Operand.index(9)), original.edit(code=55),
                      replace(original, opcode_offset=0), replace(original, advance=2)):
            self.assert_status(Status.CONTEXT, python_deoptimize, stale)
        self.assert_status(Status.PROFILE, python_deoptimize, plain)

    def test_stream_and_jump_with_cache(self):
        raw = bytearray.fromhex("3e 01 ff fe 09 00 04 00 53 00")
        expected = bytes.fromhex("5d 01 00 00 09 00 04 00 53 00")
        i = decode(A312, raw)
        self.assertEqual(i.operands, (Operand.target(6),))
        owned = PythonCode(A312, raw, b"", b"", 3)
        raw[1] = 9
        self.assertEqual(owned.read().instructions, 4)
        self.assertEqual(owned.deoptimize().code, expected)
        self.assertEqual(python_deoptimize_stream(A312, owned.code), expected)
        self.assertEqual(python_deoptimize(i).encode(2), bytes([93, 0, 0, 0]))
        self.assert_status(Status.CONTEXT, owned.remap, owned.code, {0: 0, 10: 10})
        self.assert_status(Status.RANGE, replace(owned, code=raw).deoptimize)
        self.assert_status(Status.TRUNCATED, python_deoptimize_stream, A312, raw[:3])
        self.assert_status(Status.UNSUPPORTED, python_deoptimize_stream, A312, bytes([254, 0]))
        self.assert_status(Status.ALIGNMENT, python_deoptimize_stream, A312, b"", 1)
        self.assertEqual(python_deoptimize_stream(A312, b""), b"")

    @unittest.skipUnless(HOST_SUPPORTED, "requires CPython 3.11 or 3.12")
    def test_host_disassembly_and_snapshot(self):
        co = vars(sys.modules["_frozen_importlib"])["_find_and_load_unlocked"].__code__
        snapshot = PythonCode.from_code(co, adaptive=True)
        baseline = PythonCode.from_code(co)
        self.assertEqual(snapshot.deoptimize(), baseline)
        self.assertEqual(snapshot.read(), baseline.read())
        for ins in dis.get_instructions(co, adaptive=True):
            info = python_opcode(snapshot.profile, ins.opcode)
            self.assertEqual(ins.opname, info.name)
            self.assertEqual(info.baseline, dis._deoptop(ins.opcode))
            self.assertEqual(info.cache_words, opcode._inline_cache_entries[info.baseline])
            self.assertEqual([(f.name, f.words) for f in info.fields],
                             list(opcode._cache_format.get(info.baseline_name, {}).items()))
