import dis
import sys
import unittest
from dataclasses import FrozenInstanceError, replace

from varcha import (
    Profile, PythonCode, PythonHandler, PythonMetadata, PythonPosition,
    Status, Target, VarchaError,
)


NOP = b"\x09\x00"
PY311 = Profile(Target.CPYTHON, 311)
PY312 = Profile(Target.CPYTHON, 312)
HOST_SUPPORTED = sys.implementation.name == "cpython" and sys.version_info[:2] in ((3, 11), (3, 12))


class CodeTables(unittest.TestCase):
    def test_explicit_foreign_profile_and_empty_tables(self):
        # RETURN_CONST was added in 3.12. A host of any version can inspect it.
        original = PythonCode(PY312, b"\x79\x01", b"", b"", 1)
        self.assertEqual(original.read(), PythonMetadata(1, (), ()))
        self.assertEqual(original.remap(NOP + original.code, {2: 4, 0: 0}).read(),
                         PythonMetadata(2, (), ()))
        with self.assertRaises(VarchaError):
            replace(original, profile=PY311).read()
        with self.assertRaises(TypeError):
            replace(original, profile=Target.CPYTHON)
        with self.assertRaises(TypeError):
            replace(original, exceptions=None)
        with self.assertRaises(OverflowError):
            replace(original, first_line=1 << 32)
        with self.assertRaises(TypeError):
            PythonCode.from_code(self.test_explicit_foreign_profile_and_empty_tables)
        if not HOST_SUPPORTED:
            with self.assertRaises(VarchaError) as err:
                PythonCode.from_code((lambda: None).__code__)
            self.assertEqual(err.exception.status, Status.PROFILE)

    def test_snapshots_and_partial_positions(self):
        raw = bytearray(NOP * 5)
        table = bytearray.fromhex("81 02 04 03")
        lines = bytearray.fromhex("80 25 f8 e8 03 d8 05 06 f8")
        original = PythonCode(PY311, raw, memoryview(table), lines, 10)
        raw[0] = table[0] = lines[0] = 0
        meta = original.read()
        self.assertEqual(meta.handlers, (PythonHandler(2, 6, 8, 1, True),))
        self.assertEqual(meta.positions[:3], (
            PythonPosition(0, 2, 10, 10, 2, 7),
            PythonPosition(2, 4, None, None, None, None),
            PythonPosition(4, 6, 9, 9, None, None),
        ))
        with self.assertRaises(FrozenInstanceError):
            meta.handlers[0].target = 0
        with self.assertRaises(FrozenInstanceError):
            original.first_line = 0
        replacement = bytearray(NOP * 6)
        moved = original.remap(replacement, {10: 12, 8: 10, 6: 8, 4: 6, 2: 2, 0: 0})
        replacement[0] = 0
        self.assertEqual(moved.read().handlers, (PythonHandler(2, 8, 10, 1, True),))
        self.assertEqual(moved.read().positions[1].end, 6)
        self.assertEqual(original.read(), meta)

    def test_original_and_replacement_validation(self):
        source = PythonCode(PY311, NOP * 5, b"\x81\x02\x04\x03", b"", 10)
        for field, value, status in (
            ("profile", Profile(Target.CPYTHON, 313), Status.PROFILE),
            ("profile", Profile.default(Target.EVM), Status.PROFILE),
            ("code", b"\x09", Status.ALIGNMENT),
            ("code", b"\x90\x00", Status.TRUNCATED),
            ("exceptions", b"\x81\x02", Status.TRUNCATED),
            ("locations", b"\xf8", Status.TRUNCATED),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(VarchaError) as err:
                replace(source, **{field: value}).read()
            self.assertEqual(err.exception.status, status)
        # The target at byte 8 would point into BINARY_OP's cache.
        bad_target = NOP * 3 + bytes.fromhex("7a 00 00 00")
        with self.assertRaises(VarchaError) as err:
            source.remap(bad_target, {0: 0, 2: 2, 6: 6, 8: 8, 10: 10})
        self.assertEqual(err.exception.status, Status.INVALID)
        with self.assertRaises(VarchaError) as err:
            PythonCode(PY311, bytes.fromhex("6e 01 7a 00 00 00"), b"", b"", 1).read()
        self.assertEqual(err.exception.status, Status.INVALID)

    def test_map_requires_all_boundaries_in_order(self):
        source = PythonCode(PY311, NOP * 5, b"\x81\x02\x04\x03", b"\xf9\xfa", 10)
        identity = {p: p for p in range(0, 12, 2)}
        for missing in identity:
            with self.subTest(missing=missing), self.assertRaises(VarchaError) as err:
                source.remap(source.code, {p: p for p in identity if p != missing})
            self.assertEqual(err.exception.status, Status.CONTEXT)
        for change, status in (
            ({6: 1}, Status.ALIGNMENT),
            ({6: 12}, Status.RANGE),
            ({6: 2}, Status.OVERLAP),
            ({4: 2, 6: 2}, Status.RANGE),
        ):
            with self.subTest(change=change), self.assertRaises(VarchaError) as err:
                source.remap(source.code, identity | change)
            self.assertEqual(err.exception.status, status)
        with self.assertRaises(OverflowError):
            source.remap(source.code, identity | {0: -1})

    @unittest.skipUnless(HOST_SUPPORTED, "requires host CPython 3.11 or 3.12")
    def test_host_dis_and_positions(self):
        def guarded(items):
            try:
                return items[0].get(
                    "field", items[1]
                )
            except (KeyError, IndexError):
                return None
            finally:
                items.clear()

        def generator(items):
            for item in items:
                yield from item

        # Exercise EXTENDED_ARG and long line/column and handler deltas.
        large = compile("try:\n" + "    n = n + 1\n" * 115
                        + "except Exception:\n    pass\n" + "\n" * 100
                        + "n = " + " " * 160 + "42", "<large>", "exec")
        for code in (guarded.__code__, generator.__code__, large):
            with self.subTest(name=code.co_name):
                snapshot = PythonCode.from_code(code)
                self.assertEqual(snapshot.profile, PY311 if sys.version_info.minor == 11 else PY312)
                info = snapshot.read()
                count = sum(i.opname != "EXTENDED_ARG" for i in dis.get_instructions(code))
                self.assertEqual(info.instructions, count)
                expected = [(e.start, e.end, e.target, e.depth, e.lasti)
                            for e in dis.Bytecode(code).exception_entries]
                self.assertEqual(info.handlers, tuple(PythonHandler(*e) for e in expected))
                positions = [(p.line, p.end_line, p.column, p.end_column)
                             for p in info.positions for _ in range(p.start, p.end, 2)]
                self.assertEqual(positions, list(code.co_positions()))
                offsets = range(0, len(snapshot.code) + 1, 2)
                self.assertEqual(snapshot.remap(snapshot.code, {p: p for p in offsets}), snapshot)
                doubled = snapshot.remap(NOP * len(snapshot.code), {p: p * 2 for p in offsets})
                # Only ask CPython to inspect the new tables. Never execute this code object.
                copy = code.replace(co_code=doubled.code, co_exceptiontable=doubled.exceptions,
                                    co_linetable=doubled.locations)
                self.assertEqual(list(copy.co_positions()), [p for p in positions for _ in range(2)])
                self.assertEqual(list(dis.Bytecode(copy).exception_entries),
                                 [(a * 2, b * 2, t * 2, d, l) for a, b, t, d, l in expected])
