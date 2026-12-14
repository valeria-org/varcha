"""Independent compiler and disassembly comparisons. Never execute inspected objects."""
import dis
import sys
import unittest
from dataclasses import replace
from types import CodeType

from varcha import Profile, PythonCode, Status, Target, VarchaError


NOP = b"\x09\x00"


def guarded(count):
    source = ("def test(seq):\n"
              "    try:\n"
              "        for x in seq:\n" + "            x = x\n" * count +
              "    except LookupError:\n"
              "        return None\n")
    program = compile(source, "<splice>", "exec", dont_inherit=True)
    return next(c for c in program.co_consts if isinstance(c, CodeType))


def loads(code):
    return [op.offset for op in dis.get_instructions(code)
            if op.opname == "LOAD_FAST" and op.argval == "x"]


def with_code(code, result):
    return code.replace(co_code=result.code, co_exceptiontable=result.exceptions,
                        co_linetable=result.locations)


class SpliceTests(unittest.TestCase):
    @unittest.skipUnless(sys.implementation.name == "cpython" and
                         sys.version_info[:2] in ((3, 11), (3, 12)), "requires CPython 3.11 or 3.12")
    def test_inlined_generator_return_offset(self):
        source = ("def test(seq):\n"
                  "    try:\n"
                  "        yield from seq\n"
                  "    finally:\n"
                  "        pass\n")
        mod = compile(source, "<generator>", "exec", dont_inherit=True)
        code = next(c for c in mod.co_consts if isinstance(c, CodeType))
        old = PythonCode.from_code(code, adaptive=True).deoptimize()
        self.assertEqual(old, PythonCode.from_code(code))
        send = next(i for i in dis.get_instructions(code) if i.opname == "SEND")
        cut = send.argval
        for words in (65535, 65536):
            padding = NOP * (words - send.arg)
            if words > 65535 and sys.version_info.minor == 12:
                with self.assertRaises(VarchaError) as caught:
                    old.splice(cut, cut, padding)
                self.assertEqual(caught.exception.status, Status.RANGE)
                continue
            grown = old.splice(cut, cut, padding)
            new = with_code(code, grown)
            op = next(i for i in dis.get_instructions(new) if i.opname == "SEND")
            self.assertEqual(op.arg, words)
            self.assertEqual(grown.code[op.argval:], old.code[cut:])
            start = op.argval - len(padding)
            restored = grown.splice(start, op.argval, b"")
            self.assertEqual(restored.code, old.code)
            self.assertEqual(restored.exceptions, old.exceptions)
            self.assertEqual(list(with_code(code, restored).co_positions()), list(code.co_positions()))

    @unittest.skipUnless(sys.implementation.name == "cpython" and
                         sys.version_info[:2] in ((3, 11), (3, 12)), "requires CPython 3.11 or 3.12")
    def test_compiled_large_loop_with_prefixed_destinations(self):
        # A backward edge targets the widened FOR_ITER group. A conditional
        # targets the first prefix of a high-index local. Neither may land
        # on an opcode or intermediate prefix when its width changes.
        def guarded_locals(count):
            source = ("def test(xs, y):\n" +
                      "".join(f"    v{i} = None\n" for i in range(260)) +
                      "    try:\n"
                      "        for item in xs:\n"
                      "            if item:\n" + "                y = y\n" * count +
                      "            else:\n"
                      "                return (v259, y)\n"
                      "    except LookupError:\n"
                      "        return (v257, y)\n")
            mod = compile(source, "<large>", "exec", dont_inherit=True)
            return next(c for c in mod.co_consts if isinstance(c, CodeType))

        count = 32768
        small, large = guarded_locals(2), guarded_locals(count)
        baseline = PythonCode.from_code(small, adaptive=True).deoptimize()
        full = PythonCode.from_code(large, adaptive=True).deoptimize()
        self.assertEqual(baseline, PythonCode.from_code(small))
        self.assertEqual(full, PythonCode.from_code(large))
        a, b = [i.offset for i in dis.get_instructions(small)
                if i.opname == "LOAD_FAST" and i.argval == "y"][:2]
        padding = baseline.code[a:b] * (count - 2)
        grown = baseline.splice(b, b, padding)
        self.assertEqual(grown.code, full.code)
        self.assertEqual(grown.exceptions, full.exceptions)
        new = with_code(small, grown)
        loop, cond, back = [op for op in dis.get_instructions(new) if op.opcode in dis.hasjrel][:3]
        self.assertEqual(loop.opname, "FOR_ITER")
        self.assertGreater(loop.arg, 65535)
        self.assertEqual(loop.offset - back.argval, 4)
        self.assertEqual(new.co_code[cond.argval], dis.opmap["EXTENDED_ARG"])
        self.assertEqual(list(dis.Bytecode(new).exception_entries),
                         list(dis.Bytecode(large).exception_entries))
        snapshot = PythonCode.from_code(new, adaptive=True)
        self.assertEqual(snapshot.deoptimize(), grown)
        if sys.version_info.minor == 12:
            # Only FOR_ITER_GEN has the SHRT_MAX specializer guard.
            # Inspect copies of the byte string without installing them.
            for name in ("FOR_ITER_LIST", "FOR_ITER_TUPLE", "FOR_ITER_RANGE", "FOR_ITER_GEN"):
                raw = bytearray(snapshot.code)
                raw[loop.offset] = dis._all_opmap[name]
                variant = replace(snapshot, code=bytes(raw))
                if name == "FOR_ITER_GEN":
                    with self.assertRaises(VarchaError) as caught:
                        variant.deoptimize()
                    self.assertEqual(caught.exception.status, Status.RANGE)
                else:
                    self.assertEqual(variant.deoptimize(), grown)

        # Check both removal of independently compiled words and a position
        # round trip through the artificial no-position run and new prefixes.
        start = next(i.offset for i in dis.get_instructions(new)
                     if i.opname == "LOAD_FAST" and i.argval == "y") + b - a
        end = start + len(padding)
        self.assertEqual(list(new.co_positions())[start // 2:end // 2],
                         [(None,) * 4] * (len(padding) // 2))
        for obj in (full, grown):
            tiny = obj.splice(start, end, b"")
            self.assertEqual(tiny.code, baseline.code)
            self.assertEqual(tiny.exceptions, baseline.exceptions)
            if obj is grown:
                self.assertEqual(list(with_code(small, tiny).co_positions()),
                                 list(small.co_positions()))

    @unittest.skipUnless(sys.implementation.name == "cpython" and
                         sys.version_info[:2] in ((3, 11), (3, 12)), "requires CPython 3.11 or 3.12")
    def test_guarded_loop_recompilations(self):
        small = guarded(2)
        original = PythonCode.from_code(small)
        a, b = loads(small)
        assignment = small.co_code[a:b]
        self.assertEqual(original.splice(b, b, b""), original)
        for count in (3, 28, 29, 30, 31, 32, *range(120, 132), 256, 521):
            with self.subTest(count=count):
                large = guarded(count)
                sites = loads(large)
                u, v = sites[1], sites[-1]
                grown = original.splice(b, b, assignment * (count - 2))
                self.assertEqual(grown.code, large.co_code)
                self.assertEqual(grown.exceptions, large.co_exceptiontable)
                copy = with_code(small, grown)
                self.assertEqual(list(dis.Bytecode(copy).exception_entries),
                                 list(dis.Bytecode(large).exception_entries))
                artificial = list(copy.co_positions())[u // 2:v // 2]
                self.assertEqual(artificial, [(None,) * 4] * ((v - u) // 2))
                reduced = PythonCode.from_code(large).splice(u, v, b"")
                self.assertEqual(reduced.code, small.co_code)
                self.assertEqual(reduced.exceptions, small.co_exceptiontable)
                restored = with_code(small, grown.splice(u, v, b""))
                self.assertEqual(restored.co_code, small.co_code)
                self.assertEqual(list(restored.co_positions()), list(small.co_positions()))

    def test_whole_groups_and_target_errors(self):
        for version in (311, 312):
            p = Profile(Target.CPYTHON, version)
            src = PythonCode(p, bytes([110, 0, 144, 1, 100, 1, 83, 0]), b"", b"\xfb", 1)
            larger = src.splice(2, 2, memoryview(NOP * 256))
            self.assertEqual(larger.code, bytes([144, 1, 110, 0]) + NOP * 256 + src.code[2:])
            self.assertEqual(larger.read().instructions, 259)
            for start, end, new, error in (
                (4, 4, NOP, Status.CONTEXT),
                (2, 6, b"", Status.CONTEXT),
                (0, 2, bytes([110, 0]), Status.RANGE),
                (2, 6, bytes([116, 0]), Status.TRUNCATED),
                (0, 1, NOP, Status.ALIGNMENT),
                (0, 10, b"", Status.RANGE),
            ):
                with self.assertRaises(VarchaError) as caught:
                    src.splice(start, end, new)
                self.assertEqual(caught.exception.status, error)
            with self.assertRaises(OverflowError):
                src.splice(-1, 2, b"")
            self.assertEqual(src.splice(0, 8, b""), PythonCode(p, b"", b"", b"", 1))
            self.assertEqual(PythonCode(p, b"", b"", b"", 1).splice(0, 0, NOP).code, NOP)

    def test_adaptive_requires_conversion(self):
        for version in (311, 312):
            src = PythonCode(Profile(Target.CPYTHON, version, 1), NOP, b"", b"\xf8", 1)
            with self.assertRaises(VarchaError) as caught:
                src.splice(0, 0, NOP)
            self.assertEqual(caught.exception.status, Status.CONTEXT)
            self.assertEqual(src.deoptimize().splice(0, 0, NOP).code, NOP * 2)
