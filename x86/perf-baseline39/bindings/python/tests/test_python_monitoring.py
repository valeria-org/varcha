"""Instrument only fresh compiler output. Never call the inspected functions."""
import dis
import opcode
import sys
import unittest
from dataclasses import replace

from varcha import (Decoder, Operand, Profile, PythonCode, PythonEvent, Status, Target, VarchaError,
                    decode, profile_options, python_deoptimize, python_deoptimize_stream,
                    python_make, python_monitoring_event, python_opcode, python_resolve_monitoring,
                    python_stack_io)

P = Profile(Target.CPYTHON, 312, 3)


class Monitoring(unittest.TestCase):
    def assert_status(self, expected, fn, *args):
        with self.assertRaises(VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, expected)

    def test_profile_and_known_unknowns(self):
        self.assertEqual(Profile.named(Target.CPYTHON, "cpython312-monitored"), P)
        self.assertEqual(profile_options(Target.CPYTHON)["monitoring"], 2)
        self.assertEqual(sum(python_opcode(P, n) is not None for n in range(256)), 193)
        for option in (0, 1):
            ordinary = replace(P, options=option)
            self.assertIsNone(python_opcode(ordinary, 237))
            self.assertIsNone(python_opcode(ordinary, 254))
        self.assertIsNone(python_opcode(P, 255))
        self.assertIsNone(python_monitoring_event(P, 88, 0))
        self.assertEqual(python_monitoring_event(P, 240, 0), PythonEvent.PY_START)
        self.assertEqual(python_monitoring_event(P, 240, 2), PythonEvent.PY_RESUME)
        for code in (253, 254):
            word = python_opcode(P, code)
            self.assertIsNone(word.baseline)
            self.assertIsNone(word.baseline_name)
            self.assertIsNone(word.cache_words)
            self.assertEqual(word.fields, ())
            self.assertIsNone(python_stack_io(P, code))
            self.assert_status(Status.CONTEXT, decode, P, bytes([code, 1]))
            self.assert_status(Status.CONTEXT, python_deoptimize_stream, P, bytes([code, 1]))
        self.assert_status(Status.PROFILE, python_opcode, replace(P, mode=311), 237)
        self.assert_status(Status.PROFILE, python_opcode, replace(P, options=2), 237)
        self.assert_status(Status.UNSUPPORTED, python_monitoring_event, P, 255, 0)

    def test_fixed_mapping_and_edits(self):
        raw = bytes([248, 1, 254, 253])
        i = decode(P, raw, 0x1000)
        self.assertEqual(i.format(), "INSTRUMENTED_FOR_ITER 0x1006")
        self.assertEqual(i.replay(), raw)
        self.assertEqual(i.operands, (Operand.target(0x1006),))
        self.assertEqual(python_opcode(P, i.code).cache_words, 1)
        self.assertEqual(python_stack_io(P, i.code, 1, taken=True), (0, 1))
        self.assert_status(Status.CONTEXT, python_make, P, 241, 1)
        self.assert_status(Status.CONTEXT, i.encode, 0x2000)
        self.assert_status(Status.CONTEXT, python_deoptimize,
                           replace(i, operands=(Operand.target(0x1008),)))
        plain = python_deoptimize(i)
        self.assertEqual(plain.code, 93)
        self.assertEqual(plain.encode(), bytes([93, 1, 0, 0]))
        self.assertEqual(plain.encode(0x1002), bytes([93, 0, 0, 0]))

    def test_context_and_cache_separation(self):
        raw = bytes([254, 1, 253, 0, 241, 1, 253, 3, 254, 5, 255, 255, 242, 1])
        baseline = bytes([144, 1, 100, 0, 171, 1, 0, 0, 0, 0, 0, 0, 83, 1])
        resolved = baseline[:4] + raw[4:]
        snapshot = PythonCode(P, raw, b"", b"", 3)
        self.assert_status(Status.CONTEXT, snapshot.read)
        self.assert_status(Status.CONTEXT, snapshot.deoptimize)
        self.assert_status(Status.CONTEXT, snapshot.resolve_monitoring)
        self.assertEqual(snapshot.resolve_monitoring(baseline).code, resolved)
        self.assertEqual(python_resolve_monitoring(P, raw, baseline), resolved)
        for invalid in [baseline[:-2], baseline[:-1] + b"\x02", baseline[:-2] + b"\x09\x01"]:
            self.assert_status(Status.CONTEXT, python_resolve_monitoring, P, raw, invalid)
        snap = replace(snapshot, baseline=bytearray(baseline))
        self.assertEqual(snap.read().instructions, 3)
        self.assertEqual(snap.code, raw)
        self.assertEqual(snap.deoptimize().code, baseline)
        self.assert_status(Status.CONTEXT, snap.remap, baseline, {0: 0, 14: 14})
        self.assert_status(Status.CONTEXT, snap.splice, 0, 0, b"\x09\0")

    def test_capture_on_matching_interpreter(self):
        co = compile("x = f(a) if a is not None else g(b)", "fixture.py", "exec")
        if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
            with self.assertRaises(VarchaError) as err:
                PythonCode.from_code(co, monitored=True)
            self.assertEqual(err.exception.status, Status.PROFILE)
            return
        monitor = sys.monitoring
        tool = next(n for n in range(6) if monitor.get_tool(n) is None)
        monitor.use_tool_id(tool, "Varcha static inspection")
        try:
            monitor.set_local_events(tool, co, monitor.events.CALL | monitor.events.PY_RETURN |
                                     monitor.events.LINE | monitor.events.INSTRUCTION)
            snap = PythonCode.from_code(co, monitored=True)
            self.assertEqual(snap.code, co._co_code_adaptive)
            self.assertEqual(snap.baseline, co.co_code)
        finally:
            monitor.set_local_events(tool, co, 0)
            monitor.free_tool_id(tool)
        base = PythonCode.from_code(co)
        self.assertEqual(snap.read(), base.read())
        self.assertEqual(snap.deoptimize(), base)
        groups = list(Decoder(P, snap.resolve_monitoring().code))
        reference = list(dis.get_instructions(co))
        self.assertEqual(len(groups), len(reference))
        for ins, row in zip(groups, reference, strict=True):
            physical = snap.code[row.offset]
            self.assertEqual(python_opcode(P, physical).name, opcode.opname[physical])
            self.assertEqual(python_deoptimize(ins).code, row.opcode)
            if physical in (253, 254):
                self.assertIn(python_monitoring_event(P, physical, snap.code[row.offset+1]),
                              (monitor.events.INSTRUCTION, monitor.events.LINE))
        self.assertIn(253, snap.code[::2])
        self.assertIn(254, snap.code[::2])
