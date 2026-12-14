"""LuaJIT v2 debug and control metadata. These words are never executed."""
from dataclasses import replace
import unittest

from varcha import JitChunk, JitDebugInfo, JitDebugLocal, JitForLoop, Status, VarchaError


def sample(*, big=False, fr2=False, bitops=False, generic=False, specialized=False):
    flags = int(big) | 8 * fr2 | 16 * bitops
    order = "big" if big else "little"
    if generic:
        words = [0x80010348 if specialized else 0x80010358, 18,
                 0x03030346 if specialized else 0x03030345, 0x7FFD0352, 0x1004B]
    else:
        words = [0x8002004D, 18, 0x7FFE004F, 0x1004B]
    code = b"".join(w.to_bytes(4, order) for w in words)
    record = bytes([128 * bitops, 1, 7, 1, 0, 0, len(words), 0]) + code + b"\0\0"
    return JitChunk.parse(b"\x1bLJ\2" + bytes([flags, 0, len(record)]) + record + b"\0")


class JitDebug(unittest.TestCase):
    def test_numeric_loop_entry_and_exact_records(self):
        for big in (False, True):
            for bitops in (False, True):
                p = sample(big=big, bitops=bitops).prototype()
                self.assertIsNone(p.debug_info())
                info = JitForLoop(0, 4, 0, False, False, 0, 4, 8, 12)
                self.assertEqual(p.for_loop(0), info)
                self.assertEqual(p.for_loop(8), info)
                self.assertFalse(info.generic)
                self.assertEqual(info.registers, range(4))
                for span in (255, 256, 65535, 65536):
                    records = (JitDebugLocal(b"a", 0, 5), JitDebugLocal(b"(for index)", 1, 4, True),
                               JitDebugLocal(b"i", 2, 3))
                    debug = JitDebugInfo(3, span, (3, 3 + span, 4, 5), (b"name",), records)
                    original = p.rewrite_with_debug(p.code, debug)
                    q = original.prototype()
                    self.assertEqual(q.debug_info(), debug)
                    self.assertEqual(q.locals[0].start, q.locals[1].start)
                    self.assertEqual((q.upvalues[0].name, q.lines), (b"name", debug.lines))
                    empty = q.splice_with_debug(4, 8, b"", ()).prototype()
                    self.assertEqual(empty.for_loop(0).step, 4)
                    self.assertEqual(empty.debug_info().locals[2], JitDebugLocal(b"i", 2, 2))
                    self.assertEqual(empty.splice_with_debug(4, 4, q.code[4:8], [3 + span]), original)

    def test_iterator_frame_and_specialization(self):
        for fr2 in (False, True):
            for specialized in (False, True):
                p = sample(fr2=fr2, generic=True, specialized=specialized).prototype()
                info = p.for_loop(0)
                self.assertEqual(info, JitForLoop(0, 6 + fr2, 2, specialized, fr2, 0, 4, 8, 16))
                self.assertEqual(p.for_loop(8), p.for_loop(12))
                self.assertTrue(info.generic)
                with self.assertRaises(VarchaError):
                    p.splice_with_debug(12, 12, b"", ())
                with self.assertRaises(VarchaError):
                    p.for_loop(4)
                with self.assertRaises(OverflowError):
                    p.for_loop(-1)
                moved = p.splice_with_debug(4, 4, p.code[4:8], ()).prototype()
                self.assertEqual(moved.for_loop(0), replace(info, step=12, exit=20))

    def test_invalid_shapes_and_names(self):
        p = sample().prototype()
        debug = JitDebugInfo(3, 4, (3, 4, 4, 5), (b"uv",), (JitDebugLocal(b"x", 2, 4),))
        for bad in (replace(debug, lines=(1, 4, 4, 5)), replace(debug, lines=(5,)),
                    replace(debug, upvalue_names=()), replace(debug, upvalue_names=(b"x\0y",)),
                    replace(debug, locals=(JitDebugLocal(b"\x03reserved", 1, 2),)),
                    replace(debug, locals=(JitDebugLocal(b"", 1, 3),)),
                    replace(debug, locals=(JitDebugLocal(b"x", 1, 2, True),)),
                    replace(debug, locals=(JitDebugLocal(b"x", 4, 6),))):
            with self.assertRaises(VarchaError):
                p.rewrite_with_debug(p.code, bad)
        with self.assertRaises(OverflowError):
            p.rewrite_with_debug(p.code, replace(debug, first_line=1 << 64))
        q = p.rewrite_with_debug(p.code, debug).prototype()
        with self.assertRaises(VarchaError) as err:
            q.splice_with_debug(0, len(q.code), q.code[-4:], [4])
        self.assertEqual(err.exception.status, Status.CONTEXT)
        with self.assertRaises(VarchaError):
            q.splice_with_debug(4, 4, q.code[4:8], ())
        stripped = JitChunk.parse(bytes.fromhex("1b4c4a020a0b020001000000014b00010000")).prototype()
        with self.assertRaises(VarchaError):
            stripped.rewrite_with_debug(stripped.code, JitDebugInfo(1, 1, (1,), (), ()))
