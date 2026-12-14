"""Stream fault evidence through the public bindings."""
from dataclasses import replace
import unittest

import varcha as v


class StreamDiagnostics(unittest.TestCase):
    def test_partial_instruction(self):
        for method in ("batch", "scan", "scan_x86_fields"):
            decoder = v.Decoder(v.Target.X86, b"\x90\xb8\xaa", (1 << 64) - 1, final_input=False)
            self.assertIsNone(decoder.diagnose())
            with self.assertRaises(v.NeedMore) as caught:
                getattr(decoder, method)()
            self.assertEqual(len(caught.exception.partial), 1)
            self.assertEqual((caught.exception.offset, caught.exception.ip), (1, 0))
            before = decoder.cursor
            d = decoder.diagnose()
            self.assertEqual(d, v.Diagnostic(before, v.Status.MORE, b"\xb8\xaa", 3))
            self.assertEqual(decoder.cursor, before)
            decoder.feed(b"\xbb\xcc\xdd", final_input=True)
            self.assertIsNone(decoder.diagnose())
            self.assertEqual(decoder.decode().bytes, bytes.fromhex("b8aabbccdd"))
            self.assertIsNone(decoder.diagnose())
            self.assertEqual(d.evidence, b"\xb8\xaa")

    def test_stopped_iterator(self):
        decoder = v.Decoder(v.Target.ARM, bytes.fromhex("1f2003d51f20"), ip=0x1000)
        next(decoder)
        with self.assertRaises(v.VarchaError) as caught:
            next(decoder)
        d = decoder.diagnose()
        self.assertEqual((caught.exception.offset, caught.exception.ip), (4, 0x1004))
        self.assertEqual(d, v.Diagnostic(v.Cursor(0x1004, position=4),
                                         v.Status.TRUNCATED, b"\x1f\x20", 0))
        self.assertEqual(decoder.cursor, d.cursor)
        with self.assertRaises(StopIteration):
            next(decoder)

    def test_suffix_and_policy(self):
        at = v.Cursor(0x100, position=48)
        lock = b"\xf0\x90" + b"\x90" * 36
        base = v.Profile(v.Target.X86, 64)
        self.assertIsNone(v.diagnose(base, lock, at))
        strict = replace(base, options=v.profile_options(base.target)["strict-encoding"])
        self.assertEqual(v.diagnose(strict, lock, at),
                         v.Diagnostic(at, v.Status.INVALID, lock[:2], 0))
        self.assertEqual(v.diagnose(base, b"", at, final_input=False),
                         v.Diagnostic(at, v.Status.MORE, b"", 1))
        self.assertIsNone(v.diagnose(base, b"", at))
        d = v.diagnose(v.Target.ARM, b"\xff" * 32, at)
        self.assertEqual(d.evidence, b"\xff" * 4)
        aligned = v.diagnose(v.Target.ARM, b"\xff" * 32, v.Cursor(3))
        self.assertEqual((aligned.status, aligned.evidence), (v.Status.ALIGNMENT, b""))
