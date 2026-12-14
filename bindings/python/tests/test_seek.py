"""Checked seeking works across incomplete, unavailable and wrapping inputs."""
import unittest

import varcha as v


class Seek(unittest.TestCase):
    def test_seek_nonfinal_and_retry(self):
        d = v.Decoder(v.Target.X86, bytes.fromhex("90 b8 aa"), final_input=False)
        with self.assertRaises(v.NeedMore) as err:
            d.seek(2)
        self.assertEqual((err.exception.offset, err.exception.needed), (1, 3))
        self.assertEqual(d.position, 0)
        d.feed(bytes.fromhex("bb cc dd"), final_input=True)
        d.seek(6)
        for pos, status in [(2, v.Status.ALIGNMENT), (7, v.Status.RANGE), (-1, v.Status.RANGE)]:
            with self.assertRaises(v.VarchaError) as err:
                d.seek(pos)
            self.assertEqual(err.exception.status, status)
            self.assertEqual(err.exception.offset, 1 if pos == 2 else 0)
            self.assertEqual(d.position, 6)
        d.seek(1)
        self.assertEqual(next(d).bytes.hex(), "b8aabbccdd")

    def test_wrap_and_failed_iterator(self):
        for bits in (16, 32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{bits}")
            d = v.Decoder(p, bytes.fromhex("90 f0 0f 0d 08 0f"), (1 << bits) - 1)
            d.seek(5)
            self.assertEqual(d.ip, 4)
            with self.assertRaises(v.VarchaError):
                next(d)
            with self.assertRaises(StopIteration):
                next(d)
            d.seek(1)
            self.assertEqual(d.ip, 0)
            self.assertFalse(next(d).available)

    def test_a64_and_empty(self):
        empty = v.Decoder(v.Target.ARM, b"")
        empty.seek(0)
        self.assertFalse(empty.can_decode)
        d = v.Decoder(v.Target.ARM, bytes.fromhex("1f2003d5 c0035fd6 01"), (1 << 64)-4)
        d.seek(4)
        self.assertEqual(d.ip, 0)
        for pos, why, at in [(5, v.Status.ALIGNMENT, 4), (9, v.Status.TRUNCATED, 8),
                             (10, v.Status.RANGE, 0), (1 << 100, v.Status.RANGE, 0),
                             (-1, v.Status.RANGE, 0)]:
            with self.assertRaises(v.VarchaError) as err:
                d.seek(pos)
            self.assertEqual((err.exception.status, err.exception.offset), (why, at))
            self.assertEqual((d.position, d.ip), (4, 0))
        self.assertEqual(next(d).mnemonic, "ret")
