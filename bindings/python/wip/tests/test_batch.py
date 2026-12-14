"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

import gc
import unittest
from varcha import Decoder, NeedMore, Profile, Status, Target, VarchaError


class BatchTest(unittest.TestCase):
    def test_limit_snapshot_and_state(self):
        for p, data in [
                (Target.X86, "62f4ec1401d87404d54889d1c3"),
                (Profile.named(Target.ARM, "t32"), "14bf080641f23423"),
                (Profile.named(Target.MIPS, "micromips32"), "000c00780200"),
                (Target.EVM, "600161ab"),
                (Target.CIL, "004501000000000000002a"),
                (Target.POWER, "ffe0282a"),
                (Target.LUA, "00000000"),
                (Target.WASM, "4101fdae01"),
                (Target.CPYTHON, "09005300")]:
            with self.subTest(p=p):
                raw = bytearray.fromhex(data)
                expected = tuple(Decoder(p, raw))
                stream = Decoder(p, raw)
                scan = Decoder(p, raw)
                raw[:] = b"\xff" * len(raw)
                self.assertEqual(stream.batch(0), ())
                self.assertEqual(scan.scan(0), ())
                full = stream.batch(1) + stream.batch(5000)
                index = scan.scan(1) + scan.scan(5000)
                self.assertEqual(stream.cursor, scan.cursor)
                self.assertEqual(stream.batch(), ())
                self.assertEqual(scan.scan(), ())
                del stream, scan
                gc.collect()
                self.assertEqual(full, expected)
                self.assertEqual(len(index), len(expected))
                for i, row in zip(full, index):
                    self.assertEqual((row.ip, row.position, row.code, row.length,
                                      row.advance, row.flow, row.available),
                                     (i.origin.ip, i.origin.position, i.code, len(i.bytes),
                                      i.advance, i.flow, i.available))
                    self.assertEqual(i.replay(), i.bytes)
