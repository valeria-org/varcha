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

    def test_more_and_retry(self):
        for method in ("batch", "scan"):
            d = Decoder(Target.X86, b"\x90\xeb", 0x1000, final_input=False)
            with self.assertRaises(NeedMore) as err:
                getattr(d, method)()
            self.assertEqual((err.exception.offset, err.exception.needed), (1, 1))
            self.assertEqual(len(err.exception.partial), 1)
            self.assertEqual((d.ip, d.position), (0x1001, 1))
            d.feed(b"\0", final_input=True)
            self.assertEqual(len(getattr(d, method)()), 1)
            self.assertEqual((d.ip, d.position), (0x1003, 3))

    def test_failing_position(self):
        d = Decoder(Target.X86, b"\x90\xc3\xeb")
        with self.assertRaises(VarchaError) as err:
            d.batch()
        self.assertEqual((err.exception.status, err.exception.offset), (Status.TRUNCATED, 2))
        self.assertEqual([i.mnemonic for i in err.exception.partial], ["nop", "ret"])
        self.assertEqual(d.position, 2)
        with self.assertRaises(OverflowError):
            d.scan(-1)
        self.assertEqual(d.position, 2)
