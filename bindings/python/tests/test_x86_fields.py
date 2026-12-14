"""Compact x86 offsets through the package's public stream API."""
from dataclasses import FrozenInstanceError, replace
import unittest
from unittest.mock import patch

import varcha as v
from varcha import _abi


def collect(method):
    try:
        return method(), None
    except v.VarchaError as exc:
        return exc.partial, (exc.status, exc.offset, exc.needed)


def spans(row):
    return (row.prefix_len, row.opcode, row.modrm, row.sib, row.displacement,
            row.immediate, row.immediate2)


class X86FieldScan(unittest.TestCase):
    def test_compressed_offset_and_no_retained_source(self):
        source = bytearray.fromhex("62 f1 7d 48 70 40 fe e4")
        insn = v.decode(v.Target.X86, source)
        self.assertEqual(insn.operands[1].value.displacement, -128)
        row, = v.Decoder(v.Target.X86, source).scan_x86_fields()
        source[:] = b""
        with patch.object(_abi, "lib", side_effect=AssertionError("unexpected native call")):
            self.assertIsInstance(row, v.X86FieldSummary)
            self.assertIsInstance(row, v.Summary)
            self.assertEqual(spans(row), (4, (4, 1), 5, None, (6, 1), (7, 1), None))
            self.assertEqual((row.position, row.length, row.ip, row.modifiers),
                             (0, 8, 0, insn.modifiers))
            with self.assertRaises(FrozenInstanceError):
                row.modifiers = 1

    def test_order_and_retry(self):
        d = v.Decoder(v.Target.X86, bytes.fromhex("90 c8 34"), 0xffff, final_input=False)
        self.assertEqual(d.scan_x86_fields(0), ())
        self.assertEqual(d.position, 0)
        with self.assertRaises(v.NeedMore) as caught:
            d.scan_x86_fields()
        nop, = caught.exception.partial
        self.assertEqual((caught.exception.offset, caught.exception.needed, d.position), (1, 1, 1))
        self.assertEqual(nop.opcode, (0, 1))
        d.feed(bytes.fromhex("12 04 f0 0f 0d 08 90"), final_input=True)
        enter, = d.scan_x86_fields(1)
        self.assertEqual((enter.ip, enter.immediate, enter.immediate2),
                         (0x10000, (1, 2), (3, 1)))
        locked, = d.scan_x86_fields(1)
        self.assertFalse(locked.available)
        self.assertEqual((locked.position, locked.prefix_len, locked.opcode, locked.modrm),
                         (5, 1, (2, 1), 3))
        self.assertEqual(d.decode().mnemonic, "nop")
        self.assertEqual(d.scan_x86_fields(), ())
        d.seek(1)
        self.assertEqual(d.scan_x86_fields(1), (enter,))

    def test_all_splits_and_modes(self):
        for name, raw in (
                ("x86-16", "90 8b 86 12 34 9a 23 01 44 00"),
                ("x86-16-early", "0f 90 eb 02"),
                ("x86-32", "90 67 8b 06 34 12 9a 23 01 02 00 44 00"),
                ("x86-64", "90 66 0f 1f 84 00 00 00 00 00 62 f1 7d 48 70 40 fe e4"),
                ("x86-64", "90 0f 84 78 56 34 12 c8 01 00 02")):
            p = v.Profile.named(v.Target.X86, name)
            data = bytes.fromhex(raw)
            for cut in range(len(data) + 1):
                for final in (False, True):
                    with self.subTest(name=name, cut=cut, final=final):
                        full, indexed = (v.Decoder(p, data[:cut], (1 << p.mode) - 1,
                                                   final_input=final) for _ in range(2))
                        expected, error = collect(full.batch)
                        rows, status = collect(indexed.scan_x86_fields)
                        self.assertEqual((status, indexed.cursor), (error, full.cursor))
                        if cut == len(data):
                            self.assertIsNone(error)
                        for row, item in zip(rows, expected, strict=True):
                            self.assertEqual(spans(row), spans(item.x86_details()))
                            self.assertEqual((row.ip, row.position, row.code, row.length, row.flow,
                                              row.advance, row.modifiers, row.available),
                                             (item.ip, item.origin.position, item.code, len(item.bytes),
                                              item.flow, item.advance, item.modifiers, item.available))

    def test_rejection_preserves_cursor(self):
        arm = v.Decoder(v.Target.ARM, bytes(4096))
        for limit in (0, 1, 4096):
            with self.assertRaises(v.VarchaError) as caught:
                arm.scan_x86_fields(limit)
            self.assertEqual((caught.exception.status, caught.exception.partial, arm.position),
                             (v.Status.UNSUPPORTED, (), 0))
        p = v.Profile.default(v.Target.X86)
        strict = replace(p, options=p.options | v.profile_options(p.target)["strict-encoding"])
        for profile, data in ((strict, bytes.fromhex("90 f0 0f 0d 08")), (p, b"\x90" + b"\x66" * 15)):
            fields = v.Decoder(profile, data)
            rows, failure = collect(fields.scan_x86_fields)
            self.assertEqual(failure, collect(v.Decoder(profile, data).scan)[1])
            self.assertIsNotNone(failure)
            self.assertEqual((fields.position, len(rows)), (1, 1))
