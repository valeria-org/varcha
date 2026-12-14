"""Check A64 MOVPRFX verdicts and emission against the LLVM examples in MOVPRFX.md."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v

Kind = v.ArmMovprfxKind
Verdict = v.ArmMovprfxVerdict
Reason = v.ArmMovprfxViolation
Policy = v.ArmSvePolicy
ZERO = Kind(32, Policy.ZERO, 3)
ADD = 0x04800D04
PAIR = bytes.fromhex("e42c9004 040d8004")


class Movprfx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = v.Profile.named(v.Target.ARM, "a64-sve")
        cls.base = v.Profile.named(v.Target.ARM, "a64")

    def read(self, word, ip=0x104):
        return v.decode(self.p, word.to_bytes(4, "little"), ip)

    def rejected(self, expected, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, expected)

    def test_build(self):
        dst = v.arm_z(4)
        add = v.arm_sve_make(self.p, v.ArmSveKind.ADD_MERGE.form(32), dst, v.arm_p(3),
                             dst, v.arm_z(8), ip=0x104)
        for kind, raw in ((ZERO, "e42c9004"), (Kind(32, Policy.MERGE, 3), "e42c9104"),
                          (Kind(), "e4bc2004")):
            with self.subTest(kind=kind):
                prefix = v.arm_movprfx_make(self.p, kind, 4, 7, ip=0x100)
                self.assertEqual((prefix.mnemonic, prefix.ip, prefix.bytes, prefix.encode()),
                                 ("movprfx", 0x100, b"", bytes.fromhex(raw)))
                pair = v.arm_movprfx_prepend(kind, 7, add)
                self.assertEqual(pair, (prefix, add))
                self.assertIs(pair[1], add)
                self.assertEqual(v.arm_movprfx_query(*pair),
                                 v.ArmMovprfxInfo(Verdict.COMPATIBLE, Reason.NONE, None))
                self.assertEqual(v.arm_movprfx_encode_pair(*pair), bytes.fromhex(raw) + PAIR[4:])
        wrap = v.arm_movprfx_prepend(ZERO, 7, self.read(ADD, 0))
        self.assertEqual(wrap[0].ip, (1 << 64) - 4)
        self.assertEqual(v.arm_movprfx_encode_pair(*wrap), PAIR)

    def test_violations(self):
        for head, tail, reason, slot in (
            (0x04902CE4, 0x04A80084, Reason.FOLLOWER, None),
            (0x04902CE4, 0x05930424, Reason.FOLLOWER, None),  # zeroing CPY
            (0x0420BCE4, 0x05930424, Reason.FOLLOWER, None),
            (0x04902CE5, ADD, Reason.DESTINATION, None),
            (0x04902CE4, 0x65A40CC4, Reason.SOURCE_OVERLAP, 3),
            (0x0420BCE4, 0x05B43884, Reason.SOURCE_OVERLAP, 1),
            (0x04902CE4, 0x25A0C024, Reason.UNPREDICATED_REQUIRED, None),
            (0x049028E4, ADD, Reason.PREDICATE, None),
            (0x04502CE4, ADD, Reason.ELEMENT_SIZE, None),
        ):
            with self.subTest(reason=reason, slot=slot):
                pair = self.read(head, 0x100), self.read(tail)
                self.assertEqual(v.arm_movprfx_query(*pair),
                                 v.ArmMovprfxInfo(Verdict.REJECTED, reason, slot))
                self.rejected(v.Status.CONTEXT, v.arm_movprfx_encode_pair, *pair)
        self.rejected(v.Status.CONTEXT, v.arm_movprfx_prepend, ZERO, 7, self.read(0x25A0C024))

    def test_outside_sve(self):
        prefix = v.arm_movprfx_make(self.p, Kind(), 4, 7, ip=0x100)
        consumer = self.read(0xD4200000)  # BRK
        self.assertEqual(v.arm_movprfx_query(prefix, consumer),
                         v.ArmMovprfxInfo(Verdict.UNVERIFIED, Reason.NONE, None))
        self.rejected(v.Status.UNSUPPORTED, v.arm_movprfx_encode_pair, prefix, consumer)

    def test_fcvtnt(self):
        p = v.Profile.named(v.Target.ARM, "a64-sve2")
        p = replace(p, options=p.options | v.profile_options(v.Target.ARM)["fp8"])
        prefix = v.arm_movprfx_make(p, Kind(), 4, 7, ip=0x100)
        consumer = v.decode(p, bytes.fromhex("443c0a65"), 0x104)  # fcvtnt z4.b,{z2.s,z3.s}
        self.assertEqual(v.arm_movprfx_query(prefix, consumer),
                         v.ArmMovprfxInfo(Verdict.REJECTED, Reason.FOLLOWER, None))
        self.rejected(v.Status.CONTEXT, v.arm_movprfx_encode_pair, prefix, consumer)
        self.rejected(v.Status.CONTEXT, v.arm_movprfx_prepend, Kind(), 7, consumer)
        self.assertEqual(consumer.encode(), consumer.bytes)
        for dst in (2, 3):
            head = v.arm_movprfx_make(p, Kind(), dst, 7, ip=0x100)
            edited = consumer.with_operand(0, v.arm_z(dst))
            self.assertEqual(v.arm_movprfx_query(head, edited),
                             v.ArmMovprfxInfo(Verdict.REJECTED, Reason.SOURCE_OVERLAP, 1))
            self.rejected(v.Status.CONTEXT, v.arm_movprfx_encode_pair, head, edited)

    def test_edited_pair(self):
        head, add = self.read(0x04902CE4, 0x100), self.read(ADD)
        other = add.with_operand(3, v.arm_z(9))
        self.assertEqual(v.arm_movprfx_encode_pair(head, other), bytes.fromhex("e42c9004 240d8004"))
        self.assertEqual(other.bytes, PAIR[4:])
        overlap = add.with_operand(3, v.arm_z(4))
        self.assertEqual(v.arm_movprfx_query(head, overlap),
                         v.ArmMovprfxInfo(Verdict.REJECTED, Reason.SOURCE_OVERLAP, 3))
        self.rejected(v.Status.CONTEXT, v.arm_movprfx_prepend, ZERO, 7, overlap)
        self.rejected(v.Status.OPERAND, v.arm_movprfx_query, head, add.with_operand(2, v.arm_z(9)))
        self.assertEqual(v.arm_movprfx_encode_pair(head, add), PAIR)

    def test_invalid_input(self):
        head, add = self.read(0x04902CE4, 0x100), self.read(ADD)
        self.rejected(v.Status.CONTEXT, v.arm_movprfx_query, head, self.read(ADD, 0x108))
        self.rejected(v.Status.OPERAND, v.arm_movprfx_query, self.read(ADD, 0x100), add)
        self.rejected(v.Status.PROFILE, v.arm_movprfx_query, head, replace(add, profile=self.base))
        self.rejected(v.Status.PROFILE, v.arm_movprfx_query,
                      v.decode(self.base, PAIR), v.decode(self.base, PAIR[4:], 4))
        self.rejected(v.Status.PROFILE, v.arm_movprfx_make, self.base, ZERO, 4, 7)
        self.rejected(v.Status.RANGE, v.arm_movprfx_make, self.p, Kind(8, Policy.ZERO, 8), 4, 7)
        self.rejected(v.Status.OPERAND, v.arm_movprfx_make, self.p, Kind(), 32, 7)
        for kind in (Kind(32), Kind(predicate=1), Kind(32, Policy.FILTER, 3),
                     Kind(128, Policy.MERGE, 2)):
            self.rejected(v.Status.OPERAND, v.arm_movprfx_make, self.p, kind, 4, 7)
        with self.assertRaises(OverflowError):
            v.arm_movprfx_prepend(ZERO, 256, add)
        with self.assertRaises(OverflowError):
            v.arm_movprfx_make(self.p, Kind(32, Policy.MERGE, -1), 4, 7)

    def test_missing_optional_exports(self):
        head, add = self.read(0x04902CE4, 0x100), self.read(ADD)
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, v.arm_movprfx_make, self.p, ZERO, 4, 7)
            self.rejected(v.Status.UNSUPPORTED, v.arm_movprfx_prepend, ZERO, 7, add)
            self.rejected(v.Status.UNSUPPORTED, v.arm_movprfx_query, head, add)
            self.rejected(v.Status.UNSUPPORTED, v.arm_movprfx_encode_pair, head, add)
