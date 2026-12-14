"""A64 scalar effects, including checked templates and known incoming flags."""
from dataclasses import replace
import unittest
from unittest.mock import patch

import varcha as v


class Scalar64(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64")

    def decode(self, word, ip=0):
        return v.decode(self.p, word.to_bytes(4, "little"), ip=ip)

    def test_explicit_and_implicit(self):
        q = self.decode(0xd63f03c0, 0x1000).arm_scalar64_info()
        self.assertIsInstance(q, v.ArmScalar64Info)
        self.assertEqual((q.x_read, q.x_written, q.implicit_x_written), (1 << 30, 0, 1 << 30))
        self.assertEqual((q.gpr_read, q.gpr_written), (1 << 30, 1 << 30))
        self.assertEqual((q.link, q.pc_read, q.pc_relative, q.flow), (0x1004, True, False, v.Flow.CALL))
        self.assertIsNone(q.condition_passed)
        for word, wr, xr, ww, xw in [
            (0x110043ff, 1 << 31, 0, 1 << 31, 0),
            (0x8b22c3e0, 4, 1 << 31, 0, 1),
            (0xeb02003f, 0, 6, 0, 0),
            (0x2a1f03e0, 0, 0, 1, 0),
        ]:
            i = self.decode(word)
            q = i.arm_scalar64_info()
            self.assertEqual((q.w_read, q.x_read, q.w_written, q.x_written), (wr, xr, ww, xw))
            self.assertEqual((q.gpr_read, q.gpr_written), (wr | xr, ww | xw))
            self.assertIsNone(q.link)
            self.assertEqual(q.effects, i.effects)
        self.assertIsNone(self.decode(0xd503201f).arm_scalar64_info())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_scalar64_info())

    def test_integer_transfers(self):
        for word, wr, xr, ww, xw, pc in [
                (0xf860d820, 1, 2, 0, 1, False),                 # LDR X0, [X1,W0,SXTW #3]
                (0xb81fcfe0, 1, 1 << 31, 0, 1 << 31, False),     # STR W0, [SP,#-4]!
                (0xa8c17bfd, 0, 1 << 31, 0, 0xe0000000, False), # LDP X29,X30, [SP],#16
                (0x18ffffe1, 0, 0, 2, 0, True),                  # LDR W1, #-4
                (0xd8000040, 0, 0, 0, 0, True),                  # PRFM PLDL1KEEP, #8
                (0xf83eb040, 0, 255, 0, 1 << 30, False),         # ST64BV X30,X0, [X2]
                (0xf8a24838, 0, 0, 0, 0, False),                 # RPRFM without FEAT_RPRFM
        ]:
            with self.subTest(word=hex(word)):
                i = self.decode(word)
                q = i.arm_scalar64_info()
                self.assertEqual((q.w_read, q.x_read, q.w_written, q.x_written), (wr, xr, ww, xw))
                self.assertEqual((q.gpr_read, q.gpr_written), (wr | xr, ww | xw))
                self.assertEqual((q.pc_read, q.pc_relative, q.implicit_x_written), (pc, pc, 0))
                self.assertEqual(q.effects, i.effects)
                self.assertEqual(q, i.arm_scalar64_info(15))
        self.assertFalse(self.decode(0xf83eb040).available)
        p = replace(self.p, extensions=v.profile_extensions(v.Target.ARM)["rprfm"])
        i = v.decode(p, (0xf8a24838).to_bytes(4, "little"))
        self.assertEqual(i.arm_scalar64_info().x_read, 6)
        self.assertIsNone(self.decode(0x3dc00020).arm_scalar64_info())  # LDR Q0, [X1]

    def test_crc_and_system_registers(self):
        for w, wr, xr, ww, xw in [
                (0x1ac24020, 6, 0, 1, 0),   # CRC32B W0, W1, W2
                (0x9ac25c20, 2, 4, 1, 0),   # CRC32CX W0, W1, X2
                (0xd51b4207, 0, 128, 0, 0),
                (0xd53b4207, 0, 0, 0, 128),
                (0xd550001e, 0, 1 << 30, 0, 0),
                (0xd5700002, 0, 0, 0, 12),
                (0xd548001f, 0, 0, 0, 0),
                (0xd503101e, 0, 1 << 30, 0, 0),
                (0xd58000c5, 0, 64, 0, 32),
        ]:
            with self.subTest(word=hex(w)):
                i = self.decode(w)
                q = i.arm_scalar64_info()
                self.assertEqual((q.w_read, q.x_read, q.w_written, q.x_written), (wr, xr, ww, xw))
                self.assertEqual(q.effects, i.effects)
                self.assertEqual(q, i.arm_scalar64_info(15))
                self.assertIsNone(q.condition_passed)
        edited = self.decode(0xd53b4207).with_operand(0, v.Operand.reg(35))
        self.assertEqual(edited.arm_scalar64_info().gpr_written, 8)
        self.assertEqual(edited.arm_scalar64_info().effects.read, 15)

    def test_templates_and_edits(self):
        opts = v.profile_options(v.Target.ARM)
        self.p = replace(self.p, options=opts["hbc"] | opts["cmpbr"] | opts["cssc"]
                         | opts["flagm2"] | opts["cpa"])
        for forms in (v.arm_branch64_forms(), v.arm_integer_forms()):
            for code, f in forms.items():
                with self.subTest(code=hex(code)):
                    i = self.decode(code)
                    conditional = f.conditional if hasattr(f, "conditional") else f.uses_condition
                    made = f.make(self.p, *i.operands, condition=0 if conditional else None)
                    self.assertFalse(made.bytes)
                    self.assertIsNotNone(i.arm_scalar64_info())
                    self.assertEqual(i.arm_scalar64_info(), made.arm_scalar64_info())
        original = self.decode(0x9a820020)
        edited = original.with_operand(1, v.Operand.reg(35))
        self.assertEqual(original.arm_scalar64_info(4).x_read, 2)
        self.assertEqual(edited.arm_scalar64_info(4).x_read, 8)
        bad = v.arm_integer_forms()[0x9a800000].make(
            self.p, *original.operands, condition=0).with_operand(1, v.Operand.imm(1))
        with self.assertRaises(v.VarchaError) as err:
            bad.arm_scalar64_info()
        self.assertEqual(err.exception.status, v.Status.OPERAND)

    def test_conditions(self):
        truth = (0xf0f0, 0x0f0f, 0xcccc, 0x3333, 0xff00, 0x00ff, 0xaaaa, 0x5555,
                 0x0c0c, 0xf3f3, 0xaa55, 0x55aa, 0x0a05, 0xf5fa, 0xffff, 0xffff)
        reads = (4, 4, 2, 2, 8, 8, 1, 1, 6, 6, 9, 9, 13, 13, 0, 0)
        for cc, mask in enumerate(truth):
            for word in (0x54000080, 0x54000090, 0x9a820020, 0x1a820420,
                         0xda820020, 0x5a820420, 0xfa420025, 0x3a41082a):
                branch = word >> 24 == 0x54
                i = self.decode(word | (cc if branch else cc << 12))
                if word == 0x54000090:
                    self.assertFalse(i.available)
                q = i.arm_scalar64_info()
                self.assertEqual(q.effects.read, reads[cc])
                self.assertIs(q.condition_passed, True if cc >= 14 else None)
                for flags in range(16):
                    yes = bool(mask & (1 << flags))
                    self.assertIs(v.arm_condition_holds(cc, flags), yes)
                    q = i.arm_scalar64_info(nzcv=flags)
                    self.assertIs(q.condition_passed, yes)
                    self.assertEqual(q.effects.read, reads[cc])
                    if branch:
                        self.assertEqual(q.flow, v.Flow.BRANCH if yes else v.Flow.NEXT)
                        self.assertIs(q.pc_read, yes)
                        self.assertTrue(q.pc_relative)
                    elif word & 15:
                        registers = 6 if word == 0xfa420025 else 2
                        self.assertEqual(q.gpr_read, registers if yes else 0)
                        self.assertEqual(q.effects.written, 15 if yes else 0)
                        self.assertEqual(q.effects.set, 0 if yes else word & 15)
                        self.assertEqual(q.effects.cleared, 0 if yes else (word & 15) ^ 15)
                    else:
                        self.assertEqual((q.gpr_read, q.gpr_written), (2 if yes else 4, 1))

    def test_invalid_inputs_and_older_abi(self):
        i = self.decode(0x54000080)
        for bad in (-1, 16, 256, 1 << 32):
            with self.assertRaises(OverflowError):
                v.arm_condition_holds(bad, 0)
            with self.assertRaises(OverflowError):
                v.arm_condition_holds(0, bad)
            with self.assertRaises(OverflowError):
                i.arm_scalar64_info(bad)
        with patch("varcha._abi.lib", return_value=object()):
            for call in (i.arm_scalar64_info, lambda: v.arm_condition_holds(0, 0)):
                with self.assertRaises(v.VarchaError) as err:
                    call()
                self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
