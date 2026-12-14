"""A64 scalar FP typed assembly, register masks and resolved NZCV dependencies."""
from dataclasses import replace
import struct
import unittest
from unittest.mock import patch

import varcha as v

F = v.ArmFpView
h, s, d, high = F.H.reg, F.S.reg, F.D.reg, F.V2D.reg
imm, reg = v.Operand.imm, v.Operand.reg


def holds(cc, flags):
    n, z, c, overflow = (bool(flags & bit) for bit in (8, 4, 2, 1))
    return (z, not z, c, not c, n, not n, overflow, not overflow,
            c and not z, not c or z, n == overflow, n != overflow,
            not z and n == overflow, z or n != overflow, True, True)[cc]


class ScalarFp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.named(v.Target.ARM, "a64")
        opts = v.profile_options(v.Target.ARM)
        cls.full = replace(cls.base, options=opts["fp16"] | opts["fprcvt"])

    def rejected(self, expected, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, expected)

    def test_examples(self):
        # LLVM MC 21.1.0, --triple=aarch64 --mattr=+all --show-encoding.
        for name, args, cc, raw in (
            ("fmov", (h(3), F.H.constant(1.5)), None, "0310ef1e"),
            ("FMOV", (s(5), v.arm_fp_constant(F.S, -2.0)), None, "0510301e"),
            ("Fmov", (d(31), F.D.constant(0.125)), None, "1f10681e"),
            ("fmadd", (d(0), d(1), d(2), d(3)), None, "200c421f"),
            ("fadd", (h(2), h(3), h(4)), None, "6228e41e"),
            ("fsub", (s(7), s(8), s(9)), None, "0739291e"),
            ("fcmp", (s(3), imm(0)), None, "6820201e"),
            ("fccmp", (d(1), d(2), imm(10)), 0, "2a04621e"),
            ("fccmpe", (h(5), h(7), imm(5)), 1, "b514e71e"),
            ("fcsel", (s(3), s(5), s(7)), 0, "a30c271e"),
            ("fcsel", (s(3), s(5), s(7)), 15, "a3fc271e"),
            ("fmov", (high(4), reg(38), imm(1)), None, "c400af9e"),
            ("fmov", (reg(33), high(3), imm(1)), None, "6100ae9e"),
            ("fcvtzs", (reg(36), d(1), imm(12)), None, "24d0589e"),
            ("fcvt", (d(1), h(2)), None, "41c0e21e"),
            ("scvtf", (d(4), reg(41)), None, "2401629e"),
            ("fmov", (h(6), reg(7)), None, "e600e71e"),
            ("fmov", (reg(7), h(6)), None, "c700e61e"),
            ("fcvtns", (s(31), h(2)), None, "5f00ea1e"),
        ):
            with self.subTest(name=name, raw=raw):
                i = v.arm_fp_assemble(self.full, name, *args, condition=cc, ip=0x104)
                decoded = v.decode(self.full, bytes.fromhex(raw), 0x104)
                chosen = v.arm_select(name, *args, profile=self.full, condition=cc, ip=0x104)
                self.assertEqual((chosen.encode(), chosen.ip, chosen.bytes, chosen.effects),
                                 (decoded.bytes, 0x104, b"", decoded.effects))
                self.assertEqual(chosen.arm_fp_info(), i.arm_fp_info())
                self.assertEqual(chosen.arm_fp_status(), i.arm_fp_status())
                self.assertEqual((i.encode(), i.ip, i.bytes, i.operands),
                                 (decoded.bytes, 0x104, b"", args))
                self.assertEqual(i.arm_fp_info(), decoded.arm_fp_info())
                self.assertEqual(i.arm_fp_info().condition, cc)
                if cc is None:
                    self.assertIsNone(i.arm_fp_info(15).condition_passed)
                    self.assertEqual(i.arm_fp_info().registers, i.arm_vector_effects())

    def test_all_fmov_constants(self):
        # Sign, biased exponent and a four-bit fractional part. Compare
        # the ABI immediate with independently packed IEEE representations.
        for view, code, fmt in ((F.H, 3, "<e"), (F.S, 0, "<f"), (F.D, 1, "<d")):
            for field in range(256):
                exponent = (((field >> 4) & 7) ^ 4) - 3
                value = (-1 if field & 128 else 1) * (1 + (field & 15) / 16) * 2 ** exponent
                arg = view.constant(value)
                self.assertEqual(arg, imm(int.from_bytes(struct.pack(fmt, value), "little")))
                built = v.arm_fp_assemble(self.full, "fmov", view.reg(31), arg)
                word = 0x1e20101f | (code << 22) | (field << 13)
                self.assertEqual(built.encode(), word.to_bytes(4, "little"))
            for value in (0.0, -0.0, 1.1, 1.0 + 2**-52, float("inf"), float("nan")):
                self.rejected(v.Status.RANGE, view.constant, value)
        self.rejected(v.Status.OPERAND, F.V2D.constant, 1.0)

    def test_conditional_effects(self):
        for view in (h, s, d):
            for cc in range(16):
                select = v.arm_fp_assemble(self.full, "fcsel", view(3), view(5), view(7), condition=cc)
                nominal = select.arm_fp_info()
                self.assertEqual(nominal.condition, cc)
                self.assertIs(nominal.condition_passed, True if cc >= 14 else None)
                self.assertEqual(nominal.registers.vector_read, 32 if cc >= 14 else 160)
                self.assertEqual(select.effects.reads, 2 if cc >= 14 else 6)
                self.assertEqual(select.effects, nominal.effects)
                self.assertEqual(select.arm_vector_effects(), nominal.registers)
                decoded = v.decode(self.full, select.encode())
                self.assertEqual(decoded.effects, nominal.effects)
                self.assertEqual(decoded.arm_vector_effects(), nominal.registers)
                compares = [v.arm_fp_assemble(self.full, name, view(5), view(7), imm(10), condition=cc)
                            for name in ("fccmp", "fccmpe")]
                for flags in range(16):
                    yes = holds(cc, flags)
                    selected = select.arm_fp_info(flags)
                    self.assertIs(selected.condition_passed, yes)
                    self.assertEqual(selected.effects.reads, 2 if yes else 4)
                    self.assertEqual(selected.registers, v.ArmVectorEffects(32 if yes else 128, 8, 0, 0))
                    for cmp in compares:
                        resolved = cmp.arm_fp_info(flags)
                        self.assertIs(resolved.condition_passed, yes)
                        self.assertEqual(resolved.registers.vector_read, 160 if yes else 0)
                        e = resolved.effects
                        self.assertEqual((e.reads, e.written, e.set, e.cleared),
                                         (3, 15, 0, 0) if yes else (0, 0, 10, 5))

    def test_current_operands(self):
        # The C query takes original bytes. Python normalizes edits and
        # checks byte-free templates before deriving dependencies.
        built = v.arm_fp_assemble(self.full, "fcsel", s(3), s(5), s(7), condition=0)
        decoded = v.decode(self.full, built.encode())
        for original in (built, decoded):
            edited = original.with_operand(1, s(31))
            self.assertEqual(edited.arm_fp_info(4).registers.vector_read, 1 << 31)
            self.assertEqual(original.arm_fp_info(4).registers.vector_read, 32)
        self.assertIsNone(v.decode(self.base, bytes.fromhex("1f2003d5")).arm_fp_info())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_info())
        unavailable = v.decode(self.base, bytes.fromhex("5f00ea1e"))
        self.assertFalse(unavailable.available)
        self.assertEqual(unavailable.arm_fp_info().registers.vector_written, 1 << 31)

    def test_control_and_status(self):
        Read, Flag = v.ArmFpcrRead, v.ArmFpsr
        inputs = Flag.IOC | Flag.IDC
        rounded = inputs | Flag.OFC | Flag.UFC | Flag.IXC
        for name, args, expected, merge in (
            ("fadd", (s(1), s(2), s(3)), rounded, 1),
            ("fnmsub", (d(1), d(2), d(3), d(4)), rounded, 3),
            ("fabs", (d(1), d(2)), 0, 0),
            ("fcmp", (d(1), d(2)), inputs, None),
            ("frintx", (s(1), s(2)), inputs | Flag.IXC, 0),
            ("scvtf", (d(1), reg(0)), 0, 0),
        ):
            i = v.arm_fp_assemble(self.full, name, *args)
            expected = v.ArmFpStatus(0, True, Read.ALWAYS, Flag(expected), merge)
            self.assertEqual(i.arm_fp_status(), expected)
            self.assertEqual(v.decode(self.full, i.encode()).arm_fp_status(0), expected)
        for cc in range(16):
            cmp = v.arm_fp_assemble(self.full, "fccmpe", h(3), h(4), imm(5), condition=cc)
            feature = v.profile_options(v.Target.ARM)["fp16"]
            read = Read.CONDITIONAL if cc < 14 else Read.ALWAYS
            self.assertEqual(cmp.arm_fp_status(), v.ArmFpStatus(feature, True, read, Flag.IOC, None))
            for flags in range(16):
                yes = holds(cc, flags)
                status = cmp.arm_fp_status(flags)
                self.assertEqual(status.fpcr_read, Read.ALWAYS if yes else Read.NONE)
                self.assertEqual(status.fpsr_may_set, Flag.IOC if yes else 0)
        fixed = v.arm_fp_assemble(self.full, "fcvtzs", reg(1), h(2), imm(23))
        for i in (fixed, v.decode(self.full, fixed.encode())):
            self.assertEqual(i.arm_fp_status().fpsr_may_set, Flag.IOC | Flag.IXC)
            self.assertEqual(i.with_operand(2, imm(24)).arm_fp_status().fpsr_may_set, Flag.IOC)
        with self.assertRaises(OverflowError):
            fixed.arm_fp_status(16)
        self.assertIsNone(v.decode(self.base, bytes.fromhex("1f2003d5")).arm_fp_status())
        self.assertIsNone(v.decode(v.Target.X86, b"\x90").arm_fp_status())

    def test_inactive_forms(self):
        opts = v.profile_options(v.Target.ARM)
        no_fp = replace(self.base, options=opts["no-fp"])
        for raw, base_enabled in (("0310ef1e", False), ("6228e41e", False),
                                  ("5f00ea1e", False), ("b514e71e", False),
                                  ("41c0e21e", True), ("c400af9e", True), ("a30c271e", True)):
            word = bytes.fromhex(raw)
            active = v.decode(self.full, word)
            self.assertTrue(active.available)
            for profile, enabled in ((self.base, base_enabled), (no_fp, False)):
                with self.subTest(word=raw, profile=profile):
                    i = v.decode(profile, word)
                    self.assertIs(i.available, enabled)
                    self.assertEqual(i.replay(), word)
                    self.assertEqual(i.arm_fp_info(), active.arm_fp_info())
                    self.assertEqual(i.arm_fp_status(), replace(active.arm_fp_status(), available=enabled))
                    self.assertEqual(i.arm_fp_info(4), active.arm_fp_info(4))
                    if not enabled:
                        self.rejected(v.Status.PROFILE, i.encode)
                        self.rejected(v.Status.PROFILE, v.arm_fp_assemble, profile, i.mnemonic,
                                      *i.operands, condition=i.arm_fp_info().condition)
        # Invalid W fixed-point scale stays invalid with and without FP.
        for profile in (self.base, no_fp):
            self.rejected(v.Status.INVALID, v.decode, profile, bytes.fromhex("2004021e"))

    def test_selector_block(self):
        block = v.ArmAssembler(self.base)
        block.instruction("fmov", s(5), F.S.constant(-2.0))
        block.instruction("fcsel", s(3), s(5), s(7), condition=15)
        before = block.block()
        self.rejected(v.Status.PROFILE, block.instruction, "fadd", h(2), h(3), h(4))
        self.rejected(v.Status.OPERAND, block.instruction, "fcsel", s(3), s(5), s(7))
        self.assertEqual(block.block(), before)
        block.instruction("fccmp", d(1), d(2), 10, condition=0)
        self.assertEqual(block.assemble(0x1000).data, bytes.fromhex("0510301e a3fc271e 2a04621e"))

    def test_errors(self):
        self.rejected(v.Status.PROFILE, v.arm_fp_assemble, self.base, "fadd", h(2), h(3), h(4))
        self.rejected(v.Status.PROFILE, v.arm_fp_assemble, self.base, "fcvtns", s(31), h(2))
        self.rejected(v.Status.UNSUPPORTED, v.arm_fp_assemble, self.base, "bad", d(1), d(2))
        for name, args, cc in (("fcsel", (s(1), s(2), s(3)), None),
                               ("fccmp", (d(1), d(2), imm(5)), None),
                               ("fcsel", (s(1), d(2), s(3)), 0),
                               ("fcmp", (s(1), imm(1)), None),
                               ("fmov", (s(2), s(3)), 15),
                               ("fmov", (reg(33), high(3), imm(0)), None)):
            self.rejected(v.Status.OPERAND, v.arm_fp_assemble, self.full, name, *args, condition=cc)
            self.rejected(v.Status.OPERAND, v.arm_select, name, *args, profile=self.full, condition=cc)
        self.rejected(v.Status.RANGE, v.arm_select, "fccmp", d(1), d(2), 16, condition=0)
        self.rejected(v.Status.RANGE, v.arm_fp_assemble, self.full, "fccmp",
                      d(1), d(2), imm(16), condition=0)
        with self.assertRaises(OverflowError):
            v.arm_fp_assemble(self.full, "fcsel", d(1), d(2), d(3), condition=16)
        with self.assertRaises(OverflowError):
            v.decode(self.full, bytes.fromhex("a30c271e")).arm_fp_info(-1)

    def test_optional_symbols(self):
        i = v.decode(self.full, bytes.fromhex("a30c271e"))
        with patch("varcha._abi.lib", return_value=object()):
            self.rejected(v.Status.UNSUPPORTED, i.arm_fp_info)
            self.rejected(v.Status.UNSUPPORTED, i.arm_fp_status)
            self.rejected(v.Status.UNSUPPORTED, F.H.constant, 1.0)
            self.rejected(v.Status.UNSUPPORTED, v.arm_fp_assemble, self.full, "fmov")
