"""Inactive cases from shared Python tests. See ../README.md."""
from __future__ import annotations

from dataclasses import replace
import unittest
from varcha import (Decoder, Profile, Status, Target, VarchaError, X86CPU, X86Fault, X86Hint,
                    X86Hle, X86Lock, X86Modifiers, decode, profile_options, x86_gpr,
                    Operand, X86StringOp, X86Repeat, profile_extensions, x86_processors,
                    x86_cr, x86_dr, x86_tr, x86_bnd, profile_extensions_1, x86_segment, x86_select,
                    x86_mm, X86PadLockOp, X86PadLockModel)


class ProcessorTests(unittest.TestCase):
    def test_vendor_forms_and_power_integer_effects(self):
        i = x86_select("pfadd", x86_mm(1), x86_mm(5))
        self.assertEqual(i.encode(), bytes.fromhex("0f0fcd9e"))
        detail = i.x86_d3now_info()
        self.assertEqual(detail.selector, 0x9e)
        self.assertEqual(detail.extensions, profile_extensions(Target.X86)["3dnow"])
        self.assertEqual(decode(Target.X86, i.encode()).x86_d3now_info(), detail)
        self.assertIsNone(i.x86_padlock_info())
        with self.assertRaises(VarchaError):
            x86_mm(8)
        with self.assertRaises(VarchaError):
            x86_select("pfadd", x86_mm(1), x86_gpr(7))
        invalid = decode(Target.X86, bytes.fromhex("0f0fcdff"))
        self.assertFalse(invalid.available)
        self.assertIsNone(invalid.x86_d3now_info())
        self.assertTrue(invalid.x86_diagnostics().invalid_operand)
        j = x86_select("montmul", flags=X86Modifiers.ADDRESS_OVERRIDE)
        self.assertEqual(j.encode(), bytes.fromhex("67f30fa6c0"))
        info = j.x86_padlock_info()
        self.assertEqual((info.operation, info.repeat, info.address_bits),
                         (X86PadLockOp.MONTMUL, X86Repeat.REP, 32))
        self.assertEqual(info.access.memory_read, 1 << 6)
        alias = decode(Target.X86, bytes.fromhex("f30fa6df"))
        self.assertEqual(alias.encode(), bytes.fromhex("f30fa6d8"))
        self.assertEqual(alias.x86_padlock_info().operation, X86PadLockOp.XSHA384)
        self.assertIsNone(alias.x86_padlock_info(X86PadLockModel.VIA).access)
        self.assertEqual(x86_select("sm2").encode(), bytes.fromhex("f20fa6c0"))
        self.assertEqual(x86_select("montmul2").encode(), bytes.fromhex("f30fa6f0"))
        self.assertEqual(x86_select("xmodexp").encode(), bytes.fromhex("f30fa6f8"))
        cbc = x86_select("xcryptcbc")
        self.assertEqual(cbc.x86_padlock_info(X86PadLockModel.VIA).access.gpr_written, 0xc3)
        self.assertEqual(cbc.x86_padlock_info(X86PadLockModel.ZHAOXIN).access.gpr_written, 0xc2)
        caps = profile_extensions(Target.X86)
        self.assertEqual(X86PadLockModel.VIA.features(0x1c0),
                         (caps["padlock-ace"] | caps["padlock-ace2"], caps["padlock-ace"]))
        self.assertEqual(X86PadLockModel.ZHAOXIN.features(3), (caps["gmi-sm2"], caps["gmi-sm2"]))
        with self.assertRaises(VarchaError):
            X86PadLockModel.UNION.features(1)
        for raw in ("f30fa6c0", "0fa7e8"):
            self.assertIsNone(decode(Target.X86, bytes.fromhex(raw)).x86_padlock_info().access)
        indexed = decode(Target.POWER, bytes.fromhex("7c64282e"))
        effect = indexed.power_integer_effects()
        self.assertEqual((effect.gpr_read, effect.gpr_written, effect.gpr_undefined), (48, 8, 0))
        self.assertFalse(effect.byte_count_from_xer)
        self.assertIsNone(i.power_integer_effects())
        self.assertIsNone(decode(Target.POWER, bytes.fromhex("ffe0282a")).power_integer_effects())

    def test_default_and_strict_decoding(self):
        p = Profile.default(Target.X86)
        raw = bytes.fromhex("f00f0d08 90")
        first, second = Decoder(p, raw, 0x1000).batch()
        self.assertEqual((first.replay(), second.ip), (raw[:4], 0x1004))
        d = first.x86_diagnostics()
        self.assertEqual((d.lock, d.hint, d.fault),
                         (X86Lock.FORBIDDEN, X86Hint.DEFINED, X86Fault.INVALID_OPCODE))
        self.assertEqual(first.x86_details().modrm, 3)
        strict = replace(p, options=p.options | profile_options(Target.X86)["strict-encoding"])
        with self.assertRaises(VarchaError) as failure:
            decode(strict, raw)
        self.assertEqual(failure.exception.status, Status.INVALID)
        hlt = decode(p, b"\xf4")
        self.assertTrue(hlt.x86_diagnostics().requires_ring0)
        self.assertIsNone(hlt.x86_diagnostics().fault)
        self.assertIsNone(hlt.x86_diagnostics(0).fault)
        self.assertEqual(hlt.x86_diagnostics(3).fault, X86Fault.GENERAL_PROTECTION)
        with self.assertRaises(VarchaError):
            hlt.x86_diagnostics(4)
        with self.assertRaises(VarchaError):
            decode(Target.CIL, b"\x2a").x86_diagnostics()
