"""CDEv1 form identity, predicate context and transfer masks."""
import ctypes
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi


class CdeTests(unittest.TestCase):
    def setUp(self):
        self.features = v.profile_extensions_hi(v.Target.ARM)
        self.p = replace(v.Profile.named(v.Target.ARM, "t32-mve"),
                         extensions_hi=self.features["cdecp0"] | self.features["cdecp7"])

    def test_examples(self):
        self.assertEqual(ctypes.sizeof(_abi.ArmCdeInfo), 24)
        catalog = v.arm_cde_examples()
        self.assertEqual(len(catalog), 30)
        for key, example in catalog.items():
            f = example.arm_cde_info()
            self.assertEqual(v.arm_cde_select(f.bank, f.class_id, f.accumulate), key)
            self.assertEqual(f.immediate, (1 << f.immediate_bits) - 1)
            self.assertEqual(len(example.operands), f.class_id + 2)
            made = v.arm_cde_make(example.profile, key, *example.operands)
            seen = v.decode(example.profile, made.encode())
            self.assertEqual(seen.arm_cde_info(), f)
            self.assertEqual(seen.code, key)
            self.assertEqual(seen.format(), example.format())
            self.assertEqual(seen.effects, made.effects)
            self.assertIsNone(seen.arm_mve_info())
            with self.assertRaises(v.VarchaError) as err:
                v.arm_cde_make(self.p, key, *example.operands[:-1], v.Operand.imm(f.immediate + 1))
            self.assertEqual(err.exception.status, v.Status.RANGE)
        for fields in [(0, 0), (1, 4), (5, 2), (3, 1, 2)]:
            with self.assertRaises(v.VarchaError):
                v.arm_cde_select(*fields)
        self.assertIsNone(v.decode(self.p, b"\x00\xbf").arm_cde_info())

    def test_pair_and_flags(self):
        code = v.arm_cde_select(v.ArmCdeBank.PAIR, 3, True)
        args = [v.Operand.index(7), v.Operand.reg(10), v.Operand.reg(5),
                v.Operand.reg(v.ARM_APSR_NZCV), v.Operand.imm(63)]
        i = v.arm_cde_make(self.p, code, *args, origin=v.Cursor(a=0x18))
        self.assertEqual(i.encode(), bytes.fromhex("f5fefaf7"))
        self.assertEqual(i.format(), "cx3dane p7, r10, r11, r5, apsr_nzcv, #63")
        self.assertEqual(i.effects.read, 15)
        self.assertEqual(i.arm_cde_info().gpr_written, 0xc00)
        self.assertEqual(i.arm_cde_info().gpr_read, 0xc20)
        edited = i.with_operand(1, v.Operand.reg(4))
        self.assertEqual(edited.arm_cde_info().gpr_written, 0x30)
        self.assertEqual(edited.encode(), bytes.fromhex("f5fef4f7"))
        for slot, op in [(1, v.Operand.reg(11)), (1, v.Operand.reg(12)),
                         (0, v.Operand.index(3)), (0, v.Operand.index(8)),
                         (2, v.Operand.reg(15)), (2, v.Operand.reg(13))]:
            with self.assertRaises(v.VarchaError):
                i.with_operand(slot, op).encode()
        unavailable = v.decode(self.p, bytes.fromhex("00ee40c0"))
        self.assertFalse(unavailable.available)
        self.assertTrue(unavailable.arm_cde_info().constrained)
        flags = v.decode(self.p, bytes.fromhex("00fe00f0"))
        self.assertEqual((flags.effects.read, flags.effects.written), (15, 15))
        self.assertEqual(flags.arm_cde_info().gpr_written, 0)

    def test_predication_and_dialect(self):
        code = v.arm_cde_select(v.ArmCdeBank.Q, 1)
        args = [v.Operand.index(0), v.Operand.reg(163), v.Operand.imm(4)]
        i = v.arm_cde_make(self.p, code, *args, origin=v.Cursor(b=8))
        self.assertEqual(i.format(), "vcx1t p0, q3, #4")
        self.assertEqual(i.encode(), bytes.fromhex("20ec4460"))
        f = i.arm_cde_info()
        self.assertTrue(f.p0_read)
        self.assertEqual((f.mask_before, f.mask_after), (8, 0))
        self.assertEqual((f.s_read, f.s_written), (0xf000, 0xf000))
        self.assertEqual(i.arm_vector_effects().vector_read, 0xc0)
        base = replace(v.Profile.named(v.Target.ARM, "t32-m"), extensions_hi=self.features["cdecp0"])
        self.assertFalse(v.decode(base, i.encode()).available)
        with self.assertRaises(v.VarchaError) as err:
            v.arm_cde_make(base, code, *args)
        self.assertEqual(err.exception.status, v.Status.PROFILE)
        with self.assertRaises(v.VarchaError) as err:
            v.arm_cde_make(self.p, code, *args, origin=v.Cursor(a=8))
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        for cp in range(8):
            p = replace(base, extensions_hi=self.features[f"cdecp{cp}"])
            raw = bytes([0, 0xee, 0, cp])
            self.assertEqual(v.decode(p, raw).arm_cde_info().coprocessor, cp)
            plain = v.decode(replace(p, extensions_hi=0), raw)
            self.assertIsNone(plain.arm_cde_info())
            self.assertEqual(plain.arm_mcp_info().kind, v.ArmMcpKind.CDP)
