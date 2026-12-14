"""Armv8-M Mainline generic coprocessors and CP dialects."""
import ctypes
from dataclasses import replace
import unittest

import varcha as v
from varcha import _abi

K, A = v.ArmMcpKind, v.ArmMcpAddress
index, reg, imm, mem = v.Operand.index, v.Operand.reg, v.Operand.imm, v.Operand.mem


class McpTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32-m")

    def test_examples(self):
        self.assertEqual(ctypes.sizeof(_abi.ArmMcpInfo), 12)
        forms = v.arm_mcp_examples()
        self.assertEqual(len(forms), 46)
        for key, example in forms.items():
            f = example.arm_mcp_info()
            self.assertEqual(v.arm_mcp_select(f.kind, f.second, f.long_transfer, f.address), key)
            self.assertFalse(f.reserved_cp or f.constrained)
            made = v.arm_mcp_make(self.p, key, *example.operands)
            seen = v.decode(self.p, made.encode())
            self.assertEqual(seen.arm_mcp_info(), f)
            self.assertEqual(seen.operands, example.operands)
            self.assertEqual(seen.effects, made.effects)
            self.assertEqual(seen.format(), made.format())
            self.assertEqual(seen.code, key)
            self.assertIsNone(seen.arm_cde_info())
        for fields in [(0, 0, 1, 0), (0, 2, 0, 0), (K.STC, 0, 0, A.LITERAL), (7, 0, 0, 0)]:
            with self.assertRaises(v.VarchaError):
                v.arm_mcp_select(*fields)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("00bf")).arm_mcp_info())

    def test_dialect_and_flags(self):
        code = v.arm_mcp_select(K.MRC)
        args = [index(0), imm(2), reg(v.ARM_APSR_NZCV), index(0x56), imm(7)]
        i = v.arm_mcp_make(self.p, code, *args, origin=v.Cursor(a=0x18))
        self.assertEqual(i.encode().hex(), "55eef6f0")
        self.assertEqual(i.format(), "mrcne p0, #2, apsr_nzcv, c5, c6, #7")
        self.assertEqual((i.effects.written, i.arm_mcp_info().gpr_written), (15, 0))
        changed = i.with_operand(2, reg(10))
        self.assertEqual(changed.arm_mcp_info().gpr_written, 1 << 10)
        self.assertEqual(changed.normalized().effects.written, 0)
        self.assertEqual(changed.encode().hex(), "55eef6a0")
        for r in (13, 15):
            with self.assertRaises(v.VarchaError):
                i.with_operand(2, reg(r)).encode()
        with self.assertRaises(v.VarchaError):
            v.arm_mcp_make(v.Profile.named(v.Target.ARM, "t32-mve"), code, *args, origin=v.Cursor(b=8))
        masks = v.profile_extensions_hi(v.Target.ARM)
        for cp in range(8):
            custom = replace(self.p, extensions_hi=masks[f"cdecp{cp}"])
            raw = bytes([0, 0xee, 0, cp])
            self.assertIsNone(v.decode(custom, raw).arm_mcp_info())
            self.assertEqual(v.decode(self.p, raw).arm_mcp_info().kind, K.CDP)
            with self.assertRaises(v.VarchaError) as err:
                v.arm_mcp_make(custom, code, index(cp), *args[1:])
            self.assertEqual(err.exception.status, v.Status.PROFILE)
        for raw, reserved in [("55eef6fc", True), ("3fed0000", False), ("51ec0010", False)]:
            i = v.decode(self.p, bytes.fromhex(raw))
            self.assertFalse(i.available)
            self.assertEqual(i.arm_mcp_info().reserved_cp, reserved)
            self.assertEqual(i.arm_mcp_info().constrained, not reserved)

    def test_memory_and_labels(self):
        key = v.arm_mcp_select(K.LDC, address=A.LITERAL)
        i = v.arm_mcp_make(self.p, key, index(0), index(0),
                           mem(v.Memory(base=15, width=32, target=8)))
        self.assertEqual(i.encode().hex(), "9fed0100")
        self.assertEqual(i.encode(8).hex(), "1fed0100")
        self.assertEqual(i.arm_mcp_info().gpr_read, 1 << 15)
        with self.assertRaises(v.VarchaError):
            i.encode(0x800)
        for addr in [v.Memory(base=15, width=32, target=9), v.Memory(base=15, width=64, target=8)]:
            with self.assertRaises(v.VarchaError):
                i.with_operand(2, mem(addr)).encode()
        literal = v.Label("data")
        block = v.Block(0x102, (v.Reference(i, 2, literal), v.Align(4), v.Bind(literal), b"abcd"))
        out = v.assemble([block])
        self.assertEqual(out.address(literal), 0x108)
        self.assertEqual(out.fixups[0].target, 0x108)
        self.assertEqual(out.data[:4], i.encode())
        self.assertEqual(v.decode(self.p, out.data, 0x102).operands[2].value.target, 0x108)
        key = v.arm_mcp_select(K.STC, True, True, A.UNINDEXED)
        i = v.arm_mcp_make(self.p, key, index(7), index(4), mem(v.Memory(base=13, width=32)), imm(255))
        self.assertEqual(i.encode().hex(), "cdfcff47")
        self.assertEqual(i.format(), "stc2l p7, c4, [sp], {255}")
        self.assertFalse(i.arm_mcp_info().writeback)
        self.assertEqual(i.arm_mcp_info().gpr_read, 1 << 13)
        with self.assertRaises(v.VarchaError):
            i.with_operand(3, imm(256)).encode()
