"""Uniform packed-instruction parity checks across all ten targets."""
import unittest

import varcha as v
from varcha._engine import _CompactInstMixin, _PackedInstMixin


class PackedParityTests(unittest.TestCase):
    def test_cpython_inst_alias(self):
        self.assertIs(v.CPythonInst, v.CpythonInst)
        self.assertIn("CPythonInst", v.__all__)

    def test_all_ten_targets_share_packed_mixin(self):
        cases = (
            (v.Target.X86, v.Profile.named(v.Target.X86, "x86-64"), b"\x90", "decode_x86", v.X86Inst, False, False),
            (v.Target.ARM, v.Profile.named(v.Target.ARM, "a64"), bytes.fromhex("1f2003d5"), "decode_arm", v.ArmInst, False, False),
            (v.Target.CIL, v.Profile.default(v.Target.CIL), b"\x00", "decode_cil", v.CilInst, True, False),
            (v.Target.EVM, v.Profile.default(v.Target.EVM), b"\x00", "decode_evm", v.EvmInst, True, True),
            (v.Target.LUA, v.Profile.default(v.Target.LUA), bytes.fromhex("00000000"), "decode_lua", v.LuaInst, True, True),
            (v.Target.CPYTHON, v.Profile.named(v.Target.CPYTHON, "cpython312"), bytes([0x97, 0x00]), "decode_cpython", v.CPythonInst, True, True),
            (v.Target.WASM, v.Profile.default(v.Target.WASM), b"\x01", "decode_wasm", v.WasmInst, True, True),
            (v.Target.RISCV, v.Profile.default(v.Target.RISCV), bytes.fromhex("13000000"), "decode_riscv", v.RiscvInst, True, True),
            (v.Target.MIPS, v.Profile.default(v.Target.MIPS), bytes.fromhex("00000000"), "decode_mips", v.MipsInst, True, True),
            (v.Target.POWER, v.Profile.default(v.Target.POWER), v.power_select(v.Profile.default(v.Target.POWER), "nop").encode(0), "decode_power", v.PowerInst, True, True),
        )
        for target, profile, code, decoder_method, inst_cls, has_encode, is_compact in cases:
            with self.subTest(target=target):
                self.assertTrue(issubclass(inst_cls, _PackedInstMixin))
                rows = getattr(v.Decoder(profile, code, 0), decoder_method)(1)
                self.assertEqual(len(rows), 1)
                rec = rows[0]
                self.assertIsInstance(rec, inst_cls)
                expanded = rec.expand(profile, code)
                self.assertEqual(rec.operands, expanded.operands)
                self.assertTrue(rec.mnemonic)
                if target == v.Target.ARM:
                    self.assertEqual(rec.format(profile), expanded.format())
                else:
                    self.assertEqual(rec.format(), expanded.format())
                if has_encode:
                    self.assertEqual(rec.encode(), code)
                else:
                    self.assertFalse(hasattr(inst_cls, "encode"))
                if is_compact:
                    self.assertTrue(issubclass(inst_cls, _CompactInstMixin))
                    self.assertEqual(inst_cls.pack(expanded), rec)
                    bits = rec.to_bits()
                    self.assertEqual(len(bits), 4)
                    self.assertEqual(inst_cls.from_bits(bits), rec)
                    _ = rec.effects
                else:
                    self.assertFalse(hasattr(inst_cls, "to_bits"))
                    self.assertFalse(hasattr(inst_cls, "from_bits"))
                    self.assertFalse(hasattr(inst_cls, "pack"))


if __name__ == "__main__":
    unittest.main()
