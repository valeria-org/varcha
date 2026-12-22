"""RISC-V (RV32/RV64) decoding, options, Inst, select, pairs, and names tests."""
import unittest

import varcha as v


class RiscvTests(unittest.TestCase):
    def test_profiles_and_names(self):
        self.assertEqual(set(v.presets(v.Target.RISCV)), {"rv32i", "rv32gc", "rv64i", "rv64gc"})
        self.assertEqual(v.profile_options(v.Target.RISCV), {"strict": 1, "no-aliases": 2})
        self.assertEqual(len(v.profile_extensions(v.Target.RISCV)), 28)
        self.assertEqual(v.riscv_reg_name(1, abi_name=True), "ra")
        self.assertEqual(v.riscv_reg_name(1, abi_name=False), "x1")
        self.assertEqual(v.riscv_csr_name(0x300), "mstatus")

    def test_decode_options_and_inst(self):
        rv64 = v.Profile.named(v.Target.RISCV, "rv64gc")
        no_alias = v.Profile(v.Target.RISCV, 64, options=2, extensions=rv64.extensions)
        nop = bytes.fromhex("13000000")
        self.assertEqual(v.decode(rv64, nop).format(), "nop")
        self.assertEqual(v.decode(no_alias, nop).format(), "addi x0, x0, 0")
        stream = bytes.fromhex("930010000100")
        rows = v.Decoder(rv64, stream, 0x1000).decode_riscv(4)
        self.assertEqual(len(rows), 2)
        self.assertFalse(rows[0].compressed)
        self.assertTrue(rows[1].compressed)
        self.assertEqual(v.RiscvInst.from_bits(rows[0].to_bits()), rows[0])
        self.assertEqual(rows[0].fields.rd, 1)
        self.assertEqual(rows[0].effects.gpr_write, 2)
        self.assertEqual(rows[0].encode(0x1000), bytes.fromhex("93001000"))
        self.assertEqual(v.RiscvInst.pack(rows[0].expand(rv64, stream[:4])), rows[0])
        # Strict mode rejects disabled compressed instruction on RV32I.
        rv32i_strict = v.Profile(v.Target.RISCV, 32, options=1)
        with self.assertRaises(v.VarchaError) as err:
            v.decode(rv32i_strict, bytes.fromhex("0100"))
        self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_select_pairs_and_assembler(self):
        rv64 = v.Profile.named(v.Target.RISCV, "rv64gc")
        sel = v.riscv_select(rv64, "addi", v.Operand.reg(10), v.Operand.reg(0), v.Operand.signed(7), ip=0x1000)
        self.assertEqual(v.riscv_effects(sel).gpr_write, 1 << 10)
        a0, a1 = v.riscv_auipc_addi(rv64, 0x1000, 10, 0x12345)
        self.assertEqual(len(a0.encode(0x1000)), 4)
        self.assertEqual(len(a1.encode(0x1004)), 4)
        j0, j1 = v.riscv_auipc_jalr(rv64, 0x1000, 1, 6, 0x12344)
        self.assertEqual(len(j0.encode(0x1000)), 4)
        self.assertEqual(len(j1.encode(0x1004)), 4)
        asm = v.RiscvAssembler(rv64)
        lbl = v.Label("end")
        asm.instruction("addi", v.Operand.reg(10), v.Operand.reg(0), v.Operand.signed(1))
        asm.branch("beq", lbl, v.Operand.reg(10), v.Operand.reg(0))
        asm.bind(lbl)
        asm.instruction("nop")
        image = asm.assemble(0x1000)
        self.assertEqual(len(image.data), 8)


if __name__ == "__main__":
    unittest.main()
