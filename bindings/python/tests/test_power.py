"""POWER9 LAT/STAT and POWER10 MMA metadata, checked construction and editing."""
from dataclasses import replace
import unittest

from varcha import (
    Assembler, Decoder, Label, Operand, PowerAssembler, PowerAtomicFunction as Function,
    PowerAtomicOp as Atomic, PowerGer as Ger, PowerInst, PowerMmaMasks as Masks,
    PowerMove as Move, Profile, Status, Target, VarchaError, decode,
    power_atomic, power_ger, power_move_acc, power_select, profile_options,
)


def profiles(level):
    p = Profile.named(Target.POWER, level)
    yield p
    yield replace(p, options=p.options | profile_options(Target.POWER)["little-endian"])


class TestPower(unittest.TestCase):
    def test_all_atomic_forms_and_endianness(self):
        for p in profiles("power9"):
            cases = 0
            for op in Atomic:
                load = op in (Atomic.LWAT, Atomic.LDAT)
                width = 4 if op in (Atomic.LWAT, Atomic.STWAT) else 8
                for function, fc in zip(Function, (*range(9), 16, 24, 25, 28, 24)):
                    if fc > 7 and load == (function is Function.STORE_TWIN):
                        with self.assertRaises(VarchaError):
                            power_atomic(op, 31, 4, function, p)
                        continue
                    i = power_atomic(op, 31, 4, function, p, ip=0x1000)
                    self.assertEqual((i.ip, i.bytes, i.advance), (0x1000, b"", 4))
                    expected = 0x7fe40000 | (fc << 11) | (op << 1)
                    self.assertEqual(i.encode(), expected.to_bytes(4, "little" if p.options & 1 else "big"))
                    m = i.power_atomic_info()
                    self.assertEqual(m, decode(p, i.encode()).power_atomic_info())
                    self.assertIs(m.operation, op)
                    self.assertIs(m.function, function)
                    self.assertEqual((m.fc, m.returns_value, m.element_bits), (fc, load, width * 8))
                    self.assertEqual(m.conditional_write, fc not in (0, 1, 2, 3, 8))
                    self.assertEqual(m.read_offset, -width if fc == 28 else 0)
                    self.assertEqual(m.read_bytes, width * (2 if fc >= 24 else 1))
                    self.assertEqual(m.write_bytes, width * (2 if function is Function.STORE_TWIN else 1))
                    implicit = (3 if fc == 16 else 1) if load and fc < 24 else 0
                    self.assertEqual(m.implicit_read, implicit)
                    regs = i.power_integer_effects()
                    self.assertEqual(regs.gpr_read, 16 | implicit | (0 if load else 1 << 31))
                    self.assertEqual(regs.gpr_written, 1 << 31 if load else 0)
                    self.assertIsNone(i.power_mma_info())
                    self.assertIsNone(i.power_vector_effects())
                    cases += 1
            self.assertEqual(cases, 44)

    def test_reserved_and_edited_function_codes(self):
        p = Profile.named(Target.POWER, "power9")
        reserved = decode(p, bytes.fromhex("7c64fc8c"))
        self.assertFalse(reserved.available)
        self.assertIsNone(reserved.power_atomic_info())
        self.assertEqual(reserved.replay(), bytes.fromhex("7c64fc8c"))
        with self.assertRaises(VarchaError):
            reserved.encode()
        i = power_atomic(Atomic.LWAT, 3, 4, Function.INCREMENT_BOUNDED)
        self.assertEqual(i.encode().hex(), "7c64c48c")
        self.assertEqual(i.format(), "lwat r3, r4, 24")
        edited = i.with_operand(2, Operand.imm(28))
        self.assertEqual(edited.power_atomic_info().read_offset, -4)
        self.assertEqual(edited.power_atomic_info().function, Function.DECREMENT_BOUNDED)
        with self.assertRaises(VarchaError):
            edited.with_operand(2, Operand.imm(31)).encode()
        # RA zero and a wrapped RT+1 still read r0 from the latter operand.
        zero = power_atomic(Atomic.LDAT, 31, 0, Function.ADD)
        self.assertEqual(zero.power_integer_effects().gpr_read, 1)
        for t, base in [(32, 4), (0, 32)]:
            with self.assertRaises(VarchaError):
                power_atomic(Atomic.STDAT, t, base, Function.STORE_TWIN)
        with self.assertRaises(VarchaError):
            power_atomic(Atomic.LDAT, 1, 0, Function.ADD, Profile.default(Target.POWER))

    def test_all_mma_forms_and_endianness(self):
        for p in profiles("power10"):
            ids = set()
            for op in Move:
                i = power_move_acc(op, 3, p)
                ids.add(i.code)
                m = i.power_mma_info()
                self.assertIs(m.operation, op)
                self.assertTrue(m.is_move)
                self.assertEqual(i.format(), f"{op.name.lower()} acc3")
                self.assertEqual(m, decode(p, i.encode()).power_mma_info())
                self.assertIsNone(m.masks)
                self.assertEqual(m.acc_read, 8 if op is Move.XXMFACC else 0)
                self.assertEqual(m.acc_written, 0 if op is Move.XXMFACC else 8)
                self.assertEqual(m.acc_undefined, m.acc_read)
                self.assertEqual(m.vsr_read, 0xf000 if op is Move.XXMTACC else 0)
                self.assertEqual(m.vsr_written, 0xf000 if op is Move.XXMFACC else 0)
                self.assertEqual(m.vsr_undefined, 0xf000 ^ m.vsr_written)
                self.assertEqual(i.power_vector_effects().vsr_written, m.vsr_written)
            for op in Ger:
                rank = next((r for r in (2, 4, 8) if f"GER{r}" in op.name), 1)
                columns = 2 if op.name.startswith("XVF64") else 4
                for masks in (None, Masks(9, 2, (1 << rank) - 1 if rank > 1 else None)):
                    i = power_ger(op, 3, 62, 33, p, masks=masks)
                    ids.add(i.code)
                    self.assertEqual(i.mnemonic, ("pm" if masks else "") + op.name.lower())
                    self.assertEqual(i.advance, 8 if masks else 4)
                    m = i.power_mma_info()
                    self.assertIs(m.operation, op)
                    self.assertFalse(m.is_move)
                    self.assertEqual(m, decode(p, i.encode()).power_mma_info())
                    self.assertEqual((m.rank, m.columns, m.masks), (rank, columns, masks))
                    self.assertEqual(m.accumulates, op.name.endswith(("P", "N")))
                    self.assertEqual(m.saturates, "S" in op.name)
                    self.assertEqual(m.floating_point, "F" in op.name)
                    self.assertEqual(m.acc_read, 8 if m.accumulates else 0)
                    self.assertEqual((m.acc_written, m.vsr_undefined), (8, 0xf000))
                    self.assertEqual(m.vsr_read, ((3 if columns == 2 else 1) << 62) | (1 << 33))
                    v = i.power_vector_effects()
                    self.assertEqual(v.vsr_read, m.vsr_read)
                    self.assertEqual(v.vscr_written, int(m.saturates))
                    self.assertEqual(bool(v.fpscr_written), m.floating_point)
                    self.assertIsNone(i.power_atomic_info())
                    self.assertIsNone(i.power_integer_effects())
            self.assertEqual(len(ids), 61)

    def test_ger_edits_and_movement(self):
        i = power_ger(Ger.XVI16GER2SPP, 7, 37, 20, masks=Masks(5, 6, 2), ip=0x1038)
        self.assertEqual(i.format(), "pmxvi16ger2spp acc7, vs37, vs20, 5, 6, 2")
        self.assertEqual(i.operands[3:], (Operand.imm(0x56), Operand.imm(2)))
        self.assertEqual(i.encode().hex(), "07908056ef85a154")
        changed = i.with_operand(3, Operand.imm(0x12))
        self.assertEqual(changed.power_mma_info().masks, Masks(1, 2, 2))
        self.assertEqual(changed.encode(0x2000).hex(), "07908012ef85a154")
        with self.assertRaises(VarchaError) as err:
            i.encode(0x103c)
        self.assertEqual(err.exception.status, Status.ALIGNMENT)
        a = Assembler()
        a.emit(power_move_acc(Move.XXSETACCZ, 7))
        a.emit(i)
        a.emit(power_move_acc(Move.XXMFACC, 7))
        self.assertEqual(a.assemble(0x2000).data.hex(), "7f83016207908056ef85a1547f800162")
        for slot, operand in [(0, Operand.reg(200)), (1, Operand.reg(128 + 28)),
                              (3, Operand.imm(256)), (4, Operand.imm(4))]:
            with self.assertRaises(VarchaError):
                i.with_operand(slot, operand).power_mma_info()
        for op, acc, xa, xb, masks in [
            (Ger.XVF64GER, 3, 61, 33, None),
            (Ger.XVF64GER, 3, 60, 12, None),
            (Ger.XVF64GER, 3, 60, 33, Masks(9, 4)),
            (Ger.XVF64GER, 3, 60, 33, Masks(9, 2, 0)),
            (Ger.XVI16GER2, 7, 37, 20, Masks(9, 2)),
            (Ger.XVI4GER8, 8, 37, 20, None),
        ]:
            with self.assertRaises(VarchaError):
                power_ger(op, acc, xa, xb, masks=masks)
        with self.assertRaises(VarchaError):
            power_move_acc(Move.XXMTACC, 0, Profile.named(Target.POWER, "power9"))
        with self.assertRaises(OverflowError):
            power_ger(Ger.XVI4GER8, 7, 37, 20, masks=Masks(5, 6, 256))
        with self.assertRaises(TypeError):
            power_ger(Move.XXSETACCZ, 7, 37, 20)
        self.assertIsNone(decode(Target.X86, b"\x90").power_mma_info())

    def test_power_inst_select_and_assembler(self):
        p = Profile.named(Target.POWER, "power10")
        raw = bytes.fromhex("60 00 00 00")
        rows = Decoder(p, raw, 0).decode_power()
        self.assertEqual(len(rows), 1)
        rec = rows[0]
        self.assertEqual(rec.profile, p)
        self.assertEqual(rec.len, 4)
        self.assertEqual(rec.next_ip, 4)
        self.assertEqual(PowerInst.from_bits(rec.to_bits()), rec)
        self.assertTrue(rec.mnemonic)
        self.assertEqual(rec.format(), "nop")
        self.assertEqual(rec.encode(), raw)
        exp = rec.expand(p, raw)
        self.assertEqual(rec.effects, exp.effects)
        sel = power_select(p, "nop")
        self.assertEqual(sel.encode(), raw)
        self.assertEqual(PowerInst.pack(sel).encode(), raw)
        asm = PowerAssembler(p)
        asm.instruction("nop")
        asm.bind(Label(1))
        self.assertEqual(asm.assemble(0x1000).data, raw)

    def test_power_vmx128_opt_in(self):
        self.assertEqual(profile_options(Target.POWER)["vmx128"], 128)
        xenon = Profile.named(Target.POWER, "ppc64-vmx128")
        base = Profile.named(Target.POWER, "ppc64")
        self.assertEqual(
            xenon,
            replace(base, options=base.options | profile_options(Target.POWER)["vmx128"]),
        )
        # vaddfp128 v100, v65, v34
        raw = bytes.fromhex("1481141d")
        inst = decode(xenon, raw, 0x1000)
        self.assertEqual(inst.format(), "vaddfp128 v100, v65, v34")
        self.assertEqual(inst.encode(0x1000), raw)
        recs = Decoder(xenon, raw, 0x1000).decode_power()
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].format(), "vaddfp128 v100, v65, v34")
        self.assertEqual(recs[0].encode(0x1000), raw)
        self.assertEqual(PowerInst.from_bits(recs[0].to_bits()), recs[0])
        sel = power_select(xenon, "vmaddfp128", Operand.reg(200 + 68), Operand.reg(200 + 33), Operand.reg(200 + 2))
        self.assertEqual(sel.format(), "vmaddfp128 v100, v65, v34, v100")
        self.assertEqual(sel.encode(0x1000).hex(), "148114dd")
        with self.assertRaises(VarchaError):
            decode(Profile.named(Target.POWER, "ppc64"), raw, 0x1000)
        with self.assertRaises(VarchaError) as err:
            power_select(Profile.named(Target.POWER, "ppc64"), "vaddfp128")
        self.assertEqual(err.exception.status, Status.PROFILE)
