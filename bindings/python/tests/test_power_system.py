"""Classic Power system forms, storage and directional SPR selectors."""
import unittest

from varcha import (
    Memory, Operand, PowerPrivilege as P, PowerSpecial as S, Profile, Target, VarchaError,
    decode, power_spr_make, power_spr_query, power_spr_select, power_sprs,
    power_system_examples, power_system_make as make, power_system_select as select,
)


class TestPowerSystem(unittest.TestCase):
    def test_examples(self):
        forms = power_system_examples()
        self.assertEqual(len(forms), 42)
        for code, sample in forms.items():
            with self.subTest(op=sample.mnemonic):
                self.assertEqual(select(sample.mnemonic.upper()), code)
                i = make(code, *sample.operands, profile=sample.profile)
                self.assertEqual(i.encode(4096), sample.encode())
                m = i.power_system_info()
                self.assertIsNotNone(m)
                self.assertEqual(m, decode(i.profile, i.encode()).power_system_info())
                self.assertTrue(i.format())
        with self.assertRaises(VarchaError):
            select("paste")
        with self.assertRaises(VarchaError):
            make(select("rfscv"), profile=Profile.named(Target.POWER, "power8"))

    def test_special_registers(self):
        paths = power_sprs()
        self.assertEqual(len(paths), 124)
        self.assertEqual(sum(r.read_privilege is not None for r in paths.values()), 119)
        self.assertEqual(sum(r.write_privilege is not None for r in paths.values()), 108)
        for n, s in paths.items():
            self.assertEqual(s, power_spr_query(n))
            for write, privilege in [(False, s.read_privilege), (True, s.write_privilege)]:
                with self.subTest(spr=n, write=write):
                    if privilege is None:
                        with self.assertRaises(VarchaError):
                            power_spr_make(n, 2, write=write)
                        continue
                    if s.name:
                        self.assertEqual(s, power_spr_select(s.name.upper(), write=write))
                    i = power_spr_make(s, 2, write=write)
                    m = i.power_system_info()
                    self.assertEqual((m.privilege, m.spr), (privilege, s))
                    self.assertEqual(m.no_op, not s.bits)
                    self.assertEqual(m, decode(i.profile, i.encode()).power_system_info())
        self.assertEqual(power_spr_select("ctrl").number, 136)
        self.assertEqual(power_spr_select("ctrl", write=True).number, 152)
        self.assertEqual(power_spr_select("tbu").number, 269)
        self.assertEqual(power_spr_select("tbu", write=True).number, 285)
        self.assertEqual(power_spr_make("TAR", 4).encode().hex(), "7c8fcaa6")
        self.assertEqual(power_spr_make(815, 4).format(), "mftar r4")
        self.assertEqual(power_spr_make("srr0", 5, write=True).power_system_info().special_written, S.SRR0)
        self.assertEqual(power_spr_make("srr0", 5).with_operand(1, Operand.imm(27)).format(), "mfsrr1 r5")
        with self.assertRaises(VarchaError):
            power_spr_select("pvr", write=True)
        with self.assertRaises(VarchaError):
            power_spr_query(814)
        with self.assertRaises(VarchaError):
            power_spr_make("lr", 32)
        with self.assertRaises(TypeError):
            power_spr_make(8, 2, write=2)

    def test_storage_and_translation(self):
        args = [Operand.reg(2), Operand.reg(4), Operand.imm(0), Operand.imm(1), Operand.imm(1)]
        i = make(select("tlbie"), *args)
        self.assertEqual(i.encode().hex(), "7c831264")
        m = i.power_system_info()
        self.assertTrue(m.requires_sf)
        self.assertIsNone(m.spr)
        self.assertEqual(m.privilege, P.SUPERVISOR_OR_HYPERVISOR)
        self.assertEqual(m.special_written, S.TLB)
        self.assertEqual(i.with_operand(2, Operand.imm(2)).encode().hex(), "7c8b1264")
        with self.assertRaises(VarchaError):
            i.with_operand(2, Operand.imm(3)).encode()
        with self.assertRaises(VarchaError):
            make(i.code, *args, args[0])
        block = Operand.mem(Memory(base=2, index=7, scale=1, width=1024))
        put = make(select("paste."), block, Operand.imm(0))
        self.assertEqual(put.encode().hex(), "7c023f0d")
        self.assertTrue(put.power_system_info().conditional_store)
        self.assertEqual(put.power_system_info().privilege, P.SUPERVISOR)
        self.assertEqual(put.with_operand(1, Operand.imm(1)).power_system_info().privilege, P.PROBLEM)
        self.assertEqual(put.effects.writes, 1)
        self.assertEqual(put.effects.cleared, 0xc0000000)
        self.assertEqual(put.power_integer_effects().gpr_read, 132)
        hint = make(select("dcbt"), Operand.mem(Memory(index=2, scale=1)), Operand.imm(17))
        self.assertEqual(hint.format(), "dcbna 0, r2")
        self.assertTrue(hint.power_system_info().address_only)
        self.assertEqual((hint.effects.reads, hint.effects.writes), (0, 0))
        self.assertEqual(hint.power_integer_effects().gpr_read, 4)
        for word in ("7c4000ac", "7ca003e4", "7c60003c", "7c0002a6"):
            bad = decode(i.profile, bytes.fromhex(word))
            self.assertFalse(bad.available)
            self.assertIsNone(bad.power_system_info())
            with self.assertRaises(VarchaError):
                bad.encode()
        self.assertIsNone(decode(i.profile, bytes.fromhex("60000000")).power_system_info())
