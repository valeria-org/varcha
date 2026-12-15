"""Check SME availability, streaming-state effects and grouped memory operands."""
import unittest

import varcha as v


class Sme(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "a64-sme2")

    def read(self, raw):
        return v.decode(self.p, bytes.fromhex(raw))

    def test_control_and_required_state(self):
        start = v.arm_sme_make(self.p, v.ArmSmeOp.SMSTART, v.Operand.imm(3))
        self.assertEqual(start.encode().hex(), "7f4703d5")
        self.assertEqual(start.arm_sme_transition(0), v.ArmSmeChange(
            v.ArmSmeState.SM | v.ArmSmeState.ZA, True, True, False))
        self.assertFalse(start.arm_sme_transition(3).zero_za)
        self.assertTrue(self.read("7f4603d5").arm_sme_transition(3).invalidate_za)
        zero = self.read("ff0008c0")
        self.assertEqual(zero.arm_sme_info().state_required, v.ArmSmeState.ZA)
        with self.assertRaises(v.VarchaError) as err:
            zero.arm_sme_transition(1)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        self.assertIsNone(self.read("1f2003d5").arm_sme_info())

    def test_mode_change_fp_reset(self):
        for raw, changes in (
            ("7f4203d5", (1, 3)), ("7f4303d5", (0, 2)),
            ("7f4403d5", ()), ("7f4503d5", ()),
            ("7f4603d5", (1, 3)), ("7f4703d5", (0, 2)),
        ):
            i = self.read(raw)
            for incoming in range(4):
                t = i.arm_sme_transition(incoming)
                if incoming in changes:
                    self.assertIsInstance(t.fpsr_reset, v.ArmFpsr)
                    self.assertEqual(t.fpsr_reset, v.ArmFpsr.QC | 0x9f)
                    self.assertEqual(t.fpmr_reset, 0)
                else:
                    self.assertIsNone(t.fpsr_reset)
                    self.assertIsNone(t.fpmr_reset)

    def test_sve21_shared_fields(self):
        opts = v.profile_options(v.Target.ARM)
        exts = v.profile_extensions(v.Target.ARM)
        p = v.Profile(v.Target.ARM, 64, opts["sve2"], exts["sve2p1"])
        for raw in ("20842e05", "ac69a525", "30402225", "ff75e025", "20c00244", "200442a0"):
            data = bytes.fromhex(raw)
            i = v.decode(p, data)
            self.assertTrue(i.available)
            meta = i.arm_sme_info(384)
            self.assertEqual((meta.options, meta.extensions), (p.options, p.extensions))
            self.assertEqual(meta.state_required, 0)
            self.assertEqual(i.arm_sme_transition(0).state, 0)
            self.assertEqual(v.arm_sme_make(p, i.code, *i.operands).encode(), data)
            stream = self.read(raw)
            self.assertEqual(stream.arm_sme_info().state_required, v.ArmSmeState.SM)
            with self.assertRaises(v.VarchaError):
                stream.arm_sme_info(384)
        self.assertEqual(meta.transfer_bytes, 96)
        self.assertEqual(meta.byte_offset, 192)
        pair = v.decode(p, bytes.fromhex("ff75e025"))
        self.assertEqual(pair.arm_sme_info().predicate_written, 0x8001)
        self.assertEqual(pair.format(), "pext {p15.d, p0.d}, pn15[1]")
        self.assertFalse(v.decode(p, bytes.fromhex("200442a1")).available)

    def test_tile_alias_and_checked_edits(self):
        i = self.read("402083a0")
        m = i.arm_sme_info()
        self.assertEqual((m.za_read, m.za_written, m.za_bits), (0x1111, 0x1111, 32))
        self.assertEqual((m.predicate_read, m.vector_read), (3, 12))
        args = v.arm_sme_tile(1), v.arm_p(0), v.arm_p(1), v.arm_z(2), v.arm_z(3)
        changed = v.arm_sme_make(self.p, i.code, *args)
        self.assertEqual(changed.arm_sme_info().za_written, 0x2222)
        self.assertEqual(changed.encode(), i.with_operand(0, args[0]).encode())
        with self.assertRaises(v.VarchaError):
            v.arm_sme_make(self.p, i.code, v.arm_sme_tile(4), *args[1:])
        with self.assertRaises(v.VarchaError):
            v.arm_sme_tile(16)

    def test_scaled_address_and_optional_features(self):
        raw = bytes.fromhex("59b545a1")
        i = v.decode(v.Profile.named(v.Target.ARM, "a64-sme"), raw)
        self.assertFalse(i.available)
        self.assertIsNone(i.arm_sme_info().transfer_bytes)
        m = i.arm_sme_info(512)
        self.assertEqual((m.transfer_bytes, m.byte_offset), (256, 1280))
        self.assertEqual((m.registers[0], m.stride[0]), (4, 4))
        self.assertTrue(m.scaled and m.non_temporal)
        with self.assertRaises(v.VarchaError):
            i.arm_sme_info(384)
        self.assertEqual(self.read("00801fe1").arm_sme_info().transfer_bytes, 64)
        self.assertEqual(self.read("efb784e0").arm_sme_info().orientation,
                         v.ArmSmeOrientation.VERTICAL)
        i = v.decode(self.p, raw)
        self.assertTrue(i.available)
        self.assertEqual(v.arm_sme_make(self.p, i.code, *i.operands).encode(), raw)
