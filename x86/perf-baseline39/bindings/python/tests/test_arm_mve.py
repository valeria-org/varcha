"""M-profile predicate transitions, register aliases and independent scalar FP."""
import unittest
from dataclasses import replace
import varcha as v


class TestMve(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.named(v.Target.ARM, "t32-mve")

    def test_inventory(self):
        forms = v.arm_mve_examples()
        self.assertEqual(len(forms), 846)
        for key, i in forms.items():
            built = v.arm_mve_make(i.profile, key, *i.operands)
            seen = v.decode(i.profile, built.encode())
            self.assertEqual(seen.arm_mve_info(), i.arm_mve_info())
            self.assertEqual(seen.code, key)
            self.assertEqual(seen.format(), i.format())
        self.assertIsNone(v.decode(self.p, bytes.fromhex("00bf")).arm_mve_info())

    def test_vpt(self):
        data = bytes.fromhex("41fe022f 02ef4628 12ff4628 24ef4868 01fe6f0f")
        items = list(v.Decoder(self.p, data, ip=0x1000))
        masks = [0, 9, 18, 20, 24, 0]
        self.assertEqual(len(items), 5)
        for idx, i in enumerate(items):
            x = i.arm_mve_info()
            self.assertEqual((x.mask_before, x.mask_after), tuple(masks[idx:idx+2]))
            j = v.arm_mve_make(self.p, i.code, *i.operands, origin=v.Cursor(i.ip, b=x.mask_before))
            self.assertEqual(j.arm_mve_info(), x)
            self.assertEqual(j.encode(), i.replay())
            with self.assertRaises(v.VarchaError) as err:
                j.encode(0x2000)
            self.assertEqual(err.exception.status, v.Status.CONTEXT)
        x = items[3].arm_mve_info()
        self.assertEqual((x.q_read, x.q_written, x.element_bits), (28, 8, 32))
        self.assertEqual(items[4].format(), "vcmpe.u8 cs, q0, zr")
        self.assertEqual(items[4].arm_mve_info().gpr_read, 0)
        self.assertEqual(items[0].with_operand(3, v.Operand.imm(8)).arm_mve_info().mask_after, 8)
        with self.assertRaises(v.VarchaError):
            v.arm_mve_make(self.p, items[0].code, *items[0].operands, origin=v.Cursor(b=8))

    def test_disabled_float_and_bad_registers(self):
        data = bytes.fromhex("16ff580d")
        disabled = v.decode(self.p, data)
        self.assertFalse(disabled.available)
        self.assertTrue(disabled.arm_mve_info().floating_point)
        with self.assertRaises(v.VarchaError):
            disabled.encode()
        flags = v.profile_options(v.Target.ARM)
        p = replace(self.p, options=self.p.options | flags["m-fp"] | flags["fp16"])
        self.assertFalse(v.decode(p, data).available)
        p = replace(p, extensions_hi=v.profile_extensions_hi(v.Target.ARM)["mve-fp"])
        self.assertEqual(v.decode(p, data).encode(), data)
        i = v.decode(self.p, bytes.fromhex("03fe4d0f"))
        self.assertFalse(i.available)
        self.assertTrue(i.arm_mve_info().constrained)
        with self.assertRaises(v.VarchaError):
            v.arm_mve_make(self.p, i.code, *i.operands)

    def test_selects_and_core_shifts(self):
        main = replace(self.p, options=self.p.options & ~v.profile_options(v.Target.ARM)["mve"],
                       extensions_hi=v.profile_extensions_hi(v.Target.ARM)["v8.1m"])
        select = v.decode(main, bytes.fromhex("5fea3080"))
        self.assertEqual(select.format(), "csel r0, zr, r0, lo")
        self.assertEqual(select.arm_mve_info().gpr_read, 1)
        self.assertEqual(v.arm_mve_make(main, select.code, *select.operands).encode(), select.bytes)
        with self.assertRaises(v.VarchaError) as error:
            v.arm_mve_make(main, select.code, *select.operands, origin=v.Cursor(a=8))
        self.assertEqual(error.exception.status, v.Status.CONTEXT)
        shift = bytes.fromhex("5fea8d41")
        self.assertFalse(v.decode(main, shift).available)
        i = v.decode(self.p, shift)
        self.assertEqual(i.format(), "uqrshll lr, r1, #48, r4")
        m = i.arm_mve_info()
        self.assertEqual((m.gpr_read, m.gpr_written, m.element_bits), (0x4012, 0x4002, 64))
        self.assertFalse(m.may_set_qc)

    def test_transfers(self):
        data = bytes.fromhex("9dfc430f")
        gather = v.decode(self.p, data)
        self.assertEqual(gather.format(), "vldrw.u32 q0, [sp, q1, uxtw #2]")
        dest, addr = gather.operands
        self.assertEqual(addr, v.Operand.mem(v.Memory(base=13, index=161, scale=4, width=128)))
        made = v.arm_mve_make(self.p, gather.code, dest, addr, origin=v.Cursor(b=8))
        x = made.arm_mve_info()
        self.assertEqual((x.gpr_read, x.q_read, x.q_written, x.p0_read), (8192, 2, 1, True))
        self.assertEqual(made.encode(), data)
        for kwargs in (dict(index=160), dict(width=32), dict(scale=2), dict(displacement=4)):
            with self.assertRaises(v.VarchaError):
                v.arm_mve_make(self.p, gather.code, dest, v.Operand.mem(replace(addr.value, **kwargs)))
        group = v.decode(self.p, bytes.fromhex("b0fc611e"))
        self.assertEqual(group.format(), "vld43.8 {q0, q1, q2, q3}, [r0]!")
        x = group.arm_mve_info()
        self.assertEqual((x.q_read, x.q_written, x.gpr_written), (15, 15, 1))
        self.assertEqual(v.arm_mve_make(self.p, group.code, *group.operands).encode(), group.bytes)
        with self.assertRaises(v.VarchaError):
            v.arm_mve_make(self.p, group.code, *group.operands, origin=v.Cursor(b=8))
        neg = v.decode(self.p, bytes.fromhex("30ec001e"))
        self.assertIn("#-0", neg.format())
        self.assertEqual(neg.encode(), neg.bytes)
        self.assertEqual(v.arm_mve_make(self.p, neg.code, *neg.operands).encode(), bytes.fromhex("b0ec001e"))

    def test_padded_register_lists(self):
        for raw in ("30ed030b", "80ec030b"):
            i = v.decode(self.p, bytes.fromhex(raw))
            self.assertTrue(i.available)
            self.assertEqual(v.arm_vfp_make(self.p, i.code, *i.operands).encode(), i.bytes)
            self.assertEqual(i.operands[0].value.width, 64)
