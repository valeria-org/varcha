"""A64 system operations and target-local extension bits."""
import unittest

import varcha as v


class SystemForms(unittest.TestCase):
    def test_register_names(self):
        p = v.Profile(v.Target.ARM, 64)
        reg = v.ArmSystemRegister
        self.assertEqual(reg.from_name(p, "dBgDtRrX_eL0").id, 0x9828)
        self.assertEqual(reg.from_name(p, "DBGDTRTX_EL0", read=False).id, 0x9828)
        self.assertEqual(reg.from_fields(3, 0, 2, 0, 1).pair_name, "ttbr1_el1")
        self.assertIsNone(reg.from_id(0xda10).pair_name)
        self.assertEqual(reg.from_name(p, "BRBTGT31_EL1").id, 0x8c7e)
        self.assertEqual(reg.from_name(p, "ICC_PPI_PRIORITYR15_EL1").id, 0xc67f)
        self.assertEqual(reg.from_name(v.Profile.named(v.Target.ARM, "apple-m1-max"),
                                       "pmcr0_el1").id, 53120)
        for text in ("", "DBGDTRTX_EL0", "PMEVCNTR31_EL0", "pmcr0_el1", "NZCV\0", "Å"):
            with self.assertRaises(v.VarchaError) as err:
                reg.from_name(p, text)
            self.assertEqual(err.exception.status, v.Status.OPERAND)

    def test_random_status(self):
        p = v.Profile(v.Target.ARM, 64)
        for text in ("RNDR", "RNDRRS"):
            reg = v.ArmSystemRegister.from_name(p, text)
            i = v.arm_system64_make(p, 0xd5300000, v.Operand.reg(63), v.Operand.reg(reg.id))
            self.assertEqual((i.effects.written, i.effects.cleared), (4, 11))
            self.assertEqual(i.format(), "mrs xzr, " + text.lower())
            self.assertEqual(i.effects, v.decode(p, i.encode()).effects)
            self.assertIsNone(v.ArmSystemRegister.from_id(reg.id, read=False).name)

    def test_named_operations(self):
        p = v.Profile(v.Target.ARM, 64, extensions=v.profile_extensions(v.Target.ARM)["sysinstr128"])
        operations = v.arm_system_operations()
        self.assertEqual(len(operations), 444)
        self.assertEqual(len({(op.name, op.keyword) for op in operations.values()}), 444)
        for key, op in operations.items():
            rt = 31 if op.arguments == v.ArmSystemArguments.OMITTED else 4
            i = op.make(p, rt, ip=4)
            self.assertEqual(i.ip, 4)
            self.assertEqual(i.arm_system_op(), op)
            self.assertEqual(i.encode(), (key | rt).to_bytes(4, "little"))
            decoded = v.decode(p, i.encode())
            self.assertEqual(decoded.arm_system_op(), op)
            self.assertEqual(i.format(), decoded.format())
            self.assertEqual(i.render(aliases=False).text, decoded.render(aliases=False).text)
        pair = operations[0xd5489720]
        self.assertEqual(pair.keyword, "vae1nxs")
        self.assertEqual(pair.make(p, 30).format(), "tlbip vae1nxs, x30, xzr")
        with self.assertRaises(v.VarchaError) as e:
            pair.make(p, 3)
        self.assertEqual(e.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as e:
            pair.make(v.Profile(v.Target.ARM, 64), 4)
        self.assertEqual(e.exception.status, v.Status.PROFILE)
        with self.assertRaises(OverflowError):
            pair.make(p, 256)
        x = operations[0xd5087800].make(p, 4)
        self.assertEqual(x.format(), "at s1e1r, x4")
        self.assertEqual(x.with_operand(3, v.Operand.imm(1)).arm_system_op().keyword, "s1e1w")
        self.assertIsNone(v.decode(p, bytes.fromhex("1f2003d5")).arm_system_op())
        # A register-free alias must not hide a nonzero encoded Rt field.
        i = v.decode(p, bytes.fromhex("047508d5"))
        self.assertIsNone(i.arm_system_op())
        self.assertEqual(i.format(), "sys #0, c7, c5, #0, x4")

    def test_examples(self):
        base = v.Profile.named(v.Target.ARM, "a64")
        examples = v.arm_system64_examples()
        self.assertEqual(len(examples), 36)
        for code, example in examples.items():
            with self.subTest(code=hex(code)):
                self.assertFalse(example.bytes)
                made = v.arm_system64_make(example.profile, code, *example.operands)
                i = v.decode(example.profile, example.encode())
                self.assertEqual(made.encode(), i.bytes)
                self.assertEqual((i.code, i.operands), (code, example.operands))
                self.assertEqual(i.format(), made.format())
                if example.profile != base:
                    disabled = v.decode(base, i.bytes)
                    self.assertFalse(disabled.available)
                    self.assertEqual(disabled.operands, i.operands)
                    with self.assertRaises(v.VarchaError) as err:
                        disabled.encode()
                    self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_tindex(self):
        for feature, raw, expected, reads, writes, flow in [
            ("tev", "e00fe2d4", "tenter #127, nb", 0, 0, v.Flow.TRAP),
            ("tev", "e007ffd6", "texit nb", 0, 0, v.Flow.RETURN),
            ("s1poe2", "200080d5", "tchangef x0, x1", 2, 1, v.Flow.NEXT),
            ("s1poe2", "ff0f96d5", "tchangeb xzr, #127, nb", 0, 0, v.Flow.NEXT),
        ]:
            with self.subTest(expected=expected):
                p = v.Profile(v.Target.ARM, 64, extensions=v.profile_extensions(v.Target.ARM)[feature])
                i = v.decode(p, bytes.fromhex(raw))
                self.assertEqual((i.effects.reads, i.effects.writes, i.flow), (reads, writes, flow))
                self.assertEqual(i.format(), expected)
                self.assertEqual(v.arm_system64_make(p, i.code, *i.operands).encode(), i.bytes)
                with self.assertRaises(v.VarchaError) as err:
                    v.arm_system64_make(p, i.code, *i.operands[:-1], v.Operand.imm(2))
                self.assertEqual(err.exception.status, v.Status.RANGE)

    def test_pair(self):
        bit = v.profile_extensions(v.Target.ARM)["sysinstr128"]
        p = v.Profile(v.Target.ARM, 64, extensions=bit)
        fields = v.Operand.imm(2), v.Operand.index(4), v.Operand.imm(1)
        def pair(a, b):
            return v.arm_system64_make(p, 0xd5480000, *fields, v.Operand.reg(a), v.Operand.reg(b))
        i = pair(32, 33)
        self.assertEqual(i.encode().hex(), "20044ad5")
        self.assertEqual(v.arm_select("sysp", *i.operands, profile=p), i)
        self.assertEqual(i.format(), "sysp #2, c0, c4, #1, x0, x1")
        self.assertEqual(pair(63, 63).format(), "sysp #2, c0, c4, #1")
        for a, b in ((32, 34), (33, 34), (63, 32)):
            with self.assertRaises(v.VarchaError):
                pair(a, b)

    def test_immediates(self):
        examples = v.arm_system64_examples()
        for code in (0xd501401f, 0xd501421f):
            i = examples[code]
            with self.assertRaises(v.VarchaError):
                v.arm_system64_make(i.profile, code, i.operands[0], v.Operand.imm(2))
        p = examples[0xd503323f].profile
        dsb = v.arm_system64_make(p, 0xd503323f, v.Operand.imm(10))
        self.assertEqual(dsb.format(), "dsb ishnxs")
        self.assertEqual(dsb.encode().hex(), "3f3a03d5")
