"""Public A32 and Thumb control forms, prefetch address recipes and ADR."""
from dataclasses import replace
import unittest

import varcha as v
from varcha import ArmPrefetchHint as H, ArmPrefetchOp as Op, ArmShift32 as Shift, Operand as O


class ControlAndAddressing(unittest.TestCase):
    def setUp(self):
        self.a = v.Profile.named(v.Target.ARM, "a32")
        self.t = v.Profile.named(v.Target.ARM, "t32")
        self.m = v.Profile.named(v.Target.ARM, "t32-m")

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    @staticmethod
    def args(f):
        if not f.arity:
            return ()
        if f.name in ("pac", "pacbti", "aut"):
            return O.reg(12), O.reg(14), O.reg(13)
        if f.name in ("autg", "pacg", "bxaut"):
            return O.reg(0), O.reg(1), O.reg(2)
        if f.name in ("tt", "ttt", "tta", "ttat"):
            return O.reg(1), O.reg(2)
        if f.name in ("bxj", "blxns", "bxns"):
            return (O.reg(2),)
        if f.name == "subs":
            return O.reg(15), O.reg(14), O.imm(4)
        if f.arity == 2:
            return O.imm(3), O.imm(19)
        return (O.imm({"hint": 8, "hint.w": 8, "cps": 19}.get(f.name, 1)),)

    def test_control_catalog(self):
        for profile, count in [(self.a, 29), (self.t, 41), (replace(self.m, extensions_1=14), 35)]:
            for big in (0, 1):
                p = replace(profile, options=profile.options | big)
                forms = v.arm_control32_forms(p)
                self.assertEqual(len(forms), count)
                for key, f in forms.items():
                    with self.subTest(p=p, form=f):
                        self.assertEqual(v.arm_control32_named(p, f.name.upper(), f.arity), f)
                        self.assertEqual(v.arm_control32_from_code(p, key), f)
                        args = self.args(f)
                        i = v.arm_control32_make(p, key, *args)
                        self.assertFalse(i.bytes)
                        decoded = v.decode(p, i.encode())
                        for item in (i, decoded):
                            self.assertEqual(item.arm_control32_form(), f)
                            self.assertEqual(item.operands, args)
                            self.assertEqual(item.format(), i.format())
                            self.assertEqual(item.effects, i.effects)
                            self.assertEqual(item.flow, i.flow)
                            self.assertIsNone(item.arm_prefetch_info())
                        pred = {"condition": 1} if p.mode == 32 else {"origin": v.Cursor(2, 0x18)}
                        if f.name == "sg":
                            j = f.make(p, *args, **pred)
                            self.assertEqual(j.format(), "sg")
                            self.assertFalse(j.effects.read)
                        elif f.allows_predicate:
                            j = f.make(p, *args, **pred)
                            self.assertEqual(j.arm_control32_form(), f)
                            self.assertEqual(j.effects.read & 4, 4)
                            self.assertEqual(j.normalized().effects, j.effects)
                        else:
                            with self.assertRaises(v.VarchaError):
                                f.make(p, *args, **pred)

    def test_mainline_availability(self):
        opts = v.profile_extensions_1(v.Target.ARM)
        full = replace(self.m, extensions_1=opts["v8.1m"] | opts["m-security"] | opts["m-pacbti"])
        for word in ("aff31d80", "aff30f80", "7fe97fe9"):
            raw = bytes.fromhex(word)
            inactive = v.decode(self.m, raw)
            self.assertTrue(inactive.available)
            self.assertTrue(inactive.arm_control32_form().no_effect)
            self.assertFalse(v.decode(full, raw).arm_control32_form().no_effect)
            self.assertEqual(inactive.encode(), raw)
        for word in ("51fb020f", "0447", "9fe807c0", "4de8c0f2"):
            raw = bytes.fromhex(word)
            disabled = v.decode(self.m, raw)
            self.assertFalse(disabled.available)
            self.assertFalse(disabled.arm_control32_form().available)
            self.rejected(v.Status.PROFILE, disabled.encode)
            self.assertEqual(v.decode(full, raw).encode(), raw)
        for word in ("6c47", "9fe80000", "4fe800f1"):
            raw = bytes.fromhex(word)
            bad = v.decode(full, raw)
            self.assertFalse(bad.available)
            self.assertEqual(bad.replay(), raw)
            form = bad.arm_control32_form()
            self.assertTrue(form.available)
            self.rejected(v.Status.PROFILE, bad.encode)
            self.rejected(v.Status.OPERAND, form.make, full, *bad.operands)

    def test_mainline_hint_and_barrier_space(self):
        for value in (5, 18, 22, 239):
            raw = bytes((0xaf, 0xf3, value, 0x80))
            m = v.decode(self.m, raw)
            self.assertEqual(m.format(), f"hint.w #{value}")
            self.assertTrue(m.arm_control32_form().no_effect)
            if value != 239:
                self.assertNotEqual(v.decode(self.t, raw).format(), m.format())
        pred = v.Cursor(a=8)
        esb = v.arm_control32_named(self.m, "esb", 0)
        self.assertTrue(esb.no_effect)
        self.assertEqual(esb.make(self.m, origin=pred).format(), "esbeq")
        dsb = v.arm_control32_named(self.m, "dsb", 1)
        for option, name in [(0, "ssbb"), (4, "pssbb")]:
            i = dsb.make(self.m, O.imm(option))
            self.assertEqual(i.format(), name)
            self.assertEqual(i.render(aliases=False).text, f"dsb #{option}")
            self.rejected(v.Status.CONTEXT, dsb.make, self.m, O.imm(option), origin=pred)
        self.assertEqual(dsb.make(self.m, O.imm(11)).format(), "dsb #11")
        self.assertEqual(dsb.make(self.t, O.imm(11)).format(), "dsb ish")
        self.rejected(v.Status.RANGE, dsb.make, self.m, O.imm(16))

    def test_control_disambiguation(self):
        one = v.arm_control32_named(self.a, "cpsie", 1)
        two = v.arm_control32_named(self.a, "cpsie", 2)
        self.assertNotEqual(one.code, two.code)
        self.assertFalse(two.allows_predicate)
        i = two.make(self.a, O.imm(3), O.imm(19))
        self.assertEqual((i.encode().hex(), i.format()), ("d3000af1", "cpsie if, #19"))
        self.rejected(v.Status.OPERAND, one.make, self.a, *i.operands)
        self.rejected(v.Status.UNSUPPORTED, v.arm_control32_named, self.t, "cpsie", 0)
        self.rejected(v.Status.UNSUPPORTED, v.arm_control32_named, self.m, "eret")
        self.rejected(v.Status.UNSUPPORTED, v.arm_control32_from_code, self.t, one.code)
        self.rejected(v.Status.PROFILE, v.arm_control32_forms, v.Profile(v.Target.ARM, 64))
        self.rejected(v.Status.UNSUPPORTED, v.arm_control32_forms, v.Profile(v.Target.X86, 32))
        self.rejected(v.Status.PROFILE, v.arm_control32_forms, replace(self.a, options=1 << 63))
        self.rejected(v.Status.OPERAND, one.make, self.a, O.target(1))
        self.rejected(v.Status.OPERAND, one.make, self.a, O.imm(1), condition=15)
        self.rejected(v.Status.CONTEXT, one.make, self.a, O.imm(1), origin=v.Cursor(a=8))
        self.rejected(v.Status.CONTEXT, v.arm_control32_named(self.t, "wfi").make, self.t, condition=1)

    def test_control_hints_and_exception_return(self):
        hint = v.arm_control32_named(self.t, "hint.w", 1)
        self.rejected(v.Status.OPERAND, hint.make, self.t, O.imm(3))
        self.rejected(v.Status.RANGE, hint.make, self.t, O.imm(256))
        wfi = v.arm_control32_named(self.t, "wfi.w").make(self.t, origin=v.Cursor(2, 8))
        self.assertEqual((wfi.format(), wfi.encode().hex()), ("wfieq.w", "aff30380"))
        self.rejected(v.Status.CONTEXT, wfi.encode, 4)
        ret = v.arm_control32_named(self.t, "subs", 3)
        i = ret.make(self.t, O.reg(15), O.reg(14), O.imm(4))
        self.assertEqual((i.encode().hex(), i.format()), ("def3048f", "subs pc, lr, #4"))
        self.assertEqual(i.flow, v.Flow.RETURN)
        self.assertEqual(i.effects.written, 0x1ff)
        self.rejected(v.Status.OPERAND, i.with_operand(2, O.imm(0)).encode)
        self.rejected(v.Status.OPERAND, i.with_operand(0, O.reg(1)).encode)

    def test_prefetch_address_classes(self):
        for profile in (self.a, self.t, self.m):
            for big in (0, 1):
                p = replace(profile, options=profile.options | big)
                at = v.Cursor(0x1000 if p.mode == 32 else 0x1002)
                keys = set()
                for hint in H:
                    examples = [(Op.immediate(hint, 14, -255), 1 << 14),
                                (Op.immediate(hint, 14, 4095), 1 << 14),
                                (Op.register(hint, 2, 0, amount=3), 5)]
                    if hint != H.PLDW:
                        examples.append((Op.literal(hint, 0xfe4), 1 << 15))
                    for op, mask in examples:
                        with self.subTest(p=p, op=op):
                            key = op.code(p)
                            keys.add(key)
                            i = v.arm_prefetch_make(p, op, origin=at)
                            self.assertEqual(i.code, key)
                            self.assertFalse(i.bytes)
                            decoded = v.decode(p, i.encode(), at.ip)
                            self.assertEqual(i.format(), decoded.format())
                            for item in (i, decoded):
                                self.assertEqual(item.arm_prefetch_info(), v.ArmPrefetchInfo(op, mask, False))
                                self.assertIsNone(item.arm_control32_form())
                                self.assertEqual(item.operands[0].value.width, 0)
                                self.assertEqual((item.effects.reads, item.effects.writes), (0, 0))
                self.assertEqual(len(keys), 8)

    def test_shift_and_carry(self):
        op = Op.register(H.PLD, 2, 0, subtract=True, shift=Shift.ROR)
        i = op.make(self.a)
        self.assertEqual((i.encode().hex(), i.format()), ("60f052f7", "pld [r2, -r0, rrx]"))
        self.assertEqual((i.effects.read, i.arm_prefetch_info().gpr_read), (2, 5))
        self.rejected(v.Status.OPERAND, op.make, self.t)
        changed = i.with_operand(2, O.imm(8))
        self.assertEqual(changed.arm_prefetch_info().op, replace(op, amount=8))
        self.assertEqual(changed.normalized().effects.read, 0)
        self.rejected(v.Status.CONTEXT, Op.register(H.PLI, 15, 2).make(self.a).encode, 4)
        self.rejected(v.Status.OPERAND, Op.register(H.PLDW, 15, 2).make, self.a)
        self.rejected(v.Status.OPERAND, Op.register(H.PLD, 2, 13).code, self.m)
        self.assertEqual(Op.register(H.PLD, 2, 13).make(self.t).format(), "pld [r2, sp]")

    def test_literal_movement_and_signed_zero(self):
        op = Op.literal(H.PLD, 0xfe4)
        i = op.make(self.t, origin=v.Cursor(0x1002))
        self.assertEqual((i.format(), i.encode().hex()), ("pld [pc, #-32]", "1ff820f0"))
        self.assertEqual(i.render(symbols={0xfe4: "item"}).text, "pld item")
        self.assertEqual(i.encode(0x1006).hex(), "1ff824f0")
        self.rejected(v.Status.RANGE, i.encode, 0x8000)
        pred = op.make(self.t, origin=v.Cursor(0x1002, 8))
        self.assertEqual(pred.format(), "pldeq [pc, #-32]")
        self.rejected(v.Status.CONTEXT, pred.encode, 0x1006)
        prefix = v.decode(self.t, bytes.fromhex("08bf"), 0x1000)
        self.assertEqual(v.assemble([v.Block(0x1004, (prefix, pred))]).data.hex(), "08bf1ff824f0")
        for p, word in [(self.a, "00f05ff5"), (self.t, "1ff800f0"), (self.t, "32f800fc")]:
            raw = bytes.fromhex(word)
            decoded = v.decode(p, raw)
            info = decoded.arm_prefetch_info()
            self.assertTrue(info.negative_zero)
            self.assertEqual(decoded.encode(), raw)
            canonical = info.op.make(p)
            self.assertFalse(canonical.arm_prefetch_info().negative_zero)
            self.assertEqual(decoded.operands, canonical.operands)
            self.assertNotEqual(canonical.encode(), raw)

    def test_prefetch_rejects_bad_fields(self):
        op = Op.register(H.PLD, 2, 0)
        for malformed in (replace(op, shift=9), replace(op, index=15), replace(op, subtract=2),
                          replace(op, target=1), replace(op, displacement=1),
                          Op.literal(H.PLDW, 0), replace(op, hint=3), replace(op, address=3)):
            self.rejected(v.Status.OPERAND, malformed.make, self.a)
        self.rejected(v.Status.CONTEXT, op.make, self.a, origin=v.Cursor(a=8))
        self.rejected(v.Status.RANGE, Op.immediate(H.PLI, 1, -256).make, self.t)
        self.rejected(v.Status.RANGE, Op.immediate(H.PLI, 1, 1 << 16).make, self.a)
        self.rejected(v.Status.RANGE, Op.literal(H.PLI, 0x2000).make, self.t)
        self.rejected(v.Status.PROFILE, op.make, v.Profile(v.Target.ARM, 64))
        for bad in (replace(op, base=256), replace(op, index=-1), replace(op, target=1 << 32),
                    replace(op, displacement=1 << 31), replace(op, amount=256)):
            with self.assertRaises(OverflowError):
                bad.make(self.a)

    def test_adr32_explicit_and_checked_relocation(self):
        i = v.arm_adr32(self.a, 1, 0x1014, condition=1, origin=v.Cursor(0x1000))
        self.assertEqual((i.format(), i.encode().hex()), ("adrne r1, 0x1014", "0c108f12"))
        self.assertEqual(i.render(aliases=False).text, "addne r1, pc, #12")
        self.assertEqual(i.normalized(0x1010).render(aliases=False).text, "subne r1, pc, #4")
        self.assertEqual(i.with_operand(1, O.target(0xffc)).format(), "adrne r1, 0xffc")
        for word, mnemonic in [("92244f92", "subls"), ("92248f92", "addls")]:
            j = v.decode(self.a, bytes.fromhex(word))
            self.assertEqual(j.render(aliases=False).text, f"{mnemonic} r2, pc, #2449473536")
        self.rejected(v.Status.PROFILE, v.arm_adr32, self.t, 1, 0)
        self.rejected(v.Status.CONTEXT, v.arm_adr32, self.a, 1, 0, origin=v.Cursor(a=8))
        self.rejected(v.Status.OPERAND, v.arm_adr32, self.a, 15, 0)
        self.rejected(v.Status.RANGE, v.arm_adr32, self.a, 1, 0x23567890)
        with self.assertRaises(OverflowError):
            v.arm_adr32(self.a, 0, 0x100000000)
