"""A64 pointer-authentication forms, optional effects and typed edits."""
from dataclasses import replace
import unittest

import varcha as v

reg = v.Operand.reg
mem = v.Operand.mem
target = v.Operand.target
SP = 1 << 31
LR = 1 << 30


class PAuth(unittest.TestCase):
    def setUp(self):
        opts = v.profile_options(v.Target.ARM)
        self.plain = v.Profile(v.Target.ARM, 64)
        self.base = replace(self.plain, options=opts["pauth"])
        self.full = replace(self.plain, options=opts["pauth-lr"])

    def rejected(self, status, fn, *args, **kwargs):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.status, status)

    def test_all_dedicated_forms(self):
        forms = v.arm_pauth_forms()
        self.assertEqual(len(forms), 51)
        self.assertEqual((self.base.options, self.full.options), (1 << 62, 1 << 63))
        self.assertEqual(sum(f.options == self.base.options for f in forms.values()), 35)
        self.assertEqual(sum(f.options == self.full.options for f in forms.values()), 16)
        self.assertEqual(sum(f.has_label for f in forms.values()), 4)
        self.assertEqual(sum(f.is_load for f in forms.values()), 4)
        self.assertEqual(sum(f.writeback for f in forms.values()), 2)
        for key, form in forms.items():
            with self.subTest(name=form.name, code=hex(key)):
                self.assertEqual(form, v.arm_pauth_from_code(key))
                self.assertEqual(form, v.arm_pauth_named(form.name.upper(), writeback=form.writeback))
                ex = form.example()
                self.assertEqual(ex.ip, 0x1000)
                self.assertFalse(ex.bytes)
                self.assertEqual(ex.profile.options, form.options)
                self.assertEqual(len(ex.operands), form.arity)
                raw = ex.encode()
                self.assertEqual(len(raw), 4)
                copy = v.arm_pauth_make(self.full, key, *ex.operands, ip=ex.ip)
                self.assertEqual(copy.encode(), raw)
                self.assertEqual(copy.arm_pauth_info().options, form.options)
                for profile in (self.plain, self.base, self.full):
                    item = v.decode(profile, raw, ex.ip)
                    self.assertEqual(item.replay(), raw)
                    self.assertEqual(item.code, key)
                    self.assertEqual(item.mnemonic, form.name)
                    self.assertEqual(item.operands, ex.operands)
                    info = item.arm_pauth_info()
                    self.assertEqual(info.options, form.options)
                    self.assertFalse(info.inactive_hint)
                    self.assertEqual(info.read_bytes, 8 if form.is_load else 0)
                    enabled = profile == self.full or profile.options == form.options
                    self.assertEqual(item.available, enabled)
                    if enabled:
                        made = form.make(profile, *item.operands, ip=ex.ip)
                        self.assertEqual(made.encode(), raw)
                        self.assertEqual(made.effects, item.effects)
                        self.assertEqual(made.format(), item.format())
                        self.assertEqual(made.arm_pauth_info(), info)
                    else:
                        self.rejected(v.Status.PROFILE, form.make, profile, *ex.operands, ip=ex.ip)
                        self.rejected(v.Status.PROFILE, item.encode)

    def test_hints_and_pacm(self):
        hints = v.arm_pauth_hints()
        self.assertEqual(len(hints), 14)
        self.assertEqual(hints["pacm"], 39)
        for name, selector in hints.items():
            for profile in (self.plain, self.base, self.full):
                item = v.arm_hint_make(profile, selector)
                self.assertEqual(item.format(), name)
                self.assertTrue(item.available)
                info = item.arm_pauth_info()
                disabled = profile == self.plain or selector == 39 and profile == self.base
                self.assertEqual(info.inactive_hint, disabled)
                self.assertEqual(info, v.decode(profile, item.encode()).arm_pauth_info())
                if disabled:
                    self.assertEqual(info.gpr_read | info.gpr_written | info.gpr_read_if_pacm, 0)
                self.assertEqual(info.pacm_written, selector == 39 and profile == self.full)
                self.assertEqual(info.pc_read_if_pacm, selector in (25, 27) and profile == self.full)
                conditional = 0
                if profile == self.full:
                    if selector in (8, 10, 12, 14):
                        conditional = 1 << 15
                    elif selector in (29, 31):
                        conditional = 1 << 16
                self.assertEqual(info.gpr_read_if_pacm, conditional)
        self.assertIsNone(v.arm_hint_make(self.full, 0).arm_pauth_info())
        ret = v.arm_pauth_named("retab").make(self.full)
        self.assertEqual(ret.arm_pauth_info().gpr_read_if_pacm, 1 << 16)
        eret = v.arm_pauth_named("eretaa").make(self.full)
        self.assertTrue(eret.arm_pauth_info().exception_return)
        self.assertEqual(eret.effects.written, 15)

    def test_registers_and_loads(self):
        item = v.arm_pauth_named("blraa").make(self.full, reg(32), reg(64))
        self.assertEqual(item.flow, v.Flow.CALL)
        self.assertEqual(item.arm_pauth_info().gpr_read, SP | 1)
        self.assertEqual(item.arm_pauth_info().gpr_written, LR)
        self.assertEqual(item.with_operand(0, reg(33)).arm_pauth_info().gpr_read, SP | 2)
        self.rejected(v.Status.OPERAND, item.with_operand(1, reg(63)).encode)
        addr = v.Memory(base=64, displacement=-4096, width=64)
        load = v.arm_pauth_named("ldrab", writeback=True)
        item = load.make(self.base, reg(63), mem(addr))
        self.assertEqual(item.encode().hex(), "ff0fe0f8")
        self.assertEqual(item.arm_load_info(), v.ArmLoadInfo(SP, SP, 8, 0, False))
        info = item.arm_pauth_info()
        self.assertEqual((info.gpr_read, info.gpr_written, info.read_bytes), (SP, SP, 8))
        for bad in (replace(addr, target=0), replace(addr, width=32), replace(addr, base=63)):
            self.rejected(v.Status.OPERAND, load.make, self.full, reg(63), mem(bad))
        self.rejected(v.Status.OPERAND, load.make, self.full, reg(34), mem(replace(addr, base=34)))
        self.rejected(v.Status.OPERAND, v.arm_pauth_named("retaasppcr").make, self.full, reg(63))
        self.rejected(v.Status.UNSUPPORTED, v.arm_pauth_named, "retab", writeback=True)
        self.rejected(v.Status.UNSUPPORTED, v.arm_pauth_from_code, 0xf8220420)
        self.rejected(v.Status.PROFILE, load.make, v.Profile(v.Target.ARM, 32), reg(63), mem(addr))

    def test_modifier_labels(self):
        form = v.arm_pauth_named("retaasppc")
        item = form.make(self.full, target(0x1000), ip=0x1004)
        self.assertEqual(item.flow, v.Flow.RETURN)
        self.assertEqual(item.encode().hex(), "3f000055")
        self.assertEqual(item.encode(0x1008).hex(), "5f000055")
        self.assertEqual(item.format(), "retaasppc 0x1000")
        self.assertEqual(item.arm_pauth_info().gpr_read, SP | LR)
        self.assertTrue(item.arm_pauth_info().pc_read)
        self.rejected(v.Status.RANGE, item.encode, 0xffc)
        self.rejected(v.Status.RANGE, item.encode, 0x41000)
        self.rejected(v.Status.ALIGNMENT, form.make, self.full, target(1), ip=4)
        self.rejected(v.Status.OPERAND, form.make, self.full, v.Operand.imm(4), ip=4)
        wrap = form.make(self.full, target((1 << 64) - 4))
        self.assertEqual(wrap.encode(), item.encode())
