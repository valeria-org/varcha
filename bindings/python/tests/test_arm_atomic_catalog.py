"""Checked A64 ordered, exclusive and atomic construction through the installed API."""
import unittest

import varcha as v
from varcha import ArmAtomicOperation as Op, ArmAtomicOrder as Order


class AtomicCatalog(unittest.TestCase):
    def test_examples(self):
        forms = v.arm_atomic_examples()
        self.assertEqual(len(forms), 237)
        selectors = set()
        for code, example in forms.items():
            with self.subTest(code=hex(code)):
                info = example.arm_atomic_info()
                fields = (info.operation, info.order, info.element_bits, info.elements)
                selectors.add(fields)
                self.assertEqual(code, v.arm_atomic_select(*fields))
                self.assertFalse(example.bytes or info.constrained)
                self.assertEqual(info.options, example.profile.options)
                i = v.arm_atomic_make(example.profile, code, *example.operands, ip=0x100)
                self.assertFalse(i.bytes)
                self.assertEqual(i.origin.ip, 0x100)
                raw = i.encode(0x400)
                self.assertEqual(len(raw), 4)
                j = v.decode(example.profile, raw, 0x400)
                self.assertEqual((j.code, j.operands, j.arm_atomic_info()),
                                 (code, example.operands, info))
                self.assertEqual(i.arm_load_info(), j.arm_load_info())
                if info.options:
                    p = v.Profile.named(v.Target.ARM, "a64")
                    self.assertFalse(v.decode(p, raw).available)
                    with self.assertRaises(v.VarchaError) as err:
                        v.arm_atomic_make(p, code, *example.operands)
                    self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertEqual(len(selectors), 237)

    def test_words_and_ordering(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+all.
        for hx, op, order, bits, count in [
            ("82fc6048", Op.COMPARE_SWAP, Order.ACQ_REL, 64, 2),
            ("41009099", Op.LOAD_SIGNED_DOUBLE, Order.ACQUIRE_PC, 32, 1),
            ("808422c8", Op.STORE_EXCLUSIVE, Order.RELEASE, 64, 2),
            ("ff03e3f8", Op.ADD, Order.ACQ_REL, 64, 1),
            ("8080e119", Op.SWAP, Order.ACQ_REL, 64, 2),
        ]:
            code = v.arm_atomic_select(op, order, bits, count)
            profile = v.arm_atomic_examples()[code].profile
            source = v.decode(profile, bytes.fromhex(hx))
            i = v.arm_atomic_make(profile, code, *source.operands)
            self.assertEqual(i.encode().hex(), hx)
            meta = i.arm_atomic_info()
            self.assertEqual(meta.order, order)
            self.assertEqual(meta.effective_order, Order.RELEASE if op == Op.ADD else order)

    def test_bad_operands_and_codes(self):
        for args in [(Op.LOAD, Order.RELEASE, 32, 1), (255, 0, 32, 1),
                     (Op.COMPARE_SWAP, Order.RELAXED, 8, 2), (Op.ADD, Order.ACQUIRE, 64, 0)]:
            with self.assertRaises(v.VarchaError) as err:
                v.arm_atomic_select(*args)
            self.assertEqual(err.exception.status, v.Status.OPERAND)
        code = v.arm_atomic_select(Op.COMPARE_SWAP, Order.ACQ_REL, 64, 2)
        profile = v.arm_atomic_examples()[code].profile
        regs = tuple(map(v.Operand.reg, (32, 33, 34, 35)))
        mem = v.Operand.mem(v.Memory(base=36, width=64))
        self.assertEqual(v.arm_atomic_make(profile, code, *regs, mem).encode().hex(), "82fc6048")
        for operands in [(), (*regs[:3], mem), (regs[1], *regs[1:], mem),
                         (*regs, v.Operand.mem(v.Memory(base=36, width=128))),
                         (*regs, v.Operand.mem(v.Memory(base=36, width=64, displacement=8))),
                         (*regs, mem, mem)]:
            with self.assertRaises(v.VarchaError):
                v.arm_atomic_make(profile, code, *operands)
        for bad in [code | 32, 0xd503201f]:
            with self.assertRaises(v.VarchaError) as err:
                v.arm_atomic_make(profile, bad, *regs, mem)
            self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        with self.assertRaises(v.VarchaError) as err:
            v.arm_atomic_make(profile, code, *regs, mem, ip=2)
        self.assertEqual(err.exception.status, v.Status.ALIGNMENT)
