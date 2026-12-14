"""Unprivileged A64 transfer catalog, access metadata and checked edits."""
from dataclasses import replace
import ctypes
import unittest

import varcha as v
from varcha import ArmAtomicOperation as Op, ArmAtomicOrder as Order, ArmLsuiAddress as Address
from varcha import _abi


class Lsui(unittest.TestCase):
    def setUp(self):
        self.base = v.Profile.named(v.Target.ARM, "a64")
        self.bit = v.profile_extensions(v.Target.ARM)["lsui"]
        self.p = replace(self.base, extensions=self.bit)

    def test_catalog(self):
        self.assertEqual(ctypes.sizeof(_abi.ArmLsuiInfo), 40)
        examples = v.arm_lsui_examples()
        self.assertEqual(len(examples), 64)
        self.assertEqual(self.bit, 1 << 33)
        options = v.profile_options(v.Target.ARM)
        nofp = replace(self.p, options=options["no-fp"])
        nosimd = replace(self.p, options=options["no-asimd"])
        for code, example in examples.items():
            with self.subTest(code=hex(code)):
                self.assertEqual(example.profile, self.p)
                self.assertFalse(example.bytes)
                self.assertTrue(example.modifiers & v.ARM_UNPRIVILEGED)
                info = example.arm_lsui_info()
                self.assertIsInstance(info, v.ArmLsuiInfo)
                self.assertEqual(info.extensions, self.bit)
                self.assertFalse(info.constrained)
                self.assertEqual(v.arm_lsui_select(info.operation, info.order, info.element_bits,
                                                   info.elements, info.address), code)
                self.assertEqual(info.vector, info.element_bits == 128)
                self.assertEqual(info.writeback, info.address in (Address.PRE_INDEX, Address.POST_INDEX))
                self.assertEqual(info.non_temporal, info.address == Address.NON_TEMPORAL)
                self.assertEqual(max(info.read_bytes, info.written_bytes),
                                 info.elements * info.element_bits // 8)
                raw = example.encode()
                i = v.decode(self.p, raw)
                self.assertTrue(i.available)
                self.assertEqual(i.arm_lsui_info(), info)
                self.assertEqual(i.operands, example.operands)
                made = v.arm_lsui_make(self.p, code, *i.operands, ip=0x400)
                self.assertEqual(made.format(), i.format())
                self.assertEqual(made.encode(0x800), raw)
                self.assertEqual(made.arm_lsui_info(), info)
                disabled = v.decode(self.base, raw)
                self.assertFalse(disabled.available)
                self.assertEqual(disabled.arm_lsui_info(), info)
                self.assertEqual(disabled.replay(), raw)
                self.assertTrue(v.decode(nosimd, raw).available)
                self.assertEqual(v.decode(nofp, raw).available, not info.vector)
                with self.assertRaises(v.VarchaError) as err:
                    v.arm_lsui_make(self.base, code, *i.operands)
                self.assertEqual(err.exception.status, v.Status.PROFILE)
        self.assertIsNone(v.decode(self.p, bytes.fromhex("1f2003d5")).arm_lsui_info())

    def test_compare_pair(self):
        code = v.arm_lsui_select(Op.COMPARE_SWAP, Order.ACQ_REL, 64, 2)
        mem = v.Operand.mem(v.Memory(base=33, width=64))
        i = v.arm_lsui_make(self.p, code, *map(v.Operand.reg, (62, 63, 32, 33)), mem)
        self.assertEqual(i.encode().hex(), "20fcde49")
        self.assertEqual(i.format(), "caspalt x30, xzr, x0, x1, [x1]")
        m = i.arm_lsui_info()
        self.assertEqual((m.gpr_read, m.gpr_written), (0x40000003, 0x40000000))
        self.assertTrue(m.conditional_write and m.tagchecked)
        self.assertEqual((m.read_bytes, m.written_bytes), (16, 16))
        with self.assertRaises(v.VarchaError):
            i.with_operand(3, v.Operand.reg(36)).arm_lsui_info()
        for invalid in ("207c8149", "217c8249", "200082c9"):
            with self.assertRaises(v.VarchaError) as err:
                v.decode(self.p, bytes.fromhex(invalid))
            self.assertEqual(err.exception.status, v.Status.INVALID)

    def test_order_and_aliases(self):
        def read(hexbytes):
            return v.decode(self.p, bytes.fromhex(hexbytes))
        i = read("3f04e219")
        self.assertEqual(i.format(), "ldtaddal w2, wzr, [x1]")
        m = i.arm_lsui_info()
        self.assertEqual((m.order, m.effective_order), (Order.ACQ_REL, Order.RELEASE))
        self.assertEqual(i.with_operand(1, v.Operand.reg(3)).arm_lsui_info().effective_order,
                         Order.ACQ_REL)
        store = read("3f046219")
        self.assertEqual(store.format(), "sttaddl w2, [x1]")
        selected = v.arm_select("STTADDL", v.arm_w(2), v.Memory(base=33, width=32), profile=self.p)
        self.assertEqual(selected.encode(), store.bytes)
        self.assertEqual(selected.operands, store.operands)
        self.assertEqual(store.render(aliases=False).text, "ldtaddl w2, wzr, [x1]")
        self.assertEqual(read("ffff5fc9").arm_lsui_info().effective_order, Order.ACQUIRE)
        for word in ("207c0189", "20000289", "000040e9"):
            conflict = read(word)
            self.assertFalse(conflict.available)
            self.assertTrue(conflict.arm_lsui_info().constrained)
            with self.assertRaises(v.VarchaError):
                conflict.encode()
        self.assertTrue(read("20000289").modifiers & v.ARM_ATOMIC_SBO)

    def test_pair_and_checked_edits(self):
        code = v.arm_lsui_select(Op.LOAD, Order.RELAXED, 128, 2, Address.PRE_INDEX)
        first, second, _ = v.arm_lsui_examples()[code].operands
        addr = v.Memory(base=64, displacement=-1024, width=128)
        i = v.arm_lsui_make(self.p, code, first, second, v.Operand.mem(addr))
        self.assertEqual(i.format(), "ldtp q0, q1, [sp, #-1024]!")
        m = i.arm_lsui_info()
        self.assertEqual((m.gpr_read, m.gpr_written, m.vector_written), (1 << 31, 1 << 31, 3))
        self.assertEqual(i.arm_vector_effects().vector_written, m.vector_written)
        self.assertTrue(m.tagchecked and m.writeback)
        for change, expected in [
            (dict(displacement=8), v.Status.ALIGNMENT),
            (dict(displacement=1024), v.Status.RANGE),
            (dict(base=63), v.Status.OPERAND),
            (dict(target=0), v.Status.OPERAND),
            (dict(width=64), v.Status.OPERAND),
        ]:
            with self.assertRaises(v.VarchaError) as err:
                v.arm_lsui_make(self.p, code, first, second, v.Operand.mem(replace(addr, **change)))
            self.assertEqual(err.exception.status, expected)

    def test_invalid_selection(self):
        for case in [(Op.LOAD, Order.RELAXED, 128), (Op.XOR, Order.ACQ_REL, 64),
                     (Op.COMPARE_SWAP, Order.ACQUIRE, 32, 2),
                     (Op.STORE, Order.RELEASE, 64, 2, Address.OFFSET),
                     (Op.STORE_EXCLUSIVE, Order.ACQUIRE, 64), (255, 0, 0)]:
            with self.assertRaises(v.VarchaError) as err:
                v.arm_lsui_select(*case)
            self.assertEqual(err.exception.status, v.Status.OPERAND)
        for bits in (-1, 320):
            with self.assertRaises(OverflowError):
                v.arm_lsui_select(Op.ADD, Order.RELAXED, bits)
