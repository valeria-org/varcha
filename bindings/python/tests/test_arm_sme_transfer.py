"""Grouped Z transfer discovery, address checking and shared profiles."""
import ctypes as C
from dataclasses import replace
from itertools import product
import unittest

import varcha as v
from varcha import _abi as abi, ArmSmeTransferAddress as Address


class SmeTransfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = v.Profile.default(v.Target.ARM)
        cls.stream = v.Profile.named(v.Target.ARM, "a64-sme2")
        cls.ordinary = v.Profile(v.Target.ARM, 64, v.profile_options(v.Target.ARM)["sve2"],
                                 v.profile_extensions(v.Target.ARM)["sve2p1"])

    def rejected(self, status, fn, *args):
        with self.assertRaises(v.VarchaError) as err:
            fn(*args)
        self.assertEqual(err.exception.status, status)

    def test_catalog_and_profile_paths(self):
        forms = v.arm_sme_transfer_forms()
        self.assertEqual(len(forms), 128)
        names = [op + size for op, size in product(("ld1", "ldnt1", "st1", "stnt1"), "bhwd")]
        layouts = ((2, 1), (2, 8), (4, 1), (4, 4))
        for name, (count, stride), mode in product(names, layouts, Address):
            with self.subTest(key=(name, count, stride, mode)):
                f = v.arm_sme_transfer_select(name.upper(), count, stride, mode)
                self.assertEqual(forms[f.code], f)
                self.assertEqual(f, v.arm_sme_transfer_from_code(f.code))
                self.assertEqual((f.name, f.count, f.stride, f.address), (name, count, stride, mode))
                self.assertEqual((f.store, f.non_temporal), (name.startswith("st"), "nt" in name))
                self.assertEqual(f.element_bits, 8 << "bhwd".index(name[-1]))
                addr = f.memory(32, 32 if mode == Address.INDEX else 0)
                data = f.code.to_bytes(4, "little")
                i = f.build(self.stream, 0, 8, addr, ip=0x1000)
                self.assertFalse(i.bytes)
                self.assertEqual(i.encode(), data)
                self.assertEqual(i.arm_sme_transfer_form(), f)
                self.assertEqual(i.operands, (v.arm_z(0), v.arm_p(8), addr))
                meta = i.arm_sme_info(256)
                self.assertEqual(meta.state_required, v.ArmSmeState.SM)
                self.assertEqual((meta.registers[0], meta.stride[0]), (count, stride))
                self.assertEqual((meta.memory_vectors, meta.transfer_bytes), (count, count * 32))
                mask = sum(1 << (stride * x) for x in range(count))
                self.assertEqual((meta.vector_read, meta.vector_written),
                                 (mask, 0) if f.store else (0, mask))
                off = v.decode(self.base, data)
                self.assertFalse(off.available)
                self.assertEqual(off.replay(), data)
                self.assertEqual(off.arm_sme_transfer_form(), f)
                self.rejected(v.Status.PROFILE, f.build, self.base, 0, 8, addr)
                self.rejected(v.Status.PROFILE, off.encode)
                plain = v.decode(self.ordinary, data)
                self.assertEqual(plain.available, stride == 1)
                self.assertEqual(plain.arm_sme_transfer_form(), f)
                if stride == 1:
                    self.assertEqual(f.build(self.ordinary, 0, 8, addr).encode(), data)
                    self.assertEqual(plain.arm_sme_info(384).transfer_bytes, count * 48)
                    self.assertEqual(plain.arm_sme_info().state_required, 0)
                else:
                    self.rejected(v.Status.PROFILE, f.build, self.ordinary, 0, 8, addr)

    def test_llvm_words_and_register_stride(self):
        # LLVM MC 21.1.0, -triple=aarch64 -mattr=+all -show-encoding.
        for name, count, stride, first, pn, base, index, disp, word in (
            ("ld1b", 2, 1, 0, 9, 33, 34, 0, "200402a0"),
            ("ld1b", 2, 8, 0, 9, 33, 34, 0, "200402a1"),
            ("ldnt1h", 2, 8, 23, 15, 64, 63, 0, "ff3f1fa1"),
            ("stnt1d", 4, 1, 28, 15, 64, 0, -32, "fdff68a0"),
            ("stnt1d", 4, 4, 19, 15, 64, 0, 28, "fbff67a1"),
            ("st1w", 4, 1, 4, 10, 35, 62, 0, "64c83ea0"),
            ("ld1w", 4, 4, 16, 8, 32, 0, -4, "10c04fa1"),
            ("st1h", 2, 1, 30, 11, 33, 0, 14, "3e2c67a0"),
        ):
            f = v.arm_sme_transfer_select(name, count, stride, Address.INDEX if index else Address.SCALED)
            m = v.arm_sme_transfer_memory(f.code, base, index, disp)
            self.assertEqual(m.value.scale, f.element_bits // 8 if index else 0)
            i = v.arm_sme_transfer_build(self.stream, f.code, first, pn, m)
            self.assertEqual(i.encode().hex(), word)
            j = v.decode(self.stream, bytes.fromhex(word))
            self.assertEqual(j.arm_sme_transfer_form(), f)
            self.assertEqual(j.arm_sme_info(256).byte_offset, None if index else disp * 32)
            self.assertEqual(j.operands, i.operands)
        seq = v.decode(self.stream, bytes.fromhex("200402a0"))
        pair = v.decode(self.stream, bytes.fromhex("200402a1"))
        self.assertEqual(seq.operands, pair.operands)
        self.assertNotEqual(seq.arm_sme_transfer_form(), pair.arm_sme_transfer_form())
        self.rejected(v.Status.OPERAND, seq.with_operand(0, v.arm_z(1)).arm_sme_transfer_form)

    def test_invalid_operands_and_no_silent_narrowing(self):
        index = v.arm_sme_transfer_select("ld1w", 4, 4, Address.INDEX)
        scaled = v.arm_sme_transfer_select("st1b", 2, 1, Address.SCALED)
        for args in (("ld1w", 2, 4), ("ld1w", 4, 8), ("ld1w", 1, 1), ("ld1w\0", 4, 4)):
            self.rejected(v.Status.UNSUPPORTED, v.arm_sme_transfer_select, *args, Address.INDEX)
        self.rejected(v.Status.OPERAND, v.arm_sme_transfer_select, "ld1w", 4, 4, 0)
        self.rejected(v.Status.UNSUPPORTED, v.arm_sme_transfer_from_code, index.code | 32)
        self.assertIsNone(v.decode(self.stream, bytes.fromhex("1f2003d5")).arm_sme_transfer_form())
        for base, offset, disp in ((63, 32, 0), (64, 64, 0), (32, 0, 0), (32, 33, 4)):
            self.rejected(v.Status.OPERAND, index.memory, base, offset, disp)
        self.rejected(v.Status.OPERAND, scaled.memory, 64, 63, 0)
        self.rejected(v.Status.ALIGNMENT, scaled.memory, 64, 0, 1)
        self.rejected(v.Status.RANGE, scaled.memory, 64, 0, -18)
        self.rejected(v.Status.RANGE, scaled.memory, 64, 0, 16)
        m = index.memory(64, 63)
        self.rejected(v.Status.OPERAND, replace(index, stride=1).memory, 64, 63)
        self.rejected(v.Status.OPERAND, replace(index, count=2).build, self.stream, 0, 8, m)
        for first, pn in ((4, 8), (32, 8), (0, 7), (0, 16)):
            self.rejected(v.Status.OPERAND, index.build, self.stream, first, pn, m)
        for bad in (v.arm_z(0), scaled.memory(32), v.Operand.mem(replace(m.value, scale=1))):
            self.rejected(v.Status.OPERAND, index.build, self.stream, 0, 8, bad)
        with self.assertRaises(OverflowError):
            index.build(self.stream, 256, 8, m)
        with self.assertRaises(OverflowError):
            index.memory(65568, 32)
        with self.assertRaises(OverflowError):
            v.arm_sme_transfer_select("ld1w", 260, 4, Address.INDEX)
        with self.assertRaises(OverflowError):
            scaled.memory(32, 0, 1 << 64)

    def test_native_error_outputs(self):
        dll = abi.lib()
        self.assertEqual(C.sizeof(abi.ArmSmeTransferForm), 32)
        self.assertEqual(dll.va_arm_sme_transfer_at(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_transfer_from_code(0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_transfer_memory(0, 0, 0, 0, None), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_transfer_select(abi.Name(), 2, 8, 1, None), v.Status.ARGUMENT)
        form = abi.ArmSmeTransferForm(code=123)
        out = abi.Instruction(size=C.sizeof(abi.Instruction) - 1, code=789)
        self.assertEqual(dll.va_arm_sme_transfer_query(out, form), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_transfer_at(128, form), v.Status.END)
        self.assertEqual(form.code, 123)
        args = (self.stream._raw(), 0, 0xa0000000, 0, 8, abi.Operand())
        self.assertEqual(dll.va_arm_sme_transfer_build(*args, out), v.Status.ARGUMENT)
        self.assertEqual(dll.va_arm_sme_transfer_build(*args, None), v.Status.ARGUMENT)
        out.size += 1
        self.assertEqual(dll.va_arm_sme_transfer_build(*args, out), v.Status.OPERAND)
        self.assertEqual(out.code, 789)


if __name__ == "__main__":
    unittest.main()
