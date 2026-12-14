import unittest

from varcha import (MvexOptions, MvexTransform as T, Operand, Profile, Status, Target, VarchaError,
                    decode, x86_knc_forms, x86_knc_info, x86_opmask, x86_zmm)


class KnightsCornerTests(unittest.TestCase):
    def setUp(self):
        self.p = Profile.named(Target.X86, "x86-knc")

    def test_inventory_and_checked_assembly(self):
        forms = x86_knc_forms()
        self.assertEqual(len(forms), 255)
        self.assertEqual(len({f.code for f in forms}), 255)
        self.assertEqual(sum(f.mvex for f in forms), 207)
        f, = x86_knc_forms("VADDPS")
        self.assertEqual((f.opcode_map, f.opcode, f.pp), (1, 0x58, 0))
        args = (x86_zmm(2), x86_zmm(6), x86_zmm(3))
        options = MvexOptions(3, T.CDAB)
        built = f.build(*args, options=options)
        self.assertEqual(built.encode(), bytes.fromhex("62f1481b58d3"))
        self.assertEqual(x86_knc_info(built), (f, options))
        for bad in (MvexOptions(8), MvexOptions(0, T.BROADCAST_ONE), MvexOptions(eviction=True)):
            with self.assertRaises(VarchaError):
                f.build(*args, options=bad)
        with self.assertRaises(VarchaError):
            f.build(*args, profile=Profile.default(Target.X86))

    def test_controls_and_gather(self):
        for raw, expected in (("62f108f058d3", MvexOptions(0, T.RZ_SAE)),
                              ("62f1488858d3", MvexOptions(0, T.RN)),
                              ("62f279fb9254a101", MvexOptions(3, T.SINT16, True)),
                              ("62f14808c2500100", MvexOptions())):
            code = bytes.fromhex(raw)
            i = decode(self.p, code)
            f, options = x86_knc_info(i)
            self.assertEqual(options, expected)
            self.assertEqual(f.build(*i.operands, options=options).encode(), code)
            if f.name == "vgatherdps":
                self.assertTrue(f.requires_mask and f.writes_mask)
                with self.assertRaises(VarchaError):
                    f.build(*i.operands)

    def test_memory_mask_inputs(self):
        def read(raw):
            return decode(self.p, bytes.fromhex(raw))

        i = read("62f2490d365001")
        form, options = x86_knc_info(i)
        indices = [0xffffffff] * 15 + [2]
        built = form.build(*i.operands, options=options)
        self.assertEqual(i.x86_masked_memory_use(0x8003, permute_indices=indices)[1:], (32, 0x8004))
        self.assertEqual(built.x86_masked_memory_use(0x8003, permute_indices=iter(indices)),
                         i.x86_masked_memory_use(0x8003, permute_indices=indices))
        for bad in (indices[:-1], indices + [1]):
            with self.assertRaises(ValueError):
                i.x86_masked_memory_use(0, permute_indices=bad)
        with self.assertRaises(OverflowError):
            i.x86_masked_memory_use(0, permute_indices=[1 << 32] * 16)
        with self.assertRaises(ValueError):
            i.x86_masked_memory_use(0, permute_indices=indices, remaining_mask=0)
        hi = read("62f2784bd45001")
        lo = read("62f2784bd05001")
        self.assertEqual(hi.x86_masked_memory_use(0x8003, stream_origin=63)[1:], (8, 6))
        self.assertEqual(lo.x86_masked_memory_use(0x8003, stream_origin=63)[1:], (8, 1))
        scatter = read("62f2790ba054a101")
        self.assertEqual(scatter.x86_masked_memory_use(6, remaining_mask=4)[1:], (32, 2))
        for ins in (i, hi, lo, scatter):
            with self.assertRaises(VarchaError) as err:
                ins.x86_masked_memory_use(6)
            self.assertEqual(err.exception.status, Status.CONTEXT)
            self.assertEqual(ins.x86_masked_memory_use(0)[-1], 0)
        with self.assertRaises(VarchaError) as err:
            i.x86_masked_memory_use(0, remaining_mask=0)
        self.assertEqual(err.exception.status, Status.OPERAND)
        with self.assertRaises(OverflowError):
            scatter.x86_masked_memory_use(6, remaining_mask=65536)

    def test_jkzd(self):
        f, = [f for f in x86_knc_forms("jkzd") if f.opcode_map == 0]
        self.assertEqual(f.build(x86_opmask(5), Operand.target(95)).encode(),
                         bytes.fromhex("c4e050745a"))
        self.assertIsNone(x86_knc_info(decode(self.p, b"\x90")))
        for fn, n in ((x86_zmm, 32), (x86_opmask, 8)):
            with self.assertRaises(VarchaError):
                fn(n)
