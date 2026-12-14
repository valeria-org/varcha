"""Check scalar and vector selection in the same block through the C ABI."""
import unittest
from collections import Counter

import varcha as v


class VectorSelection(unittest.TestCase):
    def test_inventory(self):
        forms = v.x86_vector_candidates()
        self.assertEqual(len({f.code for f in forms}), 3614)
        self.assertEqual(len({f.name for f in forms}), 1344)
        self.assertEqual(Counter(f.prefix for f in forms), {1: 406, 2: 877, 3: 2256, 4: 75})
        self.assertEqual(v.x86_vector_candidates("NoSuchOperation"), ())
        self.assertEqual({f.bits for f in v.x86_vector_candidates("VADDPS")}, {128, 256, 512})
        self.assertEqual({f.prefix for f in v.x86_vector_candidates("paddb")}, {v.VectorPrefix.LEGACY})

    def test_lengths_and_block(self):
        args = tuple(v.x86_ymm(n) for n in (2, 3, 4))
        asm = v.X86Assembler()
        for opts, expected in [
            (v.VectorOptions(), "c5e458d4"),
            (v.VectorOptions(prefix=v.VectorPrefix.EVEX), "62f1642858d4"),
            (v.VectorOptions(evex=v.EvexOptions(mask=2, zeroing=True)), "62f164aa58d4"),
        ]:
            i = v.x86_select_vector("VADDPS", *args, options=opts)
            self.assertFalse(i.bytes)
            self.assertEqual(i.encode().hex(), expected)
            ref = v.decode(asm.profile, i.encode())
            self.assertEqual((i.effects, i.format(), i.code), (ref.effects, ref.format(), ref.code))
            observed = v.VectorOptions.of(i)
            self.assertEqual(observed, v.VectorOptions.of(ref))
            self.assertEqual(observed.bits, 256)
            self.assertEqual(observed.evex, opts.evex)
            self.assertEqual(observed.prefix, v.VectorPrefix.EVEX if len(expected) == 12 else v.VectorPrefix.VEX)
            asm.vector("vaddps", *args, options=opts)
        with self.assertRaises(v.VarchaError) as err:
            asm.vector("vaddps", *args, options=v.VectorOptions(bits=128))
        self.assertEqual(err.exception.statement, 3)
        asm.ret()
        self.assertEqual(asm.assemble().data.hex(), "c5e458d462f1642858d462f164aa58d4c3")

    def test_addresses(self):
        opts = v.VectorOptions(address=v.VectorAddress.OVERRIDE | v.VectorAddress.FS)
        masked = v.x86_select_vector("maskmovdqu", v.x86_xmm(2), v.x86_xmm(3), options=opts)
        self.assertEqual(v.VectorOptions.of(masked).address, opts.address)
        self.assertIsNone(v.VectorOptions.of(v.x86_select("nop")))

    def test_broadcast_width(self):
        m = v.Memory(base=v.x86_gpr(0, 64).value, width=64)
        def select(bits):
            return v.x86_select_vector("vcvtpd2ps", v.x86_xmm(2), m,
                options=v.VectorOptions(bits=bits, evex=v.EvexOptions(broadcast=True)))
        with self.assertRaises(v.VarchaError) as err:
            select(0)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        self.assertEqual(select(128).encode().hex(), "62f1fd185a10")
        self.assertEqual(select(256).encode().hex(), "62f1fd385a10")
        self.assertIn("{1to2}", select(128).format())
        self.assertIn("{1to4}", select(256).format())
        for opts in (v.VectorOptions(prefix=5), v.VectorOptions(address=1 << 60),
                     v.VectorOptions(prefix=v.VectorPrefix.VEX, evex=v.EvexOptions(mask=1))):
            with self.assertRaises(v.VarchaError):
                v.x86_select_vector("vaddps", *(v.x86_xmm(k) for k in (0, 1, 2)), options=opts)
