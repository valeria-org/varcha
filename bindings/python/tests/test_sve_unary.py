"""SVE unary selectors and alternate streaming profiles."""
import unittest

import varcha as v


class Unary(unittest.TestCase):
    def test_select_and_build(self):
        forms = v.arm_sve_unary_examples()
        self.assertEqual(len(forms), 301)
        d, pg, n = v.arm_z(31), v.arm_p(7), v.arm_z(1)
        for code, example in forms.items():
            with self.subTest(code=hex(code)):
                q = example.arm_sve_info()
                dst, _, src, _ = q.element_bits
                selected = v.arm_sve_unary_select(example.format().split()[0], dst, src, q.policy)
                self.assertEqual(selected, code)
                i = v.arm_sve_make(example.profile, selected, d, pg, n)
                meta = i.arm_sve_info()
                self.assertEqual(meta.predicate_read, 128)
                self.assertEqual(meta.vector_written, 1 << 31)
                old = (1 << 31) if q.policy == v.ArmSvePolicy.MERGE else 0
                self.assertEqual(meta.vector_read, 2 | old)
                data = i.encode()
                self.assertEqual(i.format(), v.decode(example.profile, data).format())
                if q.streaming_options:
                    stream = v.Profile(v.Target.ARM, 64, q.streaming_options, q.streaming_extensions)
                    self.assertTrue(v.decode(stream, data).available)
                    self.assertEqual(v.arm_sve_make(stream, code, d, pg, n).encode(), data)
                with self.assertRaises(v.VarchaError):
                    v.arm_sve_make(example.profile, code, d, v.arm_p(8), n)

    def test_masks_and_shapes(self):
        with self.assertRaises(v.VarchaError) as err:
            v.arm_sve_unary_select("abs", 16, 16, v.ArmSvePolicy.SELECT)
        self.assertEqual(err.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as err:
            v.arm_sve_unary_select("abs", 16, 64, v.ArmSvePolicy.ZERO)
        self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        k = v.arm_sve_unary_select("FCVT", 16, 64, v.ArmSvePolicy.ZERO)
        profile = v.arm_sve_unary_examples()[k].profile
        i = v.arm_sve_make(profile, k, v.arm_z(3), v.arm_p(2), v.arm_z(30))
        self.assertEqual(i.format(), "fcvt z3.h, p2/z, z30.d")
