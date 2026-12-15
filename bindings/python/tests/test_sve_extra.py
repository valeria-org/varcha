import unittest

import varcha as v


class SveExtra(unittest.TestCase):
    def test_examples(self):
        forms = v.arm_sve_extra_examples()
        self.assertEqual(len(forms), 144)
        for key, i in forms.items():
            with self.subTest(key=hex(key)):
                q = i.arm_sve_info()
                self.assertIn(q.minimum_vl, (128, 256, 512))
                self.assertEqual(i.arm_sve_info(q.minimum_vl), q)
                if q.minimum_vl > 128:
                    with self.assertRaises(v.VarchaError) as err:
                        i.arm_sve_info(q.minimum_vl - 128)
                    self.assertEqual(err.exception.status, v.Status.OPERAND)
                j = v.arm_sve_make(i.profile, key, *i.operands, ip=4)
                self.assertEqual(j.encode(), key.to_bytes(4, "little"))
                self.assertEqual(v.decode(i.profile, j.encode()).format(), i.format())
                self.assertEqual(i.arm_sve_info(), j.arm_sve_info())
                if q.streaming_options:
                    p = v.Profile(v.Target.ARM, 64, q.streaming_options, q.streaming_extensions)
                    self.assertTrue(v.decode(p, j.encode()).available)

    def test_group_edits(self):
        forms = v.arm_sve_extra_examples()
        z = v.arm_z
        t = forms[0x4560ac00]
        i = v.arm_sve_make(t.profile, t.code, z(5), z(31), z(4), v.Operand.imm(1))
        self.assertEqual(i.format(), "luti6 z5.h, {z31.h, z0.h}, z4[1]")
        self.assertEqual(i.arm_sve_info().vector_read, 0x80000011)
        self.assertEqual(i.arm_sve_info().minimum_vl, 512)
        with self.assertRaises(v.VarchaError):
            i.with_operand(3, v.Operand.imm(2)).encode()
        aes = forms[0x4526e800]
        i = v.arm_sve_make(aes.profile, aes.code, z(28), z(28), z(5), v.Operand.imm(3))
        self.assertEqual(i.format(), "aese {z28.b - z31.b}, {z28.b - z31.b}, z5.q[3]")
        self.assertEqual(i.arm_sve_info().vector_read, 0xf0000020)
        self.assertEqual(i.arm_sve_info().vector_written, 0xf0000000)
        for k in (4, 29):
            with self.assertRaises(v.VarchaError):
                i.with_operand(0, z(k)).encode()
        with self.assertRaises(v.VarchaError):
            v.arm_sve_make(aes.profile, aes.code, z(29), z(29), z(5), v.Operand.imm(0))
