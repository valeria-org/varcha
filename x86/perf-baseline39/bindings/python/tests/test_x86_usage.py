import unittest

import varcha as v


class X86UsageTests(unittest.TestCase):
    def read(self, raw):
        return v.decode(v.Target.X86, bytes.fromhex(raw))

    def test_stack_and_unused(self):
        self.assertEqual(self.read("90").x86_usage().uses, ())
        push = self.read("50").x86_usage()
        self.assertFalse(push.unknown)
        self.assertEqual(push.stack_delta, -8)
        row = push.uses[-1]
        self.assertEqual((row.role, row.slot, row.address_bits), (v.X86Role.STACK, None, 64))
        self.assertEqual(row.location.value.width, 64)
        self.assertEqual(row.location.value.displacement, -8)

    def test_partial_registers_and_assembly(self):
        dest, src = v.x86_gpr(0, 32), v.x86_gpr(3, 32)
        data = self.read("89d8").x86_usage()
        self.assertEqual(data, v.x86_select("mov", dest, src).x86_usage())
        self.assertEqual(data.uses[0].zero_extends_to, v.x86_gpr(0).value)
        self.assertEqual(data.uses[1].location, src)
        self.assertIsNone(self.read("88dc").x86_usage().uses[0].zero_extends_to)
        with self.assertRaises(v.VarchaError):
            v.decode(v.Target.ARM, bytes.fromhex("1f2003d5")).x86_usage()

    def test_address_mask_and_conditional_uses(self):
        address = self.read("488d548818")
        self.assertEqual(address.format(v.Syntax.FAST), "lea rdx,[rax+rcx*4+18h]")
        entry = address.x86_usage().uses[-1]
        self.assertEqual((entry.slot, entry.access), (1, v.X86Access.ADDRESS))
        rep = self.read("f3a5").x86_usage()
        mem = [u.access for u in rep.uses if u.location.kind == v.Kind.MEM]
        self.assertEqual(mem, [v.X86Access.CONDITIONAL_WRITE, v.X86Access.CONDITIONAL_READ])
        vector = self.read("62f14cdb585001")
        self.assertIn("dword bcst [rax + 4]", vector.format(v.Syntax.MASM))
        self.assertEqual(vector.x86_usage().uses[-1].role, v.X86Role.MASK)
        for data in ("f00f0d08", "62f14c98145001"):
            i = self.read(data)
            self.assertFalse(i.available)
            self.assertTrue(i.x86_usage().unknown & v.X86Unknown.INVALID_USAGE)

    def test_explicit_stack_updates_and_system_uses(self):
        for raw, delta in (
            ("4881ec00000080", 1 << 31),
            ("488d6424f0", -16),
            ("83c408", None),  # ESP zero-extends in long mode
            ("62f4dc1883c410", 16),  # APX add rsp, rsp, 16
            ("62f4dc1883c010", None),  # APX add rsp, rax, 16
        ):
            result = self.read(raw).x86_usage()
            self.assertEqual(result.stack_delta, delta)
            self.assertEqual(bool(result.unknown & v.X86Unknown.STACK), delta is None)
        reset = self.read("0f01de").x86_usage()
        self.assertIn((v.x86_cr(0), v.X86Access.READ_WRITE),
                      [(row.location, row.access) for row in reset.uses])
        store = self.read("0fa7c0").x86_usage()
        self.assertEqual([row.access for row in store.uses if row.location.kind == v.Kind.MEM],
                         [v.X86Access.CONDITIONAL_WRITE])
