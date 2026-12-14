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

    def test_intersegment_control_transfers(self):
        cs = v.x86_segment(1)
        for mode, stack in ((16, 32), (32, 16), (64, 64)):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            for raw, access in (("ff18", v.X86Access.READ_WRITE),
                                ("ff28", v.X86Access.WRITE),
                                ("cb", v.X86Access.WRITE),
                                ("cf", v.X86Access.WRITE),
                                ("ff10", None), ("ff20", None), ("c3", None)):
                u = v.decode(p, bytes.fromhex(raw)).x86_usage(stack_bits=stack)
                self.assertEqual([r.access for r in u.uses
                                  if r.role == v.X86Role.IMPLICIT and r.location == cs],
                                 [access] if access else [])
                if raw == "ff28":
                    self.assertEqual(u.stack_delta, 0)
                    self.assertEqual(bool(u.unknown & v.X86Unknown.STACK), mode != 64)

    def test_abort_and_management_return_have_no_fixed_stack_delta(self):
        for mode, stack in ((16, 32), (32, 16), (64, 64)):
            profile = v.Profile.named(v.Target.X86, f"x86-{mode}")
            abort = v.decode(profile, bytes.fromhex("c6f85a"))
            self.assertEqual(abort.flow, v.Flow.CONDITIONAL)
            s = abort.x86_usage(stack_bits=stack)
            self.assertIsNone(s.stack_delta)
            self.assertEqual(s.unknown, v.X86Unknown.REGISTERS | v.X86Unknown.STACK | v.X86Unknown.CONDITION)
            status, = s.uses
            self.assertEqual((status.location, status.access, status.role, status.slot),
                             (v.x86_gpr(0, 32), v.X86Access.CONDITIONAL_WRITE, v.X86Role.IMPLICIT, None))
            self.assertEqual(status.zero_extends_to, v.x86_gpr(0).value if mode == 64 else None)

            resume = v.decode(profile, bytes.fromhex("0faa"))
            self.assertEqual(resume.flow, v.Flow.RETURN)
            s = resume.x86_usage(stack_bits=stack)
            self.assertIsNone(s.stack_delta)
            self.assertEqual(s.unknown, v.X86Unknown.REGISTERS | v.X86Unknown.STACK | v.X86Unknown.MEMORY)
            width, count = (64, 16) if mode == 64 else (32, 8)
            registers = [v.x86_gpr(n, width) for n in range(count)]
            registers.extend(v.x86_segment(n) for n in range(6))
            self.assertCountEqual([event.location for event in s.uses], registers)
            self.assertTrue(all(event.access == v.X86Access.WRITE and event.role == v.X86Role.IMPLICIT
                                and event.slot is None and event.zero_extends_to is None for event in s.uses))

    def test_virtualization_stack_and_implicit_state(self):
        partial = (v.X86Unknown.REGISTERS | v.X86Unknown.MEMORY |
                   v.X86Unknown.STACK | v.X86Unknown.CONDITION)
        selectors = [v.x86_segment(n) for n in range(6)]
        for mode, stack in ((16, 16), (16, 32), (32, 16), (32, 32), (64, 64)):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            native = 64 if mode == 64 else 32
            sp = v.x86_gpr(4, native)
            ax = v.x86_gpr(0, native)
            entry = [(r, v.X86Access.CONDITIONAL_WRITE) for r in [sp] + selectors]
            run = [(r, v.X86Access.READ_CONDITIONAL_WRITE) for r in [ax, sp] + selectors[:4]]
            cases = {
                "0f01c1": [], "0f01c2": entry, "0f01c3": entry, "0f01d9": [],
                "f20f01d9": [], "f30f01d9": [], "660f01cc": [], "660f01cd": [],
                "660f01cf": [(v.x86_gpr(0, 64), v.X86Access.READ)],
            }
            for raw, bits in (("0f01d8", mode), ("670f01d8", 16 if mode == 32 else 32)):
                address = [(v.x86_gpr(0, bits), v.X86Access.READ)] if bits != native else []
                cases[raw] = address + run
            for raw, expected in cases.items():
                with self.subTest(mode=mode, stack=stack, raw=raw):
                    u = v.decode(p, bytes.fromhex(raw)).x86_usage(stack_bits=stack)
                    invalid = mode != 64 and raw in ("660f01cd", "660f01cf")
                    self.assertIsNone(u.stack_delta)
                    self.assertEqual(u.unknown, partial | (v.X86Unknown.INVALID_USAGE if invalid else 0))
                    self.assertEqual([(r.location, r.access) for r in u.uses], expected)
                    self.assertTrue(all(r.role == v.X86Role.IMPLICIT and r.slot is None and
                                        r.zero_extends_to is None for r in u.uses))
            for raw in ("0f01da", "0f01db", "0f01d4", "0f01c4"):
                u = v.decode(p, bytes.fromhex(raw)).x86_usage(stack_bits=stack)
                self.assertEqual(u.stack_delta, 0)
                self.assertFalse(u.unknown & v.X86Unknown.STACK)

    def test_stack_address_size(self):
        for mode, stack in ((32, 16), (16, 32), (64, 64)):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            push = v.decode(p, b"\x50")
            before = push.x86_usage()
            u = push.x86_usage(stack_bits=stack)
            self.assertEqual(u.stack_delta, -(mode // 8))
            slot = u.uses[-1]
            self.assertEqual((slot.address_bits, slot.location.value.base, slot.location.value.width),
                             (stack, v.x86_gpr(4, stack).value, mode))
            self.assertEqual(before, push.x86_usage(stack_bits=mode))
            self.assertEqual(before, push.x86_usage())
            with self.assertRaises(v.VarchaError) as err:
                push.x86_usage(stack_bits=64 if mode != 64 else 32)
            self.assertEqual(err.exception.status, v.Status.PROFILE)
        for bits in (0, 8, 65552, 2**32 + 16, -1, 16.0, False):
            with self.assertRaises(ValueError):
                push.x86_usage(stack_bits=bits)

    def test_xstate_conditional_banks(self):
        for mode in (16, 32, 64):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            for op, direction in (("0fae20", v.X86Access.CONDITIONAL_READ),
                                  ("0fae28", v.X86Access.CONDITIONAL_WRITE)):
                summary = v.decode(p, bytes.fromhex(op)).x86_usage()
                self.assertEqual(summary.unknown, v.X86Unknown.REGISTERS |
                                 v.X86Unknown.CONDITION | v.X86Unknown.WIDTH)
                state = [r for r in summary.uses if r.role == v.X86Role.IMPLICIT
                         and r.access == direction]
                # The named legacy profiles omit APX. In long mode a sizing
                # query must accommodate all 80 named state registers.
                self.assertEqual(len(state), 80 if mode == 64 else 40)
                self.assertEqual(v.x86_gpr(31) in [r.location for r in state], mode == 64)
                self.assertTrue(all(r.slot is None and r.zero_extends_to is None for r in state))

    def test_partial_registers_and_assembly(self):
        dest, src = v.x86_gpr(0, 32), v.x86_gpr(3, 32)
        data = self.read("89d8").x86_usage()
        self.assertEqual(data, v.x86_select("mov", dest, src).x86_usage())
        self.assertEqual(data.uses[0].zero_extends_to, v.x86_gpr(0).value)
        self.assertEqual(data.uses[1].location, src)
        self.assertIsNone(self.read("88dc").x86_usage().uses[0].zero_extends_to)
        with self.assertRaises(v.VarchaError):
            v.decode(v.Target.ARM, bytes.fromhex("1f2003d5")).x86_usage()

    def test_known_repeat_count(self):
        for mode, stack in ((16, 32), (32, 16), (64, 64)):
            p = v.Profile.named(v.Target.X86, f"x86-{mode}")
            i = v.decode(p, bytes.fromhex("f2a6"))
            ordinary = i.x86_usage()
            zero = i.x86_usage(repeat_count=(1 << mode) & ((1 << 64) - 1), stack_bits=stack)
            self.assertFalse(zero.unknown)
            self.assertEqual(len(zero.uses), 1)
            self.assertEqual(zero.uses[0].location, v.x86_gpr(1, mode))
            self.assertEqual(zero.uses[0].access, v.X86Access.READ)
            self.assertEqual((zero.effects.read, zero.effects.reads, zero.effects.written), (0, 0, 0))
            one = i.x86_usage(repeat_count=1)
            self.assertEqual((one.effects.read, one.effects.reads, one.effects.written), (1024, 3, 0x8d5))
            self.assertEqual([u.access for u in one.uses if u.location.kind == v.Kind.MEM],
                             [v.X86Access.READ, v.X86Access.READ])
            self.assertEqual(one, i.x86_usage(repeat_count=(1 << 64) - 1, stack_bits=stack))
            self.assertEqual(ordinary, i.x86_usage())
            push = v.decode(p, b"\x50")
            self.assertEqual(push.x86_usage(stack_bits=stack),
                             push.x86_usage(repeat_count=0, stack_bits=stack))
        for raw in ("f2a4", "f0f3a5", "f390", "90"):
            i = self.read(raw)
            self.assertEqual(i.x86_usage(), i.x86_usage(repeat_count=0))
            self.assertEqual(i.x86_usage(), i.x86_usage(repeat_count=1))
        for count in (-1, 1 << 64):
            with self.assertRaises(OverflowError):
                self.read("f3a4").x86_usage(repeat_count=count)

    def test_repeat_address_override(self):
        i = v.x86_select("movsb", flags=v.X86Modifiers.REP | v.X86Modifiers.ADDRESS_OVERRIDE)
        zero = i.x86_usage(repeat_count=1 << 32)
        self.assertEqual(zero, self.read("67f3a4").x86_usage(repeat_count=0))
        self.assertEqual(zero.unknown, v.X86Unknown.CONDITION)
        self.assertEqual(len(zero.uses), 3)
        for event, reg in zip(zero.uses, (7, 6, 1), strict=True):
            self.assertEqual(event.location, v.x86_gpr(reg, 32))
            self.assertEqual(event.zero_extends_to, v.x86_gpr(reg).value)
            self.assertEqual(event.access, v.X86Access.READ_CONDITIONAL_WRITE if reg == 1
                             else v.X86Access.CONDITIONAL_READ_WRITE)
        active = i.x86_usage(repeat_count=(1 << 32) + 1)
        self.assertFalse(active.unknown)
        self.assertEqual(active.uses[-1].access, v.X86Access.READ_WRITE)
        self.assertEqual([u.access for u in active.uses if u.location.kind == v.Kind.MEM],
                         [v.X86Access.WRITE, v.X86Access.READ])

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

    def test_memory_addresses(self):
        def memory(data):
            return next(u for u in self.read(data).x86_usage().uses if u.location.kind == v.Kind.MEM)

        load = memory("64678b4493f8")
        ebx, edx = v.x86_gpr(3, 32).value, v.x86_gpr(2, 32).value
        fs = v.x86_segment(4).value
        values = {ebx: 0xfffffffc, edx: 4, fs: 0x7fff00000000}
        self.assertEqual(load.effective_address(values), 4)
        self.assertEqual(load.virtual_address(values), 0x7fff00000004)
        self.assertEqual(memory("488d05fcffffff").virtual_address({}), 3)
        with self.assertRaises(v.VarchaError) as err:
            load.virtual_address({ebx: 0, edx: 1})
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        with self.assertRaises(v.VarchaError) as err:
            load.effective_address({}, 1)
        self.assertEqual(err.exception.status, v.Status.OPERAND)
        with self.assertRaises(OverflowError):
            load.effective_address({ebx: -1})
        with self.assertRaises(v.VarchaError) as err:
            self.read("4889d8").x86_usage().uses[0].virtual_address({})
        self.assertEqual(err.exception.status, v.Status.OPERAND)

    def test_masked_memory_use(self):
        full = (1 << 64) - 1
        for raw, mask, bits, active in (
            ("0ff7d3", full, 8, 255), ("c462092c10", 0x81, 32, 1),
            ("62f17fcb6f5001", full, 8, full), ("62f17fcb6f5001", 1 << 63, 8, 1 << 63),
            ("62f14c9d585001", 8, 32, 1), ("62f14c9d585001", 16, 32, 0),
            ("62f2fd4b8b5001", 0x84, 64, 3), ("62f2fdcb885001", 0x84, 64, 3),
        ):
            i = self.read(raw)
            m, = (u for u in i.x86_usage().uses if u.location.kind == v.Kind.MEM)
            self.assertEqual(i.x86_masked_memory_use(mask), (m, bits, active))
            self.assertEqual(i.x86_masked_memory_use(0), (m, bits, 0))
        gather = self.read("62f2fd0b9054a101")
        m, bits, active = gather.x86_masked_memory_use(6)
        self.assertEqual((bits, active, m.vsib_bits), (64, 2, 32))
        inputs = {v.x86_gpr(1, 64).value: 0x100, (v.x86_xmm(4).value, 1, 32): 0xfffffffe,
                  m.segment: 0}
        self.assertEqual(m.virtual_address(inputs, 1), 0x100)
        for mask in (-1, 1 << 64):
            with self.assertRaises(OverflowError):
                gather.x86_masked_memory_use(mask)
        with self.assertRaises(v.VarchaError) as err:
            self.read("62f14c08585001").x86_masked_memory_use(1)
        self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        disabled = v.decode(v.Profile(v.Target.X86, 64), bytes.fromhex("62f14c9d585001"))
        self.assertFalse(disabled.available)
        with self.assertRaises(v.VarchaError) as err:
            disabled.x86_masked_memory_use(0)
        self.assertEqual(err.exception.status, v.Status.PROFILE)

    def test_signed_memory_bit_indices(self):
        for op in ("a3", "ab", "b3", "bb"):
            i = self.read("480f" + op + "08")
            self.assertTrue(i.x86_usage().unknown & v.X86Unknown.MEMORY)
            for raw, delta, expected in ((-65, -16, 63), (-64, -8, 0), (-1, -8, 63),
                                         (0, 0, 0), (63, 0, 63), (64, 8, 0)):
                word, bit = i.x86_bit_string_use(raw % (1 << 64))
                self.assertEqual((word.slot, word.location.value.width, bit), (0, 64, expected))
                address = word.effective_address({v.x86_gpr(0, 64).value: 0x103})
                self.assertEqual(address, 0x103 + delta)
            self.assertEqual(i.x86_usage().uses, self.read("480f" + op + "08").x86_usage().uses)
        for other in ("480fa3c8", "480fba2001", "90"):
            with self.assertRaises(v.VarchaError) as err:
                self.read(other).x86_bit_string_use(0)
            self.assertEqual(err.exception.status, v.Status.UNSUPPORTED)
        with self.assertRaises(OverflowError):
            i.x86_bit_string_use(-1)

    def test_vsib_address(self):
        i = self.read("62f27d09a034cd00000000")
        m = next(u for u in i.x86_usage().uses if u.location.kind == v.Kind.MEM)
        xmm = v.x86_xmm(1).value
        v32 = {(xmm, 3, 32): 0xfffffffe}
        self.assertEqual(m.effective_address(v32, 3), (1 << 64) - 16)
        with self.assertRaises(v.VarchaError) as err:
            m.effective_address(v32, 4)
        self.assertEqual(err.exception.status, v.Status.OPERAND)
        with self.assertRaises(v.VarchaError) as err:
            m.effective_address({(xmm, 3, 64): 2}, 3)
        self.assertEqual(err.exception.status, v.Status.CONTEXT)
        with self.assertRaises(ValueError):
            m.effective_address({(xmm, 3, 16): 2}, 3)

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
