import gc
import unittest
from dataclasses import FrozenInstanceError

from varcha import (
    ArmSystemRegister, ArmVectorEffects,
    BranchPolicy, Expansion, PartKind, FieldKind,
    presets, profile_options,
    Assembler, Block, Cursor, Decoder, Flow, Instruction, InstructionSlot, Kind, Memory, NeedMore,
    Operand, Profile, Status, Syntax, Target, VarchaError, abi_version, assemble, decode,
    instruction_size, step, X86CPU, X87StackEffect,
)


class TestBindings(unittest.TestCase):
    def test_virtual_interrupt_flag_preservation(self):
        for mode in (16, 32, 64):
            p = Profile.named(Target.X86, f"x86-{mode}")
            for cpu in (X86CPU.ARCHITECTURAL, X86CPU.INTEL_13900P, X86CPU.RYZEN_7700X):
                for byte, set_bits, cleared, preserved, definite in (
                    (0xfa, 0, 512, 512, 0), (0xfb, 512, 0, 512, 0),
                    (0xf8, 0, 1, 0, 1), (0xf9, 1, 0, 0, 1),
                ):
                    i = decode(p, bytes([byte]))
                    flags = i.x86_details(cpu)
                    self.assertEqual((flags.set, flags.cleared), (set_bits, cleared))
                    self.assertEqual((flags.may_preserve, flags.definitely_overwritten),
                                     (preserved, definite))
                    self.assertIsNone(i.x86_observe(cpu))
                for byte in (0x9d, 0xcf):
                    flags = decode(p, bytes([byte])).x86_details(cpu)
                    self.assertEqual(flags.written & 512, 512)
                    self.assertEqual(flags.may_preserve, 512)
                    self.assertEqual(flags.definitely_overwritten, flags.written & ~512)

    def test_masked_system_call_flags(self):
        for mode in (16, 32, 64):
            p = Profile.named(Target.X86, f"x86-{mode}")
            enter = decode(p, bytes.fromhex("0f34")).x86_details()
            self.assertEqual((enter.cleared, enter.may_preserve, enter.definitely_overwritten),
                             (512, 0, 512))
        for cpu in (X86CPU.ARCHITECTURAL, X86CPU.INTEL_13900P, X86CPU.RYZEN_7700X):
            i = decode(Target.X86, bytes.fromhex("0f05"))
            flags = i.x86_details(cpu)
            self.assertEqual((flags.read, flags.written), (0x40ed5, 0x40ed5))
            self.assertEqual((flags.may_preserve, flags.definitely_overwritten), (0x40ed5, 0))
            self.assertIsNone(i.x86_observe(cpu))

    def test_conflicting_x86_boundaries_and_wrapped_targets(self):
        early = Profile.named(Target.X86, "x86-16-early")
        modern = Profile.named(Target.X86, "x86-16")
        raw = bytes.fromhex("0f64fe")
        pair = tuple(Decoder(early, raw))
        self.assertEqual([i.advance for i in pair], [1, 2])
        self.assertEqual([i.format() for i in pair], ["pop cs", "je 1"])
        self.assertEqual(b"".join(i.replay() for i in pair), raw)
        self.assertEqual(assemble([Block(0x10, pair)]).data, bytes.fromhex("0f74fe"))
        escaped = tuple(Decoder(modern, raw))
        self.assertEqual([i.advance for i in escaped], [3])
        self.assertEqual(escaped[0].format(), "pcmpgtb mm7, mm6")
        for profile, branch in ((early, "64"), (modern, "74")):
            # The last two bytes of MOV occupy addresses 0 and 1.
            source = tuple(Decoder(profile, bytes.fromhex(branch + "01b83344"), 0xfffd))
            with self.assertRaises(VarchaError) as error:
                assemble([Block(0x10, source)])
            self.assertEqual(error.exception.status, Status.CONTEXT)

    def test_early_lock_and_reserved_groups(self):
        from varcha import X86Lock, X86Modifiers, x86_select
        p = Profile.named(Target.X86, "x86-16-early")
        raw = bytes.fromhex("f1f190f1fff8")
        pair = tuple(Decoder(p, raw))
        self.assertEqual([i.format() for i in pair], ["lock nop", "lock push ax"])
        self.assertEqual(b"".join(i.replay() for i in pair), raw)
        for i in pair:
            self.assertEqual(i.x86_diagnostics().lock, X86Lock.ALLOWED)
            self.assertIsNone(i.x86_diagnostics().fault)
        self.assertEqual(assemble([Block(0x10, pair)]).data, bytes.fromhex("f090f0fff0"))
        made = x86_select("nop", flags=X86Modifiers.LOCK, profile=p)
        self.assertEqual(made.encode(), pair[0].encode())
        modern = Profile.named(Target.X86, "x86-16")
        self.assertEqual(decode(modern, raw).format(), "int1")
        for text in ("fff8", "c6f701", "c7fb1234"):
            data = bytes.fromhex(text)
            i = decode(modern, data)
            self.assertEqual(i.replay(), data)
            self.assertFalse(i.available)
            self.assertTrue(i.x86_diagnostics().invalid_operand)
            with self.assertRaises(VarchaError):
                i.encode()

    def test_apx_conditional_memory_paths(self):
        # LLVM MC 21.1 register destination, memory destination, CFCMOV then CMOV with NDD.
        for raw, false_masks, true_masks in (
                ("62ecfc08441a", (0, 1), (2, 1)),
                ("62ecfc0c4413", (0, 0), (2, 1)),
                ("62ece414441424", (2, 1), (4, 1)),
                ("62ece410441424", (6, 1), (4, 1))):
            i = decode(Target.X86, bytes.fromhex(raw))
            for flags, masks in ((0, false_masks), (64, true_masks)):
                e = i.x86_conditional_move(flags)
                self.assertEqual((e.reads, e.writes), masks)
                self.assertEqual(e.read, 64)
        self.assertIsNone(decode(Target.X86, b"\x90").x86_conditional_move(0))

    def test_arm_register_effects_and_system_fields(self):
        for name, code, read, written in (
                ("a64-crypto", "2048284e", 3, 1),
                ("a64-crypto-ext", "411003ce", 28, 2),
                ("a64-simd-ext", "2094824e", 7, 1)):
            i = decode(Profile.named(Target.ARM, name), bytes.fromhex(code))
            self.assertEqual(i.arm_vector_effects(), ArmVectorEffects(read, written, 0, 0))
        i = decode(Profile.named(Target.ARM, "a64"), bytes.fromhex("00423bd5"))
        self.assertIsNone(i.arm_vector_effects())
        reg = ArmSystemRegister.from_id(i.operands[1].value)
        self.assertEqual(reg, ArmSystemRegister.from_fields(3, 3, 4, 2, 0))
        self.assertEqual(reg.name, "nzcv")
        self.assertIsNone(ArmSystemRegister.from_fields(3, 0, 4, 2, 2, read=False).name)
        self.assertEqual(ArmSystemRegister.from_fields(3, 0, 4, 2, 2).name, "currentel")
        with self.assertRaises(VarchaError):
            ArmSystemRegister.from_id(31)
        with self.assertRaises(VarchaError):
            ArmSystemRegister.from_fields(3, 8, 0, 0, 0)

    def test_expanded_evex_gates(self):
        p = Profile.named(Target.X86, "x86-64")
        for feature, raw in (("avx512fp16", "62f56c4858cb"),
                             ("avx512fp16", "62f66d2898cb"),
                             ("vaes", "62f26d48dccb")):
            mask = profile_options(Target.X86)[feature]
            i = decode(Profile(Target.X86, 64, p.options & ~mask), bytes.fromhex(raw))
            self.assertFalse(i.available)
            self.assertEqual(i.replay().hex(), raw)
            with self.assertRaises(VarchaError):
                i.encode()

    def test_x86_high_option_bits(self):
        p = Profile.named(Target.X86, "x86-64")
        for feature, raw, bit in (("bmi2", "c4e3fbf0c103", 32), ("mmx", "0f3a0fc103", 37)):
            self.assertEqual(profile_options(Target.X86)[feature], 1 << bit)
            restricted = Profile(Target.X86, p.mode, p.options & ~(1 << bit))
            self.assertFalse(decode(restricted, bytes.fromhex(raw)).available)
        p = Profile(Target.X86, 64, profile_options(Target.X86)["vpclmulqdq"])
        raw = bytes.fromhex("c4e37d44c111")
        self.assertFalse(decode(p, raw).available)
        self.assertTrue(decode(Profile(Target.X86, 64, p.options | profile_options(Target.X86)["avx"]),
                               raw).available)

    def test_details_for_extended_profiles(self):
        cmp = decode(Target.X86, bytes.fromhex("62f4940439d8"))
        match = cmp.x86_conditional(64)
        self.assertEqual((match.condition, match.default_flags, match.taken), (4, 64, True))
        self.assertEqual(match.effects.reads, 3)
        fallback = cmp.x86_conditional(0)
        self.assertFalse(fallback.taken)
        self.assertEqual((fallback.effects.set, fallback.effects.reads), (64, 0))

    def test_profile_discovery(self):
        for target in Target:
            choices = presets(target)
            self.assertIn(Profile.default(target), choices.values())
            for name, profile in choices.items():
                self.assertEqual(Profile.named(target, name), profile)
            bits = list(profile_options(target).values())
            self.assertEqual(len(set(bits)), len(bits))
            self.assertTrue(all(b > 0 and not b & (b - 1) for b in bits))
        with self.assertRaises(VarchaError) as err:
            Profile.named(Target.ARM, "not-a-profile")
        self.assertEqual(err.exception.status, Status.PROFILE)
        self.assertEqual(profile_options(Target.X86)["avx512f"], 64)
        self.assertEqual(len(presets(Target.X86)), 5)
        self.assertEqual(len(presets(Target.ARM)), 23)
        self.assertEqual(len(presets(Target.CIL)), 10)

    def test_extended_profiles(self):
        for target, name, data, text in [
                (Target.ARM, "a64-fp16", "4108e31e", "fmul h1, h2, h3"),
                (Target.X86, "x86-64", "62215cc758fb", "vaddps zmm31{k7}{z}, zmm20, zmm19"),
                (Target.X86, "x86-64", "62fc0410fff4", "push2 r31, r20"),
                (Target.X86, "x86-64", "660f3800c1", "pshufb xmm0, xmm1"),
                (Target.X86, "x86-64", "c4e27d00c1", "vpshufb ymm0, ymm0, ymm1"),
                (Target.X86, "x86-64", "62f27d4800c1", "vpshufb zmm0, zmm0, zmm1")]:
            with self.subTest(target=target, name=name):
                p = Profile.named(target, name)
                raw = bytes.fromhex(data)
                i = decode(p, raw)
                self.assertTrue(i.available)
                self.assertEqual(i.format(), text)
                self.assertEqual(i.encode(), raw)
                self.assertEqual(assemble([Block(0x1000, (i,))]).data, raw)

    def test_relative_address_width(self):
        for bits in (16, 32):
            ip = (1 << bits) - 2
            i = decode(Profile(Target.X86, bits), bytes.fromhex("eb 04"), ip)
            result = assemble([Block(ip, (i,))])
            fixup, = result.fixups
            self.assertEqual((fixup.base, fixup.target, fixup.address_bits), (0, 4, bits))

    def test_external_conditional(self):
        a = Assembler()
        dest = a.label("import")
        a.reference(decode(Target.X86, b"\x74\x00"), 0, dest)
        address = 0x1122334455667788
        with self.assertRaises(VarchaError) as err:
            a.assemble(symbols={dest: address})
        self.assertEqual(err.exception.status, Status.RANGE)
        result = a.assemble(branches=BranchPolicy.INDIRECT, symbols={dest: address})
        self.assertEqual(result.data, bytes.fromhex("750e ff2500000000 8877665544332211"))
        self.assertEqual([p.length for p in result.parts], [2, 6, 8])
        self.assertEqual(result.parts[-1].kind, PartKind.LITERAL)
        self.assertEqual(result.parts[0].expansion, Expansion.CONDITIONAL_INDIRECT)
        self.assertEqual(result.fixups[-1].target, address)
        self.assertEqual(result.fixups[-1].kind, FieldKind.ABSOLUTE)
        self.assertIs(result.fixups[-1].label, dest)

    def test_arm_direct_pair(self):
        p = Profile.named(Target.ARM, "a64")
        a = Assembler()
        label = a.label("destination")
        a.reference(decode(p, bytes.fromhex("030068b7")), 2, label)
        target = 0x200000
        result = a.assemble(branches=BranchPolicy.DIRECT, symbols={label: target})
        self.assertEqual(result.data, bytes.fromhex("430068b6 ffff0714"))
        self.assertFalse(result.mappings[0].widened)
        self.assertEqual([p.expansion for p in result.parts],
                         [Expansion.CONDITIONAL_DIRECT] * 2)
        self.assertEqual([(f.kind, f.target, f.label) for f in result.fixups],
                         [(FieldKind.INSTRUCTION, len(result.data), None),
                          (FieldKind.INSTRUCTION, target, label)])

    def test_x86_product_and_dependencies(self):
        i = decode(Target.X86, bytes.fromhex("0f af c3"))
        self.assertIsNone(i.x86_observe(X86CPU.ARCHITECTURAL))
        self.assertEqual(i.x86_details().undefined_flags, 0xd4)
        for cpu in (X86CPU.RYZEN_3900X, X86CPU.RYZEN_7700X):
            self.assertEqual(i.x86_observe(cpu).from_prior, 0xd4)
            self.assertEqual(i.x86_observe(cpu, prior=0x44).cleared, 0x90)
        for cpu in (X86CPU.INTEL_13900P, X86CPU.XEON_SILVER_4110):
            self.assertEqual(i.x86_observe(cpu).from_product, 0x84)
            self.assertEqual(i.x86_observe(cpu, product=0).cleared, 0xd0)
        o = i.x86_observe(X86CPU.INTEL_13900E, product=1 << 32)
        self.assertEqual((o.width, o.set, o.cleared, o.from_product), (32, 0x44, 0x90, 0))
        self.assertIn("integer_arithmetic", o.source)
        self.assertEqual(i.x86_details(X86CPU.INTEL_13900E).undefined_flags, 0xd4)
        cpu = X86CPU.INTEL_9600KF_HYPERVISOR
        self.assertIsNone(i.x86_observe(cpu))
        local = decode(Target.X86, bytes.fromhex("66 0f af ca")).x86_observe(cpu, product=0x8001)
        self.assertEqual((local.set, local.cleared, local.source), (0x80, 0x54, "coverage/x86-9600kf.md"))
        self.assertIsNone(decode(Target.ARM, bytes.fromhex("1f2003d5")).x86_observe(X86CPU.INTEL_13900P))

    def test_immediate_double_shift_observations(self):
        shld = decode(Target.X86, bytes.fromhex("0fa4c803"))
        shrd = decode(Target.X86, bytes.fromhex("0facc803"))
        same = decode(Target.X86, bytes.fromhex("0facc003"))
        for cpu in (X86CPU.INTEL_13900E, X86CPU.INTEL_13900P):
            first = cpu == X86CPU.INTEL_13900P
            left = shld.x86_observe(cpu)
            self.assertEqual(left.overflow_operand_mask, 0xc0000000 if first else 0x30000000)
            self.assertFalse(left.overflow_carry)
            self.assertEqual(shld.x86_observe(cpu, operand=1 << 29).set, 0 if first else 0x800)
            self.assertEqual(shrd.x86_observe(cpu).overflow_operand_mask, 0)
            self.assertEqual(same.x86_observe(cpu).overflow_operand_mask, 0x80000001 if first else 6)
            self.assertIs(shrd.x86_double_shift_overflow(cpu, 0, 4), not first)
            self.assertIs(shrd.x86_double_shift_overflow(cpu, 1 << 31, 0), first)
            self.assertIs(same.x86_double_shift_overflow(cpu, 4, (1 << 32) + 4), not first)
            self.assertIsNone(same.x86_double_shift_overflow(cpu, 0, 4))
        missing = decode(Target.X86, bytes.fromhex("480fac0831"))
        self.assertEqual(missing.x86_observe(X86CPU.RYZEN_7700X).set, 16)
        self.assertIsNone(missing.x86_double_shift_overflow(X86CPU.RYZEN_7700X, 0, 1 << 48))
        self.assertIs(missing.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 1 << 48), True)
        for raw in ("0fa4c820", "0facc821", "0fadc8", "400facc803", "90"):
            self.assertIsNone(decode(Target.X86, bytes.fromhex(raw)).x86_double_shift_overflow(
                X86CPU.RYZEN_3900X, 0, 4))
        with self.assertRaises(OverflowError):
            shrd.x86_double_shift_overflow(X86CPU.INTEL_13900E, -1, 4)

    def test_shrd_signed_displacement_observations(self):
        for addr, immediate, by_cl in (
            ("48ff", None, True),  # [RAX-1]
            ("8880000000", True, None),  # [RAX+128]
        ):
            i = decode(Target.X86, bytes.fromhex("480fac" + addr + "31"))
            self.assertIs(i.x86_double_shift_overflow(X86CPU.RYZEN_7700X, 0, 1 << 48), immediate)
            self.assertIs(i.x86_observe(X86CPU.RYZEN_7700X) is None, immediate is None)
            self.assertEqual(i.x86_details(X86CPU.RYZEN_7700X).undefined_flags, 0x810)
            j = decode(Target.X86, bytes.fromhex("480fad" + addr))
            self.assertIs(j.x86_double_shift_overflow(X86CPU.RYZEN_7700X, 0, 4, cl=4), by_cl)
            self.assertIs(j.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 4, cl=4), True)
            self.assertIsNone(j.x86_double_shift_overflow(X86CPU.INTEL_13900E, 0, 4, cl=68))
            self.assertIsNone(j.x86_observe(X86CPU.INTEL_13900E, cl=64))

    def test_shrd_overflow_by_cl(self):
        for raw in ("480fadc8", "480fad09"):  # RAX and qword ptr [RCX], source RCX
            shrd = decode(Target.X86, bytes.fromhex(raw))
            for cpu in (X86CPU.INTEL_13900E, X86CPU.INTEL_13900P, X86CPU.RYZEN_3900X,
                        X86CPU.RYZEN_7700X, X86CPU.XEON_SILVER_4110):
                last = cpu not in (X86CPU.INTEL_13900P, X86CPU.XEON_SILVER_4110)
                self.assertIs(shrd.x86_double_shift_overflow(cpu, 0, 4, cl=4), last)
                self.assertIs(shrd.x86_double_shift_overflow(cpu, 0, 68, cl=68), last)
                self.assertIsNone(shrd.x86_double_shift_overflow(cpu, 0, 4, cl=68))
                self.assertIsNone(shrd.x86_double_shift_overflow(cpu, 0, 4))
                self.assertIsNone(shrd.x86_double_shift_overflow(cpu, 0, 65, cl=65))
                self.assertEqual(shrd.x86_details(cpu, 4).undefined_flags, 0x810)
                with self.assertRaises(OverflowError):
                    shrd.x86_double_shift_overflow(cpu, 0, 4, cl=256)
        same = decode(Target.X86, bytes.fromhex("480fadc9"))
        self.assertIsNone(same.x86_double_shift_overflow(X86CPU.XEON_SILVER_4110, 4, 4, cl=4))
        self.assertIsNone(same.x86_double_shift_overflow(X86CPU.RYZEN_3900X, 260, 4, cl=4))
        self.assertIs(same.x86_double_shift_overflow(X86CPU.RYZEN_3900X, 4, 4, cl=4), True)
        for raw, cpu in (("0fadc0", X86CPU.RYZEN_3900X), ("410fadc0", X86CPU.INTEL_13900P)):
            gap = decode(Target.X86, bytes.fromhex(raw))
            self.assertIsNotNone(gap.x86_observe(cpu, cl=4))
            self.assertIsNone(gap.x86_double_shift_overflow(cpu, 4, 4, cl=4))

    def test_x87_stack(self):
        samples = ["d9e0", "d9e8", "d9f2", "ddd8", "ded9", "d9f7", "d9f6", "dbe3", "dd20"]
        for expected, sample in zip(X87StackEffect, samples, strict=True):
            raw = bytes.fromhex(sample)
            i = decode(Target.X86, raw)
            self.assertEqual(i.x87_stack(), expected)
            self.assertEqual(i.encode(), raw)
        self.assertIsNone(decode(Target.X86, b"\x90").x87_stack())
        p = Profile(Target.X86, 64, profile_options(Target.X86)["no-x87"])
        self.assertFalse(decode(p, bytes.fromhex("d9e8")).available)

    def test_x86_guards(self):
        i = decode(Target.X86, bytes.fromhex("d3 e5"))
        detail = i.x86_details(X86CPU.RYZEN_7700X)
        self.assertEqual(detail.guard_mask, 31)
        self.assertEqual(i.x86_observe(X86CPU.INTEL_13900E).guard_mask, 31)
        self.assertIsNone(i.x86_observe(X86CPU.INTEL_13900P, cl=32))
        self.assertEqual(detail.observed_set, 16)
        self.assertEqual(detail.modrm, 1)
        self.assertIsNone(detail.sib)
        self.assertIsNotNone(detail.source)
        self.assertEqual(i.x86_details(X86CPU.INTEL_13900P, 1).observed_clear, 16)
        self.assertIsNone(i.x86_details(X86CPU.INTEL_13900P, 32).source)
        self.assertIsNone(i.x86_details().source)
        self.assertEqual(detail.undefined_flags, i.x86_details().undefined_flags)

    def test_moved_and_edited(self):
        source = list(Decoder(Target.X86, bytes.fromhex("eb 00 c3"), 0x1000))
        moved = assemble([Block(0x2000, source[:1]), Block(0x3000, source[1:])])
        self.assertEqual(moved.data, bytes.fromhex("e9 fb 0f 00 00 c3"))
        changed = source[0].edit(code=decode(Target.X86, bytes.fromhex("74 00")).code)
        updated = assemble([Block(0x2000, (changed,)), Block(0x3000, source[1:])])
        self.assertEqual(updated.data, bytes.fromhex("0f 84 fa 0f 00 00 c3"))
        self.assertEqual(updated.fixups[0].target, 0x3000)

    def test_abi(self):
        self.assertEqual(abi_version(), 10)
        self.assertGreater(instruction_size(), 0)
        for t in Target:
            self.assertEqual(Profile.default(t).target, t)

    def test_roundtrip_per_target(self):
        samples = {
            Target.X86: "48 01 d8",
            Target.ARM: "20 04 00 91",
            Target.MIPS: "01 00 62 24",
            Target.POWER: "60 00 00 00",
        }
        for target, text in samples.items():
            with self.subTest(target=target):
                raw = bytes.fromhex(text)
                item = decode(target, raw, 0x1000)
                self.assertEqual(item.profile.target, target)
                self.assertTrue(item.format())
                self.assertEqual(item.encode(), raw)

    def test_memory_and_syntax(self):
        raw = bytes.fromhex("48 8b 05 04 00 00 00")
        i = decode(Target.X86, raw, 0x1000)
        self.assertIsInstance(i.operands[1].value, Memory)
        self.assertEqual(i.operands[1].value.target, 0x100b)
        self.assertEqual(i.encode(0x1004), bytes.fromhex("48 8b 05 00 00 00 00"))
        self.assertIn("rax", i.format(Syntax.INTEL).lower())

    def test_snapshot_and_edits(self):
        data = bytearray.fromhex("b8 05 00 00 00 90")
        stream = Decoder(Target.X86, data, ip=100)
        data[:] = b"\0" * len(data)
        item = next(stream)
        self.assertEqual(next(stream).ip, 105)
        del stream, data
        gc.collect()
        self.assertEqual(item.format(), "mov eax, 5")
        self.assertEqual(item.operands[1], Operand.imm(5))
        with self.assertRaises(FrozenInstanceError):
            item.code = 1
        edited = item.with_operand(1, Operand.imm(256))
        self.assertEqual(edited.encode(), bytes.fromhex("b8 00 01 00 00"))
        self.assertEqual(edited.format(), "mov eax, 0x100")
        self.assertEqual(item.replay(), bytes.fromhex("b8 05 00 00 00"))
        with self.assertRaises(VarchaError):
            edited.replay()

    def test_stream_retry_and_seek(self):
        d = Decoder(Target.X86, bytes.fromhex("90 b8 aa"), final_input=False)
        self.assertEqual(next(d).mnemonic, "nop")
        with self.assertRaises(NeedMore) as error:
            next(d)
        self.assertEqual((error.exception.needed, error.exception.offset), (3, 1))
        self.assertEqual(d.cursor, Cursor(1, position=1))
        d.feed(bytes.fromhex("bb cc dd"), final_input=True)
        slot = InstructionSlot()
        self.assertTrue(d.decode_out(slot))
        self.assertFalse(d.decode_out(slot))
        self.assertEqual(slot.instruction.bytes, bytes.fromhex("b8 aa bb cc dd"))
        self.assertEqual(slot.instruction.encode(), slot.instruction.bytes)
        self.assertEqual((d.position, d.ip), (6, 6))
        with self.assertRaises(VarchaError):
            d.seek(2)
        self.assertEqual(d.position, 6)
        d.seek(1)
        self.assertEqual(next(d), slot.instruction)

    def test_invalid_integer_rejected_before_wrapping(self):
        with self.assertRaises(OverflowError):
            Instruction.build(Target.X86, 0x60, Operand.imm(1 << 64)).encode()
        with self.assertRaises(OverflowError):
            decode(Target.X86, b"\x90", ip=-1)
        with self.assertRaises(VarchaError) as err:
            decode(Target.ARM, b"\x1f\x20")
        self.assertEqual(err.exception.status, Status.TRUNCATED)


if __name__ == "__main__":
    unittest.main()
