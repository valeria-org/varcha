import gc
import unittest
from dataclasses import FrozenInstanceError

from varcha import (
    ArmSystemRegister, ArmVectorEffects,
    MipsFpRegister, MipsFpKind,
    BranchPolicy, Expansion, PartKind, FieldKind,
    presets, profile_options,
    wasm_simd, StackType, SimdShape,
    Assembler, Block, Cursor, Decoder, Flow, Instruction, InstructionSlot, Kind, Memory, NeedMore,
    Operand, Profile, Status, Syntax, Target, VarchaError, abi_version, assemble, decode,
    instruction_size, step, X86CPU, X87StackEffect,
)


class TestBindings(unittest.TestCase):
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

    def test_micro_register_views_and_masks(self):
        pair = Profile.named(Target.MIPS, "micromips32")
        wide = Profile.named(Target.MIPS, "micromips32-fp64")
        for profile, kind, reads, writes in (
                (pair, MipsFpKind.PAIR, 0xf0, 0xc), (wide, MipsFpKind.DOUBLE, 0x50, 4)):
            instruction = decode(profile, bytes.fromhex("c4543011"))
            effects = instruction.mips_fp_effects()
            self.assertEqual((effects.fpr_read, effects.fpr_written), (reads, writes))
            for operand, index in zip(instruction.operands, (2, 4, 6), strict=True):
                view = MipsFpRegister.from_id(operand.value)
                self.assertEqual(view, MipsFpRegister.fpr(profile, index, 64))
                self.assertEqual(view.kind, kind)
        self.assertEqual(MipsFpRegister.fpr(wide, 31, 64).index, 31)
        self.assertEqual(MipsFpRegister.fpr(pair, 31, 32).kind, MipsFpKind.WORD)
        with self.assertRaises(VarchaError):
            MipsFpRegister.fpr(pair, 31, 64)
        with self.assertRaises(VarchaError):
            MipsFpRegister.fpr(Profile.default(Target.X86), 2, 64)
        with self.assertRaises(VarchaError):
            MipsFpRegister.from_id(97)
        move = decode(pair, bytes.fromhex("5f543b10"))
        control = MipsFpRegister.from_id(move.operands[1].value)
        self.assertEqual((control.kind, control.index, control.name), (MipsFpKind.CONTROL, 31, "fcsr"))
        e = move.mips_fp_effects()
        self.assertEqual((e.control_read, e.gpr_written, e.fcc_read), (1 << 31, 4, 255))
        p = Profile.named(Target.MIPS, "micromips32-ps")
        cmp = decode(p, bytes.fromhex("c454bc48"))
        fcc = MipsFpRegister.from_id(cmp.operands[0].value)
        self.assertEqual((fcc.kind, fcc.index, cmp.mips_fp_effects().fcc_written),
                         (MipsFpKind.FCC, 2, 12))
        self.assertIsNone(decode(Target.X86, b"\x90").mips_fp_effects())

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
                ("a64-simd-ext", "2094824e", 7, 1),
                ("a32-crypto", "0203b0f3", 15, 3),
                ("t32-crypto", "b0ff0203", 15, 3)):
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

    def test_power_vector_aliases(self):
        for name, code in (("ppc32-vmx", "10221800"), ("ppc64-vsx", "f0221b07")):
            i = decode(Profile.named(Target.POWER, name), bytes.fromhex(code))
            e = i.power_vector_effects()
            self.assertEqual(e.vsr_read, (1 << 34) | (1 << 35))
            self.assertEqual(e.vsr_written, 1 << 33)
            self.assertEqual(bool(e.fpscr_written), name == "ppc64-vsx")
            self.assertIsNone(i.power_fp_effects())
        self.assertIsNone(decode(Target.X86, b"\x90").power_vector_effects())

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
        self.assertIsNone(cmp.power_fp_effects())
        fadd = decode(Target.POWER, bytes.fromhex("ffe0282a"))
        detail = fadd.power_fp_effects()
        self.assertEqual((detail.fpr_read, detail.fpr_written), (33, 1 << 31))
        self.assertTrue(detail.fpscr_written)
        self.assertIsNone(fadd.x86_conditional(0))
        self.assertEqual(sum(wasm_simd(sub) is not None for sub in range(0x114)), 256)
        self.assertIsNone(wasm_simd(0x114))
        add = wasm_simd(0xae)
        self.assertEqual((add.name, add.code), ("i32x4.add", 0xfdae))
        self.assertEqual(add.inputs, (StackType.V128,) * 2)
        lane = wasm_simd(0x54)
        self.assertEqual(lane.inputs, (StackType.ADDRESS, StackType.V128))
        self.assertEqual((lane.shape, lane.lanes, lane.max_align), (SimdShape.MEMORY, 16, 0))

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
        self.assertEqual(profile_options(Target.EVM), {})
        self.assertEqual(len(presets(Target.EVM)), 11)

    def test_extended_profiles(self):
        for target, name, data, text in [
                (Target.ARM, "a64-fp16", "4108e31e", "fmul h1, h2, h3"),
                (Target.MIPS, "mips32r2", "40180546", "add.s $f1, $f3, $f5"),
                (Target.MIPS, "micromips32", "000c", "move $0, $0"),
                (Target.MIPS, "micromips64", "000c", "move $0, $0"),
                (Target.MIPS, "micromips32r6", "000c", "move16 $0, $0"),
                (Target.MIPS, "micromips64r6", "000c", "move16 $0, $0"),
                (Target.POWER, "ppc64", "ffe0282a", "fadd f31, f0, f5"),
                (Target.X86, "x86-64", "62215cc758fb", "vaddps zmm31{k7}{z}, zmm20, zmm19"),
                (Target.X86, "x86-64", "62fc0410fff4", "push2 r31, r20"),
                (Target.X86, "x86-64", "660f3800c1", "pshufb xmm0, xmm1"),
                (Target.X86, "x86-64", "c4e27d00c1", "vpshufb ymm0, ymm0, ymm1"),
                (Target.X86, "x86-64", "62f27d4800c1", "vpshufb zmm0, zmm0, zmm1"),
                (Target.WASM, "core", "fdae01", "i32x4.add"),
                (Target.WASM, "relaxed-simd", "fd8002", "i8x16.relaxed_swizzle")]:
            with self.subTest(target=target, name=name):
                p = Profile.named(target, name)
                raw = bytes.fromhex(data)
                i = decode(p, raw)
                self.assertTrue(i.available)
                self.assertEqual(i.format(), text)
                self.assertEqual(i.encode(), raw)
                self.assertEqual(assemble([Block(0x1000, (i,))]).data, raw)

    def test_python_312_jump_base(self):
        profile = Profile.named(Target.CPYTHON, "cpython312")
        for op in (93, 123):
            raw = bytes([op, 1, 0, 0])
            i = decode(profile, raw)
            self.assertEqual((i.advance, i.operands[0].value), (4, 6))
            self.assertEqual(i.encode(), raw)
            self.assertEqual(decode(Target.CPYTHON, raw).advance, 2)

    def test_move_complete_groups(self):
        for profile, data, size in [
                (Profile(Target.ARM, 16), "14bf 0846 41f23423", 3),
                (Profile(Target.MIPS, 32), "01002210 01000224 00000000", 2)]:
            raw = bytes.fromhex(data)
            items = tuple(Decoder(profile, raw, 0x100))
            moved = assemble([Block(0x200, items)])
            self.assertEqual(moved.data, raw)
            for index in range(size):
                self.assertEqual(moved.mappings[index].group_len, size)
                self.assertEqual(moved.mappings[index].group_index, index)
            with self.assertRaises(VarchaError) as err:
                assemble([Block(0x200, items[1:])])
            self.assertEqual(err.exception.status, Status.CONTEXT)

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

    def test_arm_direct_pairs(self):
        for profile, raw, index, encoded in (
                ("a64", "030068b7", 2, "430068b6 ffff0714"),
                ("t32", "00d1", 0, "00f00280 fff1fcbf"),
                ("t32", "03b1", 1, "0bb9 fff1fdbf")):
            p = Profile.named(Target.ARM, profile)
            a = Assembler()
            label = a.label("destination")
            a.reference(decode(p, bytes.fromhex(raw)), index, label)
            target = 0x200000
            result = a.assemble(branches=BranchPolicy.DIRECT, symbols={label: target})
            self.assertEqual(result.data, bytes.fromhex(encoded))
            self.assertEqual(result.mappings[0].widened, raw == "00d1")
            self.assertEqual([p.expansion for p in result.parts],
                             [Expansion.CONDITIONAL_DIRECT] * 2)
            self.assertEqual([(f.kind, f.target, f.label) for f in result.fixups],
                             [(FieldKind.INSTRUCTION, len(result.data), None),
                              (FieldKind.INSTRUCTION, target, label)])

    def test_power_direct_condition_preserves_counter_and_cr(self):
        for aa in (0, 2):
            bc = decode(Target.POWER, bytes([0x40, 0x1f, 0, aa]))
            a = Assembler()
            label = a.label()
            a.reference(bc, 2, label)
            result = a.assemble(branches=BranchPolicy.DIRECT, symbols={label: 0x8000})
            self.assertEqual(result.data[:8], bytes.fromhex("401f0008 48000008"))
            self.assertEqual(result.data[8:], bytes.fromhex("48008002" if aa else "48007ff8"))
            self.assertEqual([part.expansion for part in result.parts], [Expansion.COUNTED_DIRECT] * 3)
            self.assertEqual([(f.target, f.label) for f in result.fixups],
                             [(8, None), (12, None), (0x8000, label)])

    def test_records_for_large_switch(self):
        raw = bytes.fromhex("45 40000000") + bytes(256)
        i = decode(Target.CIL, raw)
        result = assemble([Block(0x1000, (i,))])
        self.assertEqual(len(result.fixups), 64)
        self.assertEqual(result.fixups[-1].offset, 257)
        self.assertEqual(result.fixups[-1].target, 261)
        self.assertEqual(result.fixups[0].base, 0x1105)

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
        self.assertIsNone(decode(Target.EVM, b"\x00").x86_observe(X86CPU.INTEL_13900P))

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

    def test_grouped_and_moved(self):
        raw = bytes.fromhex("fe 13 4a")
        grouped = decode(Target.CIL, raw)
        self.assertEqual(grouped.encode(), raw)
        self.assertEqual(grouped.opcode_offset, 2)
        source = list(Decoder(Target.X86, bytes.fromhex("eb 00 c3"), 0x1000))
        moved = assemble([Block(0x2000, source[:1]), Block(0x3000, source[1:])])
        self.assertEqual(moved.data, bytes.fromhex("e9 fb 0f 00 00 c3"))
        changed = source[0].edit(code=decode(Target.X86, bytes.fromhex("74 00")).code)
        updated = assemble([Block(0x2000, (changed,)), Block(0x3000, source[1:])])
        self.assertEqual(updated.data, bytes.fromhex("0f 84 fa 0f 00 00 c3"))
        self.assertEqual(updated.fixups[0].target, 0x3000)

    def test_abi(self):
        self.assertEqual(abi_version(), 4)
        self.assertGreater(instruction_size(), 0)
        for t in Target:
            self.assertEqual(Profile.default(t).target, t)

    def test_roundtrip_per_target(self):
        samples = {
            Target.X86: "48 01 d8", Target.ARM: "20 04 00 91",
            Target.MIPS: "01 00 02 24", Target.POWER: "60 00 00 00",
            Target.EVM: "60 2a", Target.LUA: "96 00 08 07",
            Target.CPYTHON: "7c 01", Target.WASM: "0c 01", Target.CIL: "1f ff",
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
        data = bytearray.fromhex("61 00 05 5b")
        stream = Decoder(Target.EVM, data, ip=100)
        data[:] = b"\0" * len(data)
        item = next(stream)
        self.assertEqual(next(stream).ip, 103)
        del stream, data
        gc.collect()
        self.assertEqual(item.format(), "PUSH2 0x0005")
        self.assertEqual(item.operands[0].value, bytes.fromhex("00 05"))
        self.assertEqual(item.effects.push, 1)
        with self.assertRaises(FrozenInstanceError):
            item.code = 1
        edited = item.with_operand(0, Operand.imm(256))
        self.assertEqual(edited.encode(), b"\x61\x01\x00")
        self.assertEqual(edited.format(), "PUSH2 0x0100")
        self.assertEqual(item.replay(), bytes.fromhex("61 00 05"))
        with self.assertRaises(VarchaError):
            edited.replay()

    def test_stream_retry_and_seek(self):
        d = Decoder(Target.EVM, b"\x5b\x62\xaa", final_input=False)
        self.assertEqual(next(d).mnemonic, "JUMPDEST")
        with self.assertRaises(NeedMore) as error:
            next(d)
        self.assertEqual((error.exception.needed, error.exception.offset), (2, 1))
        self.assertEqual(d.cursor, Cursor(1, position=1))
        d.feed(b"\x00", final_input=True)
        slot = InstructionSlot()
        self.assertTrue(d.decode_out(slot))
        self.assertFalse(d.decode_out(slot))
        self.assertEqual(slot.instruction.bytes, b"\x62\xaa\x00")
        self.assertEqual(slot.instruction.encode(), b"\x62\xaa\x00\x00")
        self.assertEqual((d.position, d.ip), (4, 5))
        with self.assertRaises(VarchaError):
            d.seek(2)
        self.assertEqual(d.position, 4)
        d.seek(1)
        self.assertEqual(next(d), slot.instruction)

    def test_wordcode_and_signed_operand(self):
        i, cursor = step(Target.CPYTHON, b"\x90\x01\x7c\x00", Cursor(ip=10, position=6))
        self.assertEqual(cursor, Cursor(ip=14, position=10))
        self.assertEqual(i.opcode_offset, 2)
        self.assertEqual(i.operands, (Operand.index(256),))
        self.assertEqual(i.encode(), i.bytes)
        self.assertIsNone(decode(Target.CPYTHON, b""))
        self.assertEqual(decode(Target.CIL, b"\x1f\xff").operands, (Operand.signed(-1),))
        self.assertEqual(Instruction.build(Target.CIL, 0x1f, Operand.signed(-2)).encode(), b"\x1f\xfe")

    def test_cil_switch_survives_input(self):
        stream = Decoder(Target.CIL, b"\x45" + (64).to_bytes(4, "little") + bytes(256))
        i = next(stream)
        del stream
        gc.collect()
        self.assertEqual(i.len, 261)
        self.assertEqual(i.operands[0].kind, Kind.BYTES)
        self.assertEqual(i.operands[0].value, bytes(256))
        self.assertEqual(i.encode(), i.bytes)
        self.assertEqual(i.format().count("IL_0105"), 64)

    def test_labels_and_embeddings(self):
        a = Assembler()
        dest = a.label()
        a.reference(Instruction.build(Target.EVM, 0x61, Operand.target(0)), 0, dest)
        a.emit(Instruction.build(Target.EVM, 0x56))
        a.align(8, 0xfe)
        a.bind(dest)
        a.emit(Instruction.build(Target.EVM, 0x5b))
        a.data(bytes(300))
        result = a.assemble()
        self.assertEqual(result.data, bytes.fromhex("61 00 08 56 fe fe fe fe 5b") + bytes(300))
        self.assertEqual(result.address(dest), 8)
        self.assertEqual(result.mappings[2].length, 4)

    def test_cross_block_relaxation(self):
        a, b = Assembler(), Assembler()
        dest = b.label("return")
        a.reference(Instruction.build(Target.CIL, 0x2b, Operand.target(0)), 0, dest)
        b.bind(dest)
        b.emit(Instruction.build(Target.CIL, 0x2a))
        result = assemble([a.block(0x10), b.block(0x100)])
        self.assertEqual(result.block_bytes(0), bytes.fromhex("38 eb 00 00 00"))
        self.assertEqual(result.block_bytes(1), b"\x2a")
        self.assertTrue(result.mappings[0].widened)
        self.assertEqual(result.address(dest), 0x100)
        self.assertEqual(result.mappings[-1].offset, 5)

    def test_implicit_move_and_error_index(self):
        source = tuple(Decoder(Target.CIL, bytes.fromhex("2b 00 2a"), 0x1000))
        result = assemble([Block(0x2000, source)])
        self.assertEqual(result.data, bytes.fromhex("2b 00 2a"))
        self.assertEqual(result.mappings[1].source_ip, 0x1002)
        self.assertEqual(source[0].flow, Flow.BRANCH)
        a = Assembler()
        a.data(b"\x00")
        a.reference(source[0], 0, a.label("missing"))
        with self.assertRaises(VarchaError) as err:
            a.assemble()
        self.assertEqual((err.exception.status, err.exception.statement), (Status.UNBOUND, 1))
        with self.assertRaises(VarchaError) as err:
            assemble([Block(1, (decode(Target.EVM, b"\x56"),))])
        self.assertEqual(err.exception.status, Status.CONTEXT)

    def test_invalid_integer_rejected_before_wrapping(self):
        with self.assertRaises(OverflowError):
            Instruction.build(Target.EVM, 0x60, Operand.imm(1 << 64)).encode()
        with self.assertRaises(OverflowError):
            decode(Target.EVM, b"\x00", ip=-1)
        with self.assertRaises(VarchaError) as err:
            decode(Target.CIL, b"\x45\x01")
        self.assertEqual(err.exception.status, Status.TRUNCATED)


if __name__ == "__main__":
    unittest.main()
