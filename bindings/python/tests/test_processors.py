from dataclasses import replace
import unittest

from varcha import (Decoder, Profile, Status, Target, VarchaError, X86CPU, X86Fault, X86Hint,
                    X86Hle, X86Lock, X86Modifiers, decode, profile_options, x86_gpr,
                    Operand, X86StringOp, X86Repeat, profile_extensions, x86_processors,
                    x86_cr, x86_dr, x86_tr, x86_bnd, profile_extensions_hi, x86_segment, x86_select,
                    x86_mm, X86PadLockOp, X86PadLockModel)


class ProcessorTests(unittest.TestCase):
    def test_bmi_parity_depends_on_result_low_byte(self):
        for raw in ("c4e268f2c1", "c4e2e8f3c9", "c4e270f3d1", "c4e2e8f3d9", "c4e2e8f5c1",
                    "c44268f206", "c4c2e8f30e", "c4e270f311", "c4e2e8f319", "c462e8f501"):
            i = decode(Target.X86, bytes.fromhex(raw))
            self.assertEqual(i.x86_details().undefined_flags, 0x14)
            for cpu in (X86CPU.RYZEN_3900X, X86CPU.RYZEN_7700X):
                o = i.x86_observe(cpu, prior=4, product=0)
                self.assertEqual((o.from_result, o.cleared, o.set), (4, 16, 0))
                for low in range(256):
                    r = i.x86_observe(cpu, result=0xff000100 | low)
                    self.assertEqual((r.from_result, r.cleared | r.set), (0, 20))
                    self.assertEqual(r.set, 0 if low.bit_count() & 1 else 4)
            intel = i.x86_observe(X86CPU.INTEL_13900P, result=0)
            self.assertEqual((intel.from_result, intel.cleared), (0, 20))
        for raw in ("c4e268f7c1", "c4e268f701", "c44280f7ff", "c4e2e8f701"):
            bextr = decode(Target.X86, bytes.fromhex(raw))
            self.assertEqual(bextr.x86_details().undefined_flags, 0x94)
            for cpu in (X86CPU.RYZEN_3900X, X86CPU.RYZEN_7700X):
                o = bextr.x86_observe(cpu, prior=4, product=0)
                self.assertEqual((o.from_result, o.set, o.cleared), (4, 0x10, 0x80))
                for low in range(256):
                    r = bextr.x86_observe(cpu, result=0x100 | low)
                    pf = 0 if low.bit_count() & 1 else 4
                    self.assertEqual((r.from_result, r.set, r.cleared), (0, 0x10 | pf, 0x84 ^ pf))
            intel = bextr.x86_observe(X86CPU.INTEL_13900P, result=0)
            self.assertEqual((intel.from_result, intel.set, intel.cleared), (0, 0, 0x94))
        for raw in ("c4e268f24100", "c4e268f20421", "67c4e268f201", "c40200f700",
                    "c4e268f74100", "62f26c08f7c1"):
            i = decode(Target.X86, bytes.fromhex(raw))
            self.assertIsNone(i.x86_observe(X86CPU.RYZEN_3900X))

    def test_explicit_msr_choices(self):
        high = profile_extensions_hi(Target.X86)
        p = Profile.default(Target.X86)
        for name, args, data in (
                ("urdmsr", (x86_gpr(16), x86_gpr(17)), "62ec7f08f8c8"),
                ("uwrmsr", (x86_gpr(16), x86_gpr(17)), "62ec7e08f8c1"),
                ("urdmsr", (x86_gpr(1), 2), "c4e77bf8c102000000"),
                ("uwrmsr", (2, x86_gpr(1)), "c4e77af8c102000000"),
                ("rdmsr", (x86_gpr(17), 2), "62ff7f08f6c102000000"),
                ("wrmsrns", (2, x86_gpr(17)), "62ff7e08f6c102000000")):
            i = x86_select(name, *args, profile=p)
            self.assertEqual(i.encode().hex(), data)
            raw = bytes.fromhex(data)
            fresh = decode(p, raw)
            self.assertEqual((fresh.code, fresh.operands), (i.code, i.operands))
            self.assertEqual(fresh.x86_diagnostics().requires_ring0, not name.startswith("u"))
            bit = high["user-msr" if name.startswith("u") else "msr-imm"]
            missing = replace(p, extensions_hi=p.extensions_hi & ~bit)
            self.assertFalse(decode(missing, raw).available)
            with self.assertRaises(VarchaError):
                x86_select(name, *args, profile=missing)

    def test_legacy_system_call_flags(self):
        for mode in (16, 32, 64):
            for model in x86_processors(mode).values():
                for raw in ("0f05", "0f07"):
                    with self.subTest(mode=mode, processor=model.name, raw=raw):
                        p = model.profile
                        i = decode(p, bytes.fromhex(raw))
                        self.assertEqual(i.available, mode == 64 or model.vendor == "AMD")
                        call = i.mnemonic == "syscall"
                        if mode == 64:
                            expected = (0x40ed5 if call else 0, 0x40ed5, 0, 0)
                        else:
                            expected = (0, 0, 512 if call else 0, 0 if call else 512)
                        f = i.x86_details(model.flags)
                        self.assertEqual((f.read, f.written, f.cleared, f.set), expected)
                        self.assertEqual(f.may_preserve, 0x40ed5 if mode == 64 and call else 0)
                        self.assertEqual(f.definitely_overwritten, (0 if call else 0x40ed5)
                                         if mode == 64 else 512)
                        self.assertEqual(i.x86_usage().effects, i.effects)
                        if i.available:
                            made = x86_select(i.mnemonic, profile=p)
                            self.assertEqual(made.effects, i.effects)
                            self.assertEqual(made.encode(), i.bytes)
                        else:
                            with self.assertRaises(VarchaError) as err:
                                x86_select(i.mnemonic, profile=p)
                            self.assertEqual(err.exception.status, Status.PROFILE)

    def test_historical_map_choices(self):
        high = profile_extensions_hi(Target.X86)
        p = Profile.named(Target.X86, "x86-32")
        for switch, name, raw in (
                ("loadall286", "storeall", "0f04"),
                ("loadall286", "loadall286", "0f05"),
                ("loadall386", "loadall386", "0f07"),
                ("cl1invmb", "cl1invmb", "0f0a"),
                ("pcommit", "pcommit", "660faef8"),
                ("altinst", "altinst", "0f3f"),
                ("cyrix-smm", "smint", "0f38"),
                ("cyrix-smint-0f7e", "smint", "0f7e"),
                ("cyrix-dmi", "rdm", "0f3a")):
            with self.subTest(switch=switch, selector=name):
                selected = replace(p, extensions_hi=p.extensions_hi | high[switch])
                data = bytes.fromhex(raw)
                i = decode(selected, data + b"\x90")
                self.assertEqual(i.replay(), data)
                self.assertTrue(i.available)
                built = x86_select(name, profile=selected)
                self.assertEqual(built.code, i.code)
                self.assertEqual(built.encode(), data)
                if raw in ("0f05", "0f07"):  # LOADALL is distinct from SYSCALL/SYSRET.
                    self.assertFalse(i.x86_details().definitely_overwritten & 512)
                if name in ("storeall", "cl1invmb", "altinst"):
                    fallback = decode(p, data)
                    self.assertFalse(fallback.available)
                    self.assertEqual(fallback.code, i.code)
                    with self.assertRaises(VarchaError) as error:
                        fallback.encode()
                    self.assertEqual(error.exception.status, Status.PROFILE)

    def test_structural_records_and_strict_errors(self):
        p = Profile.default(Target.X86)
        strict = replace(p, options=p.options | profile_options(Target.X86)["strict-encoding"])
        for raw in ("62f14e6810d3", "62f27d49921410", "62f17dc97f00", "66f30faee5",
                    "c4e27a4b1504000000", "62f64e0856d2"):
            data = bytes.fromhex(raw)
            i = decode(p, data + b"\x90")
            self.assertEqual(i.replay(), data)
            self.assertFalse(i.available)
            self.assertTrue(i.x86_diagnostics().invalid_operand)
            self.assertEqual(i.x86_diagnostics().fault, X86Fault.INVALID_OPCODE)
            with self.assertRaises(VarchaError) as error:
                decode(strict, data)
            self.assertEqual(error.exception.status, Status.INVALID)

    def test_segment_load_offset_width(self):
        high = profile_extensions_hi(Target.X86)
        for cpu in x86_processors().values():
            p = cpu.profile
            width = 32 if cpu.vendor == "AMD" else 64
            self.assertEqual(bool(p.extensions_hi & high["amd-segment-load"]), width == 32)
            for op in (0xb2, 0xb4, 0xb5):
                i = decode(p, bytes([0x48, 0x0f, op, 0x18]))
                self.assertEqual(i.operands[0], x86_gpr(3, width))

    def test_bounds_registers(self):
        high = profile_extensions_hi(Target.X86)
        p = Profile.named(Target.X86, "x86-64")
        for n in range(16):
            self.assertEqual(x86_bnd(n), Operand.reg(341 + n))
        with self.assertRaises(VarchaError):
            x86_bnd(16)
        mpx = replace(p, extensions_hi=p.extensions_hi | high["mpx"])
        code = bytes.fromhex("660f1aca")
        i = decode(mpx, code)
        self.assertEqual(i.operands, (x86_bnd(1), x86_bnd(2)))
        self.assertEqual(x86_select("bndmov", *i.operands, profile=mpx).encode(), code)

    def test_test_register_moves(self):
        high = profile_extensions_hi(Target.X86)
        p = Profile.named(Target.X86, "x86-32")
        for n in range(8):
            self.assertEqual(x86_tr(n), Operand.reg(333 + n))
        with self.assertRaises(VarchaError):
            x86_tr(8)
        legacy = replace(p, extensions_hi=p.extensions_hi | high["mov-tr"])
        for raw, dst, src in (("0f24de", x86_gpr(6, 32), x86_tr(3)),
                              ("0f26f1", x86_tr(6), x86_gpr(1, 32))):
            code = bytes.fromhex(raw)
            self.assertFalse(decode(p, code).available)
            i = decode(legacy, code)
            self.assertTrue(i.available)
            self.assertEqual(i.operands, (dst, src))
            self.assertEqual(x86_select("mov", dst, src, profile=legacy).encode(), code)

    def test_control_and_debug_register_fields(self):
        for reg, base in ((x86_cr, 269), (x86_dr, 285)):
            for index in range(16):
                self.assertEqual(reg(index, 32), Operand.reg(base + index))
                self.assertEqual(reg(index), Operand.reg(base + index + 32))
            for index in range(16, 32):
                self.assertEqual(reg(index), Operand.reg(base + 88 + index - 16))
            for index, bits in ((16, 32), (32, 64), (255, 64), (0, 16), (0, 0), (0, 65535)):
                with self.assertRaises(VarchaError) as caught:
                    reg(index, bits)
                self.assertEqual(caught.exception.status, Status.OPERAND)
            for index, bits in ((-1, 32), (256, 64), (0, -1), (0, 65536)):
                with self.assertRaises(OverflowError):
                    reg(index, bits)

    def test_control_and_debug_moves(self):
        default = Profile.default(Target.X86)
        for mode, bits in ((16, 32), (32, 32), (64, 64)):
            p = replace(default, mode=mode)
            for raw, dst, src in (
                ("0f20c1", x86_gpr(1, bits), x86_cr(0, bits)),
                ("0f23d7", x86_dr(2, bits), x86_gpr(7, bits)),
                ("0f22d8", x86_cr(3, bits), x86_gpr(0, bits)),
                ("0f21f6", x86_gpr(6, bits), x86_dr(6, bits)),
            ):
                code = bytes.fromhex(raw)
                i = decode(p, code)
                self.assertTrue(i.available)
                self.assertEqual(i.operands, (dst, src))
                self.assertEqual(x86_select("mov", dst, src, profile=p).encode(), code)
        i = decode(default, bytes.fromhex("0f20c1"))
        self.assertEqual(i.with_operand(1, x86_cr(3)).encode().hex(), "0f20d9")
        for dst, src in ((x86_gpr(1), x86_cr(0, 32)), (x86_dr(2), x86_gpr(7, 32))):
            with self.assertRaises(VarchaError):
                x86_select("mov", dst, src)

    def test_reserved_control_and_debug_fields(self):
        p = Profile.default(Target.X86)
        strict = replace(p, options=p.options | profile_options(Target.X86)["strict-encoding"])
        for raw, reg in (("0f20c9", x86_cr(1)), ("440f21f6", x86_dr(14))):
            code = bytes.fromhex(raw)
            i = decode(p, code)
            self.assertFalse(i.available)
            self.assertEqual(i.operands[1], reg)
            self.assertTrue(i.x86_diagnostics().invalid_operand)
            self.assertEqual(i.x86_diagnostics().fault, X86Fault.INVALID_OPCODE)
            with self.assertRaises(VarchaError) as error:
                decode(strict, code)
            self.assertEqual(error.exception.status, Status.INVALID)
            with self.assertRaises(VarchaError) as error:
                x86_select("mov", *i.operands)
            self.assertEqual(error.exception.status, Status.PROFILE)

    def test_vendor_forms(self):
        i = x86_select("pfadd", x86_mm(1), x86_mm(5))
        self.assertEqual(i.encode(), bytes.fromhex("0f0fcd9e"))
        detail = i.x86_d3now_info()
        self.assertEqual(detail.selector, 0x9e)
        self.assertEqual(detail.extension, profile_extensions(Target.X86)["3dnow"])
        self.assertEqual(decode(Target.X86, i.encode()).x86_d3now_info(), detail)
        self.assertIsNone(i.x86_padlock_info())
        with self.assertRaises(VarchaError):
            x86_mm(8)
        with self.assertRaises(VarchaError):
            x86_select("pfadd", x86_mm(1), x86_gpr(7))
        invalid = decode(Target.X86, bytes.fromhex("0f0fcdff"))
        self.assertFalse(invalid.available)
        self.assertIsNone(invalid.x86_d3now_info())
        self.assertTrue(invalid.x86_diagnostics().invalid_operand)
        j = x86_select("montmul", flags=X86Modifiers.ADDRESS_OVERRIDE)
        self.assertEqual(j.encode(), bytes.fromhex("67f30fa6c0"))
        info = j.x86_padlock_info()
        self.assertEqual((info.operation, info.repeat, info.address_bits),
                         (X86PadLockOp.MONTMUL, X86Repeat.REP, 32))
        self.assertEqual(info.access.memory_read, 1 << 6)
        alias = decode(Target.X86, bytes.fromhex("f30fa6df"))
        self.assertEqual(alias.encode(), bytes.fromhex("f30fa6d8"))
        self.assertEqual(alias.x86_padlock_info().operation, X86PadLockOp.XSHA384)
        self.assertIsNone(alias.x86_padlock_info(X86PadLockModel.VIA).access)
        self.assertEqual(x86_select("sm2").encode(), bytes.fromhex("f20fa6c0"))
        self.assertEqual(x86_select("montmul2").encode(), bytes.fromhex("f30fa6f0"))
        self.assertEqual(x86_select("xmodexp").encode(), bytes.fromhex("f30fa6f8"))
        cbc = x86_select("xcryptcbc")
        self.assertEqual(cbc.x86_padlock_info(X86PadLockModel.VIA).access.gpr_written, 0xc3)
        self.assertEqual(cbc.x86_padlock_info(X86PadLockModel.ZHAOXIN).access.gpr_written, 0xc2)
        caps = profile_extensions(Target.X86)
        self.assertEqual(X86PadLockModel.VIA.features(0x1c0),
                         (caps["padlock-ace"] | caps["padlock-ace2"], caps["padlock-ace"]))
        self.assertEqual(X86PadLockModel.ZHAOXIN.features(3), (caps["gmi-sm2"], caps["gmi-sm2"]))
        with self.assertRaises(VarchaError):
            X86PadLockModel.UNION.features(1)
        for raw in ("f30fa6c0", "0fa7e8"):
            self.assertIsNone(decode(Target.X86, bytes.fromhex(raw)).x86_padlock_info().access)

    def test_transaction_profiles_and_relative_destinations(self):
        extra = profile_extensions(Target.X86)
        self.assertEqual((extra["rtm"], extra["hle"]), (1, 2))
        self.assertEqual((extra["tbm"], extra["lwp"]), (4, 8))
        self.assertEqual((extra["3dnow"], extra["3dnowext"], extra["cyrix-3dnow"]), (16, 32, 64))
        self.assertEqual(extra["padlock-rng"], 128)
        arm_features = profile_extensions(Target.ARM)
        self.assertEqual(arm_features['wfxt'], 1)
        self.assertNotIn('rtm', arm_features)
        p = Profile.named(Target.X86, "x86-64")
        dialects = extra["alt-mov-cr8"] | extra["short-ud0"]
        self.assertEqual(p.extensions, sum(extra.values()) & ~dialects)
        hle = replace(p, extensions=extra["hle"])
        self.assertTrue(decode(hle, bytes.fromhex("0f01d6")).available)
        self.assertFalse(decode(hle, bytes.fromhex("0f01d5")).available)
        j = x86_select("xbegin", Operand.target(0x20005), flags=X86Modifiers.BRANCH16)
        self.assertEqual(j.encode(ip=0x1fffe), bytes.fromhex("66c7f80200"))
        with self.assertRaises(VarchaError):
            x86_select("xbegin", Operand.target(10), profile=hle)
        with self.assertRaises(VarchaError):
            decode(replace(p, extensions=1 << 63), bytes.fromhex("90"))

    def test_selectors_and_enter_fields(self):
        fs = x86_segment(4)
        self.assertEqual(x86_select("push", fs).encode(), b"\x0f\xa0")
        self.assertEqual(x86_select("mov", x86_gpr(2, 32), fs).encode(), b"\x8c\xe2")
        for bad in (lambda: x86_segment(6), lambda: x86_select("mov", x86_segment(1), x86_gpr(0))):
            with self.assertRaises(VarchaError):
                bad()
        details = decode(Target.X86, bytes.fromhex("66c83412ff")).x86_details()
        self.assertEqual((details.immediate, details.immediate2), ((2, 2), (4, 1)))
        self.assertIsNone(decode(Target.X86, b"\x90").x86_details().immediate2)

    def test_branch_size_is_a_processor_choice(self):
        models = x86_processors()
        amd = models["amd-ryzen-7-7700x"].profile
        intel = models["intel-i9-13900-p"].profile
        raw = bytes.fromhex("66e9feffffff")
        self.assertEqual(decode(amd, raw, 0x1fffe).operands[0].value, 0)
        self.assertEqual(decode(intel, raw, 0x1fffe).operands[0].value, 0x20002)
        flags = X86Modifiers.BND | X86Modifiers.BRANCH16 | X86Modifiers.NEAR
        j = x86_select("jmp", Operand.target(7), profile=amd, flags=flags)
        self.assertEqual(j.encode(), bytes.fromhex("66f2e90200"))
        with self.assertRaises(VarchaError):
            x86_select("jmp", Operand.target(7), profile=intel, flags=flags)

    def test_string_iteration_bounds(self):
        i = x86_select("cmpsq", flags=X86Modifiers.REP | X86Modifiers.ADDRESS_OVERRIDE)
        self.assertEqual(i.encode().hex(), "67f348a7")
        s = i.x86_string_info(2**32 + 3, 1024)
        self.assertEqual((s.operation, s.repeat), (X86StringOp.CMPS, X86Repeat.REPE))
        self.assertEqual((s.source_index, s.destination_index, s.counter), (71, 72, 66))
        self.assertEqual((s.source_segment, s.address_bits, s.element_bits), (0x3e, 32, 64))
        self.assertEqual((s.step, s.iterations), (-8, (1, 3)))
        self.assertEqual(i.x86_string_info(0).iterations, (0, 0))
        self.assertIsNone(x86_select("nop").x86_string_info(0))
        self.assertIsNone(decode(Target.X86, b"\xf2\xa4").x86_string_info(42).iterations)
        self.assertEqual(decode(Target.X86, b"\xf0\xf3\xaa").x86_string_info(42).iterations,
                         (42, 42))
        with self.assertRaises(VarchaError):
            x86_select("scasb", flags=X86Modifiers.REPNE | X86Modifiers.REP)

    def test_identity_survives_equal_features(self):
        models = x86_processors()
        self.assertEqual({cpu.vendor for cpu in models.values()}, {"AMD", "Intel"})
        self.assertEqual({c.flags for c in models.values()}, set(X86CPU))
        self.assertEqual({c.archive for c in models.values() if c.archive},
                         {"isa-6850k.zip", "isa-9750h.zip", "isa-9980xe.zip"})
        p, e = models["intel-i9-13900-p"], models["intel-i9-13900-e"]
        self.assertEqual(p.profile, e.profile)
        self.assertNotEqual(p.flags, e.flags)
        for cpu in models.values():
            i = decode(cpu.profile, bytes.fromhex("f7e2"))
            if cpu.archive:
                self.assertIsNone(i.x86_observe(cpu.flags))
            self.assertFalse(decode(cpu.profile, bytes.fromhex("d55801c8")).available)
        wide = bytes.fromhex("62215cc758fb")
        self.assertFalse(decode(models["intel-i7-9750h"].profile, wide).available)
        self.assertTrue(decode(models["intel-i9-9980xe"].profile, wide).available)

    def test_immediate_shift_evidence_is_core_specific(self):
        cpus = x86_processors()
        for model, set_bits, cleared in (
                ("intel-i9-13900-p", 0, 0x11),
                ("intel-xeon-silver-4110", 0, 0x11),
                ("intel-i9-13900-e", 0, 0x811),
                ("amd-ryzen-9-3900x", 0x10, 0x801),
                ("amd-ryzen-7-7700x", 0x10, 0x801)):
            cpu = cpus[model]
            i = decode(cpu.profile, bytes.fromhex("c0e809"))  # SHR AL, 9
            observed = i.x86_observe(cpu.flags)
            self.assertEqual((observed.set, observed.cleared), (set_bits, cleared))
            self.assertEqual(i.effects.undefined_flags, 0x811)
            self.assertIsNone(i.x86_observe(X86CPU.ARCHITECTURAL))
            self.assertEqual(observed.carry_operand_mask, 0)
            at_width = decode(cpu.profile, bytes.fromhex("c0e808"))
            symbolic = at_width.x86_observe(cpu.flags)
            self.assertEqual((symbolic.set | symbolic.cleared) & 1, 0)
            self.assertEqual(symbolic.carry_operand_mask, 0x80)
            for operand in (0x7f, 0x80):
                resolved = at_width.x86_observe(cpu.flags, operand=operand)
                self.assertEqual(resolved.carry_operand_mask, 0)
                self.assertEqual(resolved.set & 1, operand >> 7)
                self.assertEqual(resolved.cleared & 1, 1 ^ (operand >> 7))

    def test_measured_flags_keep_architectural_unknowns(self):
        cpus = x86_processors()
        for name, result, af in (
            ("intel-i9-13900-p", (0, 0, 0x8d5), (0, 0x10)),
            ("amd-ryzen-9-3900x", (0x10, 0xc4, 0x801), (0x10, 0)),
        ):
            cpu = cpus[name]
            div = decode(cpu.profile, bytes.fromhex("f7f3"))
            self.assertEqual(div.x86_details(cpu.flags).undefined_flags, 0x8d5)
            self.assertIsNone(div.x86_observe(X86CPU.ARCHITECTURAL))
            obs = div.x86_observe(cpu.flags)
            self.assertEqual((obs.set, obs.cleared, obs.from_prior), result)
            self.assertEqual(obs.source, "backends/x86/FLAGS.md")
            resolved = div.x86_observe(cpu.flags, prior=0x801)
            self.assertEqual(resolved.from_prior, 0)
            self.assertEqual(resolved.set, result[0] | 0x801)
            shift = decode(cpu.profile, bytes.fromhex("0fa4c102"))
            obs = shift.x86_observe(cpu.flags)
            self.assertEqual((obs.set, obs.cleared), af)
            self.assertEqual(shift.x86_details(cpu.flags).undefined_flags, 0x810)
            bad = decode(cpu.profile, bytes.fromhex("f0f7f3"))
            self.assertIsNone(bad.x86_observe(cpu.flags))

    def test_prefetch_interpretation(self):
        models = x86_processors()
        intel = models["intel-i7-6850k"].profile
        amd = models["amd-ryzen-7-7700x"].profile
        raw = bytes.fromhex("0f0d10")
        self.assertEqual(decode(intel, raw).mnemonic, "prefetchwt1")
        self.assertEqual(decode(amd, raw).mnemonic, "prefetch")
        for p in (intel, amd):
            reg = decode(p, bytes.fromhex("0f0dc8"))
            self.assertEqual(reg.x86_diagnostics().hint, X86Hint.INVALID_OPERAND)
            self.assertFalse(reg.available)
            self.assertEqual(reg.x86_diagnostics().fault, X86Fault.INVALID_OPCODE if p == amd else None)
        self.assertEqual(decode(intel, bytes.fromhex("0f1c00")).x86_diagnostics().hint,
                         X86Hint.INACTIVE)
        self.assertEqual(decode(intel, bytes.fromhex("0f1d00")).x86_diagnostics().hint,
                         X86Hint.RESERVED)

    def test_default_and_strict_decoding(self):
        p = Profile.default(Target.X86)
        raw = bytes.fromhex("f00f0d08 90")
        first, second = Decoder(p, raw, 0x1000).batch()
        self.assertEqual((first.replay(), second.ip), (raw[:4], 0x1004))
        d = first.x86_diagnostics()
        self.assertEqual((d.lock, d.hint, d.fault),
                         (X86Lock.FORBIDDEN, X86Hint.DEFINED, X86Fault.INVALID_OPCODE))
        self.assertEqual(first.x86_details().modrm, 3)
        strict = replace(p, options=p.options | profile_options(Target.X86)["strict-encoding"])
        with self.assertRaises(VarchaError) as failure:
            decode(strict, raw)
        self.assertEqual(failure.exception.status, Status.INVALID)
        hlt = decode(p, b"\xf4")
        self.assertTrue(hlt.x86_diagnostics().requires_ring0)
        self.assertIsNone(hlt.x86_diagnostics().fault)
        self.assertIsNone(hlt.x86_diagnostics(0).fault)
        self.assertEqual(hlt.x86_diagnostics(3).fault, X86Fault.GENERAL_PROTECTION)
        with self.assertRaises(VarchaError):
            hlt.x86_diagnostics(4)
        with self.assertRaises(VarchaError):
            decode(Target.ARM, bytes.fromhex("1f2003d5")).x86_diagnostics()

    def test_legacy_mode_and_operand_diagnostics(self):
        x32 = Profile.named(Target.X86, "x86-32")
        x64 = Profile.default(Target.X86)
        legacy = bytes.fromhex("82c001")
        self.assertFalse(decode(x32, legacy).x86_diagnostics().invalid_mode)
        self.assertTrue(decode(x64, legacy).x86_diagnostics().invalid_mode)
        self.assertEqual(decode(x32, b"\xd6").mnemonic, "salc")
        udb = decode(x64, b"\xd6")
        self.assertEqual(udb.mnemonic, "udb")
        self.assertFalse(udb.x86_diagnostics().invalid_mode)
        self.assertEqual(udb.x86_diagnostics().fault, X86Fault.INVALID_OPCODE)
        for raw, bit in [("0fc708", "cx8"), ("480fc708", "cx16")]:
            p = replace(x64, options=x64.options & ~profile_options(Target.X86)[bit])
            i = decode(p, bytes.fromhex(raw))
            self.assertFalse(i.available)
            self.assertFalse(i.x86_diagnostics().invalid_operand)
            self.assertIsNone(i.x86_diagnostics().fault)
        i = decode(x64, bytes.fromhex("f00fc7c8"))
        d = i.x86_diagnostics()
        self.assertTrue(d.invalid_operand)
        self.assertEqual(d.lock, X86Lock.FORBIDDEN)

    def test_explicit_and_implicit_lock(self):
        for hint, prefix in [(X86Hle.XACQUIRE, "f2"), (X86Hle.XRELEASE, "f3")]:
            i = decode(Target.X86, bytes.fromhex(prefix + "f00108"))
            diag = i.x86_diagnostics()
            self.assertEqual((diag.lock, diag.hle, diag.fault), (X86Lock.ALLOWED, hint, None))
            flags = X86Modifiers.LOCK | X86Modifiers[hint.name]
            self.assertEqual(x86_select("add", i.operands[0], x86_gpr(1, 32),
                                        flags=flags).encode(), i.encode())
            implicit = decode(Target.X86, bytes.fromhex(prefix + "8708")).x86_diagnostics()
            self.assertEqual((implicit.lock, implicit.hle), (X86Lock.ABSENT, hint))
