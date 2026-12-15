"""The capabilities that closed binding parity: selection by name for
Knights Corner and scalable forms, selector recovery, x86 effects queries,
operation classifiers and traits, field-reporting encoding, spans with
listing options, SME helpers and one-call relocation."""
import struct
import unittest

import varcha as v


class X86SelectionTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.X86)
        self.knc = v.Profile.named(v.Target.X86, "x86-knc")

    def test_knights_corner_by_name(self):
        z = v.x86_zmm
        options = v.MvexOptions(3, v.MvexTransform.CDAB)
        i = v.x86_select_knc("VADDPS", z(2), z(6), z(3), options=options)
        self.assertEqual(i.encode().hex(), "62f1481b58d3")
        form, recovered = v.x86_knc_info(i)
        self.assertEqual((form.name, recovered), ("vaddps", options))
        with self.assertRaises(v.VarchaError) as caught:
            v.x86_select_knc("undoc", z(1), z(2))
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)
        code = v.X86Assembler(self.knc)
        code.knc("vaddps", z(2), z(6), z(3), options=options)
        code.instruction("ret")
        self.assertEqual(code.assemble().data.hex(), "62f1481b58d3c3")
        with self.assertRaises(v.VarchaError) as caught:
            code.knc("undoc", z(1), z(2))
        self.assertEqual(caught.exception.statement, 2)

    def test_select_query_rebuilds_decoded_records(self):
        flags = v.X86Modifiers
        for hex_bytes, name, expected in (("f0480fb10b", "cmpxchg", flags.LOCK),
                                          ("62f47c0801d8", "add", flags.EVEX),
                                          ("66ad", "lodsw", flags.NONE)):
            i = v.decode(self.p, bytes.fromhex(hex_bytes))
            found = v.x86_select_query(i)
            self.assertIsNotNone(found, hex_bytes)
            self.assertEqual(found[0], name)
            self.assertEqual(found[1] & expected, expected)
            rebuilt = v.x86_select(found[0], *i.operands, flags=found[1])
            self.assertEqual(rebuilt.code, i.code)
            self.assertEqual(rebuilt.encode(), i.bytes)
        vector = v.decode(self.p, bytes.fromhex("0f58c1"))
        self.assertIsNone(v.x86_select_query(vector))


class X86QueryTests(unittest.TestCase):
    def setUp(self):
        self.p = v.Profile.default(v.Target.X86)

    def decode(self, text, profile=None):
        return v.decode(profile or self.p, bytes.fromhex(text))

    def test_effects_audit_mxcsr_and_x87_state(self):
        addps = self.decode("0f58c1")
        audit = addps.x86_audit()
        self.assertTrue(audit.complete)
        self.assertEqual(audit.mxcsr, v.X86Coverage(v.X86CoverageKind.KNOWN, source=v.X86EffectSource.MXCSR))
        self.assertEqual(audit.get(v.X86EffectCategory.X87).kind, v.X86CoverageKind.NONE)
        m = addps.x86_mxcsr()
        self.assertTrue(m.rounding and m.daz and m.ftz)
        self.assertIsNone(m.image)
        self.assertEqual(m.exceptions, v.X86MxcsrFlag.IE | v.X86MxcsrFlag.DE | v.X86MxcsrFlag.OE |
                         v.X86MxcsrFlag.UE | v.X86MxcsrFlag.PE)
        self.assertIsNone(addps.x87_state())
        # VCVTPS2PH can underflow but ignores FTZ.
        half = self.decode("c4e3791dc104").x86_mxcsr()
        self.assertTrue(half.exceptions & v.X86MxcsrFlag.UE)
        self.assertFalse(half.ftz)
        # STMXCSR reads and LDMXCSR writes the whole register.
        self.assertEqual(self.decode("0fae18").x86_mxcsr().image, v.X86Access.READ)
        self.assertEqual(self.decode("0fae10").x86_mxcsr().image, v.X86Access.WRITE)
        fld = self.decode("d9c0")
        self.assertEqual(fld.x87_state(), v.X87State(v.X86Access.READ, None,
                                                     v.X86Access.CONDITIONAL_WRITE, False))
        self.assertIsNone(fld.x86_mxcsr())
        interrupt = self.decode("cd80").x86_audit()
        self.assertFalse(interrupt.complete)
        self.assertEqual(interrupt.stack.gap, v.X86EffectGap.INTERRUPT)
        self.assertIsNone(v.decode(v.Profile.default(v.Target.ARM), b"\x1f\x20\x03\xd5").x86_audit())

    def test_classifiers_traits_and_registers(self):
        wrmsr = self.decode("0f30")
        self.assertEqual(wrmsr.x86_operation(v.X86OperationFamily.SYSTEM), "wrmsr")
        self.assertIsNone(wrmsr.x86_operation(v.X86OperationFamily.MPX))
        self.assertEqual(self.decode("0f0110").x86_operation(v.X86OperationFamily.DESCRIPTOR), "lgdt")
        self.assertEqual(self.decode("0fae20").x86_operation(v.X86OperationFamily.STATE), "xsave")
        x32 = v.Profile.named(v.Target.X86, "x86-32")
        far = self.decode("9a78563412cdab", x32).x86_traits()
        self.assertEqual((far.far_pointer, far.far_offset_bits), ((0xABCD, 0x12345678), 32))
        les = self.decode("c41e", x32).x86_traits()
        self.assertEqual(v.x86_register_info(les.loaded_segment).register_class,
                         v.X86RegisterClass.SEGMENT)
        je = self.decode("7400")
        t = je.x86_traits()
        self.assertEqual((t.condition, t.inverse_condition, t.condition_reads), (4, 5, 0x40))
        self.assertEqual(je.x86_relative_target_bits(1), 64)
        with self.assertRaises(v.VarchaError):
            je.x86_relative_target_bits(3)
        self.assertIsNone(self.decode("90").x86_traits().condition)
        ah = v.x86_register_info(v.x86_high8(0).value)
        self.assertEqual((ah.bits, ah.register_class, ah.index, ah.high_byte),
                         (8, v.X86RegisterClass.GPR8, 0, True))
        self.assertEqual(v.x86_register_info(v.x86_zmm(31).value).bits, 512)
        with self.assertRaises(v.VarchaError):
            v.x86_register_info(0)

    def test_encode_fields_and_listing_spans(self):
        load = self.decode("488b0510000000")
        wire, fields = load.x86_encode_fields(0x1000)
        self.assertEqual(wire.hex(), "488b0510f0ffff")
        self.assertEqual((fields.ip, fields.modrm, fields.displacement), (0x1000, 2, (3, 4)))
        options = v.X86FormatOptions(v.Syntax.INTEL, uppercase_mnemonics=True)
        shown = load.render(symbols={0x17: "data"}, x86=options)
        self.assertTrue(shown.text.startswith("MOV ") and "data" in shown.text)
        self.assertEqual(shown.tokens[0].role, v.TokenRole.MNEMONIC)
        self.assertEqual(load.render(x86=options).text, load.format_with(options))
        with self.assertRaises(v.VarchaError) as caught:
            v.decode(v.Profile.default(v.Target.ARM), b"\x1f\x20\x03\xd5").render(x86=options)
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)


class ArrangedSelectionTests(unittest.TestCase):
    def setUp(self):
        self.sve = v.Profile.named(v.Target.ARM, "a64-sve")

    def word(self, i):
        return struct.unpack("<I", i.encode())[0]

    def test_widths_qualifiers_and_round_trip(self):
        z, p = v.arm_z, v.arm_p
        A = v.ArmArrangement
        for bits, word in ((8, 0x04220020), (16, 0x04620020), (32, 0x04A20020), (64, 0x04E20020)):
            i = v.arm_select_arranged("add", z(0), z(1), z(2), arrangement=A.uniform(bits),
                                      profile=self.sve)
            self.assertEqual(self.word(i), word)
            found = i.arm_arrangement()
            self.assertEqual((found.element_bits, found.shift), ((bits, bits, bits, 0, 0), 0))
            again = v.arm_select_arranged("ADD", *i.operands, arrangement=found, profile=self.sve)
            self.assertEqual(again.code, i.code)
        dot = v.arm_select_arranged("sdot", z(0), z(1), z(2), arrangement=A.elements(32, 8, 8),
                                    profile=self.sve)
        self.assertEqual(self.word(dot), 0x44820020)
        args = (z(0), p(1), v.Operand.signed(5))
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_select_arranged("cpy", *args, arrangement=A.elements(32), profile=self.sve)
        self.assertEqual(caught.exception.status, v.Status.CONTEXT)
        shifted = A.elements(32).with_predicate(v.ArmSvePolicy.MERGE).with_shift(8)
        mov = v.arm_select_arranged("cpy", *args, arrangement=shifted, profile=self.sve)
        self.assertEqual(self.word(mov), 0x059160A0)
        found = mov.arm_arrangement()
        self.assertEqual((found.predicate, found.shift), (v.ArmSvePolicy.MERGE, 8))
        self.assertIsNone(v.decode(self.sve, b"\x1f\x20\x03\xd5").arm_arrangement())
        with self.assertRaises(v.VarchaError) as caught:
            v.arm_select_arranged("frobnicate", z(0), z(1), z(2), arrangement=A.uniform(8),
                                  profile=self.sve)
        self.assertEqual(caught.exception.status, v.Status.UNSUPPORTED)

    def test_scalable_form_listing(self):
        every = v.arm_scalable_forms()
        self.assertGreater(len(every), 3000)
        self.assertEqual(len(set(every)), len(every))
        adds = v.arm_scalable_forms("ADD")
        self.assertGreater(len(adds), 4)
        self.assertEqual(list(adds), sorted(adds))
        for code in adds:
            self.assertEqual(v.decode(self.sve, struct.pack("<I", code)).mnemonic, "add")
        self.assertEqual(v.arm_scalable_forms("no-such-name"), ())

    def test_assembler_arranged_and_literal(self):
        code = v.ArmAssembler(self.sve)
        datum = code.label("datum")
        code.arranged("add", v.arm_z(0), v.arm_z(1), v.arm_z(2), arrangement=v.ArmArrangement.uniform(32))
        code.literal("ldr", v.arm_x(1), datum)
        code.literal("ldrsw", v.arm_x(2), datum)
        code.literal("prfm", 0, datum)
        code.instruction("ret")
        code.bind(datum)
        code.data(bytes(8))
        image = code.assemble(0x1000)
        words = struct.unpack("<5I", image.data[:20])
        # The datum is at 0x1014: LDR X1 at 0x1004, LDRSW X2 at 0x1008, PRFM at 0x100C.
        self.assertEqual(words[1:4], (0x58000081, 0x98000062, 0xD8000040))
        self.assertEqual([f.target for f in image.fixups], [0x1014] * 3)
        with self.assertRaises(v.VarchaError):
            code.literal("add", v.arm_x(1), datum)

    def test_literal_expansion(self):
        # Beyond 1 MiB a direct policy loads X1 through ADRP X1 and LDR X1,
        # [X1, #16]. A SIMD&FP load needs a veneer policy's scratch register.
        code = v.ArmAssembler()
        far = code.label("far")
        code.literal("ldr", v.arm_x(1), far)
        image = code.assemble(0x1000, branches=v.BranchPolicy.DIRECT, symbols={far: 0x40001010})
        self.assertEqual(image.data, bytes.fromhex("01002090210840f9"))
        self.assertEqual([p.expansion for p in image.parts], [v.Expansion.A64_LITERAL_PAGE] * 2)
        self.assertEqual([(f.base, f.target) for f in image.fixups],
                         [(0x1000, 0x40001010), (0x40001000, 0x40001010)])
        fp = v.ArmAssembler()
        far = fp.label("far")
        fp.literal("ldr", v.arm_fp_register(v.ArmFpView.D, 2), far)
        with self.assertRaises(v.VarchaError) as caught:
            fp.assemble(0x1000, branches=v.BranchPolicy.DIRECT, symbols={far: 0x40001010})
        self.assertEqual(caught.exception.status, v.Status.RANGE)
        image = fp.assemble(0x1000, branches=v.BranchPolicy.A64_VENEER_IP1, symbols={far: 0x40001010})
        self.assertEqual(image.data, bytes.fromhex("11002090220a40fd"))
        self.assertEqual(image.parts[0].expansion, v.Expansion.A64_LITERAL_IP1)

    def test_sme_helpers(self):
        self.assertEqual(v.arm_sme_tile_index(v.arm_sme_tile(5).value), 5)
        with self.assertRaises(v.VarchaError):
            v.arm_sme_tile_index(32)
        fmopa = v.decode(v.Profile.default(v.Target.ARM), bytes((0, 0, 0x80, 0x80)))
        self.assertTrue(fmopa.arm_sme_accepts_length(256))
        self.assertFalse(fmopa.arm_sme_accepts_length(384))
        self.assertIsNone(v.decode(self.sve, b"\x1f\x20\x03\xd5").arm_sme_accepts_length(256))


class PackedUsageTests(unittest.TestCase):
    def test_packed_usage_equals_the_expansion(self):
        x = v.Profile.default(v.Target.X86)
        code = bytes.fromhex("50480 1d8ff248e0f28c1c3".replace(" ", ""))
        records = v.Decoder(x, code).decode_x86()
        self.assertEqual(len(records), 5)
        offset = 0
        for row in records:
            full = row.expand(x, code[offset:offset + row.len])
            self.assertEqual(row.usage(x), full.x86_usage())
            offset += row.len
        with self.assertRaises(v.VarchaError) as caught:
            records[0].usage(v.Profile.named(v.Target.X86, "x86-32"))
        self.assertEqual(caught.exception.status, v.Status.PROFILE)


class GenerationTests(unittest.TestCase):
    def test_generations_and_models(self):
        names = [g.name for g in v.x86_generations()]
        self.assertEqual(names, ["8086", "80186", "80286", "80386", "80486", "cpuid", "feature"])
        bits = v.profile_extensions_2(v.Target.X86)
        info = v.x86_generations()[v.X86Generation.I80386]
        self.assertEqual(info.excluded_by, bits["no-80386"])
        self.assertEqual(info.profile_bits, bits["no-80486"] | bits["no-cpuid"] | bits["no-cpuid-features"])
        models = v.x86_generation_models(16)
        self.assertEqual(len(models), 8)
        self.assertEqual(set(v.x86_generation_models(32)), {"intel-80386", "intel-80486", "intel-80486-cpuid"})
        m186 = models["intel-80186"]
        self.assertEqual(v.x86_profile_generation(m186.profile), v.X86Generation.I80186)
        push = v.decode(m186.profile, bytes.fromhex("6a05"))
        self.assertTrue(push.available)
        self.assertEqual(push.x86_generation(), v.X86Generation.I80186)
        self.assertEqual(v.x86_form_generation(m186.profile, push.code), v.X86Generation.I80186)
        x = v.Profile.default(v.Target.X86)
        self.assertEqual(v.x86_profile_generation(x), v.X86Generation.FEATURE)
        self.assertEqual(v.x86_form_generation(x, push.code), v.X86Generation.FEATURE)
        lgdt = v.decode(models["intel-80186"].profile, bytes.fromhex("0f0110"))
        self.assertFalse(lgdt.available)
        self.assertEqual(lgdt.x86_generation(), v.X86Generation.I80286)
        self.assertIsNone(v.decode(v.Profile.default(v.Target.ARM), b"\x1f\x20\x03\xd5").x86_generation())


class RelocateTests(unittest.TestCase):
    def test_matches_decode_and_assemble(self):
        x = v.Profile.default(v.Target.X86)
        code = bytes.fromhex("90eb0048c7c001000000c3")
        moved = v.relocate([v.CodeBlock(x, code, 0x1000, 0x2000)])
        laid = v.assemble([v.Block(0x2000, tuple(v.Decoder(x, code, 0x1000)))])
        self.assertEqual(moved, laid)
        self.assertEqual(moved.mappings[1].source_ip, 0x1001)
        self.assertEqual(moved.map_stream_offset(0, x, code, 0x1000, 0x2000, 3), 3)

    def test_streams_number_statements_together(self):
        a = v.Profile.default(v.Target.ARM)
        words = struct.pack("<3I", 0x14000002, 0xD503201F, 0xD65F03C0)
        moved = v.relocate([v.CodeBlock(a, words, 0x1000, 0x8000), v.CodeBlock(a, words, 0x2000, 0x9000)])
        self.assertEqual(moved.data, words * 2)
        self.assertEqual([m.block for m in moved.mappings], [0, 0, 0, 1, 1, 1])
        x = v.Profile.default(v.Target.X86)
        with self.assertRaises(v.VarchaError) as caught:
            v.relocate([v.CodeBlock(x, b"\x90", 0, 0), v.CodeBlock(x, b"\x90\xff", 0, 0x10)])
        self.assertEqual((caught.exception.status, caught.exception.statement),
                         (v.Status.TRUNCATED, 2))
        self.assertEqual(v.relocate([]).data, b"")

    def test_page_pairs_follow_moved_sources(self):
        a = v.Profile.default(v.Target.ARM)
        # ADRP X0, page; ADD X0, X0, #0x10 at 0x1000, moved by 64 MiB.
        words = struct.pack("<2I", 0x90000000, 0x91004000)
        pair = v.PagePair(0, 0x5010)
        moved = v.relocate([v.CodeBlock(a, words, 0x1000, 0x4001000)], pairs=[pair])
        self.assertEqual(len(moved.fixups), 2)
        self.assertEqual({f.target for f in moved.fixups}, {0x5010})


if __name__ == "__main__":
    unittest.main()
