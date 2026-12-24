//! Tests for `opt`, `check_profile`, `exact`, `CompactDecoder`,
//! `CompactInstruction`, `Inst`, `effects_inst`, `format_inst`, and
//! `encode_inst`.
#[path = "../../../tools/test_support.rs"]
mod test_support;

use varcha_core::{Error, Flow, Operand, Profile, State, Summary, Target};
use varcha_wasm::*;

const LOCK: &str = include_str!("../FORMS.psv");

fn full() -> Profile {
    DEFAULT.with_options(opt::MASK)
}

fn parse_forms() -> Vec<(u32, u32, Vec<u8>, &'static str)> {
    let mut lines = LOCK.lines();
    assert_eq!(lines.next(), Some("profile|form|bytes|mnemonic"));
    lines
        .map(|line| {
            let cols: Vec<&str> = line.split('|').collect();
            assert_eq!(cols.len(), 4);
            (
                cols[0].parse().unwrap(),
                u32::from_str_radix(cols[1], 16).unwrap(),
                test_support::decode_hex(cols[2]),
                cols[3],
            )
        })
        .collect()
}

fn is_variable(code: u32) -> bool {
    matches!(code, 0x0e | 0x1f)
}

fn assert_matches_decode(profile: Profile, bytes: &[u8], ip: u64, state: State, pos: usize) {
    let dec = CompactDecoder::new(profile).unwrap();
    assert_eq!(dec.profile(), profile);

    for split in 0..=bytes.len() {
        for final_input in [false, true] {
            let slice = &bytes[..split];
            let expected = decode(profile, slice, ip, state, final_input);
            let got_read = dec.read(slice, ip, state, final_input);
            let got_scan = dec.scan(slice, ip, state, pos, final_input);
            match expected {
                Err(err) => {
                    assert_eq!(
                        got_read.err(),
                        Some(err),
                        "{profile:?} {bytes:02x?} split={split} final={final_input}"
                    );
                    assert_eq!(
                        got_scan.err(),
                        Some(err),
                        "{profile:?} {bytes:02x?} split={split} final={final_input}"
                    );
                    if split < bytes.len() {
                        assert_eq!(dec.decode_inst(slice, ip, final_input).err(), Some(err));
                    }
                }
                Ok((full_inst, next_state)) => {
                    let (compact, read_state) = got_read.unwrap();
                    let (summary, scan_state) = got_scan.unwrap();
                    assert_eq!(read_state, next_state);
                    assert_eq!(scan_state, next_state);
                    assert_eq!(summary, Summary::from_instruction(&full_inst, pos));
                    assert_eq!(compact.summary(pos), summary);
                    assert_eq!(compact.profile(), profile);
                    assert_eq!(compact.bytes(), full_inst.bytes);
                    assert_eq!(compact.ip(), full_inst.ip);
                    assert_eq!(compact.len(), full_inst.bytes.len());
                    assert!(!compact.is_empty());
                    assert_eq!(compact.advance(), full_inst.advance);
                    assert_eq!(compact.code(), full_inst.code);
                    assert_eq!(compact.opcode_offset(), 0);
                    assert_eq!(compact.flow(), full_inst.flow);
                    assert_eq!(compact.is_available(), full_inst.available);
                    assert_eq!(compact.modifiers(), 0);
                    assert_eq!(compact.mnemonic(), full_inst.mnemonic);
                    assert_eq!(compact.operand_count(), full_inst.operands().len());
                    for (n, op) in full_inst.operands.iter().enumerate() {
                        assert_eq!(compact.operand(n), *op);
                    }
                    assert_eq!(compact.operands(), full_inst.operands);
                    assert_eq!(compact.expand(), full_inst);

                    #[cfg(feature = "info")]
                    assert_eq!(compact.effects(), full_inst.effects);

                    #[cfg(feature = "format")]
                    {
                        let mut expected_text = String::new();
                        let mut compact_text = String::new();
                        format(&full_inst, varcha_core::Syntax::Default, &mut expected_text)
                            .unwrap();
                        compact
                            .format(varcha_core::Syntax::Default, &mut compact_text)
                            .unwrap();
                        assert_eq!(compact_text, expected_text);
                    }

                    let multi_select = full_inst.code == 0x1c
                        && matches!(full_inst.operands[0], Operand::Bytes(b) if b.len() != 1);
                    if is_variable(full_inst.code) || multi_select {
                        // Exact check for single-type select is covered separately; variable forms reject.
                        if is_variable(full_inst.code) {
                            assert_eq!(compact.try_inst(), Err(Error::Unsupported));
                            assert_eq!(
                                dec.decode_inst(slice, ip, final_input),
                                Err(Error::Unsupported)
                            );
                            assert_eq!(Inst::from_instruction(&full_inst), Err(Error::Unsupported));
                        }
                        continue;
                    }

                    let inst = compact.try_inst().unwrap();
                    assert_eq!(dec.decode_inst(slice, ip, final_input).unwrap(), inst);
                    assert_eq!(Inst::from_instruction(&full_inst).unwrap(), inst);
                    assert_eq!(inst.profile(), profile);
                    assert_eq!(inst.ip(), full_inst.ip);
                    assert_eq!(inst.len(), full_inst.bytes.len());
                    assert!(!inst.is_empty());
                    assert_eq!(inst.advance(), full_inst.advance);
                    assert_eq!(inst.next_ip(), full_inst.ip.wrapping_add(full_inst.advance));
                    assert_eq!(inst.code(), full_inst.code);
                    assert_eq!(inst.opcode_offset(), 0);
                    assert_eq!(inst.flow(), full_inst.flow);
                    assert_eq!(inst.is_available(), full_inst.available);
                    assert_eq!(inst.modifiers(), 0);
                    assert_eq!(inst.mnemonic(), full_inst.mnemonic);
                    assert_eq!(inst.operand_count(), full_inst.operands().len());
                    for (n, op) in full_inst.operands.iter().enumerate() {
                        assert_eq!(inst.operand(n), *op);
                    }
                    assert_eq!(inst.operands(), full_inst.operands);
                    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                    assert_eq!(inst.to_instruction(profile, full_inst.bytes), full_inst);

                    let expanded = inst.expand();
                    assert_eq!(expanded.profile, full_inst.profile);
                    assert_eq!(expanded.ip, full_inst.ip);
                    assert_eq!(expanded.bytes, &[]);
                    assert_eq!(expanded.advance, full_inst.advance);
                    assert_eq!(expanded.code, full_inst.code);
                    assert_eq!(expanded.mnemonic, full_inst.mnemonic);
                    assert_eq!(expanded.operands, full_inst.operands);
                    assert_eq!(expanded.flow, full_inst.flow);
                    assert_eq!(expanded.available, full_inst.available);
                    #[cfg(feature = "info")]
                    {
                        assert_eq!(expanded.effects, full_inst.effects);
                        assert_eq!(effects_inst(&inst), full_inst.effects);
                    }

                    #[cfg(feature = "format")]
                    {
                        let mut expected_text = String::new();
                        let mut actual_text = String::new();
                        format(&full_inst, varcha_core::Syntax::Default, &mut expected_text)
                            .unwrap();
                        format_inst(&inst, &mut actual_text).unwrap();
                        assert_eq!(
                            actual_text, expected_text,
                            "format mismatch for {full_inst:?}"
                        );
                    }

                    #[cfg(feature = "encode")]
                    {
                        let mut expected_buf = vec![0u8; full_inst.bytes.len() + 8];
                        let mut actual_buf = vec![0u8; full_inst.bytes.len() + 8];
                        let exp_res = encode(&full_inst, ip, &mut expected_buf);
                        let act_res = encode_inst(&inst, ip, &mut actual_buf);
                        match exp_res {
                            Err(e) => assert_eq!(act_res, Err(e)),
                            Ok(n) => {
                                assert_eq!(act_res, Ok(n));
                                assert_eq!(&actual_buf[..n], &expected_buf[..n]);
                                let mut short = vec![0u8; n - 1];
                                assert_eq!(
                                    encode_inst(&inst, ip, &mut short),
                                    Err(Error::Capacity(n))
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn record_sizes_are_32_bytes() {
    assert_eq!(core::mem::size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(core::mem::size_of::<Inst>(), 32);
}

#[test]
fn opt_and_check_profile() {
    assert_eq!(opt::DEFAULT, 0);
    assert_eq!(opt::MASK, 511);
    assert_eq!(opt::MEMORY64, MEMORY64);
    assert_eq!(opt::MULTI_MEMORY, MULTI_MEMORY);
    assert_eq!(opt::RELAXED_SIMD, RELAXED_SIMD);
    assert_eq!(opt::THREADS, THREADS);
    assert_eq!(opt::TAIL_CALL, TAIL_CALL);
    assert_eq!(opt::EXCEPTIONS, EXCEPTIONS);
    assert_eq!(opt::FUNCTION_REFERENCES, FUNCTION_REFERENCES);
    assert_eq!(opt::EXTENDED_CONST, EXTENDED_CONST);
    assert_eq!(opt::GC, GC);

    assert_eq!(check_profile(MVP), Ok(()));
    assert_eq!(check_profile(DEFAULT), Ok(()));
    assert_eq!(check_profile(full()), Ok(()));
    assert_eq!(
        check_profile(Profile::new(Target::Cil, 335)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::X86, 64)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::Wasm, 3)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MVP.with_options(MEMORY64)),
        Err(Error::Profile)
    );
    assert_eq!(check_profile(DEFAULT.with_options(GC)), Err(Error::Profile));
    assert_eq!(
        check_profile(DEFAULT.with_options(1 << 9)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(DEFAULT.with_extensions(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(DEFAULT.with_extensions_1(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(DEFAULT.with_extensions_2(1)),
        Err(Error::Profile)
    );

    assert_eq!(
        CompactDecoder::new(Profile::new(Target::X86, 64)).err(),
        Some(Error::Unsupported)
    );
    assert_eq!(
        CompactDecoder::new(DEFAULT.with_options(GC)).err(),
        Some(Error::Profile)
    );
}

#[test]
fn all_566_locked_forms_match_decode() {
    let forms = parse_forms();
    assert_eq!(forms.len(), 566);
    let state = State { a: 3, b: 9 };
    for (idx, (mode, code, bytes, mnemonic)) in forms.iter().enumerate() {
        let profile = if *mode == 1 { MVP } else { full() };
        assert_matches_decode(profile, bytes, 0x1000 + idx as u64, state, idx);
        let (compact, _) = CompactDecoder::new(profile)
            .unwrap()
            .read(bytes, 0x1000, state, true)
            .unwrap();
        assert_eq!(compact.code(), *code);
        assert_eq!(compact.mnemonic(), *mnemonic);

        // Post-MVP forms must also round-trip as unavailable records under MVP.
        if *mode == 2 {
            assert_matches_decode(MVP, bytes, 0x2000, state, idx);
            let (unavail, _) = CompactDecoder::new(MVP)
                .unwrap()
                .read(bytes, 0x2000, state, true)
                .unwrap();
            assert!(!unavail.is_available());
            if !is_variable(*code) {
                let inst = unavail.try_inst().unwrap();
                assert!(!inst.is_available());
                assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
                #[cfg(feature = "encode")]
                assert_eq!(encode_inst(&inst, 0, &mut [0; 32]), Err(Error::Profile));
            }
        }
    }
}

#[test]
fn inline_simd_and_fixed_edge_payloads() {
    let p = full();
    let dec = CompactDecoder::new(p).unwrap();

    // v128.const with 16 distinct bytes (no source buffer needed after packing).
    let mut v128_wire = vec![0xfd, 0x0c];
    v128_wire.extend(0x10u8..0x20);
    let v128_inst = dec.decode_inst(&v128_wire, 0x100, true).unwrap();
    assert_eq!(v128_inst.code(), 0xfd0c);
    assert_eq!(v128_inst.len(), 18);
    assert_eq!(v128_inst.advance(), 18);
    assert_eq!(v128_inst.next_ip(), 0x112);
    assert_eq!(v128_inst.operand_count(), 1);
    assert_eq!(
        v128_inst.operand(0),
        Operand::Bytes(&[
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
            0x1e, 0x1f
        ])
    );
    assert_eq!(Inst::from_bits(v128_inst.to_bits()), Some(v128_inst));
    // Fallback to_instruction with empty source omits Bytes; expand() keeps it.
    assert_eq!(v128_inst.to_instruction(p, &[]).operands[0], Operand::None);
    assert_eq!(v128_inst.expand().operands[0], v128_inst.operand(0));
    #[cfg(feature = "encode")]
    {
        let mut out = [0u8; 32];
        assert_eq!(encode_inst(&v128_inst, 0, &mut out), Ok(18));
        assert_eq!(&out[..18], v128_wire.as_slice());
    }

    // i8x16.shuffle with selectors spanning 0..32.
    let mut shuf_wire = vec![0xfd, 0x0d];
    let lanes: Vec<u8> = (0..16).map(|i| i * 2 + 1).collect();
    shuf_wire.extend(&lanes);
    let shuf_inst = dec.decode_inst(&shuf_wire, 0x200, true).unwrap();
    assert_eq!(shuf_inst.operand(0), Operand::Bytes(&lanes));
    assert_eq!(Inst::from_bits(shuf_inst.to_bits()), Some(shuf_inst));
    #[cfg(feature = "format")]
    {
        let mut text = String::new();
        format_inst(&shuf_inst, &mut text).unwrap();
        assert_eq!(
            text,
            "i8x16.shuffle 1 3 5 7 9 11 13 15 17 19 21 23 25 27 29 31"
        );
    }

    // Max-length SIMD lane load (27 bytes with padded LEB fields, memory64, multi-memory).
    let mut max_wire = vec![0xfd, 0xd7, 0x80, 0x80, 0x80, 0x00]; // sub 0x57 padded to 5 bytes
    max_wire.extend([0xc3, 0x80, 0x80, 0x80, 0x00]); // align=3, mem flag padded to 5 bytes
    max_wire.extend([0x81, 0x80, 0x80, 0x80, 0x00]); // memory=1 padded to 5 bytes
    max_wire.extend([0xff; 9]); // offset u64::MAX
    max_wire.push(0x01);
    max_wire.push(1); // lane 1
    assert_eq!(max_wire.len(), 27);
    let lane_inst = dec.decode_inst(&max_wire, 0x300, true).unwrap();
    assert_eq!(lane_inst.len(), 27);
    assert_eq!(lane_inst.advance(), 27);
    assert_eq!(lane_inst.next_ip(), 0x31b);
    assert_eq!(lane_inst.operand_count(), 4);
    assert_eq!(lane_inst.operand(0), Operand::Imm(3));
    assert_eq!(lane_inst.operand(1), Operand::Index(1));
    assert_eq!(lane_inst.operand(2), Operand::Imm(u64::MAX));
    assert_eq!(lane_inst.operand(3), Operand::Imm(1));
    assert_eq!(Inst::from_bits(lane_inst.to_bits()), Some(lane_inst));
    assert_matches_decode(p, &max_wire, 0x300, State::default(), 0);

    // Rich non-byte and inline-type forms.
    let rich_cases: &[&[u8]] = &[
        &[0x02, 0x64, 0xc0, 0x00],             // block (ref 64)
        &[0x03, 0x63, 0x80, 0x00],             // loop (ref null 0) padded s33
        &[0x04, 0x64, 0x69],                   // if (ref exn)
        &[0x1c, 0x01, 0x7f],                   // select (result i32)
        &[0x1c, 0x01, 0x64, 0xc0, 0x00],       // select (result (ref 64))
        &[0x1c, 0x01, 0x63, 0x80, 0x00],       // select (result (ref null 0)) padded s33
        &[0x41, 0xff, 0xff, 0xff, 0xff, 0x07], // i32.const i32::MAX
        &[
            0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f,
        ], // i64.const i64::MIN
        &[0x43, 0x00, 0x00, 0x80, 0xbf],       // f32.const -1.0
        &[0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0xbf], // f64.const -1.0
        &[0xd0, 0xc0, 0x00],                   // ref.null 64
        &[0xd0, 0x69],                         // ref.null exn
        &[0x28, 0x03, 0x00], // i32.load oversized scalar alignment (structurally valid)
        &[0xfb, 0x08, 0x07, 0xff, 0xff, 0xff, 0xff, 0x0f], // array.new_fixed 7 u32::MAX
        &[0xfb, 0x18, 0x01, 0x05, 0x6e, 0xc0, 0x00], // br_on_cast 5 (ref null any) (ref 64)
        &[0xfb, 0x19, 0x02, 0x03, 0xc1, 0x00, 0x6a], // br_on_cast_fail 3 (ref 65) (ref null array)
        &[0xfe, 0x03, 0x00], // atomic.fence
        &[0xfe, 0x1e, 0x42, 0x02, 0x04], // i32.atomic.rmw.add mem 2 offset 4
        &[0x08, 0x09],       // throw 9
        &[0x0a],             // throw_ref
    ];
    for wire in rich_cases {
        assert_matches_decode(p, wire, 0x400, State::default(), 2);
    }

    // Detached/constructed record computes canonical advance().
    #[cfg(feature = "asm")]
    {
        let built = select(p, "i32.const", &[Operand::Signed(-129)], None).unwrap();
        let inst = Inst::from_instruction(&built).unwrap();
        assert!(inst.is_empty());
        assert_eq!(inst.len(), 0);
        assert_eq!(inst.advance(), 3);
        assert_eq!(inst.next_ip(), 3);
        assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
        assert_eq!(exact(&built).unwrap().bytes, &[]);
        assert_eq!(exact(&built).unwrap().advance, 3);
    }
}

#[test]
fn variable_length_forms_return_unsupported() {
    let p = full();
    let dec = CompactDecoder::new(p).unwrap();
    let cases: &[&[u8]] = &[
        &[0x0e, 0x00, 0x00],                   // br_table (0 arms)
        &[0x0e, 0x02, 0x00, 0x01, 0x02],       // br_table (2 arms)
        &[0x1f, 0x40, 0x00],                   // try_table (0 catches)
        &[0x1f, 0x40, 0x01, 0x00, 0x01, 0x02], // try_table (1 catch)
        &[0x1c, 0x00],                         // typed select with 0 types
        &[0x1c, 0x02, 0x7f, 0x7e],             // typed select with 2 types
    ];
    for wire in cases {
        let (full_inst, _) = decode(p, wire, 0x50, State::default(), true).unwrap();
        let (compact, _) = dec.read(wire, 0x50, State::default(), true).unwrap();
        assert_eq!(compact.expand(), full_inst);
        assert_eq!(compact.try_inst(), Err(Error::Unsupported));
        assert_eq!(dec.decode_inst(wire, 0x50, true), Err(Error::Unsupported));
        assert_eq!(Inst::from_instruction(&full_inst), Err(Error::Unsupported));
    }
}

#[test]
fn from_bits_rejects_forged_words() {
    let p = full();
    let dec = CompactDecoder::new(p).unwrap();
    let nop = dec.decode_inst(&[0x01], 0x10, true).unwrap();
    let base = nop.to_bits();
    assert_eq!(Inst::from_bits(base), Some(nop));

    // Nonzero reserved meta bits (14..=15 of meta => bits 46..=47 of word 3).
    for bit in [46u32, 47] {
        let mut w = base;
        w[3] |= 1u64 << bit;
        assert_eq!(Inst::from_bits(w), None);
    }
    // Wrong flow bit (nop is Next=0; flip to Trap=6).
    let mut bad_flow = base;
    bad_flow[3] |= 6u64 << (32 + 11);
    assert_eq!(Inst::from_bits(bad_flow), None);
    // Wrong availability bit.
    let mut bad_avail = base;
    bad_avail[3] ^= 1u64 << (32 + 10);
    assert_eq!(Inst::from_bits(bad_avail), None);
    // Invalid profile (MVP with option bit set, or GC without FUNCTION_REFERENCES).
    let mut mvp_opt = base;
    mvp_opt[3] = (mvp_opt[3] & !(0x03ffu64 << 32)) | (2u64 << 32);
    assert_eq!(Inst::from_bits(mvp_opt), None);
    let mut gc_only = base;
    gc_only[3] = (gc_only[3] & !(0x03ffu64 << 32)) | ((1 | (GC << 1)) << 32);
    assert_eq!(Inst::from_bits(gc_only), None);
    // Nonzero payload byte on KIND_NONE.
    let mut dirty = base;
    dirty[1] = 1;
    assert_eq!(Inst::from_bits(dirty), None);
    // Invalid length > 27.
    let mut bad_len = base;
    bad_len[3] = (bad_len[3] & !(0xffu64 << 48)) | (28u64 << 48);
    assert_eq!(Inst::from_bits(bad_len), None);
    // Variable opcodes rejected.
    let mut br_table = base;
    br_table[3] = (br_table[3] & !0xffff_ffff) | 0x0e;
    assert_eq!(Inst::from_bits(br_table), None);
    // Invalid shuffle lane >= 32.
    let mut shuf_wire = vec![0xfd, 0x0d];
    shuf_wire.extend(0u8..16);
    let shuf = dec.decode_inst(&shuf_wire, 0, true).unwrap();
    let mut bad_shuf = shuf.to_bits();
    bad_shuf[1] |= 32;
    assert_eq!(Inst::from_bits(bad_shuf), None);
    // Trailing nonzero byte on GC branch (bytes 12..16).
    let branch = dec
        .decode_inst(&[0xfb, 0x18, 0x01, 0x00, 0x6e, 0x6a], 0, true)
        .unwrap();
    let mut bad_branch = branch.to_bits();
    bad_branch[2] |= 1u64 << 63;
    assert_eq!(Inst::from_bits(bad_branch), None);
    // Invalid KIND discriminant (15).
    let mut bad_kind = base;
    bad_kind[3] = (bad_kind[3] & !(0x0fu64 << 56)) | (15u64 << 56);
    assert_eq!(Inst::from_bits(bad_kind), None);
    // Invalid non-zero modifiers rejected by from_instruction.
    let mut modified = decode(p, &[0x01], 0, State::default(), true).unwrap().0;
    modified.modifiers = 1;
    assert_eq!(Inst::from_instruction(&modified), Err(Error::Invalid));
    // Forged available=false on nop rejected by from_instruction.
    let mut unavail_nop = decode(p, &[0x01], 0, State::default(), true).unwrap().0;
    unavail_nop.available = false;
    assert_eq!(Inst::from_instruction(&unavail_nop), Err(Error::Profile));
    // Check Flow::Trap stays accurate.
    let unreach = dec.decode_inst(&[0x00], 0, true).unwrap();
    assert_eq!(unreach.flow(), Flow::Trap);
    assert_eq!(Inst::from_bits(unreach.to_bits()), Some(unreach));
}

#[cfg(feature = "encode")]
#[test]
fn exact_validates_and_detaches() {
    let p = full();
    let src = [
        0xfd, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let decoded = decode(p, &src, 0x80, State::default(), true).unwrap().0;
    let ex = exact(&decoded).unwrap();
    assert_eq!(ex.bytes, &[]);
    assert_eq!(ex.ip, 0x80);
    assert_eq!(ex.advance, 18);
    assert_eq!(ex.operands, decoded.operands);
    assert_eq!(ex.code, 0xfd0c);
    assert!(ex.available);

    // Variable forms still work with exact().
    let table_src = [0x0e, 0x02, 0x00, 0x01, 0x00];
    let table = decode(p, &table_src, 0, State::default(), true).unwrap().0;
    let table_ex = exact(&table).unwrap();
    assert_eq!(table_ex.bytes, &[]);
    assert_eq!(table_ex.operands, table.operands);

    // Rejects unavailable record and wrong target.
    let mut unavail = decode(MVP, &[0xfd, 0xae, 0x01], 0, State::default(), true)
        .unwrap()
        .0;
    assert!(!unavail.available);
    assert_eq!(exact(&unavail), Err(Error::Profile));
    unavail.profile = Profile::new(Target::Cil, 335);
    unavail.available = true;
    assert_eq!(exact(&unavail), Err(Error::Unsupported));
}

#[test]
fn unavailable_mode2_immediate_packs_with_available_false() {
    let bytes = [0x13, 0x01, 0x01]; // return_call_indirect 1 1
    let (decoded, _) = decode(MVP, &bytes, 0x1000, State::default(), true).unwrap();
    assert!(!decoded.available);
    let inst = CompactDecoder::new(MVP)
        .unwrap()
        .decode_inst(&bytes, 0x1000, true)
        .unwrap();
    assert!(!inst.is_available());
    assert_eq!(Inst::from_instruction(&decoded).unwrap(), inst);
    assert!(!inst.expand().available);
    assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
}

#[test]
fn core_traits_preserve_v128_bytes() {
    use varcha_core::{CompactBackend, CompactRecordView, PackedRecord};

    fn check<B: CompactBackend>(
        profile: Profile,
        wrong: Profile,
        bytes: &[u8],
        ip: u64,
        expected_payload: &[u8],
    ) -> B::Record {
        let dec = B::new(profile).unwrap();
        assert_eq!(B::TARGET, Target::Wasm);
        let (view, _) = dec.read_view(bytes, ip, State::default(), true).unwrap();
        let (sum, _) = dec
            .scan_summary(bytes, ip, State::default(), 0, true)
            .unwrap();
        assert_eq!(view.profile(), profile);
        assert_eq!(view.advance(), sum.advance);
        assert_eq!(view.bytes(), bytes);
        assert_eq!(view.expand().code, view.code());
        let (rec, len, adv, _) = dec
            .decode_record(bytes, ip, State::default(), true)
            .unwrap();
        assert_eq!(rec, view.try_record().unwrap());
        assert_eq!((len, adv), (bytes.len(), bytes.len() as u64));
        assert_eq!(B::Record::TARGET, Target::Wasm);
        assert_eq!(rec.code(), sum.code);
        assert_eq!(rec.next_ip(), ip + adv);
        assert_eq!(rec.operands()[0], Operand::Bytes(expected_payload));
        assert_eq!(rec.operand(0), Operand::Bytes(expected_payload));
        assert_eq!(rec.operand(5), Operand::None);
        assert_eq!(rec.effects(wrong), Err(Error::Profile));
        #[cfg(feature = "format")]
        {
            let text = format!("{}", varcha_core::InstText::new(&rec, profile));
            assert!(text.starts_with("v128.const"));
            let mut buf = String::new();
            assert!(
                rec.format_record(wrong, &[], varcha_core::Syntax::Default, &mut buf)
                    .is_err()
            );
        }
        rec
    }

    #[cfg(feature = "encode")]
    fn check_encode<R: varcha_core::EncodeRecord>(
        rec: &R,
        profile: Profile,
        wrong: Profile,
        ip: u64,
        bytes: &[u8],
    ) {
        let mut out = [0u8; 32];
        assert_eq!(rec.encode_record(profile, ip, &mut out), Ok(bytes.len()));
        assert_eq!(&out[..bytes.len()], bytes);
        assert_eq!(rec.encode_record(wrong, ip, &mut out), Err(Error::Profile));
    }

    let payload = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut bytes = [0u8; 18];
    bytes[0] = 0xfd;
    bytes[1] = 0x0c;
    bytes[2..].copy_from_slice(&payload);
    let inst = check::<CompactDecoder>(full(), MVP, &bytes, 0x40, &payload);
    #[cfg(feature = "encode")]
    check_encode(&inst, full(), MVP, 0x40, &bytes);
    #[cfg(feature = "info")]
    {
        assert_eq!(inst.effects(), effects_inst(&inst));
        assert_eq!(PackedRecord::effects(&inst, full()), Ok(inst.effects()));
    }
    #[cfg(not(any(feature = "encode", feature = "info")))]
    let _ = inst;
}

#[cfg(feature = "format")]
#[test]
fn view_format_matches_format_for_edge_and_variable_forms() {
    let p = full();
    let dec = CompactDecoder::new(p).unwrap();
    let mut v128_const = vec![0xfd, 0x0c];
    v128_const.extend(0x00u8..0x10);
    let mut shuffle = vec![0xfd, 0x0d];
    shuffle.extend((0u8..16).map(|i| i * 2));
    let mut br_table_16 = vec![0x0e, 16];
    br_table_16.extend(0u8..17);

    let cases: &[&[u8]] = &[
        &v128_const,
        &shuffle,
        &[0x0e, 0x00, 0x00],
        &[0x0e, 0x02, 0x03, 0x04, 0x05],
        &br_table_16,
        &[0x1f, 0x40, 0x01, 0x00, 0x01, 0x02],
        &[0x1f, 0x40, 0x00],
        &[
            0x1f, 0x40, 0x04, 0x00, 0x01, 0x02, 0x01, 0x03, 0x04, 0x02, 0x05, 0x03, 0x06,
        ],
        &[0x08, 0x07],
        &[0x0a],
        &[0xfb, 0x00, 0x02],
        &[0xfb, 0x02, 0x03, 0x04],
        &[0xfb, 0x08, 0x01, 0x05],
        &[0xfb, 0x0f],
        &[0xfb, 0x14, 0x00],
        &[0xfb, 0x15, 0x6e],
        &[0xfb, 0x16, 0x02],
        &[0xfb, 0x17, 0x69],
        &[0xfb, 0x18, 0x03, 0x01, 0x00, 0x6e],
        &[0xfb, 0x19, 0x01, 0x02, 0x6d, 0x04],
        &[0xfb, 0x1d],
        &[0x1c, 0x00],
        &[0x1c, 0x02, 0x7f, 0x7e],
        &[0x02, 0x40],
        &[0x02, 0x7f],
        &[0x02, 0x69],
        &[0x03, 0x63, 0x80, 0x00],
        &[0x04, 0x64, 0x69],
        &[0x28, 0x02, 0x10],
        &[0x28, 0x42, 0x01, 0x10],
        &[0xfd, 0x15, 0x07],
        &[0xfd, 0x54, 0x00, 0x08, 0x03],
        &[0xfd, 0x5c, 0x02, 0x04],
        &[0xfd, 0x5d, 0x03, 0x08],
        &[0xfd, 0x5d, 0x43, 0x01, 0x08],
    ];
    for wire in cases {
        let (full_inst, _) = decode(p, wire, 0x100, State::default(), true).unwrap();
        let (view, _) = dec.read(wire, 0x100, State::default(), true).unwrap();
        let mut expected = String::new();
        let mut actual = String::new();
        format(&full_inst, varcha_core::Syntax::Default, &mut expected).unwrap();
        view.format(varcha_core::Syntax::Default, &mut actual)
            .unwrap();
        assert_eq!(actual, expected, "wire={wire:02x?}");
    }
    // Also check MVP block empty / valtype formatting.
    let mvp_dec = CompactDecoder::new(MVP).unwrap();
    for wire in [
        &[0x02u8, 0x40][..],
        &[0x02, 0x7f],
        &[0x03, 0x7e],
        &[0x04, 0x7c],
    ] {
        let (full_inst, _) = decode(MVP, wire, 0x100, State::default(), true).unwrap();
        let (view, _) = mvp_dec.read(wire, 0x100, State::default(), true).unwrap();
        let mut expected = String::new();
        let mut actual = String::new();
        format(&full_inst, varcha_core::Syntax::Default, &mut expected).unwrap();
        view.format(varcha_core::Syntax::Default, &mut actual)
            .unwrap();
        assert_eq!(actual, expected, "MVP wire={wire:02x?}");
    }
}
