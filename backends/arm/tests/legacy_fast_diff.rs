//! Exhaustive differential tests ensuring the legacy A32/T32/Thumb-16 fast paths
//! match `decode` and `format` identically across locked forms, full Thumb-16 space,
//! IT/VPT sequences, error precedence, and 100,000 deterministic PRNG words.
use varcha_arm::*;
use varcha_core::{Profile, State, Summary};

const LOCK: &str = include_str!("../FORMS32.psv");
const A_OPTS: u64 = CRYPTO | CRC32 | FP16 | BF16 | JSCVT | RDM | DOTPROD | I8MM | FCMA | FHM;
const R_OPTS: u64 = CRYPTO | CRC32;
const M_OPTS: u64 = M_PROFILE | MVE | DSP | M_FP64 | FP16;
const M_EXT1: u64 = ext_1::MVE_FLOAT | ext_1::MAIN | ext_1::SECURITY | ext_1::PACBTI;
const C_EXT1: u64 = M_EXT1 | ext_1::CDE0;

fn profile_for(mode: u32, tag: &str) -> Profile {
    match (mode, tag) {
        (32, "a") => A32.with_options(A_OPTS),
        (32, "r") => A32_R.with_options(R_OPTS),
        (16, "a") => THUMB.with_options(A_OPTS),
        (16, "r") => THUMB_R.with_options(R_OPTS),
        (16, "m") => THUMB.with_options(M_OPTS).with_extensions_1(M_EXT1),
        (16, "c") => THUMB.with_options(M_OPTS).with_extensions_1(C_EXT1),
        (16, "b") => THUMB
            .with_options(M_PROFILE)
            .with_extensions_1(ext_1::BASELINE | ext_1::SECURITY),
        _ => panic!("unknown profile {mode}/{tag}"),
    }
}

fn pack(p: Profile, word: u32) -> ([u8; 4], usize) {
    let big = p.options & BIG_ENDIAN != 0;
    if p.mode == 16 && word <= 0xffff {
        let b = if big {
            (word as u16).to_be_bytes()
        } else {
            (word as u16).to_le_bytes()
        };
        ([b[0], b[1], 0, 0], 2)
    } else if p.mode == 16 {
        let raw = if big { word } else { word.rotate_left(16) };
        let b = if big {
            raw.to_be_bytes()
        } else {
            raw.to_le_bytes()
        };
        (b, 4)
    } else {
        let b = if big {
            word.to_be_bytes()
        } else {
            word.to_le_bytes()
        };
        (b, 4)
    }
}

fn check_one(
    d: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    pos: usize,
    final_input: bool,
    check_format: bool,
) {
    let p = d.profile();
    let general = decode(p, bytes, ip, state, final_input);
    let scanned = d.scan(bytes, ip, state, pos, final_input);
    let read = d.read(bytes, ip, state, final_input);
    match general {
        Ok((full, next)) => {
            let expected_sum = Summary {
                position: pos,
                ip,
                len: full.bytes.len(),
                advance: full.advance,
                code: full.code,
                flow: full.flow,
                available: full.available,
            };
            assert_eq!(
                scanned,
                Ok((expected_sum, next)),
                "scan mismatch p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}"
            );
            let (v, rn) = read.unwrap_or_else(|e| {
                panic!("read err {e:?} p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}")
            });
            assert_eq!(rn, next);
            assert_eq!(v.code(), full.code);
            assert_eq!(v.modifiers(), full.modifiers);
            assert_eq!(v.flow(), full.flow);
            assert_eq!(v.is_available(), full.available);
            assert_eq!(v.len(), full.bytes.len());
            assert_eq!(v.bytes(), full.bytes);
            assert_eq!(v.state(), state);
            assert_eq!(v.summary(pos), expected_sum);
            if check_format {
                assert_eq!(v.mnemonic(), full.mnemonic);
                assert_eq!(v.operands(), full.operands);
                assert_eq!(v.expand(), full);
            }
            let inst = v.to_inst();
            assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
            if state == State::default() {
                let di = d.decode_inst(bytes, ip, final_input).unwrap_or_else(|e| {
                    panic!("decode_inst err {e:?} p={p:?} ip={ip:#x} bytes={bytes:02x?}")
                });
                assert_eq!(
                    di, inst,
                    "decode_inst != read().to_inst() p={p:?} bytes={bytes:02x?}"
                );
                if check_format {
                    assert_eq!(di.to_instruction(p, bytes), full);
                }
            }
            #[cfg(feature = "format")]
            if check_format {
                let mut a = String::new();
                let mut b = String::new();
                let ra = format_inst(&inst, p, &mut a);
                let rb = format(&full, varcha_core::Syntax::Default, &mut b);
                assert_eq!(
                    ra, rb,
                    "format result p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}"
                );
                assert_eq!(
                    a, b,
                    "format text p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}"
                );
            }
        }
        Err(e) => {
            assert_eq!(
                scanned,
                Err(e),
                "scan err mismatch p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}"
            );
            assert_eq!(
                read.err(),
                Some(e),
                "read err mismatch p={p:?} ip={ip:#x} state={state:?} bytes={bytes:02x?}"
            );
            if state == State::default() {
                assert_eq!(
                    d.decode_inst(bytes, ip, final_input),
                    Err(e),
                    "decode_inst err mismatch p={p:?} ip={ip:#x} bytes={bytes:02x?}"
                );
            }
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        (x >> 16) as u32
    }
}

#[test]
fn forms32_differential_le_and_be() {
    let mut count = 0usize;
    for line in LOCK.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('|').collect();
        let mode: u32 = f[0].parse().unwrap();
        let tag = f[1];
        let word = u32::from_str_radix(f[3], 16).unwrap();
        let base = profile_for(mode, tag);
        for big in [0, BIG_ENDIAN] {
            let p = base.with_options(base.options | big);
            let d = CompactDecoder::new(p).unwrap();
            let (bytes, len) = pack(p, word);
            for ip in [0u64, 0x0010_0000, 0xffff_fffc] {
                check_one(&d, &bytes[..len], ip, State::default(), 4, true, true);
            }
        }
        count += 1;
    }
    assert!(count >= 7800, "unexpected row count {count}");
}

#[test]
fn thumb16_exhaustive_and_it_states() {
    let profiles = [
        profile_for(16, "a"),
        profile_for(16, "r"),
        profile_for(16, "m"),
        profile_for(16, "b"),
        profile_for(16, "a").with_options(A_OPTS | BIG_ENDIAN),
        profile_for(16, "m").with_options(M_OPTS | BIG_ENDIAN),
    ];
    let states = [
        State::default(),
        State { a: 0x18, b: 0 }, // NE final
        State { a: 0x1c, b: 0 }, // NE non-final
        State { a: 0xe8, b: 0 }, // AL final
    ];
    for p in profiles {
        let d = CompactDecoder::new(p).unwrap();
        for w in 0u32..=0xffff {
            let (bytes, len) = pack(p, w);
            if w >= 0xe800 {
                // Wide Thumb prefix with only two bytes available must match error behavior.
                check_one(&d, &bytes[..len], 0x1000, State::default(), 0, true, false);
                check_one(&d, &bytes[..len], 0x1000, State::default(), 0, false, false);
                continue;
            }
            let fmt_all = p.extensions_1 == 0 && p.options & M_PROFILE == 0;
            // Default state at aligned word address (exercises BX PC = Ok and all forms).
            check_one(
                &d,
                &bytes[..len],
                0x1000,
                State::default(),
                0,
                true,
                fmt_all,
            );
            // Halfword-aligned IP for BX/BLX PC edge case and IT states on representative slices.
            if (w & 0xff00) == 0x4700 || (w & 0xf000) == 0xd000 || (w & 0xf800) == 0xe000 {
                check_one(
                    &d,
                    &bytes[..len],
                    0x1002,
                    State::default(),
                    2,
                    true,
                    fmt_all,
                );
            }
            for &st in &states[1..] {
                check_one(&d, &bytes[..len], 0x1000, st, 0, true, fmt_all);
            }
        }
    }
}

#[test]
fn vpt_sequences_and_error_precedence() {
    let mve_le = profile_for(16, "m");
    let mve_be = mve_le.with_options(mve_le.options | BIG_ENDIAN);
    for p in [mve_le, mve_be] {
        let d = CompactDecoder::new(p).unwrap();
        let vpst = 0xfe71_0f4d_u32; // VPST (1 slot, b=8)
        let vpst2 = 0xfe71_8f4d_u32; // VPST (2 slots, b=12 -> T -> E/T -> 0)
        let vadd = 0xef22_0844_u32; // MVE VADD inside VPT
        let nop16 = 0xbf00_u32;
        let (b_vpst, l1) = pack(p, vpst);
        let (b_vpst2, l1b) = pack(p, vpst2);
        let (b_vadd, l2) = pack(p, vadd);
        let (b_nop, l3) = pack(p, nop16);

        let st1 = decode(p, &b_vpst[..l1], 0x2000, State::default(), true)
            .unwrap()
            .1;
        check_one(&d, &b_vpst[..l1], 0x2000, State::default(), 0, true, true);
        assert_eq!(st1, State { a: 0, b: 8 });
        check_one(&d, &b_vadd[..l2], 0x2004, st1, 4, true, true);
        check_one(&d, &b_nop[..l3], 0x2004, st1, 4, true, true);

        let st2 = decode(p, &b_vpst2[..l1b], 0x2000, State::default(), true)
            .unwrap()
            .1;
        check_one(&d, &b_vpst2[..l1b], 0x2000, State::default(), 0, true, true);
        assert_ne!(st2, State::default());
        let st2_next = decode(p, &b_vadd[..l2], 0x2004, st2, true).unwrap().1;
        check_one(&d, &b_vadd[..l2], 0x2004, st2, 4, true, true);
        assert_ne!(st2_next, State::default());
        check_one(&d, &b_vadd[..l2], 0x2008, st2_next, 8, true, true);

        // Error precedence: alignment, context, truncation with invalid state, range.
        let bad_state = State { a: 0x0f, b: 0x1f };
        for final_input in [false, true] {
            check_one(&d, &[], 0x2000, bad_state, 0, final_input, false);
            check_one(&d, &b_vadd[..2], 0x2000, bad_state, 0, final_input, false);
            check_one(&d, &b_vadd[..l2], 0x2001, bad_state, 0, final_input, false);
            check_one(
                &d,
                &b_vadd[..l2],
                1u64 << 32,
                State::default(),
                0,
                final_input,
                false,
            );
            check_one(&d, &b_vadd[..l2], 0x2000, bad_state, 0, final_input, false);
        }
    }

    // Mismatched profile format_inst fallback (MVE word formatted under plain THUMB).
    #[cfg(feature = "format")]
    {
        let d_mve = CompactDecoder::new(mve_le).unwrap();
        let (b_vadd, l) = pack(mve_le, 0xef22_0844);
        let inst = d_mve.decode_inst(&b_vadd[..l], 0x2000, true).unwrap();
        let plain = THUMB;
        let mut a = String::new();
        let mut b = String::new();
        format_inst(&inst, plain, &mut a).unwrap();
        format(
            &inst.to_instruction(plain, &b_vadd[..l]),
            varcha_core::Syntax::Default,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
    }
}

#[test]
fn prng_100k_legacy_words_differential() {
    let mut rng = Rng(0x5eed_c0de_1234_5678);
    let a32_profiles = [
        profile_for(32, "a"),
        profile_for(32, "r"),
        profile_for(32, "a").with_options(A_OPTS | BIG_ENDIAN),
        profile_for(32, "r").with_options(R_OPTS | BIG_ENDIAN),
    ];
    let t32_profiles = [
        profile_for(16, "a"),
        profile_for(16, "r"),
        profile_for(16, "m"),
        profile_for(16, "c"),
        profile_for(16, "b"),
        profile_for(16, "a").with_options(A_OPTS | BIG_ENDIAN),
        profile_for(16, "m").with_options(M_OPTS | BIG_ENDIAN),
    ];
    let a32_decoders: Vec<_> = a32_profiles
        .iter()
        .map(|&p| (p, CompactDecoder::new(p).unwrap()))
        .collect();
    let t32_decoders: Vec<_> = t32_profiles
        .iter()
        .map(|&p| (p, CompactDecoder::new(p).unwrap()))
        .collect();

    // 40,000 A32 words (mix of fully random + targeted pc/sp/wb/cond/single/dp/movw/branch).
    for i in 0..40_000usize {
        let mut w = rng.next_u32();
        match i % 8 {
            0 => {
                // Data processing immediate or reg-shifted-imm, occasionally rd/rn=15 or s=1.
                w = (w & 0xf0ff_ffef) | ((i as u32 & 15) << 28);
                if i & 16 != 0 {
                    w = (w & !0xf000) | (15 << 12);
                }
                if i & 32 != 0 {
                    w = (w & !0xf0000) | (15 << 16);
                }
            }
            1 => {
                // Single load/store imm or reg, stressing pc/sp/writeback/unprivileged/rt=15.
                w = (w & 0x0fff_ffff) & !(0b11 << 26) | (0b01 << 26);
                w |= ((i as u32) % 15) << 28;
                if i & 8 != 0 {
                    w = (w & !0xf000) | (15 << 12);
                }
                if i & 16 != 0 {
                    w = (w & !0xf0000) | ((if i & 32 != 0 { 13 } else { 15 }) << 16);
                }
            }
            2 => {
                // movw / movt (including rd = 15)
                w = (w & 0x000f_ffff)
                    | (0x0300_0000 | ((i as u32 & 1) << 22))
                    | (((i as u32) % 15) << 28);
                if i & 16 != 0 {
                    w = (w & !0xf000) | (15 << 12);
                }
            }
            3 => {
                // b / bl / blx
                w = (w & 0x01ff_ffff) | 0x0a00_0000 | (((i as u32) % 16) << 28);
            }
            _ => {}
        }
        let (p, d) = &a32_decoders[i % a32_decoders.len()];
        let (bytes, len) = pack(*p, w);
        let ip = if i & 64 != 0 { 0xffff_fffc } else { 0x1000 };
        let do_fmt = i % 16 == 0;
        check_one(d, &bytes[..len], ip, State::default(), i, true, do_fmt);
    }

    // 45,000 T32 wide words (mix of fully random + targeted thumb_imm, thumb_shift, wide single, b.w/bl).
    for i in 0..45_000usize {
        let mut w = rng.next_u32();
        match i % 6 {
            0 => {
                // thumb_imm (modified or plain binary, including rn/rd=13/15).
                w = (w & 0x05ff_7fff) | 0xf000_0000;
                if i & 8 != 0 {
                    w = (w & !0x000f_0000) | (15 << 16);
                }
                if i & 16 != 0 {
                    w = (w & !0x0000_0f00) | ((if i & 32 != 0 { 13 } else { 15 }) << 8);
                }
            }
            1 => {
                // thumb_shift (including ea5/eac/sp/pc).
                w = (w & 0x01ff_7fff) | 0xea00_0000;
                if i & 8 != 0 {
                    w = (w & !0x000f_0000) | (13 << 16);
                }
                if i & 16 != 0 {
                    w = (w & !0x0000_0f00) | (13 << 8);
                }
            }
            2 => {
                // wide single ldr/str imm12/imm8/literal/unpriv/reg.
                w = (w & 0x01ff_ffff) | 0xf800_0000;
                if i & 8 != 0 {
                    w = (w & !0x0000_f000) | (15 << 12);
                }
                if i & 16 != 0 {
                    w = (w & !0x000f_0000) | ((if i & 32 != 0 { 13 } else { 15 }) << 16);
                }
            }
            3 => {
                // b.w / bl / blx / b<cond>.w
                w = (w & 0x07ff_2fff)
                    | 0xf000_8000
                    | (((i as u32 & 3) << 12) | 0x1000 & ((i as u32) << 12));
            }
            _ => {
                // Ensure wide Thumb prefix >= 0xe800.
                if (w >> 16) < 0xe800 {
                    w |= 0xe800_0000;
                }
            }
        }
        let (p, d) = &t32_decoders[i % t32_decoders.len()];
        let (bytes, len) = pack(*p, w);
        let ip = if i & 64 != 0 { 0x1002 } else { 0x1000 };
        let st = if i % 20 == 0 {
            State { a: 0x18, b: 0 }
        } else if i % 20 == 1 && p.options & MVE != 0 {
            State { a: 0, b: 8 }
        } else {
            State::default()
        };
        let do_fmt = i % 16 == 0;
        check_one(d, &bytes[..len], ip, st, i, true, do_fmt);
    }

    // 15,000 Thumb-16 words across all Thumb profiles and IT states.
    for i in 0..15_000usize {
        let w = rng.next_u32() % 0xe800;
        let (p, d) = &t32_decoders[i % t32_decoders.len()];
        let (bytes, len) = pack(*p, w);
        let ip = if i & 1 != 0 { 0x1002 } else { 0x1000 };
        let st = match i % 5 {
            1 => State { a: 0x18, b: 0 },
            2 => State { a: 0x1c, b: 0 },
            3 => State { a: 0xe8, b: 0 },
            _ => State::default(),
        };
        let do_fmt = i % 16 == 0;
        check_one(d, &bytes[..len], ip, st, i, true, do_fmt);
    }
}

#[test]
fn mixed_candidates_all_conditions() {
    let a32_words: &[u32] = &[
        0xe081_0002,
        0xe043_2004,
        0xe005_4006,
        0xe187_6008,
        0xe029_800a,
        0xe1c1_0003,
        0xe28d_3010,
        0xe24d_d020,
        0xe28d_d020,
        0xe3a0_0000,
        0xe3a0_1001,
        0xe3a0_202a,
        0xe350_0000,
        0xe151_0002,
        0xe1a0_0001,
        0xe1a0_3102,
        0xe1a0_4123,
        0xe1a0_5144,
        0xe1a0_6006,
        0xe090_0001,
        0xe052_2003,
        0xe1e0_7008,
        0xe301_0234,
        0xe345_0678,
        0xe001_0392,
        0xe021_4392,
        0xe082_1493,
        0xe16f_0f11,
        0xe6bf_0f31,
        0xe6ff_0f31,
        0xe7e7_0151,
        0xe7c7_0111,
        0xe6ef_0071,
        0xe6ff_0071,
        0xe6af_0071,
        0xe6bf_0071,
        0xe591_0004,
        0xe581_0004,
        0xe5d2_3001,
        0xe5c2_3001,
        0xe1d3_40b2,
        0xe1c3_40b2,
        0xe791_0102,
        0xe781_0102,
        0xe59d_5008,
        0xe58d_5008,
        0xe1c4_00d0,
        0xe1c4_00f0,
        0xe92d_4070,
        0xe8bd_4070,
        0xe891_000f,
        0xe882_000f,
        0xea00_0002,
        0x0a00_0001,
        0x1a00_0001,
        0xeb00_0004,
        0xe12f_ff1e,
        0xe320_f000,
        0xf57f_f05b,
        0xf57f_f04f,
        0xf57f_f06f,
        0xee30_0a01,
        0xee32_2a43,
        0xee20_1a02,
        0xee00_0a01,
        0xee30_0b01,
        0xee32_2b43,
        0xee20_1b02,
        0xed91_0a02,
        0xed81_0a02,
        0xed91_0b02,
        0xed81_0b02,
        0xeeb4_0a41,
        0xeef1_fa10,
        0xee00_0a10,
        0xee10_0a10,
        // Extra forms: blx imm/reg, adr, singleton push/pop, neg zero, shift aliases,
        // sbfx/bfc/rev16/revsh/mls/smull/vdiv/vsub/vcmp #0/vmsr/vmov reg, dsb/dmb/isb opts.
        0xfa00_0003,
        0xe12f_ff30,
        0xe28f_0010,
        0xe24f_0010,
        0xe24f_0000,
        0xe52d_4004,
        0xe49d_4004,
        0xe92d_0010,
        0xe8bd_0010,
        0xe1a0_0061,
        0xe1b0_0061,
        0xe1a0_0021,
        0xe1a0_0041,
        0xe7a7_0151,
        0xe7c7_011f,
        0xe6bf_0fb1,
        0xe6ff_0fb1,
        0xe061_4392,
        0xe0c2_1493,
        0xee80_0a01,
        0xee80_0b01,
        0xeeb5_0a40,
        0xeeb5_0bc0,
        0xeee1_0a10,
        0xeeb0_0a41,
        0xeeb0_0b41,
        0xf57f_f040,
        0xf57f_f044,
        0xf57f_f05f,
        0xf57f_f068,
        0xf57f_f01f,
        0xe59f_0004,
        0xe51f_0000,
        0xed1f_0a00,
        0xed9f_0a00,
    ];
    for p in [A32, A32.with_options(BIG_ENDIAN), A32.with_options(A_OPTS)] {
        let d = CompactDecoder::new(p).unwrap();
        for &base_w in a32_words {
            if base_w >> 28 == 15 {
                let (bytes, len) = pack(p, base_w);
                check_one(
                    &d,
                    &bytes[..len],
                    0x0010_0000,
                    State::default(),
                    0,
                    true,
                    true,
                );
                continue;
            }
            for cond in 0u32..=14 {
                let w = (base_w & 0x0fff_ffff) | (cond << 28);
                let (bytes, len) = pack(p, w);
                check_one(
                    &d,
                    &bytes[..len],
                    0x0010_0000,
                    State::default(),
                    0,
                    true,
                    true,
                );
            }
        }
    }

    let t16_words: &[u16] = &[
        0x0008, 0x0089, 0x0892, 0x109b, 0x1888, 0x1a99, 0x1c40, 0x1e49, 0x2000, 0x2101, 0x222a,
        0x2800, 0x2901, 0x3004, 0x3804, 0x4008, 0x4048, 0x4308, 0x4348, 0x43c8, 0x4288, 0x4408,
        0x4608, 0x4668, 0x4770, 0x5888, 0x5088, 0x6808, 0x6848, 0x6008, 0x6048, 0x7808, 0x7008,
        0x8808, 0x8008, 0x9801, 0x9001, 0xb084, 0xb004, 0xb240, 0xb2c0, 0xb570, 0xbd70, 0xbf00,
        0xc90f, 0xc10f, 0xd002, 0xd102, 0xe002, 0xb110, 0xb910,
    ];
    let t32_words: &[(u16, u16)] = &[
        (0xeb01, 0x0002),
        (0xeba3, 0x0204),
        (0xea05, 0x0406),
        (0xea47, 0x0608),
        (0xea89, 0x080a),
        (0xea21, 0x0003),
        (0xf101, 0x0020),
        (0xf1a1, 0x0020),
        (0xf04f, 0x0000),
        (0xf241, 0x2034),
        (0xf2c5, 0x6078),
        (0xfb02, 0xf103),
        (0xfb02, 0x4103),
        (0xfba3, 0x1204),
        (0xfab1, 0xf081),
        (0xfa91, 0xf0a1),
        (0xf3c1, 0x0087),
        (0xf361, 0x0087),
        (0xf8d1, 0x0010),
        (0xf8c1, 0x0010),
        (0xf892, 0x3008),
        (0xf882, 0x3008),
        (0xf8b3, 0x4004),
        (0xf8a3, 0x4004),
        (0xf851, 0x0022),
        (0xf841, 0x0022),
        (0xe9d4, 0x0102),
        (0xe9c4, 0x0102),
        (0xe92d, 0x4ff0),
        (0xe8bd, 0x4ff0),
        (0xf000, 0xb804),
        (0xf000, 0xf804),
        (0xf3bf, 0x8f5b),
        (0xf3bf, 0x8f4f),
        (0xf3bf, 0x8f6f),
        (0xee30, 0x0a01),
        (0xee20, 0x1a02),
        (0xed91, 0x0a02),
        (0xed81, 0x0a02),
        // Extra T32 edge forms: push.w/pop.w single, neg zero imm8/ldrd, rrx/lsl.w, adr.w, mls/smull/sbfx/bfc/rev*.w, vfp.
        (0xf84d, 0x4d04),
        (0xf85d, 0x4b04),
        (0xf851, 0x0d00),
        (0xf851, 0x0900),
        (0xe957, 0x1200),
        (0xea4f, 0x0031),
        (0xea5f, 0x0031),
        (0xea4f, 0x0081),
        (0xf20f, 0x0010),
        (0xf2af, 0x0000),
        (0xfb02, 0x4113),
        (0xfb83, 0x1204),
        (0xf341, 0x0087),
        (0xf36f, 0x0087),
        (0xfa91, 0xf081),
        (0xfa91, 0xf091),
        (0xfa91, 0xf0b1),
        (0xf3bf, 0x8f40),
        (0xf3bf, 0x8f44),
        (0xf3bf, 0x8f2f),
        (0xeeb5, 0x0a40),
        (0xeef1, 0xfa10),
        (0xeee1, 0x0a10),
        (0xee00, 0x0a10),
        (0xee10, 0x0a10),
        (0xf8df, 0x0008),
        (0xf85f, 0x0000),
    ];
    for p in [
        THUMB,
        THUMB.with_options(BIG_ENDIAN),
        THUMB.with_options(A_OPTS),
    ] {
        let d = CompactDecoder::new(p).unwrap();
        for &h in t16_words {
            let (bytes, len) = pack(p, u32::from(h));
            check_one(
                &d,
                &bytes[..len],
                0x0010_0000,
                State::default(),
                0,
                true,
                true,
            );
            for cond in 0u64..=14 {
                let st = State {
                    a: (cond << 4) | 8,
                    b: 0,
                };
                check_one(&d, &bytes[..len], 0x0010_0000, st, 0, true, true);
            }
        }
        for &(h1, h2) in t32_words {
            let w = (u32::from(h1) << 16) | u32::from(h2);
            let (bytes, len) = pack(p, w);
            check_one(
                &d,
                &bytes[..len],
                0x0010_0000,
                State::default(),
                0,
                true,
                true,
            );
            for cond in 0u64..=14 {
                let st = State {
                    a: (cond << 4) | 8,
                    b: 0,
                };
                check_one(&d, &bytes[..len], 0x0010_0000, st, 0, true, true);
            }
        }
    }
}
