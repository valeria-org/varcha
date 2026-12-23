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
            let inst = v.inst();
            assert_eq!(Inst::from_bits(inst.to_bits()), Some(inst));
            if state == State::default() {
                let di = d.decode_inst(bytes, ip, final_input).unwrap_or_else(|e| {
                    panic!("decode_inst err {e:?} p={p:?} ip={ip:#x} bytes={bytes:02x?}")
                });
                assert_eq!(
                    di, inst,
                    "decode_inst != read().inst() p={p:?} bytes={bytes:02x?}"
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
            check_one(&d, &bytes[..len], 0x1000, State::default(), 4, true, true);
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
        for w in 0u32..0xe800 {
            let (bytes, len) = pack(p, w);
            // Default state at aligned word address (exercises BX PC = Ok and all forms).
            check_one(&d, &bytes[..len], 0x1000, State::default(), 0, true, false);
            // Halfword-aligned IP for BX/BLX PC edge case and IT states on representative slices.
            if (w & 0xff00) == 0x4700 || (w & 0xf000) == 0xd000 || (w & 0xf800) == 0xe000 {
                check_one(&d, &bytes[..len], 0x1002, State::default(), 2, true, false);
            }
            for &st in &states[1..] {
                check_one(&d, &bytes[..len], 0x1000, st, 0, true, false);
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
