//! Exhaustive parity tests for zero-`Instruction` `CompactDecoder` fast paths
//! (`scan`, `read`, `decode_inst_state`) and stack-buffered `format`/`format_inst`.

use varcha_core::{Profile, State, Summary};
use varcha_mips::*;

const LOCK: &str = include_str!("../FORMS.psv");
const IP: u64 = 0x1000;

fn domains() -> [(&'static str, Profile); 10] {
    let std_pre = FP64 | PAIRED_SINGLE | UFR | EVA | COP2 | LLB | XPA | TLBINV;
    let std_r6 = R6 | FRE | EVA | COP2;
    [
        ("mips32", MIPS32.with_options(std_pre)),
        ("mips64", MIPS64.with_options(std_pre)),
        ("mips32r6", MIPS32.with_options(std_r6)),
        ("mips64r6", MIPS64.with_options(std_r6)),
        ("micro32", MIPS32.with_options(MICROMIPS | std_pre)),
        ("micro64", MIPS64.with_options(MICROMIPS | std_pre)),
        ("micro32r6", MIPS32.with_options(MICROMIPS | std_r6)),
        ("micro64r6", MIPS64.with_options(MICROMIPS | std_r6)),
        ("mips16e", MIPS32.with_options(MIPS16)),
        ("mips16e2", MIPS32E2_MT),
    ]
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn to_be_wire(p: Profile, bytes: &[u8]) -> Vec<u8> {
    if p.options & (MICROMIPS | MIPS16) != 0 {
        let mut out = Vec::with_capacity(bytes.len());
        for chunk in bytes.as_chunks::<2>().0 {
            out.push(chunk[1]);
            out.push(chunk[0]);
        }
        out
    } else {
        bytes.iter().rev().copied().collect()
    }
}

#[cfg(feature = "format")]
struct CountingWriter {
    text: String,
    writes: usize,
}

#[cfg(feature = "format")]
impl core::fmt::Write for CountingWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.writes += 1;
        self.text.push_str(s);
        Ok(())
    }
}

fn assert_case(
    p: Profile,
    dec: &CompactDecoder,
    bytes: &[u8],
    ip: u64,
    state: State,
    final_in: bool,
) {
    let want = decode(p, bytes, ip, state, final_in);
    let got_scan = dec.scan(bytes, ip, state, 13, final_in);
    let got_read = dec.read(bytes, ip, state, final_in);
    let got_inst = dec.decode_inst_state(bytes, ip, state, final_in);

    match want {
        Err(err) => {
            assert_eq!(
                got_scan,
                Err(err),
                "scan err mismatch for p={p:?} ip={ip:#x} bytes={bytes:02x?} state={state:?} final={final_in}"
            );
            assert_eq!(
                got_read,
                Err(err),
                "read err mismatch for p={p:?} ip={ip:#x} bytes={bytes:02x?} state={state:?} final={final_in}"
            );
            assert_eq!(
                got_inst,
                Err(err),
                "inst err mismatch for p={p:?} ip={ip:#x} bytes={bytes:02x?} state={state:?} final={final_in}"
            );
        }
        Ok((ref inst, next)) => {
            let want_sum = Summary::from_instruction(inst, 13);
            let (sum, scan_next) = got_scan.unwrap_or_else(|e| {
                panic!("scan unexpected err {e:?} for p={p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(
                sum, want_sum,
                "summary mismatch for {} {bytes:02x?}",
                inst.mnemonic
            );
            assert_eq!(
                scan_next, next,
                "scan next state mismatch for {} {bytes:02x?}",
                inst.mnemonic
            );

            let (view, read_next) = got_read.unwrap_or_else(|e| {
                panic!("read unexpected err {e:?} for p={p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(read_next, next);
            assert_eq!(view.profile(), inst.profile);
            assert_eq!(view.ip(), inst.ip);
            assert_eq!(view.bytes(), inst.bytes);
            assert_eq!(view.len(), inst.bytes.len());
            assert_eq!(view.advance(), inst.advance);
            assert_eq!(view.code(), inst.code);
            assert_eq!(view.flow(), inst.flow);
            assert_eq!(view.is_available(), inst.available);
            assert_eq!(view.summary(13), want_sum);
            assert_eq!(view.state(), state);

            let (owned, inst_next) = got_inst.unwrap_or_else(|e| {
                panic!("inst unexpected err {e:?} for p={p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(inst_next, next);
            assert_eq!(owned.profile(), inst.profile);
            assert_eq!(owned.ip(), inst.ip);
            assert_eq!(owned.len(), inst.bytes.len());
            assert_eq!(owned.advance(), inst.advance);
            assert_eq!(owned.code(), inst.code);
            assert_eq!(owned.flow(), inst.flow);
            assert_eq!(owned.modifiers(), inst.modifiers);
            assert_eq!(owned.available(), inst.available);
            assert_eq!(owned.operand_count(), inst.operands().len());
            assert_eq!(owned.state(), state);
            let (wire, wlen) = owned.wire_bytes();
            assert_eq!(wlen, inst.bytes.len());
            assert_eq!(&wire[..wlen], inst.bytes);
            assert!(wire[wlen..].iter().all(|&b| b == 0));

            #[cfg(feature = "format")]
            {
                let mut ref_w = CountingWriter {
                    text: String::new(),
                    writes: 0,
                };
                format(inst, varcha_core::Syntax::Default, &mut ref_w).unwrap();
                if ref_w.text.len() <= 64 {
                    assert_eq!(
                        ref_w.writes, 1,
                        "format must emit a single write_str for {}",
                        inst.mnemonic
                    );
                }

                let mut render_text = String::new();
                render(
                    inst,
                    &mut varcha_core::printing::Printer::plain(
                        &mut render_text,
                        varcha_core::Syntax::Default,
                    ),
                )
                .unwrap();
                assert_eq!(
                    ref_w.text, render_text,
                    "format vs render mismatch for p={p:?} ip={ip:#x} bytes={bytes:02x?} mnemonic={}",
                    inst.mnemonic
                );

                let mut fast_w = CountingWriter {
                    text: String::new(),
                    writes: 0,
                };
                format_inst(&owned, varcha_core::Syntax::Default, &mut fast_w).unwrap();
                if fast_w.text.len() <= 64 {
                    assert_eq!(
                        fast_w.writes, 1,
                        "format_inst must emit a single write_str for {}",
                        inst.mnemonic
                    );
                }
                assert_eq!(
                    fast_w.text, ref_w.text,
                    "format_inst mismatch for p={p:?} ip={ip:#x} bytes={bytes:02x?} mnemonic={}",
                    inst.mnemonic
                );

                // Non-default syntax falls back cleanly and matches format().
                let mut intel_ref = String::new();
                let mut intel_got = String::new();
                format(inst, varcha_core::Syntax::Intel, &mut intel_ref).unwrap();
                format_inst(&owned, varcha_core::Syntax::Intel, &mut intel_got).unwrap();
                assert_eq!(intel_got, intel_ref);
            }
        }
    }
}

#[test]
fn forms_psv_all_witnesses_le_and_be() {
    let map = domains();
    let mut rows = 0usize;
    for line in LOCK.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('|');
        let domain = parts.next().unwrap();
        let _code = parts.next().unwrap();
        let _mnemonic = parts.next().unwrap();
        let hex = parts.next().unwrap();
        assert!(parts.next().is_none());

        let (_, p) = map.iter().find(|(d, _)| *d == domain).unwrap();
        let le_bytes = decode_hex(hex);
        let le_dec = CompactDecoder::new(*p).unwrap();
        assert_case(*p, &le_dec, &le_bytes, IP, State::default(), true);

        let p_be = p.with_options(p.options | BIG_ENDIAN);
        let be_bytes = to_be_wire(*p, &le_bytes);
        let be_dec = CompactDecoder::new(p_be).unwrap();
        assert_case(p_be, &be_dec, &be_bytes, IP, State::default(), true);

        rows += 1;
    }
    assert_eq!(rows, 2934);
}

#[test]
fn delay_slot_pause_nop_and_context_parity() {
    let profiles = [
        MIPS32,
        MIPS64,
        MIPS32.with_options(R6),
        MIPS64.with_options(R6),
        MIPS32.with_options(BIG_ENDIAN),
        MIPS32.with_options(R6 | BIG_ENDIAN),
    ];

    let nop = 0x0000_0000u32;
    let pause = 0x0000_0140u32;
    let add = 0x0043_0820u32; // add $1, $2, $3
    let beq = 0x1043_0002u32; // beq $2, $3, +8
    let beql = 0x5043_0002u32; // beql $2, $3, +8
    let j = 0x0800_0400u32;
    let jal = 0x0c00_0400u32;
    let jr = 0x03e0_0008u32;
    let jalr = 0x0040_f809u32;
    let eret = 0x4200_0018u32;
    let eretnc = 0x4200_0058u32;
    let deret = 0x4200_001fu32;
    let wait = 0x4200_0020u32;
    let bc_r6 = 0xc800_0002u32;
    let bal_r6 = 0x0411_0002u32;
    let nal_r6 = 0x0410_0000u32;
    let nal_r6_nz = 0x0410_0005u32;

    let followers = [
        nop, pause, add, beq, beql, j, jal, jr, jalr, eret, eretnc, deret, wait, bc_r6, bal_r6,
        nal_r6, nal_r6_nz,
    ];
    let to_bytes = |p: Profile, w: u32| {
        if p.options & BIG_ENDIAN != 0 {
            w.to_be_bytes()
        } else {
            w.to_le_bytes()
        }
    };

    for &p in &profiles {
        let dec = CompactDecoder::new(p).unwrap();
        let mut states = vec![State::default()];
        for &br in &[beq, beql, j, jal, jr, jalr, bal_r6, nal_r6] {
            if let Ok((_, next)) = decode(p, &to_bytes(p, br), IP, State::default(), true)
                && next != State::default()
            {
                states.push(next);
            }
        }
        // Forged states (wrong origin, invalid bits).
        states.push(State {
            a: u64::from(p.mode) << 8 | p.options | 16,
            b: IP,
        });
        states.push(State {
            a: u64::from(p.mode) << 8 | p.options,
            b: IP - 8,
        });

        for &st in &states {
            for &fw in &followers {
                let bytes = to_bytes(p, fw);
                assert_case(p, &dec, &bytes, IP + 4, st, true);
                assert_case(p, &dec, &bytes[..2], IP + 4, st, false);
                assert_case(p, &dec, &bytes[..2], IP + 4, st, true);
            }
        }
    }

    // Explicitly verify PAUSE is rejected in delay slot while NOP is allowed.
    let dec32 = CompactDecoder::new(MIPS32).unwrap();
    let (_, slot_state) = dec32
        .read(&beq.to_le_bytes(), IP, State::default(), true)
        .unwrap();
    assert!(
        dec32
            .read(&nop.to_le_bytes(), IP + 4, slot_state, true)
            .is_ok()
    );
    assert_eq!(
        dec32.read(&pause.to_le_bytes(), IP + 4, slot_state, true),
        Err(varcha_core::Error::Context)
    );
    assert_eq!(
        dec32.scan(&pause.to_le_bytes(), IP + 4, slot_state, 0, true),
        Err(varcha_core::Error::Context)
    );
    assert_eq!(
        dec32.decode_inst_state(&pause.to_le_bytes(), IP + 4, slot_state, true),
        Err(varcha_core::Error::Context)
    );

    // Alignment and 32-bit range errors.
    assert_case(
        MIPS32,
        &dec32,
        &nop.to_le_bytes(),
        IP + 2,
        State::default(),
        true,
    );
    assert_case(
        MIPS32,
        &dec32,
        &nop.to_le_bytes(),
        1u64 << 32,
        State::default(),
        true,
    );
}

#[test]
fn micromips_all_16bit_halfwords_parity() {
    for p in [
        MIPS32.with_options(MICROMIPS),
        MIPS64.with_options(MICROMIPS),
        MIPS32.with_options(MICROMIPS | R6),
        MIPS64.with_options(MICROMIPS | R6),
    ] {
        let dec = CompactDecoder::new(p).unwrap();
        for h in 0u16..=u16::MAX {
            if micro::length(h) != 2 {
                continue;
            }
            let b = h.to_le_bytes();
            assert_case(p, &dec, &b, IP, State::default(), true);
        }
        // Check short input with final_input = false for a narrow opcode.
        assert_case(p, &dec, &[0x00], IP, State::default(), false);
        assert_case(p, &dec, &[0x00], IP, State::default(), true);
    }
}

#[test]
fn mips16_all_16bit_halfwords_parity() {
    for p in [MIPS32.with_options(MIPS16), MIPS32E2, MIPS32E2_MT] {
        let dec = CompactDecoder::new(p).unwrap();
        for h in 0u16..=u16::MAX {
            if mips16::length(h) != 2 {
                continue;
            }
            let b = h.to_le_bytes();
            assert_case(p, &dec, &b, IP, State::default(), true);
        }
        assert_case(p, &dec, &[0x00], IP, State::default(), false);
        assert_case(p, &dec, &[0x00], IP, State::default(), true);
    }
}

struct XorShift64(u64);
impl XorShift64 {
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
fn forms_psv_extra_profiles_and_delay_slots() {
    let std_pre = FP64 | PAIRED_SINGLE | UFR | EVA | COP2 | LLB | XPA | TLBINV;
    let std_r6 = R6 | FRE | EVA | COP2;
    let variants = |domain: &str| -> Vec<Profile> {
        match domain {
            "mips32" => vec![
                MIPS32,
                MIPS32.with_options(NO_FPU),
                MIPS32.with_options(FP32),
                MIPS32.with_options(FP64),
                MIPS32.with_options(FP64 | UFR),
                MIPS32.with_options(std_pre | BIG_ENDIAN),
                MIPS32.with_options(BIG_ENDIAN),
            ],
            "mips64" => vec![
                MIPS64,
                MIPS64.with_options(NO_FPU),
                MIPS64.with_options(FP32),
                MIPS64.with_options(BIG_ENDIAN),
            ],
            "mips32r6" => vec![
                MIPS32.with_options(R6),
                MIPS32.with_options(R6 | NO_FPU),
                MIPS32.with_options(R6 | FP32),
                MIPS32.with_options(R6 | XNP),
                MIPS32.with_options(std_r6 | BIG_ENDIAN),
            ],
            "mips64r6" => vec![
                MIPS64.with_options(R6),
                MIPS64.with_options(R6 | NO_FPU),
                MIPS64.with_options(R6 | FP32),
                MIPS64.with_options(R6 | XNP),
                MIPS64.with_options(R6 | BIG_ENDIAN),
            ],
            _ => Vec::new(),
        }
    };
    let beq = 0x1043_0002u32;
    let beql = 0x5043_0002u32;
    for line in LOCK.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('|');
        let domain = parts.next().unwrap();
        let _code = parts.next().unwrap();
        let _mnemonic = parts.next().unwrap();
        let hex = parts.next().unwrap();
        let ps = variants(domain);
        if ps.is_empty() {
            continue;
        }
        let le_bytes = decode_hex(hex);
        for p in ps {
            let wire = if p.options & BIG_ENDIAN != 0 {
                to_be_wire(p, &le_bytes)
            } else {
                le_bytes.clone()
            };
            let dec = CompactDecoder::new(p).unwrap();
            assert_case(p, &dec, &wire, IP, State::default(), true);
            let br_bytes = if p.options & BIG_ENDIAN != 0 {
                beq.to_be_bytes()
            } else {
                beq.to_le_bytes()
            };
            if let Ok((_, slot_st)) = decode(p, &br_bytes, IP, State::default(), true) {
                assert_case(p, &dec, &wire, IP + 4, slot_st, true);
            }
            if p.options & R6 == 0 {
                let brl_bytes = if p.options & BIG_ENDIAN != 0 {
                    beql.to_be_bytes()
                } else {
                    beql.to_le_bytes()
                };
                if let Ok((_, slot_st)) = decode(p, &brl_bytes, IP, State::default(), true) {
                    assert_case(p, &dec, &wire, IP + 4, slot_st, true);
                }
            }
        }
    }
    // Verify size invariants and empty-buffer NeedMore parity.
    assert!(core::mem::size_of::<CompactDecoder>() <= 64);
    assert_eq!(core::mem::size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(core::mem::size_of::<Inst>(), 32);
    let dec32 = CompactDecoder::new(MIPS32).unwrap();
    assert_case(MIPS32, &dec32, &[], IP, State::default(), false);
    assert_case(MIPS32, &dec32, &[], IP, State::default(), true);
    assert_case(MIPS32, &dec32, &[0, 1, 2], IP, State::default(), false);
    assert_case(MIPS32, &dec32, &[0, 1, 2], IP, State::default(), true);
}

#[test]
fn cop1_and_special_exhaustive_sweep() {
    let profiles = [
        MIPS32,
        MIPS32.with_options(FP64),
        MIPS32.with_options(NO_FPU),
        MIPS32.with_options(FP64 | PAIRED_SINGLE),
        MIPS32.with_options(R6),
        MIPS32.with_options(R6 | FP32),
        MIPS64,
        MIPS64.with_options(R6),
    ];
    let decoders: Vec<_> = profiles
        .iter()
        .map(|&p| (p, CompactDecoder::new(p).unwrap()))
        .collect();
    // Sweep COP1 formats 16, 17, 20, 21, 22 over all 64 funcs with even/odd FPRs and ft/c0 edge bits.
    for fmt in [16u32, 17, 20, 21, 22] {
        for f in 0u32..64 {
            for pattern in [
                0x0000_0000u32, // fd=0, fs=0, ft=0
                0x0001_0840u32, // fd=1, fs=1, ft=1 (odd)
                0x0002_0000u32, // ft=2 (movf/movt unsupported bit)
                0x0004_00c0u32, // c0 nonzero + fcc odd
                0x0005_0000u32, // ft=5 (movt with odd fcc)
                0x0002_1080u32, // even fd/fs, ft=2
            ] {
                let w = (17u32 << 26) | (fmt << 21) | pattern | f;
                let bytes = w.to_le_bytes();
                for (p, dec) in &decoders {
                    assert_case(*p, dec, &bytes, IP, State::default(), true);
                }
            }
        }
    }
    // Sweep SPECIAL (op=0) over all 64 funcs with rs/rt/rd/sa edge masks.
    for f in 0u32..64 {
        for pattern in [
            0x0000_0000u32,
            0x0020_0000u32, // rs=1 (rotr)
            0x0040_0040u32, // rs=2, sa=1 (rotrv)
            0x0000_0080u32, // sa=2 (R6 mul/div)
            0x0000_00c0u32, // sa=3 (R6 muh/mod)
            0x0000_0140u32, // sa=5 (PAUSE)
            0x0000_0400u32, // sa=16 (.hb)
            0x03e0_0000u32, // rs=31 (jr $31)
            0x0040_f800u32, // rs=2, rd=31 (jalr)
        ] {
            let w = pattern | f;
            let bytes = w.to_le_bytes();
            for (p, dec) in &decoders {
                assert_case(*p, dec, &bytes, IP, State::default(), true);
            }
        }
    }
}

#[test]
fn prng_50k_words_across_profiles() {
    let profiles = [
        MIPS32,
        MIPS64,
        MIPS32.with_options(R6),
        MIPS64.with_options(R6),
        MIPS32.with_options(MICROMIPS),
        MIPS32.with_options(MICROMIPS | R6),
        MIPS32E2,
        MIPS32.with_options(BIG_ENDIAN | EVA | COP2 | LLB | XPA | TLBINV),
        MIPS64.with_options(R6 | XNP | EVA | COP2 | BIG_ENDIAN),
    ];
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let total = 50_000usize;
    for step in 0..total {
        let p = profiles[step % profiles.len()];
        let dec = CompactDecoder::new(p).unwrap();
        let w = rng.next_u32();
        let bytes = w.to_le_bytes();
        let ip = if p.mode == 64 {
            0x0000_0001_0000_1000 + ((step as u64) & 0xffc)
        } else {
            IP + ((step as u64) & 0xffc)
        };
        assert_case(p, &dec, &bytes, ip, State::default(), true);

        // Chain sequential delay-slot state when decode succeeds.
        if let Ok((first, next_st)) = decode(p, &bytes, ip, State::default(), true)
            && next_st != State::default()
        {
            let w2 = rng.next_u32();
            let b2 = w2.to_le_bytes();
            assert_case(p, &dec, &b2, ip + first.advance, next_st, true);
        }
    }
}

#[test]
fn micromips32_structured_and_prng_parity() {
    let profiles = [
        MIPS32.with_options(MICROMIPS),
        MIPS32.with_options(MICROMIPS | R6),
        MIPS32.with_options(MICROMIPS | BIG_ENDIAN),
        MIPS32.with_options(MICROMIPS | R6 | BIG_ENDIAN),
        MIPS32.with_options(MICROMIPS | NO_FPU),
        MIPS32.with_options(MICROMIPS | FP64 | PAIRED_SINGLE),
        MIPS32.with_options(MICROMIPS | R6 | FP32),
        MIPS64.with_options(MICROMIPS),
        MIPS64.with_options(MICROMIPS | R6),
        MIPS64.with_options(MICROMIPS | R6 | BIG_ENDIAN),
        MIPS64.with_options(MICROMIPS | FP32),
        MIPS64.with_options(MICROMIPS | NO_FPU),
        MIPS64.with_options(MICROMIPS | PAIRED_SINGLE),
    ];
    let decoders: Vec<_> = profiles
        .iter()
        .map(|&p| (p, CompactDecoder::new(p).unwrap()))
        .collect();
    let encode_micro = |p: Profile, w: u32| -> [u8; 4] {
        let hi = (w >> 16) as u16;
        let lo = w as u16;
        let (hb, lb) = if p.options & BIG_ENDIAN != 0 {
            (hi.to_be_bytes(), lo.to_be_bytes())
        } else {
            (hi.to_le_bytes(), lo.to_le_bytes())
        };
        [hb[0], hb[1], lb[0], lb[1]]
    };

    // Structured sweep across major opcodes handled by `micro32_compact_fast`.
    let ops = [0u32, 4, 5, 12, 21, 23, 38, 39, 46, 47, 54, 55, 62, 63];
    let patterns = [
        0x0000_0000u32,
        0x0001_0840u32,
        0x0020_0000u32,
        0x0021_0850u32,
        0x0000_0010u32,
        0x0000_0110u32,
        0x0000_0140u32,
        0x0000_0210u32,
        0x0000_0018u32,
        0x0000_0118u32,
        0x0000_2b3cu32,
        0x0000_5b3cu32,
        0x0000_000cu32, // ins valid
        0x0000_004cu32, // ins sa < lsb (invalid)
        0x0000_002cu32, // ext valid
        0x0000_ff2cu32, // ext sa + lsb >= 32 (invalid)
        0x0000_003bu32, // cop1 ext
        0x0000_0038u32, // cop1 mul/add
        0x0000_0078u32, // cop1 sub/div
        0x0000_0138u32, // cop1 odd fmt/op
        0x0000_203bu32, // cop1 transfer
        0x0000_033bu32, // cop1 unary
    ];
    for &op in &ops {
        for &pat in &patterns {
            let w = (op << 26) | pat;
            for (p, dec) in &decoders {
                let bytes = encode_micro(*p, w);
                let ip = if p.mode == 64 {
                    0x0000_0001_0000_1000
                } else {
                    IP
                };
                assert_case(*p, dec, &bytes, ip, State::default(), true);
            }
        }
    }

    // 50,000 PRNG 4-byte microMIPS words across all configured profiles.
    let mut rng = XorShift64(0xd1b5_4a32_d192_ed03);
    for step in 0..50_000usize {
        let (p, dec) = &decoders[step % decoders.len()];
        let w = rng.next_u32();
        let bytes = encode_micro(*p, w);
        let ip = if p.mode == 64 {
            0x0000_0001_0000_1000 + ((step as u64) & 0xffc)
        } else {
            IP + ((step as u64) & 0xffc)
        };
        assert_case(*p, dec, &bytes, ip, State::default(), true);
    }
}
