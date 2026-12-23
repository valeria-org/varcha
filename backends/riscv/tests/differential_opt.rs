//! Differential verification for compact fetch/recognize and fast formatting.

#[cfg(feature = "format")]
use varcha_core::Syntax;
use varcha_core::{Profile, State, Target};
use varcha_riscv::{CompactDecoder, Inst, decode, ext, opt};
#[cfg(feature = "format")]
use varcha_riscv::{format, format_inst};

const LOCK: &str = include_str!("../FORMS.psv");

fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn check_one(decoder: &CompactDecoder, bytes: &[u8], ip: u64, final_input: bool) {
    let profile = decoder.profile();
    let full = decode(profile, bytes, ip, State::default(), final_input);
    let scan = decoder.scan(bytes, ip, State::default(), 17, final_input);
    let read = decoder.read(bytes, ip, State::default(), final_input);
    let inst_res = decoder.decode_inst(bytes, ip, final_input);

    match full {
        Ok((ref expected, st)) => {
            let (sum, scan_st) = scan.expect("scan succeeded");
            assert_eq!(scan_st, st);
            assert_eq!(sum.position, 17);
            assert_eq!(sum.ip, expected.ip);
            assert_eq!(sum.len, expected.bytes.len());
            assert_eq!(sum.advance, expected.advance);
            assert_eq!(sum.code, expected.code);
            assert_eq!(sum.flow, expected.flow);
            assert_eq!(sum.available, expected.available);

            let (view, read_st) = read.expect("read succeeded");
            assert_eq!(read_st, st);
            assert_eq!(view.bytes(), expected.bytes);
            assert_eq!(view.ip(), expected.ip);
            assert_eq!(view.len(), expected.bytes.len());
            assert_eq!(view.code(), expected.code);
            assert_eq!(view.flow(), expected.flow);
            assert_eq!(view.is_available(), expected.available);
            assert_eq!(view.mnemonic(), expected.mnemonic);
            assert_eq!(view.summary(17), sum);
            assert_eq!(view.expand(), *expected);

            let owned = inst_res.expect("decode_inst succeeded");
            assert_eq!(view.to_inst(), owned);
            assert_eq!(owned.code(), expected.code);
            assert_eq!(owned.flow(), expected.flow);
            assert_eq!(owned.is_available(), expected.available);
            assert_eq!(owned.len(), expected.bytes.len());
            assert_eq!(Inst::from_bits(owned.to_bits()), Some(owned));
            assert_eq!(owned.to_instruction(profile, bytes), *expected);

            #[cfg(feature = "format")]
            {
                let mut fast = String::new();
                let mut ref_out = String::new();
                format_inst(&owned, &mut fast).expect("format_inst");
                format(expected, Syntax::Default, &mut ref_out).expect("format");
                assert_eq!(
                    fast, ref_out,
                    "format mismatch: profile={profile:?} ip={ip:#x} bytes={bytes:02x?}"
                );
            }
        }
        Err(err) => {
            assert_eq!(scan.unwrap_err(), err, "scan err mismatch on {bytes:02x?}");
            assert_eq!(read.unwrap_err(), err, "read err mismatch on {bytes:02x?}");
            assert_eq!(
                inst_res.unwrap_err(),
                err,
                "decode_inst err mismatch on {bytes:02x?}"
            );
        }
    }
}

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u32(&mut self) -> u32 {
        self.next() as u32
    }

    fn next_reg_biased(&mut self) -> u32 {
        match self.next() & 7 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => self.next_u32() & 31,
        }
    }

    fn next_imm12_biased(&mut self) -> u32 {
        match self.next() & 7 {
            0 => 0,
            1 => 0xfff,
            2 => 1,
            _ => self.next_u32() & 0xfff,
        }
    }
}

#[test]
fn differential_locked_forms_all_profiles() {
    let mut rows = 0usize;
    for line in LOCK.lines().skip(1) {
        rows += 1;
        let cols: Vec<&str> = line.split('|').collect();
        let mode: u32 = cols[0].parse().unwrap();
        let bytes = decode_hex(cols[2]);
        let ip = if mode == 32 {
            0xffff_fffcu64
        } else {
            0x0000_0000_0010_2000u64
        };
        let profiles = [
            Profile::new(Target::Riscv, mode).with_extensions(ext::MASK),
            Profile::new(Target::Riscv, mode)
                .with_extensions(ext::MASK)
                .with_options(opt::NO_ALIASES),
            Profile::new(Target::Riscv, mode)
                .with_extensions(ext::MASK)
                .with_options(opt::STRICT),
            Profile::new(Target::Riscv, mode)
                .with_extensions(ext::MASK)
                .with_options(opt::STRICT | opt::NO_ALIASES),
            Profile::new(Target::Riscv, mode),
            Profile::new(Target::Riscv, mode).with_options(opt::NO_ALIASES),
            Profile::new(Target::Riscv, mode).with_options(opt::STRICT),
        ];
        for p in profiles {
            let dec = CompactDecoder::new(p).unwrap();
            check_one(&dec, &bytes, ip, true);
        }
    }
    assert_eq!(rows, 712);
}

#[test]
fn differential_prng_words_and_alias_boundaries() {
    let mut rng = Rng(0x5249_5343_565f_4f50);
    let profiles = [
        Profile::new(Target::Riscv, 32).with_extensions(ext::MASK),
        Profile::new(Target::Riscv, 32)
            .with_extensions(ext::MASK)
            .with_options(opt::NO_ALIASES),
        Profile::new(Target::Riscv, 32)
            .with_extensions(ext::MASK)
            .with_options(opt::STRICT),
        Profile::new(Target::Riscv, 32),
        Profile::new(Target::Riscv, 64).with_extensions(ext::MASK),
        Profile::new(Target::Riscv, 64)
            .with_extensions(ext::MASK)
            .with_options(opt::NO_ALIASES),
        Profile::new(Target::Riscv, 64)
            .with_extensions(ext::MASK)
            .with_options(opt::STRICT),
        Profile::new(Target::Riscv, 64),
    ];
    let decoders: Vec<_> = profiles
        .iter()
        .map(|&p| CompactDecoder::new(p).unwrap())
        .collect();

    let common_opcodes = [
        0x37u32, 0x17, 0x6f, 0x67, 0x63, 0x03, 0x23, 0x07, 0x27, 0x13, 0x1b, 0x33, 0x3b, 0x73,
        0x2f, 0x53, 0x43, 0x0f,
    ];

    for i in 0..100_000u32 {
        let dec = &decoders[(i as usize) % decoders.len()];
        let ip = if dec.profile().mode == 32 {
            (rng.next_u32() & !1) as u64
        } else {
            rng.next() & !1
        };

        let bytes: [u8; 4] = match i % 5 {
            // Random 16-bit compressed word
            0 => {
                let mut h = rng.next_u32() as u16;
                if (h & 3) == 3 {
                    h &= !1;
                }
                let lo = h.to_le_bytes();
                [lo[0], lo[1], 0, 0]
            }
            // Alias-biased 32-bit I/B/J/R-type word
            1 | 2 => {
                let op = common_opcodes[(rng.next() as usize) % common_opcodes.len()];
                let rd = rng.next_reg_biased();
                let rs1 = rng.next_reg_biased();
                let rs2 = rng.next_reg_biased();
                let f3 = rng.next_u32() & 7;
                let w = match op {
                    0x13 | 0x1b | 0x67 | 0x03 => {
                        let imm = rng.next_imm12_biased();
                        (imm << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
                    }
                    0x63 => {
                        let imm = rng.next_imm12_biased();
                        let b12 = (imm >> 11) & 1;
                        let b11 = (imm >> 10) & 1;
                        let b10_5 = (imm >> 4) & 0x3f;
                        let b4_1 = imm & 0xf;
                        (b12 << 31)
                            | (b10_5 << 25)
                            | (rs2 << 20)
                            | (rs1 << 15)
                            | (f3 << 12)
                            | (b4_1 << 8)
                            | (b11 << 7)
                            | op
                    }
                    0x33 | 0x3b => {
                        let f7 = match rng.next() & 3 {
                            0 => 0x00,
                            1 => 0x20,
                            2 => 0x01,
                            _ => rng.next_u32() & 0x7f,
                        };
                        (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
                    }
                    _ => (rng.next_u32() & !0x7f) | op,
                };
                w.to_le_bytes()
            }
            // Pure random 32-bit word (including invalid/reserved/FP/AMO/CSR)
            _ => rng.next_u32().to_le_bytes(),
        };

        let slice = if (bytes[0] & 3) != 3 {
            &bytes[..2]
        } else {
            &bytes[..4]
        };
        check_one(dec, slice, ip, true);
    }

    // Explicit short/truncated/alignment/range checks on fetch_word_checked.
    for dec in &decoders {
        for len in 0..=4 {
            let short = [0x13u8, 0x00, 0x00, 0x00];
            check_one(dec, &short[..len], 0x1000, false);
            check_one(dec, &short[..len], 0x1000, true);
            let comp = [0x01u8, 0x00, 0x00, 0x00];
            check_one(dec, &comp[..len], 0x1000, false);
            check_one(dec, &comp[..len], 0x1000, true);
            let long_op = [0x1fu8, 0x00, 0x00, 0x00];
            check_one(dec, &long_op[..len], 0x1000, false);
            check_one(dec, &long_op[..len], 0x1000, true);
        }
        check_one(dec, &[0x01, 0x00], 0x1001, true);
        check_one(dec, &[0x13, 0x00, 0x00, 0x00], 0x1002, true);
        check_one(dec, &[0x13, 0x00, 0x00, 0x00], 0x1_0000_0000, true);
    }
}
