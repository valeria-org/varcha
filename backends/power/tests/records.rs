//! Tests for `check_profile`, `CompactDecoder`, `CompactInstruction`, and 32-byte `Inst`.

use core::mem::size_of;
use varcha_core::{Error, Profile, State, Summary, Target};
use varcha_power::*;

#[test]
fn sizes_and_opt_constants() {
    assert_eq!(size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(size_of::<Inst>(), 32);
    assert_eq!(opt::DEFAULT, 0);
    assert_eq!(
        opt::MASK,
        LITTLE_ENDIAN | POWER10 | VLE | VMX | VSX | POWER8 | POWER9 | VMX128
    );
    assert_eq!(opt::LITTLE_ENDIAN, LITTLE_ENDIAN);
    assert_eq!(opt::POWER10, POWER10);
    assert_eq!(opt::VLE, VLE);
    assert_eq!(opt::VMX, VMX);
    assert_eq!(opt::VSX, VSX);
    assert_eq!(opt::POWER8, POWER8);
    assert_eq!(opt::POWER9, POWER9);
    assert_eq!(opt::VMX128, VMX128);
}

#[test]
fn check_profile_contract() {
    for target in [Target::X86, Target::Arm, Target::Mips, Target::Riscv] {
        assert_eq!(
            check_profile(Profile::new(target, 64)),
            Err(Error::Unsupported)
        );
        assert_eq!(
            CompactDecoder::new(Profile::new(target, 32)).unwrap_err(),
            Error::Unsupported
        );
    }
    for bad in [
        Profile::new(Target::Power, 0),
        Profile::new(Target::Power, 16),
        Profile::new(Target::Power, 128),
        PPC64.with_extensions(1),
        PPC64.with_extensions_1(1),
        PPC64.with_extensions_2(1),
        PPC64.with_options(1 << 8),
        PPC64.with_options(1 << 63),
        PPC64.with_options(VLE),
        PPC32.with_options(VLE | LITTLE_ENDIAN),
        PPC32.with_options(VLE | VMX),
        PPC32.with_options(VLE | VMX128),
        PPC64.with_options(VMX128 | VSX),
        PPC64.with_options(VMX128 | POWER8),
        PPC64.with_options(VMX128 | POWER9),
        PPC64.with_options(VMX128 | POWER10),
        PPC32.with_options(POWER8),
        PPC32.with_options(POWER9),
        PPC32.with_options(POWER10),
    ] {
        assert_eq!(check_profile(bad), Err(Error::Profile), "{bad:?}");
        assert_eq!(CompactDecoder::new(bad).unwrap_err(), Error::Profile);
        assert_eq!(
            decode(bad, &[0; 8], 0, State::default(), true),
            Err(Error::Profile)
        );
    }
    for good in [
        PPC32,
        PPC32.with_options(LITTLE_ENDIAN),
        PPC32.with_options(VMX),
        PPC32.with_options(VMX128),
        PPC32.with_options(VMX128 | LITTLE_ENDIAN),
        PPC32.with_options(VSX),
        PPC32.with_options(VLE),
        PPC64,
        PPC64.with_options(LITTLE_ENDIAN),
        PPC64.with_options(VMX),
        PPC64.with_options(VMX128),
        PPC64.with_options(VMX128 | VMX),
        PPC64.with_options(VSX),
        PPC64.with_options(POWER8),
        PPC64.with_options(POWER9),
        PPC64.with_options(POWER10),
        PPC64.with_options(POWER10 | LITTLE_ENDIAN),
    ] {
        assert_eq!(check_profile(good), Ok(()), "{good:?}");
        let dec = CompactDecoder::new(good).unwrap();
        assert_eq!(dec.profile(), good);
    }
}

fn check_sample(p: Profile, ip: u64, bytes: &[u8]) {
    let dec = CompactDecoder::new(p).unwrap();
    let (full, st) = decode(p, bytes, ip, State::default(), true).unwrap();
    assert_eq!(st, State::default());

    let (summary, st2) = dec.scan(bytes, ip, State::default(), 7, true).unwrap();
    assert_eq!(st2, State::default());
    assert_eq!(summary, Summary::from_instruction(&full, 7));

    let (compact, st3) = dec.read(bytes, ip, State::default(), true).unwrap();
    assert_eq!(st3, State::default());
    assert_eq!(compact.profile(), full.profile);
    assert_eq!(compact.bytes(), full.bytes);
    assert_eq!(compact.ip(), full.ip);
    assert_eq!(compact.len(), full.bytes.len());
    assert!(!compact.is_empty());
    assert_eq!(compact.advance(), full.advance);
    assert_eq!(compact.opcode_offset(), 0);
    assert_eq!(compact.code(), full.code);
    assert_eq!(compact.flow(), full.flow);
    assert_eq!(compact.is_available(), full.available);
    assert_eq!(compact.modifiers(), full.modifiers);
    assert_eq!(compact.mnemonic(), full.mnemonic);
    assert_eq!(compact.operands(), full.operands);
    assert_eq!(compact.summary(7), summary);
    assert_eq!(compact.expand(), full);

    let inst = dec.decode_inst(bytes, ip, true).unwrap();
    assert_eq!(compact.to_inst(), inst);
    assert_eq!(Inst::from_instruction(&full).unwrap(), inst);
    assert_eq!(inst.profile(), full.profile);
    assert_eq!(inst.ip(), full.ip);
    assert_eq!(inst.len(), full.bytes.len());
    assert!(!inst.is_empty());
    assert_eq!(inst.advance(), full.advance);
    assert_eq!(inst.next_ip(), full.profile.next_ip(ip, full.advance));
    assert_eq!(inst.code(), full.code);
    assert_eq!(inst.mnemonic(), full.mnemonic);
    assert_eq!(inst.flow(), full.flow);
    assert_eq!(inst.modifiers(), full.modifiers);
    assert_eq!(inst.is_available(), full.available);
    assert_eq!(inst.operand_count(), full.operands().len());
    assert_eq!(inst.operands(), full.operands);

    let (wire, wlen) = inst.wire_bytes();
    assert_eq!(wlen, bytes.len());
    assert_eq!(&wire[..wlen], bytes);

    let expanded = inst.to_instruction(full.profile, &[]);
    assert_eq!(expanded, inst.expand());
    assert_eq!(expanded, varcha_core::Instruction { bytes: &[], ..full });
    assert_eq!(effects_inst(&inst), full.effects);

    let bits = inst.to_bits();
    assert_eq!(Inst::from_bits(bits), Some(inst));

    #[cfg(feature = "format")]
    {
        let mut a = String::new();
        let mut b = String::new();
        format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
        format_inst(&inst, &mut b).unwrap();
        assert_eq!(a, b);
    }
    #[cfg(feature = "encode")]
    if full.available {
        let mut out = [0u8; 8];
        let n = encode_inst(&inst, ip, &mut out).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(&out[..n], bytes);
        assert_eq!(
            encode_inst(&inst, ip, &mut out[..n - 1]),
            Err(Error::Capacity(n))
        );
        let detached = Inst::from_instruction(&expanded).unwrap();
        assert_eq!(detached, inst);
    }
    #[cfg(not(feature = "encode"))]
    assert_eq!(Inst::from_instruction(&expanded), Err(Error::Unsupported));

    // Verify prefix truncation matches decode() identically.
    for cut in 0..bytes.len() {
        assert_eq!(
            dec.scan(&bytes[..cut], ip, State::default(), 0, false),
            Err(decode(p, &bytes[..cut], ip, State::default(), false).unwrap_err())
        );
        assert_eq!(
            dec.scan(&bytes[..cut], ip, State::default(), 0, true),
            Err(Error::Truncated)
        );
    }
}

#[test]
fn round_trip_all_encoding_widths_and_endians() {
    let p_vle = PPC32.with_options(VLE);
    // 2-byte VLE: se_add r3, r4; se_blr; se_sc; se_beq +6; se_li r3, 42
    for b in [
        [0x04, 0x43],
        [0x00, 0x04],
        [0x00, 0x02],
        [0xe6, 0x03],
        [0x4a, 0xa3],
    ] {
        check_sample(p_vle, 0x1002, &b);
    }
    // 4-byte VLE: e_lwz r3, 16(r1); e_li r3, 0x1234; e_b +8; e_bc cr1 eq
    for b in [
        [0x50, 0x61, 0x00, 0x10],
        [0x70, 0x60, 0x12, 0x34],
        [0x78, 0x00, 0x00, 0x08],
        [0x7a, 0x16, 0x00, 0x8c],
    ] {
        check_sample(p_vle, 0x2000, &b);
    }
    // 4-byte classic BE & LE: addi r3, r4, 5; lwz r3, 8(r1); bl +16; bclr 20,0,0; ori 0,0,0
    for w in [
        0x3864_0005u32,
        0x8061_0008,
        0x4800_0011,
        0x4e80_0020,
        0x6000_0000,
    ] {
        check_sample(PPC32, 0xffff_fffc, &w.to_be_bytes());
        check_sample(PPC32.with_options(LITTLE_ENDIAN), 0x1000, &w.to_le_bytes());
        check_sample(PPC64, 0x1000, &w.to_be_bytes());
        check_sample(PPC64.with_options(LITTLE_ENDIAN), 0x1000, &w.to_le_bytes());
    }
    // 8-byte POWER10 prefixed BE & LE: paddi (R=0, R=1), pld (R=0, R=1), pstd, pmxvi16ger2spp, pnop
    let p10_be = PPC64.with_options(POWER10);
    let p10_le = PPC64.with_options(POWER10 | LITTLE_ENDIAN);
    for (pfx, sfx) in [
        (0x0600_0000u32, 0x3864_0010u32), // paddi r3, r4, 16
        (0x0610_0000, 0x3860_0020),       // paddi r3, 0, pc+32
        (0x0400_0000, 0xe461_0040),       // pld r3, 64(r1)
        (0x0410_0000, 0xe460_0080),       // pld r3, pc+128
        (0x0400_0000, 0xf461_0040),       // pstd r3, 64(r1)
        (0x0790_8056, 0xef85_a154),       // pmxvi16ger2spp
        (0x0700_0000, 0x6000_0000),       // pnop
    ] {
        let be = [pfx.to_be_bytes(), sfx.to_be_bytes()].concat();
        let le = [pfx.to_le_bytes(), sfx.to_le_bytes()].concat();
        check_sample(p10_be, 0x1008, &be);
        check_sample(p10_le, 0x1008, &le);
    }
    // Unavailable form (reserved lwat FC=31) round-trips losslessly through Inst & to_bits/from_bits.
    let p9 = PPC64.with_options(POWER9);
    let reserved = (31u32 << 26 | 3 << 21 | 1 << 16 | 31 << 11 | 582 << 1).to_be_bytes();
    check_sample(p9, 0x1000, &reserved);
}

#[test]
fn error_parity_and_corrupt_bits() {
    let p_vle = PPC32.with_options(VLE);
    let p10 = PPC64.with_options(POWER10);
    let bad_state = State { a: 1, b: 0 };

    // State != default -> Error::Context
    assert_eq!(
        CompactDecoder::new(PPC64)
            .unwrap()
            .read(&[0x60, 0, 0, 0], 0, bad_state, true)
            .unwrap_err(),
        Error::Context
    );
    assert_eq!(
        CompactDecoder::new(p_vle)
            .unwrap()
            .scan(&[0, 4], 0, bad_state, 0, true)
            .unwrap_err(),
        Error::Context
    );
    // Alignment: 2 for VLE, 4 for classic, 64-byte boundary for POWER10 prefixed.
    assert_eq!(
        CompactDecoder::new(p_vle)
            .unwrap()
            .read(&[0, 4], 1, State::default(), true)
            .unwrap_err(),
        Error::Alignment
    );
    assert_eq!(
        CompactDecoder::new(PPC64)
            .unwrap()
            .read(&[0x60, 0, 0, 0], 2, State::default(), true)
            .unwrap_err(),
        Error::Alignment
    );
    let paddi = [0x0600_0000u32.to_be_bytes(), 0x3864_0010u32.to_be_bytes()].concat();
    assert_eq!(
        CompactDecoder::new(p10)
            .unwrap()
            .read(&paddi, 60, State::default(), true)
            .unwrap_err(),
        Error::Alignment
    );
    assert_eq!(
        CompactDecoder::new(p10)
            .unwrap()
            .decode_inst(&paddi, 124, true)
            .unwrap_err(),
        Error::Alignment
    );
    assert_eq!(
        CompactDecoder::new(PPC64)
            .unwrap()
            .read(&paddi, 0, State::default(), true)
            .unwrap_err(),
        Error::Unsupported
    );
    // 32-bit IP range check
    assert_eq!(
        CompactDecoder::new(PPC32)
            .unwrap()
            .read(&[0x60, 0, 0, 0], 1 << 32, State::default(), true)
            .unwrap_err(),
        Error::Range
    );

    // Corrupt bits rejected by Inst::from_bits.
    let valid = CompactDecoder::new(p10)
        .unwrap()
        .decode_inst(&paddi, 0x1008, true)
        .unwrap();
    let bits = valid.to_bits();
    // 1. Nonzero reserved word
    let mut c = bits;
    c[3] = 1;
    assert_eq!(Inst::from_bits(c), None);
    // 2. Bad canonical tag
    let mut c = bits;
    c[2] ^= 1 << 63;
    assert_eq!(Inst::from_bits(c), None);
    // 3. Nonzero reserved meta bits (18..23)
    let mut c = bits;
    c[2] |= 1 << (32 + 18);
    assert_eq!(Inst::from_bits(c), None);
    // 4. Invalid length code (3)
    let mut c = bits;
    c[2] |= 0b11 << (32 + 9);
    assert_eq!(Inst::from_bits(c), None);
    // 5. Wrong flow bits
    let mut c = bits;
    c[2] ^= 1 << (32 + 11);
    assert_eq!(Inst::from_bits(c), None);
    // 6. Wrong availability bit
    let mut c = bits;
    c[2] ^= 1 << (32 + 14);
    assert_eq!(Inst::from_bits(c), None);
    // 7. Wrong operand count
    let mut c = bits;
    c[2] ^= 1 << (32 + 15);
    assert_eq!(Inst::from_bits(c), None);
    // 8. Prefixed instruction moved to byte 60 of 64-byte block
    let mut c = bits;
    c[0] = 60;
    assert_eq!(Inst::from_bits(c), None);
    // 9. Nonzero w1 for 4-byte instruction
    let nop = CompactDecoder::new(PPC64)
        .unwrap()
        .decode_inst(&0x6000_0000u32.to_be_bytes(), 0x1000, true)
        .unwrap();
    let mut c = nop.to_bits();
    c[1] |= 1u64 << 32;
    assert_eq!(Inst::from_bits(c), None);
    // 10. Noncanonical 16-bit VLE w0 with upper halfword bits set
    let se_blr = CompactDecoder::new(p_vle)
        .unwrap()
        .decode_inst(&[0x00, 0x04], 0x1000, true)
        .unwrap();
    let mut c = se_blr.to_bits();
    c[1] |= 0x1_0000;
    assert_eq!(Inst::from_bits(c), None);
    // 11. Invalid profile combination (VLE | LITTLE_ENDIAN)
    let mut c = se_blr.to_bits();
    c[2] |= LITTLE_ENDIAN << (32 + 1);
    assert_eq!(Inst::from_bits(c), None);
    // 12. from_instruction rejects mutated code / opcode_offset / length
    let nop_bytes = 0x6000_0000u32.to_be_bytes();
    let mut full = decode(PPC64, &nop_bytes, 0, State::default(), true)
        .unwrap()
        .0;
    full.opcode_offset = 1;
    assert_eq!(Inst::from_instruction(&full), Err(Error::Operand));
    full.opcode_offset = 0;
    full.code = 1;
    assert_eq!(Inst::from_instruction(&full), Err(Error::Operand));
}

#[cfg(feature = "format")]
struct SingleWrite {
    buf: String,
    writes: usize,
}

#[cfg(feature = "format")]
impl core::fmt::Write for SingleWrite {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.writes += 1;
        self.buf.push_str(s);
        Ok(())
    }
}

fn check_differential(dec: &CompactDecoder, ip: u64, bytes: &[u8]) {
    let p = dec.profile();
    let full = decode(p, bytes, ip, State::default(), true);
    let scan = dec.scan(bytes, ip, State::default(), 3, true);
    let read = dec.read(bytes, ip, State::default(), true);
    let inst = dec.decode_inst(bytes, ip, true);
    match full {
        Ok((ref fi, st)) => {
            assert_eq!(st, State::default());
            let (sum, st2) = scan.unwrap_or_else(|e| {
                panic!("scan err {e:?} for {p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(st2, State::default());
            assert_eq!(sum, Summary::from_instruction(fi, 3));

            let (ci, st3) = read.unwrap_or_else(|e| {
                panic!("read err {e:?} for {p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(st3, State::default());
            assert_eq!(ci.ip(), fi.ip);
            assert_eq!(ci.bytes(), fi.bytes);
            assert_eq!(ci.len(), fi.bytes.len());
            assert_eq!(ci.advance(), fi.advance);
            assert_eq!(ci.code(), fi.code);
            assert_eq!(ci.flow(), fi.flow);
            assert_eq!(ci.is_available(), fi.available);
            assert_eq!(ci.summary(3), sum);

            let owned = inst.unwrap_or_else(|e| {
                panic!("decode_inst err {e:?} for {p:?} ip={ip:#x} bytes={bytes:02x?}")
            });
            assert_eq!(owned, ci.to_inst());
            assert_eq!(owned, Inst::from_instruction(fi).unwrap());
            assert_eq!(owned.code(), fi.code);
            assert_eq!(owned.flow(), fi.flow);
            assert_eq!(owned.is_available(), fi.available);
            assert_eq!(owned.operand_count(), fi.operands().len());
            assert_eq!(Inst::from_bits(owned.to_bits()), Some(owned));

            #[cfg(feature = "format")]
            {
                let mut a = SingleWrite {
                    buf: String::new(),
                    writes: 0,
                };
                let mut b = SingleWrite {
                    buf: String::new(),
                    writes: 0,
                };
                let ra = format(fi, varcha_core::Syntax::Default, &mut a);
                let rb = format_inst(&owned, &mut b);
                assert_eq!(ra, rb, "format result mismatch for {fi:?}");
                if ra.is_ok() {
                    assert_eq!(
                        a.buf, b.buf,
                        "format mismatch for {p:?} ip={ip:#x} bytes={bytes:02x?} code={:#x} ({})",
                        fi.code, fi.mnemonic
                    );
                    assert_eq!(a.writes, 1, "format did not flush once for {}", fi.mnemonic);
                    assert_eq!(
                        b.writes, 1,
                        "format_inst did not flush once for {}",
                        fi.mnemonic
                    );
                }
            }
        }
        Err(e) => {
            assert_eq!(
                scan,
                Err(e),
                "scan err mismatch for {p:?} ip={ip:#x} bytes={bytes:02x?}"
            );
            assert_eq!(
                read,
                Err(e),
                "read err mismatch for {p:?} ip={ip:#x} bytes={bytes:02x?}"
            );
            assert_eq!(
                inst,
                Err(e),
                "decode_inst err mismatch for {p:?} ip={ip:#x} bytes={bytes:02x?}"
            );
        }
    }
}

fn check_word_pair(
    dec_be: &CompactDecoder,
    dec_le: &CompactDecoder,
    ip: u64,
    w0: u32,
    w1: u32,
    len: usize,
) {
    if len == 8 {
        let mut be = [0u8; 8];
        let mut le = [0u8; 8];
        be[..4].copy_from_slice(&w0.to_be_bytes());
        be[4..].copy_from_slice(&w1.to_be_bytes());
        le[..4].copy_from_slice(&w0.to_le_bytes());
        le[4..].copy_from_slice(&w1.to_le_bytes());
        check_differential(dec_be, ip, &be);
        check_differential(dec_le, ip, &le);
    } else if len == 4 {
        check_differential(dec_be, ip, &w0.to_be_bytes());
        check_differential(dec_le, ip, &w0.to_le_bytes());
    } else {
        check_differential(dec_be, ip, &(w0 as u16).to_be_bytes());
    }
}

#[test]
fn differential_locked_forms_and_prng() {
    use std::collections::BTreeSet;

    let mut lock = BTreeSet::new();
    for line in include_str!("../FORMS.psv").lines().skip(1) {
        let mut cols = line.split('|');
        let domain = cols.next().unwrap();
        let code =
            u32::from_str_radix(cols.next().unwrap().strip_prefix("0x").unwrap(), 16).unwrap();
        let mnemonic = cols.next().unwrap();
        lock.insert((domain.to_owned(), code, mnemonic.to_owned()));
    }
    assert_eq!(lock.len(), 1679);

    let mut seen = BTreeSet::new();
    let mut record = |domain: &str, p: Profile, ip: u64, w0: u32, w1: u32, len: usize| {
        let dec_be = CompactDecoder::new(p).unwrap();
        let dec_le = if p.options & VLE != 0 {
            CompactDecoder::new(p).unwrap()
        } else {
            CompactDecoder::new(p.with_options(p.options | LITTLE_ENDIAN)).unwrap()
        };
        check_word_pair(&dec_be, &dec_le, ip, w0, w1, len);
        let raw = if len == 8 {
            [w0.to_be_bytes(), w1.to_be_bytes()].concat()
        } else if len == 4 {
            w0.to_be_bytes().to_vec()
        } else {
            (w0 as u16).to_be_bytes().to_vec()
        };
        if let Ok((i, _)) = decode(p, &raw, ip, State::default(), true) {
            seen.insert((domain.to_owned(), i.code, i.mnemonic.to_owned()));
        }
    };

    // Classic forms (BE, LE, 32-bit where supported, 64-bit, POWER10 prefixes).
    for op in classic::forms() {
        let e = op.encoding();
        let fields = if op.code() & !1 == 0x4c00_0420 {
            20 << 21
        } else if op.prefix_relative() {
            2 << 21
        } else {
            (2 << 21) | (1 << 16)
        };
        let w = e.fixed_bits | (fields & !e.fixed_mask);
        let p = op.minimum();
        if e.prefix_fixed_mask != 0 {
            record("classic", p, 0x1008, e.prefix_fixed_bits, w, 8);
        } else {
            record("classic", p, 0x1000, w, 0, 4);
        }
    }

    // Integer ALU forms.
    for op in integer::alu::forms() {
        let p = match op.example() {
            Ok(i) => i.profile,
            Err(_) => continue,
        };
        record("alu", p, 0x1000, op.code(), 0, 4);
    }

    // Integer non-ALU forms + FP storage/compute.
    for p in [PPC32, PPC64.with_options(POWER10)] {
        for op in [19u32, 30, 31, 46, 47, 56, 62] {
            let count = match op {
                19 | 31 => 2048,
                30 => 32,
                62 => 4,
                _ => 1,
            };
            for low in 0..count {
                for high in [0u32, 0x0143_3000, 0x0158_0000, 0x014c_4000, 0x0210_1000] {
                    let w = op << 26 | high | low;
                    if let Ok((i, _)) = decode(p, &w.to_be_bytes(), 0, State::default(), true)
                        && integer::encoding(&i).is_some()
                        && integer::alu::Op::of(&i).is_none()
                    {
                        record("integer", p, 0x1000, w, 0, 4);
                    }
                }
            }
        }
        for xo in 0..1024u32 {
            let w = 31 << 26 | xo << 1 | 1 << 16;
            if let Ok((i, _)) = decode(p, &w.to_be_bytes(), 0, State::default(), true)
                && fp::effects(&i).is_some()
            {
                record("fp", p, 0x1000, w, 0, 4);
            }
        }
        for op in [48u32, 49, 50, 51, 52, 53, 54, 55, 57, 61] {
            for low in 0..4u32 {
                let w = op << 26 | 1 << 16 | low;
                if let Ok((i, _)) = decode(p, &w.to_be_bytes(), 0, State::default(), true)
                    && fp::effects(&i).is_some()
                {
                    record("fp", p, 0x1000, w, 0, 4);
                }
            }
        }
        for op in [59u32, 63] {
            for k in 0..2048u32 {
                let subs: &[u32] = if op == 63 && (k >> 1) & 1023 == 583 {
                    &[0, 1, 20, 21, 22, 23, 24]
                } else {
                    &[0]
                };
                for &sub in subs {
                    let w = op << 26 | sub << 16 | k;
                    if let Ok((i, _)) = decode(p, &w.to_be_bytes(), 0, State::default(), true)
                        && extended::info(&i).is_none()
                        && fp::effects(&i).is_some()
                    {
                        record("fp", p, 0x1000, w, 0, 4);
                    }
                }
            }
        }
        if p.options & POWER10 != 0 {
            for pfx in [0x0600_0000u32, 0x0610_0000] {
                for op in [48u32, 50, 52, 54] {
                    record("fp", p, 0x1008, pfx, op << 26, 8);
                }
            }
        }
    }

    // Extended forms.
    for op in extended::forms() {
        let p = op.example().unwrap().profile;
        let code = op.code();
        if code == 0x0700_0000 {
            record("extended", p, 0x1008, code, 0, 8);
        } else {
            let w = match code {
                0x7c00_05a4 | 0x7c00_05e4 => code | 1 << 16,
                _ => code,
            };
            record("extended", p, 0x1000, w, 0, 4);
        }
    }

    // System forms.
    for op in system::forms() {
        let p = op.example().unwrap().profile;
        let code = op.code();
        let w = code
            | match code {
                0x7c00_02a6 | 0x7c00_03a6 | 0x7c00_0524 | 0x7c00_0564 => 1 << 16,
                0x7c00_070d => 1 << 21,
                _ => 0,
            };
        record("system", p, 0x1000, w, 0, 4);
    }

    // Vector and MMA across VMX/VSX/POWER8/POWER9/POWER10.
    for opt in [VMX, VSX, POWER8, POWER9, POWER10] {
        let p = PPC64.with_options(opt);
        for primary in [4u32, 6, 31, 57, 60, 61] {
            let selectors = match primary {
                4 | 60 => 32,
                _ => 1,
            };
            let suffixes = match primary {
                4 | 31 | 60 => 2048,
                _ => 16,
            };
            for a in 0..selectors {
                for low in 0..suffixes {
                    let mut w = primary << 26 | a << 16 | low;
                    if primary == 60 && a == 31 && low & !1 == 0x2d0 {
                        w |= 1 << 11;
                    }
                    if let Ok((i, _)) = decode(p, &w.to_be_bytes(), 0, State::default(), true)
                        && mma::info(&i).is_none()
                        && vector::encoding(&i).is_some()
                    {
                        record("vector", p, 0x1000, w, 0, 4);
                    }
                }
            }
        }
        if opt == POWER10 {
            for prefix in [0x0400_0000u32, 0x0410_0000, 0x0500_0000] {
                for op in 0u32..64 {
                    for sub in 0..4u32 {
                        let sfx = op << 26 | sub << if op == 32 { 17 } else { 4 };
                        let mut b = [0u8; 8];
                        b[..4].copy_from_slice(&prefix.to_be_bytes());
                        b[4..].copy_from_slice(&sfx.to_be_bytes());
                        if let Ok((i, _)) = decode(p, &b, 0, State::default(), true)
                            && mma::info(&i).is_none()
                            && vector::encoding(&i).is_some()
                        {
                            record("vector", p, 0x1008, prefix, sfx, 8);
                        }
                    }
                }
            }
            for sel in [0u32, 1, 3] {
                record("mma", p, 0x1000, 0x7c00_0162 | sel << 16, 0, 4);
            }
            for masked in [false, true] {
                for xo in 0..256u32 {
                    let sfx = 59u32 << 26 | xo << 3 | 6;
                    if masked {
                        if decode(
                            p,
                            &[0x0790_0000u32.to_be_bytes(), sfx.to_be_bytes()].concat(),
                            0,
                            State::default(),
                            true,
                        )
                        .is_ok()
                        {
                            record("mma", p, 0x1008, 0x0790_0000, sfx, 8);
                        }
                    } else if decode(p, &sfx.to_be_bytes(), 0, State::default(), true).is_ok() {
                        record("mma", p, 0x1000, sfx, 0, 4);
                    }
                }
            }
        }
    }

    for op in vmx128::forms() {
        record("vmx128", XENON, 0x1000, op.code(), 0, 4);
    }

    // VLE (short 16-bit and long 32-bit).
    let p_vle = PPC32.with_options(VLE);
    let dec_vle = CompactDecoder::new(p_vle).unwrap();
    for h in 0..=u16::MAX {
        let b = h.to_be_bytes();
        if let Ok((i, _)) = decode(p_vle, &b, 0x1002, State::default(), true)
            && seen.insert(("vle".to_owned(), i.code, i.mnemonic.to_owned()))
        {
            check_differential(&dec_vle, 0x1002, &b);
        }
    }
    let mut vle_words = Vec::new();
    for code in [
        0x1800_0000u32,
        0x1800_0100,
        0x1800_0200,
        0x1800_0300,
        0x1800_0400,
        0x1800_0500,
        0x1800_0600,
        0x1800_0800,
        0x1800_0900,
    ] {
        vle_words.push(code | 2 << 21 | 1 << 16);
    }
    for grp in [0u32, 1, 4, 5, 6, 7] {
        for store in [0u32, 0x100] {
            vle_words.push(0x1800_1000 | grp << 21 | store);
        }
    }
    for sub in 0u32..16 {
        vle_words.push(0x1800_8000 | sub << 11);
        if sub == 5 {
            vle_words.push(0x1880_a800);
        }
    }
    for primary in [7u32, 12, 13, 14, 20, 21, 22, 23] {
        vle_words.push(primary << 26);
    }
    vle_words.push(0x7000_0000);
    for sub in 0u32..16 {
        vle_words.push(0x7000_8000 | sub << 11);
    }
    vle_words.push(0x7400_0000);
    vle_words.push(0x7400_0001);
    for code in [vle::E_B, vle::E_BL, vle::E_BC, vle::E_BCL] {
        vle_words.push(code);
    }
    for xo in 0..2048u32 {
        vle_words.push(31 << 26 | xo);
    }
    for w in vle_words {
        let b = w.to_be_bytes();
        if let Ok((i, _)) = decode(p_vle, &b, 0x1000, State::default(), true)
            && seen.insert(("vle".to_owned(), i.code, i.mnemonic.to_owned()))
        {
            check_differential(&dec_vle, 0x1000, &b);
        }
    }

    let missing: Vec<_> = lock.difference(&seen).cloned().collect();
    assert!(
        missing.is_empty(),
        "did not exercise {} locked forms (first: {:?})",
        missing.len(),
        missing.first()
    );

    // 50,000 deterministic PRNG words across profiles, including r0 edge cases,
    // Rc=1, AA=1, LK=1, invalid update forms, and 64-byte boundary 8B prefixes.
    let profiles = [
        PPC32,
        PPC32.with_options(LITTLE_ENDIAN),
        PPC64,
        PPC64.with_options(LITTLE_ENDIAN),
        PPC64.with_options(POWER8),
        PPC64.with_options(POWER9),
        PPC64.with_options(POWER10),
        PPC64.with_options(POWER10 | LITTLE_ENDIAN),
        PPC32.with_options(VLE),
    ];
    let decoders: Vec<_> = profiles
        .iter()
        .map(|&p| CompactDecoder::new(p).unwrap())
        .collect();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let common_ops = [
        1u32, 4, 7, 8, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 23, 24, 25, 26, 27, 28, 29, 30,
        31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53,
        54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ];
    let ips = [0x1000u64, 0x1038, 0x103c, 0xffff_fffc];
    for idx in 0..50_000usize {
        let r = next();
        let di = idx % decoders.len();
        let dec = &decoders[di];
        let p = dec.profile();
        let ip = if p.mode == 32 && idx % 4 == 3 {
            0xffff_fffc
        } else {
            ips[idx % 3]
        };
        let w0 = if idx % 5 == 0 {
            // Completely arbitrary word (covers invalid/unsupported/extended/system).
            r as u32
        } else if idx % 5 == 1 {
            // Bias toward common opcodes with r0, Rc=1, AA=1, LK=1, invalid update forms.
            let op = common_ops[(r as usize) % common_ops.len()];
            let t = if (r >> 8) & 3 == 0 {
                0
            } else {
                ((r >> 8) & 31) as u32
            };
            let a = match (r >> 13) & 3 {
                0 => 0,
                1 => t,
                _ => ((r >> 15) & 31) as u32,
            };
            let low = ((r >> 20) as u32) & 0xffff;
            (op << 26) | (t << 21) | (a << 16) | low
        } else if idx % 5 == 2 {
            // Bias toward op == 31 with Rc=0/1 and r0 base/source.
            let rc = ((r >> 1) & 1) as u32;
            let t = ((r >> 2) & 31) as u32;
            let a = if (r >> 7) & 3 == 0 {
                0
            } else {
                ((r >> 7) & 31) as u32
            };
            let b = ((r >> 12) & 31) as u32;
            let xo = ((r >> 17) & 1023) as u32;
            (31 << 26) | (t << 21) | (a << 16) | (b << 11) | (xo << 1) | rc
        } else if idx % 5 == 3 {
            // POWER10 prefix words (scalar R=0/1, vector 8LS/8RR, MMA, PNOP, invalid).
            let kind = (r >> 3) & 7;
            let pfx_base = match kind {
                0 => 0x0400_0000u32,
                1 => 0x0410_0000,
                2 => 0x0600_0000,
                3 => 0x0610_0000,
                4 => 0x0500_0000,
                5 => 0x0700_0000,
                6 => 0x0790_0000,
                _ => (1 << 26) | ((r as u32) & 0x03ff_ffff),
            };
            pfx_base | (((r >> 16) as u32) & 0x3_ffff)
        } else {
            // Classic branches (including bdnz, blr, bctr, AA=1, LK=1) & ori/addi/addis/or.
            match (r >> 4) & 7 {
                0 => (14 << 26) | (((r >> 8) as u32) & 0x03ff_ffff),
                1 => (15 << 26) | (((r >> 8) as u32) & 0x03ff_ffff),
                2 => (16 << 26) | (16 << 21) | (((r >> 8) as u32) & 0xfffc) | ((r as u32) & 3),
                3 => (18 << 26) | (((r >> 8) as u32) & 0x03ff_ffff),
                4 => [0x4e80_0020u32, 0x4e80_0420, 0x4c00_012c, 0x6000_0000][(r as usize) & 3],
                5 => {
                    (31 << 26)
                        | (((r >> 8) & 31) as u32) << 21
                        | (((r >> 13) & 31) as u32) << 16
                        | (((r >> 8) & 31) as u32) << 11
                        | (444 << 1)
                }
                _ => (24 << 26) | (((r >> 8) as u32) & 0x03ff_ffff),
            }
        };
        let r2 = next();
        let w1 = if idx % 5 == 3 {
            let sops = [
                14u32, 32, 34, 36, 38, 40, 41, 42, 43, 44, 46, 47, 48, 50, 52, 54, 55, 56, 57, 58,
                59, 60, 61, 62,
            ];
            let sop = sops[(r2 as usize) % sops.len()];
            let t = ((r2 >> 8) & 31) as u32;
            let a = if (r2 >> 13) & 1 == 0 {
                0
            } else {
                ((r2 >> 14) & 31) as u32
            };
            (sop << 26) | (t << 21) | (a << 16) | (((r2 >> 19) as u32) & 0xffff)
        } else {
            r2 as u32
        };
        let mut raw = [0u8; 8];
        if p.options & LITTLE_ENDIAN != 0 {
            raw[..4].copy_from_slice(&w0.to_le_bytes());
            raw[4..].copy_from_slice(&w1.to_le_bytes());
        } else {
            raw[..4].copy_from_slice(&w0.to_be_bytes());
            raw[4..].copy_from_slice(&w1.to_be_bytes());
        }
        check_differential(dec, ip, &raw);
    }
}

#[test]
fn vmx128_records_round_trip() {
    for p in [XENON, PPC32.with_options(VMX128 | LITTLE_ENDIAN)] {
        let dec = CompactDecoder::new(p).unwrap();
        for w in [
            0x1481_141du32, // vaddfp128 v100, v65, v34
            0x1481_14ddu32, // vmaddfp128 v100, v65, v34, v100
            0x1881_135du32, // vpermwi128 v100, v34, 161
            0x1083_28cbu32, // lvx128 v68, r3, r5
            0x7c23_2fecu32, // dcbz128 r3, r5
        ] {
            let raw = if p.options & LITTLE_ENDIAN != 0 {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            };
            check_differential(&dec, 0x1000, &raw);
        }
    }
}
