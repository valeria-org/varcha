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
        LITTLE_ENDIAN | POWER10 | VLE | VMX | VSX | POWER8 | POWER9
    );
    assert_eq!(opt::LITTLE_ENDIAN, LITTLE_ENDIAN);
    assert_eq!(opt::POWER10, POWER10);
    assert_eq!(opt::VLE, VLE);
    assert_eq!(opt::VMX, VMX);
    assert_eq!(opt::VSX, VSX);
    assert_eq!(opt::POWER8, POWER8);
    assert_eq!(opt::POWER9, POWER9);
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
        PPC64.with_options(1 << 7),
        PPC64.with_options(1 << 63),
        PPC64.with_options(VLE),
        PPC32.with_options(VLE | LITTLE_ENDIAN),
        PPC32.with_options(VLE | VMX),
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
        PPC32.with_options(VSX),
        PPC32.with_options(VLE),
        PPC64,
        PPC64.with_options(LITTLE_ENDIAN),
        PPC64.with_options(VMX),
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
    assert_eq!(compact.inst(), inst);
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
    assert_eq!(inst.available(), full.available);
    assert_eq!(inst.is_available(), full.available);
    assert_eq!(inst.operand_count(), full.operands().len());
    assert_eq!(inst.operands(), full.operands);

    let (wire, wlen) = inst.wire_bytes();
    assert_eq!(wlen, bytes.len());
    assert_eq!(&wire[..wlen], bytes);

    let expanded = inst.to_instruction();
    assert_eq!(expanded, inst.expand());
    assert_eq!(expanded, varcha_core::Instruction { bytes: &[], ..full });
    assert_eq!(effects_inst(&inst), full.effects);

    let bits = inst.to_bits();
    assert_eq!(Inst::from_bits(bits), Ok(inst));

    #[cfg(feature = "format")]
    {
        let mut a = String::new();
        let mut b = String::new();
        format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
        format_inst(&inst, varcha_core::Syntax::Default, &mut b).unwrap();
        assert_eq!(a, b);
    }
    #[cfg(feature = "encode")]
    if full.available {
        let mut out = [0u8; 8];
        let n = encode_inst(&inst, &mut out).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(&out[..n], bytes);
        assert_eq!(
            encode_inst(&inst, &mut out[..n - 1]),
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
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 2. Bad canonical tag
    let mut c = bits;
    c[2] ^= 1 << 63;
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 3. Nonzero reserved meta bits (17..23)
    let mut c = bits;
    c[2] |= 1 << (32 + 17);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 4. Invalid length code (3)
    let mut c = bits;
    c[2] |= 0b11 << (32 + 8);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 5. Wrong flow bits
    let mut c = bits;
    c[2] ^= 1 << (32 + 10);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 6. Wrong availability bit
    let mut c = bits;
    c[2] ^= 1 << (32 + 13);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 7. Wrong operand count
    let mut c = bits;
    c[2] ^= 1 << (32 + 14);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 8. Prefixed instruction moved to byte 60 of 64-byte block
    let mut c = bits;
    c[0] = 60;
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 9. Nonzero w1 for 4-byte instruction
    let nop = CompactDecoder::new(PPC64)
        .unwrap()
        .decode_inst(&0x6000_0000u32.to_be_bytes(), 0x1000, true)
        .unwrap();
    let mut c = nop.to_bits();
    c[1] |= 1u64 << 32;
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 10. Noncanonical 16-bit VLE w0 with upper halfword bits set
    let se_blr = CompactDecoder::new(p_vle)
        .unwrap()
        .decode_inst(&[0x00, 0x04], 0x1000, true)
        .unwrap();
    let mut c = se_blr.to_bits();
    c[1] |= 0x1_0000;
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
    // 11. Invalid profile combination (VLE | LITTLE_ENDIAN)
    let mut c = se_blr.to_bits();
    c[2] |= LITTLE_ENDIAN << (32 + 1);
    assert_eq!(Inst::from_bits(c), Err(Error::Invalid));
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
