//! Tests for `opt`, `check_profile`, `CompactDecoder`, `CompactInstruction`,
//! owned 32-byte `Inst`, bit packing validation, and delay-slot `State` round-trips.

use varcha_core::{Error, Instruction, Profile, State, Summary, Target};
use varcha_mips::*;

fn assert_eq_inst_fields(a: &Instruction<'_>, b: &Instruction<'_>) {
    assert_eq!(a.profile, b.profile);
    assert_eq!(a.ip, b.ip);
    assert_eq!(a.advance, b.advance);
    assert_eq!(a.opcode_offset, b.opcode_offset);
    assert_eq!(a.code, b.code);
    assert_eq!(a.mnemonic, b.mnemonic);
    assert_eq!(a.operands, b.operands);
    assert_eq!(a.modifiers, b.modifiers);
    assert_eq!(a.flow, b.flow);
    assert_eq!(a.effects, b.effects);
    assert_eq!(a.available, b.available);
}

#[test]
fn sizes_are_32_bytes() {
    assert_eq!(core::mem::size_of::<CompactInstruction<'_>>(), 32);
    assert_eq!(core::mem::size_of::<Inst>(), 32);
}

#[test]
fn opt_and_check_profile_rules() {
    assert_eq!(opt::DEFAULT, DEFAULT.options);
    assert_eq!(opt::MASK & (1 << 4), 0);
    assert_eq!(opt::MASK & (3 << 13), 0);

    assert_eq!(
        check_profile(Profile::new(Target::Riscv, 32)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        check_profile(Profile::new(Target::Mips, 16)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_extensions(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_extensions_1(1)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_extensions_2(1)),
        Err(Error::Profile)
    );
    // Reserved state bits 4 and 13..=14 must stay rejected.
    for bit in [1u64 << 4, 1 << 13, 1 << 14, 1 << 21, 1 << 63] {
        assert_eq!(check_profile(MIPS32.with_options(bit)), Err(Error::Profile));
    }
    // Incompatible combos.
    assert_eq!(
        check_profile(MIPS64.with_options(MIPS16)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16E2)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16 | MIPS16E2_MT)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16 | R6)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16 | MICROMIPS)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16 | EVA)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(MIPS16 | COP2)),
        Err(Error::Profile)
    );
    assert_eq!(check_profile(MIPS32.with_options(XNP)), Err(Error::Profile));
    assert_eq!(check_profile(MIPS32.with_options(FRE)), Err(Error::Profile));
    assert_eq!(
        check_profile(MIPS32.with_options(R6 | UFR)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(R6 | PAIRED_SINGLE)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(PAIRED_SINGLE)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(NO_FPU | FP64)),
        Err(Error::Profile)
    );
    assert_eq!(
        check_profile(MIPS32.with_options(FP32 | FP64)),
        Err(Error::Profile)
    );
    // Valid profiles.
    assert!(check_profile(MIPS32).is_ok());
    assert!(check_profile(MIPS64).is_ok());
    assert!(
        check_profile(MIPS32.with_options(
            FP64 | PAIRED_SINGLE | UFR | EVA | COP2 | LLB | XPA | TLBINV | BIG_ENDIAN
        ))
        .is_ok()
    );
    assert!(check_profile(MIPS64.with_options(R6 | FRE | XNP | EVA | COP2 | MICROMIPS)).is_ok());
    assert!(check_profile(MIPS32E2_MT).is_ok());
}

#[test]
fn compact_and_inst_errors_match_decode() {
    let cases: &[(Profile, &[u8], u64, State, bool)] = &[
        (MIPS32, &[0, 0], 0x1000, State::default(), false),
        (MIPS32, &[0, 0], 0x1000, State::default(), true),
        (MIPS32, &[0, 0, 0, 0], 0x1002, State::default(), true),
        (MIPS32, &[0, 0, 0, 0], 1u64 << 33, State::default(), true),
        (
            MIPS32,
            &[0, 0, 0, 0],
            0x1000,
            State {
                a: 0xdead,
                b: 0xbeef,
            },
            true,
        ),
        (
            MIPS32.with_options(R6),
            &[0, 0, 0, 0x50],
            0x1000,
            State::default(),
            true,
        ),
        (
            MIPS32.with_options(MICROMIPS),
            &[0],
            0x1000,
            State::default(),
            false,
        ),
        (
            MIPS32.with_options(MICROMIPS),
            &[0, 0],
            0x1000,
            State::default(),
            false,
        ),
        (
            MIPS32.with_options(MICROMIPS),
            &[0, 0],
            0x1000,
            State::default(),
            true,
        ),
        (
            MIPS32.with_options(MIPS16),
            &[0],
            0x1000,
            State::default(),
            false,
        ),
        (
            MIPS32.with_options(MIPS16),
            &[0x00, 0xf0],
            0x1000,
            State::default(),
            false,
        ),
        (
            MIPS32.with_options(MIPS16),
            &[0x00, 0xf0],
            0x1000,
            State::default(),
            true,
        ),
    ];

    for &(p, bytes, ip, state, final_input) in cases {
        let dec = CompactDecoder::new(p).unwrap();
        let want = decode(p, bytes, ip, state, final_input).unwrap_err();
        assert_eq!(dec.scan(bytes, ip, state, 7, final_input), Err(want));
        assert_eq!(dec.read(bytes, ip, state, final_input), Err(want));
        assert_eq!(
            dec.decode_inst_state(bytes, ip, state, final_input),
            Err(want)
        );
    }
}

fn check_roundtrip_pair(p: Profile, ip0: u64, b0: &[u8], b1: &[u8]) {
    let dec = CompactDecoder::new(p).unwrap();
    let (full0, s1) = decode(p, b0, ip0, State::default(), true).unwrap();
    let (v0, vs1) = dec.read(b0, ip0, State::default(), true).unwrap();
    let (sum0, ss1) = dec.scan(b0, ip0, State::default(), 3, true).unwrap();
    let (i0, is1) = dec
        .decode_inst_state(b0, ip0, State::default(), true)
        .unwrap();
    assert_eq!(vs1, s1);
    assert_eq!(ss1, s1);
    assert_eq!(is1, s1);
    assert_eq!(sum0, Summary::from_instruction(&full0, 3));
    assert_eq!(v0.summary(3), sum0);
    assert_eq!(v0.profile(), p);
    assert_eq!(v0.state(), State::default());
    assert_eq!(v0.bytes(), full0.bytes);
    assert_eq!(v0.ip(), ip0);
    assert_eq!(v0.len(), b0.len());
    assert!(!v0.is_empty());
    assert_eq!(v0.advance(), b0.len() as u64);
    assert_eq!(v0.opcode_offset(), 0);
    assert_eq!(v0.code(), full0.code);
    assert_eq!(v0.flow(), full0.flow);
    assert_eq!(v0.is_available(), full0.available);
    assert_eq!(v0.modifiers(), full0.modifiers);
    assert_eq!(v0.mnemonic(), full0.mnemonic);
    assert_eq!(v0.operands(), full0.operands);
    assert_eq!(v0.expand(), full0);
    assert_eq!(v0.inst(), i0);

    // Check follower inside delay slot.
    let ip1 = p.next_ip(ip0, b0.len() as u64);
    let (full1, s2) = decode(p, b1, ip1, s1, true).unwrap();
    let (v1, vs2) = dec.read(b1, ip1, s1, true).unwrap();
    let (sum1, ss2) = dec.scan(b1, ip1, s1, 3 + b0.len(), true).unwrap();
    let (i1, is2) = dec.decode_inst_state(b1, ip1, s1, true).unwrap();
    assert_eq!(vs2, s2);
    assert_eq!(ss2, s2);
    assert_eq!(is2, s2);
    assert_eq!(sum1, Summary::from_instruction(&full1, 3 + b0.len()));
    assert_eq!(v1.summary(3 + b0.len()), sum1);
    assert_eq!(v1.state(), s1);
    assert_eq!(v1.expand(), full1);
    assert_eq!(v1.inst(), i1);

    // Check owned Inst round-trip, to_bits/from_bits, effects_inst, format_inst, encode_inst.
    for (full, inst, st) in [(full0, i0, State::default()), (full1, i1, s1)] {
        assert_eq!(Inst::from_instruction(&full), Ok(inst));
        assert_eq!(inst.profile(), p);
        assert_eq!(inst.state(), st);
        assert_eq!(inst.ip(), full.ip);
        assert_eq!(inst.len(), full.bytes.len());
        assert!(!inst.is_empty());
        assert_eq!(inst.advance(), full.advance);
        assert_eq!(inst.next_ip(), p.next_ip(full.ip, full.advance));
        assert_eq!(inst.code(), full.code);
        assert_eq!(inst.mnemonic(), full.mnemonic);
        assert_eq!(inst.flow(), full.flow);
        assert_eq!(inst.modifiers(), full.modifiers);
        assert_eq!(inst.available(), full.available);
        assert_eq!(inst.is_available(), full.available);
        assert_eq!(inst.operand_count(), full.operands().len());
        assert_eq!(inst.operands(), full.operands);
        let (wire, wlen) = inst.wire_bytes();
        assert_eq!(&wire[..wlen], full.bytes);
        assert!(wire[wlen..].iter().all(|&b| b == 0));
        assert_eq_inst_fields(&inst.to_instruction(), &full);
        assert_eq_inst_fields(&inst.expand(), &full);
        assert_eq!(effects_inst(&inst), full.effects);

        let bits = inst.to_bits();
        assert_eq!(Inst::from_bits(bits), Ok(inst));
        assert_eq!(
            Inst::from_bits([bits[0], bits[1] | (1 << 63), bits[2], bits[3]]),
            Err(Error::Invalid)
        );
        assert_eq!(
            Inst::from_bits([bits[0], bits[1], bits[2], bits[3] | (1u64 << 31)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            Inst::from_bits([bits[0], bits[1], bits[2], bits[3] | (1u64 << 63)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            Inst::from_bits([bits[0], bits[1], bits[2] ^ (1u64 << 32), bits[3]]),
            Err(Error::Invalid)
        );
        if wlen == 2 {
            assert_eq!(
                Inst::from_bits([bits[0], bits[1], bits[2] | (1 << 16), bits[3]]),
                Err(Error::Invalid)
            );
        }

        #[cfg(feature = "format")]
        {
            let mut a = String::new();
            let mut b = String::new();
            format(&full, varcha_core::Syntax::Default, &mut a).unwrap();
            format_inst(&inst, varcha_core::Syntax::Default, &mut b).unwrap();
            assert_eq!(a, b);
        }
        #[cfg(feature = "encode")]
        {
            let mut out = [0u8; 4];
            if inst.is_available() && inst.modifiers() & (UNPREDICTABLE | PAIR_UNPREDICTABLE) == 0 {
                assert_eq!(encode_inst(&inst, &mut out), Ok(wlen));
                assert_eq!(&out[..wlen], full.bytes);
            }
        }
    }
}

#[test]
fn delay_slot_roundtrips_all_domains() {
    // Standard MIPS32 normal and likely delay slots (including wraparound IP).
    let beql = [0x01, 0x00, 0x22, 0x50];
    let beq = [0x01, 0x00, 0x22, 0x10];
    let addiu = [0x01, 0x00, 0x02, 0x24];
    check_roundtrip_pair(MIPS32, 0x1000, &beq, &addiu);
    check_roundtrip_pair(MIPS32, 0x1000, &beql, &addiu);
    check_roundtrip_pair(MIPS32, 0xffff_fffc, &beql, &addiu);

    // microMIPS 16-bit branch (b16) -> 16-bit slot (li16 $v0, 1).
    let um = MIPS32.with_options(MICROMIPS);
    let b16 = 0xcc02u16.to_le_bytes();
    let li16 = 0xed01u16.to_le_bytes();
    check_roundtrip_pair(um, 0x1000, &b16, &li16);

    // microMIPS 32-bit jals (SLOT16) -> 16-bit slot (li16).
    let jals = [0x02, 0x74, 0x04, 0x00];
    check_roundtrip_pair(um, 0x1002, &jals, &li16);

    // microMIPS 32-bit jal (SLOT32) -> 32-bit slot (addiu $v0, $0, 1).
    let jal = [0x02, 0xf4, 0x04, 0x00];
    let um_addiu = [0x40, 0x30, 0x01, 0x00];
    check_roundtrip_pair(um, 0x1002, &jal, &um_addiu);

    // MIPS16e 4-byte JAL -> 2-byte LwPc inside delay slot (PC-relative base uses jump IP & !3).
    let m16 = MIPS32.with_options(MIPS16);
    let m16_jal = [0x00, 0x18, 0x10, 0x00];
    let m16_lwpc = 0xb201u16.to_le_bytes(); // lw $v0, 4($pc)
    let (j, s) = decode(m16, &m16_jal, 0x1002, State::default(), true).unwrap();
    assert_ne!(j.modifiers & (DELAYED | SLOT16), 0);
    assert_ne!(s, State::default());
    check_roundtrip_pair(m16, 0x1002, &m16_jal, &m16_lwpc);

    // Verify LwPc operand inside slot actually resolves from 0x1002 & !3 = 0x1000 (not 0x1006).
    let dec = CompactDecoder::new(m16).unwrap();
    let (v, _) = dec.read(&m16_lwpc, 0x1006, s, true).unwrap();
    let expected_target = (0x1002u64 & !3) + 4;
    assert_eq!(
        v.expand().operands[1],
        varcha_core::Operand::Mem(varcha_core::Memory {
            width: 32,
            target: Some(expected_target),
            ..Default::default()
        })
    );
    assert_eq!(v.inst().operands()[1], v.expand().operands[1]);
}

#[test]
fn inst_from_synthetic_and_unavailable_records() {
    let p = MIPS32;
    let mut syn = Instruction::new(p, 0x2000, &[], 9 << 26, "addiu");
    syn.advance = 4;
    syn.operands[0] = varcha_core::Operand::Reg(2);
    syn.operands[1] = varcha_core::Operand::Reg(0);
    syn.operands[2] = varcha_core::Operand::Signed(42);
    #[cfg(feature = "encode")]
    {
        let inst = Inst::from_instruction(&syn).unwrap();
        assert_eq!(inst.len(), 4);
        assert_eq!(inst.operands(), syn.operands);
        assert_eq!(inst.mnemonic(), "addiu");
        let (wire, n) = inst.wire_bytes();
        assert_eq!(n, 4);
        assert_eq!(&wire, &[42, 0, 2, 0x24]);
    }
    #[cfg(not(feature = "encode"))]
    {
        assert_eq!(Inst::from_instruction(&syn), Err(Error::Unsupported));
    }

    // Decoded unavailable instruction (e.g., FPU op with NO_FPU) packs cleanly.
    let no_fpu = MIPS32.with_options(NO_FPU);
    let add_s = 0x4602_0800u32.to_le_bytes();
    let (unavail, _) = decode(no_fpu, &add_s, 0x1000, State::default(), true).unwrap();
    assert!(!unavail.available);
    let packed = Inst::from_instruction(&unavail).unwrap();
    assert!(!packed.is_available());
    assert_eq!(Inst::from_bits(packed.to_bits()), Ok(packed));
    #[cfg(feature = "encode")]
    assert_eq!(encode_inst(&packed, &mut [0u8; 4]), Err(Error::Profile));

    // Reject inconsistent slot modifiers without SLOT.
    let mut bad = unavail;
    bad.modifiers |= ANNUL_ON_FALSE;
    assert_eq!(Inst::from_instruction(&bad), Err(Error::Context));
}

#[test]
fn decode_inst_default_state() {
    let dec = CompactDecoder::new(MIPS32).unwrap();
    let bytes = 0x2402_0fa1u32.to_le_bytes(); // addiu $2, $0, 4001
    let inst = dec.decode_inst(&bytes, 0x1000, true).unwrap();
    assert_eq!(inst.mnemonic(), "addiu");
    assert_eq!(inst.state(), State::default());
    assert_eq!(inst.len(), 4);
}
