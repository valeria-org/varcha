#![cfg(feature = "asm")]

use varcha_arm::{
    A32, A32_R, AES, Addressing, CRC32, FP16, M_FP, M_FP64, M_PROFILE, MVE, PMULL, SHA1, SHA256,
    THUMB, THUMB_R, crypto, decode, encode, mstate, mve, select, select_with, status, thumb16, vfp,
};
use varcha_core::Operand::{Imm, Index, Mem, Reg, Target as To};
use varcha_core::{Error, Instruction, Memory, Operand, Profile, State};

fn mem(base: u16, displacement: i64, width: u16) -> Memory {
    Memory {
        base,
        displacement,
        width,
        ..Memory::default()
    }
}

fn mem_idx(base: u16, index: u16, width: u16, scale: u8) -> Memory {
    Memory {
        base,
        index,
        scale,
        width,
        ..Memory::default()
    }
}

fn mem_lit(target: u64, width: u16) -> Memory {
    Memory {
        base: 15,
        width,
        target: Some(target),
        ..Memory::default()
    }
}

fn roundtrip(
    p: Profile,
    ip: u64,
    name: &str,
    args: &[Operand<'_>],
    cc: Option<u8>,
    addressing: Addressing,
) -> (Instruction<'static>, usize) {
    let i = select_with(p, ip, name, args, cc, addressing)
        .unwrap_or_else(|e| panic!("{name} ({p:?}, ip={ip:#x}, cc={cc:?}, {addressing:?}): {e:?}"));
    assert!(i.bytes.is_empty(), "{name}: expected empty bytes");
    assert!(i.available, "{name}: expected available=true");
    let mut out = [0u8; 4];
    let n = encode(&i, ip, &mut out).unwrap_or_else(|e| panic!("{name}: encode failed: {e:?}"));
    assert!(n == 2 || n == 4, "{name}: unexpected len {n}");
    assert_eq!(i.advance as usize, n, "{name}: advance mismatch");
    let (decoded, _) = decode(p, &out[..n], ip, State::default(), true)
        .unwrap_or_else(|e| panic!("{name}: decode failed for {:02x?}: {e:?}", &out[..n]));
    assert!(decoded.available, "{name}: decoded unavailable");
    assert_eq!(decoded.code, i.code, "{name}: code mismatch");
    assert_eq!(
        decoded.operands(),
        i.operands(),
        "{name}: operands mismatch"
    );
    assert_eq!(
        decoded.effects.written, i.effects.written,
        "{name}: written flags mismatch"
    );
    assert_eq!(decoded.modifiers, i.modifiers, "{name}: modifiers mismatch");
    assert_eq!(decoded.mnemonic, i.mnemonic, "{name}: mnemonic mismatch");
    let (i2, n2) = (select_with(p, ip, name, args, cc, addressing).unwrap(), n);
    assert_eq!(i2.code, i.code);
    (i, n2)
}

#[test]
fn a32_and_thumb_branches() {
    // A32 condition spellings and explicit cc.
    let (beq, n) = roundtrip(A32, 0x1000, "b.eq", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (beq2, _) = roundtrip(A32, 0x1000, "BEQ", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(beq.code, beq2.code);
    let (bhs, _) = roundtrip(A32, 0x1000, "b.hs", &[To(0x1020)], None, Addressing::Plain);
    let (bcs, _) = roundtrip(A32, 0x1000, "bcs", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(bhs.modifiers, bcs.modifiers);
    let (blo, _) = roundtrip(A32, 0x1000, "b.lo", &[To(0x1020)], None, Addressing::Plain);
    let (bcc, _) = roundtrip(A32, 0x1000, "bcc", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(blo.modifiers, bcc.modifiers);
    roundtrip(A32, 0x1000, "b", &[To(0x1020)], Some(1), Addressing::Plain);
    roundtrip(A32, 0x1000, "bl", &[To(0x1040)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "bl", &[To(0x1040)], Some(1), Addressing::Plain);
    roundtrip(A32, 0x1000, "bx", &[Reg(14)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "blx", &[Reg(0)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "blx", &[To(0x1022)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "bxj", &[Reg(3)], None, Addressing::Plain);

    // Reject conflicting double condition.
    assert_eq!(
        select(A32, 0x1000, "b.eq", &[To(0x1020)], Some(0)),
        Err(Error::Operand)
    );
    assert_eq!(
        select(A32, 0x1000, "bne", &[To(0x1020)], Some(1)),
        Err(Error::Operand)
    );
    // Reject .n/.w on A32.
    assert_eq!(
        select(A32, 0x1000, "b.w", &[To(0x1020)], None),
        Err(Error::Unsupported)
    );
    assert_eq!(
        select(A32, 0x1000, "b.n", &[To(0x1020)], None),
        Err(Error::Unsupported)
    );

    // Thumb narrow, auto-widening, and forced .n/.w.
    let (_, n) = roundtrip(THUMB, 0x1000, "b", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(n, 2);
    let (_, n) = roundtrip(THUMB, 0x1000, "b.w", &[To(0x1020)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (_, n) = roundtrip(THUMB, 0x1000, "b", &[To(0x2000)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "b.eq",
        &[To(0x1020)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "beq.w",
        &[To(0x1020)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "b.le",
        &[To(0x1400)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    assert_eq!(
        select(THUMB, 0x1000, "b.eq.n", &[To(0x1400)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(THUMB, 0x1000, "b.eq", &[To(0x1020)], Some(0)),
        Err(Error::Operand)
    );
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "b",
        &[To(0x1020)],
        Some(1),
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(THUMB, 0x1000, "bl", &[To(0x1040)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (_, n) = roundtrip(THUMB, 0x1000, "bx", &[Reg(14)], None, Addressing::Plain);
    assert_eq!(n, 2);
    let (_, n) = roundtrip(THUMB, 0x1000, "blx", &[Reg(2)], None, Addressing::Plain);
    assert_eq!(n, 2);
    let (_, n) = roundtrip(THUMB, 0x1000, "blx", &[To(0x1040)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (_, n) = roundtrip(THUMB, 0x1000, "bxj", &[Reg(2)], None, Addressing::Plain);
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "cbz",
        &[Reg(0), To(0x1010)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "cbnz",
        &[Reg(1), To(0x1010)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    roundtrip(
        THUMB,
        0x1000,
        "tbb",
        &[Mem(mem_idx(15, 0, 8, 1))],
        None,
        Addressing::Plain,
    );
    roundtrip(
        THUMB,
        0x1000,
        "tbh",
        &[Mem(mem_idx(2, 3, 16, 2))],
        None,
        Addressing::Plain,
    );
    assert_eq!(
        select(A32, 0x1000, "cbz", &[Reg(0), To(0x1010)], None),
        Err(Error::Profile)
    );
    assert_eq!(
        select(A32, 0x1000, "tbb", &[Mem(mem_idx(15, 0, 8, 1))], None),
        Err(Error::Profile)
    );

    // Armv8.0-M Baseline widens B but rejects wide conditional branch.
    let base = THUMB
        .with_options(M_PROFILE)
        .with_extensions_1(thumb16::BASELINE);
    let (_, n) = roundtrip(base, 0x1000, "b", &[To(0x2000)], None, Addressing::Plain);
    assert_eq!(n, 4);
    assert_eq!(
        select(base, 0x1000, "b.eq", &[To(0x1400)], None),
        Err(Error::Range)
    );
    assert_eq!(
        select(base, 0x1000, "b.eq.w", &[To(0x1020)], None),
        Err(Error::Profile)
    );

    // Thumb rejects condition on non-branch outside IT.
    assert_eq!(
        select(THUMB, 0x1000, "nop", &[], Some(0)),
        Err(Error::Operand)
    );
    assert_eq!(
        select(THUMB, 0x1000, "add", &[Reg(0), Reg(1), Imm(4)], Some(1)),
        Err(Error::Operand)
    );
}

#[test]
fn thumb_alu_flags_and_widths() {
    // Flag-setting spellings select narrow encodings when legal.
    for (name, args, expect_len) in [
        ("adds", &[Reg(0), Reg(1), Imm(3)][..], 2),
        ("adds", &[Reg(0), Imm(42)][..], 2),
        ("adds", &[Reg(0), Reg(1), Reg(2)][..], 2),
        ("adds", &[Reg(0), Reg(1), Imm(100)][..], 4),
        ("adds.w", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("subs", &[Reg(0), Reg(1), Imm(3)][..], 2),
        ("subs", &[Reg(0), Imm(42)][..], 2),
        ("subs", &[Reg(0), Reg(1), Reg(2)][..], 2),
        ("movs", &[Reg(0), Imm(5)][..], 2),
        ("movs", &[Reg(0), Reg(1)][..], 2),
        ("movs.w", &[Reg(0), Imm(5)][..], 4),
        ("ands", &[Reg(0), Reg(1)][..], 2),
        ("eors", &[Reg(0), Reg(1)][..], 2),
        ("orrs", &[Reg(0), Reg(1)][..], 2),
        ("bics", &[Reg(0), Reg(1)][..], 2),
        ("mvns", &[Reg(0), Reg(1)][..], 2),
        ("adcs", &[Reg(0), Reg(1)][..], 2),
        ("sbcs", &[Reg(0), Reg(1)][..], 2),
        ("rsbs", &[Reg(0), Reg(1), Imm(0)][..], 2),
        ("lsls", &[Reg(0), Reg(1), Imm(3)][..], 2),
        ("lsrs", &[Reg(0), Reg(1), Imm(3)][..], 2),
        ("asrs", &[Reg(0), Reg(1), Imm(3)][..], 2),
        ("lsls", &[Reg(0), Reg(1)][..], 2),
        ("rors", &[Reg(0), Reg(1)][..], 2),
        ("muls", &[Reg(0), Reg(1), Reg(0)][..], 2),
        ("cmp", &[Reg(0), Imm(5)][..], 2),
        ("cmp", &[Reg(0), Reg(1)][..], 2),
        ("cmp", &[Reg(8), Reg(1)][..], 2),
        ("cmn", &[Reg(0), Reg(1)][..], 2),
        ("tst", &[Reg(0), Reg(1)][..], 2),
        ("teq", &[Reg(0), Imm(5)][..], 4),
    ] {
        let (i, n) = roundtrip(THUMB, 0x1000, name, args, None, Addressing::Plain);
        assert_eq!(n, expect_len, "{name} {args:?}");
        assert_ne!(i.effects.written, 0, "{name} {args:?} must write flags");
    }

    // Non-flag-setting spellings MUST NOT select a flag-setting narrow form.
    for (name, args, expect_len) in [
        ("add", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("sub", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("mov", &[Reg(0), Imm(5)][..], 4),
        ("add", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("sub", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("and", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("eor", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("orr", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("bic", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("orn", &[Reg(0), Reg(1), Imm(5)][..], 4),
        ("mvn", &[Reg(0), Reg(1)][..], 4),
        ("adc", &[Reg(0), Reg(1), Imm(1)][..], 4),
        ("sbc", &[Reg(0), Reg(1), Imm(1)][..], 4),
        ("rsb", &[Reg(0), Reg(1), Imm(0)][..], 4),
        ("lsl", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("lsr", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("asr", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("ror", &[Reg(0), Reg(1), Imm(3)][..], 4),
        ("rrx", &[Reg(0), Reg(1)][..], 4),
        ("lsl", &[Reg(0), Reg(1), Reg(2)][..], 4),
        ("add", &[Reg(0), Reg(1), Imm(1000)][..], 4),
        ("sub", &[Reg(0), Reg(1), Imm(1000)][..], 4),
        ("mov", &[Reg(0), Imm(1000)][..], 4),
        ("addw", &[Reg(0), Reg(1), Imm(1000)][..], 4),
        ("subw", &[Reg(0), Reg(1), Imm(1000)][..], 4),
        ("movw", &[Reg(0), Imm(0x1234)][..], 4),
        ("movt", &[Reg(0), Imm(0x5678)][..], 4),
        // Genuinely non-flag-setting narrow encodings:
        ("mov", &[Reg(0), Reg(1)][..], 2),
        ("add", &[Reg(8), Reg(1)][..], 2),
        ("add", &[Reg(0), Reg(13), Imm(16)][..], 2),
        ("add", &[Reg(13), Imm(16)][..], 2),
        ("sub", &[Reg(13), Imm(16)][..], 2),
        ("adr", &[Reg(0), To(0x1010)][..], 2),
        ("adr", &[Reg(0), To(0x0ff0)][..], 4),
        ("adr.w", &[Reg(0), To(0x1010)][..], 4),
        ("add", &[Reg(13), Reg(13), Imm(16)][..], 4),
    ] {
        let (i, n) = roundtrip(THUMB, 0x1000, name, args, None, Addressing::Plain);
        assert_eq!(n, expect_len, "{name} {args:?}");
        assert_eq!(i.effects.written, 0, "{name} {args:?} must preserve flags");
    }

    // Forcing .n on non-S ALU that only has flag-setting narrow form fails.
    assert_eq!(
        select(THUMB, 0x1000, "add.n", &[Reg(0), Reg(1), Imm(3)], None),
        Err(Error::Operand)
    );
    assert_eq!(
        select(THUMB, 0x1000, "mov.n", &[Reg(0), Imm(5)], None),
        Err(Error::Operand)
    );
    assert_eq!(
        select(THUMB, 0x1000, "sub.n", &[Reg(0), Reg(1), Reg(2)], None),
        Err(Error::Operand)
    );
    // M-profile allows add/sub sp imm and plain wide ALU.
    let m = THUMB.with_options(M_PROFILE);
    let (i, n) = roundtrip(
        m,
        0x1000,
        "add",
        &[Reg(13), Reg(13), Imm(16)],
        None,
        Addressing::Plain,
    );
    assert_eq!((n, i.effects.written), (4, 0));
    let (i, n) = roundtrip(
        m,
        0x1000,
        "add",
        &[Reg(13), Imm(16)],
        None,
        Addressing::Plain,
    );
    assert_eq!((n, i.effects.written), (2, 0));
    let (i, n) = roundtrip(
        m,
        0x1000,
        "add",
        &[Reg(0), Reg(1), Imm(3)],
        None,
        Addressing::Plain,
    );
    assert_eq!((n, i.effects.written), (4, 0));
}

#[test]
fn a32_alu_shifts_and_media() {
    for (name, args, cc, flags) in [
        ("add", &[Reg(0), Reg(1), Imm(0x100)][..], None, false),
        ("adds", &[Reg(0), Reg(1), Reg(2)][..], Some(1), true),
        (
            "sub",
            &[Reg(0), Reg(1), Reg(2), Imm(0), Imm(2)][..],
            None,
            false,
        ),
        (
            "orr",
            &[Reg(0), Reg(1), Reg(2), Imm(3), Reg(3)][..],
            None,
            false,
        ),
        ("mov", &[Reg(0), Reg(2), Imm(3), Imm(0)][..], None, false),
        ("cmp", &[Reg(0), Imm(42)][..], None, true),
        ("teq", &[Reg(0), Reg(1)][..], None, true),
        ("tst", &[Reg(0), Imm(0xff)][..], None, true),
        ("cmn", &[Reg(0), Reg(1)][..], None, true),
        ("lsl", &[Reg(0), Reg(1), Imm(4)][..], None, false),
        ("lsrs", &[Reg(0), Reg(1), Reg(2)][..], None, true),
        ("asr", &[Reg(0), Reg(1), Imm(32)][..], None, false),
        ("ror", &[Reg(0), Reg(1), Imm(8)][..], None, false),
        ("rrx", &[Reg(0), Reg(1)][..], None, false),
        ("rrxs", &[Reg(0), Reg(1)][..], None, true),
        ("movw", &[Reg(0), Imm(0x1234)][..], None, false),
        ("movt", &[Reg(0), Imm(0x5678)][..], None, false),
        ("adr", &[Reg(0), To(0x1020)][..], Some(0), false),
        ("muls", &[Reg(0), Reg(1), Reg(2)][..], None, true),
        ("mlas", &[Reg(0), Reg(1), Reg(2), Reg(3)][..], None, true),
        ("umulls", &[Reg(0), Reg(1), Reg(2), Reg(3)][..], None, true),
    ] {
        let (i, n) = roundtrip(A32, 0x1000, name, args, cc, Addressing::Plain);
        assert_eq!(n, 4);
        assert_eq!(i.effects.written != 0, flags, "{name} flags");
    }

    // Media: A32 and Thumb (with narrow preference for rev/rev16/revsh/sxt*/uxt*).
    roundtrip(
        A32,
        0x1000,
        "sadd16",
        &[Reg(0), Reg(1), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "ssat",
        &[Reg(1), Imm(7), Reg(2), Imm(2), Imm(32)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "ubfx",
        &[Reg(0), Reg(1), Imm(4), Imm(8)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "bfi",
        &[Reg(0), Reg(1), Imm(4), Imm(8)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "bfc",
        &[Reg(0), Imm(4), Imm(8)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "sdiv",
        &[Reg(0), Reg(1), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "udiv",
        &[Reg(0), Reg(1), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "clz",
        &[Reg(0), Reg(1)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "rbit",
        &[Reg(0), Reg(1)],
        None,
        Addressing::Plain,
    );
    for m in ["rev", "rev16", "revsh", "sxth", "sxtb", "uxth", "uxtb"] {
        let (_, n) = roundtrip(THUMB, 0x1000, m, &[Reg(0), Reg(1)], None, Addressing::Plain);
        assert_eq!(n, 2, "{m} should prefer narrow");
        let (_, n) = roundtrip(THUMB, 0x1000, m, &[Reg(8), Reg(1)], None, Addressing::Plain);
        assert_eq!(n, 4, "{m} with high reg should use wide");
        let wide_name = format!("{m}.w");
        let (_, n) = roundtrip(
            THUMB,
            0x1000,
            &wide_name,
            &[Reg(0), Reg(1)],
            None,
            Addressing::Plain,
        );
        assert_eq!(n, 4, "{wide_name} should force wide");
    }
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "sxth",
        &[Reg(0), Reg(1), Imm(8)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    roundtrip(
        THUMB,
        0x1000,
        "mul",
        &[Reg(0), Reg(1), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        THUMB,
        0x1000,
        "sdiv",
        &[Reg(0), Reg(1), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        THUMB,
        0x1000,
        "pkhbt",
        &[Reg(0), Reg(1), Reg(2), Imm(4)],
        None,
        Addressing::Plain,
    );
}

#[test]
fn control_barriers_and_traps() {
    for name in [
        "nop", "yield", "wfe", "wfi", "sev", "sevl", "esb", "tsb", "csdb", "clrbhb", "sb", "clrex",
        "eret", "ssbb", "pssbb",
    ] {
        roundtrip(A32, 0x1000, name, &[], None, Addressing::Plain);
    }
    for name in ["dmb", "dsb", "isb"] {
        roundtrip(A32, 0x1000, name, &[], None, Addressing::Plain);
        roundtrip(A32, 0x1000, name, &[Imm(15)], None, Addressing::Plain);
        roundtrip(THUMB, 0x1000, name, &[], None, Addressing::Plain);
        roundtrip(THUMB, 0x1000, name, &[Imm(11)], None, Addressing::Plain);
    }
    roundtrip(A32, 0x1000, "dbg", &[Imm(5)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "hint", &[Imm(10)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "setend", &[Imm(1)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "setpan", &[Imm(1)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "cps", &[Imm(19)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "cpsie", &[Imm(2)], None, Addressing::Plain);
    roundtrip(
        A32,
        0x1000,
        "cpsid",
        &[Imm(2), Imm(19)],
        None,
        Addressing::Plain,
    );
    roundtrip(A32, 0x1000, "hlt", &[Imm(0x1234)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "hvc", &[Imm(0x1234)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "smc", &[Imm(3)], None, Addressing::Plain);
    roundtrip(
        A32,
        0x1000,
        "svc",
        &[Imm(0x123456)],
        None,
        Addressing::Plain,
    );
    roundtrip(A32, 0x1000, "bkpt", &[Imm(0x1234)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "udf", &[Imm(0x1234)], None, Addressing::Plain);

    // Thumb narrow vs wide hints/traps.
    for name in ["nop", "yield", "wfe", "wfi", "sev", "sevl"] {
        let (_, n) = roundtrip(THUMB, 0x1000, name, &[], None, Addressing::Plain);
        assert_eq!(n, 2, "{name}");
        let wname = format!("{name}.w");
        let (_, n) = roundtrip(THUMB, 0x1000, &wname, &[], None, Addressing::Plain);
        assert_eq!(n, 4, "{wname}");
    }
    let (_, n) = roundtrip(THUMB, 0x1000, "udf", &[Imm(7)], None, Addressing::Plain);
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "udf",
        &[Imm(0x1234)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    let (_, n) = roundtrip(THUMB, 0x1000, "svc", &[Imm(5)], None, Addressing::Plain);
    assert_eq!(n, 2);
    let (_, n) = roundtrip(THUMB, 0x1000, "bkpt", &[Imm(9)], None, Addressing::Plain);
    assert_eq!(n, 2);
    roundtrip(THUMB, 0x1000, "dcps1", &[], None, Addressing::Plain);
    roundtrip(THUMB, 0x1000, "dcps2", &[], None, Addressing::Plain);
    roundtrip(THUMB, 0x1000, "dcps3", &[], None, Addressing::Plain);
    roundtrip(THUMB, 0x1000, "cpsie", &[Imm(2)], None, Addressing::Plain);
    roundtrip(THUMB, 0x1000, "cpsie.w", &[Imm(2)], None, Addressing::Plain);
    roundtrip(
        THUMB,
        0x1000,
        "cpsid",
        &[Imm(2), Imm(19)],
        None,
        Addressing::Plain,
    );

    // R-profile DFB.
    roundtrip(A32_R, 0x1000, "dfb", &[], None, Addressing::Plain);
    roundtrip(THUMB_R, 0x1000, "dfb", &[], None, Addressing::Plain);
    assert_eq!(select(A32, 0x1000, "dfb", &[], None), Err(Error::Profile));

    // M-profile mainline control (Security + PACBTI + Main).
    let m_ext = THUMB
        .with_options(M_PROFILE)
        .with_extensions_1(status::SECURITY | status::PACBTI | mve::MAIN);
    for (name, args) in [
        ("sg", &[][..]),
        ("bti", &[][..]),
        ("tt", &[Reg(0), Reg(1)][..]),
        ("clrm", &[Imm(0x000f)][..]),
        ("bxns", &[Reg(14)][..]),
        ("blxns", &[Reg(0)][..]),
        ("pac", &[Reg(12), Reg(14), Reg(13)][..]),
        ("aut", &[Reg(12), Reg(14), Reg(13)][..]),
    ] {
        roundtrip(m_ext, 0x1000, name, args, None, Addressing::Plain);
    }
    assert_eq!(
        select(
            THUMB.with_options(M_PROFILE),
            0x1000,
            "tta",
            &[Reg(0), Reg(1)],
            None
        ),
        Err(Error::Profile)
    );
}

#[test]
fn transfers_addressing_and_literals() {
    // Reject Addressing::Index on A32/T32.
    assert_eq!(
        select_with(
            A32,
            0x1000,
            "ldr",
            &[Reg(0), Mem(mem(1, 4, 32))],
            None,
            Addressing::Index(varcha_arm::load::Extend::Lsl, false),
        ),
        Err(Error::Operand)
    );
    assert_eq!(
        select_with(
            THUMB,
            0x1000,
            "ldr",
            &[Reg(0), Mem(mem(1, 4, 32))],
            None,
            Addressing::Index(varcha_arm::load::Extend::Lsl, false),
        ),
        Err(Error::Operand)
    );

    // Single, pair, and literal transfers on A32 & Thumb.
    for (name, width) in [
        ("ldr", 32),
        ("ldrb", 8),
        ("ldrh", 16),
        ("ldrsb", 8),
        ("ldrsh", 16),
        ("str", 32),
        ("strb", 8),
        ("strh", 16),
    ] {
        roundtrip(
            A32,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            A32,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::PreIndex,
        );
        roundtrip(
            A32,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, -4, width))],
            None,
            Addressing::PostIndex,
        );
        roundtrip(
            A32,
            0x1000,
            name,
            &[Reg(0), Mem(mem_idx(1, 2, width, 1))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            THUMB,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            THUMB,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::PreIndex,
        );
        roundtrip(
            THUMB,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, -4, width))],
            None,
            Addressing::PostIndex,
        );
        roundtrip(
            THUMB,
            0x1000,
            name,
            &[Reg(0), Mem(mem_idx(1, 2, width, 1))],
            None,
            Addressing::Plain,
        );
    }
    // Literal Operand::Target (including ip=0, Target(0) used by Assembler::literal).
    roundtrip(A32, 0, "ldr", &[Reg(0), To(0)], None, Addressing::Plain);
    roundtrip(THUMB, 0, "ldr", &[Reg(0), To(0)], None, Addressing::Plain);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldr",
        &[Reg(0), To(0x1010)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldr.w",
        &[Reg(0), To(0x1010)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldr",
        &[Reg(0), Mem(mem_lit(0x0ff0, 32))],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    roundtrip(
        A32,
        0x1000,
        "ldr",
        &[Reg(0), Mem(mem_lit(0x1020, 32))],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "ldrd",
        &[Reg(0), Reg(1), Mem(mem(2, 8, 64))],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "strd",
        &[Reg(0), Reg(1), Mem(mem(2, 8, 64))],
        None,
        Addressing::PreIndex,
    );
    roundtrip(
        THUMB,
        0x1000,
        "ldrd",
        &[Reg(0), Reg(1), Mem(mem(2, 8, 64))],
        None,
        Addressing::PostIndex,
    );
    roundtrip(
        THUMB,
        0x1000,
        "ldrd",
        &[Reg(0), Reg(1), To(0x1020)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "ldrd",
        &[Reg(0), Reg(1), To(0x1020)],
        None,
        Addressing::Plain,
    );

    // Unprivileged transfers.
    for (name, width) in [
        ("ldrt", 32),
        ("ldrbt", 8),
        ("ldrht", 16),
        ("ldrsbt", 8),
        ("ldrsht", 16),
        ("strt", 32),
        ("strbt", 8),
        ("strht", 16),
    ] {
        roundtrip(
            A32,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            THUMB,
            0x1000,
            name,
            &[Reg(0), Mem(mem(1, 4, width))],
            None,
            Addressing::Plain,
        );
    }

    // Block and return-state transfers.
    roundtrip(A32, 0x1000, "push", &[Imm(0x400f)], None, Addressing::Plain);
    roundtrip(A32, 0x1000, "pop", &[Imm(0x800f)], None, Addressing::Plain);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "push",
        &[Imm(0x400f)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "push",
        &[Imm(1 << 8)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "pop",
        &[Imm(0x800f)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "pop",
        &[Imm(1 << 8)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    for m in [
        "ldm", "ldmia", "ldmfd", "ldmdb", "ldmea", "ldmda", "ldmfa", "ldmib", "ldmed", "stm",
        "stmia", "stmea", "stmdb", "stmfd", "stmda", "stmed", "stmib", "stmfa",
    ] {
        roundtrip(
            A32,
            0x1000,
            m,
            &[Reg(0), Imm(0b110)],
            None,
            Addressing::Plain,
        );
    }
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldm",
        &[Reg(0), Imm(0b011)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldm",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::PostIndex,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "ldm",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "stm",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::PostIndex,
    );
    assert_eq!(n, 2);
    let (_, n) = roundtrip(
        THUMB,
        0x1000,
        "stm",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::Plain,
    );
    assert_eq!(n, 4);
    roundtrip(
        THUMB,
        0x1000,
        "ldmdb",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::PreIndex,
    );
    roundtrip(
        THUMB,
        0x1000,
        "stmdb",
        &[Reg(0), Imm(0b110)],
        None,
        Addressing::PreIndex,
    );
    assert_eq!(
        select_with(
            A32,
            0x1000,
            "ldmia",
            &[Reg(0), Imm(0b110)],
            None,
            Addressing::PreIndex
        ),
        Err(Error::Operand)
    );
    roundtrip(A32, 0x1000, "rfeia", &[Reg(0)], None, Addressing::PostIndex);
    roundtrip(A32, 0x1000, "rfedb", &[Reg(0)], None, Addressing::Plain);
    roundtrip(THUMB, 0x1000, "rfeia", &[Reg(0)], None, Addressing::Plain);
    roundtrip(
        THUMB,
        0x1000,
        "rfedb",
        &[Reg(0)],
        None,
        Addressing::PreIndex,
    );
    roundtrip(
        A32,
        0x1000,
        "srsia",
        &[Reg(13), Imm(19)],
        None,
        Addressing::PostIndex,
    );
    roundtrip(
        THUMB,
        0x1000,
        "srsdb",
        &[Reg(13), Imm(19)],
        None,
        Addressing::PreIndex,
    );
}

#[test]
fn prefetch_atomic_status_crypto_vfp_and_m_profile() {
    // Prefetch.
    for p in [A32, THUMB] {
        roundtrip(
            p,
            0x1000,
            "pld",
            &[Mem(mem(1, 16, 0))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "pldw",
            &[Mem(mem(1, 16, 0))],
            None,
            Addressing::Plain,
        );
        roundtrip(p, 0x1000, "pli", &[To(0x1020)], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "pld",
            &[Mem(mem_idx(1, 2, 0, 1)), Imm(0), Imm(2)],
            None,
            Addressing::Plain,
        );
    }

    // Atomics & exclusives.
    for (name, args) in [
        ("lda", &[Reg(0), Mem(mem(1, 0, 32))][..]),
        ("ldab", &[Reg(0), Mem(mem(1, 0, 8))][..]),
        ("ldah", &[Reg(0), Mem(mem(1, 0, 16))][..]),
        ("stl", &[Reg(0), Mem(mem(1, 0, 32))][..]),
        ("stlb", &[Reg(0), Mem(mem(1, 0, 8))][..]),
        ("stlh", &[Reg(0), Mem(mem(1, 0, 16))][..]),
        ("ldrex", &[Reg(0), Mem(mem(1, 0, 32))][..]),
        ("ldrexb", &[Reg(0), Mem(mem(1, 0, 8))][..]),
        ("ldrexh", &[Reg(0), Mem(mem(1, 0, 16))][..]),
        ("ldrexd", &[Reg(0), Reg(1), Mem(mem(2, 0, 64))][..]),
        ("strex", &[Reg(2), Reg(0), Mem(mem(1, 0, 32))][..]),
        ("strexb", &[Reg(2), Reg(0), Mem(mem(1, 0, 8))][..]),
        ("strexh", &[Reg(2), Reg(0), Mem(mem(1, 0, 16))][..]),
        ("strexd", &[Reg(3), Reg(0), Reg(1), Mem(mem(2, 0, 64))][..]),
        ("ldaex", &[Reg(0), Mem(mem(1, 0, 32))][..]),
        ("ldaexb", &[Reg(0), Mem(mem(1, 0, 8))][..]),
        ("ldaexh", &[Reg(0), Mem(mem(1, 0, 16))][..]),
        ("ldaexd", &[Reg(0), Reg(1), Mem(mem(2, 0, 64))][..]),
        ("stlex", &[Reg(2), Reg(0), Mem(mem(1, 0, 32))][..]),
        ("stlexb", &[Reg(2), Reg(0), Mem(mem(1, 0, 8))][..]),
        ("stlexh", &[Reg(2), Reg(0), Mem(mem(1, 0, 16))][..]),
        ("stlexd", &[Reg(3), Reg(0), Reg(1), Mem(mem(2, 0, 64))][..]),
    ] {
        roundtrip(A32, 0x1000, name, args, None, Addressing::Plain);
        roundtrip(THUMB, 0x1000, name, args, None, Addressing::Plain);
    }

    // Status registers.
    let cpsr_r = status::Op::named(A32, status::Action::Read, "cpsr")
        .unwrap()
        .id();
    let cpsr_f = status::Op::named(A32, status::Action::Write, "cpsr_f")
        .unwrap()
        .id();
    roundtrip(
        A32,
        0x1000,
        "mrs",
        &[Reg(0), Reg(cpsr_r)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "msr",
        &[Reg(cpsr_f), Reg(0)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        A32,
        0x1000,
        "msr",
        &[Reg(cpsr_f), Imm(0x8000_0000)],
        None,
        Addressing::Plain,
    );
    let m = THUMB.with_options(M_PROFILE);
    let msp_r = status::Op::named(m, status::Action::Read, "msp")
        .unwrap()
        .id();
    let msp_w = status::Op::named(m, status::Action::Write, "msp")
        .unwrap()
        .id();
    roundtrip(
        m,
        0x1000,
        "mrs",
        &[Reg(0), Reg(msp_r)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        m,
        0x1000,
        "msr",
        &[Reg(msp_w), Reg(0)],
        None,
        Addressing::Plain,
    );

    // Crypto & CRC32.
    let c_opts = AES | SHA1 | SHA256 | PMULL | CRC32;
    let q0 = crypto::q32(0).unwrap();
    let q1 = crypto::q32(1).unwrap();
    let q2 = crypto::q32(2).unwrap();
    for p in [A32.with_options(c_opts), THUMB.with_options(c_opts)] {
        roundtrip(p, 0x1000, "aese.8", &[q0, q1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "aesd.8", &[q0, q1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "aesmc.8", &[q0, q1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "aesimc.8", &[q0, q1], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "sha1c.32",
            &[q0, q1, q2],
            None,
            Addressing::Plain,
        );
        roundtrip(p, 0x1000, "sha1h.32", &[q0, q1], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "sha256h.32",
            &[q0, q1, q2],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vmull.p64",
            &[q0, Reg(288), Reg(290)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32b",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32h",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32w",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32cb",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32ch",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "crc32cw",
            &[Reg(0), Reg(1), Reg(2)],
            None,
            Addressing::Plain,
        );
    }
    assert_eq!(
        select(A32, 0x1000, "crc32b", &[Reg(0), Reg(1), Reg(2)], None),
        Err(Error::Unsupported)
    );

    // VFP scalar and transfers.
    let s0 = Reg(256);
    let s1 = Reg(257);
    let s2 = Reg(258);
    let d0 = Reg(288);
    let d1 = Reg(289);
    let d2 = Reg(290);
    for p in [A32.with_options(FP16), THUMB.with_options(FP16)] {
        roundtrip(
            p,
            0x1000,
            "vadd.f32",
            &[s0, s1, s2],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vsub.f64",
            &[d0, d1, d2],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vmul.f32",
            &[s0, s1, s2],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vdiv.f64",
            &[d0, d1, d2],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vfma.f32",
            &[s0, s1, s2],
            None,
            Addressing::Plain,
        );
        roundtrip(p, 0x1000, "vabs.f32", &[s0, s1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "vneg.f64", &[d0, d1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "vsqrt.f32", &[s0, s1], None, Addressing::Plain);
        roundtrip(p, 0x1000, "vcmp.f32", &[s0, s1], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "vcmpe.f64",
            &[d0, Imm(0)],
            None,
            Addressing::Plain,
        );
        roundtrip(p, 0x1000, "vmov.f32", &[s0, s1], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "vmov.f32",
            &[s0, Imm(0x3f80_0000)],
            None,
            Addressing::Plain,
        );
        roundtrip(p, 0x1000, "vmov", &[s0, Reg(0)], None, Addressing::Plain);
        roundtrip(
            p,
            0x1000,
            "vmov",
            &[Reg(0), Reg(1), d0],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vcvt.f64.f32",
            &[d0, s1],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vcvt.s32.f32",
            &[s0, s1],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vcvt.f32.s32",
            &[s0, s1],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vcvt.s32.f32",
            &[s0, s0, Imm(4)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vcvtr.s32.f64",
            &[s0, d1],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vldr",
            &[s0, Mem(mem(1, 8, 32))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vldr",
            &[d0, To(0x1020)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vstr",
            &[d0, Mem(mem(1, -8, 64))],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vldmia",
            &[Mem(mem(1, 0, 128)), d0, Imm(2)],
            None,
            Addressing::PostIndex,
        );
        roundtrip(
            p,
            0x1000,
            "vstmdb",
            &[Mem(mem(13, -16, 128)), d0, Imm(2)],
            None,
            Addressing::PreIndex,
        );
        roundtrip(
            p,
            0x1000,
            "vmrs",
            &[Reg(vfp::APSR_NZCV), Index(1)],
            None,
            Addressing::Plain,
        );
        roundtrip(
            p,
            0x1000,
            "vmsr",
            &[Index(1), Reg(0)],
            None,
            Addressing::Plain,
        );
    }
    let mfp = THUMB.with_options(M_PROFILE | M_FP | M_FP64);
    roundtrip(
        mfp,
        0x1000,
        "vadd.f64",
        &[d0, d1, d2],
        None,
        Addressing::Plain,
    );

    // M-profile loops & mstate.
    let mve = THUMB
        .with_options(M_PROFILE | MVE)
        .with_extensions_1(status::SECURITY);
    roundtrip(
        mve,
        0x1000,
        "wls",
        &[Reg(14), Reg(2), To(0x1014)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "dls",
        &[Reg(14), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1014,
        "le",
        &[Reg(14), To(0x1000)],
        None,
        Addressing::Plain,
    );
    roundtrip(mve, 0x1014, "le", &[To(0x1000)], None, Addressing::Plain);
    roundtrip(
        mve,
        0x1000,
        "wlstp.32",
        &[Reg(14), Reg(2), To(0x1014)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "dlstp.8",
        &[Reg(14), Reg(2)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "letp",
        &[Reg(14), To(0x0ff0)],
        None,
        Addressing::Plain,
    );
    roundtrip(mve, 0x1000, "lctp", &[], None, Addressing::Plain);
    roundtrip(
        mve,
        0x1000,
        "bf",
        &[To(0x1008), To(0x1014)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "bfcsel",
        &[To(0x1008), To(0x1014), To(0x100a), Imm(0)],
        None,
        Addressing::Plain,
    );

    roundtrip(
        mve,
        0x1000,
        "vmrs",
        &[Reg(0), mstate::Register::Vpr.operand()],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "vmsr",
        &[mstate::Register::P0.operand(), Reg(0)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "vldr",
        &[mstate::Register::Fpscr.operand(), Mem(mem(1, 4, 32))],
        None,
        Addressing::PreIndex,
    );
    roundtrip(
        mve,
        0x1000,
        "vstr",
        &[mstate::Register::Vpr.operand(), Mem(mem(1, -4, 32))],
        None,
        Addressing::PostIndex,
    );
    roundtrip(
        mve,
        0x1000,
        "vlldm",
        &[Mem(mem(1, 0, 0)), d0, Imm(16)],
        None,
        Addressing::Plain,
    );
    roundtrip(
        mve,
        0x1000,
        "vscclrm",
        &[s0, Imm(4), mstate::Register::Vpr.operand()],
        None,
        Addressing::Plain,
    );
    assert_eq!(
        select(A32, 0x1000, "wls", &[Reg(14), Reg(2), To(0x1014)], None),
        Err(Error::Unsupported)
    );

    // Alignment and argument validation.
    assert_eq!(select(A32, 2, "nop", &[], None), Err(Error::Alignment));
    assert_eq!(select(THUMB, 1, "nop", &[], None), Err(Error::Alignment));
    assert_eq!(
        select(A32, 0, "add", &[Reg(0); 6], None),
        Err(Error::Operand)
    );
    assert_eq!(
        select(A32, 0, "add", &[Operand::None], None),
        Err(Error::Operand)
    );
    assert_eq!(select(A32, 0, "b", &[To(0)], Some(15)), Err(Error::Operand));
    assert_eq!(
        select(A32, 0, "no_such_op", &[], None),
        Err(Error::Unsupported)
    );
}
