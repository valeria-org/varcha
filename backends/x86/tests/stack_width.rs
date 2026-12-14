#![cfg(feature = "asm")]
use varcha_core::{
    Error, Instruction,
    Operand::{self, Imm, Signed},
    Profile,
};
use varcha_x86::{Mnemonic::*, Modifiers as M, Register as R, *};

fn mode(mode: u32) -> Profile {
    Profile { mode, ..DEFAULT }
}

fn check(
    p: Profile,
    op: Mnemonic,
    args: &[Operand<'_>],
    flags: M,
    bits: u16,
    raw: &[u8],
) -> Instruction<'static> {
    let i = select(p, op, args, flags).unwrap();
    let mut out = [0; 15];
    let len = encode(&i, 0, &mut out).unwrap();
    assert_eq!(&out[..len], raw, "{p:?} {op:?} {flags:?}");
    let (j, _) = decode_fields(p, raw, 0, true).unwrap();
    assert_eq!(width(&j), bits);
    assert_eq!(exact(&j, j.operands()), Ok(i));
    assert_eq!(from_code(p, j.code, j.modifiers, j.operands()), Ok(i));
    assert_eq!(j.bytes, raw);
    i
}

#[test]
fn explicit_immediate_and_stack_width_are_independent() {
    // All values are checked at the requested operand width, then narrowed.
    for (m, flag, bits) in [
        (16, M::STACK32, 32),
        (32, M::STACK16, 16),
        (64, M::STACK16, 16),
    ] {
        let p = mode(m);
        let all = (1u64 << bits) - 1;
        let i = check(p, Push, &[Imm(all)], flag, bits, &[0x66, 0x6a, 0xff]);
        assert_eq!(i.operands(), [Signed(-1)]);
        #[cfg(feature = "info")]
        assert_eq!(
            usage(&i, |_| {}).unwrap().stack_delta,
            Some(-i64::from(bits / 8))
        );
        let mut raw = vec![0x66, 0x68];
        raw.extend(std::iter::repeat_n(0xff, usize::from(bits / 8)));
        check(p, Push, &[Signed(-1)], flag | M::FULL_IMMEDIATE, bits, &raw);
        assert_eq!(select(p, Push, &[Imm(all + 1)], flag), Err(Error::Range));
        check(p, Pushf, &[], flag, bits, &[0x66, 0x9c]);
        check(p, Popf, &[], flag, bits, &[0x66, 0x9d]);
        check(p, Push, &[R::FS.operand()], flag, bits, &[0x66, 0x0f, 0xa0]);
        check(p, Pop, &[R::GS.operand()], flag, bits, &[0x66, 0x0f, 0xa9]);
        check(
            p,
            Enter,
            &[Imm(0xa55a), Imm(0xa6)],
            flag,
            bits,
            &[0x66, 0xc8, 0x5a, 0xa5, 0xa6],
        );
        check(p, Leave, &[], flag, bits, &[0x66, 0xc9]);
        let r = R::gpr(1, bits).unwrap();
        check(p, Push, &[r.operand()], flag, bits, &[0x66, 0x51]);
        check(p, Pop, &[r.operand()], flag, bits, &[0x66, 0x59]);
        let base = if m == 16 {
            R::SI
        } else {
            R::gpr(0, m as u16).unwrap()
        };
        let mem = Operand::Mem(base.memory(0, bits));
        check(
            p,
            Push,
            &[mem],
            flag,
            bits,
            &[0x66, 0xff, if m == 16 { 0x34 } else { 0x30 }],
        );
        check(
            p,
            Pop,
            &[mem],
            flag,
            bits,
            &[0x66, 0x8f, if m == 16 { 0x04 } else { 0 }],
        );
    }
    check(
        mode(16),
        Push,
        &[Imm(0x3412_a55a)],
        M::STACK32,
        32,
        &[0x66, 0x68, 0x5a, 0xa5, 0x12, 0x34],
    );
    check(
        DEFAULT,
        Push,
        &[Imm(0xffff_ffff_a412_a55a)],
        M::STACK64,
        64,
        &[0x68, 0x5a, 0xa5, 0x12, 0xa4],
    );
    assert_eq!(
        select(DEFAULT, Push, &[Imm(0xffff_ffff)], M::STACK64),
        Err(Error::Range)
    );
}

#[test]
fn conflicts_and_defaults() {
    for (mode, flag) in [(16, M::STACK16), (32, M::STACK32), (64, M::STACK64)] {
        let p = Profile { mode, ..DEFAULT };
        for op in [Pushf, Popf, Leave] {
            assert_eq!(select(p, op, &[], flag), select(p, op, &[], M::NONE));
        }
        assert_eq!(
            select(p, Push, &[Signed(-1)], flag),
            select(p, Push, &[Signed(-1)], M::NONE)
        );
        assert_eq!(M::from_bits(flag.bits()), Ok(flag));
        assert_eq!(select(p, Nop, &[], flag), Err(Error::Operand));
        assert_eq!(
            select(p, Push, &[Imm(7)], flag | M::LOCK),
            Err(Error::Operand)
        );
        assert_eq!(
            select(p, Push, &[Imm(7)], flag | M::default_flags(ZF).unwrap()),
            Err(Error::Operand)
        );
    }
    for (p, flag) in [
        (mode(16), M::STACK64),
        (mode(32), M::STACK64),
        (DEFAULT, M::STACK32),
    ] {
        assert_eq!(select(p, Push, &[Imm(7)], flag), Err(Error::Profile));
    }
    let conflict = M::STACK16 | M::STACK32;
    assert_eq!(M::from_bits(conflict.bits()), Err(Error::Operand));
    assert_eq!(
        select(mode(16), Push, &[Imm(7)], conflict),
        Err(Error::Operand)
    );
    assert_eq!(
        select(DEFAULT, Push, &[R::RAX.operand()], M::STACK16),
        Err(Error::Operand)
    );
    assert_eq!(
        select(
            mode(16),
            Pop,
            &[Operand::Mem(R::BX.memory(0, 16))],
            M::STACK32
        ),
        Err(Error::Operand)
    );
    assert!(
        select(
            mode(16).with_extensions_2(EARLY_16),
            Push,
            &[Imm(1)],
            M::STACK32
        )
        .is_err()
    );
}

#[cfg(feature = "format")]
#[test]
fn push_immediate_listings_preserve_stack_width() {
    use varcha_core::Syntax::*;
    for (m, size, intel, nasm, masm, gas) in [
        (
            16,
            M::STACK32,
            "data32 push",
            "push dword",
            "pushd",
            "pushl",
        ),
        (32, M::STACK16, "data16 push", "push word", "pushw", "pushw"),
        (64, M::STACK16, "data16 push", "push word", "pushw", "pushw"),
    ] {
        let p = mode(m);
        for value in [Signed(-91), Imm(0), Imm(123), Imm(128), Imm(0xa55a)] {
            let normal = select(p, Push, &[value], M::default()).unwrap();
            let edited = select(p, Push, &[value], size).unwrap();
            let mut raw = [0; 15];
            let n = encode(&edited, 0, &mut raw).unwrap();
            let (decoded, _) = decode_fields(p, &raw[..n], 0, true).unwrap();
            for (syntax, expected) in [
                (Default, intel),
                (Intel, intel),
                (Gas, gas),
                (Nasm, nasm),
                (Masm, masm),
                (Fast, intel),
            ] {
                let listing = |i| {
                    let mut line = String::new();
                    format(i, syntax, &mut line).unwrap();
                    line
                };
                let actual = listing(&decoded);
                assert!(
                    actual.starts_with(&format!("{expected} ")),
                    "{syntax:?} {actual}"
                );
                assert_eq!(listing(&edited), actual);
                assert_ne!(listing(&normal), actual);
            }
        }
    }
}
