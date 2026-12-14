#![cfg(feature = "asm")]
use varcha_core::{Error, Operand, Profile};
use varcha_x86::{Mnemonic::ReservedNop, Modifiers as M, Register as R, *};

fn expect(p: Profile, byte: u8, dst: Operand<'_>, src: R, flags: M, raw: &[u8]) {
    let name = format!("reservednop_0F{byte:02X}");
    let op = Mnemonic::named(&name).unwrap();
    assert_eq!(op, ReservedNop(byte));
    let i = select(p, op, &[dst, src.operand()], flags).unwrap();
    assert_eq!(i.mnemonic, "reservednop");
    let mut out = [0; 15];
    let len = encode(&i, 0, &mut out).unwrap();
    assert_eq!(&out[..len], raw);
    let read = decode_fields(p, raw, 0, true).unwrap().0;
    assert_eq!(i.code, read.code);
    assert_eq!(i.modifiers, read.modifiers);
    assert_eq!(i.operands(), read.operands());
    assert_eq!(i.effects, read.effects);
    assert!(i.available && read.available);
}

#[test]
fn prefixes_participate_in_assignment_checks() {
    let mem = Operand::Mem(R::RAX.memory(0, 32));
    let eax = R::EAX.operand();
    let edx = R::EDX.operand();
    let deny = |byte, dst, src: R, flags| {
        assert!(select(DEFAULT, ReservedNop(byte), &[dst, src.operand()], flags).is_err());
    };
    deny(0x0d, eax, R::EBX, M::NONE); // prefetch register encoding
    deny(0x18, mem, R::EAX, M::NONE); // PREFETCHNTA
    deny(0x1c, mem, R::EAX, M::NONE); // CLDEMOTE
    deny(0x1e, edx, R::EDI, M::REP); // ENDBR64
    deny(0x1e, eax, R::ECX, M::REP); // RDSSPD
    deny(0x1f, eax, R::EAX, M::NONE); // ordinary one-operand NOP
    // Changes to the operands or prefixes can leave the same opcodes unassigned.
    expect(DEFAULT, 0x18, eax, R::EAX, M::NONE, &[15, 24, 0xc0]);
    expect(DEFAULT, 0x1c, mem, R::EAX, M::REPNE, &[0xf2, 15, 28, 0]);
    expect(DEFAULT, 0x1e, edx, R::EDI, M::NONE, &[15, 30, 0xfa]);
    expect(DEFAULT, 0x1f, eax, R::EBX, M::REP, &[0xf3, 15, 31, 0xd8]);
    expect(
        DEFAULT,
        0x19,
        R::RAX.operand(),
        R::RCX,
        M::OPERAND_OVERRIDE | M::REPNE,
        &[0x66, 0xf2, 0x48, 15, 25, 0xc8],
    );
    expect(
        DEFAULT,
        0x19,
        eax,
        R::EBX,
        M::ADDRESS_OVERRIDE,
        &[0x67, 15, 25, 0xd8],
    );
    expect(
        DEFAULT,
        0x1d,
        mem,
        R::EAX,
        M::FS | M::REP,
        &[0x64, 0xf3, 15, 29, 0],
    );
    for flags in [
        M::LOCK,
        M::NF,
        M::REP | M::REPNE,
        M::BRANCH16,
        M::OPERAND_OVERRIDE,
        M::FS,
        M::BND,
    ] {
        deny(0x19, eax, R::EBX, flags);
    }
    deny(0x17, eax, R::EBX, M::NONE);
    deny(0x20, eax, R::EBX, M::NONE);
    deny(0x19, eax, R::RBX, M::NONE);
    deny(0x19, R::AL.operand(), R::BL, M::NONE);
    for args in [&[][..], &[eax], &[eax, mem], &[eax, edx, edx]] {
        assert!(select(DEFAULT, ReservedNop(0x19), args, M::NONE).is_err());
    }
}

#[test]
fn dialects_control_overlapping_assignments() {
    let args = [Operand::Mem(R::RAX.memory(0, 32)), R::EAX.operand()];
    let mpx = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | MPX);
    let strict = DEFAULT.with_options(DEFAULT.options | STRICT_ENCODING);
    let forced = mpx.with_extensions_hi(mpx.extensions_hi | FORCE_RESERVED_NOP);
    for byte in [0x1a, 0x1b] {
        assert!(select(mpx, ReservedNop(byte), &args, M::NONE).is_err());
        assert_eq!(
            select(strict, ReservedNop(byte), &args, M::NONE),
            Err(Error::Invalid)
        );
        for p in [DEFAULT, forced] {
            expect(p, byte, args[0], R::EAX, M::NONE, &[15, byte, 0]);
        }
    }
    expect(forced, 0x0d, args[0], R::EAX, M::REP, &[0xf3, 15, 13, 0]);
    assert_eq!(
        reserved_nop(DEFAULT, 0x19, args[0], R::EAX),
        Err(Error::Profile)
    );
    let movrs = DEFAULT.with_options(DEFAULT.options & !MOVRS);
    expect(movrs, 0x18, args[0], R::ESP, M::NONE, &[15, 24, 32]);
    assert!(
        select(
            DEFAULT,
            ReservedNop(0x18),
            &[args[0], R::ESP.operand()],
            M::NONE
        )
        .is_err()
    );
    let ibhf = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi | IBHF);
    let qwords = [R::RAX.operand(), R::RDI.operand()];
    assert!(select(ibhf, ReservedNop(0x1e), &qwords, M::REP).is_err());
    let plain = DEFAULT.with_extensions_hi(DEFAULT.extensions_hi & !IBHF);
    expect(
        plain,
        0x1e,
        qwords[0],
        R::RDI,
        M::REP,
        &[0xf3, 0x48, 15, 30, 0xf8],
    );
}

#[test]
fn unambiguous_across_catalogs_and_case_insensitive() {
    for name in [
        "reservednop",
        "reservednop_0f10",
        "reservednop_0f1f0",
        "undoc",
        "undoc_d9e6",
        "undoc_de",
    ] {
        assert_eq!(Mnemonic::named(name), Err(Error::Unsupported));
    }
    let mut seen = 0;
    for (name, op) in
        mnemonics().filter(|(s, _)| s.starts_with("undoc_") || s.starts_with("reservednop_"))
    {
        assert_eq!(Mnemonic::named(&name.to_uppercase()), Ok(op));
        assert!(VectorMnemonic::named(name).is_err());
        assert!(KncForm::named(name).next().is_none());
        if let Mnemonic::Cyrix(k) = op {
            assert_eq!(k.name(), "undoc");
            assert!(select(DEFAULT, op, &[], M::NONE).is_err());
            for mode in [16, 32] {
                let p = Profile { mode, ..DEFAULT }.with_extensions_hi(CYRIX_FPU);
                let i = select(p, op, &[], M::NONE).unwrap();
                let mut out = [0; 15];
                let len = encode(&i, 0, &mut out).unwrap();
                assert_eq!(
                    &out[..len],
                    u16::from_str_radix(&name[6..], 16).unwrap().to_be_bytes()
                );
                assert!(select(p, op, &[R::EAX.operand()], M::NONE).is_err());
                assert!(select(p, op, &[], M::REP).is_err());
            }
        }
        seen += 1;
    }
    assert_eq!(seen, 17);
}
